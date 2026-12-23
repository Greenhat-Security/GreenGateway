//! `ggctl deploy render BUNDLE --target compose|kubernetes|cloudflare
//! --output DIR` (issue #242 PR 16; ADR-0008, "Deployment renderers").
//!
//! Writes the files a platform needs to run a gateway from a bundle, and the
//! steps to apply them (`README.md`). It starts nothing, calls no platform
//! tool and makes no network request, and the same bundle, target and image
//! always give the same bytes.
//!
//! What the deployment needs of its host comes from
//! `gateway_config::bundle` ([`HostNeeds`], [`FlatEnvironment`]), read from
//! the settings the bundle reader accepted. This module only lays it out:
//!
//! - **No secret is rendered.** Every secret is a file the operator supplies,
//!   listed by name in `README.md`; the files are named by what they hold or
//!   by the alias that references them.
//! - **Nothing is weakened to fit.** A deployment the target cannot serve as
//!   its bundle states it is refused, with the document paths concerned, and
//!   nothing is written.

mod cloudflare;
mod compose;
mod kubernetes;
#[cfg(test)]
mod tests;

use std::{
    io::{self, Write},
    path::Path,
};

use gateway_config::bundle::{HostNeeds, ListenerNeeds, ProductionBundle};
use serde::Serialize;
use serde_json::json;

use crate::{
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    output::{self, NewFile},
    report::{self, Format, Io},
    validate::{self, BundleRecord},
};

pub(crate) const TARGETS: &[&str] = &["compose", "kubernetes", "cloudflare"];

/// The image that prepares volumes, the one the repository's own Kubernetes
/// examples pin.
const BUSYBOX: &str =
    "busybox:1.37.0@sha256:9db7b59979c38555a39def84a31fb98b5296952f9e3afd4f6f11f05b07adfab0";
/// The account the gateway image runs as.
const GATEWAY_UID: u32 = 10001;
const BUNDLE_MOUNT: &str = "/etc/greengateway/bundle";
/// Where the state volume is mounted.
const STATE_MOUNT: &str = "/var/lib/greengateway";
/// Added to the deployment's own stop phases before the platform kills it.
const STOP_MARGIN_SECONDS: u64 = 10;

const HINT_IMAGE: &str =
    "give the release image pinned by digest, such as REGISTRY/greengateway@sha256:DIGEST";
const HINT_LISTENER: &str =
    "bind the listener to 0.0.0.0 in the deployment document: a container's own address is not known in advance";

/// The `deploy render` result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RenderResult {
    target: &'static str,
    /// The files are at the `--output` directory.
    written: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// The rendered files, by path beneath `--output`.
    files: Vec<String>,
    /// The deployment document paths the target cannot serve.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_projectable: Vec<&'static str>,
}

/// Why a bundle cannot be rendered for a target.
#[derive(Debug)]
struct Refusal {
    diagnostic: Diagnostic,
    paths: Vec<&'static str>,
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Diagnostic::new(code).into()
    }
}

impl From<Diagnostic> for Refusal {
    fn from(diagnostic: Diagnostic) -> Self {
        Self {
            diagnostic,
            paths: Vec::new(),
        }
    }
}

/// What a target renders: files, and what the operator should know of them.
struct Rendered {
    files: Vec<NewFile>,
    notes: Vec<Diagnostic>,
}

/// An image pinned by digest.
#[derive(Clone, Copy, Debug)]
struct Image<'a> {
    reference: &'a str,
    digest: &'a str,
}

impl<'a> Image<'a> {
    /// `[HOST[:PORT]/]NAME[:TAG]@sha256:DIGEST`, in the characters an image
    /// reference may use, so it can stand in any rendered document.
    fn parse(reference: &'a str) -> Option<Self> {
        let (name, digest) = reference.split_once('@')?;
        let hex = digest.strip_prefix("sha256:")?;
        let valid = reference.len() <= 512
            && hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && name.starts_with(|first: char| first.is_ascii_alphanumeric())
            && name.ends_with(|last: char| last.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-/:".contains(&byte));
        valid.then_some(Self { reference, digest })
    }
}

/// `ggctl deploy render BUNDLE --target TARGET --output DIR [--image IMAGE]`.
pub(crate) fn render(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let (Some((_, target)), Some((output_position, directory))) =
        (invocation.text("--target"), invocation.value("--output"))
    else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    // The parser accepted only a target name.
    let Some(target) = TARGETS.iter().copied().find(|name| *name == target) else {
        return report::error(io, Diagnostic::new(Code::InvalidValue));
    };
    let image = match (invocation.text("--image"), target) {
        // The Worker's image is built from the repository's Dockerfile.
        (Some((position, _)), "cloudflare") => {
            return report::error(io, Diagnostic::at(Code::ConflictingOptions, position))
        }
        (None, "cloudflare") => None,
        (Some((position, image)), _) => match Image::parse(image) {
            Some(image) => Some(image),
            None => {
                return report::error(
                    io,
                    Diagnostic::at(Code::InvalidValue, position).with_hint(HINT_IMAGE),
                )
            }
        },
        (None, _) => {
            return report::error(
                io,
                Diagnostic::new(Code::MissingOption).with_hint(HINT_IMAGE),
            )
        }
    };
    let Some(read) = validate::read(invocation, true) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    let mut diagnostics = validate::diagnostics(&read);
    let mut result = RenderResult {
        target,
        written: false,
        bundle: BundleRecord::of(&read),
        files: Vec::new(),
        not_projectable: Vec::new(),
    };
    if let Some(bundle) = &read.bundle {
        match rendered(bundle, target, image) {
            Ok(rendered) => {
                match output::write_new_directory(Path::new(directory), &rendered.files) {
                    Ok(()) => {
                        result.written = true;
                        result.files = rendered
                            .files
                            .iter()
                            .map(|file| file.path.clone())
                            .collect();
                        diagnostics.extend(rendered.notes.into_iter().map(Into::into));
                    }
                    Err(error) => {
                        diagnostics.push(Diagnostic::at(error.code(), output_position).into());
                    }
                }
            }
            Err(refusal) => {
                diagnostics.push(refusal.diagnostic.into());
                result.not_projectable = refusal.paths;
            }
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        human,
    )
}

fn rendered(
    bundle: &ProductionBundle,
    target: &str,
    image: Option<Image<'_>>,
) -> Result<Rendered, Refusal> {
    let Some(image) = image.filter(|_| target != "cloudflare") else {
        return cloudflare::render(bundle);
    };
    let release = Release::of(bundle, image)?;
    if target == "compose" {
        Ok(compose::render(&release))
    } else {
        kubernetes::render(&release)
    }
}

fn human(result: &RenderResult, out: &mut dyn Write) -> io::Result<()> {
    if !result.written {
        for path in &result.not_projectable {
            writeln!(out, "cannot be served: {path}")?;
        }
        return writeln!(out, "deploy render: nothing was written");
    }
    if let Some(bundle) = &result.bundle {
        writeln!(out, "rendered {} for {}", bundle.title(), result.target)?;
        bundle.write_details(out)?;
    }
    for file in &result.files {
        writeln!(out, "  {file}")?;
    }
    writeln!(
        out,
        "next: supply the secrets README.md lists, then follow its steps"
    )
}

/// One bundle and image, and what running them needs, for a platform that
/// mounts files.
struct Release<'a> {
    bundle: &'a ProductionBundle,
    image: Image<'a>,
    needs: HostNeeds,
}

/// A file the operator supplies, and what it holds.
struct SecretFile {
    name: String,
    holds: &'static str,
}

const DATABASE_URL: &str = "database-url";
const RATE_LIMIT_KEY: &str = "rate-limit.key";
const LOGIN_KEY: &str = "admin-login.key";

/// The mounted files of one listener: the variable, the file's suffix, what
/// it holds.
fn listener_files(
    listener: &ListenerNeeds,
    admin: bool,
) -> Vec<(&'static str, String, &'static str)> {
    let (prefix, variables) = if admin {
        (
            "admin",
            [
                "ADMIN_TLS_CERT_FILE",
                "ADMIN_TLS_KEY_FILE",
                "ADMIN_CLIENT_CERT_CA_FILE",
                "ADMIN_CLIENT_CERT_CRL_FILE",
            ],
        )
    } else {
        (
            "public",
            [
                "TLS_CERT_FILE",
                "TLS_KEY_FILE",
                "CLIENT_CERT_CA_FILE",
                "CLIENT_CERT_CRL_FILE",
            ],
        )
    };
    let [certificate, key, client_ca, client_crl] = variables;
    [
        (
            listener.tls,
            certificate,
            "tls.crt",
            "the listener's certificate chain, PEM",
        ),
        (
            listener.tls,
            key,
            "tls.key",
            "the private key of that certificate, PEM",
        ),
        (
            listener.client_ca,
            client_ca,
            "client-ca.pem",
            "the CA bundle client certificates are checked against, PEM",
        ),
        (
            listener.client_crl,
            client_crl,
            "client-crl.pem",
            "the client certificate revocation list, PEM",
        ),
    ]
    .into_iter()
    .filter(|(needed, ..)| *needed)
    .map(|(_, variable, suffix, holds)| (variable, format!("{prefix}-{suffix}"), holds))
    .collect()
}

impl<'a> Release<'a> {
    fn of(bundle: &'a ProductionBundle, image: Image<'a>) -> Result<Self, Refusal> {
        let needs = bundle
            .host_needs()
            .ok_or(Refusal::from(Code::RenderNotProjectable))?;
        let mut unreachable = Vec::new();
        // Traffic reaches a container on an address the platform assigns.
        if !needs.public.address.ip().is_unspecified() || needs.public.address.port() == 0 {
            unreachable.push("/spec/listeners/public/address");
        }
        // An admin listener on loopback is reached by port forwarding.
        if needs.admin.is_some_and(|admin| {
            let address = admin.address;
            !(address.ip().is_unspecified() || address.ip().is_loopback()) || address.port() == 0
        }) {
            unreachable.push("/spec/listeners/admin/address");
        }
        if needs
            .grpc
            .is_some_and(|grpc| !grpc.ip().is_unspecified() || grpc.port() == 0)
        {
            unreachable.push("/spec/listeners/grpc/address");
        }
        if !unreachable.is_empty() {
            return Err(Refusal {
                diagnostic: Diagnostic::new(Code::RenderListenerUnreachable)
                    .with_hint(HINT_LISTENER),
                paths: unreachable,
            });
        }
        Ok(Self {
            bundle,
            image,
            needs,
        })
    }

    fn name(&self) -> &str {
        &self.bundle.name
    }

    /// The first ten hex digits of the bundle's source digest.
    fn short_digest(&self) -> &str {
        short(&self.bundle.source_digest)
    }

    /// The admin port other machines may be given, when there is one.
    fn published_admin_port(&self) -> Option<u16> {
        self.needs
            .admin
            .filter(|admin| admin.address.ip().is_unspecified())
            .map(|admin| admin.address.port())
    }

    fn stop_seconds(&self) -> u64 {
        self.needs.stop_milliseconds.div_ceil(1000) + STOP_MARGIN_SECONDS
    }

    /// Every file the operator supplies, by name, in name order.
    fn secret_files(&self) -> Vec<SecretFile> {
        let mut files = Vec::new();
        let mut add = |name: String, holds| files.push(SecretFile { name, holds });
        if self.needs.cluster {
            add(
                DATABASE_URL.to_owned(),
                "the connection string of the database's serving role",
            );
            add(RATE_LIMIT_KEY.to_owned(), "32 random bytes");
        }
        if self.needs.login_keyring {
            add(LOGIN_KEY.to_owned(), "32 random bytes");
        }
        for (listener, admin) in self.listeners() {
            for (_, name, holds) in listener_files(&listener, admin) {
                add(name, holds);
            }
        }
        for alias in &self.needs.secret_aliases {
            add(
                alias_file(alias),
                "the secret the bundle references by this alias, exactly as it is used",
            );
        }
        files.sort_by(|first, second| first.name.cmp(&second.name));
        files
    }

    fn listeners(&self) -> impl Iterator<Item = (ListenerNeeds, bool)> {
        [Some((self.needs.public, false))]
            .into_iter()
            .chain([self.needs.admin.map(|admin| (admin, true))])
            .flatten()
    }

    /// The gateway's environment beside the bundle, with the supplied files
    /// beneath `secrets` and the stores in `state`.
    fn environment(&self, secrets: &str, state: &str) -> Vec<(&'static str, String)> {
        let mut environment = vec![
            ("GATEWAY_CONFIG_SOURCE", "bundle".to_owned()),
            ("GATEWAY_CONFIG_BUNDLE", BUNDLE_MOUNT.to_owned()),
        ];
        if self.needs.state_directory {
            environment.push(("GATEWAY_STATE_DIR", state.to_owned()));
        }
        environment.extend(secret_environment(&self.needs, secrets));
        for (listener, admin) in self.listeners() {
            for (variable, name, _) in listener_files(&listener, admin) {
                environment.push((variable, format!("{secrets}/{name}")));
            }
        }
        environment
    }

    /// Identifies exactly what a rendered object runs.
    fn identity(&self) -> [(&'static str, String); 2] {
        [
            (
                "greengateway.dev/source-digest",
                self.bundle.source_digest.clone(),
            ),
            (
                "greengateway.dev/image-digest",
                self.image.digest.to_owned(),
            ),
        ]
    }

    /// The list of supplied files, as `README.md` gives it.
    fn secrets_table(&self) -> String {
        let mut text = String::new();
        for file in self.secret_files() {
            text.push_str(&format!("- `{}`: {}\n", file.name, file.holds));
        }
        text
    }

    /// `README.md`'s opening, the same for every platform.
    fn heading(&self, platform: &str) -> String {
        format!(
            "# {name} on {platform}\n\nRendered by `ggctl deploy render`. Render again to change it: edits here are lost.\n\n- Bundle: `{digest}`\n- Image: `{image}`\n\n",
            name = self.name(),
            digest = self.bundle.source_digest,
            image = self.image.reference,
        )
    }
}

fn short(digest: &str) -> &str {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    hex.get(..10).unwrap_or(hex)
}

/// The variables that name the supplied files of the database, the keyrings
/// and the aliases beneath `root`.
fn secret_environment(needs: &HostNeeds, root: &str) -> Vec<(&'static str, String)> {
    let mut environment = Vec::new();
    let keyring = |file: &str| json!([{"id": "v1", "file": file, "role": "primary"}]).to_string();
    if needs.cluster {
        environment.push(("DATABASE_URL_FILE", format!("{root}/{DATABASE_URL}")));
        environment.push(("RATE_LIMIT_KEYRING", keyring(RATE_LIMIT_KEY)));
    }
    if needs.login_keyring {
        environment.push(("ADMIN_LOGIN_KEYRING", keyring(LOGIN_KEY)));
    }
    if needs.cluster || !needs.secret_aliases.is_empty() {
        environment.push(("CONNECTION_SECRETS_ROOT", root.to_owned()));
    }
    if !needs.secret_aliases.is_empty() {
        let aliases: Vec<_> = needs
            .secret_aliases
            .iter()
            .map(|alias| {
                json!({
                    "id": alias,
                    "label": alias,
                    "source": {"type": "file", "key": alias_file(alias)},
                })
            })
            .collect();
        environment.push(("CONNECTION_SECRET_ALIASES", json!(aliases).to_string()));
    }
    environment
}

/// The file of an alias's secret. The affixes keep every alias ID a portable
/// file name (no trailing dot, no device name) and apart from the others.
fn alias_file(alias: &str) -> String {
    format!("alias-{alias}.secret")
}

/// `text` as a double-quoted YAML scalar, which is also a JSON string:
/// everything but printable ASCII is escaped.
fn quoted(text: &str) -> String {
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            ' '..='~' => quoted.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    quoted.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    quoted.push('"');
    quoted
}

/// `text` as a mapping value at `indent`: a literal block when that keeps
/// every byte and reads as written, and otherwise [`quoted`].
fn block(text: &str, indent: usize) -> String {
    let plain = text.ends_with('\n')
        && !text.ends_with("\n\n")
        && text.starts_with(|first: char| first.is_ascii_graphic())
        && text
            .chars()
            .all(|character| matches!(character, ' '..='~' | '\n'));
    if !plain {
        return quoted(text);
    }
    let mut block = String::from("|\n");
    for line in text.lines() {
        if !line.is_empty() {
            block.push_str(&" ".repeat(indent));
            block.push_str(line);
        }
        block.push('\n');
    }
    // The caller ends the line.
    block.pop();
    block
}
