//! The Cloudflare Worker: flat variables, because its container mounts no
//! bundle and keeps no disk.

use std::collections::BTreeMap;

use gateway_config::bundle::{FileRole, ProductionBundle};
use serde_json::{json, Map, Value};

use super::{secret_environment, Refusal, Rendered};
use crate::{
    diagnostic::{Code, Diagnostic},
    output::NewFile,
};

/// The most bytes Cloudflare stores in one variable or secret (5 KB).
const MAX_VARIABLE_BYTES: usize = 5_000;
/// Where the gateway writes `GATEWAY_SECRET_FILES`.
const FILES_DIRECTORY: &str = "/tmp/greengateway-files";
const POLICY_FILE: &str = "policy.json";
const TOOLS_FILE: &str = "tools.json";

pub(super) fn render(bundle: &ProductionBundle) -> Result<Rendered, Refusal> {
    let not_projectable = |paths| Refusal {
        diagnostic: Diagnostic::new(Code::RenderNotProjectable),
        paths,
    };
    let flat = bundle.flat_environment().map_err(not_projectable)?;
    let needs = bundle
        .host_needs()
        .ok_or(Refusal::from(Code::RenderNotProjectable))?;

    let mut variables: BTreeMap<&str, String> = flat.variables;
    for store in &flat.stores {
        let name = store
            .strip_suffix("_SQLITE_PATH")
            .unwrap_or(store)
            .to_ascii_lowercase();
        variables.insert(store, format!("/tmp/greengateway-{name}.sqlite"));
    }
    variables.extend(secret_environment(&needs, FILES_DIRECTORY));

    // The bundled policy and tools travel as files the gateway writes when
    // its container starts.
    let mut files = Map::new();
    for source in bundle.source_files() {
        let (name, variable) = match source.role {
            FileRole::Policy => (POLICY_FILE, "POLICY_FILE"),
            FileRole::Tools => (TOOLS_FILE, "TOOLS_FILE"),
            FileRole::Manifest | FileRole::Deployment => continue,
        };
        // The reader accepted only text.
        let text = std::str::from_utf8(&source.bytes)
            .map_err(|_| Refusal::from(Code::RenderNotProjectable))?;
        // Compact, so more of it fits.
        let compact = serde_json::from_str::<Value>(text)
            .map_or_else(|_| text.to_owned(), |document| document.to_string());
        files.insert(name.to_owned(), json!({ "text": compact }));
        variables.insert(variable, format!("{FILES_DIRECTORY}/{name}"));
    }
    let mut supplied: Vec<(String, &str)> = Vec::new();
    if needs.cluster {
        supplied.push((
            super::DATABASE_URL.to_owned(),
            "`{\"text\": \"...\"}`, the connection string of the database's serving role",
        ));
        supplied.push((
            super::RATE_LIMIT_KEY.to_owned(),
            "`{\"base64\": \"...\"}`, 32 random bytes",
        ));
    }
    if needs.login_keyring {
        supplied.push((
            super::LOGIN_KEY.to_owned(),
            "`{\"base64\": \"...\"}`, 32 random bytes",
        ));
    }
    supplied.extend(needs.secret_aliases.iter().map(|alias| {
        (
            super::alias_file(alias),
            "`{\"text\": \"...\"}`, the secret the bundle references by this alias",
        )
    }));
    let has_files = !files.is_empty() || !supplied.is_empty();
    if has_files {
        variables.insert("GATEWAY_SECRET_FILES_DIR", FILES_DIRECTORY.to_owned());
    }
    let files_document = Value::Object(files).to_string();
    if files_document.len() > MAX_VARIABLE_BYTES
        || variables
            .values()
            .any(|value| value.len() > MAX_VARIABLE_BYTES)
    {
        return Err(Code::RenderTooLarge.into());
    }

    let mut rendered = vec![NewFile::new(
        "vars.json",
        format!("{:#}\n", json!({ "vars": variables })),
    )];
    if has_files {
        rendered.push(NewFile::new("secret-files.json", files_document));
    }
    rendered.push(NewFile::new(
        "README.md",
        readme(bundle, has_files, &supplied, !flat.stores.is_empty()),
    ));
    let mut notes = vec![Diagnostic::new(Code::RenderRedeployOnly)];
    if !flat.stores.is_empty() {
        notes.push(Diagnostic::new(Code::RenderEphemeralState));
    }
    Ok(Rendered {
        files: rendered,
        notes,
    })
}

fn readme(
    bundle: &ProductionBundle,
    has_files: bool,
    supplied: &[(String, &str)],
    stores: bool,
) -> String {
    let mut text = format!(
        "# {} on Cloudflare\n\nRendered by `ggctl deploy render`. Render again to change it: edits here are lost.\n\n- Bundle: `{}`\n\nThe steps run in a checkout of the GreenGateway release you deploy. See docs/deployment/cloudflare.md there.\n\n## 1. Set the variables\n\nReplace the `vars` member of `wrangler.jsonc` with the one in `vars.json`. Remove any other gateway variable or secret the Worker still has: the bundle does not know of it.\n\n",
        bundle.name, bundle.source_digest
    );
    let mut step = 2;
    if has_files {
        text.push_str(&format!("## {step}. Set the files\n\n"));
        step += 1;
        if supplied.is_empty() {
            text.push_str("`secret-files.json` holds the bundle's policy and tools, which the gateway writes when its container starts.\n\n");
        } else {
            text.push_str("Copy `secret-files.json` somewhere outside source control and add a member for each of these to the copy. Cloudflare keeps at most 5 KB in one secret, all of them together.\n\n");
            for (name, holds) in supplied {
                text.push_str(&format!("- `{name}`: {holds}\n"));
            }
            text.push('\n');
        }
        text.push_str("```sh\nnpx --no-install wrangler secret put GATEWAY_SECRET_FILES < secret-files.json\n```\n\n");
    }
    text.push_str(&format!(
        "## {step}. Deploy\n\n```sh\nnpm run deploy\n```\n\n## What this deployment does not do\n\n- Every change, a rollback included, is a redeploy. There is no configuration ledger, and `ggctl apply`, `rollback` and `backup` cannot be used with it.\n- The Worker chooses the listener itself, so the deployment's public address is not used, and Cloudflare terminates TLS.\n"
    ));
    if stores {
        text.push_str("- The stores are on the container's own disk, which is lost whenever the container is replaced, the audit history included. PostgreSQL (`spec.state.backend: postgres`) keeps them.\n");
    }
    text
}
