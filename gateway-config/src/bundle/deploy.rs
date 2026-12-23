//! What a bundle's deployment asks of the platform that runs it (issue #242
//! PR 16; ADR-0008, "Deployment renderers").
//!
//! `ggctl deploy render` writes platform files from these facts and from the
//! bundle's own files, so it decides nothing about the deployment itself:
//!
//! - [`ProductionBundle::host_needs`] says which host inputs a gateway started
//!   from the bundle needs beside it: the listeners to publish, the listener
//!   mounts, the state directory, the database and its keyrings, and the
//!   secret aliases to declare. Each comes from the settings the reader
//!   already validated, by the rules startup applies.
//! - [`ProductionBundle::flat_environment`] is the deployment as environment
//!   variables, for a platform with nowhere to mount a bundle. A setting that
//!   platform cannot serve, or whose value is a secret reference, is refused
//!   by its document path and never dropped: a deployment that lost a setting
//!   on the way would run with a weaker one.
//!
//! Alias IDs are returned here, unlike everywhere else, because the files
//! they are rendered into have to declare them. No report carries them.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

use super::{
    document,
    settings::{SettingValue, Settings, StandaloneStore, STORES_PATH},
    source::FileName,
    syntax::Node,
    FileRole, ProductionBundle, Profile,
};
use crate::{
    catalog::{self, Cloudflare, CloudflareExclusion, DefaultValue, Sensitivity},
    compiler,
};

/// Settings whose value is an alias ID the host has to declare.
const ALIAS_SETTINGS: &[&str] = &[
    "AUTHORITY_PSEUDONYM_KEY_ALIAS",
    "AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS",
    "POLICY_EVIDENCE_SIGNING_KEY_ALIAS",
];
/// The phases of a graceful stop, which the platform has to wait out.
const STOP_SETTINGS: &[&str] = &[
    "SHUTDOWN_DRAIN_DELAY_MS",
    "SHUTDOWN_TIMEOUT_MS",
    "AUDIT_DRAIN_TIMEOUT_MS",
];
const LOGIN_PATHS: &[&str] = &[
    "/spec/admin_login/client_id",
    "/spec/admin_login/client_secret",
    "/spec/admin_login/redirect_uri",
];

/// One HTTP listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerNeeds {
    pub address: SocketAddr,
    /// A certificate and its key are mounted.
    pub tls: bool,
    /// A client CA bundle is mounted.
    pub client_ca: bool,
    /// A client certificate revocation list is mounted.
    pub client_crl: bool,
    /// A connection without a client certificate is refused.
    pub client_certificate_required: bool,
}

/// What the host supplies beside a mounted bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostNeeds {
    pub public: ListenerNeeds,
    pub admin: Option<ListenerNeeds>,
    pub grpc: Option<SocketAddr>,
    /// The deployment enables standalone stores, kept in `GATEWAY_STATE_DIR`.
    pub state_directory: bool,
    /// PostgreSQL owns the deployment's state.
    pub cluster: bool,
    /// Cluster mode with an admin login, which needs `ADMIN_LOGIN_KEYRING`.
    pub login_keyring: bool,
    /// Every alias the deployment names, sorted, once each.
    pub secret_aliases: Vec<String>,
    /// The longest a graceful stop takes.
    pub stop_milliseconds: u64,
}

/// The deployment as environment variables.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FlatEnvironment {
    pub variables: BTreeMap<&'static str, String>,
    /// The stores the deployment enables, by the variable that places each.
    pub stores: Vec<&'static str>,
}

impl ProductionBundle {
    /// `None` only when the bundle's own validated document cannot be read
    /// again, which no bundle the reader returned does.
    pub fn host_needs(&self) -> Option<HostNeeds> {
        let read = self.deployment_settings()?;
        let settings = &read.settings;
        let cluster = settings.selects_postgres();
        let login = settings.text(compiler::ADMIN_LOGIN_PROVIDER).is_some();
        let mut aliases: BTreeSet<String> = settings.secret_aliases();
        for name in ALIAS_SETTINGS {
            aliases.extend(settings.text(name));
        }
        let mut stop_milliseconds = 0u64;
        for name in STOP_SETTINGS {
            stop_milliseconds = stop_milliseconds.checked_add(settings.number(name)?)?;
        }
        Some(HostNeeds {
            public: settings.listener(
                read.listen_address()?,
                "/spec/listeners/public",
                compiler::CLIENT_CERT_MODE,
            ),
            admin: match settings.text(compiler::ADMIN_LISTEN_ADDR) {
                Some(address) => Some(settings.listener(
                    address.parse().ok()?,
                    "/spec/listeners/admin",
                    compiler::ADMIN_CLIENT_CERT_MODE,
                )),
                None => None,
            },
            grpc: match settings.text("GRPC_LISTEN_ADDR") {
                Some(address) => Some(address.parse().ok()?),
                None => None,
            },
            state_directory: !read.stores.is_empty(),
            cluster,
            login_keyring: cluster && login,
            secret_aliases: aliases.into_iter().collect(),
            stop_milliseconds,
        })
    }

    /// The deployment for the Cloudflare Worker, which forwards flat
    /// variables and mounts nothing. Refused with the document path of every
    /// setting it cannot carry.
    pub fn flat_environment(&self) -> Result<FlatEnvironment, Vec<&'static str>> {
        let Some(read) = self.deployment_settings() else {
            return Err(vec!["/spec"]);
        };
        let settings = &read.settings;
        let mut flat = FlatEnvironment::default();
        let mut refused = BTreeSet::new();
        for setting in &settings.values {
            let field = setting.field;
            let path = field.document_path().unwrap_or("/spec");
            match field.cloudflare {
                // The Worker reaches the container on the address it sets.
                Cloudflare::Excluded(CloudflareExclusion::ContainerListener) => continue,
                Cloudflare::Excluded(_) => {
                    refused.insert(path);
                    continue;
                }
                Cloudflare::Forwarded => {}
            }
            match setting.value.flat() {
                Some(value) => {
                    flat.variables.insert(field.environment, value);
                }
                None => {
                    refused.insert(path);
                }
            }
        }
        for own in &settings.own {
            match (own.member.path, &own.value) {
                (STORES_PATH, _) => {}
                (_, SettingValue::Word("off")) => {}
                // An acknowledged compatibility behavior is a statement about
                // the bundle, which environment mode does not ask for.
                (path, SettingValue::Words(_)) if !LOGIN_PATHS.contains(&path) => {}
                // The login client needs its secret inside `AUTH_PROVIDERS`,
                // and the edge ends every client's TLS connection.
                (path, _) => {
                    refused.insert(path);
                }
            }
        }
        flat.stores = read
            .stores
            .iter()
            .filter_map(StandaloneStore::environment)
            .collect();
        if refused.is_empty() {
            Ok(flat)
        } else {
            Err(refused.into_iter().collect())
        }
    }

    fn deployment_settings(&self) -> Option<Read> {
        let source = self
            .files
            .iter()
            .find(|source| source.role == FileRole::Deployment)?;
        let mut diagnostics = Vec::new();
        let node = super::parse_document(&source.bytes, &source.name, &mut diagnostics)?;
        let deployment = document::deployment(&node, &source.name, &mut diagnostics)?;
        let stores = stores(&deployment.settings, &node, &source.name)?;
        Some(Read {
            profile: deployment.profile,
            settings: deployment.settings,
            stores,
        })
    }
}

fn stores(settings: &Settings, node: &Node, file: &FileName) -> Option<Vec<StandaloneStore>> {
    settings.standalone_stores(node, file).ok()
}

/// The deployment document's settings, read again from the bundle's bytes.
struct Read {
    profile: Profile,
    settings: Settings,
    stores: Vec<StandaloneStore>,
}

impl Read {
    fn listen_address(&self) -> Option<SocketAddr> {
        match (
            self.settings.text(compiler::LISTEN_ADDR),
            self.profile == Profile::Development,
        ) {
            (Some(address), _) => address.parse().ok(),
            (None, true) => compiler::listeners::DEVELOPMENT_LISTEN_ADDR.parse().ok(),
            (None, false) => default_text(compiler::LISTEN_ADDR)?.parse().ok(),
        }
    }
}

fn default_text(name: &str) -> Option<&'static str> {
    match catalog::field(name)?.default {
        DefaultValue::Literal(value) => Some(value),
        _ => None,
    }
}

impl Settings {
    fn value(&self, name: &str) -> Option<&SettingValue> {
        self.values
            .iter()
            .find(|setting| setting.field.environment == name)
            .map(|setting| &setting.value)
    }

    /// The public text of a setting the document gives.
    fn text(&self, name: &str) -> Option<String> {
        let setting = self
            .values
            .iter()
            .find(|setting| setting.field.environment == name)?;
        (setting.field.sensitivity == Sensitivity::Public)
            .then(|| setting.value.flat())
            .flatten()
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.value(name) {
            Some(SettingValue::Integer(value)) => Some(*value),
            Some(_) => None,
            None => default_text(name)?.parse().ok(),
        }
    }

    fn requires(&self, path: &str) -> bool {
        self.own_value(path) == Some(&SettingValue::Word("required"))
    }

    fn listener(&self, address: SocketAddr, section: &str, mode: &str) -> ListenerNeeds {
        let mode = self.text(mode);
        ListenerNeeds {
            address,
            tls: self.requires(&format!("{section}/tls")),
            client_ca: matches!(mode.as_deref(), Some("optional" | "required")),
            client_crl: self.requires(&format!("{section}/client_certificate_crl")),
            client_certificate_required: mode.as_deref() == Some("required"),
        }
    }

    fn secret_aliases(&self) -> BTreeSet<String> {
        let own = self.own.iter().map(|own| &own.value);
        let values = self.values.iter().map(|setting| &setting.value);
        own.chain(values)
            .flat_map(|value| match value {
                SettingValue::Secret(reference) => vec![reference.alias_id().to_owned()],
                SettingValue::Structured(structured) => structured
                    .secrets
                    .iter()
                    .map(|secret| secret.reference.alias_id().to_owned())
                    .collect(),
                _ => Vec::new(),
            })
            .collect()
    }
}

impl SettingValue {
    /// The value's environment form, or `None` when it holds a reference.
    fn flat(&self) -> Option<String> {
        match self {
            Self::Structured(structured) => structured
                .secrets
                .is_empty()
                .then(|| structured.environment.to_string()),
            _ => self.public_input(),
        }
    }
}

#[cfg(test)]
mod tests;
