//! A gateway's configuration as a new bundle (issue #242 PR 14; ADR-0008,
//! "Export, backup, and restore").
//!
//! An export holds references and never what they refer to:
//!
//! - a gateway serving a bundle or a ledger revision exports that bundle's
//!   documents in one normal form ([`from_bundle`]);
//! - a gateway configured by its environment exports the deployment document
//!   that environment amounts to ([`HostInputs::environment`], then
//!   [`from_environment`]). A value a document only accepts as a secret
//!   reference has no alias yet, and one it cannot hold has no form, so each
//!   becomes an `{ unresolved: <reason> }` placeholder. The reader refuses
//!   every placeholder, so an export that lost something is never deployable
//!   until an operator completes it.
//!
//! In either, a URL with user information, a query or a fragment is a
//! placeholder too, because each can be a credential.
//!
//! Host inputs (certificate files, key files, the state directory) stay with
//! the host in every mode: an export names those that were set and nothing
//! more. No path, locator or secret value is ever kept, not even in
//! [`HostInputs`], which a gateway holds from its start.

use std::{env::VarError, fmt};

use serde_json::{json, Map, Value};

use super::{
    document::{Profile, POLICY_SCHEMA_VERSIONS, TOOLS_SCHEMA_VERSIONS},
    init,
    settings::{
        self,
        structured::{Document, Kind},
        STANDALONE_STORES, STORES_PATH,
    },
    source::{FileName, MANIFEST_FILE_NAME},
    syntax::{is_forbidden_character, DOCUMENT_LIMITS},
    value::{UnresolvedReason, UNRESOLVED_MEMBER},
    BundledResource, FileRole, ProductionBundle, SourceFile,
};
use crate::{
    catalog::{self, Blank, BundleMapping, Field, FieldType, Sensitivity, FIELDS},
    compiler,
    documents::{API_VERSION_V1ALPHA1, BUNDLE_KIND, DEPLOYMENT_KIND},
};

/// The settings that describe one JWT provider without `AUTH_PROVIDERS`, with
/// the provider member each is.
const SINGLE_PROVIDER: &[(&str, &str)] = &[
    ("JWT_JWKS_URL", "jwks_url"),
    ("JWT_ISSUER", "issuer"),
    ("JWT_AUDIENCE", "audience"),
    ("JWT_JWKS_TIMEOUT_MS", "jwks_timeout_ms"),
    ("JWT_JWKS_MAX_KEY_AGE_SECS", "jwks_max_key_age_secs"),
    ("JWT_REQUIRE_JTI", "require_jti"),
    ("ROLES_CLAIM", "roles_claim"),
];
/// The name the compiler gives that provider.
const SINGLE_PROVIDER_NAME: &str = "legacy";
/// Resource variables the export carries as a file of the bundle.
const RESOURCE_FILES: &[&str] = &["POLICY_FILE", "TOOLS_FILE"];
/// A listener's TLS and revocation-list intent, and the host input that says
/// it in environment mode.
const LISTENER_INTENTS: &[(&str, &str)] = &[
    ("TLS_CERT_FILE", "/spec/listeners/public/tls"),
    (
        "CLIENT_CERT_CRL_FILE",
        "/spec/listeners/public/client_certificate_crl",
    ),
    ("ADMIN_TLS_CERT_FILE", "/spec/listeners/admin/tls"),
    (
        "ADMIN_CLIENT_CERT_CRL_FILE",
        "/spec/listeners/admin/client_certificate_crl",
    ),
];
const PROVIDERS_PATH: &str = "/spec/authentication/providers";
const STATE_BACKEND_PATH: &str = "/spec/state/backend";

/// Document members a template leaves for each environment to fill in, beside
/// the catalog's ([`Field::environment_specific`]): the client an identity
/// provider registered, and what names a provider or an upstream host.
const TEMPLATE_OWN_PATHS: &[&str] = &[
    "/spec/admin_login/client_id",
    "/spec/admin_login/redirect_uri",
];
const TEMPLATE_PROVIDER_MEMBERS: &[&str] = &[
    "jwks_url",
    "issuer",
    "audience",
    "resource",
    "introspection_url",
];
const TEMPLATE_ROUTE_MEMBERS: &[&str] = &["host"];

/// What a gateway was started with that its export has to tell: names of host
/// inputs and, in environment mode, the deployment document. Holds no secret
/// value and no host path.
#[derive(Clone, Default, PartialEq)]
pub struct HostInputs {
    bootstrap: Vec<&'static str>,
    omitted: Vec<&'static str>,
    deployment: Option<Value>,
}

/// Counts only.
impl fmt::Debug for HostInputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostInputs")
            .field("bootstrap", &self.bootstrap.len())
            .field("omitted", &self.omitted.len())
            .field("deployment", &self.deployment.is_some())
            .finish()
    }
}

impl HostInputs {
    /// The host inputs beside a mounted bundle or a ledger.
    pub fn beside_bundle(mut get_var: impl FnMut(&str) -> Result<String, VarError>) -> Self {
        Self {
            bootstrap: bootstrap(&mut get_var),
            ..Self::default()
        }
    }

    /// The host inputs of a gateway its environment configures, and the
    /// deployment document that environment is. The caller has compiled the
    /// same environment, so every value is one the compiler accepts.
    pub fn environment(mut get_var: impl FnMut(&str) -> Result<String, VarError>) -> Self {
        let bootstrap = bootstrap(&mut get_var);
        let mut read = |name: &str| set_value(&mut get_var, name);
        let mut omitted = Vec::new();
        let mut document = json!({
            "apiVersion": API_VERSION_V1ALPHA1,
            "kind": DEPLOYMENT_KIND,
            "spec": { "profile": Profile::Migration.as_str() },
        });
        for field in FIELDS {
            let Some(value) = read(field.environment) else {
                continue;
            };
            match field.bundle {
                BundleMapping::Deployment { path: Some(path) } => {
                    set(&mut document, path, setting(field, &value));
                }
                BundleMapping::Bootstrap(_) => {}
                BundleMapping::Resource
                    if RESOURCE_FILES.contains(&field.environment)
                        || STANDALONE_STORES
                            .iter()
                            .any(|store| store.environment() == Some(field.environment)) => {}
                BundleMapping::NotRepresentable
                    if SINGLE_PROVIDER
                        .iter()
                        .any(|(name, _)| *name == field.environment) => {}
                BundleMapping::Deployment { path: None }
                | BundleMapping::Resource
                | BundleMapping::NotRepresentable
                | BundleMapping::Unplaced => omitted.push(field.environment),
            }
        }
        if document.pointer(PROVIDERS_PATH).is_none() {
            if let Some(provider) = single_provider(&mut read) {
                set(&mut document, PROVIDERS_PATH, json!([provider]));
            }
        } else {
            admin_login_client(&mut document, &mut read);
        }
        for (name, path) in LISTENER_INTENTS {
            if read(name).is_some() {
                set(&mut document, path, json!("required"));
            }
        }
        let stores: Vec<&str> = STANDALONE_STORES
            .iter()
            .filter(|store| store.environment().is_some_and(|name| read(name).is_some()))
            .map(|store| store.name)
            .collect();
        if !stores.is_empty() {
            set(&mut document, STORES_PATH, json!(stores));
        }
        withhold_url_credentials(&mut document);
        Self {
            bootstrap,
            omitted,
            deployment: Some(document),
        }
    }
}

/// The policy and tools documents to export, as JSON text; `None` where the
/// gateway has none, or its server owns them.
#[derive(Clone, Default)]
pub struct Resources {
    pub policy: Option<Vec<u8>>,
    pub tools: Option<Vec<u8>>,
}

/// One placeholder: where it is in the deployment document, and why.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnresolvedValue {
    /// An RFC 6901 pointer of schema member names and array indices.
    pub pointer: String,
    pub reason: UnresolvedReason,
}

/// A new bundle, and what it leaves out.
#[derive(Clone, Debug)]
pub struct Export {
    /// The manifest first, then each file in the order it references them.
    pub files: Vec<SourceFile>,
    pub unresolved: Vec<UnresolvedValue>,
    /// The host inputs that were set, by variable name.
    pub bootstrap: Vec<&'static str>,
    /// Settings with no place in a bundle that were set, by variable name.
    pub omitted: Vec<&'static str>,
}

/// The exported bundle of a gateway its environment configures. `None` when
/// `inputs` holds no deployment document or a resource is not a document this
/// build can pin.
pub fn from_environment(
    inputs: &HostInputs,
    resources: Resources,
    template: bool,
) -> Option<Export> {
    let document = inputs.deployment.clone()?;
    let server = document.pointer(STATE_BACKEND_PATH) == Some(&json!("postgres"));
    let resource = |bytes: Option<Vec<u8>>, versions| match bytes {
        _ if server => Some(Some(ResourceContent::Server)),
        None => Some(None),
        Some(bytes) => Some(Some(ResourceContent::of(bytes, versions)?)),
    };
    let policy = resource(resources.policy, POLICY_SCHEMA_VERSIONS)?;
    let tools = resource(resources.tools, TOOLS_SCHEMA_VERSIONS)?;
    Some(export(
        init::DEFAULT_NAME,
        document,
        Declared {
            policy,
            tools,
            connections_from_server: true,
        },
        inputs,
        template,
    ))
}

/// `bundle` in the one form every export has: the deployment document in
/// canonical member order without comments, and the policy and tools
/// documents byte for byte.
pub fn from_bundle(
    bundle: &ProductionBundle,
    inputs: &HostInputs,
    template: bool,
) -> Option<Export> {
    let mut document = serde_json::from_slice(&bundle.deployment.canonical_json).ok()?;
    withhold_url_credentials(&mut document);
    let policy = exported(bundle, bundle.policy.as_ref(), FileRole::Policy)?;
    let tools = exported(bundle, bundle.tools.as_ref(), FileRole::Tools)?;
    Some(export(
        &bundle.name,
        document,
        Declared {
            policy,
            tools,
            connections_from_server: bundle.connections_from_server,
        },
        inputs,
        template,
    ))
}

fn exported<T>(
    bundle: &ProductionBundle,
    resource: Option<&BundledResource<T>>,
    role: FileRole,
) -> Option<Option<ResourceContent>> {
    Some(match resource {
        None => None,
        Some(BundledResource::Server) => Some(ResourceContent::Server),
        Some(BundledResource::Bundle { schema_version, .. }) => {
            let source = bundle.files.iter().find(|file| file.role == role)?;
            Some(ResourceContent::Bundle {
                schema_version,
                bytes: source.bytes.clone(),
            })
        }
    })
}

/// The resources an exported manifest declares. One it leaves out stays out.
struct Declared {
    policy: Option<ResourceContent>,
    tools: Option<ResourceContent>,
    connections_from_server: bool,
}

enum ResourceContent {
    Server,
    Bundle {
        schema_version: &'static str,
        bytes: Vec<u8>,
    },
}

impl ResourceContent {
    fn of(bytes: Vec<u8>, versions: &[&'static str]) -> Option<Self> {
        let document: Value = serde_json::from_slice(&bytes).ok()?;
        let version = document.get("schema_version")?.as_str()?;
        let schema_version = versions.iter().copied().find(|known| *known == version)?;
        Some(Self::Bundle {
            schema_version,
            bytes,
        })
    }
}

fn export(
    name: &str,
    mut document: Value,
    resources: Declared,
    inputs: &HostInputs,
    template: bool,
) -> Export {
    if template {
        make_template(&mut document);
    }
    let mut unresolved = Vec::new();
    find_unresolved(&document, &mut String::new(), &mut unresolved);

    let mut deployment = String::from("# Exported by GreenGateway.\n");
    if !unresolved.is_empty() {
        deployment.push_str(
            "# Replace every unresolved value before use: the bundle is refused until then.\n",
        );
    }
    yaml(&document, 0, &mut deployment);
    let mut files = vec![SourceFile {
        role: FileRole::Deployment,
        name: FileName::fixed(init::DEPLOYMENT_FILE),
        bytes: deployment.into_bytes(),
    }];
    let mut declared = Map::new();
    if resources.connections_from_server {
        declared.insert("connections".to_owned(), json!({ "source": "server" }));
    }
    for (member, role, file, content) in [
        (
            "policy",
            FileRole::Policy,
            init::POLICY_FILE,
            resources.policy,
        ),
        ("tools", FileRole::Tools, init::TOOLS_FILE, resources.tools),
    ] {
        let entry = match content {
            None => continue,
            Some(ResourceContent::Server) => json!({ "source": "server" }),
            Some(ResourceContent::Bundle {
                schema_version,
                bytes,
            }) => {
                let entry = json!({
                    "source": "bundle",
                    "path": file,
                    "schema_version": schema_version,
                    "sha256": super::sha256_pin(&bytes),
                });
                files.push(SourceFile {
                    role,
                    name: FileName::fixed(file),
                    bytes,
                });
                entry
            }
        };
        declared.insert(member.to_owned(), entry);
    }
    let mut manifest = String::from(
        "# Exported by GreenGateway. Each sha256 pins the exact bytes of its file: after a\n\
         # change, run ggctl pin.\n",
    );
    let pinned = files.first().map(|file| super::sha256_pin(&file.bytes));
    yaml(
        &json!({
            "apiVersion": API_VERSION_V1ALPHA1,
            "kind": BUNDLE_KIND,
            "metadata": { "name": name },
            "spec": {
                "deployment": { "path": init::DEPLOYMENT_FILE, "sha256": pinned },
                "resources": declared,
            },
        }),
        0,
        &mut manifest,
    );
    files.insert(
        0,
        SourceFile {
            role: FileRole::Manifest,
            name: FileName::fixed(MANIFEST_FILE_NAME),
            bytes: manifest.into_bytes(),
        },
    );
    Export {
        files,
        unresolved,
        bootstrap: inputs.bootstrap.clone(),
        omitted: inputs.omitted.clone(),
    }
}

/// The bootstrap inputs that are set, the source selectors first.
fn bootstrap(get_var: &mut impl FnMut(&str) -> Result<String, VarError>) -> Vec<&'static str> {
    compiler::source::SELECTORS
        .into_iter()
        .chain(
            FIELDS
                .iter()
                .filter(|field| matches!(field.bundle, BundleMapping::Bootstrap(_)))
                .map(|field| field.environment),
        )
        .filter(|name| set_value(get_var, name).is_some())
        .collect()
}

/// A variable's value when it is set to more than its default. A blank value
/// is unset, except for a list that it empties.
fn set_value(
    get_var: &mut impl FnMut(&str) -> Result<String, VarError>,
    name: &str,
) -> Option<String> {
    let value = get_var(name).ok()?;
    let empties = || catalog::field(name).is_some_and(|field| field.blank == Blank::ClearsDefault);
    (!value.trim().is_empty() || empties()).then_some(value)
}

fn placeholder(reason: UnresolvedReason) -> Value {
    json!({ UNRESOLVED_MEMBER: reason.as_str() })
}

/// A setting in its document form, held to the reader's own check: a value the
/// reader would refuse is a placeholder instead.
fn setting(field: &'static Field, value: &str) -> Value {
    if let Some(document) = Document::of(field) {
        return match serde_json::from_str::<Value>(value) {
            Ok(value) => structured(Kind::ObjectList(document.entry()), &value),
            Err(_) => placeholder(UnresolvedReason::NotRepresentable),
        };
    }
    if field.sensitivity != Sensitivity::Public {
        return placeholder(UnresolvedReason::LegacyInlineSecret);
    }
    let trimmed = value.trim();
    let candidate = match field.field_type {
        FieldType::Boolean => trimmed.parse::<bool>().ok().map(Value::from),
        FieldType::Integer(_) => trimmed.parse::<u64>().ok().map(Value::from),
        // The shortest text that reads back as the same number.
        FieldType::Decimal(_) => trimmed
            .parse::<f64>()
            .ok()
            .map(|value| Value::from(value.to_string())),
        FieldType::List => Some(Value::from(
            trimmed
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .collect::<Vec<_>>(),
        )),
        FieldType::Choice(_) | FieldType::SocketAddress | FieldType::Url | FieldType::Text => {
            Some(Value::from(trimmed))
        }
        FieldType::Path | FieldType::PathList | FieldType::Json => None,
    };
    candidate
        .filter(|candidate| {
            super::json::parse(&candidate.to_string(), DOCUMENT_LIMITS)
                .is_ok_and(|node| settings::check(field, &node).is_ok())
        })
        .unwrap_or_else(|| placeholder(UnresolvedReason::NotRepresentable))
}

/// The document form of an environment-form value of `kind`.
fn structured(kind: Kind, value: &Value) -> Value {
    let converted = match (kind, value) {
        (Kind::Secret, _) => return placeholder(UnresolvedReason::LegacyInlineSecret),
        // A static header can be a credential, and nothing says which is.
        (Kind::Headers, Value::Object(entries)) => {
            return if entries.is_empty() {
                json!({})
            } else {
                placeholder(UnresolvedReason::LegacyInlineSecret)
            }
        }
        (Kind::Boolean, Value::Bool(_)) => Some(value.clone()),
        (Kind::Integer(maximum), Value::Number(number)) => number
            .as_u64()
            .filter(|number| *number <= settings::document_maximum(maximum))
            .map(Value::from),
        (Kind::Text, Value::String(text)) => {
            (settings::is_trimmed(text) && is_plain(text)).then(|| value.clone())
        }
        (Kind::Exact, Value::String(text)) => {
            (!text.is_empty() && is_plain(text)).then(|| value.clone())
        }
        (Kind::Word(words), Value::String(text)) => {
            words.contains(&text.as_str()).then(|| value.clone())
        }
        (Kind::TextList, Value::Array(items)) => Some(list(Kind::Text, items)),
        (Kind::IntegerList(maximum), Value::Array(items)) => {
            Some(list(Kind::Integer(maximum), items))
        }
        (Kind::ObjectList(form), Value::Array(items)) => Some(list(Kind::Object(form), items)),
        (Kind::Object(form), Value::Object(members)) => {
            let members: Map<String, Value> = form
                .members
                .iter()
                .filter(|member| member.kind != Kind::AdminLogin)
                .filter_map(|member| {
                    // `null` is how the environment spells an absent member.
                    let value = members.get(member.name).filter(|value| !value.is_null())?;
                    Some((member.name.to_owned(), structured(member.kind, value)))
                })
                .collect();
            Some(Value::Object(members))
        }
        // A host path, and any value of another type than its member's.
        _ => None,
    };
    converted.unwrap_or_else(|| placeholder(UnresolvedReason::NotRepresentable))
}

fn list(kind: Kind, items: &[Value]) -> Value {
    Value::Array(items.iter().map(|item| structured(kind, item)).collect())
}

/// Replaces every URL in `document` that can hold a credential.
///
/// The compiler accepts user information and a query in some URLs it does not
/// call secret, such as an identity provider's key set and introspection
/// endpoints, and nothing says whether either is a password or an API key. So
/// the rule is held over every text of the document, whatever its member.
fn withhold_url_credentials(document: &mut Value) {
    match document {
        Value::String(text) if may_carry_credential(text) => {
            *document = placeholder(UnresolvedReason::LegacyInlineSecret);
        }
        Value::Array(items) => items.iter_mut().for_each(withhold_url_credentials),
        Value::Object(members) => members.values_mut().for_each(withhold_url_credentials),
        _ => {}
    }
}

/// A URL with user information, a query or a fragment.
fn may_carry_credential(text: &str) -> bool {
    url::Url::parse(text.trim()).is_ok_and(|url| {
        !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
    })
}

/// No character a bundle document refuses.
fn is_plain(text: &str) -> bool {
    !text.chars().any(is_forbidden_character)
}

/// The provider the single-provider settings describe, as the compiler builds
/// it: none without a JWKS URL.
fn single_provider(read: &mut impl FnMut(&str) -> Option<String>) -> Option<Value> {
    read("JWT_JWKS_URL")?;
    let mut provider = Map::new();
    provider.insert("name".to_owned(), json!(SINGLE_PROVIDER_NAME));
    provider.insert("type".to_owned(), json!("jwt"));
    for (name, member) in SINGLE_PROVIDER {
        if let (Some(field), Some(value)) = (catalog::field(name), read(name)) {
            provider.insert((*member).to_owned(), setting(field, &value));
        }
    }
    Some(Value::Object(provider))
}

/// The admin login provider's client, which a document keeps under
/// `spec.admin_login`. No other provider's client members are read.
fn admin_login_client(document: &mut Value, read: &mut impl FnMut(&str) -> Option<String>) {
    let provider = (|| {
        let login = read(compiler::ADMIN_LOGIN_PROVIDER)?;
        let providers: Vec<Value> = serde_json::from_str(&read(compiler::AUTH_PROVIDERS)?).ok()?;
        providers
            .into_iter()
            .find(|provider| provider["name"].as_str() == Some(login.trim()))
    })();
    let Some(provider) = provider else {
        return;
    };
    for (member, kind) in [
        ("client_id", Kind::Text),
        ("client_secret", Kind::Secret),
        ("redirect_uri", Kind::Text),
    ] {
        if let Some(value) = provider.get(member).filter(|value| !value.is_null()) {
            let path = format!("/spec/admin_login/{member}");
            set(document, &path, structured(kind, value));
        }
    }
}

/// Puts `value` at `path`, making the sections above it.
fn set(document: &mut Value, path: &str, value: Value) {
    let mut slot = document;
    for segment in path.split('/').skip(1) {
        if !slot.is_object() {
            *slot = json!({});
        }
        slot = &mut slot[segment];
    }
    *slot = value;
}

/// Replaces every environment-specific value the document gives. A secret
/// reference stays: an alias is resolved by each environment's own host.
fn make_template(document: &mut Value) {
    let template = || placeholder(UnresolvedReason::TemplateValue);
    let paths = FIELDS
        .iter()
        .filter(|field| field.environment_specific())
        .filter_map(Field::document_path)
        .chain(TEMPLATE_OWN_PATHS.iter().copied());
    for path in paths {
        if let Some(value) = document.pointer_mut(path) {
            *value = template();
        }
    }
    for (path, members) in [
        (PROVIDERS_PATH, TEMPLATE_PROVIDER_MEMBERS),
        ("/spec/upstream/routes", TEMPLATE_ROUTE_MEMBERS),
    ] {
        let entries = document.pointer_mut(path).and_then(Value::as_array_mut);
        for entry in entries.into_iter().flatten() {
            for member in members {
                if let Some(value) = entry.get_mut(*member) {
                    *value = template();
                }
            }
        }
    }
}

fn find_unresolved(value: &Value, pointer: &mut String, found: &mut Vec<UnresolvedValue>) {
    let start = pointer.len();
    match value {
        Value::Object(members) => {
            let reason = members
                .get(UNRESOLVED_MEMBER)
                .and_then(Value::as_str)
                .and_then(UnresolvedReason::parse);
            if let Some(reason) = reason {
                found.push(UnresolvedValue {
                    pointer: pointer.clone(),
                    reason,
                });
                return;
            }
            for (name, value) in members {
                pointer.push('/');
                pointer.push_str(name);
                find_unresolved(value, pointer, found);
                pointer.truncate(start);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                pointer.push_str(&format!("/{index}"));
                find_unresolved(item, pointer, found);
                pointer.truncate(start);
            }
        }
        _ => {}
    }
}

/// Writes `value` in the bundle's YAML subset, as a block at `indent`: member
/// names are schema words, every string is double-quoted with JSON escapes,
/// and an empty collection is written in flow form.
fn yaml(value: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    let nested = |value: &Value| match value {
        Value::Object(members) => !members.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => false,
    };
    match value {
        Value::Object(members) => {
            for (name, value) in members {
                out.push_str(&format!("{pad}{name}:"));
                if nested(value) {
                    out.push('\n');
                    yaml(value, indent + 2, out);
                } else {
                    out.push_str(&format!(" {value}\n"));
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if nested(item) {
                    // The item's first line follows the dash.
                    let mut block = String::new();
                    yaml(item, indent + 2, &mut block);
                    out.push_str(&format!("{pad}- {}", &block[indent + 2..]));
                } else {
                    out.push_str(&format!("{pad}- {item}\n"));
                }
            }
        }
        scalar => out.push_str(&format!("{pad}{scalar}\n")),
    }
}

#[cfg(test)]
mod tests;
