//! The admin API's own description (issue #242, ADR-0008 "Admin API and
//! permissions").
//!
//! `GET /v1{ADMIN_PREFIX}/openapi.json` serves the committed documents under
//! `docs/openapi` as one OpenAPI 3.1 document that needs no other file: the
//! schemas they reference are among its components, and its paths carry the
//! configured `ADMIN_PREFIX`. The admin route ledger's tests hold those
//! documents to the router, so what is served describes this build.
use std::{collections::BTreeMap, sync::OnceLock};

use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use serde_json::{Map, Value};

use super::{
    admin_config::{authorize_read, no_store},
    app_state::{StatusAdminState, OPENAPI_ADMIN_ROUTE},
    auth, config,
    probes::record_request,
};

/// The document the others are added to.
const ADMIN: &str = include_str!("../../docs/openapi/admin.v1alpha1.openapi.json");

/// The other published documents, each with the prefix a component takes when
/// its name is already used.
const DOCUMENTS: [(&str, &str); 2] = [
    (
        "Connections",
        include_str!("../../docs/openapi/admin-connections.v1.openapi.json"),
    ),
    (
        "McpClients",
        include_str!("../../docs/openapi/admin-mcp-client-configs.v1alpha1.openapi.json"),
    ),
];

/// The schema files the documents reference: file name, the name of the
/// file's own schema, and its text.
const SCHEMAS: [(&str, &str, &str); 3] = [
    (
        "connection-admin.v1.schema.json",
        "ConnectionAdmin",
        include_str!("../../docs/schemas/connection-admin.v1.schema.json"),
    ),
    (
        "gateway-capabilities.v1alpha1.schema.json",
        "GatewayCapabilities",
        include_str!("../../docs/schemas/gateway-capabilities.v1alpha1.schema.json"),
    ),
    (
        "mcp-client-configs.v1alpha1.schema.json",
        "McpClientConfigs",
        include_str!("../../docs/schemas/mcp-client-configs.v1alpha1.schema.json"),
    ),
];

const DESCRIPTION: &str = "The admin API of the GreenGateway that serves this document, with its \
configured ADMIN_PREFIX. Every permission is on its operation as x-greengateway-permission. \
Responses the shared request pipeline can give any admin route, such as 429 when a caller is rate \
limited, are not listed per operation. Every answer under this prefix carries Cache-Control: \
no-store.";

/// `GET /v1{ADMIN_PREFIX}/openapi.json`: `admin:config:read`.
pub(super) async fn admin_openapi_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(OPENAPI_ADMIN_ROUTE);
    if let Err(response) = authorize_read(&state, principal) {
        return *response;
    }
    no_store(document(&state.config.admin_prefix)).into_response()
}

/// The one document, with `prefix` as the configured `ADMIN_PREFIX`.
pub(super) fn document(prefix: &str) -> Value {
    static COMBINED: OnceLock<Value> = OnceLock::new();
    let mut document = COMBINED.get_or_init(combined).clone();
    if prefix != config::DEFAULT_ADMIN_PREFIX {
        let default = format!("/v1{}", config::DEFAULT_ADMIN_PREFIX);
        let paths = std::mem::take(object(&mut document["paths"]));
        document["paths"] = paths
            .into_iter()
            .map(|(path, item)| match path.strip_prefix(&default) {
                Some(rest) => (format!("/v1{prefix}{rest}"), item),
                None => (path, item),
            })
            .collect();
    }
    document
}

/// The committed documents and schemas as one document.
fn combined() -> Value {
    let mut target = committed(ADMIN);
    // Each reference to a schema file, and the component that replaces it.
    let mut files = BTreeMap::new();
    for (file, name, text) in SCHEMAS {
        let mut schema = committed(text);
        let mut schemas = std::mem::take(object(&mut schema["$defs"]));
        for key in ["$schema", "$id", "$defs"] {
            object(&mut schema).remove(key);
        }
        schemas.insert(name.to_owned(), schema);
        let renamed = free_names(&target, "schemas", &schemas, name);
        let mut local = BTreeMap::new();
        for (from, to) in &renamed {
            let component = format!("#/components/schemas/{to}");
            local.insert(format!("#/$defs/{from}"), component.clone());
            files.insert(format!("../schemas/{file}#/$defs/{from}"), component);
        }
        let root = format!("#/components/schemas/{}", renamed[name]);
        files.insert(format!("../schemas/{file}"), root);
        add(&mut target, "schemas", schemas, &renamed, &local);
    }
    rewrite(&mut target, &files);
    for (label, text) in DOCUMENTS {
        let mut document = committed(text);
        rewrite(&mut document, &files);
        let mut components = std::mem::take(object(&mut document["components"]));
        // The same credentials under the same names, described once.
        components.remove("securitySchemes");
        let sections: Vec<_> = components
            .into_iter()
            .map(|(section, mut entries)| {
                let entries = std::mem::take(object(&mut entries));
                let renamed = free_names(&target, &section, &entries, label);
                (section, entries, renamed)
            })
            .collect();
        let local: BTreeMap<_, _> = sections
            .iter()
            .flat_map(|(section, _, renamed)| {
                renamed.iter().map(move |(from, to)| {
                    (
                        format!("#/components/{section}/{from}"),
                        format!("#/components/{section}/{to}"),
                    )
                })
            })
            .collect();
        for (section, entries, renamed) in sections {
            add(&mut target, &section, entries, &renamed, &local);
        }
        let mut paths = document["paths"].take();
        rewrite(&mut paths, &local);
        object(&mut target["paths"]).append(object(&mut paths));
        if let (Some(tags), Some(more)) = (
            target["tags"].as_array_mut(),
            document["tags"].as_array_mut(),
        ) {
            tags.append(more);
        }
    }
    target["info"]["description"] = DESCRIPTION.into();
    target
}

/// The name each of `entries` takes in `target`: its own, or `label` before
/// it when `target` already uses that one.
fn free_names(
    target: &Value,
    section: &str,
    entries: &Map<String, Value>,
    label: &str,
) -> BTreeMap<String, String> {
    let used = &target["components"][section];
    entries
        .keys()
        .map(|name| match used.get(name) {
            None => (name.clone(), name.clone()),
            Some(_) => (name.clone(), format!("{label}{name}")),
        })
        .collect()
}

/// Adds `entries` to a component section under their new names.
fn add(
    target: &mut Value,
    section: &str,
    entries: Map<String, Value>,
    renamed: &BTreeMap<String, String>,
    references: &BTreeMap<String, String>,
) {
    let components = object(&mut target["components"][section]);
    for (name, mut entry) in entries {
        rewrite(&mut entry, references);
        components.insert(renamed[&name].clone(), entry);
    }
}

/// Replaces every `$ref` that `references` names.
fn rewrite(value: &mut Value, references: &BTreeMap<String, String>) {
    match value {
        Value::Object(members) => {
            for (key, member) in members {
                match member {
                    Value::String(reference) if key == "$ref" => {
                        if let Some(replacement) = references.get(reference.as_str()) {
                            reference.clone_from(replacement);
                        }
                    }
                    member => rewrite(member, references),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite(item, references);
            }
        }
        _ => {}
    }
}

fn committed(text: &str) -> Value {
    serde_json::from_str(text).expect("a committed document is JSON, as its tests check")
}

fn object(value: &mut Value) -> &mut Map<String, Value> {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value.as_object_mut().expect("just made an object")
}
