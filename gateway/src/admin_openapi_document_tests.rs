//! The document `GET /v1{ADMIN_PREFIX}/openapi.json` serves: complete,
//! resolvable without another file, and under the configured prefix.
use super::*;
use crate::admin_openapi_document::document;
use std::collections::BTreeSet;

fn references<'a>(value: &'a Value, found: &mut BTreeSet<&'a str>) {
    match value {
        Value::Object(members) => {
            for (key, member) in members {
                match member {
                    Value::String(reference) if key == "$ref" => {
                        found.insert(reference);
                    }
                    member => references(member, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| references(item, found)),
        _ => {}
    }
}

#[test]
fn the_served_document_describes_every_admin_route_and_needs_no_other_file() {
    let served = document(config::DEFAULT_ADMIN_PREFIX);
    let paths: BTreeSet<_> = served["paths"].as_object().expect("paths").keys().collect();
    let published: Vec<Value> = [
        "admin.v1alpha1.openapi.json",
        "admin-connections.v1.openapi.json",
        "admin-mcp-client-configs.v1alpha1.openapi.json",
    ]
    .map(super::admin_openapi_tests::openapi_document)
    .into();
    // The route ledger's tests hold the published paths to the router.
    let expected: BTreeSet<_> = published
        .iter()
        .flat_map(|document| document["paths"].as_object().expect("paths").keys())
        .collect();
    assert_eq!(paths, expected);

    let mut found = BTreeSet::new();
    references(&served, &mut found);
    for reference in found {
        let pointer = reference
            .strip_prefix('#')
            .unwrap_or_else(|| panic!("{reference} is outside the document"));
        assert!(served.pointer(pointer).is_some(), "{reference} is missing");
    }
    // Nothing a schema or a response was called was dropped for a clash.
    for document in &published {
        for (section, entries) in document["components"].as_object().expect("components") {
            for name in entries.as_object().expect("a section").keys() {
                assert!(
                    served["components"][section].get(name).is_some(),
                    "{section}/{name}"
                );
            }
        }
    }
    let conflict = "#/components/schemas/ConnectionsAdminError";
    assert!(served.pointer(&conflict[1..]).is_some());
    assert!(
        served["paths"]["/v1/admin/connections"]["post"]["responses"]["201"].is_object(),
        "a Connections operation keeps its answers"
    );
}

#[tokio::test]
async fn the_route_needs_the_configuration_read_permission_and_uses_the_prefix() {
    let policy = TempPolicyFile::new(
        &json!({
            "schema_version": "0.1.0",
            "id": "openapi-policy",
            "default_action": "allow",
            "roles": {
                "reader": {"permissions": [ADMIN_CONFIG_READ_PERMISSION]},
                "other": {"permissions": [ADMIN_MCP_CLIENTS_READ_PERMISSION]}
            },
            "routes": []
        })
        .to_string(),
    );
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    config.policy_file = Some(policy.path.to_string_lossy().into_owned());
    config.admin_prefix = "/operations".to_owned();
    let route = "/v1/operations/openapi.json";
    config.rbac_exempt_paths.push(route.to_owned());
    let router = status_router(config, Instant::now());
    let get = |roles: Option<&[&str]>| {
        router
            .clone()
            .oneshot(audit_query_request(route, roles.map(test_principal)))
    };
    for (roles, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(&["other"][..]), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(get(roles).await.expect("a response").status(), status);
    }
    let response = get(Some(&["reader"])).await.expect("a response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = serde_json::from_str(&body_string(response).await).expect("JSON");
    assert_eq!(body, document("/operations"));
    assert!(body["paths"].get(route).is_some());
    assert!(body["paths"]
        .as_object()
        .expect("paths")
        .keys()
        .all(|path| path.starts_with("/v1/operations/")));
}
