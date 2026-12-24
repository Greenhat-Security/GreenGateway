//! The admin API of a gateway serving a mounted configuration bundle (issue
//! #242; ADR-0008, "Resource ownership"): the bundle's policy decides, its
//! documents are readable, and no route can change them.
use super::*;
use gateway_config::revisions::ADMIN_CONFIG_WRITE;
use gateway_config::{
    bundle::{
        read_bundle_files, sha256_pin, FileName, ProductionBundle, ProductionValidators,
        ReadOptions,
    },
    capabilities::{self, GatewayCapabilities, SourceMode},
    ledger::{LedgerActor, RevisionLedger},
    state_dir::StateDirectory,
};
use std::collections::BTreeMap;

const DEPLOYMENT: &str =
    "apiVersion: greengateway.dev/v1alpha1\nkind: GatewayDeployment\nspec:\n  profile: production\n";
const TOOLS: &str = r#"{"schema_version": "0.1.0", "tools": []}"#;

/// Denies by default, so a request that reaches a handler shows the bundled
/// policy is the one enforced.
pub(super) fn policy() -> String {
    json!({
        "schema_version": "0.1.0",
        "id": "bundled-policy",
        "default_action": "deny",
        "roles": {
            "owner": {"permissions": [
                ADMIN_CONFIG_READ_PERMISSION,
                ADMIN_CONFIG_VALIDATE_PERMISSION,
                ADMIN_CONFIG_EXPORT_PERMISSION,
                ADMIN_DIAGNOSTICS_RUN_PERMISSION,
                ADMIN_CONFIG_WRITE,
                ADMIN_STATUS_READ_PERMISSION,
                ADMIN_POLICY_READ_PERMISSION,
                ADMIN_POLICY_WRITE_PERMISSION,
                ADMIN_POLICY_APPROVE_PERMISSION,
                ADMIN_SUGGESTIONS_READ_PERMISSION,
                ADMIN_SUGGESTIONS_WRITE_PERMISSION,
                ADMIN_TOOLS_READ_PERMISSION,
                ADMIN_TOOLS_WRITE_PERMISSION
            ]},
            "stager": {"permissions": [
                ADMIN_CONFIG_READ_PERMISSION,
                ADMIN_CONFIG_VALIDATE_PERMISSION,
                ADMIN_CONFIG_WRITE,
                ADMIN_STATUS_READ_PERMISSION
            ]},
            "viewer": {"permissions": [ADMIN_STATUS_READ_PERMISSION]}
        },
        "routes": [{
            "path_prefix": "/v1/admin",
            "permission": ADMIN_STATUS_READ_PERMISSION
        }]
    })
    .to_string()
}

fn authority() -> Arc<config::bundle::BundleAuthority> {
    config::bundle::BundleAuthority::new(standalone(), None, None)
        .expect("every document has a normal form")
}

/// A standalone bundle that brings its policy and tools.
pub(super) fn standalone() -> ProductionBundle {
    read(standalone_files(&policy()))
}

pub(super) fn standalone_files(policy: &str) -> BTreeMap<FileName, Vec<u8>> {
    let manifest = format!(
        concat!(
            "apiVersion: greengateway.dev/v1alpha1\n",
            "kind: GatewayBundle\n",
            "metadata:\n  name: bundle-mode\n",
            "spec:\n",
            "  deployment:\n    path: deployment.yaml\n    sha256: \"{}\"\n",
            "  resources:\n",
            "    policy:\n      source: bundle\n      path: policy.json\n",
            "      schema_version: \"0.1.0\"\n      sha256: \"{}\"\n",
            "    tools:\n      source: bundle\n      path: tools.json\n",
            "      schema_version: \"0.1.0\"\n      sha256: \"{}\"\n",
        ),
        sha256_pin(DEPLOYMENT.as_bytes()),
        sha256_pin(policy.as_bytes()),
        sha256_pin(TOOLS.as_bytes()),
    );
    named(&[
        ("bundle.yaml", &manifest),
        ("deployment.yaml", DEPLOYMENT),
        ("policy.json", policy),
        ("tools.json", TOOLS),
    ])
}

/// A cluster's: PostgreSQL writes the policy and tools.
#[cfg(feature = "postgres")]
pub(super) fn cluster_authority() -> Arc<config::bundle::BundleAuthority> {
    let deployment = format!("{DEPLOYMENT}  state:\n    backend: postgres\n");
    let manifest = format!(
        concat!(
            "apiVersion: greengateway.dev/v1alpha1\n",
            "kind: GatewayBundle\n",
            "metadata:\n  name: bundle-mode\n",
            "spec:\n",
            "  deployment:\n    path: deployment.yaml\n    sha256: \"{}\"\n",
            "  resources:\n",
            "    policy:\n      source: server\n",
            "    tools:\n      source: server\n",
        ),
        sha256_pin(deployment.as_bytes()),
    );
    let files = named(&[("bundle.yaml", &manifest), ("deployment.yaml", &deployment)]);
    let bundle = read(files);
    config::bundle::BundleAuthority::new(bundle, None, None)
        .expect("every document has a normal form")
}

fn named(files: &[(&str, &str)]) -> BTreeMap<FileName, Vec<u8>> {
    files
        .iter()
        .map(|(name, text)| {
            let name = FileName::parse(name).expect("a valid name");
            (name, text.as_bytes().to_vec())
        })
        .collect()
}

fn read(files: BTreeMap<FileName, Vec<u8>>) -> ProductionBundle {
    let report = read_bundle_files(files, ReadOptions::default(), &ProductionValidators);
    report
        .bundle
        .unwrap_or_else(|| panic!("the bundle should read: {:?}", report.diagnostics))
}

fn bundle_router() -> Router {
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    config.bundle = Some(authority());
    status_router(config, Instant::now())
}

async fn call(router: &Router, method: Method, uri: &str, role: &str) -> (StatusCode, Value) {
    let response = respond(router, method, uri, role).await;
    (response.status(), json_body(response).await)
}

async fn respond(router: &Router, method: Method, uri: &str, role: &str) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer test-token")
        .header(header::IF_MATCH, "\"any\"")
        .body(Body::from("{}"))
        .expect("request should build");
    request.extensions_mut().insert(test_principal(&[role]));
    router
        .clone()
        .oneshot(request)
        .await
        .expect("request should complete")
}

#[tokio::test]
async fn every_write_to_a_bundled_resource_is_refused_after_authorization() {
    for (method, uri) in [
        (Method::PUT, "/v1/admin/policy"),
        (Method::POST, "/v1/admin/policy/rollback/1"),
        (Method::POST, "/v1/admin/policy/rules"),
        (Method::PATCH, "/v1/admin/policy/rules/1"),
        (Method::DELETE, "/v1/admin/policy/rules/1"),
        (Method::PUT, "/v1/admin/policy/rules/order"),
        (Method::POST, "/v1/admin/policy/drafts"),
        (Method::PATCH, "/v1/admin/policy/drafts/1"),
        (Method::DELETE, "/v1/admin/policy/drafts/1"),
        (Method::POST, "/v1/admin/policy/drafts/1/publish"),
        (Method::POST, "/v1/admin/policy/approvals/1/publish"),
        (Method::POST, "/v1/admin/suggestions/1/accept"),
        (Method::POST, "/v1/admin/suggestions/1/draft"),
        (Method::POST, "/v1/admin/tools/openapi/register"),
    ] {
        // A router each, so the rate limit never answers instead.
        let router = bundle_router();
        let (status, body) = call(&router, method.clone(), uri, "owner").await;
        assert_eq!(status, StatusCode::CONFLICT, "{method} {uri}: {body}");
        assert_eq!(
            body["reason"], "resource_managed_by_bundle",
            "{method} {uri}"
        );
        // Who may not write is told that, not who the writer is.
        let (status, body) = call(&router, method.clone(), uri, "viewer").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
    }
}

/// The configuration of a gateway serving the first revision of a new
/// ledger, and the state directory to remove afterwards.
pub(super) fn ledger_config() -> (config::Config, std::path::PathBuf) {
    let root =
        std::env::temp_dir().join(format!("gg-ledger-mode-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&root).expect("the directory should be created");
    let directory = StateDirectory::acquire(&root).expect("the directory is free");
    let actor = LedgerActor::system("test-seed").expect("a system actor");
    let (ledger, seed) = RevisionLedger::seed(
        &directory,
        &standalone(),
        actor,
        std::time::SystemTime::now(),
    )
    .expect("a seed");
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    let authority = config::bundle::BundleAuthority::from_ledger(
        standalone(),
        directory,
        ledger,
        seed.revision,
    )
    .expect("every document has a normal form");
    authority.record_activation().expect("the seed activates");
    config.bundle = Some(authority);
    (config, root)
}

#[tokio::test]
async fn bundled_documents_are_served_and_the_source_is_reported() {
    let router = bundle_router();
    let response = respond(&router, Method::GET, "/v1/admin/policy", "owner").await;
    assert_eq!(response.status(), StatusCode::OK);
    // The admin UI offers edits by this header, and the bundle allows none.
    assert_eq!(response.headers()["x-greengateway-policy-write"], "false");
    let body = json_body(response).await;
    assert!(body.to_string().contains("bundled-policy"), "{body}");
    let (status, body) = call(&router, Method::GET, "/v1/admin/tools", "owner").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(
        &router,
        Method::GET,
        CONFIG_CAPABILITIES_ADMIN_ROUTE,
        "owner",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capabilities::read(body.to_string().as_bytes()),
        Ok(GatewayCapabilities::serving(
            env!("CARGO_PKG_VERSION"),
            SourceMode::Bundle
        ))
    );
}

/// Time is paused, so the minute between two checks passes at once.
#[tokio::test(start_paused = true)]
async fn a_mounted_bundle_that_changes_is_reported_and_not_served() {
    let directory = std::env::temp_dir().join(format!("gateway-mount-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).expect("a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
            .expect("the directory is its owner's");
    }
    for (name, bytes) in standalone_files(&policy()) {
        std::fs::write(directory.join(name.as_str()), bytes).expect("a file");
    }
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    config.bundle =
        config::bundle::BundleAuthority::new(standalone(), None, Some(directory.clone()));
    let router = status_router(config, Instant::now());
    let state = || call(&router, Method::GET, CONFIG_ADMIN_ROUTE, "owner");
    let (_, before) = state().await;
    assert_eq!(before["drift"], "none", "{before}");

    let reported = |expected: &'static str| async move {
        for _ in 0..1000 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (_, body) = state().await;
            if body["drift"] == expected {
                return body;
            }
        }
        panic!("the drift was never reported as {expected}");
    };
    std::fs::write(directory.join("policy.json"), "{}").expect("another policy");
    let after = reported("changed").await;
    assert_eq!(after["bundle"], before["bundle"]);
    let (_, setup) = call(&router, Method::GET, SETUP_STATUS_ADMIN_ROUTE, "owner").await;
    assert!(
        setup.to_string().contains("mounted_bundle_changed"),
        "{setup}"
    );
    std::fs::remove_dir_all(&directory).expect("the directory is removed");
    reported("unreadable").await;
}

#[test]
fn the_activation_event_names_the_generation_and_nothing_in_it() {
    let authority = authority();
    let event = serde_json::to_value(authority.activated_event()).expect("the event serializes");
    assert_eq!(event["event_type"], "config.activated");
    let payload = event["payload"].as_object().expect("an object payload");
    assert_eq!(payload["source_mode"], "bundle");
    let mut members: Vec<_> = payload.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "api_version",
            "semantic_digest",
            "source_digest",
            "source_mode"
        ]
    );
    for text in [event.to_string(), format!("{authority:?}")] {
        assert!(!text.contains("bundled-policy"), "{text}");
    }
}
