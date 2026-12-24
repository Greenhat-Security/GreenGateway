//! The configuration state and revision routes (issue #242, PR 12):
//! `GET /v1{ADMIN_PREFIX}/config`, `/config/revisions` and
//! `/config/revisions/{id}`, held to the admin OpenAPI document. The document's
//! own shape is held in `admin_openapi_tests.rs`.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::bundle_mode_app_tests::{ledger_config, policy, standalone, standalone_files};
use super::cluster_app_tests::{
    assert_valid, response_schema_name, schema_types, send_cluster_request,
};
use super::*;
use gateway_config::{
    compiler::stage::{Provenance, Source},
    ledger::{LedgerActor, PlanId},
    revisions::{ApplyRequest, PlanSubject},
};
use std::{collections::BTreeSet, time::SystemTime};

/// Every component schema this family adds.
pub(super) const CONFIG_FAMILY_SCHEMAS: [&str; 38] = [
    "ConfigState",
    "ConfigSettingSource",
    "ConfigServedBundle",
    "ConfigLedger",
    "ConfigRevisionRecord",
    "ConfigRecordedBundle",
    "ConfigRevisionPage",
    "ConfigRevisionDetail",
    "ConfigDiff",
    "ConfigChange",
    "ConfigChangeValue",
    "ConfigEntryCounts",
    "ConfigError",
    "ConfigRefusal",
    "ConfigBundleFiles",
    "UnsupportedMediaType",
    "ConfigValidateRequest",
    "ConfigPlanFromBundleRequest",
    "ConfigPlanFromRevisionRequest",
    "ConfigPlanRequest",
    "ConfigAcknowledgeRequest",
    "ConfigStageRequest",
    "ConfigRollbackRequest",
    "ConfigValidation",
    "ConfigDiagnostic",
    "ConfigPlan",
    "ConfigAcknowledgement",
    "ConfigChangeResult",
    "ConfigExportRequest",
    "ConfigExport",
    "ConfigUnresolvedValue",
    "ConfigComparison",
    "SetupStatus",
    "SetupCheck",
    "SetupActions",
    "DiagnosticsRequest",
    "Diagnostics",
    "Diagnostic",
];

const READER: &str = "owner";

async fn get(router: &Router, uri: &str, role: Option<&str>) -> Response {
    send_cluster_request(
        router,
        Method::GET,
        uri,
        role.map(|role| test_principal(&[role])),
    )
    .await
}

/// `GET uri` as a reader: the status, and the body once it validates against
/// the schema the document names for `path` and that status.
async fn read(router: &Router, path: &str, uri: &str) -> (StatusCode, Value) {
    let response = get(router, uri, Some(READER)).await;
    let status = response.status();
    if status == StatusCode::OK {
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{uri}"
        );
    }
    let body = json_body(response).await;
    assert_documented(path, status, &body);
    (status, body)
}

fn assert_documented(path: &str, status: StatusCode, body: &Value) {
    let document = admin_openapi_document();
    let operation = &document["paths"][path]["get"];
    let schema = response_schema_name(&document, operation, status.as_str());
    let validator = admin_openapi_validator(&document, &schema);
    assert_valid(&validator, body, &format!("GET {path} {status}"));
}

/// Stages a second revision whose policy has another ID, through the
/// service the routes read, and returns its ID.
fn stage_second_revision(authority: &config::bundle::BundleAuthority) -> String {
    let changed = policy().replace("bundled-policy", "bundled-policy-2");
    assert_ne!(changed, policy());
    let files = standalone_files(&changed);
    let actor = LedgerActor::system("test-apply").expect("a system actor");
    let plan = PlanId::from_random([7; 16]);
    let now = SystemTime::now();
    let mut ledger = authority.revisions().expect("a ledger");
    let made = ledger
        .create_plan(
            plan.clone(),
            actor.clone(),
            PlanSubject::Bundle(files.clone()),
            now,
        )
        .expect("a plan");
    if made.needs_acknowledgement() {
        ledger
            .acknowledge(&plan, &actor, &made.risk_codes, now)
            .expect("the risks are acknowledgeable");
    }
    let applied = ledger
        .apply(
            ApplyRequest {
                plan,
                actor,
                if_match: Some(made.base_etag),
                idempotency_key: Some("test-apply-1".to_owned()),
                subject: PlanSubject::Bundle(files),
                stage_only: true,
            },
            |_| true,
            now,
        )
        .expect("the revision is staged");
    applied.revision.revision.as_str().to_owned()
}

#[tokio::test]
async fn ledger_mode_reports_the_pointer_and_pages_through_the_history() {
    let (mut config, root) = ledger_config();
    config.sources = [Source::Bundle, Source::Profile, Source::Default]
        .into_iter()
        .zip(["UPSTREAM_ROUTES", "AUTH_ENABLED", "MAX_BODY_SIZE"])
        .map(|(source, setting)| Provenance { setting, source })
        .collect();
    let authority = config.bundle.clone().expect("a ledger");
    let router = status_router(config, Instant::now());

    let (status, body) = read(&router, CONFIG_ADMIN_ROUTE, CONFIG_ADMIN_ROUTE).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sourceMode"], "ledger");
    assert_eq!(body["ledger"]["restartPending"], false);
    let seed = body["ledger"]["active"]
        .as_str()
        .expect("active")
        .to_owned();
    assert_eq!(body["ledger"]["desired"]["revision"], json!(seed));
    assert_eq!(
        body["settings"],
        json!([
            {"setting": "UPSTREAM_ROUTES", "source": "ledger"},
            {"setting": "AUTH_ENABLED", "source": "profile"},
        ])
    );
    let digest = body["bundle"]["semanticDigest"].clone();
    let before = get(&router, CONFIG_ADMIN_ROUTE, Some(READER))
        .await
        .headers()[header::ETAG]
        .clone();

    let staged = stage_second_revision(&authority);
    let response = get(&router, CONFIG_ADMIN_ROUTE, Some(READER)).await;
    assert_ne!(response.headers()[header::ETAG], before);
    let body = json_body(response).await;
    assert_eq!(body["ledger"]["restartPending"], true);
    assert_eq!(body["ledger"]["active"], json!(seed));
    assert_eq!(body["ledger"]["desired"]["revision"], json!(staged));
    // What is served has not changed.
    assert_eq!(body["bundle"]["semanticDigest"], digest);

    // Newest first, and the cursor reaches every revision once.
    let mut seen = Vec::new();
    let mut uri = format!("{CONFIG_REVISIONS_ADMIN_ROUTE}?limit=1");
    loop {
        let (status, page) = read(&router, CONFIG_REVISIONS_ADMIN_ROUTE, &uri).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        for revision in page["revisions"].as_array().expect("revisions") {
            seen.push(revision["revision"].as_str().expect("an ID").to_owned());
        }
        let Some(next) = page["nextBefore"].as_u64() else {
            break;
        };
        uri = format!("{CONFIG_REVISIONS_ADMIN_ROUTE}?limit=1&before={next}");
    }
    assert_eq!(seen, [staged.clone(), seed.clone()]);

    let one = |id: &str| CONFIG_REVISION_ADMIN_ROUTE.replace("{id}", id);
    let (status, body) = read(&router, CONFIG_REVISION_ADMIN_ROUTE, &one(&staged)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["parent"], json!(seed));
    assert_eq!(body["comparison"], "compared");
    assert_eq!(body["diff"]["changed"], true);
    assert_eq!(body["revision"]["changedSections"], json!(["policy"]));
    // Neither the actor nor any document content is shown.
    for hidden in [
        "test-apply",
        "bundled-policy",
        ADMIN_POLICY_WRITE_PERMISSION,
    ] {
        assert!(!body.to_string().contains(hidden), "{hidden}: {body}");
    }
    let (_, body) = read(&router, CONFIG_REVISION_ADMIN_ROUTE, &one(&seed)).await;
    assert_eq!(body["comparison"], "first_revision");
    assert_eq!(body["diff"], Value::Null);
    for unknown in ["rev-00000000000000000000000000000000", "not-an-id"] {
        let (status, body) = read(&router, CONFIG_REVISION_ADMIN_ROUTE, &one(unknown)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["reason"], "revision_not_found");
    }

    // A ledger changed under the gateway answers 503, never its contents.
    let other = rusqlite::Connection::open(root.join(gateway_config::ledger::LEDGER_FILE_NAME))
        .expect("the ledger should open");
    let table: String = other
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%pointer%'",
            [],
            |row| row.get(0),
        )
        .expect("a pointer table");
    other
        .execute_batch(&format!("DROP TABLE \"{table}\""))
        .expect("the ledger should be damaged");
    let (status, body) = read(&router, CONFIG_ADMIN_ROUTE, CONFIG_ADMIN_ROUTE).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("ledger.")),
        "{body}"
    );
    // Windows deletes no file that is still open.
    drop((router, authority, other));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

#[tokio::test]
async fn other_modes_have_no_revisions() {
    let mut bundle = test_config(Vec::new());
    bundle.auth_enabled = false;
    bundle.bundle = config::bundle::BundleAuthority::new(standalone(), None, None);
    let file = TempPolicyFile::new(&policy());
    let mut environment = test_config(Vec::new());
    environment.auth_enabled = false;
    environment.policy_file = Some(file.path.to_string_lossy().into_owned());
    for (config, mode) in [(bundle, "bundle"), (environment, "environment")] {
        let router = status_router(config, Instant::now());
        let response = get(&router, CONFIG_ADMIN_ROUTE, Some(READER)).await;
        assert!(response.headers().get(header::ETAG).is_none(), "{mode}");
        let (status, body) = read(&router, CONFIG_ADMIN_ROUTE, CONFIG_ADMIN_ROUTE).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["sourceMode"], mode);
        assert_eq!(body["ledger"], Value::Null);
        assert_eq!(body["bundle"].is_null(), mode == "environment");
        let (status, body) = read(
            &router,
            CONFIG_REVISIONS_ADMIN_ROUTE,
            CONFIG_REVISIONS_ADMIN_ROUTE,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"revisions": [], "nextBefore": null}));
        let (status, _) = read(
            &router,
            CONFIG_REVISION_ADMIN_ROUTE,
            "/v1/admin/config/revisions/rev-00000000000000000000000000000000",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        for query in [
            "limit=0",
            "limit=101",
            "before=x",
            "other=1",
            "limit=1&limit=2",
        ] {
            let (status, body) = read(
                &router,
                CONFIG_REVISIONS_ADMIN_ROUTE,
                &format!("{CONFIG_REVISIONS_ADMIN_ROUTE}?{query}"),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(body["reason"], "invalid_query", "{query}");
        }
    }
}

/// The document lists exactly the served methods on each path, and each refuses a caller
/// without a principal, without the permission and without a policy with the
/// documented body.
#[tokio::test]
async fn the_config_reads_need_the_permission_and_serve_only_the_documented_method() {
    let document = admin_openapi_document();
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    let unconfigured = status_router(config.clone(), Instant::now());
    let file = TempPolicyFile::new(&policy());
    config.policy_file = Some(file.path.to_string_lossy().into_owned());
    // The handler's own check decides, not the route rule before it.
    config.rbac_exempt_paths.push("/v1/admin/config".to_owned());
    config
        .rbac_exempt_paths
        .push(SETUP_STATUS_ADMIN_ROUTE.to_owned());
    let router = status_router(config, Instant::now());
    for path in [
        CONFIG_ADMIN_ROUTE,
        CONFIG_REVISIONS_ADMIN_ROUTE,
        CONFIG_REVISION_ADMIN_ROUTE,
        SETUP_STATUS_ADMIN_ROUTE,
    ] {
        let item = document["paths"][path].as_object().expect("a path item");
        // Staging a revision posts to the collection.
        let stages = path == CONFIG_REVISIONS_ADMIN_ROUTE;
        let methods: &[&str] = if stages { &["get", "post"] } else { &["get"] };
        assert_eq!(item.keys().collect::<Vec<_>>(), methods, "{path}");
        assert_eq!(
            item["get"]["x-greengateway-permission"],
            ADMIN_CONFIG_READ_PERMISSION
        );
        let uri = path.replace("{id}", "rev-00000000000000000000000000000000");
        for (router, role, expected) in [
            (&router, None, StatusCode::UNAUTHORIZED),
            (&router, Some("viewer"), StatusCode::FORBIDDEN),
            (&unconfigured, Some(READER), StatusCode::NOT_FOUND),
        ] {
            let response = get(router, &uri, role).await;
            assert_eq!(response.status(), expected, "{path} as {role:?}");
            assert_documented(path, expected, &json_body(response).await);
        }
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            if stages && method == Method::POST {
                continue;
            }
            let principal = Some(test_principal(&[READER]));
            let response = send_cluster_request(&router, method.clone(), &uri, principal).await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }
}

/// Every integer of the family is an unsigned Rust integer, and the schemas
/// say so.
#[test]
fn the_config_schemas_type_their_numbers() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    let mut numeric = BTreeSet::new();
    for name in CONFIG_FAMILY_SCHEMAS {
        assert!(schemas[name].is_object(), "{name} is missing");
        for (field, property) in schemas[name]["properties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            let types = schema_types(property);
            assert!(!types.contains(&"number"), "{name}.{field}");
            if types.contains(&"integer") {
                assert_eq!(property["minimum"], json!(0), "{name}.{field}");
                numeric.insert(format!("{name}.{field}"));
            }
        }
    }
    let expected = [
        "ConfigAcknowledgement.expiresAtMs",
        "ConfigDiagnostic.column",
        "ConfigDiagnostic.line",
        "ConfigEntryCounts.added",
        "ConfigEntryCounts.changed",
        "ConfigEntryCounts.removed",
        "ConfigError.max_candidate_bytes",
        "ConfigError.max_open_requests",
        "ConfigLedger.revisions",
        "ConfigPlan.createdAtMs",
        "ConfigPlan.expiresAtMs",
        "ConfigRevisionPage.nextBefore",
        "ConfigRevisionRecord.recordedAtMs",
        "ConfigRevisionRecord.sequence",
        "Diagnostic.durationMs",
    ];
    assert_eq!(numeric, expected.map(str::to_owned).into());
}
