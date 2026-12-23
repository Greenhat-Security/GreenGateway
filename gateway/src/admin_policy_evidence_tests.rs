//! `POST /v1{ADMIN_PREFIX}/policy/evidence` (issue #243) through the
//! application in standalone mode: the policy file authority, its SQLite
//! history, drafts and analysis suppressions beside it, and the standalone
//! audit log a replay job reads. The request parser, the package assembler
//! and the Markdown renderer are covered in `policy_evidence::tests`.
use super::*;

const EVIDENCE: &str = POLICY_EVIDENCE_ADMIN_ROUTE;
/// Values the request, the history, the drafts, the suppressions and the
/// retained records carry that no package or export record may repeat.
const ACTOR_CANARY: &str = "evidence-api-actor-canary-e19b";
const SUBJECT_CANARY: &str = "evidence-api-subject-canary-27fd";
const PATH_CANARY: &str = "evidence-api-path-canary-6a03";
const REASON_CANARY: &str = "evidence-api-reason-canary-b3c1";
/// Values the canary tests plant in every other input that can reach the
/// evidence routes: the caller and its request headers, the cases' facts and
/// destinations, a refused member, and the retained records a replay reads.
/// None may reach a log line or a metric.
const EMAIL_CANARY: &str = "evidence-api-email-canary-41d8@example.invalid";
const CREDENTIAL_CANARY: &str = "evidence-api-credential-canary-9c52";
const COOKIE_CANARY: &str = "evidence-api-cookie-canary-7e19";
const USER_AGENT_CANARY: &str = "evidence-api-agent-canary-0b6a";
const QUERY_CANARY: &str = "evidence-api-query-canary-d3f4";
const CASE_QUERY_CANARY: &str = "evidence-api-case-query-canary-81e0";
const ARGUMENT_CANARY: &str = "evidence-api-argument-canary-58ce";
const REQUEST_ID_CANARY: &str = "evidence-api-request-canary-a2b7";
const SOURCE_IP_CANARY: &str = "203.0.113.77";
const CASE_SOURCE_IP_CANARY: &str = "198.51.100.23";
const HEADER_CANARY: &str = "evidence-api-header-canary-6f30";
const REFUSED_HEADER_CANARY: &str = "evidence-api-refused-header-canary-c47d";
const EGRESS_HOST_CANARY: &str = "evidence-api-egress-canary-1c2e.example.test";

fn roles() -> Value {
    json!({
        "admin": {
            "permissions": [
                ADMIN_POLICY_READ_PERMISSION,
                ADMIN_POLICY_WRITE_PERMISSION,
                ADMIN_POLICY_SIMULATE_PERMISSION,
                ADMIN_POLICY_ANALYZE_PERMISSION,
                ADMIN_POLICY_EVIDENCE_READ_PERMISSION,
                ADMIN_AUDIT_READ_PERMISSION
            ]
        },
        "evidence-reader": {
            "permissions": [ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_EVIDENCE_READ_PERMISSION]
        },
        "evidence-simulator": {
            "permissions": [
                ADMIN_POLICY_READ_PERMISSION,
                ADMIN_POLICY_EVIDENCE_READ_PERMISSION,
                ADMIN_POLICY_SIMULATE_PERMISSION
            ]
        },
        "evidence-only": { "permissions": [ADMIN_POLICY_EVIDENCE_READ_PERMISSION] },
        "analyst-simulator": { "permissions": [ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_ANALYZE_PERMISSION, ADMIN_POLICY_SIMULATE_PERMISSION] },
        "analyst-auditor": { "permissions": [ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_ANALYZE_PERMISSION, ADMIN_AUDIT_READ_PERMISSION] },
        "policy-reader": { "permissions": [ADMIN_POLICY_READ_PERMISSION] },
        "orders-reader": { "permissions": ["orders:read"] }
    })
}

/// The live policy the application starts with: a 0.x file.
fn initial_document() -> Value {
    json!({
        "schema_version": "0.1.0",
        "id": "policy-evidence",
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": roles(),
        "rules": [
            { "id": "public", "methods": ["GET"], "path": "/public/**", "action": "allow" }
        ],
        "routes": [
            { "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" }
        ]
    })
}

/// History version 1: the same policy as a v1 document, whose routes carry
/// stable ids too.
fn first_document() -> Value {
    let mut document = initial_document();
    document["schema_version"] = json!("1.0.0");
    document["routes"][0]["id"] = json!("orders");
    document
}

/// History version 2: version 1 with a deny rule in front of the route.
fn second_document() -> Value {
    let mut document = first_document();
    document["rules"] = json!([
        { "id": "public", "methods": ["GET"], "path": "/public/**", "action": "allow" },
        { "id": "lockdown", "methods": ["GET"], "path": "/orders/restricted", "action": "deny" }
    ]);
    document
}

fn orders_reader() -> Value {
    json!({ "subject": SUBJECT_CANARY, "roles": ["orders-reader"], "auth_method": "bearer_token" })
}

fn suite() -> Value {
    json!({
        "schema_version": "policy-tests.v1",
        "cases": [
            {
                "id": "public-is-open",
                "kind": "http",
                "request": { "method": "GET", "path": format!("/public/{PATH_CANARY}") },
                "principal": "anonymous",
                "expect": { "logical": "allow", "matched": { "rule": "public" } }
            },
            {
                "id": "restricted-is-closed",
                "kind": "http",
                "request": { "method": "GET", "path": "/orders/restricted" },
                "principal": orders_reader(),
                "expect": { "logical": "deny", "matched": { "rule": "lockdown" } }
            }
        ]
    })
}

fn simulation() -> Value {
    json!({
        "trace": "matched",
        "cases": [
            {
                "id": "restricted-order",
                "kind": "http",
                "request": { "method": "GET", "path": "/orders/restricted" },
                "principal": orders_reader()
            },
            {
                "id": "plain-order",
                "kind": "http",
                "request": { "method": "GET", "path": "/orders/7" },
                "principal": orders_reader()
            }
        ]
    })
}

fn evidence_body(version: i64) -> Value {
    json!({
        "schema_version": "policy-evidence-request.v1",
        "publication": { "version": version }
    })
}

struct Harness {
    router: Router,
    capture: audit::sink::tests::CaptureSink,
    audit_db: TempDb,
    _policy: TempPolicyFile,
}

fn evidence_router(
    audit_log: audit::AuditLog,
    policy: &TempPolicyFile,
    audit_db: &TempDb,
) -> Router {
    // These tests send more writes than the global write lane's default
    // burst admits; that lane is not what they test.
    evidence_router_with_write_burst(audit_log, policy, audit_db, 1_000)
}

/// [`evidence_router`] under another configuration, which is another
/// resource snapshot.
fn evidence_router_with_write_burst(
    audit_log: audit::AuditLog,
    policy: &TempPolicyFile,
    audit_db: &TempDb,
    write_burst: u32,
) -> Router {
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    // The retained source a replay job reads. The application's own records
    // go to the test's sink, so the log changes only when a test writes it.
    config.audit_sqlite_path = Some(audit_db.path.to_string_lossy().into_owned());
    // The history defaults to a database beside the policy file.
    config.policy_file = Some(policy.path.to_string_lossy().into_owned());
    config.rbac_exempt_paths.push(POLICY_ADMIN_ROUTE.to_owned());
    config.rate_limit_write_burst = write_burst;
    let recorder = PrometheusBuilder::new().build_recorder();
    let app = gateway_app_with_process_started_at_and_overrides(
        config,
        recorder.handle(),
        audit_log,
        test_audit_event_sender(),
        Instant::now(),
        GatewayAppBuildOverrides {
            disable_proxy_health_checks: true,
            ..GatewayAppBuildOverrides::default()
        },
    )
    .expect("app should build");
    let GatewayApp::Unified(router) = app.http else {
        panic!("the evidence test app should be unified");
    };
    router
}

fn policy_file() -> TempPolicyFile {
    TempPolicyFile::new(&serde_json::to_string_pretty(&initial_document()).expect("serializes"))
}

fn harness() -> Harness {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let policy = policy_file();
    let audit_db = TempDb::new("policy-evidence");
    let router = evidence_router(audit_log, &policy, &audit_db);
    Harness {
        router,
        capture,
        audit_db,
        _policy: policy,
    }
}

fn principal(roles: &[&str]) -> Option<auth::Principal> {
    let mut principal = test_principal(roles);
    principal.user_id = ACTOR_CANARY.to_owned();
    principal.email = None;
    Some(principal)
}

fn admin() -> Option<auth::Principal> {
    principal(&["admin"])
}

async fn send(router: &Router, request: Request<Body>) -> Response {
    router
        .clone()
        .oneshot(request)
        .await
        .expect("request should complete")
}

async fn request_evidence(
    router: &Router,
    principal: Option<auth::Principal>,
    body: &Value,
) -> Response {
    send(
        router,
        policy_admin_request(
            Method::POST,
            EVIDENCE,
            principal,
            Some(body.to_string()),
            None,
        ),
    )
    .await
}

async fn live_etag(router: &Router) -> String {
    let response = send(
        router,
        policy_admin_request(Method::GET, POLICY_ADMIN_ROUTE, admin(), None, None),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    policy_etag_header(&response)
}

/// Replace the live policy; the new ETag.
async fn put_policy(router: &Router, document: &Value, if_match: &str) -> String {
    let response = send(
        router,
        policy_admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            admin(),
            Some(document.to_string()),
            Some(if_match),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    policy_etag_header(&response)
}

/// Save `document` as a draft on `base` and publish it; the new ETag.
async fn publish_draft(router: &Router, document: &Value, base: &str) -> String {
    let created = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            admin(),
            Some(json!({ "policy": document }).to_string()),
            Some(base),
        ),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let draft_etag = policy_etag_header(&created);
    let draft = json_body(created).await;
    let draft_id = draft["draft_id"].as_str().expect("draft id");
    let mut request = policy_admin_request(
        Method::POST,
        &format!("{POLICY_DRAFTS_ADMIN_ROUTE}/{draft_id}/publish"),
        admin(),
        None,
        Some(base),
    );
    request.headers_mut().insert(
        HeaderName::from_static(POLICY_DRAFT_ETAG_HEADER),
        HeaderValue::from_str(&draft_etag).expect("draft ETag is a header value"),
    );
    let published = send(router, request).await;
    assert_eq!(published.status(), StatusCode::OK);
    policy_etag_header(&published)
}

/// Versions 1 (a replace) and 2 (a draft publication) in the history; their
/// ETags.
async fn two_publications(router: &Router) -> (String, String) {
    let initial = live_etag(router).await;
    let first = put_policy(router, &first_document(), &initial).await;
    let second = publish_draft(router, &second_document(), &first).await;
    (first, second)
}

fn exported_events(capture: &audit::sink::tests::CaptureSink) -> Vec<audit::AuditEvent> {
    capture
        .events()
        .into_iter()
        .filter(|event| event.event_type == audit::event::POLICY_EVIDENCE_EXPORTED)
        .collect()
}

/// Audit delivery is asynchronous: wait, bounded, for `count` export records.
async fn wait_for_exports(
    capture: &audit::sink::tests::CaptureSink,
    count: usize,
) -> Vec<audit::AuditEvent> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let events = exported_events(capture);
            if events.len() >= count {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the export record should be delivered")
}

fn header(response: &Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("the response should carry {name}"))
        .to_owned()
}

async fn refusal(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await)
}

#[tokio::test]
async fn evidence_needs_authentication_policy_read_evidence_read_and_each_sections_permission() {
    let harness = harness();
    two_publications(&harness.router).await;
    let plain = evidence_body(2);
    let mut with_suite = evidence_body(2);
    with_suite["suite"] = suite();
    let mut with_cases = evidence_body(2);
    with_cases["simulation"] = simulation();
    let mut with_replay = evidence_body(2);
    with_replay["replay_job_id"] = json!("rpl_0123456789abcdef0123456789abcdef");
    let mut with_analysis = evidence_body(2);
    with_analysis["analysis"] = json!(true);

    let response = request_evidence(&harness.router, None, &plain).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    for (roles, body) in [
        (&["policy-reader"][..], &plain),
        (&["evidence-only"][..], &plain),
        (&["orders-reader"][..], &plain),
        (&["evidence-reader"][..], &with_suite),
        (&["evidence-reader"][..], &with_cases),
        (&["evidence-simulator"][..], &with_replay),
        (&["evidence-simulator"][..], &with_analysis),
    ] {
        let response = request_evidence(&harness.router, principal(roles), body).await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{roles:?} cannot read {body}"
        );
    }
    // A refusal left no export record, and a reader holding exactly the two
    // permissions gets a package.
    let response = request_evidence(&harness.router, principal(&["evidence-reader"]), &plain).await;
    assert_eq!(response.status(), StatusCode::OK);
    let exports = wait_for_exports(&harness.capture, 1).await;
    assert_eq!(exports.len(), 1, "only the served package was recorded");
}

#[tokio::test]
async fn a_package_reports_a_draft_publication_from_the_history() {
    let harness = harness();
    let (first, second) = two_publications(&harness.router).await;
    let validated = json_body(
        send(
            &harness.router,
            policy_admin_request(
                Method::POST,
                POLICY_VALIDATE_ADMIN_ROUTE,
                admin(),
                Some(second_document().to_string()),
                None,
            ),
        )
        .await,
    )
    .await;
    let semantic_digest = validated["semantic_digest"]
        .as_str()
        .expect("a v1 document has a semantic digest")
        .to_owned();

    let mut body = evidence_body(2);
    body["publication"]["etag"] = json!(second);
    body["suite"] = suite();
    body["simulation"] = simulation();
    let response = request_evidence(&harness.router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, "content-type"),
        "application/vnd.greengateway.policy-evidence+json"
    );
    assert_eq!(header(&response, "cache-control"), "no-store");
    assert_eq!(
        header(&response, "content-disposition"),
        "attachment; filename=\"policy-evidence.json\""
    );
    assert_eq!(
        header(&response, POLICY_EVIDENCE_COMPLETENESS_HEADER),
        "incomplete"
    );
    let digest = header(&response, POLICY_EVIDENCE_DIGEST_HEADER);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body should read");
    let text = String::from_utf8(bytes.to_vec()).expect("a package is UTF-8");
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY] {
        assert!(!text.contains(canary), "{canary} is not repeated");
    }
    let package: Value = serde_json::from_slice(&bytes).expect("a package is JSON");
    assert_eq!(
        crate::canonical_json::canonical_json_bytes(&package).expect("canonical"),
        bytes.to_vec(),
        "a package is served as its RFC 8785 bytes"
    );
    assert_eq!(package["manifest"][0]["digest"], json!(digest));
    let report = &package["report"];

    let publication = &report["publication"];
    assert_eq!(publication["version"], 2);
    assert_eq!(publication["policy"]["etag"], json!(second));
    assert_eq!(publication["policy"]["schema_version"], "1.0.0");
    assert_eq!(
        publication["policy"]["semantic_digest"],
        json!(semantic_digest),
        "the digest `POST /policy/validate` reports for the same document"
    );
    assert_eq!(publication["predecessor"]["version"], 1);
    assert_eq!(publication["predecessor"]["policy"]["etag"], json!(first));
    assert_eq!(publication["predecessor_check"], "matches_recorded_base");

    let approval = &report["approval"];
    assert_eq!(approval["basis"], "authorized_commit");
    assert_eq!(approval["operation"], "policy_draft_published");
    assert_eq!(approval["actor"], "withheld");
    assert_eq!(approval["draft"]["revision"], 1);
    assert_eq!(approval["draft"]["base_etag"], json!(first));

    assert_eq!(report["validation"]["valid"], true);
    // The cross-resource checks read the same resources validation reads.
    assert_eq!(
        report["validation"]["resource_snapshot"], validated["resource_snapshot"],
        "the snapshot `POST /policy/validate` reports for the same resources"
    );
    assert_eq!(report["validation"]["diagnostics"], json!([]));
    let tests = &report["tests"]["results"];
    assert_eq!(tests["status"], "passed");
    assert_eq!(tests["policy"]["source"], "publication");
    assert_eq!(tests["policy"]["etag"], json!(second));
    let simulation = &report["simulation"];
    assert_eq!(simulation["base"]["version"], 1);
    assert_eq!(simulation["candidate"]["version"], 2);
    let restricted = &simulation["cases"][0];
    assert_eq!(restricted["id"], "restricted-order");
    assert_eq!(restricted["results"][0]["changed"], true);
    assert_eq!(restricted["results"][0]["base"]["logical"], "allow");
    assert_eq!(restricted["results"][0]["candidate"]["logical"], "deny");
    assert_eq!(simulation["cases"][1]["results"][0]["changed"], false);
    assert_eq!(report["replay"], json!({ "included": false }));
    assert_eq!(report["analysis"], json!({ "included": false }));
    assert_eq!(report["completeness"], "incomplete");
    assert_eq!(
        report["limitations"],
        json!(["analysis_not_included", "replay_not_included"])
    );
    assert_eq!(report["trust"]["signed"], false);
    assert_eq!(report["candidate_kind"], "publication");

    let exports = wait_for_exports(&harness.capture, 1).await;
    let payload = &exports[0].payload;
    assert_eq!(payload["publication_version"], 2);
    assert_eq!(payload["policy_etag"], json!(second));
    assert_eq!(payload["report_digest"], json!(digest));
    assert_eq!(payload["completeness"], "incomplete");
    assert_eq!(payload["tests_status"], "passed");
    let payload_text = payload.to_string();
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY] {
        assert!(!payload_text.contains(canary), "{canary} is not recorded");
    }

    // The same inputs, exported again, are the same report; nothing moved.
    let again = request_evidence(&harness.router, admin(), &body).await;
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(header(&again, POLICY_EVIDENCE_DIGEST_HEADER), digest);
    assert_eq!(live_etag(&harness.router).await, second);
}

#[tokio::test]
async fn a_package_names_every_section_it_lacks() {
    let harness = harness();
    let (first, _) = two_publications(&harness.router).await;
    let response = request_evidence(&harness.router, admin(), &evidence_body(1)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = json_body(response).await["report"].clone();
    assert_eq!(report["publication"]["policy"]["etag"], json!(first));
    // The policy file's own document was never a history version.
    assert_eq!(report["publication"]["predecessor"], Value::Null);
    assert_eq!(report["approval"]["operation"], "policy_replaced");
    assert_eq!(
        report["limitations"],
        json!([
            "analysis_not_included",
            "predecessor_not_in_history",
            "replay_not_included",
            "simulation_not_included",
            "tests_not_included"
        ])
    );
}

/// An issuer no authentication source stamps and an `admin:` grant nothing
/// checks are reported in a package's validation, and limit nothing: the
/// package lacks exactly what the same request lacks for a publication
/// without them.
#[tokio::test]
async fn evidence_for_a_policy_with_issuer_and_permission_warnings_is_not_limited_by_them() {
    let harness = harness();
    let (_, second) = two_publications(&harness.router).await;
    let mut warned = second_document();
    warned["roles"]["partner"] = json!({
        "permissions": ["admin:polcy:write"],
        "issuers": ["https://unconfigured.example.test"]
    });
    publish_draft(&harness.router, &warned, &second).await;

    let mut limitations = Vec::new();
    for version in [2, 3] {
        let response = request_evidence(&harness.router, admin(), &evidence_body(version)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let report = json_body(response).await["report"].clone();
        let warnings: Vec<Value> = report["validation"]["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .map(|diagnostic| {
                assert_eq!(
                    diagnostic["blocks"],
                    json!({ "simulation": false, "tests": false, "publication": false, "evidence": false })
                );
                json!([diagnostic["code"], diagnostic["severity"]])
            })
            .collect();
        if version == 3 {
            assert_eq!(
                warnings,
                vec![
                    json!(["issuer_not_configured", "warning"]),
                    json!(["admin_permission_unknown", "warning"])
                ],
                "{report}"
            );
        } else {
            assert_eq!(warnings, Vec::<Value>::new(), "{report}");
        }
        limitations.push(report["limitations"].clone());
    }
    assert_eq!(limitations[1], limitations[0]);
    assert_eq!(
        limitations[1],
        json!([
            "analysis_not_included",
            "replay_not_included",
            "simulation_not_included",
            "tests_not_included"
        ])
    );
}

#[tokio::test]
async fn a_publication_is_read_from_the_history_and_pinned_exactly() {
    let harness = harness();
    let (first, second) = two_publications(&harness.router).await;

    let (status, body) =
        refusal(request_evidence(&harness.router, admin(), &evidence_body(3)).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "policy_evidence_publication_not_found");

    let mut pinned = evidence_body(2);
    pinned["publication"]["etag"] = json!(first);
    let (status, body) = refusal(request_evidence(&harness.router, admin(), &pinned).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["reason"], "policy_evidence_publication_mismatch");
    assert_eq!(body["policy_etag"], json!(second));

    let mut invalid = evidence_body(2);
    invalid["publication"]["digest"] = json!("sha256:caller-supplied");
    let (status, body) = refusal(request_evidence(&harness.router, admin(), &invalid).await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["reason"], "policy_evidence_invalid");

    let repeated = r#"{"schema_version":"policy-evidence-request.v1","publication":{"version":1},"publication":{"version":2}}"#;
    let (status, body) = refusal(
        send(
            &harness.router,
            policy_admin_request(
                Method::POST,
                EVIDENCE,
                admin(),
                Some(repeated.to_owned()),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["reason"], "policy_evidence_request_invalid");

    // The writer is one FIFO queue: once the export of a served package is
    // delivered, any record a refusal had left would have been delivered
    // before it.
    let response = request_evidence(&harness.router, admin(), &evidence_body(2)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let exports = wait_for_exports(&harness.capture, 1).await;
    assert_eq!(exports.len(), 1, "no refusal was recorded as an export");
}

#[tokio::test]
async fn revalidation_does_not_judge_a_publication_as_the_replacement_of_its_predecessor() {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = || audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let policy = policy_file();
    let audit_db = TempDb::new("policy-evidence-file-edit");
    let router = evidence_router(audit_log(), &policy, &audit_db);
    // Version 1, published through the API with the file's egress: none.
    let initial = live_etag(&router).await;
    put_policy(&router, &first_document(), &initial).await;

    // The operator gives POLICY_FILE an egress section and restarts. Neither
    // writes a history version.
    let mut edited = first_document();
    edited["egress"] = json!({ "hosts": ["api.example.test"] });
    fs::write(
        &policy.path,
        serde_json::to_string_pretty(&edited).expect("serializes"),
    )
    .expect("the policy file should be edited");
    drop(router);
    let router = evidence_router(audit_log(), &policy, &audit_db);

    // Version 2 keeps the live egress, so the gateway accepts it; its
    // egress differs from version 1's, which it never replaced.
    let mut second = second_document();
    second["egress"] = edited["egress"].clone();
    let restarted = live_etag(&router).await;
    put_policy(&router, &second, &restarted).await;

    let response = request_evidence(&router, admin(), &evidence_body(2)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = json_body(response).await["report"].clone();
    assert_eq!(report["publication"]["predecessor"]["version"], 1);
    // Revalidation used to judge version 2 as the replacement of version 1
    // and report `egress_change_requires_restart` for an accepted
    // publication.
    assert_eq!(report["validation"]["valid"], true, "{report}");
    assert_eq!(report["validation"]["diagnostics"], json!([]));
}

#[tokio::test]
async fn a_package_is_released_only_once_its_export_is_recorded() {
    let sink = audit::sink::tests::DurableCaptureSink::new();
    let audit_log = audit::AuditLog::new_required(
        Arc::new(sink.clone()) as Arc<dyn audit::AuditSink>,
        Duration::from_secs(2),
    );
    let policy = policy_file();
    let audit_db = TempDb::new("policy-evidence-required");
    let router = evidence_router(audit_log, &policy, &audit_db);
    two_publications(&router).await;

    sink.set(audit::sink::tests::DurableBehaviour::Refuse);
    let refused = request_evidence(&router, admin(), &evidence_body(2)).await;
    // No run id or expiry is released with a refusal.
    for name in [
        POLICY_EVIDENCE_RUN_ID_HEADER,
        POLICY_EVIDENCE_RUN_EXPIRES_AT_HEADER,
    ] {
        assert!(refused.headers().get(name).is_none(), "{name}");
    }
    let (status, body) = refusal(refused).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "policy_evidence_audit_unavailable");
    assert!(body.get("report").is_none(), "no package was released");

    // The export was refused before the run was inserted, so nothing is
    // stored under its id.
    assert!(stored_runs(&policy, &admin_owner()).await.is_empty());

    sink.set(audit::sink::tests::DurableBehaviour::Store);
    let response = request_evidence(&router, admin(), &evidence_body(2)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(sink
        .events()
        .iter()
        .any(|event| event.event_type == audit::event::POLICY_EVIDENCE_EXPORTED));
}

fn retained(path: &str) -> audit::AuditEvent {
    audit::AuditEvent::new(
        "http.request_observed",
        "retained-request",
        "192.0.2.10",
        Some(audit::Actor {
            user_id: SUBJECT_CANARY.to_owned(),
            issuer: None,
            email: None,
            roles: Some(vec!["orders-reader".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        }),
        json!({
            "method": "GET",
            "path": path,
            "status": 200,
            "policy_decision": "allowed",
            "routing_context_known": true,
        }),
    )
}

/// Start a replay job over the last hour and wait until it finishes.
async fn finished_replay(router: &Router, base_etag: &str, candidate: Value) -> Value {
    finished_replay_with(router, base_etag, candidate, json!({})).await
}

/// `finished_replay` with `extra`'s members merged into the request body,
/// replacing the members of the same name.
async fn finished_replay_with(
    router: &Router,
    base_etag: &str,
    candidate: Value,
    extra: Value,
) -> Value {
    let from = (OffsetDateTime::now_utc() - time::Duration::hours(1))
        .format(&Rfc3339)
        .expect("a window bound formats");
    let mut body = json!({
        "schema_version": "policy-replay.v1",
        "base_etag": base_etag,
        "candidate": candidate,
        "window": { "from": from }
    });
    for (name, value) in extra.as_object().expect("extra members are an object") {
        body[name] = value.clone();
    }
    let response = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_REPLAYS_ADMIN_ROUTE,
            admin(),
            Some(body.to_string()),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let job = json_body(response).await;
    let job_id = job["job_id"].as_str().expect("job id").to_owned();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let response = send(
            router,
            policy_admin_request(
                Method::GET,
                &format!("{POLICY_REPLAYS_ADMIN_ROUTE}/{job_id}"),
                admin(),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let job = json_body(response).await;
        if !matches!(job["state"].as_str(), Some("queued" | "running")) {
            return job;
        }
        assert!(Instant::now() < deadline, "the replay job should finish");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn a_replay_job_is_bound_to_the_publication_it_replayed() {
    let harness = harness();
    let router = &harness.router;
    let initial = live_etag(router).await;
    let first = put_policy(router, &first_document(), &initial).await;
    {
        let mut connection =
            rusqlite::Connection::open(&harness.audit_db.path).expect("audit log opens");
        audit::sqlite_sink::write_events(
            &mut connection,
            &[
                retained(&format!("/orders/{PATH_CANARY}")),
                retained("/orders/restricted"),
                retained("/public/a"),
            ],
        )
        .expect("retained events are written");
    }

    // Before publishing, the draft's document replayed against the live
    // policy: the impact of publication 2 against what it replaces.
    let before = finished_replay(
        router,
        &first,
        json!({ "source": "inline", "policy": second_document() }),
    )
    .await;
    let second = publish_draft(router, &second_document(), &first).await;
    assert_eq!(
        before["candidate"]["etag"],
        json!(second),
        "the replayed document is the published one"
    );
    let job_id = before["job_id"].as_str().expect("job id").to_owned();
    let mut body = evidence_body(2);
    body["replay_job_id"] = json!(job_id);
    let response = request_evidence(router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body should read");
    let text = String::from_utf8(bytes.to_vec()).expect("a package is UTF-8");
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY, job_id.as_str()] {
        assert!(!text.contains(canary), "{canary} is not repeated");
    }
    let report =
        serde_json::from_slice::<Value>(&bytes).expect("a package is JSON")["report"].clone();
    let replay = &report["replay"];
    assert_eq!(replay["included"], true);
    assert_eq!(replay["state"], before["state"]);
    assert_eq!(replay["base"]["etag"], json!(first));
    assert_eq!(replay["candidate"]["etag"], json!(second));
    assert_eq!(replay["predecessor_check"], "matches_predecessor");
    assert_eq!(replay["result_digest"], before["result_digest"]);
    assert_eq!(replay["result"], before["result"]);
    let limitations = report["limitations"].as_array().expect("limitations");
    assert!(!limitations.contains(&json!("replay_not_included")));
    assert!(!limitations.contains(&json!("replay_base_not_predecessor")));
    assert_eq!(
        limitations.contains(&json!("replay_incomplete")),
        before["state"] == "completed_incomplete"
    );

    // After publication, replaying the active policy compares the published
    // document with itself: reported, but not the publication's own impact.
    let after = finished_replay(router, &second, json!({ "source": "active" })).await;
    let mut later = evidence_body(2);
    later["replay_job_id"] = after["job_id"].clone();
    let response = request_evidence(router, admin(), &later).await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = json_body(response).await["report"].clone();
    assert_eq!(
        report["replay"]["predecessor_check"],
        "differs_from_predecessor"
    );
    assert!(report["limitations"]
        .as_array()
        .expect("limitations")
        .contains(&json!("replay_base_not_predecessor")));

    // A job of another policy is evidence about that policy, not this one.
    let edited = finished_replay(
        router,
        &second,
        json!({ "source": "edits", "edits": [{
            "op": "insert", "section": "rules", "position": 0,
            "value": { "id": "everything", "path": "/**", "action": "deny" }
        }] }),
    )
    .await;
    let mut stale = evidence_body(2);
    stale["replay_job_id"] = edited["job_id"].clone();
    let (status, refused) = refusal(request_evidence(router, admin(), &stale).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_evidence_replay_binding_stale");

    // Publication 1 is not the document the first job replayed either.
    let mut older = evidence_body(1);
    older["replay_job_id"] = json!(job_id);
    let (status, refused) = refusal(request_evidence(router, admin(), &older).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_evidence_replay_binding_stale");

    // A job is its owner's alone, exactly as on the replay routes.
    let mut other = test_principal(&["admin"]);
    other.user_id = "another-operator".to_owned();
    let (status, refused) = refusal(request_evidence(router, Some(other), &body).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(refused["reason"], "policy_evidence_replay_job_not_found");
    let mut unknown = evidence_body(2);
    unknown["replay_job_id"] = json!("rpl_ffffffffffffffffffffffffffffffff");
    let (status, _) = refusal(request_evidence(router, admin(), &unknown).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_package_names_the_replay_window_cutoff_counts_transitions_and_shadow_projection() {
    let harness = harness();
    let router = &harness.router;
    let initial = live_etag(router).await;
    let first = put_policy(router, &first_document(), &initial).await;
    {
        let mut connection =
            rusqlite::Connection::open(&harness.audit_db.path).expect("audit log opens");
        audit::sqlite_sink::write_events(
            &mut connection,
            &[
                retained(&format!("/orders/{PATH_CANARY}")),
                retained("/orders/restricted"),
                retained("/public/a"),
            ],
        )
        .expect("retained events are written");
    }
    let from = (OffsetDateTime::now_utc() - time::Duration::hours(1))
        .format(&Rfc3339)
        .expect("a window bound formats");
    let projections = json!(["as_authored", "enforce_all_shadow"]);
    let job = finished_replay_with(
        router,
        &first,
        json!({ "source": "inline", "policy": second_document() }),
        json!({ "window": { "from": from }, "projections": projections }),
    )
    .await;
    publish_draft(router, &second_document(), &first).await;
    let mut body = evidence_body(2);
    body["replay_job_id"] = job["job_id"].clone();
    let response = request_evidence(router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let replay = json_body(response).await["report"]["replay"].clone();

    assert_eq!(replay["state"], "completed", "{}", replay["result"]);
    assert_eq!(replay["projections"], projections);
    // The job resolves the window when it is created: `from` in UTC as given,
    // and an open end closed at the creation time (`resolve_window`).
    assert_eq!(replay["window"]["from"], json!(from));
    let to = replay["window"]["to"].as_str().expect("the window end");
    let to = OffsetDateTime::parse(to, &Rfc3339).expect("the window end is RFC 3339");
    let from_time = OffsetDateTime::parse(&from, &Rfc3339).expect("the window start");
    assert!(from_time < to && to <= OffsetDateTime::now_utc());
    // The audit database is the test's own: its three rows are all there is.
    assert_eq!(replay["cutoff"]["high_water"], 3);
    assert_eq!(replay["cutoff"]["selected_records"], 3);
    let result = &replay["result"];
    assert_eq!(result["complete"], true);
    assert_eq!(result["limitations"], json!([]));
    let records = &result["records"];
    assert_eq!(records["selected"], 3, "{records}");
    assert_eq!(records["replayable"], 3, "{records}");
    assert_eq!(records["malformed"], 0, "{records}");
    assert_eq!(result["replayed"]["total"], 3);
    // Version 2 adds `lockdown`, which denies `/orders/restricted`; the
    // other two paths are allowed by both versions.
    let impact = &result["impact"]["projections"];
    let transitions = &impact["as_authored"]["http"]["transitions"];
    assert_eq!(transitions["newly_denied"], 1, "{transitions}");
    assert_eq!(transitions["unchanged_allow"], 2, "{transitions}");
    assert_eq!(transitions["newly_allowed"], 0, "{transitions}");
    assert_eq!(transitions["indeterminate"], 0, "{transitions}");
    assert_eq!(transitions["unsupported_context"], 0, "{transitions}");
    // No rule is shadowed, so enforcing the shadowed ones changes nothing.
    assert_eq!(
        impact["enforce_all_shadow"]["http"]["transitions"],
        *transitions
    );
}

#[tokio::test]
async fn optimize_binds_owned_replay_observations_to_both_policies() {
    let harness = harness();
    let router = &harness.router;
    let initial = live_etag(router).await;
    let base = put_policy(router, &second_document(), &initial).await;
    {
        let mut db = rusqlite::Connection::open(&harness.audit_db.path).unwrap();
        audit::sqlite_sink::write_events(&mut db, &[retained("/orders/restricted")]).unwrap();
    }
    let candidate = json!({"source": "inline", "policy": first_document()});
    let job = finished_replay(router, &base, candidate.clone()).await;
    let mut analysis = json!({"schema_version": "policy-analysis.v1", "base_etag": base,
        "candidate": candidate, "replay_job_id": job["job_id"]});
    let post = |principal, analysis: &Value| {
        send(
            router,
            policy_admin_request(
                Method::POST,
                POLICY_ANALYSES_ADMIN_ROUTE,
                principal,
                Some(analysis.to_string()),
                None,
            ),
        )
    };
    let response = post(admin(), &analysis).await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = json_body(response).await;
    let observed = &report["observed_replay"];
    let schema: Value = serde_json::from_str(include_str!(
        "../../docs/schemas/policy-analysis-results.v1.schema.json"
    ))
    .unwrap();
    jsonschema::validator_for(&schema)
        .unwrap()
        .validate(&report)
        .unwrap();
    assert_eq!(observed["proof_basis"], "bounded_replay");
    assert_eq!(observed["result_digest"], job["result_digest"]);
    assert_eq!(observed["window"], job["window"]);
    assert_eq!(observed["cutoff"]["selected_records"], 1);
    assert_eq!(
        observed["findings"],
        json!([
            {"code":"newly_allowed","count":1,"lane":"http","projection":"as_authored"},
            {"code":"newly_forwarded","count":1,"lane":"http","projection":"as_authored"}
        ])
    );
    assert!(!observed.to_string().contains("/orders"));
    assert!(!observed.to_string().contains(SUBJECT_CANARY));
    let mut shadow = second_document();
    shadow["rules"][1]["action"] = json!("shadow");
    let shadow = json!({"source": "inline", "policy": shadow});
    let replay = finished_replay(router, &base, shadow.clone()).await;
    let mut shadow_analysis = analysis.clone();
    shadow_analysis["candidate"] = shadow;
    shadow_analysis["replay_job_id"] = replay["job_id"].clone();
    let shadow_report = json_body(post(admin(), &shadow_analysis).await).await;
    assert_eq!(
        shadow_report["observed_replay"]["findings"],
        json!([
            {"code":"newly_forwarded","count":1,"lane":"http","projection":"as_authored"}
        ]),
        "a deny now shadowed forwards, while the logical decision remains deny"
    );
    for role in ["analyst-simulator", "analyst-auditor"] {
        assert_eq!(
            post(Some(test_principal(&[role])), &analysis)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let mut other = test_principal(&["admin"]);
    other.user_id = "other-analyst".to_owned();
    assert_eq!(
        post(Some(other), &analysis).await.status(),
        StatusCode::NOT_FOUND
    );
    analysis["candidate"] = json!({"source":"active"});
    assert_eq!(
        post(admin(), &analysis).await.status(),
        StatusCode::CONFLICT
    );
    // Publishing the very same candidate makes only the replay's base stale.
    let next = put_policy(router, &first_document(), &base).await;
    analysis["base_etag"] = json!(next);
    let (status, refused) = refusal(post(admin(), &analysis).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_analysis_replay_binding_stale");
    // A fresh identity comparison is readable and has no positive observations.
    let unchanged = finished_replay(router, &next, json!({"source":"active"})).await;
    analysis["replay_job_id"] = unchanged["job_id"].clone();
    let report = json_body(post(admin(), &analysis).await).await;
    assert_eq!(report["observed_replay"]["findings"], json!([]));
    assert_eq!(report["observed_replay"]["coverage"][0]["compared"], 1);
    analysis["format"] = json!("sarif");
    assert_eq!(
        post(admin(), &analysis).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

/// POST `analysis` as the admin and return the 200 report.
async fn analysis_report(router: &Router, analysis: &Value) -> Value {
    let response = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_ANALYSES_ADMIN_ROUTE,
            admin(),
            Some(analysis.to_string()),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

/// The report for `analysis` with its replay attached, checked against the
/// same request without one: the observations change nothing outside
/// `observed_replay`, claim no reachability, and carry no retained content.
async fn observed_beside_structural(router: &Router, analysis: &Value) -> Value {
    let report = analysis_report(router, analysis).await;
    let schema: Value = serde_json::from_str(include_str!(
        "../../docs/schemas/policy-analysis-results.v1.schema.json"
    ))
    .unwrap();
    assert!(
        jsonschema::validator_for(&schema)
            .unwrap()
            .validate(&report)
            .is_ok(),
        "the report validates against the result schema"
    );
    let mut structural_request = analysis.clone();
    structural_request
        .as_object_mut()
        .expect("an analysis request is an object")
        .remove("replay_job_id");
    let structural = analysis_report(router, &structural_request).await;
    assert!(structural.get("observed_replay").is_none());
    for member in ["findings", "summary", "complete", "limitations"] {
        // Compared without printing either side: a finding names policy content.
        assert!(
            report[member] == structural[member],
            "observations leave the report's {member} unchanged"
        );
    }
    let findings = report["findings"].as_array().expect("findings");
    assert!(
        findings
            .iter()
            .all(|finding| finding["proof_basis"] != "bounded_replay"),
        "no structural finding rests on the replay"
    );
    let observed = report["observed_replay"].clone();
    let serialized = observed.to_string();
    for absent in ["unreachable", "/orders", "/public", SUBJECT_CANARY] {
        assert!(
            !serialized.contains(absent),
            "observed_replay names no {} content",
            if absent == SUBJECT_CANARY {
                "subject"
            } else {
                "reachability or path"
            }
        );
    }
    observed
}

#[tokio::test]
async fn a_truncated_replay_keeps_its_limitations_and_adds_no_structural_finding() {
    let harness = harness();
    let router = &harness.router;
    let initial = live_etag(router).await;
    let base = put_policy(router, &second_document(), &initial).await;
    {
        // Scanned in id order: only the first row, the one whose decision the
        // candidate changes, fits a one-record limit.
        let mut db = rusqlite::Connection::open(&harness.audit_db.path).unwrap();
        audit::sqlite_sink::write_events(
            &mut db,
            &[
                retained("/orders/restricted"),
                retained("/public/a"),
                retained("/public/b"),
            ],
        )
        .unwrap();
    }
    let candidate = json!({"source": "inline", "policy": first_document()});
    let job =
        finished_replay_with(router, &base, candidate.clone(), json!({"max_records": 1})).await;
    let result = &job["result"];
    assert_eq!(result["complete"], false);
    assert_eq!(result["limitations"], json!(["scan_truncated"]));
    assert_eq!(result["records"]["selected"], 3);
    assert_eq!(result["records"]["scanned"], 1);

    let analysis = json!({"schema_version": "policy-analysis.v1", "base_etag": base,
        "candidate": candidate, "replay_job_id": job["job_id"]});
    let observed = observed_beside_structural(router, &analysis).await;
    assert_eq!(observed["complete"], false);
    assert_eq!(observed["limitations"], json!(["scan_truncated"]));
    assert_eq!(observed["proof_basis"], "bounded_replay");
    assert_eq!(observed["max_records"], 1);
    assert_eq!(observed["scanned"], 1);
    assert_eq!(observed["cutoff"]["selected_records"], 3);
    assert_eq!(observed["window"], job["window"]);
    assert_eq!(
        observed["findings"],
        json!([
            {"code":"newly_allowed","count":1,"lane":"http","projection":"as_authored"},
            {"code":"newly_forwarded","count":1,"lane":"http","projection":"as_authored"}
        ])
    );

    // Availability: a window with nothing retained is observed as no data,
    // never as proof that nothing reaches the policy.
    let empty = self::harness();
    let router = &empty.router;
    let initial = live_etag(router).await;
    let base = put_policy(router, &second_document(), &initial).await;
    let job = finished_replay_with(router, &base, candidate.clone(), json!({})).await;
    assert_eq!(job["state"], "completed_incomplete");
    assert_eq!(job["result"]["limitations"], json!(["no_data"]));
    let analysis = json!({"schema_version": "policy-analysis.v1", "base_etag": base,
        "candidate": candidate, "replay_job_id": job["job_id"]});
    let observed = observed_beside_structural(router, &analysis).await;
    assert_eq!(observed["complete"], false);
    assert_eq!(observed["limitations"], json!(["no_data"]));
    assert_eq!(observed["findings"], json!([]));
    assert_eq!(observed["scanned"], 0);
}

/// Version 2 with a copy of its `public` rule after it: a rule the analyzer
/// proves never decides a request.
fn analyzed_document() -> Value {
    let mut document = second_document();
    if let Some(rules) = document["rules"].as_array_mut() {
        rules.push(json!({
            "id": "public-copy",
            "methods": ["GET"],
            "path": "/public/**",
            "action": "allow"
        }));
    }
    document
}

/// `POST .../policy/analyses` of the live policy, as a reviewer runs it.
async fn analyze_active(router: &Router, etag: &str) -> Value {
    let response = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_ANALYSES_ADMIN_ROUTE,
            admin(),
            Some(
                json!({
                    "schema_version": "policy-analysis.v1",
                    "base_etag": etag,
                    "candidate": { "source": "active" },
                })
                .to_string(),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

/// Suppress `finding` of the analysis `report` of the live policy `etag`.
async fn suppress(router: &Router, etag: &str, report: &Value, finding: &Value) -> String {
    let expires_at = (OffsetDateTime::now_utc() + time::Duration::days(7))
        .format(&Rfc3339)
        .expect("formats");
    let response = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_ANALYSIS_SUPPRESSIONS_ADMIN_ROUTE,
            admin(),
            Some(
                json!({
                    "fingerprint": finding["fingerprint"],
                    "code": finding["code"],
                    "reason": REASON_CANARY,
                    "expires_at": expires_at,
                    "resource_snapshot_digest": report["resource_snapshot"]["digest"],
                })
                .to_string(),
            ),
            Some(etag),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    json_body(response).await["suppression_id"]
        .as_str()
        .expect("suppression id")
        .to_owned()
}

fn finding_with_code<'a>(findings: &'a Value, code: &str) -> &'a Value {
    findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["code"] == code)
        .unwrap_or_else(|| panic!("a {code} finding"))
}

async fn package_bytes(response: Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body should read")
        .to_vec()
}

/// The package without the one member that differs between two exports of
/// the same inputs.
fn without_generation_time(bytes: &[u8]) -> Value {
    let mut package: Value = serde_json::from_slice(bytes).expect("a package is JSON");
    package["generated_at"] = Value::Null;
    package
}

#[tokio::test]
async fn a_package_carries_the_analysis_and_a_markdown_rendering_bound_by_digest() {
    let harness = harness();
    let (_, second) = two_publications(&harness.router).await;
    let third = publish_draft(&harness.router, &analyzed_document(), &second).await;
    // A reviewer's analysis of the publication, now live, and a suppression
    // of its proven finding bound to it.
    let reviewed = analyze_active(&harness.router, &third).await;
    let duplicate = finding_with_code(&reviewed["findings"], "rule_unreachable").clone();
    let suppression_id = suppress(&harness.router, &third, &reviewed, &duplicate).await;

    let mut body = evidence_body(3);
    body["suite"] = suite();
    body["simulation"] = simulation();
    body["analysis"] = json!(true);
    let response = request_evidence(&harness.router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, POLICY_EVIDENCE_CANDIDATE_KIND_HEADER),
        "publication"
    );
    assert_eq!(header(&response, "cache-control"), "no-store");
    let digest = header(&response, POLICY_EVIDENCE_DIGEST_HEADER);
    let bytes = package_bytes(response).await;
    let text = String::from_utf8(bytes.clone()).expect("a package is UTF-8");
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY, REASON_CANARY] {
        assert!(!text.contains(canary), "{canary} is not repeated");
    }
    let package: Value = serde_json::from_slice(&bytes).expect("a package is JSON");
    let manifest = package["manifest"].as_array().expect("manifest");
    assert_eq!(
        manifest
            .iter()
            .map(|entry| entry["name"].clone())
            .collect::<Vec<_>>(),
        vec![json!("report"), json!("analysis"), json!("report_markdown")]
    );
    assert_eq!(manifest[0]["digest"], json!(digest));

    // The artifact is the analyzer's own report of the same document: the
    // same findings and fingerprints, its suppression applied, no base.
    let analysis = &package["analysis"];
    assert_eq!(
        manifest[1]["digest"],
        json!(crate::canonical_json::semantic_digest(
            crate::policy_evidence::ANALYSIS_MEDIA_TYPE,
            "policy-analysis-results.v1",
            analysis
        )
        .expect("digest"))
    );
    assert!(analysis.get("base").is_none());
    assert_eq!(analysis["analyzed"]["source"], "revision");
    assert_eq!(analysis["analyzed"]["version"], 3);
    assert_eq!(analysis["analyzed"]["etag"], json!(third));
    assert_eq!(
        analysis["findings"].as_array().map(Vec::len),
        reviewed["findings"].as_array().map(Vec::len)
    );
    let packaged = finding_with_code(&analysis["findings"], "rule_unreachable");
    assert_eq!(packaged["fingerprint"], duplicate["fingerprint"]);
    assert_eq!(packaged["suppression"]["state"], "suppressed");
    assert_eq!(
        packaged["suppression"]["suppression_id"],
        json!(suppression_id)
    );
    assert_eq!(analysis["resource_snapshot"], reviewed["resource_snapshot"]);

    let report = &package["report"];
    assert_eq!(report["analysis"]["artifact"], manifest[1]);
    assert_eq!(report["analysis"]["complete"], true);
    assert_eq!(
        report["analysis"]["suppressions"],
        json!({ "available": true, "records": 1 })
    );
    let summarized = finding_with_code(&report["analysis"]["findings"], "rule_unreachable");
    assert_eq!(summarized["proof_basis"], "proven");
    assert_eq!(summarized["element"]["id"], "public-copy");
    assert_eq!(summarized["suppression"]["state"], "suppressed");
    assert_eq!(report["limitations"], json!(["replay_not_included"]));

    // The Markdown: the report's own rendering, bound by its digest.
    let markdown = package["report_markdown"].as_str().expect("Markdown");
    let report_bytes = crate::canonical_json::canonical_json_bytes(report).expect("canonical");
    assert_eq!(
        crate::policy_evidence::markdown::render(&report_bytes).expect("renders"),
        markdown
    );
    assert_eq!(
        manifest[2]["digest"],
        json!(crate::canonical_json::source_digest(
            crate::policy_evidence::MARKDOWN_MEDIA_TYPE,
            crate::policy_evidence::MARKDOWN_SCHEMA_VERSION,
            markdown.as_bytes()
        ))
    );
    assert!(markdown.contains(crate::policy_evidence::TRUST_STATEMENT));

    let exports = wait_for_exports(&harness.capture, 1).await;
    let payload = &exports[0].payload;
    assert_eq!(payload["candidate_kind"], "publication");
    assert_eq!(payload["publication_version"], 3);
    assert_eq!(payload["analysis_included"], true);
    assert_eq!(payload["analysis_digest"], manifest[1]["digest"]);
    assert_eq!(payload["markdown_digest"], manifest[2]["digest"]);
    let payload_text = payload.to_string();
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY, REASON_CANARY] {
        assert!(!payload_text.contains(canary), "{canary} is not recorded");
    }

    // The same inputs again: the same bytes, but for when they were made.
    let again = request_evidence(&harness.router, admin(), &body).await;
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(
        without_generation_time(&package_bytes(again).await),
        without_generation_time(&bytes)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_packages_are_byte_identical_but_for_when_they_were_generated() {
    let harness = harness();
    let (_, second) = two_publications(&harness.router).await;
    publish_draft(&harness.router, &analyzed_document(), &second).await;
    let mut body = evidence_body(3);
    body["suite"] = suite();
    body["simulation"] = simulation();
    body["analysis"] = json!(true);

    // As many callers as the replica assembles at once, each on its own
    // blocking worker.
    let requests = (0..MAX_CONCURRENT_POLICY_EVIDENCE)
        .map(|index| {
            let router = harness.router.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let mut caller = test_principal(&["admin"]);
                caller.user_id = format!("evidence-concurrent-{index}");
                let response = request_evidence(&router, Some(caller), &body).await;
                assert_eq!(response.status(), StatusCode::OK);
                package_bytes(response).await
            })
        })
        .collect::<Vec<_>>();
    let mut packages = Vec::new();
    for request in requests {
        packages.push(without_generation_time(
            &request.await.expect("the request task finishes"),
        ));
    }
    let sequential = request_evidence(&harness.router, admin(), &body).await;
    assert_eq!(sequential.status(), StatusCode::OK);
    let sequential = without_generation_time(&package_bytes(sequential).await);
    for package in &packages {
        assert_eq!(package, &sequential, "byte-identical but for generated_at");
    }
}

/// Save `document` as a draft on `base`: its id and draft ETag.
async fn create_draft(router: &Router, document: &Value, base: &str) -> (String, String) {
    let created = send(
        router,
        policy_admin_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            admin(),
            Some(json!({ "policy": document }).to_string()),
            Some(base),
        ),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let draft_etag = policy_etag_header(&created);
    let draft = json_body(created).await;
    (
        draft["draft_id"].as_str().expect("draft id").to_owned(),
        draft_etag,
    )
}

fn draft_body(draft_id: &str, draft_etag: &str) -> Value {
    json!({
        "schema_version": "policy-evidence-request.v1",
        "draft": { "draft_id": draft_id, "draft_etag": draft_etag }
    })
}

#[tokio::test]
async fn a_draft_package_is_read_as_its_owner_at_its_pinned_etag_and_never_as_a_publication() {
    let harness = harness();
    let router = &harness.router;
    let (_, second) = two_publications(router).await;
    let (draft_id, draft_etag) = create_draft(router, &analyzed_document(), &second).await;

    let mut body = draft_body(&draft_id, &draft_etag);
    body["suite"] = suite();
    body["simulation"] = simulation();
    body["analysis"] = json!(true);
    let response = request_evidence(router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, POLICY_EVIDENCE_CANDIDATE_KIND_HEADER),
        "draft"
    );
    assert_eq!(
        header(&response, "content-disposition"),
        "attachment; filename=\"policy-draft-evidence.json\""
    );
    assert_eq!(header(&response, "cache-control"), "no-store");
    let bytes = package_bytes(response).await;
    let text = String::from_utf8(bytes.clone()).expect("a package is UTF-8");
    for canary in [ACTOR_CANARY, SUBJECT_CANARY, PATH_CANARY] {
        assert!(!text.contains(canary), "{canary} is not repeated");
    }
    let package: Value = serde_json::from_slice(&bytes).expect("a package is JSON");
    let report = &package["report"];
    assert_eq!(report["candidate_kind"], "draft");
    assert!(report.get("publication").is_none());
    assert!(report.get("approval").is_none());
    assert_eq!(report["draft"]["draft_id"], json!(draft_id));
    assert_eq!(report["draft"]["revision"], 1);
    assert_eq!(report["draft"]["draft_etag"], json!(draft_etag));
    assert_eq!(report["draft"]["base"]["source"], "active");
    assert_eq!(report["draft"]["base"]["policy"]["etag"], json!(second));
    assert_eq!(
        report["trust"]["statement"],
        crate::policy_evidence::DRAFT_TRUST_STATEMENT
    );
    assert_eq!(report["tests"]["results"]["policy"]["source"], "draft");
    assert_eq!(report["simulation"]["base"], json!({ "etag": second }));
    assert_eq!(report["simulation"]["candidate"]["draft_revision"], 1);
    assert_eq!(package["analysis"]["analyzed"]["source"], "draft");
    assert_eq!(package["analysis"]["analyzed"]["draft_id"], json!(draft_id));
    finding_with_code(&report["analysis"]["findings"], "rule_unreachable");
    let markdown = package["report_markdown"].as_str().expect("Markdown");
    assert!(markdown.contains(crate::policy_evidence::DRAFT_TRUST_STATEMENT));
    assert!(!markdown.contains(crate::policy_evidence::TRUST_STATEMENT));

    let exports = wait_for_exports(&harness.capture, 1).await;
    let payload = &exports[0].payload;
    assert_eq!(payload["candidate_kind"], "draft");
    assert_eq!(payload["draft_id"], json!(draft_id));
    assert_eq!(payload["draft_revision"], 1);
    assert!(payload.get("publication_version").is_none());

    // Packaging read the draft and wrote nothing: the draft and the live
    // policy are where they were.
    let read = send(
        router,
        policy_admin_request(
            Method::GET,
            &format!("{POLICY_DRAFTS_ADMIN_ROUTE}/{draft_id}"),
            admin(),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(policy_etag_header(&read), draft_etag);
    assert_eq!(live_etag(router).await, second);

    // Owner-scoped: another principal's request finds no such draft.
    let mut other = test_principal(&["admin"]);
    other.user_id = "another-operator".to_owned();
    let (status, refused) =
        refusal(request_evidence(router, Some(other), &draft_body(&draft_id, &draft_etag)).await)
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(refused["reason"], "policy_draft_not_found");

    // Pinned: a draft ETag the draft no longer has is stale.
    let stale = format!("\"sha256:{}\"", "0".repeat(64));
    let (status, refused) =
        refusal(request_evidence(router, admin(), &draft_body(&draft_id, &stale)).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(refused["reason"], "policy_draft_stale");

    // And bound to what it would replace: once the live policy moves, the
    // draft is not rebased into a package.
    put_policy(router, &first_document(), &second).await;
    let (status, refused) =
        refusal(request_evidence(router, admin(), &draft_body(&draft_id, &draft_etag)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_draft_base_stale");

    // A request names one candidate.
    let mut both = draft_body(&draft_id, &draft_etag);
    both["publication"] = json!({ "version": 2 });
    let (status, refused) = refusal(request_evidence(router, admin(), &both).await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["reason"], "policy_evidence_invalid");
    // Refusals left no export record behind the one served package.
    assert_eq!(exported_events(&harness.capture).len(), 1);
}

/// The run owner every principal of these tests is.
fn admin_owner() -> storage::policy_evidence_runs::PolicyEvidenceRunOwner {
    policy_evidence_run_owner(&admin().expect("a principal"))
}

fn evidence_run_store(policy: &TempPolicyFile) -> storage::SqlitePolicyEvidenceRunStore {
    storage::SqlitePolicyEvidenceRunStore::open(default_policy_history_sqlite_path(
        &policy.path.to_string_lossy(),
    ))
    .expect("the history database should open")
}

/// The owner's unexpired runs in the history database beside `policy`,
/// read through a store of its own, newest first.
async fn stored_runs(
    policy: &TempPolicyFile,
    owner: &storage::policy_evidence_runs::PolicyEvidenceRunOwner,
) -> Vec<storage::policy_evidence_runs::PolicyEvidenceRunSummary> {
    let store = evidence_run_store(policy);
    storage::PolicyEvidenceRunStore::list(&store, owner)
        .await
        .expect("the runs should list")
}

/// The headers today's callers read, then the two a stored run adds, in the
/// order a package response sends them.
const PACKAGE_HEADERS: [&str; 8] = [
    "content-type",
    "cache-control",
    "content-disposition",
    POLICY_EVIDENCE_COMPLETENESS_HEADER,
    POLICY_EVIDENCE_DIGEST_HEADER,
    POLICY_EVIDENCE_CANDIDATE_KIND_HEADER,
    POLICY_EVIDENCE_RUN_ID_HEADER,
    POLICY_EVIDENCE_RUN_EXPIRES_AT_HEADER,
];

/// The package headers a response carries, in the order it carries them.
fn package_headers(response: &Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .filter(|(name, _)| PACKAGE_HEADERS.contains(&name.as_str()))
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().expect("a text header").to_owned(),
            )
        })
        .collect()
}

fn is_run_id(value: &str) -> bool {
    value.strip_prefix("evr_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[tokio::test]
async fn a_package_is_stored_as_a_run_and_answers_with_its_id() {
    let harness = harness();
    let router = &harness.router;
    two_publications(router).await;

    let first = request_evidence(router, admin(), &evidence_body(2)).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_headers = package_headers(&first);
    let names = first_headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names, PACKAGE_HEADERS,
        "six headers as today, then the two new ones"
    );
    let run_id = header(&first, POLICY_EVIDENCE_RUN_ID_HEADER);
    assert!(is_run_id(&run_id), "{run_id}");
    let expires_at = header(&first, POLICY_EVIDENCE_RUN_EXPIRES_AT_HEADER);
    assert!(expires_at.ends_with('Z'), "{expires_at}");
    let expires_at = OffsetDateTime::parse(&expires_at, &Rfc3339)
        .expect("the expiry is RFC 3339")
        .unix_timestamp();
    let first_bytes = package_bytes(first).await;

    // The same request again: a new run, and otherwise the response today's
    // callers already get.
    let second = request_evidence(router, admin(), &evidence_body(2)).await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_headers = package_headers(&second);
    let second_run_id = header(&second, POLICY_EVIDENCE_RUN_ID_HEADER);
    assert!(is_run_id(&second_run_id), "{second_run_id}");
    assert_ne!(second_run_id, run_id, "every package is a run of its own");
    assert_eq!(first_headers[..6], second_headers[..6]);
    let second_bytes = package_bytes(second).await;
    assert_eq!(
        without_generation_time(&first_bytes),
        without_generation_time(&second_bytes)
    );

    let exports = wait_for_exports(&harness.capture, 2).await;
    assert_eq!(exports[0].payload["run_id"], json!(run_id));
    assert_eq!(exports[1].payload["run_id"], json!(second_run_id));

    // The run is the exact bytes served, owned by the caller, for one hour.
    let store = evidence_run_store(&harness._policy);
    let record = storage::PolicyEvidenceRunStore::get(&store, &admin_owner(), &run_id)
        .await
        .expect("the store should read")
        .expect("the run is stored for its owner");
    assert_eq!(record.package, first_bytes);
    assert_eq!(record.summary.expires_at, expires_at);
    assert_eq!(
        record.summary.expires_at - record.summary.created_at,
        60 * 60
    );
    assert_eq!(record.summary.candidate_kind, "publication");
    assert_eq!(record.summary.publication_version, Some(2));
    assert_eq!(record.summary.idempotency_key, None);
    assert_eq!(
        record.summary.sections,
        storage::policy_evidence_runs::EvidenceRunSections::default()
    );
    assert_eq!(stored_runs(&harness._policy, &admin_owner()).await.len(), 2);

    // Its owner fetches it again: the same bytes under the same eight
    // headers, the expiry included.
    let fetched = fetch_run(router, admin(), &run_id).await;
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(package_headers(&fetched), first_headers);
    assert_eq!(package_bytes(fetched).await, first_bytes);
}

fn run_path(run_id: &str) -> String {
    format!("{EVIDENCE}/{run_id}")
}

async fn fetch_run(router: &Router, principal: Option<auth::Principal>, run_id: &str) -> Response {
    send(
        router,
        policy_admin_request(Method::GET, &run_path(run_id), principal, None, None),
    )
    .await
}

fn retrieved_events(events: Vec<audit::AuditEvent>) -> Vec<audit::AuditEvent> {
    events
        .into_iter()
        .filter(|event| event.event_type == audit::event::POLICY_EVIDENCE_RETRIEVED)
        .collect()
}

/// Audit delivery is asynchronous: wait, bounded, for `count` retrievals.
async fn wait_for_retrievals(
    capture: &audit::sink::tests::CaptureSink,
    count: usize,
) -> Vec<audit::AuditEvent> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let events = retrieved_events(capture.events());
            if events.len() >= count {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the retrieval records should be delivered")
}

/// The history database the run store of these tests writes.
fn history_database(policy: &TempPolicyFile) -> std::path::PathBuf {
    default_policy_history_sqlite_path(&policy.path.to_string_lossy())
}

/// A response as another request would see it: its status, its headers but
/// the per-request ones (the date, the request id and a fresh CSRF cookie),
/// and its body.
async fn as_seen(response: Response) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "date" | "x-request-id" | "set-cookie"))
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().expect("a text header").to_owned(),
            )
        })
        .collect();
    (status, headers, package_bytes(response).await)
}

/// The permission a `403` names.
fn denied_permission(response: &Response) -> Option<String> {
    response
        .extensions()
        .get::<middleware::decision::PolicyDecision>()
        .and_then(|decision| decision.permission.clone())
}

#[tokio::test]
async fn a_stored_run_is_fetched_only_by_its_owner() {
    let harness = harness();
    let router = &harness.router;
    two_publications(router).await;
    let response = request_evidence(router, admin(), &evidence_body(2)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);

    // Another subject, and the owner's subject under another issuer.
    let mut other_subject = test_principal(&["admin"]);
    other_subject.user_id = "another-operator".to_owned();
    other_subject.email = None;
    let mut other_issuer = admin().expect("a principal");
    other_issuer.issuer = Some("https://other-issuer.example.test".to_owned());
    for principal in [&other_subject, &other_issuer] {
        assert_ne!(policy_evidence_run_owner(principal), admin_owner());
    }

    // A malformed id, an id nobody holds and another owner's run are one
    // and the same answer.
    let not_found = as_seen(fetch_run(router, admin(), "not-an-id").await).await;
    assert_eq!(not_found.0, StatusCode::NOT_FOUND);
    assert!(not_found
        .1
        .contains(&("cache-control".to_owned(), "no-store".to_owned())));
    assert_eq!(
        serde_json::from_slice::<Value>(&not_found.2).expect("a JSON refusal"),
        json!({
            "error": "policy evidence run was not found",
            "reason": "policy_evidence_run_not_found"
        })
    );
    let unheld = storage::policy_evidence_runs::new_policy_evidence_run_id().expect("an id");
    assert_eq!(
        as_seen(fetch_run(router, admin(), &unheld).await).await,
        not_found
    );
    for principal in [&other_subject, &other_issuer] {
        assert_eq!(
            as_seen(fetch_run(router, Some(principal.clone()), &run_id).await).await,
            not_found,
            "{:?} does not own the run",
            principal.issuer
        );
    }
    let fetched = fetch_run(router, admin(), &run_id).await;
    assert_eq!(fetched.status(), StatusCode::OK);

    // Expired: gone for its owner, and still not found for everyone else.
    super::admin_policy_evidence_runs_tests::expire_run(
        &history_database(&harness._policy),
        &run_id,
    );
    for principal in [&other_subject, &other_issuer] {
        assert_eq!(
            as_seen(fetch_run(router, Some(principal.clone()), &run_id).await).await,
            not_found
        );
    }
    let gone = fetch_run(router, admin(), &run_id).await;
    assert_eq!(gone.status(), StatusCode::GONE);
    assert_eq!(header(&gone, "cache-control"), "no-store");
    let (_, body) = refusal(gone).await;
    assert_eq!(
        body,
        json!({
            "error": "policy evidence run has expired",
            "reason": "policy_evidence_run_expired"
        })
    );

    // Only the owner's one fetch was recorded: the one event is the owner's,
    // so no foreign fetch's event can stand in for it, and no second event
    // follows.
    let retrievals = wait_for_retrievals(&harness.capture, 1).await;
    assert_eq!(retrievals.len(), 1);
    assert_eq!(retrievals[0].payload["run_id"], json!(run_id));
    let owner = admin().expect("a principal");
    let actor = retrievals[0]
        .actor
        .as_ref()
        .expect("the event names its actor");
    assert_eq!(
        (actor.user_id.as_str(), actor.issuer.as_deref()),
        (owner.user_id.as_str(), owner.issuer.as_deref())
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(retrieved_events(harness.capture.events()).len(), 1);
}

#[tokio::test]
async fn a_draft_run_is_fetched_with_its_draft_headers() {
    let harness = harness();
    let router = &harness.router;
    let (_, second) = two_publications(router).await;
    let (draft_id, draft_etag) = create_draft(router, &analyzed_document(), &second).await;
    let response = request_evidence(router, admin(), &draft_body(&draft_id, &draft_etag)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let exported = package_headers(&response);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);
    let bytes = package_bytes(response).await;

    let fetched = fetch_run(router, admin(), &run_id).await;
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(
        header(&fetched, POLICY_EVIDENCE_CANDIDATE_KIND_HEADER),
        "draft"
    );
    assert_eq!(
        header(&fetched, "content-disposition"),
        "attachment; filename=\"policy-draft-evidence.json\""
    );
    assert_eq!(package_headers(&fetched), exported);
    assert_eq!(package_bytes(fetched).await, bytes);

    let retrievals = wait_for_retrievals(&harness.capture, 1).await;
    let payload = &retrievals[0].payload;
    assert_eq!(payload["candidate_kind"], "draft");
    assert_eq!(payload["draft_id"], json!(draft_id));
    assert_eq!(payload["draft_revision"], 1);
    assert!(payload.get("publication_version").is_none());
}

#[tokio::test]
async fn a_fetch_rechecks_each_stored_sections_permission() {
    let harness = harness();
    let router = &harness.router;
    two_publications(router).await;
    let mut body = evidence_body(2);
    body["suite"] = suite();
    body["simulation"] = simulation();
    body["analysis"] = json!(true);
    let response = request_evidence(router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);

    // The owner's subject each time, short of one permission the stored
    // package's sections or every package needs.
    for (roles, missing) in [
        (
            &["evidence-reader", "analyst-auditor"][..],
            ADMIN_POLICY_SIMULATE_PERMISSION,
        ),
        (&["evidence-simulator"][..], ADMIN_POLICY_ANALYZE_PERMISSION),
        (
            &["analyst-simulator"][..],
            ADMIN_POLICY_EVIDENCE_READ_PERMISSION,
        ),
    ] {
        let refused = fetch_run(router, principal(roles), &run_id).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{roles:?}");
        assert_eq!(
            denied_permission(&refused).as_deref(),
            Some(missing),
            "{roles:?}"
        );
        assert_eq!(header(&refused, "cache-control"), "no-store");
    }
    let fetched = fetch_run(router, admin(), &run_id).await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let retrievals = wait_for_retrievals(&harness.capture, 1).await;
    assert_eq!(retrievals.len(), 1, "refused fetches are not recorded");
    let payload = &retrievals[0].payload;
    assert_eq!(payload["tests_included"], true);
    assert_eq!(payload["simulation_included"], true);
    assert_eq!(payload["analysis_included"], true);
    assert_eq!(payload["replay_included"], false);
}

#[tokio::test]
async fn every_retrieval_is_audited_and_none_is_released_unrecorded() {
    let sink = audit::sink::tests::DurableCaptureSink::new();
    let audit_log = audit::AuditLog::new_required(
        Arc::new(sink.clone()) as Arc<dyn audit::AuditSink>,
        Duration::from_secs(2),
    );
    let policy = policy_file();
    let audit_db = TempDb::new("policy-evidence-retrievals");
    let router = evidence_router(audit_log, &policy, &audit_db);
    two_publications(&router).await;
    let mut body = evidence_body(2);
    body["suite"] = suite();
    body["simulation"] = simulation();
    let response = request_evidence(&router, admin(), &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);
    let digest = header(&response, POLICY_EVIDENCE_DIGEST_HEADER);
    let completeness = header(&response, POLICY_EVIDENCE_COMPLETENESS_HEADER);
    let expires_at = header(&response, POLICY_EVIDENCE_RUN_EXPIRES_AT_HEADER);
    let bytes = package_bytes(response).await;

    for _ in 0..2 {
        let fetched = fetch_run(&router, admin(), &run_id).await;
        assert_eq!(fetched.status(), StatusCode::OK);
        assert_eq!(package_bytes(fetched).await, bytes);
    }
    let retrievals = retrieved_events(sink.events());
    assert_eq!(retrievals.len(), 2, "every fetch is recorded");
    for event in &retrievals {
        let payload = &event.payload;
        assert_eq!(payload["run_id"], json!(run_id));
        assert_eq!(payload["candidate_kind"], "publication");
        assert_eq!(payload["publication_version"], 2);
        assert_eq!(payload["report_digest"], json!(digest));
        assert_eq!(payload["completeness"], json!(completeness));
        assert_eq!(payload["tests_included"], true);
        assert_eq!(payload["simulation_included"], true);
        assert_eq!(payload["analysis_included"], false);
        assert_eq!(payload["package_bytes"], bytes.len());
        assert_eq!(payload["expires_at"], json!(expires_at));
        for member in [
            "policy_etag",
            "request_digest",
            "package_digest",
            "created_at",
        ] {
            assert!(payload[member].is_string(), "{member}");
        }
        // Identifiers and digests only: never the package or a case.
        for member in ["report", "manifest", "package", "report_markdown"] {
            assert!(payload.get(member).is_none(), "{member} is not recorded");
        }
        let text = payload.to_string();
        for absent in ["restricted-is-closed", PATH_CANARY, SUBJECT_CANARY] {
            assert!(!text.contains(absent), "{absent} is not recorded");
        }
    }

    sink.set(audit::sink::tests::DurableBehaviour::Refuse);
    let refused = fetch_run(&router, admin(), &run_id).await;
    assert_eq!(header(&refused, "cache-control"), "no-store");
    let (status, body) = refusal(refused).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        json!({
            "error": "the evidence retrieval could not be recorded; no package was released",
            "reason": "policy_evidence_audit_unavailable"
        })
    );
}

#[tokio::test]
async fn an_idempotency_key_is_refused_and_stores_nothing() {
    let harness = harness();
    let router = &harness.router;
    two_publications(router).await;

    let mut request = policy_admin_request(
        Method::POST,
        EVIDENCE,
        admin(),
        Some(evidence_body(2).to_string()),
        None,
    );
    request.headers_mut().insert(
        HeaderName::from_static("idempotency-key"),
        HeaderValue::from_static("evidence-retry-1"),
    );
    let (status, body) = refusal(send(router, request).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "idempotency_key_unsupported");

    let mut keyed = evidence_body(2);
    keyed["idempotency_key"] = json!("evidence-retry-1");
    let (status, body) = refusal(request_evidence(router, admin(), &keyed).await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["reason"], "policy_evidence_invalid");

    assert!(stored_runs(&harness._policy, &admin_owner())
        .await
        .is_empty());
    assert!(exported_events(&harness.capture).is_empty());
}

#[tokio::test]
async fn an_unstorable_owner_is_refused_before_evaluation() {
    let harness = harness();
    let router = &harness.router;
    two_publications(router).await;

    // Authentication refuses an empty or over-long subject before this
    // route runs; a NUL is the one shape that reaches it and that migration
    // 38 cannot store.
    let mut unstorable = test_principal(&["admin"]);
    unstorable.user_id = "evidence-runs\0subject".to_owned();
    unstorable.email = None;
    let (status, body) =
        refusal(request_evidence(router, Some(unstorable), &evidence_body(2)).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reason"], "policy_evidence_runs_unavailable");
    assert!(body.get("report").is_none(), "no package was released");

    // A storable caller is answered, so the refusal above was the owner's.
    let response = request_evidence(router, admin(), &evidence_body(2)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);
    let exports = wait_for_exports(&harness.capture, 1).await;
    assert_eq!(exports.len(), 1, "the refused request emitted no export");
    assert_eq!(exports[0].payload["run_id"], json!(run_id));
}

/// The caller of the canary tests: the admin, named by the actor canary and
/// carrying the email canary.
fn canary_principal() -> Option<auth::Principal> {
    let mut principal = test_principal(&["admin"]);
    principal.user_id = ACTOR_CANARY.to_owned();
    principal.email = Some(EMAIL_CANARY.to_owned());
    Some(principal)
}

/// `policy_admin_request` with the credential, cookie and user agent
/// canaries in its headers, the credential replacing the test token.
fn canary_request(
    method: Method,
    uri: &str,
    principal: Option<auth::Principal>,
    body: Option<String>,
) -> Request<Body> {
    let mut request = policy_admin_request(method, uri, principal, body, None);
    let headers = request.headers_mut();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {CREDENTIAL_CANARY}")).expect("a header value"),
    );
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("session={COOKIE_CANARY}")).expect("a header value"),
    );
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static(USER_AGENT_CANARY),
    );
    request
}

/// A retained request record carrying the request id, source address, actor,
/// email and user agent canaries.
fn canary_retained(path: &str) -> audit::AuditEvent {
    audit::AuditEvent::new(
        "http.request_observed",
        REQUEST_ID_CANARY,
        SOURCE_IP_CANARY,
        Some(audit::Actor {
            user_id: SUBJECT_CANARY.to_owned(),
            issuer: None,
            email: Some(EMAIL_CANARY.to_owned()),
            roles: Some(vec!["orders-reader".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        }),
        json!({
            "method": "GET",
            "path": path,
            "status": 200,
            "policy_decision": "allowed",
            "routing_context_known": true,
        }),
    )
    .with_user_agent(USER_AGENT_CANARY)
}

/// Version 2 with a declared tool whose rule reads an argument, so a tool
/// case's argument is decided rather than refused as an unknown tool. The
/// replayed HTTP paths are untouched by tool rules.
fn canary_second_document() -> Value {
    let mut document = second_document();
    document["tools"] = json!({ "reports.export": {} });
    if let Some(rules) = document["rules"].as_array_mut() {
        rules.push(json!({
            "id": "no-eu-exports",
            "tool_name": "reports.export",
            "action": "deny",
            "conditions": { "tool_argument": { "pointer": "/region", "in": ["eu"] } }
        }));
        rules.push(
            json!({ "id": "exports-open", "tool_name": "reports.export", "action": "allow" }),
        );
    }
    document
}

/// An HTTP case stating header, query and source address facts, an egress
/// case naming the host canary and a tool case with the argument canary.
fn canary_cases() -> [Value; 3] {
    [
        json!({
            "id": "stated-facts",
            "kind": "http",
            "request": { "method": "GET", "path": "/orders/7" },
            "principal": orders_reader(),
            "facts": {
                "headers": { "x-environment": [HEADER_CANARY] },
                "query": { "format": [CASE_QUERY_CANARY] },
                "source_ip": CASE_SOURCE_IP_CANARY
            }
        }),
        json!({
            "id": "egress-host",
            "kind": "egress",
            "destination": { "scheme": "https", "host": EGRESS_HOST_CANARY, "port": 443 }
        }),
        json!({
            "id": "tool-argument",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": "anonymous",
            "facts": { "arguments": { "region": ARGUMENT_CANARY } }
        }),
    ]
}

fn canary_suite() -> Value {
    let mut suite = suite();
    let expectations = [
        json!({ "logical": "allow" }),
        // Never compared: this harness configures no egress controls, so the
        // egress case ends incomplete (`missing_egress_controls`) before any
        // evaluator decides its host. A well-formed placeholder, not a value
        // an evaluator was seen to decide.
        json!({ "logical": "deny", "reason": "host_not_allowed" }),
        json!({ "logical": "allow", "matched": { "rule": "exports-open" } }),
    ];
    let cases = suite["cases"].as_array_mut().expect("cases");
    for (mut case, expect) in canary_cases().into_iter().zip(expectations) {
        case["expect"] = expect;
        cases.push(case);
    }
    suite
}

fn canary_simulation() -> Value {
    let mut simulation = simulation();
    let cases = simulation["cases"].as_array_mut().expect("cases");
    cases.push(json!({
        "id": "path-order",
        "kind": "http",
        "request": { "method": "GET", "path": format!("/orders/{PATH_CANARY}") },
        "principal": orders_reader()
    }));
    cases.extend(canary_cases());
    simulation
}

/// No canary in any captured log line or rendered metric; a failure names
/// every canary that leaked and prints only the lines that carry it.
fn assert_no_canary_logged_or_rendered(canaries: &[&str], logged: &str, rendered: &str) {
    let mut leaks = Vec::new();
    for canary in canaries {
        for (place, text) in [("a log line", logged), ("a metric", rendered)] {
            let lines = text
                .lines()
                .filter(|line| line.contains(canary))
                .collect::<Vec<_>>();
            if !lines.is_empty() {
                leaks.push(format!("{canary} reached {place}: {lines:#?}"));
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// No canary in an answer of an evidence route. A package is one line of
/// canonical JSON, so a failure names the canary and the answer and prints
/// only the text around each place it occurs.
fn assert_no_canary_answered(canaries: &[&str], answer: &str, text: &str) {
    for canary in canaries {
        let around = text
            .match_indices(canary)
            .map(|(at, _)| {
                let mut start = at.saturating_sub(80);
                while !text.is_char_boundary(start) {
                    start -= 1;
                }
                let mut end = (at + canary.len() + 80).min(text.len());
                while !text.is_char_boundary(end) {
                    end += 1;
                }
                &text[start..end]
            })
            .collect::<Vec<_>>();
        assert!(around.is_empty(), "{canary} reached {answer}: {around:#?}");
    }
}

/// POST `body` as the canary caller, fetch the run it stored and list the
/// caller's runs: each of the three evidence routes answered, and none of
/// `canaries` is in the package or the list. The package.
async fn canary_package_fetched_and_listed(
    router: &Router,
    body: &Value,
    canaries: &[&str],
) -> Vec<u8> {
    let response = send(
        router,
        canary_request(
            Method::POST,
            EVIDENCE,
            canary_principal(),
            Some(body.to_string()),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = header(&response, POLICY_EVIDENCE_RUN_ID_HEADER);
    let bytes = package_bytes(response).await;
    assert_no_canary_answered(
        canaries,
        "the package",
        std::str::from_utf8(&bytes).expect("a package is UTF-8"),
    );
    let fetched = send(
        router,
        canary_request(Method::GET, &run_path(&run_id), canary_principal(), None),
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(package_bytes(fetched).await, bytes, "the stored package");
    let listed = send(
        router,
        canary_request(Method::GET, EVIDENCE, canary_principal(), None),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = json_body(listed).await;
    assert_no_canary_answered(canaries, "the list", &listed.to_string());
    assert!(
        listed["runs"]
            .as_array()
            .expect("runs")
            .iter()
            .any(|run| run["run_id"] == run_id.as_str()),
        "the list names the run: {listed}"
    );
    bytes
}

/// The three evidence routes, driven with a canary in every input that can
/// reach them, keep each one out of every log line at every level and out of
/// the metrics. The router is built inside the capture, so its replay worker
/// and store calls are captured too. Authentication is off in this harness,
/// so the credential and cookie canaries cover only the layers behind it.
/// Out of scope: audit records (they name the actor by design), `log`-crate
/// records and the audit writer's own thread, which the capture cannot see.
#[test]
fn the_evidence_routes_keep_every_canary_out_of_logs_and_metrics() {
    let canaries = [
        ACTOR_CANARY,
        EMAIL_CANARY,
        CREDENTIAL_CANARY,
        COOKIE_CANARY,
        USER_AGENT_CANARY,
        SUBJECT_CANARY,
        PATH_CANARY,
        QUERY_CANARY,
        CASE_QUERY_CANARY,
        ARGUMENT_CANARY,
        REQUEST_ID_CANARY,
        SOURCE_IP_CANARY,
        CASE_SOURCE_IP_CANARY,
        HEADER_CANARY,
        REFUSED_HEADER_CANARY,
        EGRESS_HOST_CANARY,
    ];
    let ((records, report), logged, rendered) =
        super::admin_tokens_app_tests::capture_logs_and_metrics_on_every_runtime_thread(async {
            let harness = harness();
            let router = &harness.router;
            let initial = live_etag(router).await;
            let first = put_policy(router, &first_document(), &initial).await;
            {
                let mut connection =
                    rusqlite::Connection::open(&harness.audit_db.path).expect("audit log opens");
                audit::sqlite_sink::write_events(
                    &mut connection,
                    &[
                        canary_retained(&format!("/orders/{PATH_CANARY}")),
                        canary_retained("/orders/restricted"),
                        canary_retained("/public/a"),
                        canary_retained(&format!("/orders/q?token={QUERY_CANARY}")),
                    ],
                )
                .expect("retained events are written");
            }
            let job = finished_replay(
                router,
                &first,
                json!({ "source": "inline", "policy": canary_second_document() }),
            )
            .await;
            publish_draft(router, &canary_second_document(), &first).await;

            let mut body = evidence_body(2);
            body["suite"] = canary_suite();
            body["simulation"] = canary_simulation();
            body["replay_job_id"] = job["job_id"].clone();
            let bytes = canary_package_fetched_and_listed(router, &body, &canaries).await;
            let report = serde_json::from_slice::<Value>(&bytes).expect("a package is JSON")
                ["report"]
                .clone();

            // A credential-named header on a case is refused, and the refusal
            // does not repeat it.
            let mut refused = evidence_body(2);
            refused["suite"] = suite();
            refused["suite"]["cases"][0]["headers"] =
                json!({ "authorization": REFUSED_HEADER_CANARY });
            let response = send(
                router,
                canary_request(
                    Method::POST,
                    EVIDENCE,
                    canary_principal(),
                    Some(refused.to_string()),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let text = String::from_utf8(package_bytes(response).await).expect("UTF-8");
            assert!(!text.contains(REFUSED_HEADER_CANARY), "{text}");
            let answer: Value = serde_json::from_str(&text).expect("a refusal is JSON");
            assert_eq!(answer["reason"], "policy_evidence_invalid");
            assert!(
                answer["diagnostics"]
                    .as_array()
                    .expect("diagnostics")
                    .iter()
                    .any(|diagnostic| diagnostic["code"] == "forbidden_field"),
                "{answer}"
            );
            (job["result"]["records"].clone(), report)
        });

    // Both the replayed and the malformed branch read a canary row.
    assert_eq!(records["replayable"], 3, "{records}");
    assert_eq!(records["malformed"], 1, "{records}");
    // The cases were evaluated, not refused, so their facts were read. This
    // harness configures no egress controls, so the egress case is parsed
    // and carried but ends incomplete before its host is decided.
    let tests = &report["tests"]["results"];
    assert_eq!(
        tests["summary"],
        json!({ "errors": 0, "failed": 0, "incomplete": 1, "passed": 4, "total": 5 }),
        "{tests}"
    );
    let egress = &tests["cases"][3];
    assert_eq!(egress["id"], "egress-host");
    assert_eq!(egress["actual"]["limitation"], "missing_egress_controls");
    assert_eq!(report["replay"]["included"], true);
    assert_no_canary_logged_or_rendered(&canaries, &logged, &rendered);
}

/// Requests the evidence route refuses keep their canaries out of the answer,
/// the logs and the metrics: a body that is not JSON, an unknown member, an
/// invalid case value, and a replay job nobody owns.
#[test]
fn refused_evidence_requests_keep_every_canary_out_of_logs_and_metrics() {
    let (answers, logged, rendered) =
        super::admin_tokens_app_tests::capture_logs_and_metrics_on_every_runtime_thread(async {
            let harness = harness();
            let router = &harness.router;
            let initial = live_etag(router).await;
            put_policy(router, &first_document(), &initial).await;

            let mut unknown_member = evidence_body(1);
            unknown_member["comment"] = json!(CASE_QUERY_CANARY);
            let mut invalid_case = evidence_body(1);
            invalid_case["suite"] = suite();
            invalid_case["suite"]["cases"][0]["expect"]["logical"] = json!(ARGUMENT_CANARY);
            let mut unowned_job = evidence_body(1);
            unowned_job["replay_job_id"] = json!("rpl_ffffffffffffffffffffffffffffffff");
            let mut answers = Vec::new();
            for body in [
                format!("{{\"schema_version\": \"{QUERY_CANARY}\""),
                unknown_member.to_string(),
                invalid_case.to_string(),
                unowned_job.to_string(),
            ] {
                let response = send(
                    router,
                    canary_request(Method::POST, EVIDENCE, canary_principal(), Some(body)),
                )
                .await;
                let status = response.status();
                let text = String::from_utf8(package_bytes(response).await).expect("UTF-8");
                answers.push((status, text));
            }
            answers
        });

    let expected = [
        (StatusCode::BAD_REQUEST, "policy_evidence_request_invalid"),
        (StatusCode::UNPROCESSABLE_ENTITY, "policy_evidence_invalid"),
        (StatusCode::UNPROCESSABLE_ENTITY, "policy_evidence_invalid"),
        (
            StatusCode::NOT_FOUND,
            "policy_evidence_replay_job_not_found",
        ),
    ];
    let canaries = [
        ACTOR_CANARY,
        EMAIL_CANARY,
        CREDENTIAL_CANARY,
        COOKIE_CANARY,
        USER_AGENT_CANARY,
        SUBJECT_CANARY,
        PATH_CANARY,
        QUERY_CANARY,
        CASE_QUERY_CANARY,
        ARGUMENT_CANARY,
    ];
    for ((status, text), (expected_status, reason)) in answers.iter().zip(expected) {
        assert_eq!(*status, expected_status, "{text}");
        let answer: Value = serde_json::from_str(text).expect("a refusal is JSON");
        assert_eq!(answer["reason"], reason, "{answer}");
        for canary in canaries {
            assert!(
                !text.contains(canary),
                "the answer repeats {canary}: {text}"
            );
        }
    }
    assert_no_canary_logged_or_rendered(&canaries, &logged, &rendered);
}

/// A package with the analysis, whose finding a reviewer suppressed with the
/// reason canary, keeps the reason and the caller's canaries out of the logs
/// and the metrics on all three evidence routes.
#[test]
fn an_analysed_package_keeps_the_suppression_reason_out_of_logs_and_metrics() {
    let canaries = [
        REASON_CANARY,
        ACTOR_CANARY,
        EMAIL_CANARY,
        CREDENTIAL_CANARY,
        COOKIE_CANARY,
        USER_AGENT_CANARY,
        SUBJECT_CANARY,
        PATH_CANARY,
    ];
    let (report, logged, rendered) =
        super::admin_tokens_app_tests::capture_logs_and_metrics_on_every_runtime_thread(async {
            let harness = harness();
            let router = &harness.router;
            let (_, second) = two_publications(router).await;
            let third = publish_draft(router, &analyzed_document(), &second).await;
            let reviewed = analyze_active(router, &third).await;
            let duplicate = finding_with_code(&reviewed["findings"], "rule_unreachable").clone();
            suppress(router, &third, &reviewed, &duplicate).await;

            let mut body = evidence_body(3);
            body["suite"] = suite();
            body["simulation"] = simulation();
            body["analysis"] = json!(true);
            let bytes = canary_package_fetched_and_listed(router, &body, &canaries).await;
            serde_json::from_slice::<Value>(&bytes).expect("a package is JSON")["report"].clone()
        });

    // The suppression was read and applied.
    assert_eq!(
        report["analysis"]["suppressions"],
        json!({ "available": true, "records": 1 })
    );
    let summarized = finding_with_code(&report["analysis"]["findings"], "rule_unreachable");
    assert_eq!(summarized["suppression"]["state"], "suppressed");
    assert_no_canary_logged_or_rendered(&canaries, &logged, &rendered);
}

/// A finished replay is evidence only about the resources it was admitted
/// under (issue #243, items 8 and 9): once one changed, both routes that
/// take a job refuse it, and running the replay again clears the refusal.
#[tokio::test]
async fn a_replay_whose_resources_changed_is_no_longer_evidence() {
    let policy = policy_file();
    let audit_db = TempDb::new("policy-evidence-stale-resources");
    let audit_log = || {
        audit::AuditLog::new(
            Arc::new(audit::sink::tests::CaptureSink::new()) as Arc<dyn audit::AuditSink>
        )
    };
    let router = evidence_router(audit_log(), &policy, &audit_db);
    let initial = live_etag(&router).await;
    let base = put_policy(&router, &first_document(), &initial).await;
    let active = json!({ "source": "active" });
    let job = finished_replay(&router, &base, active.clone()).await;
    assert_eq!(
        job["resource_freshness"],
        json!({ "status": "current", "reasons": [] })
    );
    let pinned = job["resource_snapshot_digest"].clone();
    assert!(pinned.is_string(), "{job}");
    let package = |job: &Value| {
        let mut body = evidence_body(1);
        body["replay_job_id"] = job["job_id"].clone();
        body
    };
    let analysis = |job: &Value| {
        policy_admin_request(
            Method::POST,
            POLICY_ANALYSES_ADMIN_ROUTE,
            admin(),
            Some(
                json!({
                    "schema_version": "policy-analysis.v1",
                    "base_etag": base,
                    "candidate": active,
                    "replay_job_id": job["job_id"],
                })
                .to_string(),
            ),
            None,
        )
    };
    for response in [
        request_evidence(&router, admin(), &package(&job)).await,
        send(&router, analysis(&job)).await,
    ] {
        assert_eq!(response.status(), StatusCode::OK);
    }
    drop(router);

    // The gateway restarts with changed configuration, on the same policy.
    let router = evidence_router_with_write_burst(audit_log(), &policy, &audit_db, 999);
    let stale = json!({ "status": "stale", "reasons": ["configuration_changed"] });
    let uri = format!(
        "{POLICY_REPLAYS_ADMIN_ROUTE}/{}",
        job["job_id"].as_str().expect("job id")
    );
    let read = send(
        &router,
        policy_admin_request(Method::GET, &uri, admin(), None, None),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    let read = json_body(read).await;
    assert_eq!(read["resource_freshness"], stale);
    assert_eq!(read["resource_snapshot_digest"], pinned);
    assert_eq!(read["freshness"]["state"], "current");
    assert_eq!(read["result"], job["result"], "the result is immutable");

    let (status, refused) = refusal(request_evidence(&router, admin(), &package(&job)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_evidence_replay_resources_stale");
    assert_eq!(refused["resource_freshness"], stale);
    let (status, refused) = refusal(send(&router, analysis(&job)).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], "policy_analysis_replay_resources_stale");

    let again = finished_replay(&router, &base, active.clone()).await;
    assert_ne!(again["resource_snapshot_digest"], pinned);
    for response in [
        request_evidence(&router, admin(), &package(&again)).await,
        send(&router, analysis(&again)).await,
    ] {
        assert_eq!(response.status(), StatusCode::OK);
    }
}
