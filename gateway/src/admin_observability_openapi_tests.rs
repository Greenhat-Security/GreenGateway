//! The admin OpenAPI document's observability operations (issue #242,
//! PR 12, spec s19g): the seven read routes `GET /v1{ADMIN_PREFIX}/schema/coverage`,
//! `.../schema/inferred`, `.../signals`, `.../traffic/endpoints`,
//! `.../traffic/endpoint`, `.../principals` and `.../principal` (19g-A), and
//! the four mutations `POST .../signals/{id}/acknowledge`,
//! `.../signals/{id}/dismiss`, `.../traffic/endpoints/review` and
//! `.../principal/delegated-tokens/revoke` (19g-B). The ledger and the
//! document's own shape are held in `admin_openapi_tests.rs`; the tests below
//! hold what the document claims about these routes.
use super::admin_observability_app_tests::{
    create_principal_schema, emit_observed_events_to_discovery_and_audit,
    insert_principal_directory_row, insert_principal_endpoint_signal, insert_signal,
    observed_request_event, seed_payload_shape_samples, PrincipalDirectorySeed,
    PrincipalEndpointSignalSeed, SignalSeed, TempSpecFile,
};
use super::admin_openapi_tests::{
    admin_openapi_document, admin_openapi_validator, mutation_security,
};
use super::admin_tokens_openapi_tests::{assert_token_answer, check_example_string};
use super::cluster_app_tests::{
    numeric, resolve_local_ref, schema_types, DocumentedNumber, NumericType,
};
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds: the read schemas of spec s19g
/// section 4.2 first, then the mutation schemas of section 4.5.
pub(super) const OBSERVABILITY_FAMILY_SCHEMAS: [&str; 40] = [
    "SchemaCoverageReport",
    "SchemaObservedEndpoint",
    "SchemaOpenApiOperation",
    "SchemaNotConfigured",
    "DiscoveryNotConfigured",
    "PayloadCaptureNotConfigured",
    "InferredSchemaNoSamples",
    "InferredRequestSchema",
    "InferredQueryParam",
    "InferredValueTypeCount",
    "InferredJsonBodyKey",
    "Signal",
    "SignalTarget",
    "SignalPage",
    "TrafficEndpointPage",
    "TrafficEndpointSummary",
    "TrafficEndpointDetail",
    "TrafficRoutingContext",
    "TrafficLatencySummary",
    "TrafficLatencyDetail",
    "TrafficStatusCount",
    "TrafficOpenSignalSummary",
    "TrafficEndpointDetailResponse",
    "TrafficEndpointPrincipalPage",
    "TrafficEndpointPrincipal",
    "TrafficEndpointAuditAvailable",
    "TrafficEndpointAuditOmitted",
    "TrafficTimeSeriesPoint",
    "TrafficRecentEvent",
    "PrincipalListPage",
    "PrincipalRecord",
    "PrincipalDetail",
    "PrincipalEndpointTouch",
    // 19g-B: the four mutations.
    "SignalTransitionConflict",
    "TrafficEndpointReviewRequest",
    "TrafficEndpointReview",
    "TrafficEndpointReviewConflict",
    "DelegatedTokensRevokeRequest",
    "DelegatedTokensPurged",
    "DelegatedTokenPurgeNotRecorded",
];

/// How many of `OBSERVABILITY_FAMILY_SCHEMAS` the read routes add (19g-A).
const OBSERVABILITY_READ_SCHEMA_COUNT: usize = 33;

/// The read schemas of `OBSERVABILITY_FAMILY_SCHEMAS` (spec s19g section
/// 4.2), whose bodies the read tests below cover.
fn observability_read_schemas() -> &'static [&'static str] {
    &OBSERVABILITY_FAMILY_SCHEMAS[..OBSERVABILITY_READ_SCHEMA_COUNT]
}

/// The seven read paths this family documents, spelled with
/// `ADMIN_PREFIX=/admin`.
pub(super) const OBSERVABILITY_READ_PATHS: [&str; 7] = [
    SCHEMA_COVERAGE_ADMIN_ROUTE,
    SCHEMA_INFERRED_ADMIN_ROUTE,
    SIGNALS_ADMIN_ROUTE,
    TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
    TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
    PRINCIPALS_ADMIN_ROUTE,
    PRINCIPAL_ADMIN_ROUTE,
];

/// The four mutation paths this family documents, each as `POST`, spelled
/// with `ADMIN_PREFIX=/admin` (19g-B).
pub(super) const OBSERVABILITY_MUTATION_PATHS: [&str; 4] = [
    SIGNAL_ACKNOWLEDGE_ADMIN_ROUTE,
    SIGNAL_DISMISS_ADMIN_ROUTE,
    TRAFFIC_ENDPOINT_REVIEW_ADMIN_ROUTE,
    PRINCIPAL_DELEGATED_TOKENS_REVOKE_ADMIN_ROUTE,
];

/// The eleven observability operations: each read path's `GET` and each
/// mutation path's `POST`.
fn observability_operations(document: &Value) -> Vec<(String, &Value)> {
    OBSERVABILITY_READ_PATHS
        .iter()
        .map(|path| (format!("GET {path}"), &document["paths"][path]["get"]))
        .chain(
            OBSERVABILITY_MUTATION_PATHS
                .iter()
                .map(|path| (format!("POST {path}"), &document["paths"][path]["post"])),
        )
        .collect()
}

/// The component schemas other families own that an observability operation
/// may reach as well: the shared error bodies and the body-limit answer.
const SHARED_SCHEMAS: [&str; 3] = ["AdminError", "AdminReasonedError", "PayloadTooLarge"];

/// Every component schema the observability operations reach, through
/// their parameters, request bodies, responses and the components those
/// name, less the `SHARED_SCHEMAS`.
fn observability_schemas_reached(document: &Value) -> BTreeSet<String> {
    let mut pending: Vec<&Value> = observability_operations(document)
        .into_iter()
        .map(|(_, operation)| operation)
        .collect();
    let mut seen_references = BTreeSet::new();
    let mut schemas = BTreeSet::new();
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    if key == "example" || key == "examples" {
                        continue;
                    }
                    if key == "$ref" {
                        let reference = child.as_str().expect("a $ref is a string");
                        if !seen_references.insert(reference.to_owned()) {
                            continue;
                        }
                        if let Some(name) = reference.strip_prefix("#/components/schemas/") {
                            if !SHARED_SCHEMAS.contains(&name) {
                                schemas.insert(name.to_owned());
                            }
                        }
                        let target = document
                            .pointer(reference.trim_start_matches('#'))
                            .unwrap_or_else(|| panic!("{reference} does not resolve"));
                        pending.push(target);
                    } else {
                        pending.push(child);
                    }
                }
            }
            Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
    schemas
}

/// The family's schema list is exactly what its operations reach, each
/// listed schema exists, the read paths are documented as `GET` only and
/// the mutation paths as `POST` only, all tagged `Observability`, with that
/// tag appended last to the document's tags (spec s19g sections 4.1, 4.3
/// and 4.5).
#[test]
fn the_admin_openapi_observability_family_schemas_are_the_ones_its_operations_reach() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for schema_name in OBSERVABILITY_FAMILY_SCHEMAS {
        assert!(
            schemas.get(schema_name).is_some(),
            "{schema_name} is missing"
        );
    }
    assert_eq!(
        observability_schemas_reached(&document),
        OBSERVABILITY_FAMILY_SCHEMAS
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>(),
        "the observability schemas and what the operations reach differ"
    );

    for path in OBSERVABILITY_READ_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("{path} is not documented"));
        assert_eq!(
            item.keys().map(String::as_str).collect::<Vec<_>>(),
            ["get"],
            "{path} documents GET only"
        );
        assert_eq!(item["get"]["tags"], json!(["Observability"]), "GET {path}");
    }
    for path in OBSERVABILITY_MUTATION_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("{path} is not documented"));
        assert_eq!(
            item.keys().map(String::as_str).collect::<Vec<_>>(),
            ["post"],
            "{path} documents POST only"
        );
        assert_eq!(
            item["post"]["tags"],
            json!(["Observability"]),
            "POST {path}"
        );
    }
    assert_eq!(
        document["tags"]
            .as_array()
            .and_then(|tags| tags.last())
            .cloned(),
        Some(json!({"name": "Observability"})),
        "Observability is the document's last tag"
    );

    // A schema an observability operation reaches but the list does not
    // name is refused, and so is a listed schema nothing reaches.
    let mut unlisted = document.clone();
    unlisted["components"]["schemas"]["ObsUnlisted"] =
        json!({"type": "object", "additionalProperties": false, "properties": {}});
    unlisted["components"]["schemas"]["SignalTarget"]["properties"]["kind"] =
        json!({"$ref": "#/components/schemas/ObsUnlisted"});
    assert!(observability_schemas_reached(&unlisted).contains("ObsUnlisted"));
    let mut unreached = document.clone();
    unreached["components"]["schemas"]["Signal"]["properties"]["target"] = json!({});
    assert!(
        !observability_schemas_reached(&unreached).contains("SignalTarget"),
        "a schema nothing reaches is not counted as reached"
    );
}

// ---------------------------------------------------------------------------
// Router contract tests (spec s19g section 5, tests 1 to 4).
// ---------------------------------------------------------------------------

/// The seven read operations: document path, operationId, permission and
/// the response keys spec s19g section 4.1 gives each, exactly.
const READ_OPERATIONS: [(&str, &str, &str, &[&str]); 7] = [
    (
        SCHEMA_COVERAGE_ADMIN_ROUTE,
        "getSchemaCoverage",
        ADMIN_SCHEMA_READ_PERMISSION,
        &["200", "401", "403", "404", "500", "503"],
    ),
    (
        SCHEMA_INFERRED_ADMIN_ROUTE,
        "getInferredRequestSchema",
        ADMIN_SCHEMA_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
    (
        SIGNALS_ADMIN_ROUTE,
        "listSignals",
        ADMIN_SIGNALS_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
    (
        TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
        "listTrafficEndpoints",
        ADMIN_TRAFFIC_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
    (
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        "getTrafficEndpoint",
        ADMIN_TRAFFIC_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
    (
        PRINCIPALS_ADMIN_ROUTE,
        "listPrincipals",
        ADMIN_PRINCIPALS_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
    (
        PRINCIPAL_ADMIN_ROUTE,
        "getPrincipal",
        ADMIN_PRINCIPALS_READ_PERMISSION,
        &["200", "400", "401", "403", "404", "500", "503"],
    ),
];

/// A query string each read route answers 200 to over the seeded stores,
/// by document path.
fn served_query(path: &str) -> &'static str {
    match path {
        SCHEMA_COVERAGE_ADMIN_ROUTE | SIGNALS_ADMIN_ROUTE | TRAFFIC_ENDPOINTS_ADMIN_ROUTE
        | PRINCIPALS_ADMIN_ROUTE => "",
        SCHEMA_INFERRED_ADMIN_ROUTE => "?method=POST&endpoint_template=%2Forders",
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE => {
            "?method=GET&endpoint_template=%2Fusers%2F%7Bid%7D&from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z"
        }
        PRINCIPAL_ADMIN_ROUTE => "?subject=subject-1&issuer=&auth_method=bearer",
        other => panic!("{other} is not an observability read path"),
    }
}

/// The policy every router below loads: one role with the four read
/// permissions, one with the three write permissions of the mutations,
/// one with traffic read only, and one with none.
fn observability_openapi_policy_text() -> String {
    serde_json::to_string_pretty(&json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": {
            "readers": {"permissions": [
                ADMIN_SCHEMA_READ_PERMISSION,
                ADMIN_SIGNALS_READ_PERMISSION,
                ADMIN_TRAFFIC_READ_PERMISSION,
                ADMIN_PRINCIPALS_READ_PERMISSION
            ]},
            "writers": {"permissions": [
                ADMIN_SIGNALS_WRITE_PERMISSION,
                ADMIN_TRAFFIC_WRITE_PERMISSION,
                ADMIN_PRINCIPALS_WRITE_PERMISSION
            ]},
            "traffic-reader": {"permissions": [ADMIN_TRAFFIC_READ_PERMISSION]},
            "nobody": {"permissions": []}
        },
        "rules": []
    }))
    .expect("the policy serializes")
}

fn observability_openapi_policy() -> TempPolicyFile {
    TempPolicyFile::new(&observability_openapi_policy_text())
}

/// The stores the routers read, seeded with placeholder traffic only.
struct ObservabilityStores {
    discovery: TempDb,
    audit: TempDb,
    principals: TempDb,
    spec: TempSpecFile,
}

/// What a router is configured with; `FULL` configures everything.
#[derive(Clone, Copy)]
struct Setup {
    policy: bool,
    discovery: bool,
    audit: bool,
    principals: bool,
    spec: bool,
    capture: bool,
}

const FULL: Setup = Setup {
    policy: true,
    discovery: true,
    audit: true,
    principals: true,
    spec: true,
    capture: true,
};

/// An observed request as the gateway records it, by `user_id`, with the
/// actor's issuer and the payload's matched rule set when given.
fn observed(
    method: &str,
    path: &str,
    status: u16,
    user_id: &str,
    issuer: Option<&str>,
    rule: Option<&str>,
    timestamp: &str,
) -> audit::AuditEvent {
    let mut event = observed_request_event(method, path, status, 1, Some(user_id), timestamp);
    if let Some(actor) = event.actor.as_mut() {
        actor.issuer = issuer.map(str::to_owned);
    }
    if let Some(rule) = rule {
        event.payload["matched_rule_id"] = json!(rule);
    }
    event
}

/// A routing context row; the store keeps an absent column as `''`,
/// which the queries read back as absent.
fn insert_routing_context(
    path: &FsPath,
    method: &str,
    endpoint_template: &str,
    route_host: Option<&str>,
    route_path_prefix: Option<&str>,
    upstream_origin: Option<&str>,
) {
    let connection = Connection::open(path).expect("the discovery database opens");
    connection
        .execute(
            r#"
                INSERT INTO discovery_endpoint_routing_contexts (
                    method, endpoint_template, route_host, route_path_prefix,
                    upstream_origin, first_seen, last_seen, call_count,
                    distinct_principal_count, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, '2026-01-01T00:00:00Z',
                    '2026-01-01T00:00:00Z', 1, 1, '2026-01-01T00:00:00Z')
            "#,
            params![
                method,
                endpoint_template,
                route_host.unwrap_or_default(),
                route_path_prefix.unwrap_or_default(),
                upstream_origin.unwrap_or_default()
            ],
        )
        .expect("the routing context inserts");
}

/// Seeds every store with placeholder observations: `GET /users/{id}`
/// (three calls, two principals, one rule, two routing contexts, an open
/// endpoint signal and a principal signal), `POST /orders` (undocumented,
/// with payload samples and an acknowledged signal), a spec that documents
/// the first and two unused operations, and two directory principals.
fn seeded_stores() -> ObservabilityStores {
    let stores = ObservabilityStores {
        discovery: TempDb::new("observability-openapi-discovery"),
        audit: TempDb::new("observability-openapi-audit"),
        principals: TempDb::new("observability-openapi-principals"),
        spec: TempSpecFile::new(
            "observability-openapi",
            r#"
openapi: 3.0.3
info:
  title: Placeholder API
  version: 1.0.0
paths:
  /users/{userId}:
    get:
      operationId: getUser
      summary: Fetch a user
    patch:
      operationId: updateUser
      summary: Update a user
    delete: {}
"#,
        ),
    };
    emit_observed_events_to_discovery_and_audit(
        &stores.discovery.path,
        &stores.audit.path,
        &[
            observed(
                "GET",
                "/users/0",
                200,
                "subject-1",
                None,
                Some("rule-1"),
                "2026-01-01T00:00:00Z",
            ),
            observed(
                "GET",
                "/users/1",
                404,
                "subject-1",
                None,
                None,
                "2026-01-01T01:00:00Z",
            ),
            observed(
                "GET",
                "/users/2",
                200,
                "subject-2",
                Some("issuer-1"),
                None,
                "2026-01-01T02:00:00Z",
            ),
            observed(
                "POST",
                "/orders",
                201,
                "subject-1",
                None,
                None,
                "2026-01-01T03:00:00Z",
            ),
        ],
    );
    insert_routing_context(
        &stores.discovery.path,
        "GET",
        "/users/{id}",
        Some("host-1"),
        Some("/"),
        Some("origin-1"),
    );
    insert_routing_context(
        &stores.discovery.path,
        "GET",
        "/users/{id}",
        None,
        None,
        None,
    );
    insert_routing_context(
        &stores.discovery.path,
        "POST",
        "/orders",
        Some("host-1"),
        Some("/"),
        Some("origin-1"),
    );
    insert_signal(
        &stores.discovery.path,
        SignalSeed {
            id: "00000000-0000-4000-8000-000000000001",
            signal_type: discovery::signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE,
            method: "GET",
            endpoint_template: "/users/{id}",
            explanation: "New endpoint observed: GET /users/{id} was first seen at 2026-01-01T00:00:00Z by principal subject-1 with status 200.",
            evidence: json!({
                "first_seen": "2026-01-01T00:00:00Z",
                "initial_call_count": 1,
                "initial_status": 200,
                "initial_latency_ms": 1,
                "initial_principal": "subject-1"
            }),
            state: "open",
            created_at: "2026-01-01T00:00:00Z",
            transitioned_at: None,
            transitioned_by: None,
        },
    );
    insert_signal(
        &stores.discovery.path,
        SignalSeed {
            id: "00000000-0000-4000-8000-000000000002",
            signal_type: discovery::signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE,
            method: "POST",
            endpoint_template: "/orders",
            explanation: "New endpoint observed: POST /orders was first seen at 2026-01-01T03:00:00Z by principal subject-1 with status 201.",
            evidence: json!({"first_seen": "2026-01-01T03:00:00Z"}),
            state: "acknowledged",
            created_at: "2026-01-01T03:00:00Z",
            transitioned_at: Some("2026-01-02T00:00:00Z"),
            transitioned_by: Some("subject-1"),
        },
    );
    insert_principal_endpoint_signal(
        &stores.discovery.path,
        PrincipalEndpointSignalSeed {
            id: "00000000-0000-4000-8000-000000000003",
            method: "GET",
            endpoint_template: "/users/{id}",
            principal: "subject-1",
            issuer: None,
            auth_method: "bearer_token",
            created_at: "2026-01-01T00:00:00Z",
        },
    );
    seed_payload_shape_samples(
        &stores.discovery.path,
        "POST",
        "/orders",
        &[
            json!({
                "query_params": [
                    {"name": "page", "redacted": false, "value_type": "number"},
                    {"name_hash": format!("sha256:{}", "0".repeat(64)), "redacted": true, "value_type": "string"}
                ],
                "json_body": {"top_level_keys": [
                    {"name": "display_name", "redacted": false},
                    {"name_hash": format!("sha256:{}", "0".repeat(64)), "redacted": true}
                ]}
            }),
            json!({
                "query_params": [{"name": "page", "redacted": false, "value_type": "number"}],
                "json_body": {"top_level_keys": [{"name": "display_name", "redacted": false}]}
            }),
        ],
    );
    create_principal_schema(&stores.principals.path);
    for (subject, issuer, auth_method) in [
        ("subject-1", "", "bearer"),
        ("subject-2", "issuer-1", "service_token"),
    ] {
        insert_principal_directory_row(
            &stores.principals.path,
            PrincipalDirectorySeed {
                subject,
                issuer,
                auth_method,
                email: None,
                org_id: None,
                first_seen: "2026-01-01T00:00:00Z",
                last_seen: "2026-01-01T03:00:00Z",
                request_count: 3,
            },
        );
    }
    stores
}

/// The gateway under `admin_prefix` over `stores`, configured as `setup`
/// says, with the RBAC exemptions the observability builders push for
/// `/v1/admin`, taken from `AdminRoutes::from_prefix` (spec s19g 4.6).
fn observability_router(
    admin_prefix: &str,
    stores: &ObservabilityStores,
    setup: Setup,
) -> (Router, TempPolicyFile) {
    // Each app gets its own policy file: two apps cannot share one
    // standalone policy replay journal.
    let policy = observability_openapi_policy();
    let routes = AdminRoutes::from_prefix(admin_prefix);
    let path_of = |db: &TempDb| db.path.to_string_lossy().into_owned();
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    config.admin_prefix = admin_prefix.to_owned();
    config.policy_file = setup
        .policy
        .then(|| policy.path.to_string_lossy().into_owned());
    config.discovery_sqlite_path = setup.discovery.then(|| path_of(&stores.discovery));
    config.audit_sqlite_path = setup.audit.then(|| path_of(&stores.audit));
    config.principal_sqlite_path = setup.principals.then(|| path_of(&stores.principals));
    config.openapi_spec_path = setup.spec.then(|| stores.spec.path.clone());
    config.payload_capture_enabled = setup.capture;
    // The tests send more requests than the default bursts admit.
    config.rate_limit_read_burst = 1_000;
    config.rate_limit_write_burst = 1_000;
    config.rbac_exempt_paths.extend([
        routes.schema_coverage_route,
        routes.schema_inferred_route,
        routes.signals_route,
        routes.traffic_endpoints_route,
        routes.traffic_endpoint_detail_route,
        routes.traffic_endpoint_review_route,
        routes.principals_route,
        routes.principal_detail_route,
    ]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let router = app(
        config,
        recorder.handle(),
        test_audit_log(),
        test_audit_event_sender(),
    )
    .expect("app should build");
    (router, policy)
}

/// One answer, read whole: status, content type, the challenge,
/// `Cache-Control`, and the body as JSON (`Null` when it is not JSON).
struct Answer {
    status: StatusCode,
    content_type: String,
    challenge: Option<String>,
    cache_control: Option<String>,
    body: Value,
}

/// `request` answered by `router`, read whole.
async fn respond(router: &Router, request: Request<Body>) -> Answer {
    answer_of(
        router
            .clone()
            .oneshot(request)
            .await
            .expect("the request completes"),
    )
    .await
}

/// `response` read whole (a router's, or a handler's called directly).
async fn answer_of(response: Response) -> Answer {
    let header_text = |name: header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let status = response.status();
    let content_type = header_text(header::CONTENT_TYPE).unwrap_or_default();
    let challenge = header_text(header::WWW_AUTHENTICATE);
    let cache_control = header_text(header::CACHE_CONTROL);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body reads");
    Answer {
        status,
        content_type,
        challenge,
        cache_control,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// A request to `uri` as `roles` (no principal when `None`); anything but
/// `GET` carries a bearer and `Content-Type: application/json`, so CSRF
/// and the request pipeline let it through.
async fn ask(router: &Router, method: Method, uri: &str, roles: Option<&[&str]>) -> Answer {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if method != Method::GET {
        builder = builder
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-token");
    }
    let mut request = builder.body(Body::empty()).expect("the request builds");
    if let Some(roles) = roles {
        request.extensions_mut().insert(test_principal(roles));
    }
    respond(router, request).await
}

/// `GET path + query` as the `readers` role, which must answer 200; the
/// body is returned once it validates against the documented 200.
async fn served(document: &Value, router: &Router, path: &str, query: &str) -> Value {
    served_as(document, router, path, query, &["readers"]).await
}

async fn served_as(
    document: &Value,
    router: &Router,
    path: &str,
    query: &str,
    roles: &[&str],
) -> Value {
    let answer = ask(router, Method::GET, &format!("{path}{query}"), Some(roles)).await;
    assert_eq!(answer.status, StatusCode::OK, "GET {path}");
    assert_token_answer(document, path, "get", StatusCode::OK, &answer.body, None);
    answer.body
}

/// The response an operation documents for `status`, `$ref` resolved.
fn documented_response<'a>(document: &'a Value, path: &str, status: &str) -> &'a Value {
    let response = &document["paths"][path]["get"]["responses"][status];
    assert!(response.is_object(), "GET {path} documents no {status}");
    resolve_local_ref(document, response)
}

/// `body`'s `error` is the documented message for this answer: the
/// example's, or one the description quotes in backticks. Messages are
/// the handler's fixed strings, never observed data.
fn assert_documented_message(document: &Value, path: &str, status: &str, body: &Value) {
    let message = body["error"]
        .as_str()
        .unwrap_or_else(|| panic!("GET {path} {status} has no error member"));
    let response = documented_response(document, path, status);
    let example = response["content"]["application/json"]["example"]["error"].as_str();
    let mut description = document["paths"][path]["get"]["responses"][status]["description"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    description.push_str(response["description"].as_str().unwrap_or_default());
    assert!(
        example == Some(message) || description.contains(&format!("`{message}`")),
        "GET {path} {status}: the document does not name the message {message:?}"
    );
}

/// The parameters an operation lists, `$ref`s resolved.
fn operation_parameters<'a>(document: &'a Value, path: &str) -> Vec<&'a Value> {
    document["paths"][path]["get"]["parameters"]
        .as_array()
        .map(|parameters| {
            parameters
                .iter()
                .map(|parameter| resolve_local_ref(document, parameter))
                .collect()
        })
        .unwrap_or_default()
}

fn operation_parameter<'a>(document: &'a Value, path: &str, name: &str) -> &'a Value {
    operation_parameters(document, path)
        .into_iter()
        .find(|parameter| parameter["name"] == json!(name))
        .unwrap_or_else(|| panic!("GET {path} has no parameter {name}"))
}

/// The names of the members a struct has, held by an exhaustive
/// destructuring (no `..`): a field the struct gains fails to compile
/// here until it is named. Fields after `skip` are not serialized.
macro_rules! member_names {
    ($ty:path { $($field:ident),* $(,)? } $(skip { $($skipped:ident),* })?) => {{
        #[allow(dead_code)]
        fn _exhaustive(value: $ty) {
            let $ty { $($field: _,)* $($($skipped: _,)*)? } = value;
        }
        BTreeSet::from([$(stringify!($field).to_owned()),*])
    }};
}

/// The query parameters a handler's `Query` struct reads, held the same
/// way; each is optional, so an empty query deserializes.
macro_rules! parameter_names {
    ($ty:ident { $($field:ident),* $(,)? }) => {{
        let $ty { $($field),* } =
            serde_json::from_value(json!({})).expect("every query parameter is optional");
        let mut names = BTreeSet::new();
        $(
            assert!($field.is_none(), "{} is optional", stringify!($field));
            names.insert(stringify!($field).to_owned());
        )*
        names
    }};
}

fn query_parameter_names(path: &str) -> BTreeSet<String> {
    match path {
        SCHEMA_COVERAGE_ADMIN_ROUTE => BTreeSet::new(),
        SCHEMA_INFERRED_ADMIN_ROUTE => {
            parameter_names!(InferredSchemaParams {
                method,
                endpoint_template
            })
        }
        SIGNALS_ADMIN_ROUTE => parameter_names!(SignalListParams {
            state,
            signal_type,
            target_kind,
            target_key,
            limit,
            cursor,
        }),
        TRAFFIC_ENDPOINTS_ADMIN_ROUTE => parameter_names!(TrafficEndpointListParams {
            method,
            endpoint_template,
            endpoint_template_prefix,
            first_seen_after,
            first_seen_before,
            last_seen_after,
            last_seen_before,
            min_call_count,
            new_since_hours,
            is_new,
            reviewed,
            covered_by_rule,
            sort,
            limit,
            cursor,
        }),
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE => parameter_names!(TrafficEndpointDetailParams {
            method,
            endpoint_template,
            principal_limit,
            principal_cursor,
            from,
            to,
            new_since_hours,
            bucket,
            events_limit,
            events_before_id,
        }),
        PRINCIPALS_ADMIN_ROUTE => parameter_names!(PrincipalListParams {
            issuer,
            auth_method,
            principal_type,
            last_seen_after,
            last_seen_before,
            limit,
            cursor,
        }),
        PRINCIPAL_ADMIN_ROUTE => parameter_names!(PrincipalDetailParams {
            subject,
            issuer,
            auth_method,
        }),
        other => panic!("{other} is not an observability read path"),
    }
}

/// The parameters that are `required: true`, by path (spec s19g 4.1).
fn required_parameter_names(path: &str) -> BTreeSet<String> {
    let names: &[&str] = match path {
        SCHEMA_INFERRED_ADMIN_ROUTE | TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE => {
            &["method", "endpoint_template"]
        }
        PRINCIPAL_ADMIN_ROUTE => &["subject", "issuer", "auth_method"],
        _ => &[],
    };
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Test 1: under `ADMIN_PREFIX=/ops` each read answers 200 and its body
/// validates; the `/v1/admin` spellings are not served.
#[tokio::test]
async fn admin_openapi_observability_read_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/ops", &stores, FULL);
    let routes = AdminRoutes::from_prefix("/ops");
    let custom = [
        routes.schema_coverage_route,
        routes.schema_inferred_route,
        routes.signals_route,
        routes.traffic_endpoints_route,
        routes.traffic_endpoint_detail_route,
        routes.principals_route,
        routes.principal_detail_route,
    ];
    for (path, custom_path) in OBSERVABILITY_READ_PATHS.iter().zip(&custom) {
        assert_eq!(
            custom_path.as_str(),
            path.replacen("/v1/admin/", "/v1/ops/", 1),
            "{path}"
        );
        let query = served_query(path);
        let answer = ask(
            &router,
            Method::GET,
            &format!("{custom_path}{query}"),
            Some(&["readers"]),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "GET {custom_path}");
        assert_token_answer(&document, path, "get", StatusCode::OK, &answer.body, None);

        let default_spelling = ask(
            &router,
            Method::GET,
            &format!("{path}{query}"),
            Some(&["readers"]),
        )
        .await;
        assert_ne!(
            default_spelling.status,
            StatusCode::OK,
            "GET {path} should not be served under ADMIN_PREFIX=/ops"
        );
    }
}

/// Test 2: the document lists exactly what the router mounts, with the
/// handlers' permissions, parameters, bounds and defaults, and every
/// documented status is one the router gives with a body that validates.
#[tokio::test]
async fn the_admin_openapi_observability_read_operations_match_the_router() {
    let document = admin_openapi_document();

    // Shape: paths, operationIds, permissions, response keys, parameters.
    let routes = AdminRoutes::from_prefix("/admin");
    assert_eq!(
        [
            routes.schema_coverage_route.as_str(),
            routes.schema_inferred_route.as_str(),
            routes.signals_route.as_str(),
            routes.traffic_endpoints_route.as_str(),
            routes.traffic_endpoint_detail_route.as_str(),
            routes.principals_route.as_str(),
            routes.principal_detail_route.as_str(),
        ],
        OBSERVABILITY_READ_PATHS,
        "the documented read paths are the mounted routes"
    );
    for (path, operation_id, permission, statuses) in READ_OPERATIONS {
        let operation = &document["paths"][path]["get"];
        assert_eq!(operation["operationId"], json!(operation_id), "GET {path}");
        assert_eq!(
            operation["x-greengateway-permission"],
            json!(permission),
            "GET {path}"
        );
        assert!(
            operation["description"]
                .as_str()
                .is_some_and(|text| text.starts_with(&format!("Requires {permission}."))),
            "GET {path} names its permission first"
        );
        let keys: Vec<&str> = operation["responses"]
            .as_object()
            .expect("responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, statuses, "GET {path} response keys");

        let parameters = operation_parameters(&document, path);
        for parameter in &parameters {
            assert_eq!(parameter["in"], json!("query"), "GET {path}");
        }
        let names: BTreeSet<String> = parameters
            .iter()
            .map(|parameter| parameter["name"].as_str().expect("a name").to_owned())
            .collect();
        assert_eq!(names.len(), parameters.len(), "GET {path} names each once");
        assert_eq!(names, query_parameter_names(path), "GET {path} parameters");
        let required: BTreeSet<String> = parameters
            .iter()
            .filter(|parameter| parameter["required"] == json!(true))
            .map(|parameter| parameter["name"].as_str().expect("a name").to_owned())
            .collect();
        assert_eq!(
            required,
            required_parameter_names(path),
            "GET {path} required"
        );
    }

    // Bounds and defaults, tied to the constants the handlers use.
    let max_limit = MAX_AUDIT_QUERY_LIMIT.to_string();
    for (path, name, default) in [
        (SIGNALS_ADMIN_ROUTE, "limit", DEFAULT_AUDIT_QUERY_LIMIT),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "limit",
            DEFAULT_AUDIT_QUERY_LIMIT,
        ),
        (PRINCIPALS_ADMIN_ROUTE, "limit", DEFAULT_AUDIT_QUERY_LIMIT),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            "principal_limit",
            DEFAULT_AUDIT_QUERY_LIMIT,
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            "events_limit",
            DEFAULT_TRAFFIC_RECENT_EVENTS_LIMIT,
        ),
    ] {
        let parameter = operation_parameter(&document, path, name);
        assert_eq!(
            parameter["schema"]["default"],
            json!(default),
            "{path} {name}"
        );
        assert_eq!(parameter["schema"]["minimum"], json!(1), "{path} {name}");
        assert!(
            parameter["schema"].get("maximum").is_none(),
            "{path} {name}: the handler clamps, so no maximum"
        );
        assert!(
            parameter["description"]
                .as_str()
                .is_some_and(|text| text.contains(&max_limit)),
            "{path} {name} states the clamp"
        );
    }
    for path in [
        TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
    ] {
        let schema = &operation_parameter(&document, path, "new_since_hours")["schema"];
        assert_eq!(
            schema["default"],
            json!(discovery::query::DEFAULT_NEW_SINCE_HOURS)
        );
        assert_eq!(
            schema["maximum"],
            json!(discovery::query::MAX_NEW_SINCE_HOURS)
        );
        assert_eq!(schema["minimum"], json!(0));
    }
    for (path, name) in [
        (TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE, "principal_limit"),
        (TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE, "events_limit"),
    ] {
        assert!(
            operation_parameter(&document, path, name)["description"]
                .as_str()
                .is_some_and(|text| text.contains("`limit`") || text.contains(" limit")),
            "{name} says its 400 names limit"
        );
    }
    assert!(
        operation_parameter(
            &document,
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            "events_before_id"
        )["description"]
            .as_str()
            .is_some_and(|text| text.contains("before_id")),
        "events_before_id says its 400 names before_id"
    );
    let window = DEFAULT_PRINCIPAL_DETAIL_AUDIT_EVENT_LIMIT.to_string();
    assert!(
        document["paths"][PRINCIPAL_ADMIN_ROUTE]["get"]["description"]
            .as_str()
            .is_some_and(|text| text.contains(&window)),
        "getPrincipal states the audit window"
    );
    assert!(
        document["components"]["schemas"]["PrincipalEndpointTouch"]["properties"]["request_count"]
            ["description"]
            .as_str()
            .is_some_and(|text| text.contains(&window)),
        "PrincipalEndpointTouch.request_count states the audit window"
    );
    assert_eq!(
        document["components"]["schemas"]["PrincipalDetail"]["properties"]["anomaly_history"]
            ["maxItems"],
        json!(DEFAULT_PRINCIPAL_ANOMALY_HISTORY_LIMIT)
    );

    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/admin", &stores, FULL);

    // 401: no principal, with a Bearer challenge.
    for path in OBSERVABILITY_READ_PATHS {
        let uri = format!("{path}{}", served_query(path));
        let answer = ask(&router, Method::GET, &uri, None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "GET {path}");
        assert!(
            answer
                .challenge
                .as_deref()
                .is_some_and(|value| value.starts_with("Bearer")),
            "GET {path} 401 challenges with Bearer"
        );
        assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
    }

    // 403: a principal without the permission, on every route.
    for path in OBSERVABILITY_READ_PATHS {
        let uri = format!("{path}{}", served_query(path));
        let answer = ask(&router, Method::GET, &uri, Some(&["nobody"])).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "GET {path}");
        assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
    }

    // No POLICY_FILE: the schema routes answer 403, the others 404.
    let (unconfigured, _unconfigured_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            policy: false,
            ..FULL
        },
    );
    for path in OBSERVABILITY_READ_PATHS {
        let uri = format!("{path}{}", served_query(path));
        let answer = ask(&unconfigured, Method::GET, &uri, Some(&["readers"])).await;
        let schema_route = matches!(
            path,
            SCHEMA_COVERAGE_ADMIN_ROUTE | SCHEMA_INFERRED_ADMIN_ROUTE
        );
        let expected = if schema_route {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(answer.status, expected, "GET {path} without a policy");
        assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
        if !schema_route {
            assert_documented_message(&document, path, "404", &answer.body);
            assert!(
                answer.body["error"]
                    .as_str()
                    .is_some_and(|text| text.contains("POLICY_FILE")),
                "GET {path} without a policy names POLICY_FILE"
            );
        }
    }

    // No stores: the schema routes answer 503 DiscoveryNotConfigured, the
    // others 404 naming the store.
    let (storeless, _storeless_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            discovery: false,
            audit: false,
            principals: false,
            ..FULL
        },
    );
    for path in OBSERVABILITY_READ_PATHS {
        let uri = format!("{path}{}", served_query(path));
        let answer = ask(&storeless, Method::GET, &uri, Some(&["readers"])).await;
        if matches!(
            path,
            SCHEMA_COVERAGE_ADMIN_ROUTE | SCHEMA_INFERRED_ADMIN_ROUTE
        ) {
            assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "GET {path}");
            assert_token_answer(
                &document,
                path,
                "get",
                answer.status,
                &answer.body,
                Some("DiscoveryNotConfigured"),
            );
            assert_documented_message(&document, path, "503", &answer.body);
        } else {
            assert_eq!(answer.status, StatusCode::NOT_FOUND, "GET {path}");
            assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
            assert_documented_message(&document, path, "404", &answer.body);
        }
    }

    // The remaining 404s: no spec, capture off, no samples, unknown
    // endpoint, unknown principal.
    let (specless, _specless_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            spec: false,
            ..FULL
        },
    );
    let answer = ask(
        &specless,
        Method::GET,
        SCHEMA_COVERAGE_ADMIN_ROUTE,
        Some(&["readers"]),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::NOT_FOUND,
        "coverage without a spec"
    );
    assert_token_answer(
        &document,
        SCHEMA_COVERAGE_ADMIN_ROUTE,
        "get",
        answer.status,
        &answer.body,
        None,
    );
    assert_documented_message(&document, SCHEMA_COVERAGE_ADMIN_ROUTE, "404", &answer.body);
    let (captureless, _captureless_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            capture: false,
            ..FULL
        },
    );
    for (router, query, member) in [
        (
            &captureless,
            served_query(SCHEMA_INFERRED_ADMIN_ROUTE),
            "PayloadCaptureNotConfigured",
        ),
        (
            &router,
            "?method=GET&endpoint_template=%2Fusers%2F%7Bid%7D",
            "InferredSchemaNoSamples",
        ),
    ] {
        let uri = format!("{SCHEMA_INFERRED_ADMIN_ROUTE}{query}");
        let answer = ask(router, Method::GET, &uri, Some(&["readers"])).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{member}");
        assert_token_answer(
            &document,
            SCHEMA_INFERRED_ADMIN_ROUTE,
            "get",
            answer.status,
            &answer.body,
            Some(member),
        );
        assert_documented_message(&document, SCHEMA_INFERRED_ADMIN_ROUTE, "404", &answer.body);
    }
    for (path, query, message) in [
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            "?method=GET&endpoint_template=%2Fnone",
            "traffic endpoint was not found",
        ),
        (
            PRINCIPAL_ADMIN_ROUTE,
            "?subject=subject-9&issuer=&auth_method=bearer",
            "principal was not found",
        ),
    ] {
        let answer = ask(
            &router,
            Method::GET,
            &format!("{path}{query}"),
            Some(&["readers"]),
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "GET {path}");
        assert_eq!(answer.body["error"], json!(message), "GET {path}");
        assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
        assert_documented_message(&document, path, "404", &answer.body);
    }

    // The inferred-schema checks run in the documented order: payload
    // capture, then the store, then the query.
    for (router, status) in [
        (&captureless, StatusCode::NOT_FOUND),
        (&storeless, StatusCode::SERVICE_UNAVAILABLE),
        (&router, StatusCode::BAD_REQUEST),
    ] {
        let answer = ask(
            router,
            Method::GET,
            SCHEMA_INFERRED_ADMIN_ROUTE,
            Some(&["readers"]),
        )
        .await;
        assert_eq!(answer.status, status, "inferred schema without a query");
    }

    // The filters the parameter descriptions explain: principal_type maps
    // service to service_token principals, and target_key is
    // "<method> <template>".
    for (query, auth_methods) in [
        ("?principal_type=service", ["service_token"]),
        ("?principal_type=human", ["bearer"]),
    ] {
        let page = served(&document, &router, PRINCIPALS_ADMIN_ROUTE, query).await;
        let found: Vec<&Value> = page["principals"]
            .as_array()
            .expect("principals")
            .iter()
            .map(|record| &record["auth_method"])
            .collect();
        assert_eq!(
            found,
            auth_methods
                .map(|method| json!(method))
                .iter()
                .collect::<Vec<_>>(),
            "{query}"
        );
    }
    for query in [
        "?target_kind=endpoint&target_key=GET%20%2Fusers%2F%7Bid%7D",
        "?target_kind=%20endpoint%20&target_key=%20GET%20%2Fusers%2F%7Bid%7D%20",
    ] {
        let keyed = served(&document, &router, SIGNALS_ADMIN_ROUTE, query).await;
        assert_eq!(
            keyed["signals"]
                .as_array()
                .expect("signals")
                .iter()
                .map(|signal| &signal["id"])
                .collect::<Vec<_>>(),
            [&json!("00000000-0000-4000-8000-000000000001")],
            "target_key selects the endpoint signal, trimmed"
        );
    }
    assert!(
        operation_parameter(&document, SIGNALS_ADMIN_ROUTE, "target_key")["description"]
            .as_str()
            .is_some_and(|text| text.contains("`GET /users/{id}`")),
        "target_key states its format"
    );

    // 400: each refused query names the parameter the handler reports.
    let template = "endpoint_template=%2Fusers%2F%7Bid%7D";
    let detail = |extra: &str| format!("?method=GET&{template}&{extra}");
    let refused: Vec<(&str, String, &str)> = vec![
        (SIGNALS_ADMIN_ROUTE, "?state=x".to_owned(), "state"),
        (SIGNALS_ADMIN_ROUTE, "?limit=0".to_owned(), "limit"),
        (SIGNALS_ADMIN_ROUTE, "?limit=x".to_owned(), "limit"),
        (SIGNALS_ADMIN_ROUTE, "?cursor=zz".to_owned(), "cursor"),
        (TRAFFIC_ENDPOINTS_ADMIN_ROUTE, "?sort=x".to_owned(), "sort"),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?is_new=yes".to_owned(),
            "is_new",
        ),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?min_call_count=-1".to_owned(),
            "min_call_count",
        ),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?new_since_hours=876001".to_owned(),
            "new_since_hours",
        ),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?first_seen_after=yesterday".to_owned(),
            "first_seen_after",
        ),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?cursor=zz".to_owned(),
            "cursor",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("bucket=x"),
            "bucket",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            format!("?{template}"),
            "method",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("principal_limit=0"),
            "limit",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("events_limit=0"),
            "limit",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("events_before_id=-1"),
            "before_id",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("principal_cursor=zz"),
            "principal_cursor",
        ),
        (
            SCHEMA_INFERRED_ADMIN_ROUTE,
            "?endpoint_template=%2Forders".to_owned(),
            "method",
        ),
        (
            SCHEMA_INFERRED_ADMIN_ROUTE,
            "?method=%20&endpoint_template=%2Forders".to_owned(),
            "method",
        ),
        (
            PRINCIPALS_ADMIN_ROUTE,
            "?principal_type=x".to_owned(),
            "principal_type",
        ),
        (
            PRINCIPAL_ADMIN_ROUTE,
            "?subject=subject-1&auth_method=bearer".to_owned(),
            "issuer",
        ),
        (
            PRINCIPAL_ADMIN_ROUTE,
            "?subject=subject-1&issuer=&auth_method=%20".to_owned(),
            "auth_method",
        ),
    ];
    for (path, query, name) in &refused {
        let answer = ask(
            &router,
            Method::GET,
            &format!("{path}{query}"),
            Some(&["readers"]),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "GET {path} {name}");
        assert_eq!(
            answer.body["error"],
            json!(format!("invalid query parameter: {name}")),
            "GET {path} {name}"
        );
        assert_token_answer(&document, path, "get", answer.status, &answer.body, None);
    }

    // Accepted at the bounds: a limit above 500 is clamped, the largest
    // new_since_hours is served, and `issuer=` is the no-issuer sentinel.
    for (path, query) in [
        (SIGNALS_ADMIN_ROUTE, "?limit=501".to_owned()),
        (TRAFFIC_ENDPOINTS_ADMIN_ROUTE, "?limit=501".to_owned()),
        (PRINCIPALS_ADMIN_ROUTE, "?limit=501".to_owned()),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            "?new_since_hours=876000".to_owned(),
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            detail("new_since_hours=876000&principal_limit=501&events_limit=501"),
        ),
        (PRINCIPALS_ADMIN_ROUTE, "?issuer=".to_owned()),
    ] {
        served(&document, &router, path, &query).await;
    }
    let sentinel = served(&document, &router, PRINCIPALS_ADMIN_ROUTE, "?issuer=").await;
    let issuers: Vec<&Value> = sentinel["principals"]
        .as_array()
        .expect("principals")
        .iter()
        .map(|principal| &principal["issuer"])
        .collect();
    assert_eq!(
        issuers,
        [&json!("")],
        "issuer= selects the principals without one"
    );
    // The document lets tooling send that empty value.
    for name in ["ObsIssuerFilter", "ObsIssuerRequired"] {
        assert_eq!(
            document["components"]["parameters"][name]["allowEmptyValue"],
            json!(true),
            "{name} admits the empty no-issuer sentinel"
        );
    }

    // A repeated parameter is refused by the framework with text/plain.
    for path in [
        SCHEMA_INFERRED_ADMIN_ROUTE,
        SIGNALS_ADMIN_ROUTE,
        TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        PRINCIPALS_ADMIN_ROUTE,
        PRINCIPAL_ADMIN_ROUTE,
    ] {
        let name = query_parameter_names(path)
            .into_iter()
            .next()
            .expect("a parameter");
        let uri = format!("{path}?{name}=a&{name}=b");
        let answer = ask(&router, Method::GET, &uri, Some(&["readers"])).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "GET {path} repeated"
        );
        assert!(
            answer.content_type.starts_with("text/plain"),
            "GET {path} repeated answers text/plain"
        );
        assert!(
            documented_response(&document, path, "400")["content"]
                .get("text/plain")
                .is_some(),
            "GET {path} documents the text/plain 400"
        );
    }

    // Every other method is 405.
    for path in OBSERVABILITY_READ_PATHS {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let answer = ask(&router, method.clone(), path, Some(&["readers"])).await;
            assert_eq!(
                answer.status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }

    // open_signals only for a caller who also holds admin:signals:read.
    for (roles, present) in [(&["traffic-reader"][..], false), (&["readers"][..], true)] {
        let list = served_as(&document, &router, TRAFFIC_ENDPOINTS_ADMIN_ROUTE, "", roles).await;
        let endpoints = list["endpoints"].as_array().expect("endpoints");
        assert!(!endpoints.is_empty(), "the inventory is seeded");
        assert!(
            endpoints
                .iter()
                .all(|endpoint| endpoint.get("open_signals").is_some() == present),
            "open_signals present is {present} for {roles:?}"
        );
        let detail = served_as(
            &document,
            &router,
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            served_query(TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE),
            roles,
        )
        .await;
        assert_eq!(
            detail["endpoint"].get("open_signals").is_some(),
            present,
            "detail open_signals for {roles:?}"
        );
    }

    // The 500 and 503 bodies the handlers build: every 500 message the
    // document lists is one admin_observability.rs sends, and each body,
    // like the store-unavailable 503, validates.
    let handler_source = include_str!("admin_observability.rs");
    let failed = documented_response(&document, SIGNALS_ADMIN_ROUTE, "500");
    let description = failed["description"].as_str().expect("a description");
    let messages: Vec<&str> = description.split('`').skip(1).step_by(2).collect();
    assert!(
        messages.len() >= 10,
        "ObsQueryFailed lists the 500 messages"
    );
    for message in messages {
        assert!(
            handler_source.contains(&format!("\"{message}\"")),
            "the handlers send no 500 {message:?}"
        );
        let body = json_body(internal_server_error(message)).await;
        for path in OBSERVABILITY_READ_PATHS {
            assert_token_answer(
                &document,
                path,
                "get",
                StatusCode::INTERNAL_SERVER_ERROR,
                &body,
                None,
            );
        }
    }
    let unavailable = json_body(service_unavailable("discovery store is unavailable")).await;
    for path in OBSERVABILITY_READ_PATHS {
        let member = matches!(
            path,
            SCHEMA_COVERAGE_ADMIN_ROUTE | SCHEMA_INFERRED_ADMIN_ROUTE
        )
        .then_some("AdminError");
        assert_token_answer(
            &document,
            path,
            "get",
            StatusCode::SERVICE_UNAVAILABLE,
            &unavailable,
            member,
        );
    }
}

/// The property names a component schema lists.
fn schema_property_names(document: &Value, schema_name: &str) -> BTreeSet<String> {
    document["components"]["schemas"][schema_name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema_name} has no properties"))
        .keys()
        .cloned()
        .collect()
}

/// `members` of the objects in `items` are each seen both present and
/// absent across the bodies.
fn assert_both_ways(items: &[&Value], member: &str, what: &str) {
    assert!(
        items.iter().any(|item| item.get(member).is_some()),
        "{what}.{member} is never present in the bodies"
    );
    assert!(
        items.iter().any(|item| item.get(member).is_none()),
        "{what}.{member} is never absent in the bodies"
    );
}

/// The objects of the array at `pointer` in each body.
fn items_at<'a>(bodies: &[&'a Value], pointer: &str) -> Vec<&'a Value> {
    bodies
        .iter()
        .filter_map(|body| body.pointer(pointer).and_then(Value::as_array))
        .flatten()
        .collect()
}

/// The schema of a status-count is a `u16`; `cluster_app_tests` documents
/// the wider types.
impl DocumentedNumber for u16 {
    const TYPE: NumericType = NumericType {
        kind: "integer",
        unsigned: true,
        nullable: false,
    };
}

/// Test 3: every body the read routes send validates against the schema
/// the document gives it, the schemas name exactly the members the Rust
/// types serialize, and each schema is closed.
#[tokio::test]
async fn the_admin_openapi_observability_read_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for schema_name in OBSERVABILITY_FAMILY_SCHEMAS {
        assert!(
            schemas.get(schema_name).is_some(),
            "{schema_name} is missing"
        );
    }
    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/admin", &stores, FULL);
    let (auditless, _auditless_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            audit: false,
            ..FULL
        },
    );

    let coverage = served(&document, &router, SCHEMA_COVERAGE_ADMIN_ROUTE, "").await;
    let inferred = served(
        &document,
        &router,
        SCHEMA_INFERRED_ADMIN_ROUTE,
        served_query(SCHEMA_INFERRED_ADMIN_ROUTE),
    )
    .await;
    let signals = served(&document, &router, SIGNALS_ADMIN_ROUTE, "").await;
    let signals_first = served(&document, &router, SIGNALS_ADMIN_ROUTE, "?limit=1").await;
    let traffic = served(&document, &router, TRAFFIC_ENDPOINTS_ADMIN_ROUTE, "").await;
    let traffic_plain = served_as(
        &document,
        &router,
        TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
        "",
        &["traffic-reader"],
    )
    .await;
    let detail_query = served_query(TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE);
    let detail = served(
        &document,
        &router,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        detail_query,
    )
    .await;
    let detail_paged = served(
        &document,
        &router,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        &format!("{detail_query}&events_limit=1&principal_limit=1"),
    )
    .await;
    let detail_plain = served_as(
        &document,
        &router,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        detail_query,
        &["traffic-reader"],
    )
    .await;
    let detail_omitted = served(
        &document,
        &auditless,
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
        detail_query,
    )
    .await;
    let principals = served(&document, &router, PRINCIPALS_ADMIN_ROUTE, "").await;
    let principal = served(
        &document,
        &router,
        PRINCIPAL_ADMIN_ROUTE,
        served_query(PRINCIPAL_ADMIN_ROUTE),
    )
    .await;
    let principal_auditless = served(
        &document,
        &auditless,
        PRINCIPAL_ADMIN_ROUTE,
        served_query(PRINCIPAL_ADMIN_ROUTE),
    )
    .await;

    // The seeds reach every part of every body.
    assert!(!items_at(&[&coverage], "/undocumented_endpoints").is_empty());
    assert!(!items_at(&[&coverage], "/unused_operations").is_empty());
    assert!(!items_at(&[&inferred], "/query_params").is_empty());
    assert!(!items_at(&[&inferred], "/json_body_keys").is_empty());
    assert!(signals["signals"]
        .as_array()
        .is_some_and(|all| all.len() >= 3));
    assert!(signals_first["next_cursor"].is_string());
    assert!(signals["next_cursor"].is_null());
    assert!(!items_at(&[&detail], "/audit/time_series").is_empty());
    assert!(!items_at(&[&detail], "/audit/recent_events").is_empty());
    assert!(detail_paged["principals"]["next_cursor"].is_string());
    assert!(!items_at(&[&principal], "/endpoints_touched").is_empty());
    assert!(!items_at(&[&principal], "/rules_hit").is_empty());
    assert!(!items_at(&[&principal], "/anomaly_history").is_empty());
    assert_eq!(principal_auditless["endpoints_touched"], json!([]));
    assert_eq!(principal_auditless["rules_hit"], json!([]));
    assert_eq!(principal["tools_called"], json!([]));

    // Both audit arms, each against the oneOf member it is.
    let audit_validator = |member: &str| admin_openapi_validator(&document, member);
    for (body, member, other) in [
        (
            &detail,
            "TrafficEndpointAuditAvailable",
            "TrafficEndpointAuditOmitted",
        ),
        (
            &detail_paged,
            "TrafficEndpointAuditAvailable",
            "TrafficEndpointAuditOmitted",
        ),
        (
            &detail_omitted,
            "TrafficEndpointAuditOmitted",
            "TrafficEndpointAuditAvailable",
        ),
    ] {
        assert!(
            audit_validator(member).is_valid(&body["audit"]),
            "audit is a {member}"
        );
        assert!(
            !audit_validator(other).is_valid(&body["audit"]),
            "audit is not a {other}"
        );
    }

    // The coverage comparison drops the routing context (OpenApiCoverage::
    // compare), so the four routing members of SchemaObservedEndpoint are
    // never sent, as the document says, although the store holds routing
    // contexts for the undocumented endpoint.
    for endpoint in items_at(&[&coverage], "/undocumented_endpoints") {
        for member in [
            "route_host",
            "route_path_prefix",
            "upstream_origin",
            "routing_context_known_since",
        ] {
            assert!(
                endpoint.get(member).is_none(),
                "SchemaObservedEndpoint.{member} is sent: document it"
            );
        }
    }
    let never_sent = schemas["SchemaObservedEndpoint"]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        never_sent.contains("never sends"),
        "SchemaObservedEndpoint says its routing members are never sent"
    );

    // Each optional member, absent and present.
    for (items, member, what) in [
        (
            items_at(&[&coverage], "/unused_operations"),
            "operation_id",
            "SchemaOpenApiOperation",
        ),
        (
            items_at(&[&coverage], "/unused_operations"),
            "summary",
            "SchemaOpenApiOperation",
        ),
        (
            items_at(&[&inferred], "/query_params"),
            "name",
            "InferredQueryParam",
        ),
        (
            items_at(&[&inferred], "/query_params"),
            "name_hash",
            "InferredQueryParam",
        ),
        (
            items_at(&[&inferred], "/json_body_keys"),
            "name",
            "InferredJsonBodyKey",
        ),
        (
            items_at(&[&inferred], "/json_body_keys"),
            "name_hash",
            "InferredJsonBodyKey",
        ),
        (
            items_at(&[&traffic, &traffic_plain], "/endpoints"),
            "open_signals",
            "TrafficEndpointSummary",
        ),
        (
            vec![&detail["endpoint"], &detail_plain["endpoint"]],
            "open_signals",
            "TrafficEndpointDetail",
        ),
        (
            items_at(&[&traffic, &detail], "/endpoints/0/routing_contexts")
                .into_iter()
                .chain(items_at(&[&detail], "/endpoint/routing_contexts"))
                .collect(),
            "route_host",
            "TrafficRoutingContext",
        ),
        (
            items_at(&[&detail], "/endpoint/routing_contexts"),
            "route_path_prefix",
            "TrafficRoutingContext",
        ),
        (
            items_at(&[&detail], "/principals/principals"),
            "issuer",
            "TrafficEndpointPrincipal",
        ),
        (
            vec![&detail["audit"], &detail_paged["audit"]],
            "recent_events_next_cursor",
            "TrafficEndpointAuditAvailable",
        ),
    ] {
        assert_both_ways(&items, member, what);
    }
    assert!(
        principals["principals"]
            .as_array()
            .expect("principals")
            .iter()
            .any(|record| record["issuer"] == json!("")),
        "a principal without an issuer is listed with issuer \"\""
    );

    // An unexpected member at the top and in one nested object of each
    // body is refused.
    for (path, body, nested) in [
        (
            SCHEMA_COVERAGE_ADMIN_ROUTE,
            &coverage,
            "/undocumented_endpoints/0",
        ),
        (
            SCHEMA_INFERRED_ADMIN_ROUTE,
            &inferred,
            "/query_params/0/value_types/0",
        ),
        (SIGNALS_ADMIN_ROUTE, &signals, "/signals/0/target"),
        (
            TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
            &traffic,
            "/endpoints/0/latency",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            &detail,
            "/audit/recent_events/0",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            &detail_omitted,
            "/audit",
        ),
        (
            TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
            &detail,
            "/principals/principals/0",
        ),
        (PRINCIPALS_ADMIN_ROUTE, &principals, "/principals/0"),
        (PRINCIPAL_ADMIN_ROUTE, &principal, "/endpoints_touched/0"),
        (
            PRINCIPAL_ADMIN_ROUTE,
            &principal,
            "/anomaly_history/0/target",
        ),
    ] {
        let validator = super::admin_tokens_openapi_tests::token_response_validator(
            &document, path, "get", "200",
        );
        let mut extra = body.clone();
        extra["unexpected"] = json!(1);
        assert!(
            !validator.is_valid(&extra),
            "GET {path}: a member at the top"
        );
        let mut extra = body.clone();
        extra
            .pointer_mut(nested)
            .unwrap_or_else(|| panic!("GET {path} has {nested}"))["unexpected"] = json!(1);
        assert!(
            !validator.is_valid(&extra),
            "GET {path}: a member inside {nested}"
        );
    }
    let mut tools = principal.clone();
    tools["tools_called"] = json!([{}]);
    assert!(
        !super::admin_tokens_openapi_tests::token_response_validator(
            &document,
            PRINCIPAL_ADMIN_ROUTE,
            "get",
            "200"
        )
        .is_valid(&tools),
        "tools_called holds nothing"
    );

    // The closed schemas name exactly what the Rust types serialize.
    use discovery::query as q;
    let enrichment = member_names!(TrafficEndpointAuditEnrichment {
        available,
        match_strategy,
        match_limitations,
        omitted_reason,
        time_series_truncated,
        time_series,
        recent_events,
        recent_events_next_cursor,
        recent_events_scan_truncated,
    });
    let omitted: BTreeSet<String> = [
        "available",
        "match_strategy",
        "match_limitations",
        "omitted_reason",
    ]
    .map(str::to_owned)
    .into();
    let available: BTreeSet<String> = enrichment
        .iter()
        .filter(|member| member.as_str() != "omitted_reason")
        .cloned()
        .collect();
    assert!(omitted.is_subset(&enrichment));
    for (schema_name, members) in [
        (
            "SchemaCoverageReport",
            member_names!(discovery::openapi::SchemaCoverageReport {
                spec_configured,
                discovery_configured,
                undocumented_endpoints,
                unused_operations,
            }),
        ),
        (
            "SchemaObservedEndpoint",
            member_names!(q::ObservedEndpoint {
                method,
                endpoint_template,
                route_host,
                route_path_prefix,
                upstream_origin,
                routing_context_known_since,
            }),
        ),
        (
            "SchemaOpenApiOperation",
            member_names!(discovery::openapi::OpenApiOperation {
                method,
                path_template,
                operation_id,
                summary,
                source,
            } skip { request_shape }),
        ),
        (
            "InferredRequestSchema",
            member_names!(q::InferredRequestSchema {
                method,
                endpoint_template,
                sample_count,
                required_threshold,
                query_params,
                json_body_keys,
            }),
        ),
        (
            "InferredQueryParam",
            member_names!(q::InferredQueryParam {
                name,
                name_hash,
                redacted,
                present_count,
                frequency,
                required,
                value_types,
            }),
        ),
        (
            "InferredValueTypeCount",
            member_names!(q::InferredValueTypeCount { value_type, count }),
        ),
        (
            "InferredJsonBodyKey",
            member_names!(q::InferredJsonBodyKey {
                name,
                name_hash,
                redacted,
                present_count,
                frequency,
                required,
            }),
        ),
        (
            "Signal",
            member_names!(discovery::signals::Signal {
                id,
                signal_type,
                target,
                explanation,
                evidence,
                state,
                created_at,
                updated_at,
                transitioned_at,
                transitioned_by,
                revision,
            }),
        ),
        (
            "SignalTarget",
            member_names!(discovery::signals::SignalTarget { kind, identity }),
        ),
        (
            "SignalPage",
            member_names!(discovery::signals::SignalListPage {
                signals,
                next_cursor
            }),
        ),
        (
            "TrafficEndpointPage",
            member_names!(q::EndpointListPage {
                endpoints,
                next_cursor
            }),
        ),
        (
            "TrafficEndpointSummary",
            member_names!(q::EndpointSummary {
                method,
                endpoint_template,
                first_seen,
                last_seen,
                call_count,
                schema_mismatch_count,
                distinct_principal_count,
                is_new,
                reviewed,
                reviewed_at,
                reviewed_by,
                review_revision,
                covered_by_rule,
                coverage_scope,
                routing_context_known,
                routing_context_known_since,
                routing_contexts,
                open_signals,
                latency,
                status_counts,
            }),
        ),
        (
            "TrafficEndpointDetail",
            member_names!(q::EndpointAggregateDetail {
                method,
                endpoint_template,
                first_seen,
                last_seen,
                call_count,
                schema_mismatch_count,
                distinct_principal_count,
                is_new,
                reviewed,
                reviewed_at,
                reviewed_by,
                review_revision,
                covered_by_rule,
                coverage_scope,
                routing_context_known,
                routing_context_known_since,
                routing_contexts,
                open_signals,
                latency,
                status_counts,
                updated_at,
            }),
        ),
        (
            "TrafficRoutingContext",
            member_names!(q::EndpointRoutingContext {
                route_host,
                route_path_prefix,
                upstream_origin,
                first_seen,
                last_seen,
                call_count,
                distinct_principal_count,
                covered_by_rule,
                coverage_scope,
            }),
        ),
        (
            "TrafficLatencySummary",
            member_names!(q::EndpointLatencySummary {
                count,
                p50_ms,
                p95_ms,
                p99_ms
            }),
        ),
        (
            "TrafficLatencyDetail",
            member_names!(q::EndpointLatencyDetail {
                count,
                p50_ms,
                p95_ms,
                p99_ms,
                sample_count,
            }),
        ),
        (
            "TrafficStatusCount",
            member_names!(q::StatusCount { status, count }),
        ),
        (
            "TrafficOpenSignalSummary",
            member_names!(q::OpenSignalSummary {
                count,
                signal_types
            }),
        ),
        (
            "TrafficEndpointDetailResponse",
            member_names!(TrafficEndpointDetailResponse {
                endpoint,
                principals,
                audit
            }),
        ),
        (
            "TrafficEndpointPrincipalPage",
            member_names!(q::PrincipalPage {
                principals,
                next_cursor
            }),
        ),
        (
            "TrafficEndpointPrincipal",
            member_names!(q::EndpointPrincipal {
                user_id,
                issuer,
                auth_method,
                first_seen,
                last_seen,
            }),
        ),
        ("TrafficEndpointAuditAvailable", available),
        ("TrafficEndpointAuditOmitted", omitted),
        (
            "TrafficTimeSeriesPoint",
            member_names!(audit::query::EndpointTimeSeriesPoint {
                bucket_start,
                count
            }),
        ),
        (
            "TrafficRecentEvent",
            member_names!(audit::query::EndpointRecentEvent {
                id,
                event_id,
                request_id,
                timestamp,
                method,
                path,
                status,
                actor,
            }),
        ),
        (
            "PrincipalListPage",
            member_names!(PrincipalListResponse {
                principals,
                next_cursor,
                anonymous_request_count,
            }),
        ),
        (
            "PrincipalRecord",
            member_names!(auth::principal_directory::PrincipalDirectoryRecord {
                subject,
                issuer,
                auth_method,
                email,
                org_id,
                first_seen,
                last_seen,
                request_count,
            }),
        ),
        (
            "PrincipalDetail",
            member_names!(PrincipalDetailResponse {
                principal,
                endpoints_touched,
                rules_hit,
                anomaly_history,
                tools_called,
            }),
        ),
        (
            "PrincipalEndpointTouch",
            member_names!(PrincipalEndpointTouch {
                method,
                path,
                request_count,
                last_seen
            }),
        ),
    ] {
        assert_eq!(
            schema_property_names(&document, schema_name),
            members,
            "{schema_name}"
        );
    }

    // Enumerations, from exhaustive matches.
    use discovery::signals::SignalLifecycleState as State;
    let states: Vec<&str> = [State::Open, State::Acknowledged, State::Dismissed]
        .into_iter()
        .map(|state| {
            let name = match state {
                State::Open => "open",
                State::Acknowledged => "acknowledged",
                State::Dismissed => "dismissed",
            };
            assert_eq!(state.as_str(), name);
            name
        })
        .collect();
    assert_eq!(
        schemas["Signal"]["properties"]["state"]["enum"],
        json!(states)
    );
    assert_eq!(
        operation_parameter(&document, SIGNALS_ADMIN_ROUTE, "state")["schema"]["enum"],
        json!(states)
    );
    use q::EndpointCoverageScope as Scope;
    let scopes: Vec<Value> = [
        Scope::None,
        Scope::Unknown,
        Scope::Principal,
        Scope::Endpoint,
        Scope::Mixed,
    ]
    .into_iter()
    .map(|scope| {
        let name = match scope {
            Scope::None => "none",
            Scope::Unknown => "unknown",
            Scope::Principal => "principal",
            Scope::Endpoint => "endpoint",
            Scope::Mixed => "mixed",
        };
        assert_eq!(
            serde_json::to_value(scope).expect("a scope serializes"),
            json!(name)
        );
        json!(name)
    })
    .collect();
    for schema_name in [
        "TrafficEndpointSummary",
        "TrafficEndpointDetail",
        "TrafficRoutingContext",
    ] {
        assert_eq!(
            schemas[schema_name]["properties"]["coverage_scope"]["enum"],
            json!(scopes),
            "{schema_name}.coverage_scope"
        );
    }
    use q::EndpointSort as Sort;
    let sorts: Vec<&str> = [Sort::LastSeen, Sort::CallCount, Sort::FirstSeen]
        .into_iter()
        .map(|sort| {
            let name = match sort {
                Sort::LastSeen => "last_seen",
                Sort::CallCount => "call_count",
                Sort::FirstSeen => "first_seen",
            };
            assert_eq!(Sort::parse(name), Ok(sort));
            name
        })
        .collect();
    let sort = &operation_parameter(&document, TRAFFIC_ENDPOINTS_ADMIN_ROUTE, "sort")["schema"];
    assert_eq!(sort["enum"], json!(sorts));
    assert_eq!(sort["default"], json!("last_seen"));

    // Numeric members, typed by the compiler.
    let skipped_not_null = |kind: NumericType| NumericType {
        nullable: false,
        ..kind
    };
    let numeric_fields: Vec<(&str, &str, NumericType)> = vec![
        (
            "InferredRequestSchema",
            "sample_count",
            numeric(|v: &q::InferredRequestSchema| &v.sample_count),
        ),
        (
            "InferredRequestSchema",
            "required_threshold",
            numeric(|v: &q::InferredRequestSchema| &v.required_threshold),
        ),
        (
            "InferredQueryParam",
            "present_count",
            numeric(|v: &q::InferredQueryParam| &v.present_count),
        ),
        (
            "InferredQueryParam",
            "frequency",
            numeric(|v: &q::InferredQueryParam| &v.frequency),
        ),
        (
            "InferredValueTypeCount",
            "count",
            numeric(|v: &q::InferredValueTypeCount| &v.count),
        ),
        (
            "InferredJsonBodyKey",
            "present_count",
            numeric(|v: &q::InferredJsonBodyKey| &v.present_count),
        ),
        (
            "InferredJsonBodyKey",
            "frequency",
            numeric(|v: &q::InferredJsonBodyKey| &v.frequency),
        ),
        (
            "Signal",
            "revision",
            numeric(|v: &discovery::signals::Signal| &v.revision),
        ),
        (
            "TrafficEndpointSummary",
            "call_count",
            numeric(|v: &q::EndpointSummary| &v.call_count),
        ),
        (
            "TrafficEndpointSummary",
            "schema_mismatch_count",
            numeric(|v: &q::EndpointSummary| &v.schema_mismatch_count),
        ),
        (
            "TrafficEndpointSummary",
            "distinct_principal_count",
            numeric(|v: &q::EndpointSummary| &v.distinct_principal_count),
        ),
        (
            "TrafficEndpointSummary",
            "review_revision",
            numeric(|v: &q::EndpointSummary| &v.review_revision),
        ),
        (
            "TrafficEndpointDetail",
            "call_count",
            numeric(|v: &q::EndpointAggregateDetail| &v.call_count),
        ),
        (
            "TrafficEndpointDetail",
            "schema_mismatch_count",
            numeric(|v: &q::EndpointAggregateDetail| &v.schema_mismatch_count),
        ),
        (
            "TrafficEndpointDetail",
            "distinct_principal_count",
            numeric(|v: &q::EndpointAggregateDetail| &v.distinct_principal_count),
        ),
        (
            "TrafficEndpointDetail",
            "review_revision",
            numeric(|v: &q::EndpointAggregateDetail| &v.review_revision),
        ),
        (
            "TrafficRoutingContext",
            "call_count",
            numeric(|v: &q::EndpointRoutingContext| &v.call_count),
        ),
        (
            "TrafficRoutingContext",
            "distinct_principal_count",
            numeric(|v: &q::EndpointRoutingContext| &v.distinct_principal_count),
        ),
        (
            "TrafficLatencySummary",
            "count",
            numeric(|v: &q::EndpointLatencySummary| &v.count),
        ),
        (
            "TrafficLatencySummary",
            "p50_ms",
            numeric(|v: &q::EndpointLatencySummary| &v.p50_ms),
        ),
        (
            "TrafficLatencySummary",
            "p95_ms",
            numeric(|v: &q::EndpointLatencySummary| &v.p95_ms),
        ),
        (
            "TrafficLatencySummary",
            "p99_ms",
            numeric(|v: &q::EndpointLatencySummary| &v.p99_ms),
        ),
        (
            "TrafficLatencyDetail",
            "count",
            numeric(|v: &q::EndpointLatencyDetail| &v.count),
        ),
        (
            "TrafficLatencyDetail",
            "p50_ms",
            numeric(|v: &q::EndpointLatencyDetail| &v.p50_ms),
        ),
        (
            "TrafficLatencyDetail",
            "p95_ms",
            numeric(|v: &q::EndpointLatencyDetail| &v.p95_ms),
        ),
        (
            "TrafficLatencyDetail",
            "p99_ms",
            numeric(|v: &q::EndpointLatencyDetail| &v.p99_ms),
        ),
        (
            "TrafficLatencyDetail",
            "sample_count",
            numeric(|v: &q::EndpointLatencyDetail| &v.sample_count),
        ),
        (
            "TrafficStatusCount",
            "status",
            numeric(|v: &q::StatusCount| &v.status),
        ),
        (
            "TrafficStatusCount",
            "count",
            numeric(|v: &q::StatusCount| &v.count),
        ),
        (
            "TrafficOpenSignalSummary",
            "count",
            numeric(|v: &q::OpenSignalSummary| &v.count),
        ),
        // Skipped when there is no further page, never sent as null.
        (
            "TrafficEndpointAuditAvailable",
            "recent_events_next_cursor",
            skipped_not_null(numeric(|v: &TrafficEndpointAuditEnrichment| {
                &v.recent_events_next_cursor
            })),
        ),
        (
            "TrafficTimeSeriesPoint",
            "count",
            numeric(|v: &audit::query::EndpointTimeSeriesPoint| &v.count),
        ),
        (
            "TrafficRecentEvent",
            "id",
            numeric(|v: &audit::query::EndpointRecentEvent| &v.id),
        ),
        (
            "TrafficRecentEvent",
            "status",
            numeric(|v: &audit::query::EndpointRecentEvent| &v.status),
        ),
        (
            "PrincipalListPage",
            "anonymous_request_count",
            numeric(|v: &PrincipalListResponse| &v.anonymous_request_count),
        ),
        (
            "PrincipalRecord",
            "request_count",
            numeric(|v: &auth::principal_directory::PrincipalDirectoryRecord| &v.request_count),
        ),
        (
            "PrincipalEndpointTouch",
            "request_count",
            numeric(|v: &PrincipalEndpointTouch| &v.request_count),
        ),
    ];
    let mut numeric_properties = BTreeSet::new();
    for &schema_name in observability_read_schemas() {
        for (field, property) in schemas[schema_name]["properties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            if schema_types(property)
                .iter()
                .any(|kind| matches!(*kind, "integer" | "number"))
            {
                numeric_properties.insert((schema_name, field.as_str()));
            }
        }
    }
    assert_eq!(
        numeric_properties,
        numeric_fields
            .iter()
            .map(|(schema_name, field, _)| (*schema_name, *field))
            .collect::<BTreeSet<_>>(),
        "numeric properties"
    );
    for (schema_name, field, rust_type) in &numeric_fields {
        let property = &schemas[schema_name]["properties"][field];
        let expected = if rust_type.nullable {
            vec![rust_type.kind, "null"]
        } else {
            vec![rust_type.kind]
        };
        assert_eq!(schema_types(property), expected, "{schema_name}.{field}");
        if rust_type.unsigned {
            assert_eq!(property["minimum"], json!(0), "{schema_name}.{field}");
        }
    }
}

/// Every example value of the observability operations, their `$ref`d
/// responses and parameters included, with where it is.
fn observability_examples(document: &Value) -> Vec<(String, Value)> {
    fn collect(document: &Value, value: &Value, at: &str, found: &mut Vec<(String, Value)>) {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    let child_at = format!("{at}/{key}");
                    match key.as_str() {
                        "example" => found.push((child_at, child.clone())),
                        "examples" => {
                            for (name, example) in child.as_object().into_iter().flatten() {
                                found
                                    .push((format!("{child_at}/{name}"), example["value"].clone()));
                            }
                        }
                        "$ref" => {
                            let reference = child.as_str().expect("a $ref is a string");
                            if !reference.starts_with("#/components/schemas/") {
                                let target = resolve_local_ref(document, value);
                                collect(document, target, &format!("{at} {reference}"), found);
                            }
                        }
                        _ => collect(document, child, &child_at, found),
                    }
                }
            }
            Value::Array(array) => {
                for (index, child) in array.iter().enumerate() {
                    collect(document, child, &format!("{at}/{index}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for (at, operation) in observability_operations(document) {
        collect(document, operation, &at, &mut found);
    }
    for schema_name in OBSERVABILITY_FAMILY_SCHEMAS {
        collect(
            document,
            &document["components"]["schemas"][schema_name],
            &format!("#/components/schemas/{schema_name}"),
            &mut found,
        );
    }
    found
}

/// The members that name an observed principal: an example may show only
/// the placeholder `subject-1` in them.
const PRINCIPAL_MEMBERS: [&str; 6] = [
    "initial_principal",
    "user_id",
    "subject",
    "actor",
    "principal",
    "transitioned_by",
];

/// The redaction rules of test 4 over one example value; `member` is the
/// key the value sits under, `prose` whether it is inside an explanation
/// or evidence.
fn check_example_value(value: &Value, at: &str, member: &str, prose: bool) -> Result<(), String> {
    match value {
        Value::String(text) => {
            check_example_string(text, at)?;
            if let Some(hash) = text.strip_prefix("sha256:") {
                if hash.len() != 64 || hash.bytes().any(|byte| byte != b'0') {
                    return Err(format!("{at} holds a sha256 value that is not all zeros"));
                }
            }
            if PRINCIPAL_MEMBERS.contains(&member) && text != "subject-1" {
                return Err(format!("{at} names a principal other than subject-1"));
            }
            if prose {
                let mut rest = text.as_str();
                while let Some(index) = rest.find("principal ") {
                    rest = &rest[index + "principal ".len()..];
                    let named = rest.split_whitespace().next().unwrap_or_default();
                    if named.trim_end_matches(['.', ',']) != "subject-1" {
                        return Err(format!("{at} names a principal other than subject-1"));
                    }
                }
            }
            Ok(())
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                check_example_value(child, &format!("{at}/{index}"), member, prose)?;
            }
            Ok(())
        }
        Value::Object(object) => {
            for (key, child) in object {
                let child_at = format!("{at}/{key}");
                if key == "email" && !child.is_null() {
                    return Err(format!("{child_at} is not null"));
                }
                let in_prose = prose || key == "explanation" || key == "evidence";
                check_example_value(child, &child_at, key, in_prose)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_observability_examples(document: &Value) -> Result<usize, String> {
    let examples = observability_examples(document);
    for (at, example) in &examples {
        check_example_value(example, at, "", false)?;
    }
    Ok(examples.len())
}

/// Test 4: the observability examples carry only placeholders: no address
/// or URL, zero-led UUIDs, all-zero hashes, null e-mails, and `subject-1`
/// wherever a principal is named.
#[test]
fn the_admin_openapi_observability_examples_carry_no_observed_identity() {
    let document = admin_openapi_document();
    match check_observability_examples(&document) {
        Ok(count) => assert!(count >= 7, "every read operation shows an example"),
        Err(problem) => panic!("{problem}"),
    }

    // An endpoint principal's auth_method is the audited actor's auth mode,
    // so the traffic-detail example uses that vocabulary, not the principal
    // directory's.
    let audit_modes: Vec<&str> = [
        auth::AuthMethod::Cookie,
        auth::AuthMethod::Bearer,
        auth::AuthMethod::ServiceToken,
        auth::AuthMethod::ClientCertificate,
    ]
    .iter()
    .map(auth::AuthMethod::audit_mode)
    .collect();
    let detail_auth_method = format!(
        "/paths/{}/get/responses/200/content/application~1json/example/principals/principals/0/auth_method",
        TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE.replace('/', "~1")
    );
    let detail_auth_method = document
        .pointer(&detail_auth_method)
        .and_then(Value::as_str)
        .expect("getTrafficEndpoint shows an endpoint principal");
    assert!(
        audit_modes.contains(&detail_auth_method),
        "the endpoint principal example uses an audit auth mode"
    );

    // Each rule refuses a document copy that breaks it.
    let example_pointer = format!(
        "/paths/{}/get/responses/200/content/application~1json/example",
        PRINCIPALS_ADMIN_ROUTE.replace('/', "~1")
    );
    let mut broken: Vec<Value> = Vec::new();
    for (member, value) in [
        ("email", json!("a@b.c")),
        ("subject", json!("subject-2")),
        ("org_id", json!("see http placeholder")),
    ] {
        let mut copy = document.clone();
        copy.pointer_mut(&example_pointer)
            .expect("listPrincipals shows an example")["principals"][0][member] = value;
        broken.push(copy);
    }
    let mut copy = document.clone();
    copy["components"]["schemas"]["Signal"]["example"] = json!({
        "explanation": "first seen by principal subject-2.",
        "id": "00000000-0000-4000-8000-000000000001",
    });
    broken.push(copy);
    let mut copy = document.clone();
    copy["components"]["schemas"]["InferredQueryParam"]["example"] =
        json!({"name_hash": format!("sha256:{}", "1".repeat(64))});
    broken.push(copy);
    for (index, copy) in broken.iter().enumerate() {
        assert!(
            check_observability_examples(copy).is_err(),
            "broken copy {index} is refused"
        );
    }
}

// The four mutations (19g-B): spec s19g tests 6, 6a, 7 and 8. Bodies come
// through the router unless a comment says the handler is called directly.

/// Each mutation: path, operationId, permission, the documented response
/// keys and the parameter components it lists (spec s19g 4.5).
type MutationOperation = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

const MUTATION_OPERATIONS: [MutationOperation; 4] = [
    (
        SIGNAL_ACKNOWLEDGE_ADMIN_ROUTE,
        "acknowledgeSignal",
        ADMIN_SIGNALS_WRITE_PERMISSION,
        &["200", "400", "401", "403", "404", "409", "500", "503"],
        &["SignalId", "ObsIfMatch"],
    ),
    (
        SIGNAL_DISMISS_ADMIN_ROUTE,
        "dismissSignal",
        ADMIN_SIGNALS_WRITE_PERMISSION,
        &["200", "400", "401", "403", "404", "409", "500", "503"],
        &["SignalId", "ObsIfMatch"],
    ),
    (
        TRAFFIC_ENDPOINT_REVIEW_ADMIN_ROUTE,
        "reviewTrafficEndpoint",
        ADMIN_TRAFFIC_WRITE_PERMISSION,
        &[
            "200", "400", "401", "403", "404", "409", "413", "500", "503",
        ],
        &["ObsIfMatch"],
    ),
    (
        PRINCIPAL_DELEGATED_TOKENS_REVOKE_ADMIN_ROUTE,
        "revokePrincipalDelegatedTokens",
        ADMIN_PRINCIPALS_WRITE_PERMISSION,
        &["200", "400", "401", "403", "404", "409", "413", "503"],
        &[],
    ),
];

const ACKNOWLEDGE: &str = SIGNAL_ACKNOWLEDGE_ADMIN_ROUTE;
const DISMISS: &str = SIGNAL_DISMISS_ADMIN_ROUTE;
const REVIEW: &str = TRAFFIC_ENDPOINT_REVIEW_ADMIN_ROUTE;
const PURGE: &str = PRINCIPAL_DELEGATED_TOKENS_REVOKE_ADMIN_ROUTE;
const WRITERS: &[&str] = &["writers"];
const READERS: &[&str] = &["readers"];

/// The seeded signals: 1 and 3 open, 2 acknowledged; 9 is not stored.
fn signal_id(n: u8) -> String {
    format!("00000000-0000-4000-8000-00000000000{n}")
}

/// `route` with its `{id}` filled in; a route without one is unchanged.
fn signal_uri(route: &str, id: &str) -> String {
    route.replace("{id}", id)
}

fn review_body(method: &str, endpoint_template: &str, reviewed: bool) -> String {
    json!({"method": method, "endpoint_template": endpoint_template, "reviewed": reviewed})
        .to_string()
}

/// A purge request for the placeholder principal.
fn purge_body() -> String {
    json!({"issuer": "issuer-1", "subject": "subject-1"}).to_string()
}

type Headers = Vec<(&'static str, header::HeaderValue)>;

/// A bearer and `Content-Type: application/json`, which pass CSRF and the
/// request pipeline, then `extra`.
fn bearer_json(extra: &[(&'static str, &str)]) -> Headers {
    let mut headers: Headers = vec![
        (
            "content-type",
            header::HeaderValue::from_static("application/json"),
        ),
        (
            "authorization",
            header::HeaderValue::from_static("Bearer test-token"),
        ),
    ];
    headers.extend(extra.iter().map(|(name, value)| {
        (
            *name,
            header::HeaderValue::from_str(value).expect("the header value is visible ASCII"),
        )
    }));
    headers
}

/// A request carrying exactly `headers` (repeated names are sent twice)
/// and `body`, as `roles` (no principal when `None`).
fn mutation_request(
    method: Method,
    uri: &str,
    roles: Option<&[&str]>,
    headers: Headers,
    body: String,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let mut request = builder.body(Body::from(body)).expect("the request builds");
    if let Some(roles) = roles {
        request.extensions_mut().insert(test_principal(roles));
    }
    request
}

/// `POST uri` with a bearer, `Content-Type: application/json`, `extra`
/// and `body`, through `router`.
async fn post(
    router: &Router,
    uri: &str,
    roles: Option<&[&str]>,
    extra: &[(&'static str, &str)],
    body: &str,
) -> Answer {
    respond(
        router,
        mutation_request(
            Method::POST,
            uri,
            roles,
            bearer_json(extra),
            body.to_owned(),
        ),
    )
    .await
}

/// `message` is one the document names for `POST path` `status`: the
/// example's, or one a description quotes in backticks. Messages are the
/// handlers' fixed strings, never observed data.
fn assert_documented_post_message(document: &Value, path: &str, status: &str, message: &str) {
    let listed = &document["paths"][path]["post"]["responses"][status];
    assert!(listed.is_object(), "POST {path} documents no {status}");
    let response = resolve_local_ref(document, listed);
    let example = response["content"]["application/json"]["example"]["error"].as_str();
    let quoted = format!("`{message}`");
    let described = [listed, response].iter().any(|answer| {
        answer["description"]
            .as_str()
            .is_some_and(|text| text.contains(&quoted))
    });
    assert!(
        example == Some(message) || described,
        "POST {path} {status}: the document does not name the message {message:?}"
    );
}

/// `answer` is `status`, its body is valid against what the document gives
/// that answer on `POST path` (as `member` of a `oneOf`), and its `error`,
/// when it has one, is a message the document names. Failure messages
/// print the `error` member only, never a whole body.
fn assert_mutation_answer(
    document: &Value,
    path: &str,
    answer: &Answer,
    status: StatusCode,
    member: Option<&str>,
) {
    assert_eq!(
        answer.status, status,
        "POST {path}: {:?}",
        answer.body["error"]
    );
    assert_token_answer(document, path, "post", status, &answer.body, member);
    if let Some(message) = answer.body["error"].as_str() {
        assert_documented_post_message(document, path, status.as_str(), message);
    }
}

/// A purge ledger that answers as scripted: what the purge handler sees
/// of cluster mode's record, without a roster or a database behind it
/// (as `ScriptedPurgeLedger` in `admin_observability_app_tests.rs`).
struct PlaceholderPurgeLedger {
    answer: Result<i64, connections::token_exchange::PurgeNotRecorded>,
}

#[async_trait::async_trait]
impl connections::token_exchange::DelegatedTokenPurgeLedger for PlaceholderPurgeLedger {
    async fn record(
        &self,
        _purge_key: &str,
        _origin: &connections::token_exchange::DelegatedTokenPurgeTrigger,
    ) -> Result<i64, connections::token_exchange::PurgeNotRecorded> {
        self.answer.clone()
    }
}

/// The RBAC state of `observability_openapi_policy_text`, for handlers
/// called directly.
fn observability_rbac_state() -> middleware::rbac::RbacState {
    middleware::rbac::RbacState::new(
        parse_policy_body(observability_openapi_policy_text().as_bytes())
            .expect("the policy parses"),
        Vec::new(),
        false,
        test_audit_log(),
    )
}

/// The purge handler's state as cluster mode builds it: no purge runtime
/// when `ledger` is `None` (a replica that cannot record purges), else a
/// runtime whose record answers `ledger`.
fn cluster_purge_state(
    ledger: Option<Result<i64, connections::token_exchange::PurgeNotRecorded>>,
) -> PrincipalAdminState {
    let delegated_tokens = ledger.map(|answer| {
        let egress = egress::EgressConfig::default();
        let client =
            Arc::new(egress::EgressClient::new(egress.clone()).expect("egress client builds"));
        connections::http::ConnectionHttpRuntime::new(
            connections::control_plane::ConnectionControlPlane::from_config(&test_config(
                Vec::new(),
            ))
            .expect("control plane builds"),
            egress,
            client,
        )
        .with_delegated_token_purge_ledger(
            Arc::new(PlaceholderPurgeLedger { answer }),
            "deploy-endpoint",
        )
    });
    PrincipalAdminState {
        directory: auth::PrincipalDirectory::disabled(),
        audit_query_store: None,
        discovery_store: None,
        rbac_state: Some(observability_rbac_state()),
        delegated_tokens,
        client_ip_policy: client_ip::ClientIpPolicy::from_config(&test_config(Vec::new())),
        max_body_size: 1_024,
    }
}

/// The placeholder purge, by a writer, answered by the handler called
/// directly with `state`.
async fn direct_purge(state: PrincipalAdminState) -> Answer {
    direct_purge_as(state, WRITERS, purge_body()).await
}

/// `body` posted to the purge as `roles`, answered by the handler called
/// directly with `state`.
async fn direct_purge_as(state: PrincipalAdminState, roles: &[&str], body: String) -> Answer {
    answer_of(
        principal_delegated_tokens_revoke_endpoint(
            State(state),
            mutation_request(Method::POST, PURGE, Some(roles), bearer_json(&[]), body),
        )
        .await,
    )
    .await
}

/// The `Cache-Control` header the document declares on the purge's
/// `status` answer, following a response `$ref`; `Value::Null` when none.
fn documented_purge_cache_control(document: &Value, status: &str) -> Value {
    let listed = &document["paths"][PURGE]["post"]["responses"][status];
    assert!(listed.is_object(), "POST {PURGE} documents no {status}");
    let direct = &listed["headers"]["Cache-Control"];
    if !direct.is_null() {
        return direct.clone();
    }
    resolve_local_ref(document, listed)["headers"]["Cache-Control"].clone()
}

/// Request bodies the handlers refuse: path, body, whether the documented
/// request schema accepts it (only for the bounds the document states in
/// prose: blank after trimming, issuers that canonicalize to empty, and
/// 4096 bytes), and the handler's 400 message.
fn refused_bodies() -> Vec<(&'static str, Value, bool, &'static str)> {
    let review_shape = "invalid traffic endpoint review request body";
    let review_method = "invalid traffic endpoint review request body: method";
    let review_template = "invalid traffic endpoint review request body: endpoint_template";
    let purge_shape = "invalid delegated token revocation request body";
    let purge_issuer = "invalid delegated token revocation request body: issuer";
    let purge_subject = "invalid delegated token revocation request body: subject";
    let long = "a".repeat(4097);
    let template = "/users/{id}";
    vec![
        (REVIEW, json!("GET"), false, review_shape),
        (REVIEW, json!(null), false, review_shape),
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": template}),
            false,
            review_shape,
        ),
        (
            REVIEW,
            json!({"endpoint_template": template, "reviewed": true}),
            false,
            review_shape,
        ),
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": template, "reviewed": "true"}),
            false,
            review_shape,
        ),
        (
            REVIEW,
            json!({"method": 1, "endpoint_template": template, "reviewed": true}),
            false,
            review_shape,
        ),
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": template, "reviewed": true, "unexpected": 1}),
            false,
            review_shape,
        ),
        (
            REVIEW,
            json!({"method": "", "endpoint_template": template, "reviewed": true}),
            false,
            review_method,
        ),
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": "", "reviewed": true}),
            false,
            review_template,
        ),
        (
            REVIEW,
            json!({"method": "  ", "endpoint_template": template, "reviewed": true}),
            true,
            review_method,
        ),
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": "\t", "reviewed": true}),
            true,
            review_template,
        ),
        (PURGE, json!("subject-1"), false, purge_shape),
        (PURGE, json!({"issuer": "issuer-1"}), false, purge_shape),
        (PURGE, json!({"subject": "subject-1"}), false, purge_shape),
        (
            PURGE,
            json!({"issuer": "issuer-1", "subject": 1}),
            false,
            purge_shape,
        ),
        (
            PURGE,
            json!({"issuer": "issuer-1", "subject": "subject-1", "unexpected": 1}),
            false,
            purge_shape,
        ),
        (
            PURGE,
            json!({"issuer": "", "subject": "subject-1"}),
            false,
            purge_issuer,
        ),
        (
            PURGE,
            json!({"issuer": "issuer-1", "subject": ""}),
            false,
            purge_subject,
        ),
        (
            PURGE,
            json!({"issuer": " ", "subject": "subject-1"}),
            true,
            purge_issuer,
        ),
        (
            PURGE,
            json!({"issuer": "///", "subject": "subject-1"}),
            true,
            purge_issuer,
        ),
        (
            PURGE,
            json!({"issuer": long.clone(), "subject": "subject-1"}),
            true,
            purge_issuer,
        ),
        (
            PURGE,
            json!({"issuer": "issuer-1", "subject": long}),
            true,
            purge_subject,
        ),
    ]
}

/// Test 6: the document lists the four mutations as the router mounts
/// them, with their permissions, parameters, response keys and the
/// CSRF-aware security, and every documented answer a router can give
/// comes with a body that validates, in the order the descriptions state.
#[tokio::test]
async fn the_admin_openapi_observability_mutations_match_the_router() {
    let document = admin_openapi_document();

    // Shape.
    let routes = AdminRoutes::from_prefix("/admin");
    assert_eq!(
        [
            routes.signal_acknowledge_route.as_str(),
            routes.signal_dismiss_route.as_str(),
            routes.traffic_endpoint_review_route.as_str(),
            routes.principal_delegated_tokens_revoke_route.as_str(),
        ],
        MUTATION_OPERATIONS.map(|(path, ..)| path),
    );
    for (path, operation_id, permission, keys, parameters) in MUTATION_OPERATIONS {
        let operation = &document["paths"][path]["post"];
        assert_eq!(operation["operationId"], json!(operation_id), "{path}");
        assert_eq!(
            operation["x-greengateway-permission"],
            json!(permission),
            "{path}"
        );
        let description = operation["description"].as_str().unwrap_or_default();
        assert!(
            description.starts_with(&format!("Requires {permission}.")),
            "{path}"
        );
        assert!(
            description.contains("does not honour an Idempotency-Key"),
            "{path}"
        );
        assert_eq!(operation["security"], mutation_security(), "{path}");
        assert_eq!(operation["tags"], json!(["Observability"]), "{path}");
        let listed: BTreeSet<&str> = operation["responses"]
            .as_object()
            .expect("the operation has responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            listed,
            keys.iter().copied().collect::<BTreeSet<_>>(),
            "{path}"
        );
        let listed_parameters: Vec<&str> = operation["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|parameter| {
                parameter["$ref"]
                    .as_str()
                    .and_then(|reference| reference.strip_prefix("#/components/parameters/"))
                    .unwrap_or_else(|| panic!("{path} lists an inline parameter"))
            })
            .collect();
        assert_eq!(listed_parameters, parameters, "{path}");
        assert_eq!(
            operation.get("requestBody").is_some(),
            matches!(path, REVIEW | PURGE),
            "{path}"
        );
    }
    let parameters = &document["components"]["parameters"];
    assert_eq!(
        (
            &parameters["SignalId"]["name"],
            &parameters["SignalId"]["in"],
            &parameters["SignalId"]["required"]
        ),
        (&json!("id"), &json!("path"), &json!(true))
    );
    assert_eq!(
        (
            &parameters["ObsIfMatch"]["name"],
            &parameters["ObsIfMatch"]["in"],
            &parameters["ObsIfMatch"]["required"]
        ),
        (&json!("If-Match"), &json!("header"), &json!(false))
    );

    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/admin", &stores, FULL);
    let (no_policy, _no_policy_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            policy: false,
            ..FULL
        },
    );
    let (no_stores, _no_stores_policy) = observability_router(
        "/admin",
        &stores,
        Setup {
            discovery: false,
            principals: false,
            ..FULL
        },
    );

    // One request per mutation that changes nothing a later case reads,
    // what it answers a writer, and the 404 messages without a POLICY_FILE
    // and without a discovery store (the purge needs neither the
    // discovery store nor the principal directory, so it answers 200).
    let harmless = [
        (
            ACKNOWLEDGE,
            signal_uri(ACKNOWLEDGE, &signal_id(9)),
            String::new(),
            StatusCode::NOT_FOUND,
            Some("signal was not found"),
            "signals API requires POLICY_FILE to be configured",
            Some("signals API requires DISCOVERY_SQLITE_PATH to be configured"),
        ),
        (
            DISMISS,
            signal_uri(DISMISS, &signal_id(9)),
            String::new(),
            StatusCode::NOT_FOUND,
            Some("signal was not found"),
            "signals API requires POLICY_FILE to be configured",
            Some("signals API requires DISCOVERY_SQLITE_PATH to be configured"),
        ),
        (
            REVIEW,
            REVIEW.to_owned(),
            review_body("GET", "/unknown/{id}", true),
            StatusCode::NOT_FOUND,
            Some("traffic endpoint was not found"),
            "traffic endpoint inventory requires POLICY_FILE to be configured",
            Some("traffic endpoint inventory requires DISCOVERY_SQLITE_PATH to be configured"),
        ),
        (
            PURGE,
            PURGE.to_owned(),
            purge_body(),
            StatusCode::OK,
            None,
            "principal directory requires POLICY_FILE to be configured",
            None,
        ),
    ];
    for (path, uri, body, writer_status, writer_message, policy_message, store_message) in &harmless
    {
        // A writer: 404 for the unknown signal or endpoint, 200 purge.
        let answer = post(&router, uri, Some(WRITERS), &[], body).await;
        assert_mutation_answer(&document, path, &answer, *writer_status, None);
        if let Some(message) = writer_message {
            assert_eq!(answer.body, json!({"error": message}), "POST {path}");
        }

        // 401: no principal.
        let answer = post(&router, uri, None, &[], body).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::UNAUTHORIZED, None);
        assert!(
            answer
                .challenge
                .as_deref()
                .is_some_and(|challenge| challenge.starts_with("Bearer")),
            "POST {path} 401 carries a Bearer challenge"
        );

        // 403: a principal without the write permission.
        let answer = post(&router, uri, Some(READERS), &[], body).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::FORBIDDEN, None);
        assert_eq!(answer.body, json!({"error": "forbidden"}), "POST {path}");

        // 403 for a cookie request without the CSRF header, before
        // authentication; with the matching header it reaches the handler.
        let cookie = |csrf_header: bool| {
            let mut headers: Headers = vec![
                (
                    "content-type",
                    header::HeaderValue::from_static("application/json"),
                ),
                (
                    "cookie",
                    header::HeaderValue::from_static("csrf_token=token-openapi-csrf"),
                ),
            ];
            if csrf_header {
                headers.push((
                    "x-csrf-token",
                    header::HeaderValue::from_static("token-openapi-csrf"),
                ));
            }
            mutation_request(Method::POST, uri, Some(WRITERS), headers, body.clone())
        };
        let answer = respond(&router, cookie(false)).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::FORBIDDEN, None);
        assert_eq!(
            answer.body,
            json!({"error": "csrf token missing or invalid"}),
            "POST {path}"
        );
        let answer = respond(&router, cookie(true)).await;
        assert_eq!(
            answer.status, *writer_status,
            "a matching CSRF cookie and header pass POST {path} to the handler"
        );

        // 400 for any Idempotency-Key, before the permission check: a
        // principal without the write permission is refused the same way.
        for roles in [WRITERS, READERS] {
            let answer = post(
                &router,
                uri,
                Some(roles),
                &[("idempotency-key", "key-1")],
                body,
            )
            .await;
            assert_mutation_answer(
                &document,
                path,
                &answer,
                StatusCode::BAD_REQUEST,
                Some("AdminReasonedError"),
            );
            assert_eq!(
                answer.body,
                json!({
                    "error": "this route does not honour an Idempotency-Key; nothing was changed",
                    "reason": "idempotency_key_unsupported"
                }),
                "POST {path} as {roles:?}"
            );
        }

        // 404 without a POLICY_FILE, and without the stores.
        let answer = post(&no_policy, uri, Some(WRITERS), &[], body).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::NOT_FOUND, None);
        assert_eq!(answer.body, json!({"error": policy_message}), "POST {path}");
        let answer = post(&no_stores, uri, Some(WRITERS), &[], body).await;
        match store_message {
            Some(message) => {
                assert_mutation_answer(&document, path, &answer, StatusCode::NOT_FOUND, None);
                assert_eq!(answer.body, json!({"error": message}), "POST {path}");
            }
            None => assert_mutation_answer(&document, path, &answer, StatusCode::OK, None),
        }

        // Orderings: the CSRF check before the Idempotency-Key guard, the
        // guard before the POLICY_FILE 404, and the store check before
        // If-Match is parsed.
        let mut keyed_cookie = cookie(false);
        keyed_cookie
            .headers_mut()
            .insert("idempotency-key", header::HeaderValue::from_static("key-1"));
        let answer = respond(&router, keyed_cookie).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::FORBIDDEN, None);
        assert_eq!(
            answer.body,
            json!({"error": "csrf token missing or invalid"}),
            "a keyed POST {path} without CSRF"
        );
        let answer = post(
            &no_policy,
            uri,
            Some(WRITERS),
            &[("idempotency-key", "key-1")],
            body,
        )
        .await;
        assert_mutation_answer(
            &document,
            path,
            &answer,
            StatusCode::BAD_REQUEST,
            Some("AdminReasonedError"),
        );
        assert_eq!(
            answer.body["reason"],
            json!("idempotency_key_unsupported"),
            "a keyed POST {path} without a POLICY_FILE"
        );
        if let Some(message) = store_message {
            let answer = post(&no_stores, uri, Some(WRITERS), &[("if-match", "x")], body).await;
            assert_mutation_answer(&document, path, &answer, StatusCode::NOT_FOUND, None);
            assert_eq!(
                answer.body,
                json!({"error": message}),
                "POST {path} If-Match: x without a store"
            );
        }

        // 405 for every other method.
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let answer = ask(&router, method.clone(), uri, Some(WRITERS)).await;
            assert_eq!(
                answer.status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }

    // 400 for each If-Match the handlers refuse, on a signal and a review
    // that exist; nothing is changed (the signal is acknowledged below).
    let open_signal = signal_uri(ACKNOWLEDGE, &signal_id(1));
    let users_review = review_body("GET", "/users/{id}", true);
    let mut non_ascii = bearer_json(&[]);
    non_ascii.push((
        "if-match",
        header::HeaderValue::from_bytes(b"\xfe").expect("an obs-text header value builds"),
    ));
    let not_a_revision = "If-Match must be the revision a read returned";
    let if_match_cases = [
        (
            bearer_json(&[("if-match", "1"), ("if-match", "1")]),
            "If-Match must carry exactly one expected revision",
        ),
        (non_ascii, "If-Match header must be valid ASCII"),
        (bearer_json(&[("if-match", "x")]), not_a_revision),
        (bearer_json(&[("if-match", "-1")]), not_a_revision),
        (bearer_json(&[("if-match", "1, 2")]), not_a_revision),
        (bearer_json(&[("if-match", "*")]), not_a_revision),
    ];
    for (headers, message) in if_match_cases {
        for (path, uri, body) in [
            (ACKNOWLEDGE, open_signal.as_str(), String::new()),
            (REVIEW, REVIEW, users_review.clone()),
        ] {
            let answer = respond(
                &router,
                mutation_request(Method::POST, uri, Some(WRITERS), headers.clone(), body),
            )
            .await;
            assert_mutation_answer(
                &document,
                path,
                &answer,
                StatusCode::BAD_REQUEST,
                Some("AdminError"),
            );
            assert_eq!(answer.body, json!({"error": message}), "POST {path}");
        }
    }

    // A blank id: with a policy loaded, the policy stage refuses the
    // percent-encoded path first (403 forbidden, as the operation's
    // description says), and without one the handler answers the
    // POLICY_FILE 404 before it reads the id, so no router reaches
    // `invalid signal id`.
    let blank = signal_uri(ACKNOWLEDGE, "%20");
    let answer = post(&router, &blank, Some(WRITERS), &[], "").await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::FORBIDDEN, None);
    assert_eq!(answer.body, json!({"error": "forbidden"}));
    let answer = post(&no_policy, &blank, Some(WRITERS), &[], "").await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::NOT_FOUND, None);
    // Direct handler call, which no router can make with a blank id.
    let answer = answer_of(
        signal_transition_endpoint(
            SignalsAdminState {
                discovery_store: None,
                rbac_state: Some(observability_rbac_state()),
                audit: test_audit_log(),
                client_ip_policy: client_ip::ClientIpPolicy::default(),
            },
            mutation_request(
                Method::POST,
                &blank,
                Some(WRITERS),
                bearer_json(&[]),
                String::new(),
            ),
            " ".to_owned(),
            discovery::signals::SignalLifecycleState::Acknowledged,
            SIGNAL_ACKNOWLEDGE_ADMIN_ROUTE,
        )
        .await,
    )
    .await;
    assert_mutation_answer(
        &document,
        ACKNOWLEDGE,
        &answer,
        StatusCode::BAD_REQUEST,
        Some("AdminError"),
    );
    assert_eq!(answer.body, json!({"error": "invalid signal id"}));

    // An {id} that is not UTF-8: 400 text/plain from the framework, which
    // only a router without a POLICY_FILE reaches; with one it is 403.
    let undecodable = signal_uri(DISMISS, "%FF");
    let answer = post(&no_policy, &undecodable, Some(WRITERS), &[], "").await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(
        answer.content_type.starts_with("text/plain"),
        "an undecodable id is refused in text/plain"
    );
    let bad_request = resolve_local_ref(
        &document,
        &document["paths"][DISMISS]["post"]["responses"]["400"],
    );
    assert!(bad_request["content"]["text/plain"].is_object());
    let answer = post(&router, &undecodable, Some(WRITERS), &[], "").await;
    assert_mutation_answer(&document, DISMISS, &answer, StatusCode::FORBIDDEN, None);

    // 400 for each body the review and purge handlers refuse.
    for (path, body, _, message) in refused_bodies() {
        let answer = post(&router, path, Some(WRITERS), &[], &body.to_string()).await;
        assert_mutation_answer(
            &document,
            path,
            &answer,
            StatusCode::BAD_REQUEST,
            Some("AdminError"),
        );
        assert_eq!(answer.body, json!({"error": message}), "POST {path}");
        // The purge sets no-store only once it has run.
        assert_eq!(answer.cache_control, None, "POST {path} 400");
    }
    for (path, message) in [
        (REVIEW, "invalid traffic endpoint review request body"),
        (PURGE, "invalid delegated token revocation request body"),
    ] {
        let answer = post(&router, path, Some(WRITERS), &[], "not json").await;
        assert_mutation_answer(
            &document,
            path,
            &answer,
            StatusCode::BAD_REQUEST,
            Some("AdminError"),
        );
        assert_eq!(answer.body, json!({"error": message}), "POST {path}");
        assert_eq!(answer.cache_control, None, "POST {path} 400");
    }

    // 415: a bodyless transition still needs an allowed Content-Type.
    for path in [ACKNOWLEDGE, DISMISS] {
        let answer = respond(
            &router,
            mutation_request(
                Method::POST,
                &signal_uri(path, &signal_id(1)),
                Some(WRITERS),
                vec![(
                    "authorization",
                    header::HeaderValue::from_static("Bearer test-token"),
                )],
                String::new(),
            ),
        )
        .await;
        assert_eq!(answer.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{path}");
        assert!(
            document["paths"][path]["post"]["description"]
                .as_str()
                .is_some_and(|text| text.contains("answers 415 otherwise")),
            "POST {path} states the pipeline's 415"
        );
    }

    // 409: a signal no transition leaves, a stale If-Match on an open
    // signal, acknowledging twice, and a stale review If-Match.
    let answer = post(
        &router,
        &signal_uri(ACKNOWLEDGE, &signal_id(2)),
        Some(WRITERS),
        &[],
        "",
    )
    .await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("signal_not_open"));
    assert_eq!(answer.body["signal"]["state"], json!("acknowledged"));
    let answer = post(
        &router,
        &signal_uri(DISMISS, &signal_id(3)),
        Some(WRITERS),
        &[("if-match", "999")],
        "",
    )
    .await;
    assert_mutation_answer(&document, DISMISS, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("signal_revision_mismatch"));
    assert_eq!(answer.body["signal"]["state"], json!("open"));
    let answer = post(&router, &open_signal, Some(WRITERS), &[], "").await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::OK, None);
    let answer = post(&router, &open_signal, Some(WRITERS), &[], "").await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("signal_not_open"));
    let answer = post(
        &router,
        REVIEW,
        Some(WRITERS),
        &[("if-match", "999")],
        &users_review,
    )
    .await;
    assert_mutation_answer(&document, REVIEW, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("review_revision_mismatch"));
    // The purge refused where no purge runtime exists: a direct handler
    // call, because standalone mode always builds the runtime; it is sent
    // before the body is read and without Cache-Control.
    let answer = direct_purge(cluster_purge_state(None)).await;
    assert_mutation_answer(
        &document,
        PURGE,
        &answer,
        StatusCode::CONFLICT,
        Some("AdminError"),
    );
    assert_eq!(answer.cache_control, None);
    // Before the body is read: a body the handler would refuse, or one
    // over the state's 1,024-byte limit, still gets the same 409.
    let early_body = answer.body.clone();
    for body in ["not json".to_owned(), " ".repeat(2_048)] {
        let answer = direct_purge_as(cluster_purge_state(None), WRITERS, body).await;
        assert_mutation_answer(
            &document,
            PURGE,
            &answer,
            StatusCode::CONFLICT,
            Some("AdminError"),
        );
        assert_eq!(answer.body, early_body, "the 409 comes before the body");
        assert_eq!(answer.cache_control, None);
    }
    // After the permission check: a principal without the write
    // permission is refused 403, not 409.
    let answer = direct_purge_as(cluster_purge_state(None), READERS, purge_body()).await;
    assert_mutation_answer(&document, PURGE, &answer, StatusCode::FORBIDDEN, None);
    assert_eq!(answer.body, json!({"error": "forbidden"}));

    // 413: a body over MAX_BODY_SIZE, refused by the handler while it
    // reads it, and a declared Content-Length over it, refused by the
    // request pipeline.
    let max_body_size = test_config(Vec::new()).max_body_size;
    let declared = (max_body_size + 1).to_string();
    for (path, body) in [(REVIEW, users_review.clone()), (PURGE, purge_body())] {
        let oversized = format!("{body}{}", " ".repeat(max_body_size));
        let answer = post(&router, path, Some(WRITERS), &[], &oversized).await;
        assert_mutation_answer(
            &document,
            path,
            &answer,
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
        );
        assert_eq!(answer.cache_control, None, "POST {path} 413");
        let answer = post(
            &router,
            path,
            Some(WRITERS),
            &[("content-length", declared.as_str())],
            &body,
        )
        .await;
        assert_mutation_answer(
            &document,
            path,
            &answer,
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
        );
        assert_eq!(answer.cache_control, None, "POST {path} 413");
    }

    // The request pipeline answers before the CSRF check: a keyed cookie
    // POST with neither the CSRF header nor a Content-Type is 415, and
    // the same with a declared Content-Length over MAX_BODY_SIZE is 413.
    for (path, uri) in [
        (ACKNOWLEDGE, signal_uri(ACKNOWLEDGE, &signal_id(3))),
        (REVIEW, REVIEW.to_owned()),
        (PURGE, PURGE.to_owned()),
    ] {
        let unchecked = |extra: Option<(&'static str, String)>| {
            let mut headers: Headers = vec![
                (
                    "cookie",
                    header::HeaderValue::from_static("csrf_token=token-openapi-csrf"),
                ),
                ("idempotency-key", header::HeaderValue::from_static("key-1")),
            ];
            if let Some((name, value)) = extra {
                headers.push((
                    name,
                    header::HeaderValue::from_str(&value).expect("the header value is ASCII"),
                ));
            }
            mutation_request(Method::POST, &uri, None, headers, String::new())
        };
        let answer = respond(&router, unchecked(None)).await;
        assert_eq!(
            answer.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "POST {path}"
        );
        let answer = respond(
            &router,
            unchecked(Some(("content-length", declared.clone()))),
        )
        .await;
        assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE, "POST {path}");
        assert!(
            document["paths"][path]["post"]["description"]
                .as_str()
                .is_some_and(|text| text
                    .contains("The request pipeline answers first, before the CSRF check")),
            "POST {path} states that the pipeline answers first"
        );
    }
}

/// Test 6a: under `ADMIN_PREFIX=/ops`, with the builders' RBAC exemptions
/// (`/signals` covers both transitions, `/principal` covers the purge),
/// each mutation answers 200 and its body validates; the `/v1/admin`
/// spellings are not served.
#[tokio::test]
async fn admin_openapi_observability_mutations_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/ops", &stores, FULL);
    let routes = AdminRoutes::from_prefix("/ops");
    let cases = [
        (
            ACKNOWLEDGE,
            routes.signal_acknowledge_route.as_str(),
            signal_id(1),
            String::new(),
        ),
        (
            DISMISS,
            routes.signal_dismiss_route.as_str(),
            signal_id(3),
            String::new(),
        ),
        (
            REVIEW,
            routes.traffic_endpoint_review_route.as_str(),
            String::new(),
            review_body("GET", "/users/{id}", true),
        ),
        (
            PURGE,
            routes.principal_delegated_tokens_revoke_route.as_str(),
            String::new(),
            purge_body(),
        ),
    ];
    for (path, custom, id, body) in &cases {
        assert_eq!(
            *custom,
            path.replacen("/v1/admin/", "/v1/ops/", 1),
            "{path}"
        );
        let default_spelling = post(&router, &signal_uri(path, id), Some(WRITERS), &[], body).await;
        assert_ne!(
            default_spelling.status,
            StatusCode::OK,
            "POST {path} should not be served under ADMIN_PREFIX=/ops"
        );
        let answer = post(&router, &signal_uri(custom, id), Some(WRITERS), &[], body).await;
        assert_mutation_answer(&document, path, &answer, StatusCode::OK, None);
    }
}

/// Test 7: every body the mutations send validates against its documented
/// schema, field for field. Through the router: the transitions, the
/// reviews, the standalone purge and the 409 conflicts. From direct calls
/// of `principal_delegated_tokens_revoke_endpoint` with a hand-built
/// `PrincipalAdminState`, because no router can produce them without a
/// cluster: the early 409, the recorded 200 with `security_revision`, and
/// the not-recorded 409 and 503.
#[tokio::test]
async fn the_admin_openapi_observability_mutation_schemas_accept_every_body_the_routes_send() {
    use connections::token_exchange::PurgeNotRecorded;
    use discovery::query as q;

    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/admin", &stores, FULL);
    // Every body seen: path, status, the component it is, the body.
    let mut seen: Vec<(&str, StatusCode, &str, Value)> = Vec::new();

    // Through the router. A stale If-Match on an open signal first, then
    // acknowledge from open, dismiss from open and from acknowledged, and
    // a signal no transition leaves.
    let answer = post(
        &router,
        &signal_uri(DISMISS, &signal_id(3)),
        Some(WRITERS),
        &[("if-match", "999")],
        "",
    )
    .await;
    assert_mutation_answer(&document, DISMISS, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("signal_revision_mismatch"));
    seen.push((
        DISMISS,
        StatusCode::CONFLICT,
        "SignalTransitionConflict",
        answer.body,
    ));
    for (path, n, to) in [
        (ACKNOWLEDGE, 1, "acknowledged"),
        (DISMISS, 3, "dismissed"),
        (DISMISS, 2, "dismissed"),
    ] {
        let answer = post(
            &router,
            &signal_uri(path, &signal_id(n)),
            Some(WRITERS),
            &[],
            "",
        )
        .await;
        assert_mutation_answer(&document, path, &answer, StatusCode::OK, None);
        assert_eq!(answer.body["state"], json!(to), "POST {path} signal {n}");
        assert!(
            answer.body["transitioned_at"].is_string()
                && answer.body["transitioned_by"].is_string(),
            "POST {path} signal {n} records the transition"
        );
        seen.push((path, StatusCode::OK, "Signal", answer.body));
    }
    let answer = post(
        &router,
        &signal_uri(ACKNOWLEDGE, &signal_id(2)),
        Some(WRITERS),
        &[],
        "",
    )
    .await;
    assert_mutation_answer(&document, ACKNOWLEDGE, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("signal_not_open"));
    seen.push((
        ACKNOWLEDGE,
        StatusCode::CONFLICT,
        "SignalTransitionConflict",
        answer.body,
    ));

    // Review: mark, a stale If-Match, clear, and clearing an endpoint
    // never reviewed, which stays at revision 0.
    let answer = post(
        &router,
        REVIEW,
        Some(WRITERS),
        &[],
        &review_body("GET", "/users/{id}", true),
    )
    .await;
    assert_mutation_answer(&document, REVIEW, &answer, StatusCode::OK, None);
    assert_eq!(answer.body["reviewed"], json!(true));
    assert!(answer.body["reviewed_at"].is_string() && answer.body["reviewed_by"].is_string());
    assert!(answer.body["revision"]
        .as_i64()
        .is_some_and(|revision| revision > 0));
    let marked = answer.body.clone();
    seen.push((REVIEW, StatusCode::OK, "TrafficEndpointReview", answer.body));
    let answer = post(
        &router,
        REVIEW,
        Some(WRITERS),
        &[("if-match", "999")],
        &review_body("GET", "/users/{id}", false),
    )
    .await;
    assert_mutation_answer(&document, REVIEW, &answer, StatusCode::CONFLICT, None);
    assert_eq!(answer.body["reason"], json!("review_revision_mismatch"));
    assert_eq!(answer.body["review"], marked);
    seen.push((
        REVIEW,
        StatusCode::CONFLICT,
        "TrafficEndpointReviewConflict",
        answer.body,
    ));
    for (method, template) in [("GET", "/users/{id}"), ("POST", "/orders")] {
        let answer = post(
            &router,
            REVIEW,
            Some(WRITERS),
            &[],
            &review_body(method, template, false),
        )
        .await;
        assert_mutation_answer(&document, REVIEW, &answer, StatusCode::OK, None);
        assert_eq!(answer.body["reviewed"], json!(false), "{method} {template}");
        assert_eq!(
            answer.body["reviewed_at"],
            Value::Null,
            "{method} {template}"
        );
        assert_eq!(
            answer.body["reviewed_by"],
            Value::Null,
            "{method} {template}"
        );
        if method == "POST" {
            assert_eq!(answer.body["revision"], json!(0), "never reviewed");
        }
        seen.push((REVIEW, StatusCode::OK, "TrafficEndpointReview", answer.body));
    }

    // The standalone purge: 200 without security_revision, no-store.
    let purged = post(&router, PURGE, Some(WRITERS), &[], &purge_body()).await;
    assert_mutation_answer(&document, PURGE, &purged, StatusCode::OK, None);
    assert_eq!(purged.cache_control.as_deref(), Some("no-store"));
    seen.push((
        PURGE,
        StatusCode::OK,
        "DelegatedTokensPurged",
        purged.body.clone(),
    ));

    // Direct handler calls, with the state cluster mode builds.
    let early = direct_purge(cluster_purge_state(None)).await;
    assert_mutation_answer(
        &document,
        PURGE,
        &early,
        StatusCode::CONFLICT,
        Some("AdminError"),
    );
    assert_eq!(early.cache_control, None, "the early 409 is not no-store");
    seen.push((PURGE, StatusCode::CONFLICT, "AdminError", early.body));
    let recorded = direct_purge(cluster_purge_state(Some(Ok(7)))).await;
    assert_mutation_answer(&document, PURGE, &recorded, StatusCode::OK, None);
    assert_eq!(recorded.cache_control.as_deref(), Some("no-store"));
    assert_eq!(recorded.body["security_revision"], json!(7));
    seen.push((
        PURGE,
        StatusCode::OK,
        "DelegatedTokensPurged",
        recorded.body.clone(),
    ));
    assert_both_ways(
        &[&purged.body, &recorded.body],
        "security_revision",
        "DelegatedTokensPurged",
    );
    for (ledger, status, reason) in [
        (
            PurgeNotRecorded::Refused {
                reason: "capability_not_advertised",
                detail: "placeholder detail".to_owned(),
                members_lack_capability: true,
            },
            StatusCode::CONFLICT,
            "capability_not_advertised",
        ),
        (
            PurgeNotRecorded::Refused {
                reason: "roster_unavailable",
                detail: "placeholder detail".to_owned(),
                members_lack_capability: false,
            },
            StatusCode::SERVICE_UNAVAILABLE,
            "roster_unavailable",
        ),
        (
            PurgeNotRecorded::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "purge_not_recorded",
        ),
    ] {
        let answer = direct_purge(cluster_purge_state(Some(Err(ledger)))).await;
        // The message carries the gate's detail, so the reason is what is
        // compared; the body is checked against the oneOf and the member.
        assert_eq!(answer.status, status, "{reason}");
        assert_token_answer(
            &document,
            PURGE,
            "post",
            status,
            &answer.body,
            Some("DelegatedTokenPurgeNotRecorded"),
        );
        assert_eq!(answer.body["reason"], json!(reason));
        assert_eq!(
            answer.cache_control.as_deref(),
            Some("no-store"),
            "{reason}"
        );
        seen.push((PURGE, status, "DelegatedTokenPurgeNotRecorded", answer.body));
    }

    // What the document declares for Cache-Control on each purge answer
    // matches what the handler sends: the always-present NoStore on the
    // 200, the optional inline header on the 409 and 503 (sent with the
    // not-recorded answer only, never the early 409 or the gate's 503),
    // and none on any answer given before the purge runs.
    assert_eq!(
        documented_purge_cache_control(&document, "200"),
        json!({"$ref": "#/components/headers/NoStore"})
    );
    assert_eq!(
        document["components"]["headers"]["NoStore"]["schema"]["const"].as_str(),
        purged.cache_control.as_deref()
    );
    for status in ["409", "503"] {
        assert_eq!(
            documented_purge_cache_control(&document, status),
            json!({
                "description": "Sent with the not-recorded answer only.",
                "required": false,
                "schema": {"type": "string", "const": "no-store"}
            }),
            "POST {PURGE} {status}"
        );
    }
    for status in ["400", "401", "403", "404", "413"] {
        assert_eq!(
            documented_purge_cache_control(&document, status),
            Value::Null,
            "POST {PURGE} {status} declares no Cache-Control"
        );
    }

    // Every documented property is one the Rust type or the handler's
    // body has, and nothing more.
    assert_eq!(
        schema_property_names(&document, "DelegatedTokensPurged"),
        member_names!(PrincipalDelegatedTokensRevokeResponse {
            purged_entries,
            security_revision
        })
    );
    assert_eq!(
        schema_property_names(&document, "TrafficEndpointReview"),
        member_names!(q::EndpointReviewState {
            reviewed,
            reviewed_at,
            reviewed_by,
            revision
        })
    );
    let keys_of = |body: &Value| {
        body.as_object()
            .map(|members| members.keys().cloned().collect::<BTreeSet<String>>())
            .unwrap_or_default()
    };
    for (_, _, member, body) in &seen {
        if matches!(
            *member,
            "SignalTransitionConflict"
                | "TrafficEndpointReviewConflict"
                | "DelegatedTokenPurgeNotRecorded"
        ) {
            assert_eq!(
                schema_property_names(&document, member),
                keys_of(body),
                "{member}"
            );
        }
    }
    assert_eq!(
        schemas["SignalTransitionConflict"]["properties"]["reason"]["enum"],
        json!(["signal_not_open", "signal_revision_mismatch"])
    );
    assert_eq!(
        schemas["TrafficEndpointReviewConflict"]["properties"]["reason"]["const"],
        json!("review_revision_mismatch")
    );

    // Numeric members, typed by the compiler.
    let skipped_not_null = |kind: NumericType| NumericType {
        nullable: false,
        ..kind
    };
    let numeric_fields: Vec<(&str, &str, NumericType)> = vec![
        (
            "TrafficEndpointReview",
            "revision",
            numeric(|v: &q::EndpointReviewState| &v.revision),
        ),
        (
            "DelegatedTokensPurged",
            "purged_entries",
            numeric(|v: &PrincipalDelegatedTokensRevokeResponse| &v.purged_entries),
        ),
        (
            "DelegatedTokensPurged",
            "security_revision",
            skipped_not_null(numeric(|v: &PrincipalDelegatedTokensRevokeResponse| {
                &v.security_revision
            })),
        ),
        (
            "DelegatedTokenPurgeNotRecorded",
            "purged_entries",
            numeric(
                |v: &connections::token_exchange::DelegatedTokenPurgeFailure| &v.purged_entries,
            ),
        ),
    ];
    let mut numeric_properties = BTreeSet::new();
    for &schema_name in &OBSERVABILITY_FAMILY_SCHEMAS[OBSERVABILITY_READ_SCHEMA_COUNT..] {
        for (field, property) in schemas[schema_name]["properties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            if schema_types(property)
                .iter()
                .any(|kind| matches!(*kind, "integer" | "number"))
            {
                numeric_properties.insert((schema_name, field.as_str()));
            }
        }
    }
    assert_eq!(
        numeric_properties,
        numeric_fields
            .iter()
            .map(|(schema_name, field, _)| (*schema_name, *field))
            .collect::<BTreeSet<_>>(),
        "numeric properties"
    );
    for (schema_name, field, rust_type) in &numeric_fields {
        let property = &schemas[schema_name]["properties"][field];
        let expected = if rust_type.nullable {
            vec![rust_type.kind, "null"]
        } else {
            vec![rust_type.kind]
        };
        assert_eq!(schema_types(property), expected, "{schema_name}.{field}");
        if rust_type.unsigned {
            assert_eq!(property["minimum"], json!(0), "{schema_name}.{field}");
        }
    }

    // An unknown member is refused at the top of every body and inside the
    // signal and the review a conflict carries.
    for (path, status, member, body) in &seen {
        let mut copy = body.clone();
        copy["unexpected"] = json!(1);
        assert!(
            !admin_openapi_validator(&document, member).is_valid(&copy),
            "POST {path} {status}: a {member} with an unknown member is refused"
        );
    }
    for (member, nested) in [
        ("SignalTransitionConflict", "signal"),
        ("TrafficEndpointReviewConflict", "review"),
    ] {
        let (_, _, _, body) = seen
            .iter()
            .find(|(_, _, seen_member, _)| *seen_member == member)
            .unwrap_or_else(|| panic!("a {member} was seen"));
        let mut copy = body.clone();
        copy[nested]["unexpected"] = json!(1);
        assert!(
            !admin_openapi_validator(&document, member).is_valid(&copy),
            "a {member} whose {nested} has an unknown member is refused"
        );
    }
}

/// The documented request schema of `POST path`, compiled.
fn request_validator(document: &Value, path: &str) -> jsonschema::Validator {
    let request_body = resolve_local_ref(document, &document["paths"][path]["post"]["requestBody"]);
    assert_eq!(request_body["required"], json!(true), "POST {path}");
    let schema = &request_body["content"]["application/json"]["schema"];
    assert!(schema.is_object(), "POST {path} documents no JSON body");
    jsonschema::validator_for(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/$defs/request",
        "$defs": {"request": schema},
        "components": document["components"],
    }))
    .unwrap_or_else(|error| panic!("POST {path}'s request schema should compile: {error}"))
}

/// Test 8: the request schemas name exactly the members the handlers'
/// request types read, refuse every body the handlers refuse for its
/// shape, and leave to prose only the bounds the descriptions state
/// (blank after trimming, issuers that canonicalize to empty, and 4096
/// bytes), each of which the handler refuses with its exact message.
#[tokio::test]
async fn the_admin_openapi_observability_request_schemas_match_what_the_handlers_accept() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    assert_eq!(
        schema_property_names(&document, "TrafficEndpointReviewRequest"),
        member_names!(TrafficEndpointReviewRequest {
            method,
            endpoint_template,
            reviewed
        })
    );
    assert_eq!(
        schema_property_names(&document, "DelegatedTokensRevokeRequest"),
        member_names!(PrincipalDelegatedTokensRevokeRequest { issuer, subject })
    );
    for (path, schema_name) in [
        (REVIEW, "TrafficEndpointReviewRequest"),
        (PURGE, "DelegatedTokensRevokeRequest"),
    ] {
        assert_eq!(
            document["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]
                ["$ref"],
            json!(format!("#/components/schemas/{schema_name}")),
            "POST {path}"
        );
    }
    let purge_request = schemas["DelegatedTokensRevokeRequest"].to_string();
    assert!(
        purge_request.contains("4096 bytes") && purge_request.contains("trailing"),
        "the purge request states its byte bounds and the issuer's trimming"
    );
    assert!(
        schemas["TrafficEndpointReviewRequest"]
            .to_string()
            .contains("trimming"),
        "the review request states that blank after trimming is refused"
    );

    let stores = seeded_stores();
    let (router, _router_policy) = observability_router("/admin", &stores, FULL);
    let review = request_validator(&document, REVIEW);
    let purge = request_validator(&document, PURGE);
    let validator = |path: &str| if path == REVIEW { &review } else { &purge };

    // Bodies both accept, at the bounds.
    for (path, body) in [
        (
            REVIEW,
            json!({"method": "GET", "endpoint_template": "/users/{id}", "reviewed": false}),
        ),
        (
            PURGE,
            json!({"issuer": " issuer-1/ ", "subject": "subject-1"}),
        ),
        (
            PURGE,
            json!({"issuer": format!("{}/", "a".repeat(4096)), "subject": "a".repeat(4096)}),
        ),
    ] {
        assert!(
            validator(path).is_valid(&body),
            "POST {path}: the schema accepts it"
        );
        let answer = post(&router, path, Some(WRITERS), &[], &body.to_string()).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "POST {path}: the handler serves it"
        );
    }

    // Bodies the handler refuses: the schema refuses each one too, except
    // the prose bounds, which it accepts.
    for (path, body, schema_accepts, message) in refused_bodies() {
        assert_eq!(
            validator(path).is_valid(&body),
            schema_accepts,
            "POST {path} ({message}): the schema's verdict"
        );
        let answer = post(&router, path, Some(WRITERS), &[], &body.to_string()).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "POST {path}: {message}"
        );
        assert_eq!(answer.body["error"], json!(message), "POST {path}");
    }
}
