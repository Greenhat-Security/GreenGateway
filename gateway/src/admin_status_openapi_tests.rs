//! The admin OpenAPI document's status and capabilities operations (issue
//! #242, PR 12): `GET /v1{ADMIN_PREFIX}/status`, `/config/capabilities` and
//! `/capabilities`. The ledger and the document's own shape are held in
//! `admin_openapi_tests.rs`; the tests below hold the document to what the
//! router actually serves, with the helpers the cluster family's tests use.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::cluster_app_tests::{
    assert_valid, numeric, resolve_local_ref, response_schema_name, schema_types,
    send_cluster_request, DocumentedNumber, NumericType,
};
use super::*;
use gateway_config::documents::{published_schema, API_VERSION_V1ALPHA1, CAPABILITIES_KIND};
use std::collections::BTreeSet;

/// The three paths this family documents, spelled with `ADMIN_PREFIX=/admin`.
const STATUS_FAMILY_PATHS: [&str; 3] = [
    STATUS_ADMIN_ROUTE,
    CONFIG_CAPABILITIES_ADMIN_ROUTE,
    ADMIN_CAPABILITIES_ROUTE,
];

/// Every component schema this family adds. With `AdminError` and the
/// `Cluster*` schemas they are all the document has, so no schema escapes
/// a numeric table.
const STATUS_FAMILY_SCHEMAS: [&str; 17] = [
    "AdminStatus",
    "AdminStatusWithoutUpstream",
    "AdminStatusWithUpstream",
    "AdminStatusRbac",
    "AdminStatusAuditSinks",
    "AdminStatusRateLimits",
    "AdminStatusRateLimit",
    "AdminStatusEgress",
    "AdminStatusLifecycle",
    "AdminStatusGovernance",
    "AdminStatusUpstream",
    "AdminStatusUpstreamPool",
    "AdminStatusUpstreamEndpoint",
    "AdminCapabilities",
    "AdminCapabilitiesWithoutPolicySimulation",
    "AdminCapabilitiesWithPolicySimulation",
    "PolicySimulationCapabilities",
];

/// A policy whose roles hold each route's permission, the two simulation
/// permissions, and everything, with `default_action` and no route. `nobody`
/// is a role it does not define.
fn status_openapi_policy(default_action: &str) -> TempPolicyFile {
    TempPolicyFile::new(
        &json!({
            "schema_version": "0.1.0",
            "id": "status-openapi-policy",
            "default_action": default_action,
            "enforcement_mode": "enforce",
            "routes": [],
            "roles": {
                "status-reader": {"permissions": [ADMIN_STATUS_READ_PERMISSION]},
                "config-reader": {"permissions": [ADMIN_CONFIG_READ_PERMISSION]},
                "simulator": {"permissions": [
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_POLICY_SIMULATE_PERMISSION
                ]},
                "everything": {"permissions": ["*"]}
            },
            "rules": []
        })
        .to_string(),
    )
}

/// The configuration of an app serving the three routes under
/// `admin_prefix`. With a policy the routes bypass the RBAC layer, so the
/// injected principal reaches the handler and its own check decides, as
/// the status and cluster tests do it.
fn status_openapi_config(admin_prefix: &str, policy: Option<&TempPolicyFile>) -> config::Config {
    let routes = AdminRoutes::from_prefix(admin_prefix);
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    config.admin_prefix = admin_prefix.to_owned();
    if let Some(policy) = policy {
        config.policy_file = Some(policy.path.to_string_lossy().into_owned());
        config.rbac_exempt_paths.push(routes.status_route);
        config
            .rbac_exempt_paths
            .push(routes.config_capabilities_route);
        config
            .rbac_exempt_paths
            .push(format!("{}/capabilities", routes.api_prefix));
    }
    config
}

/// The operations the admin OpenAPI document lists on this family's three
/// paths, as `(path, method, operation)`.
fn documented_status_operations(document: &Value) -> Vec<(String, Method, Value)> {
    let mut operations = Vec::new();
    for path in STATUS_FAMILY_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("the admin OpenAPI document has no path {path}"));
        for (method, operation) in item {
            let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
                .unwrap_or_else(|_| panic!("{path}: {method} is not an HTTP method"));
            operations.push((path.to_owned(), method, operation.clone()));
        }
    }
    operations
}

/// The published capabilities schema, which the config route's `200`
/// references rather than copies.
fn published_capabilities_validator() -> jsonschema::Validator {
    let schema = published_schema(API_VERSION_V1ALPHA1, CAPABILITIES_KIND)
        .expect("the capabilities schema is published");
    let schema: Value = serde_json::from_str(schema.json).expect("schema JSON");
    jsonschema::validator_for(&schema).expect("the published schema compiles")
}

/// The validator for the body an operation's response with `status` gives:
/// the published schema for the config route's `200`, the component schema
/// the document names otherwise.
fn status_response_validator(
    document: &Value,
    path: &str,
    operation: &Value,
    status: &str,
) -> jsonschema::Validator {
    if path == CONFIG_CAPABILITIES_ADMIN_ROUTE && status == "200" {
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"],
            json!({"$ref": "../schemas/gateway-capabilities.v1alpha1.schema.json"}),
            "the config capabilities body is the published schema"
        );
        return published_capabilities_validator();
    }
    let schema_name = response_schema_name(document, operation, status);
    admin_openapi_validator(document, &schema_name)
}

/// The `application/json` example of an operation's response with `status`.
fn documented_example<'a>(document: &'a Value, operation: &'a Value, status: &str) -> &'a Value {
    let example = &resolve_local_ref(document, &operation["responses"][status])["content"]
        ["application/json"]["example"];
    assert!(
        !example.is_null(),
        "the {status} response has no application/json example"
    );
    example
}

/// What one route of this family is documented to do.
struct StatusRoute {
    path: &'static str,
    permission: Value,
    statuses: &'static [&'static str],
    /// A role the handler serves.
    reader: &'static str,
    /// For a route with a permission, a role holding another admin
    /// permission, which the handler refuses. `None` for `/capabilities`,
    /// which refuses no principal: the gateway exempts it from the policy's
    /// route rules (bootstrap/gateway_app.rs), so it has no `403`.
    other_reader: Option<&'static str>,
    /// What the route answers without a POLICY_FILE.
    without_policy: StatusCode,
}

fn status_routes() -> [StatusRoute; 3] {
    [
        StatusRoute {
            path: STATUS_ADMIN_ROUTE,
            permission: json!(ADMIN_STATUS_READ_PERMISSION),
            statuses: &["200", "401", "403", "404", "503"],
            reader: "status-reader",
            other_reader: Some("config-reader"),
            without_policy: StatusCode::NOT_FOUND,
        },
        StatusRoute {
            path: CONFIG_CAPABILITIES_ADMIN_ROUTE,
            permission: json!(ADMIN_CONFIG_READ_PERMISSION),
            statuses: &["200", "401", "403", "404", "503"],
            reader: "config-reader",
            other_reader: Some("status-reader"),
            without_policy: StatusCode::NOT_FOUND,
        },
        StatusRoute {
            path: ADMIN_CAPABILITIES_ROUTE,
            permission: Value::Null,
            statuses: &["200", "401", "503"],
            reader: "nobody",
            other_reader: None,
            without_policy: StatusCode::SERVICE_UNAVAILABLE,
        },
    ]
}

/// The apps the router tests send to: one whose handlers decide, one whose
/// policy denies by default with no route and no configured exemption, and
/// one without a POLICY_FILE.
struct StatusApps {
    router: Router,
    denying: Router,
    unconfigured: Router,
    _policies: [TempPolicyFile; 2],
}

impl StatusApps {
    fn new() -> Self {
        let policy = status_openapi_policy("allow");
        let router = status_router(
            status_openapi_config(config::DEFAULT_ADMIN_PREFIX, Some(&policy)),
            Instant::now(),
        );
        let deny_policy = status_openapi_policy("deny");
        let mut deny_config = status_openapi_config(config::DEFAULT_ADMIN_PREFIX, None);
        deny_config.policy_file = Some(deny_policy.path.to_string_lossy().into_owned());
        let denying = status_router(deny_config, Instant::now());
        let unconfigured = status_router(
            status_openapi_config(config::DEFAULT_ADMIN_PREFIX, None),
            Instant::now(),
        );
        Self {
            router,
            denying,
            unconfigured,
            _policies: [policy, deny_policy],
        }
    }

    /// The router's answers on `route`, each with the status it should
    /// have: the reader's `200`, no principal's `401`, the other reader's
    /// `403` (for `/capabilities`, the default-deny app's `200` to a
    /// principal with no role) and the answer without a POLICY_FILE.
    async fn answers(&self, route: &StatusRoute) -> Vec<(StatusCode, Response)> {
        let path = route.path;
        let refused = match route.other_reader {
            Some(role) => (
                StatusCode::FORBIDDEN,
                send_cluster_request(
                    &self.router,
                    Method::GET,
                    path,
                    Some(test_principal(&[role])),
                )
                .await,
            ),
            None => (
                StatusCode::OK,
                send_cluster_request(
                    &self.denying,
                    Method::GET,
                    path,
                    Some(test_principal(&["nobody"])),
                )
                .await,
            ),
        };
        vec![
            (
                StatusCode::OK,
                send_cluster_request(
                    &self.router,
                    Method::GET,
                    path,
                    Some(test_principal(&[route.reader])),
                )
                .await,
            ),
            (
                StatusCode::UNAUTHORIZED,
                send_cluster_request(&self.router, Method::GET, path, None).await,
            ),
            refused,
            (
                route.without_policy,
                send_cluster_request(
                    &self.unconfigured,
                    Method::GET,
                    path,
                    Some(test_principal(&["everything"])),
                )
                .await,
            ),
        ]
    }
}

/// The document's paths are spelled with `ADMIN_PREFIX=/admin`. Under
/// another prefix the same paths, with `/v1/admin` replaced, serve the same
/// operations and bodies, and the default spelling serves nothing.
#[tokio::test]
async fn admin_openapi_status_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    let operations = documented_status_operations(&document);
    assert_eq!(operations.len(), STATUS_FAMILY_PATHS.len());
    let policy = status_openapi_policy("allow");
    let router = status_router(status_openapi_config("/ops", Some(&policy)), Instant::now());

    for (path, method, operation) in operations {
        let suffix = path
            .strip_prefix("/v1/admin/")
            .unwrap_or_else(|| panic!("{path} is not spelled with ADMIN_PREFIX=/admin"));
        let custom = format!("/v1/ops/{suffix}");
        let served = send_cluster_request(
            &router,
            method.clone(),
            &custom,
            Some(test_principal(&["everything"])),
        )
        .await;
        assert_eq!(served.status(), StatusCode::OK, "{method} {custom}");
        let validator = status_response_validator(&document, &path, &operation, "200");
        let body = json_body(served).await;
        assert_valid(&validator, &body, &format!("{method} {custom} 200"));

        let default_spelling = send_cluster_request(
            &router,
            method.clone(),
            &path,
            Some(test_principal(&["everything"])),
        )
        .await;
        assert_ne!(
            default_spelling.status(),
            StatusCode::OK,
            "{method} {path} should not be served under ADMIN_PREFIX=/ops"
        );
    }
}

/// Every operation of this family names the permission its handler
/// enforces (none for `/capabilities`) and exactly the statuses the router
/// gives. Every method the document does not list answers `405`.
#[tokio::test]
async fn the_admin_openapi_status_operations_match_the_router() {
    let document = admin_openapi_document();
    let operations = documented_status_operations(&document);
    let documented: BTreeSet<(&str, &str)> = operations
        .iter()
        .map(|(path, method, _)| (path.as_str(), method.as_str()))
        .collect();
    assert_eq!(
        documented,
        STATUS_FAMILY_PATHS
            .iter()
            .map(|path| (*path, "GET"))
            .collect::<BTreeSet<_>>(),
        "the document should list GET on the three routes and nothing else"
    );

    let apps = StatusApps::new();
    for route in status_routes() {
        let path = route.path;
        let operation = &document["paths"][path]["get"];
        assert_eq!(
            operation["x-greengateway-permission"], route.permission,
            "GET {path}"
        );
        let statuses: BTreeSet<&str> = operation["responses"]
            .as_object()
            .expect("an operation has responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            statuses,
            route.statuses.iter().copied().collect::<BTreeSet<_>>(),
            "GET {path}"
        );

        for (expected, response) in apps.answers(&route).await {
            assert_eq!(response.status(), expected, "GET {path}");
            assert!(
                statuses.contains(response.status().as_str()),
                "GET {path}: {} is not documented",
                response.status()
            );
            if expected == StatusCode::UNAUTHORIZED {
                let challenge = response
                    .headers()
                    .get(header::WWW_AUTHENTICATE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                assert!(
                    challenge.starts_with("Bearer"),
                    "GET {path}: the 401 challenge {challenge:?} is not a Bearer challenge"
                );
            }
            if expected == StatusCode::OK {
                let documented_headers =
                    &resolve_local_ref(&document, &operation["responses"]["200"])["headers"];
                if documented_headers.get("Cache-Control").is_some() {
                    assert_eq!(
                        response.headers().get(header::CACHE_CONTROL),
                        Some(&header::HeaderValue::from_static("no-store")),
                        "GET {path}: the documented Cache-Control"
                    );
                }
            }
        }

        for refused in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                !documented.contains(&(path, refused.as_str())),
                "{refused} {path} is documented"
            );
            let response = send_cluster_request(
                &apps.router,
                refused.clone(),
                path,
                Some(test_principal(&["everything"])),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{refused} {path}"
            );
        }
    }

    // The default-deny app does deny: on the two routes with a permission
    // its route rules answer 403 before the handler, to a `"*"` principal
    // the handler would serve and to no principal at all (the documented
    // `AUTH_ENABLED=false` case). So the `/capabilities` 200 it gives above
    // is a comparison against an app shown to refuse, and on that exempt
    // path a missing principal still reaches the handler's 401.
    for path in [STATUS_ADMIN_ROUTE, CONFIG_CAPABILITIES_ADMIN_ROUTE] {
        let operation = &document["paths"][path]["get"];
        for principal in [Some(test_principal(&["everything"])), None] {
            let anonymous = principal.is_none();
            let response = send_cluster_request(&apps.denying, Method::GET, path, principal).await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "GET {path} on the default-deny app (no principal: {anonymous})"
            );
            assert_eq!(
                json_body(response).await,
                *documented_example(&document, operation, "403"),
                "GET {path} on the default-deny app (no principal: {anonymous})"
            );
        }
    }
    let operation = &document["paths"][ADMIN_CAPABILITIES_ROUTE]["get"];
    let response = send_cluster_request(
        &apps.denying,
        Method::GET,
        ADMIN_CAPABILITIES_ROUTE,
        Some(test_principal(&["everything"])),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "GET {ADMIN_CAPABILITIES_ROUTE} to \"*\" on the default-deny app"
    );
    let response =
        send_cluster_request(&apps.denying, Method::GET, ADMIN_CAPABILITIES_ROUTE, None).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "GET {ADMIN_CAPABILITIES_ROUTE} with no principal on the default-deny app"
    );
    assert_eq!(
        json_body(response).await,
        *documented_example(&document, operation, "401"),
        "GET {ADMIN_CAPABILITIES_ROUTE} with no principal on the default-deny app"
    );
}

/// Every numeric field of this family's bodies, by component schema, with
/// the type the document gives it. The status DTOs in `api_contracts.rs`
/// give theirs through the compiler. The upstream health DTOs keep their
/// fields private to `proxy/health.rs` (lines 43-62), so their Rust types
/// are copied by hand. `policy_simulation_capabilities`
/// (`admin_policy_simulations.rs`, lines 73-81) builds its integers with
/// `json!` from sources of several types (`evaluation_deadline_ms` is a
/// `u128`, `max_concurrent_per_actor` an `i32` literal), so those entries
/// do not mirror Rust types: they state that each value is a non-negative
/// JSON integer. Only the values in real bodies guard the hand-written
/// entries, and an `f64` that serializes as a whole number would still pass.
fn status_numeric_fields() -> Vec<(&'static str, &'static str, NumericType)> {
    let uptime = numeric(|status: &StatusResponse| &status.uptime_seconds);
    let mut fields = vec![
        ("AdminStatusWithoutUpstream", "uptime_seconds", uptime),
        ("AdminStatusWithUpstream", "uptime_seconds", uptime),
        (
            "AdminStatusRateLimit",
            "requests_per_second",
            numeric(|limit: &RateLimitStatus| &limit.requests_per_second),
        ),
        (
            "AdminStatusRateLimit",
            "burst",
            numeric(|limit: &RateLimitStatus| &limit.burst),
        ),
        (
            "AdminStatusEgress",
            "allowed_hosts_count",
            numeric(|egress: &EgressStatus| &egress.allowed_hosts_count),
        ),
        (
            "AdminStatusEgress",
            "nat64_prefixes_count",
            numeric(|egress: &EgressStatus| &egress.nat64_prefixes_count),
        ),
        (
            "AdminStatusGovernance",
            "audit_retention_days",
            numeric(|governance: &GovernanceStatus| &governance.audit_retention_days),
        ),
    ];
    for field in ["minimum_healthy", "eligible_endpoints", "total_endpoints"] {
        fields.push((
            "AdminStatusUpstreamPool",
            field,
            <usize as DocumentedNumber>::TYPE,
        ));
    }
    for field in [
        "consecutive_successes",
        "consecutive_failures",
        "passive_consecutive_successes",
        "passive_consecutive_failures",
    ] {
        fields.push((
            "AdminStatusUpstreamEndpoint",
            field,
            <u32 as DocumentedNumber>::TYPE,
        ));
    }
    for field in [
        "max_request_bytes",
        "max_result_bytes",
        "max_cases",
        "max_edits",
        "max_trace_stages",
        "max_concurrent_per_replica",
        "max_concurrent_per_actor",
        "evaluation_deadline_ms",
    ] {
        fields.push((
            "PolicySimulationCapabilities",
            field,
            <usize as DocumentedNumber>::TYPE,
        ));
    }
    fields
}

/// Every body this family's routes send, success and error, validates
/// against the schema the document names for it; the schemas are closed,
/// so a field the DTOs gain fails here until the document gains it too.
#[tokio::test]
async fn the_admin_openapi_status_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    let apps = StatusApps::new();

    let mut success_bodies: Vec<(&str, Value)> = Vec::new();
    for route in status_routes() {
        let path = route.path;
        let operation = &document["paths"][path]["get"];
        for (expected, response) in apps.answers(&route).await {
            let status = expected.as_str();
            assert_eq!(response.status(), expected, "GET {path}");
            let validator = status_response_validator(&document, path, operation, status);
            let body = json_body(response).await;
            assert_valid(&validator, &body, &format!("GET {path} {status}"));
            if expected == StatusCode::OK {
                success_bodies.push((path, body));
            } else {
                // An error body is exactly the documented example, so a
                // handler message that drifts from the document fails here.
                assert_eq!(
                    body,
                    *documented_example(&document, operation, status),
                    "GET {path} {status}"
                );
            }
        }
        // The revision gate's answer (and the `/capabilities` handler's
        // without a POLICY_FILE), built by the function both call.
        let validator = status_response_validator(&document, path, operation, "503");
        let body = json_body(service_unavailable("policy state unavailable")).await;
        assert_valid(&validator, &body, &format!("GET {path} 503"));
        assert_eq!(
            body,
            *documented_example(&document, operation, "503"),
            "GET {path} 503"
        );
    }

    // A status body with upstream health, from a gateway that proxies.
    let policy = status_openapi_policy("allow");
    let mut config = status_openapi_config(config::DEFAULT_ADMIN_PREFIX, Some(&policy));
    config.upstream_url = Some("https://upstream.example.test/base".to_owned());
    let proxying = status_router(config, Instant::now());
    let response = send_cluster_request(
        &proxying,
        Method::GET,
        STATUS_ADMIN_ROUTE,
        Some(test_principal(&["status-reader"])),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let with_upstream = json_body(response).await;
    assert!(
        with_upstream["upstream"]["pools"][0]["endpoints"][0].is_object(),
        "{with_upstream}"
    );
    assert!(
        with_upstream["rbac"]["policy_id"].is_string(),
        "{with_upstream}"
    );
    assert_valid(
        &admin_openapi_validator(&document, "AdminStatus"),
        &with_upstream,
        "GET /status 200 with upstream",
    );

    // Capabilities bodies with and without the simulation section.
    let mut capabilities_bodies = Vec::new();
    for role in ["everything", "simulator", "nobody"] {
        let response = send_cluster_request(
            &apps.router,
            Method::GET,
            ADMIN_CAPABILITIES_ROUTE,
            Some(test_principal(&[role])),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{role}");
        capabilities_bodies.push(json_body(response).await);
    }
    let without_upstream = success_bodies
        .iter()
        .find(|(path, _)| *path == STATUS_ADMIN_ROUTE)
        .map(|(_, body)| body.clone())
        .expect("a status body");
    assert!(
        without_upstream.get("upstream").is_none(),
        "{without_upstream}"
    );
    let config_body = success_bodies
        .iter()
        .find(|(path, _)| *path == CONFIG_CAPABILITIES_ADMIN_ROUTE)
        .map(|(_, body)| body.clone())
        .expect("a config capabilities body");

    // Each body matches exactly one `oneOf` variant, and the one it should.
    let variants = |schema_name: &str| -> Vec<String> {
        schemas[schema_name]["oneOf"]
            .as_array()
            .unwrap_or_else(|| panic!("{schema_name} is a oneOf"))
            .iter()
            .map(|variant| {
                variant["$ref"]
                    .as_str()
                    .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
                    .unwrap_or_else(|| panic!("{schema_name}: {variant} is not a component"))
                    .to_owned()
            })
            .collect()
    };
    assert_eq!(
        variants("AdminStatus"),
        ["AdminStatusWithoutUpstream", "AdminStatusWithUpstream"]
    );
    assert_eq!(
        variants("AdminCapabilities"),
        [
            "AdminCapabilitiesWithoutPolicySimulation",
            "AdminCapabilitiesWithPolicySimulation"
        ]
    );
    for (schema_name, body, variant) in [
        (
            "AdminStatus",
            &without_upstream,
            "AdminStatusWithoutUpstream",
        ),
        ("AdminStatus", &with_upstream, "AdminStatusWithUpstream"),
        (
            "AdminCapabilities",
            &capabilities_bodies[0],
            "AdminCapabilitiesWithPolicySimulation",
        ),
        (
            "AdminCapabilities",
            &capabilities_bodies[1],
            "AdminCapabilitiesWithPolicySimulation",
        ),
        (
            "AdminCapabilities",
            &capabilities_bodies[2],
            "AdminCapabilitiesWithoutPolicySimulation",
        ),
    ] {
        let matching: Vec<String> = variants(schema_name)
            .into_iter()
            .filter(|name| admin_openapi_validator(&document, name).is_valid(body))
            .collect();
        assert_eq!(matching, [variant], "{schema_name}: {body}");
    }

    // The variants cannot drift: each `With*` variant has its `Without*`
    // variant's properties, schema for schema, plus the one extra member.
    for (with, without, extra) in [
        (
            "AdminStatusWithUpstream",
            "AdminStatusWithoutUpstream",
            "upstream",
        ),
        (
            "AdminCapabilitiesWithPolicySimulation",
            "AdminCapabilitiesWithoutPolicySimulation",
            "policy_simulation",
        ),
    ] {
        let mut properties = schemas[with]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{with} has properties"))
            .clone();
        assert!(properties.remove(extra).is_some(), "{with} has no {extra}");
        assert_eq!(
            Value::Object(properties),
            schemas[without]["properties"],
            "{with} is {without} plus {extra}"
        );
    }

    // Closed: one unexpected field, at the top or in a nested object, is
    // refused.
    let published = published_capabilities_validator();
    let admin_status = admin_openapi_validator(&document, "AdminStatus");
    let admin_capabilities = admin_openapi_validator(&document, "AdminCapabilities");
    let mut closed: Vec<(&str, &jsonschema::Validator, &Value, &str)> = vec![
        ("AdminStatus", &admin_status, &without_upstream, ""),
        (
            "AdminCapabilities",
            &admin_capabilities,
            &capabilities_bodies[0],
            "",
        ),
        (
            "AdminCapabilities",
            &admin_capabilities,
            &capabilities_bodies[0],
            "/policy_simulation",
        ),
        (
            "AdminCapabilities",
            &admin_capabilities,
            &capabilities_bodies[2],
            "",
        ),
        ("gateway-capabilities", &published, &config_body, ""),
    ];
    for pointer in [
        "",
        "/rbac",
        "/audit_sinks",
        "/rate_limits",
        "/rate_limits/read",
        "/egress",
        "/lifecycle",
        "/upstream",
        "/upstream/pools/0",
        "/upstream/pools/0/endpoints/0",
    ] {
        closed.push(("AdminStatus", &admin_status, &with_upstream, pointer));
    }
    for (schema_name, validator, body, pointer) in closed {
        assert!(validator.is_valid(body), "{schema_name} body is valid");
        let mut widened = body.clone();
        widened
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("{schema_name}{pointer} should be an object"))
            .insert("unexpected".to_owned(), json!(1));
        assert!(
            !validator.is_valid(&widened),
            "{schema_name}{pointer} accepts an undocumented field"
        );
    }

    // Every component schema is `AdminError`, a cluster schema or one of
    // this family's, so each one is held by a numeric table.
    for schema_name in schemas.as_object().expect("components.schemas").keys() {
        assert!(
            schema_name == "AdminError"
                || schema_name.starts_with("Cluster")
                || STATUS_FAMILY_SCHEMAS.contains(&schema_name.as_str())
                || super::admin_config_openapi_tests::CONFIG_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_audit_openapi_tests::AUDIT_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_audit_openapi_tests::AUDIT_INTEGRITY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_tokens_openapi_tests::TOKEN_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_sign_in_openapi_tests::SIGN_IN_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_tools_import_openapi_tests::TOOLS_IMPORT_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_observability_openapi_tests::OBSERVABILITY_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_policy_openapi_tests::POLICY_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str())
                || super::admin_sessions_tests::SESSION_FAMILY_SCHEMAS
                    .contains(&schema_name.as_str()),
            "{schema_name} belongs to no route family's numeric table"
        );
    }
    for schema_name in STATUS_FAMILY_SCHEMAS {
        assert!(
            schemas.get(schema_name).is_some(),
            "{schema_name} is missing"
        );
    }

    // `f64` is `number`, every integer type is `integer` (unsigned ones
    // with `minimum: 0`), and the table names every numeric property of
    // this family's schemas.
    let mut numeric_properties = BTreeSet::new();
    for schema_name in STATUS_FAMILY_SCHEMAS {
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
    let numeric_fields = status_numeric_fields();
    let listed: BTreeSet<(&str, &str)> = numeric_fields
        .iter()
        .map(|(schema_name, field, _)| (*schema_name, *field))
        .collect();
    assert_eq!(numeric_properties, listed, "numeric properties");
    for (schema_name, field, rust_type) in &numeric_fields {
        let property = &schemas[schema_name]["properties"][field];
        let expected = if rust_type.nullable {
            vec![rust_type.kind, "null"]
        } else {
            vec![rust_type.kind]
        };
        assert_eq!(
            schema_types(property),
            expected,
            "{schema_name}.{field} is {rust_type:?}"
        );
        if rust_type.unsigned {
            assert_eq!(
                property["minimum"],
                json!(0),
                "{schema_name}.{field} is unsigned"
            );
        }
    }

    // `phase` lists every name the lifecycle reports, and `state` every name
    // `health_state_name` (proxy/health.rs) gives.
    let lifecycle = GatewayLifecycle::new();
    let mut phases = vec![lifecycle.phase_name()];
    lifecycle.mark_ready();
    phases.push(lifecycle.phase_name());
    assert!(lifecycle.begin_draining());
    phases.push(lifecycle.phase_name());
    phases.push("unknown");
    assert_eq!(
        schemas["AdminStatusLifecycle"]["properties"]["phase"]["enum"],
        json!(phases),
        "AdminStatusLifecycle.phase"
    );
    assert_eq!(
        schemas["AdminStatusUpstreamEndpoint"]["properties"]["state"]["enum"],
        json!(["healthy", "unhealthy", "unknown"]),
        "AdminStatusUpstreamEndpoint.state"
    );
}

/// `/capabilities` lists, in the handler's order, every permission the
/// schema's closed enum names, adds the simulation limits only to a holder
/// of both simulation permissions, and leaves out no permission this build
/// checks: the admin UI locks a page whose permission is missing here.
#[tokio::test]
async fn the_admin_openapi_capabilities_permissions_match_the_handler() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    let permissions = &schemas["AdminCapabilitiesWithoutPolicySimulation"]["properties"]
        ["permissions"]["items"]["enum"];
    let listed: Vec<&str> = permissions
        .as_array()
        .expect("the permissions are a closed enum")
        .iter()
        .map(|permission| permission.as_str().expect("a permission is a string"))
        .collect();
    let apps = StatusApps::new();
    let capabilities = |role: &'static str| {
        let router = apps.router.clone();
        async move {
            let response = send_cluster_request(
                &router,
                Method::GET,
                ADMIN_CAPABILITIES_ROUTE,
                Some(test_principal(&[role])),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{role}");
            json_body(response).await
        }
    };

    let everything = capabilities("everything").await;
    assert_eq!(&everything["permissions"], permissions);
    assert!(everything["policy_simulation"].is_object(), "{everything}");

    let simulator = capabilities("simulator").await;
    assert_eq!(
        simulator["policy_simulation"]["request_schema"],
        json!(policy_simulation::SIMULATION_SCHEMA_VERSION)
    );
    assert_eq!(
        simulator["policy_simulation"]["result_schema"],
        json!(policy_simulation::RESULT_SCHEMA_VERSION)
    );

    let nobody = capabilities("nobody").await;
    assert_eq!(nobody, json!({"permissions": []}));

    assert_eq!(listed, ADMIN_PERMISSIONS);
}

#[test]
fn the_reported_audit_retention_is_that_of_the_store_in_use() {
    let mut config = test_config(Vec::new());
    config.audit_sqlite_retention_days = Some(30);
    assert_eq!(
        audit_retention_days_in_force(&config),
        None,
        "a single gateway with no audit store prunes nothing"
    );

    config.audit_sqlite_path = Some("/var/lib/greengateway/audit.sqlite".to_owned());
    assert_eq!(audit_retention_days_in_force(&config), Some(30));
    config.audit_sqlite_retention_days = Some(0);
    assert_eq!(audit_retention_days_in_force(&config), None);

    // Cluster mode keeps its audit in PostgreSQL and ignores the SQLite setting.
    config.audit_sqlite_retention_days = Some(30);
    config.state_backend = config::StateBackend::Postgres;
    assert_eq!(audit_retention_days_in_force(&config), None);
    config.audit_postgres_retention_days = Some(90);
    assert_eq!(audit_retention_days_in_force(&config), Some(90));
}
