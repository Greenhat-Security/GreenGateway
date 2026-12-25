//! The admin OpenAPI document's audit operations (issue #242, PR 12):
//! `GET /v1{ADMIN_PREFIX}/audit` and `GET /v1{ADMIN_PREFIX}/events/stream`.
//! The ledger and the document's own shape are held in
//! `admin_openapi_tests.rs`; the tests below hold the document to what the
//! router actually serves, with the helpers the cluster and status
//! families' tests use. The durable stream's cluster-only answers are
//! `the_admin_openapi_durable_stream_answers_match_the_document` in
//! `durable_sse_tests`.
use super::admin_observability_app_tests::{
    audit_query_config_with_policy, audit_stream_request, insert_audit_event, read_sse_until,
    test_audit_log_with_broadcast, SeedAuditEvent,
};
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::audit_stream_app_tests::closing_reason;
use super::cluster_app_tests::{
    assert_valid, numeric, resolve_local_ref, response_schema_name, schema_types,
    send_cluster_request,
};
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds. The audit events themselves
/// have no component schema: the document describes them in prose against
/// the published audit_event.v0 schema, which retained rows do not always
/// match. `AuditStreamClosed` has no numeric property.
pub(super) const AUDIT_FAMILY_SCHEMAS: [&str; 1] = ["AuditStreamClosed"];

/// The schemas of `GET /audit/integrity`. Their numbers are counts and
/// sequence numbers: `u64` in the handler, `integer` with `minimum: 0` here,
/// which `the_audit_integrity_check_matches_its_schema` holds.
pub(super) const AUDIT_INTEGRITY_SCHEMAS: [&str; 2] = ["AuditIntegrity", "AuditIntegrityFailure"];

/// The two paths this family documents, spelled with `ADMIN_PREFIX=/admin`.
const AUDIT_FAMILY_PATHS: [&str; 2] = [AUDIT_ADMIN_ROUTE, AUDIT_EVENTS_STREAM_ROUTE];

/// Where the `/audit` `200` body's inline schema sits in the document.
const AUDIT_QUERY_SCHEMA_POINTER: &str =
    "/paths/~1v1~1admin~1audit/get/responses/200/content/application~1json/schema";

/// The whole of what the document says about one queried event: prose, no
/// `type`, `properties` or `$ref`, because a retained row is returned as
/// stored and need not match the published schema.
const AUDIT_QUERY_ITEM_DESCRIPTION: &str = "One audit event envelope as stored. Events written by this release match the published [audit_event.v0](../schemas/audit_event.v0.schema.json) schema (schema_version 0.2.0); rows retained from v0.6.0 and earlier are returned as stored, with schema_version \"0.1.0\".";

/// A policy with a role for each route's permission, a role holding
/// another admin permission, and everything, and no route rule.
fn audit_openapi_policy() -> TempPolicyFile {
    TempPolicyFile::new(&audit_openapi_policy_document())
}

fn audit_openapi_policy_document() -> String {
    json!({
            "schema_version": "0.1.0",
            "id": "audit-openapi-policy",
            "default_action": "allow",
            "enforcement_mode": "enforce",
            "routes": [],
            "roles": {
                "audit-reader": {"permissions": [ADMIN_AUDIT_READ_PERMISSION]},
                "audit-streamer": {"permissions": [ADMIN_AUDIT_STREAM_PERMISSION]},
                "status-reader": {"permissions": [ADMIN_STATUS_READ_PERMISSION]},
                "everything": {"permissions": ["*"]}
            },
        "rules": []
    })
    .to_string()
}

/// The configuration of an app serving the two routes under
/// `admin_prefix`, with the audit store at `sqlite_path`. With a policy
/// the routes bypass the RBAC layer, so the injected principal reaches the
/// handler and its own check decides.
fn audit_openapi_config(
    admin_prefix: &str,
    sqlite_path: Option<&PathBuf>,
    policy: Option<&TempPolicyFile>,
) -> config::Config {
    let mut config = match policy {
        Some(policy) => audit_query_config_with_policy(sqlite_path, policy),
        None => {
            let mut config = test_config(Vec::new());
            config.auth_enabled = false;
            config.audit_sqlite_path = sqlite_path.map(|path| path.to_string_lossy().into_owned());
            config
        }
    };
    config.admin_prefix = admin_prefix.to_owned();
    if policy.is_some() {
        let routes = AdminRoutes::from_prefix(admin_prefix);
        config.rbac_exempt_paths.push(routes.audit_route);
        config.rbac_exempt_paths.push(routes.events_stream_route);
    }
    config
}

/// The composed app for `config`, and the audit log whose events its
/// stream sends.
fn audit_openapi_app(config: config::Config) -> (Router, audit::AuditLog) {
    let (audit_log, sender) = test_audit_log_with_broadcast();
    let recorder = PrometheusBuilder::new().build_recorder();
    let router =
        app(config, recorder.handle(), audit_log.clone(), sender).expect("app should build");
    (router, audit_log)
}

/// An audit SQLite file with the gateway's schema.
fn audit_openapi_store(name: &str) -> TempDb {
    let db = TempDb::new(name);
    create_audit_schema(&db.path);
    db
}

/// The operations the admin OpenAPI document lists on this family's two
/// paths, as `(path, method)`.
fn documented_audit_operations(document: &Value) -> BTreeSet<(String, String)> {
    let mut operations = BTreeSet::new();
    for path in AUDIT_FAMILY_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("the admin OpenAPI document has no path {path}"));
        for method in item.keys() {
            operations.insert((path.to_owned(), method.to_ascii_uppercase()));
        }
    }
    operations
}

/// The `/audit` `200` schema exactly as documented, its `items` admitting
/// any value, with the draft pinned to 2020-12 (OpenAPI 3.1's).
fn audit_query_validator(document: &Value) -> jsonschema::Validator {
    let mut schema = document
        .pointer(AUDIT_QUERY_SCHEMA_POINTER)
        .expect("the /audit 200 response has a JSON schema")
        .clone();
    schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    jsonschema::validator_for(&schema).expect("the /audit 200 schema compiles")
}

/// The published audit event schema, loaded as `audit/event.rs` loads it
/// to validate freshly built events.
pub(super) fn published_audit_event_validator() -> jsonschema::Validator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the gateway crate lives directly under the repository root")
        .join("docs/schemas/audit_event.v0.schema.json");
    let schema = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    let schema: Value = serde_json::from_str(&schema).expect("the published schema is JSON");
    jsonschema::validator_for(&schema).expect("the published schema compiles")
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

/// One operation parameter by name.
fn parameter<'a>(operation: &'a Value, name: &str) -> &'a Value {
    operation["parameters"]
        .as_array()
        .expect("an audit operation has parameters")
        .iter()
        .find(|parameter| parameter["name"] == name)
        .unwrap_or_else(|| panic!("no parameter {name}"))
}

/// The names of an operation's parameters that sit `location`.
fn parameter_names(operation: &Value, location: &str) -> BTreeSet<String> {
    operation["parameters"]
        .as_array()
        .expect("an audit operation has parameters")
        .iter()
        .filter(|parameter| parameter["in"] == location)
        .map(|parameter| {
            parameter["name"]
                .as_str()
                .expect("a parameter has a name")
                .to_owned()
        })
        .collect()
}

#[test]
fn the_source_address_filter_takes_a_whole_address_or_unknown() {
    let filters = |source_ip: &str| {
        serde_json::from_value::<AuditQueryParams>(json!({ "source_ip": source_ip }))
            .expect("the parameter reads")
            .into_filters()
    };
    for accepted in ["203.0.113.7", "2001:db8::1", "unknown"] {
        assert_eq!(
            filters(accepted).expect(accepted).source_ip.as_deref(),
            Some(accepted)
        );
    }
    for refused in ["203.0.113", "203.0.113.0/24", "10.0.0.1 OR 1=1", ""] {
        assert_eq!(filters(refused).err(), Some("source_ip"), "{refused:?}");
    }
}

/// The query parameters `audit_query_endpoint` reads. The destructuring
/// names every field and uses no `..`, so a new field does not compile
/// until it is listed here, and then fails until the document lists it.
fn audit_query_parameter_names() -> BTreeSet<String> {
    let AuditQueryParams {
        from,
        to,
        event_type,
        reason,
        request_id,
        client_request_id,
        source_ip,
        actor,
        method,
        path,
        status,
        limit,
        before_id,
        unknown,
    } = serde_json::from_value(json!({})).expect("every audit query parameter is optional");
    assert!(unknown.is_empty());
    [
        ("from", from),
        ("to", to),
        ("event_type", event_type),
        ("reason", reason),
        ("request_id", request_id),
        ("client_request_id", client_request_id),
        ("source_ip", source_ip),
        ("actor", actor),
        ("method", method),
        ("path", path),
        ("status", status),
        ("limit", limit),
        ("before_id", before_id),
    ]
    .into_iter()
    .map(|(name, value)| {
        assert!(value.is_none(), "{name} is optional");
        name.to_owned()
    })
    .collect()
}

/// The query parameters `audit_events_stream_endpoint` reads, held the
/// same way.
fn audit_stream_parameter_names() -> BTreeSet<String> {
    let AuditEventStreamParams { event_type, path } =
        serde_json::from_value(json!({})).expect("every stream parameter is optional");
    [("event_type", event_type), ("path", path)]
        .into_iter()
        .map(|(name, value)| {
            assert!(value.is_none(), "{name} is optional");
            name.to_owned()
        })
        .collect()
}

/// Every reason a stream's closing frame can give. The `match` names each
/// variant and has no `_` arm, so a fifth variant stops this test from
/// compiling until it gets an arm. Rust cannot list an enum's variants, so
/// whoever adds that arm must also build the new variant in the array:
/// only the variants built there are compared with the document's enum.
fn audit_stream_close_reasons() -> Vec<&'static str> {
    [
        AuditStreamClose::SessionEnded {
            reason: String::new(),
        },
        AuditStreamClose::SessionUnverifiable {
            reason: String::new(),
        },
        AuditStreamClose::PermissionRevoked,
        AuditStreamClose::LifetimeElapsed,
    ]
    .iter()
    .map(|close| match close {
        AuditStreamClose::SessionEnded { .. }
        | AuditStreamClose::SessionUnverifiable { .. }
        | AuditStreamClose::PermissionRevoked
        | AuditStreamClose::LifetimeElapsed => close.as_str(),
    })
    .collect()
}

/// What a stream body holds, checked frame by frame: every audit frame's
/// `event:` is its data's `event_type`, its data is valid against the
/// published schema, and its stream position is what `positions` expects
/// (`false`: no `id:` line; `true`: an integer one); the closing frame's
/// data is valid against `AuditStreamClosed` and carries no `id:`; a
/// comment frame holds only `:` lines. Returns the audit frames' data and
/// the closing frame's data, if any.
pub(super) fn checked_audit_frames(
    body: &str,
    published: &jsonschema::Validator,
    closed: Option<&jsonschema::Validator>,
    positions: bool,
) -> (Vec<Value>, Option<Value>) {
    let mut events = Vec::new();
    let mut closing = None;
    for frame in body.split("\n\n").filter(|frame| !frame.trim().is_empty()) {
        let lines: Vec<&str> = frame.lines().collect();
        if lines.iter().all(|line| line.starts_with(':')) {
            continue;
        }
        assert!(
            closing.is_none(),
            "a frame follows the closing frame: {body:?}"
        );
        let event = lines
            .iter()
            .find_map(|line| line.strip_prefix("event: "))
            .unwrap_or_else(|| panic!("a frame without an event name: {frame:?}"));
        let data = lines
            .iter()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap_or_else(|| panic!("a frame without data: {frame:?}"));
        let data: Value = serde_json::from_str(data).expect("frame data should be JSON");
        let id = lines.iter().find_map(|line| line.strip_prefix("id: "));
        if event == AUDIT_STREAM_CLOSED_EVENT {
            assert!(id.is_none(), "the closing frame carries an id: {frame:?}");
            let closed = closed.expect("this stream should not close");
            assert_valid(closed, &data, "the closing frame's data");
            closing = Some(data);
            continue;
        }
        assert_eq!(
            data["event_type"], event,
            "the frame's event name: {frame:?}"
        );
        assert_valid(published, &data, &format!("the {event} frame's data"));
        if positions {
            let id = id.unwrap_or_else(|| panic!("a durable frame without an id: {frame:?}"));
            assert!(
                id.parse::<i64>().is_ok(),
                "the frame's id is not a stream position: {frame:?}"
            );
        } else {
            assert!(id.is_none(), "a live tail frame carries an id: {frame:?}");
        }
        events.push(data);
    }
    (events, closing)
}

/// The rows of this test's audit store, as `insert_audit_event` writes
/// them but with this release's `schema_version` and an optional actor.
fn insert_current_audit_event(
    path: &PathBuf,
    event_id: &str,
    timestamp: &str,
    actor_user_id: Option<&str>,
) {
    let connection = Connection::open(path).expect("test database should open");
    let actor_json = actor_user_id.map(|user_id| {
        json!({
            "user_id": user_id,
            "roles": ["admin"],
            "auth_mode": "bearer_token"
        })
        .to_string()
    });
    let payload_json = json!({"path": "/openapi", "status": 200}).to_string();
    connection
        .execute(
            r#"
                INSERT INTO audit_events (
                    event_id,
                    event_type,
                    timestamp,
                    schema_version,
                    request_id,
                    source_ip,
                    actor_user_id,
                    actor_json,
                    payload_path,
                    payload_status,
                    payload_json
                ) VALUES (?1, 'audit.openapi', ?2, ?3, 'request-test', '203.0.113.10', ?4, ?5, '/openapi', 200, ?6)
                "#,
            params![
                event_id,
                timestamp,
                audit::event::SCHEMA_VERSION,
                actor_user_id,
                actor_json,
                payload_json
            ],
        )
        .expect("event should insert");
}

/// The JSON body of a `/audit` request with `query`, after checking its
/// status.
async fn audit_query_body(router: &Router, query: &str, expected: StatusCode) -> Value {
    let uri = format!("{AUDIT_ADMIN_ROUTE}{query}");
    let response = send_cluster_request(
        router,
        Method::GET,
        &uri,
        Some(test_principal(&["audit-reader"])),
    )
    .await;
    assert_eq!(response.status(), expected, "GET {uri}");
    json_body(response).await
}

async fn audit_integrity(router: &Router, role: &str) -> (StatusCode, Value) {
    let response = send_cluster_request(
        router,
        Method::GET,
        AUDIT_INTEGRITY_ADMIN_ROUTE,
        Some(test_principal(&[role])),
    )
    .await;
    let status = response.status();
    (status, json_body(response).await)
}

/// The integrity check answers what its schema says: off without a key, the
/// whole chain with one, the first failure once a stored event is edited,
/// and nothing without `admin:audit:read`.
#[tokio::test]
async fn the_audit_integrity_check_matches_its_schema() {
    use crate::audit::AuditSink as _;

    let document = admin_openapi_document();
    let validator = admin_openapi_validator(&document, "AuditIntegrity");
    for schema_name in AUDIT_INTEGRITY_SCHEMAS {
        let schema = &document["components"]["schemas"][schema_name];
        for (field, property) in schema["properties"].as_object().into_iter().flatten() {
            if schema_types(property).contains(&"integer") {
                assert_eq!(property["minimum"], json!(0), "{schema_name}.{field}");
            }
        }
    }

    let db = audit_openapi_store("audit-integrity");
    let policy = audit_openapi_policy();
    let plain = audit_openapi_config(config::DEFAULT_ADMIN_PREFIX, Some(&db.path), Some(&policy));
    let (router, log) = audit_openapi_app(plain.clone());
    let (status, body) = audit_integrity(&router, "audit-reader").await;
    assert_eq!(
        (status, &body),
        (StatusCode::OK, &json!({ "enabled": false }))
    );
    assert_valid(&validator, &body, "a gateway without a chain");
    // One app at a time holds the store's replay journal lock.
    drop(router);
    drop(log);

    let key_file = db.path.with_extension("chain-key");
    std::fs::write(&key_file, [7_u8; 32]).expect("the key file is written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("the key file is made private");
    }
    let mut chained = plain;
    chained.audit_chain_key_file = Some(key_file.to_string_lossy().into_owned());
    let key = audit::sink::configured_chain_key(&chained)
        .expect("the key file is read")
        .expect("the key is configured");
    let sink = audit::sqlite_sink::SqliteSink::new_chained(
        audit::sqlite_sink::SqliteSinkConfig {
            path: db.path.clone(),
            retention_days: None,
        },
        key,
    )
    .expect("the chained sink opens");
    for index in 0..3 {
        sink.emit(&audit::AuditEvent::new(
            "audit.openapi",
            format!("request-{index}"),
            "203.0.113.10",
            None,
            json!({ "path": "/openapi", "status": 200 }),
        ));
    }
    sink.flush().expect("the events are stored");

    let (audit_log, sender) = test_audit_log_with_broadcast();
    let mut emitted = sender.subscribe();
    let recorder = PrometheusBuilder::new().build_recorder();
    let router =
        app(chained, recorder.handle(), audit_log, sender.clone()).expect("app should build");
    let integrity_failures = |emitted: &mut tokio::sync::broadcast::Receiver<audit::AuditEvent>| {
        let mut failures = Vec::new();
        loop {
            match emitted.try_recv() {
                Ok(event) if event.event_type == audit::event::AUDIT_INTEGRITY_FAILED => {
                    failures.push(event);
                }
                Ok(_) => {}
                // A receiver that fell behind is told so once and then reads
                // on from the oldest event the channel still holds.
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
        failures
    };
    let (status, body) = audit_integrity(&router, "audit-reader").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_valid(&validator, &body, "a chain that holds");
    assert!(
        integrity_failures(&mut emitted).is_empty(),
        "a clean check is not an audit event"
    );
    assert_eq!(body["verified"], json!(true), "{body}");
    assert_eq!(body["events_checked"], json!(3));
    assert_eq!(body["head"]["sequence"], json!(3));
    assert!(body.get("first_failure").is_none());

    let (status, _) = audit_integrity(&router, "status-reader").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let connection = rusqlite::Connection::open(&db.path).expect("the store opens");
    connection
        .execute(
            "UPDATE audit_events SET payload_json = '{}' WHERE request_id = 'request-1'",
            [],
        )
        .expect("the event is edited");
    drop(connection);
    // A receiver of its own, so that nothing emitted before this request can
    // crowd the record out of the channel.
    let mut emitted = sender.subscribe();
    let (status, body) = audit_integrity(&router, "audit-reader").await;
    assert_eq!(status, StatusCode::OK);
    assert_valid(&validator, &body, "a chain that does not hold");
    assert_eq!(body["verified"], json!(false));
    assert_eq!(body["first_failure"]["kind"], json!("event_altered"));
    assert_eq!(body["first_failure"]["sequence"], json!(2));
    // The detection is itself on the audit stream, with who ran the check.
    let failures = integrity_failures(&mut emitted);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(
        failures[0].payload["first_failure"]["kind"],
        json!("event_altered")
    );
    assert_eq!(failures[0].payload["first_failure"]["sequence"], json!(2));
    assert!(failures[0].actor.is_some());
    let _ = std::fs::remove_file(key_file);
}

/// The document's paths are spelled with `ADMIN_PREFIX=/admin`. Under
/// another prefix the same paths, with `/v1/admin` replaced, serve the same
/// operations and bodies, and the default spelling serves nothing.
#[tokio::test]
async fn admin_openapi_audit_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    assert_eq!(
        documented_audit_operations(&document).len(),
        AUDIT_FAMILY_PATHS.len()
    );
    let db = audit_openapi_store("audit-openapi-prefix");
    let policy = audit_openapi_policy();
    let (router, _audit_log) =
        audit_openapi_app(audit_openapi_config("/ops", Some(&db.path), Some(&policy)));

    let served = send_cluster_request(
        &router,
        Method::GET,
        "/v1/ops/audit",
        Some(test_principal(&["everything"])),
    )
    .await;
    assert_eq!(served.status(), StatusCode::OK, "GET /v1/ops/audit");
    let body = json_body(served).await;
    assert_valid(
        &audit_query_validator(&document),
        &body,
        "GET /v1/ops/audit 200",
    );

    let streamed = router
        .clone()
        .oneshot(audit_stream_request(
            "/v1/ops/events/stream",
            test_principal(&["everything"]),
        ))
        .await
        .expect("stream request should complete");
    assert_eq!(
        streamed.status(),
        StatusCode::OK,
        "GET /v1/ops/events/stream"
    );
    assert_eq!(
        streamed.headers().get(header::CONTENT_TYPE),
        Some(&header::HeaderValue::from_static("text/event-stream")),
        "GET /v1/ops/events/stream"
    );

    for path in AUDIT_FAMILY_PATHS {
        let default_spelling = router
            .clone()
            .oneshot(audit_stream_request(path, test_principal(&["everything"])))
            .await
            .expect("request should complete");
        assert_ne!(
            default_spelling.status(),
            StatusCode::OK,
            "GET {path} should not be served under ADMIN_PREFIX=/ops"
        );
    }
}

/// Both operations name the permission their handler enforces, exactly the
/// parameters it reads, with bounds tied to the constants it uses, and
/// exactly the statuses the router gives. Every method the document does
/// not list answers `405`.
#[tokio::test]
async fn the_admin_openapi_audit_operations_match_the_router() {
    let document = admin_openapi_document();
    let documented = documented_audit_operations(&document);
    assert_eq!(
        documented,
        AUDIT_FAMILY_PATHS
            .iter()
            .map(|path| ((*path).to_owned(), "GET".to_owned()))
            .collect::<BTreeSet<_>>(),
        "the document should list GET on the two routes and nothing else"
    );
    let query = &document["paths"][AUDIT_ADMIN_ROUTE]["get"];
    let stream = &document["paths"][AUDIT_EVENTS_STREAM_ROUTE]["get"];

    // Permissions, statuses and parameters.
    for (path, operation, permission, statuses) in [
        (
            AUDIT_ADMIN_ROUTE,
            query,
            ADMIN_AUDIT_READ_PERMISSION,
            &["200", "400", "401", "403", "404", "500", "503"][..],
        ),
        (
            AUDIT_EVENTS_STREAM_ROUTE,
            stream,
            ADMIN_AUDIT_STREAM_PERMISSION,
            &["200", "400", "401", "403", "404", "410", "500", "503"][..],
        ),
    ] {
        assert_eq!(
            operation["x-greengateway-permission"],
            json!(permission),
            "GET {path}"
        );
        let documented_statuses: BTreeSet<&str> = operation["responses"]
            .as_object()
            .expect("an operation has responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            documented_statuses,
            statuses.iter().copied().collect::<BTreeSet<_>>(),
            "GET {path}"
        );
        // The framework's own refusal of an unreadable query string is
        // documented beside the handler's JSON one.
        assert_eq!(
            resolve_local_ref(&document, &operation["responses"]["400"])["content"]["text/plain"]
                ["schema"],
            json!({"type": "string"}),
            "GET {path} 400"
        );
    }
    assert_eq!(
        parameter_names(query, "query"),
        audit_query_parameter_names(),
        "GET {AUDIT_ADMIN_ROUTE} query parameters"
    );
    assert!(parameter_names(query, "header").is_empty());
    assert_eq!(
        parameter_names(stream, "query"),
        audit_stream_parameter_names(),
        "GET {AUDIT_EVENTS_STREAM_ROUTE} query parameters"
    );
    assert_eq!(
        parameter_names(stream, "header"),
        BTreeSet::from(["Last-Event-ID".to_owned()]),
        "GET {AUDIT_EVENTS_STREAM_ROUTE} header parameters"
    );
    for operation in [query, stream] {
        for parameter in operation["parameters"].as_array().expect("parameters") {
            assert!(
                matches!(parameter["in"].as_str(), Some("query" | "header")),
                "{parameter}"
            );
            assert_ne!(parameter["required"], json!(true), "{parameter}");
        }
    }

    // Bounds, tied to the constants the handler and the stream use.
    let limit = parameter(query, "limit");
    assert_eq!(limit["schema"]["default"], json!(DEFAULT_AUDIT_QUERY_LIMIT));
    assert!(
        limit["schema"].get("maximum").is_none(),
        "values above the maximum are clamped, not refused"
    );
    let limit_description = limit["description"].as_str().expect("limit description");
    assert!(
        limit_description.contains(&MAX_AUDIT_QUERY_LIMIT.to_string()),
        "the limit description should name {MAX_AUDIT_QUERY_LIMIT}: {limit_description}"
    );
    let stream_description = stream["description"].as_str().expect("stream description");
    let limits = AuditStreamLimits::SERVED;
    for bound in [
        format!(
            "re-checks the caller every {} s",
            limits.recheck_interval.as_secs()
        ),
        format!("ends after {} min", limits.max_lifetime.as_secs() / 60),
    ] {
        assert!(
            stream_description.contains(&bound),
            "the stream description should say {bound}"
        );
    }

    let db = audit_openapi_store("audit-openapi-router");
    let policy = audit_openapi_policy();
    let (router, _audit_log) = audit_openapi_app(audit_openapi_config(
        config::DEFAULT_ADMIN_PREFIX,
        Some(&db.path),
        Some(&policy),
    ));
    let (unconfigured, _) = audit_openapi_app(audit_openapi_config(
        config::DEFAULT_ADMIN_PREFIX,
        Some(&db.path),
        None,
    ));
    let (storeless, _) = audit_openapi_app(audit_openapi_config(
        config::DEFAULT_ADMIN_PREFIX,
        None,
        Some(&policy),
    ));
    let error_validator = admin_openapi_validator(&document, "AdminError");

    // 200, 401, 403 and 404 on both routes, each in the documented set and
    // each error body valid against, and equal to, its example.
    for (path, operation, reader) in [
        (AUDIT_ADMIN_ROUTE, query, "audit-reader"),
        (AUDIT_EVENTS_STREAM_ROUTE, stream, "audit-streamer"),
    ] {
        let served = router
            .clone()
            .oneshot(audit_stream_request(path, test_principal(&[reader])))
            .await
            .expect("request should complete");
        assert_eq!(served.status(), StatusCode::OK, "GET {path}");

        let anonymous = send_cluster_request(&router, Method::GET, path, None).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "GET {path}");
        let challenge = anonymous
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            challenge.starts_with("Bearer"),
            "GET {path}: the 401 challenge {challenge:?} is not a Bearer challenge"
        );
        assert_eq!(
            json_body(anonymous).await,
            *documented_example(&document, operation, "401"),
            "GET {path} 401"
        );

        let refused = router
            .clone()
            .oneshot(audit_stream_request(
                path,
                test_principal(&["status-reader"]),
            ))
            .await
            .expect("request should complete");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "GET {path}");
        assert_eq!(
            json_body(refused).await,
            *documented_example(&document, operation, "403"),
            "GET {path} 403"
        );

        let without_policy = unconfigured
            .clone()
            .oneshot(audit_stream_request(path, test_principal(&["everything"])))
            .await
            .expect("request should complete");
        assert_eq!(without_policy.status(), StatusCode::NOT_FOUND, "GET {path}");
        assert_eq!(
            json_body(without_policy).await,
            *documented_example(&document, operation, "404"),
            "GET {path} 404"
        );

        for refused_method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let response = send_cluster_request(
                &router,
                refused_method.clone(),
                path,
                Some(test_principal(&["everything"])),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{refused_method} {path}"
            );
        }
    }

    // The query route's 503 without an audit store.
    let unavailable = send_cluster_request(
        &storeless,
        Method::GET,
        AUDIT_ADMIN_ROUTE,
        Some(test_principal(&["audit-reader"])),
    )
    .await;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(unavailable).await,
        *documented_example(&document, query, "503")
    );

    // The stream's 500 when the principal comes without the credential the
    // stream re-checks.
    let cannot_recheck = send_cluster_request(
        &router,
        Method::GET,
        AUDIT_EVENTS_STREAM_ROUTE,
        Some(test_principal(&["audit-streamer"])),
    )
    .await;
    assert_eq!(cannot_recheck.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        json_body(cannot_recheck).await,
        *documented_example(&document, stream, "500")
    );

    // The query route's 400s name the parameter, and the `limit` one is
    // the example. The parameter schemas refuse what they can express.
    let reason_schema =
        jsonschema::validator_for(&parameter(query, "reason")["schema"]).expect("reason schema");
    let limit_schema = jsonschema::validator_for(&limit["schema"]).expect("limit schema");
    let before_id_schema = jsonschema::validator_for(&parameter(query, "before_id")["schema"])
        .expect("before_id schema");
    let longest_reason = "a".repeat(64);
    let too_long_reason = "a".repeat(65);
    assert_eq!(response_schema_name(&document, query, "400"), "AdminError");
    for (query_string, name) in [
        ("from=yesterday".to_owned(), "from"),
        ("to=yesterday".to_owned(), "to"),
        ("status=x".to_owned(), "status"),
        ("limit=0".to_owned(), "limit"),
        ("limit=x".to_owned(), "limit"),
        // Clamped only up to the largest unsigned 64-bit integer.
        (format!("limit={}", u128::from(u64::MAX) + 1), "limit"),
        ("before_id=-1".to_owned(), "before_id"),
        ("reason=Bad".to_owned(), "reason"),
        ("method=get".to_owned(), "method"),
        ("client_ip=10.0.0.1".to_owned(), "unknown parameter"),
        ("source_ip=10.0.0".to_owned(), "source_ip"),
        ("reason=".to_owned(), "reason"),
        (format!("reason={too_long_reason}"), "reason"),
    ] {
        let body = audit_query_body(
            &router,
            &format!("?{query_string}"),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(
            body,
            json!({"error": format!("invalid query parameter: {name}")}),
            "?{query_string}"
        );
        assert_valid(&error_validator, &body, &format!("?{query_string} 400"));
        if query_string == "limit=0" {
            assert_eq!(body, *documented_example(&document, query, "400"));
        }
    }
    for refused in ["Bad", "", too_long_reason.as_str()] {
        assert!(
            !reason_schema.is_valid(&json!(refused)),
            "reason {refused:?}"
        );
    }
    assert!(!limit_schema.is_valid(&json!(0)));
    assert!(!before_id_schema.is_valid(&json!(-1)));
    let validator = audit_query_validator(&document);
    for query_string in [
        "limit=1".to_owned(),
        "limit=501".to_owned(),
        format!("limit={}", u64::MAX),
        "before_id=0".to_owned(),
        format!("reason={longest_reason}"),
    ] {
        let body = audit_query_body(&router, &format!("?{query_string}"), StatusCode::OK).await;
        assert_valid(&validator, &body, &format!("?{query_string} 200"));
    }
    assert!(reason_schema.is_valid(&json!(longest_reason)));
    assert!(limit_schema.is_valid(&json!(1)));
    assert!(limit_schema.is_valid(&json!(501)));
    assert!(before_id_schema.is_valid(&json!(0)));

    // A query string the framework cannot read is refused in text/plain.
    for (path, uri, reader) in [
        (
            AUDIT_ADMIN_ROUTE,
            format!("{AUDIT_ADMIN_ROUTE}?limit=1&limit=2"),
            "audit-reader",
        ),
        (
            AUDIT_EVENTS_STREAM_ROUTE,
            format!("{AUDIT_EVENTS_STREAM_ROUTE}?path=/a&path=/b"),
            "audit-streamer",
        ),
    ] {
        let response = router
            .clone()
            .oneshot(audit_stream_request(&uri, test_principal(&[reader])))
            .await
            .expect("request should complete");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "GET {uri}");
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            content_type.starts_with("text/plain"),
            "GET {path}: a repeated parameter answers {content_type:?}"
        );
    }

    // The two faults this test cannot drive send their examples.
    assert_eq!(
        json_body(internal_server_error("audit query failed")).await,
        *documented_example(&document, query, "500")
    );
    assert_eq!(
        json_body(service_unavailable(
            "the durable audit stream is unavailable; retry"
        ))
        .await,
        *documented_example(&document, stream, "503")
    );
}

/// Every body the two routes send validates against what the document
/// says of it: the query body against its inline schema, each event of
/// this release also against the published audit event schema, a retained
/// '0.1.0' row against the inline schema only, and each stream frame as the
/// stream description says.
#[tokio::test]
async fn the_admin_openapi_audit_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    let published = published_audit_event_validator();
    let closed = admin_openapi_validator(&document, "AuditStreamClosed");

    // The query body's schema is closed, and its events are prose only.
    let query_schema = document
        .pointer(AUDIT_QUERY_SCHEMA_POINTER)
        .expect("the /audit 200 response has a JSON schema");
    assert_eq!(
        query_schema["properties"]["events"]["items"],
        json!({"description": AUDIT_QUERY_ITEM_DESCRIPTION})
    );
    let next_cursor = &query_schema["properties"]["next_cursor"];
    let rust_type = numeric(|response: &AuditQueryResponse| &response.next_cursor);
    let mut expected_types = vec![rust_type.kind];
    if rust_type.nullable {
        expected_types.push("null");
    }
    assert_eq!(schema_types(next_cursor), expected_types, "next_cursor");
    assert!(!rust_type.unsigned);
    assert!(next_cursor.get("minimum").is_none(), "next_cursor");
    let validator = audit_query_validator(&document);

    let db = audit_openapi_store("audit-openapi-bodies");
    let policy = audit_openapi_policy();
    let (router, audit_log) = audit_openapi_app(audit_openapi_config(
        config::DEFAULT_ADMIN_PREFIX,
        Some(&db.path),
        Some(&policy),
    ));

    let empty = audit_query_body(&router, "", StatusCode::OK).await;
    assert_eq!(empty, json!({"events": [], "next_cursor": null}));
    assert_valid(&validator, &empty, "the empty store's page");

    // A row retained from v0.6.0, then four of this release, one of them
    // without an actor.
    insert_audit_event(
        &db.path,
        SeedAuditEvent {
            event_id: "00000000-0000-4000-8000-000000000010",
            event_type: "audit.openapi",
            timestamp: "2026-01-01T00:00:00Z",
            actor_user_id: "legacy-user",
            path: "/openapi",
            status: 200,
        },
    );
    for (index, actor) in [Some("user-1"), Some("user-2"), Some("user-3"), None]
        .into_iter()
        .enumerate()
    {
        insert_current_audit_event(
            &db.path,
            &format!("00000000-0000-4000-8000-00000000001{}", index + 1),
            &format!("2026-01-01T00:00:0{}Z", index + 1),
            actor,
        );
    }

    let first = audit_query_body(&router, "?limit=2", StatusCode::OK).await;
    assert_valid(&validator, &first, "the first page");
    assert_eq!(first["events"].as_array().map(Vec::len), Some(2));
    let cursor = first["next_cursor"]
        .as_i64()
        .unwrap_or_else(|| panic!("a page with more rows has a cursor: {first}"));
    let second = audit_query_body(&router, &format!("?before_id={cursor}"), StatusCode::OK).await;
    assert_valid(&validator, &second, "the second page");
    assert_eq!(second["next_cursor"], Value::Null);

    let events: Vec<&Value> = first["events"]
        .as_array()
        .into_iter()
        .chain(second["events"].as_array())
        .flatten()
        .collect();
    let (current, legacy): (Vec<&Value>, Vec<&Value>) = events
        .into_iter()
        .partition(|event| event["schema_version"] == audit::event::SCHEMA_VERSION);
    assert_eq!(current.len(), 4);
    assert!(current.iter().any(|event| event["actor"].is_null()));
    for event in &current {
        assert_valid(&published, event, "an event of this release");
    }
    // The description's exception: a retained row is returned as stored,
    // which the inline schema admits and the published schema refuses.
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy[0]["schema_version"], "0.1.0");
    assert!(!published.is_valid(legacy[0]));
    // ... and differs from the published envelope only in that version.
    let mut relabelled = legacy[0].clone();
    relabelled["schema_version"] = json!(audit::event::SCHEMA_VERSION);
    assert_valid(&published, &relabelled, "the retained row, relabelled");

    // The query body is closed; an event is held by the published schema.
    let mut widened = first.clone();
    widened["unexpected"] = json!(1);
    assert!(
        !validator.is_valid(&widened),
        "the page accepts an undocumented field"
    );
    let mut widened = first["events"][0].clone();
    widened["unexpected"] = json!(1);
    assert!(
        !published.is_valid(&widened),
        "the published schema accepts an undocumented event field"
    );

    // The live tail: two events, one with an actor and a user agent.
    let response = router
        .clone()
        .oneshot(audit_stream_request(
            AUDIT_EVENTS_STREAM_ROUTE,
            test_principal(&["audit-streamer"]),
        ))
        .await
        .expect("stream request should complete");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL),
        Some(&header::HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        resolve_local_ref(
            &document,
            &document["paths"][AUDIT_EVENTS_STREAM_ROUTE]["get"]["responses"]["200"]["headers"]
                ["Cache-Control"]
        )["schema"]["const"],
        "no-store"
    );
    let with_actor = audit::AuditEvent::new(
        "audit.openapi_stream",
        "request-openapi",
        "127.0.0.1",
        Some(audit::Actor {
            user_id: "user-1".to_owned(),
            issuer: None,
            email: None,
            roles: Some(vec!["audit-streamer".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        }),
        json!({"path": "/openapi", "status": 200}),
    )
    .with_user_agent("openapi-test");
    let without_actor = audit::AuditEvent::new(
        "audit.openapi_stream",
        "request-openapi",
        "127.0.0.1",
        None,
        json!({"path": "/openapi", "status": 200}),
    );
    let ids = [with_actor.event_id.clone(), without_actor.event_id.clone()];
    audit_log.emit(with_actor);
    audit_log.emit(without_actor);
    let body = read_sse_until(response.into_body(), |body| {
        ids.iter().all(|id| body.contains(id.as_str()))
    })
    .await;
    let (frames, closing) = checked_audit_frames(&body, &published, None, false);
    assert!(closing.is_none());
    for id in &ids {
        assert!(
            frames.iter().any(|frame| frame["event_id"] == id.as_str()),
            "{id} was not framed: {body}"
        );
    }

    // The closing frame of a stream whose lifetime elapses.
    let rbac_state = middleware::rbac::RbacState::new(
        parse_policy_body(audit_openapi_policy_document().as_bytes())
            .expect("stream policy should parse"),
        Vec::new(),
        false,
        test_audit_log(),
    );
    // The sender stays open past the request: a source that closes ends
    // the stream without a closing frame.
    let (event_sender, _) = tokio::sync::broadcast::channel(16);
    let short_lived = Router::new()
        .route(AUDIT_EVENTS_STREAM_ROUTE, get(audit_events_stream_endpoint))
        .with_state(AuditAdminState {
            query_store: None,
            chain: None,
            event_sender: event_sender.clone(),
            rbac_state: Some(rbac_state),
            stream_limits: AuditStreamLimits {
                recheck_interval: AuditStreamLimits::SERVED.recheck_interval,
                max_lifetime: Duration::from_millis(200),
            },
            #[cfg(feature = "postgres")]
            pg_audit: None,
        });
    let response = short_lived
        .oneshot(audit_stream_request(
            AUDIT_EVENTS_STREAM_ROUTE,
            test_principal(&["audit-streamer"]),
        ))
        .await
        .expect("stream request should complete");
    assert_eq!(response.status(), StatusCode::OK);
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(response.into_body(), usize::MAX),
    )
    .await
    .expect("the gateway should end the stream")
    .expect("the stream should read");
    let body = String::from_utf8(body.to_vec()).expect("the stream is UTF-8");
    let reason = closing_reason(&body);
    assert_eq!(reason, "lifetime_elapsed");
    drop(event_sender);
    let (_, closing) = checked_audit_frames(&body, &published, Some(&closed), false);
    assert_eq!(closing, Some(json!({"reason": reason})));

    // `AuditStreamClosed` is closed and names every reason.
    assert_eq!(
        schemas["AuditStreamClosed"]["properties"]["reason"]["enum"],
        json!(audit_stream_close_reasons())
    );
    assert!(!closed.is_valid(&json!({"reason": "lifetime_elapsed", "x": 1})));

    // The documented example parses into frames that pass the same checks.
    let example = document["paths"][AUDIT_EVENTS_STREAM_ROUTE]["get"]["responses"]["200"]
        ["content"]["text/event-stream"]["example"]
        .as_str()
        .expect("the stream's 200 has a text/event-stream example");
    let (frames, closing) = checked_audit_frames(example, &published, Some(&closed), false);
    assert_eq!(frames.len(), 1, "{example}");
    assert!(closing.is_some(), "{example}");
    assert!(
        example.split("\n\n").any(|frame| frame == ":"),
        "the example shows a keep-alive comment: {example}"
    );

    // This family's component schemas exist and have no numeric property.
    for schema_name in AUDIT_FAMILY_SCHEMAS {
        let schema = schemas
            .get(schema_name)
            .unwrap_or_else(|| panic!("{schema_name} is missing"));
        for (field, property) in schema["properties"].as_object().into_iter().flatten() {
            assert!(
                !schema_types(property)
                    .iter()
                    .any(|kind| matches!(*kind, "integer" | "number")),
                "{schema_name}.{field} is numeric"
            );
        }
    }
}
