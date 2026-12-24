//! Validating, planning, acknowledging, staging and rolling back a
//! configuration through the admin API (issue #242), with every answer held to
//! the admin OpenAPI document.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::bundle_mode_app_tests::{ledger_config, policy, standalone, standalone_files};
use super::cluster_app_tests::{assert_valid, response_schema_name};
use super::*;
use gateway_config::revisions::ADMIN_CONFIG_WRITE;

const OWNER: &str = "owner";
/// Holds every `admin:config:*` permission a change needs, and none of the
/// sections' own.
const STAGER: &str = "stager";

const ROUTES: [(&str, &str); 10] = [
    ("post", CONFIG_EXPORTS_ADMIN_ROUTE),
    ("post", DIAGNOSTICS_ADMIN_ROUTE),
    ("post", CONFIG_VALIDATE_ADMIN_ROUTE),
    ("post", CONFIG_COMPARISONS_ADMIN_ROUTE),
    ("post", CONFIG_PLANS_ADMIN_ROUTE),
    ("get", CONFIG_PLAN_ADMIN_ROUTE),
    ("post", CONFIG_ACKNOWLEDGEMENTS_ADMIN_ROUTE),
    ("post", CONFIG_REVISIONS_ADMIN_ROUTE),
    ("post", CONFIG_ROLLBACK_ADMIN_ROUTE),
    ("get", CONFIG_OPERATION_ADMIN_ROUTE),
];

fn someone(user: &str, role: &str) -> auth::Principal {
    let mut principal = test_principal(&[role]);
    principal.user_id = user.to_owned();
    principal
}

/// A router over the test ledger, and the audit events it emits.
fn ledger_router() -> (
    Router,
    tokio::sync::broadcast::Receiver<audit::AuditEvent>,
    std::path::PathBuf,
) {
    let (router, events, root, _) = served_ledger_router();
    (router, events, root)
}

/// [`ledger_router`], with the ledger it serves from.
#[allow(clippy::type_complexity)]
fn served_ledger_router() -> (
    Router,
    tokio::sync::broadcast::Receiver<audit::AuditEvent>,
    std::path::PathBuf,
    Arc<config::bundle::BundleAuthority>,
) {
    ledger_router_with(|_| {})
}

#[allow(clippy::type_complexity)]
fn ledger_router_with(
    adjust: impl FnOnce(&mut config::Config),
) -> (
    Router,
    tokio::sync::broadcast::Receiver<audit::AuditEvent>,
    std::path::PathBuf,
    Arc<config::bundle::BundleAuthority>,
) {
    let (mut config, root) = ledger_config();
    adjust(&mut config);
    let authority = config.bundle.clone().expect("a ledger");
    // Holds every request's own event, so no configuration event is dropped.
    let (sender, events) = tokio::sync::broadcast::channel(1024);
    let audit_log = audit::AuditLog::new(
        Arc::new(audit::sink::BroadcastSink::new(sender.clone())) as Arc<dyn audit::AuditSink>
    );
    let recorder = PrometheusBuilder::new().build_recorder();
    let router =
        app_with_process_started_at(config, recorder.handle(), audit_log, sender, Instant::now())
            .expect("app should build");
    (router, events, root, authority)
}

/// The next `config.*` event, which the audit writer delivers in its own time.
async fn next_config_event(
    events: &mut tokio::sync::broadcast::Receiver<audit::AuditEvent>,
) -> audit::AuditEvent {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = events.recv().await.expect("an event");
            if event.event_type.starts_with("config.") {
                return event;
            }
        }
    })
    .await
    .expect("a configuration event")
}

struct Call<'a> {
    method: Method,
    route: &'a str,
    id: &'a str,
    principal: Option<auth::Principal>,
    headers: Vec<(&'a str, &'a str)>,
    body: Option<Value>,
}

impl<'a> Call<'a> {
    fn post(route: &'a str, body: Value) -> Self {
        Self {
            method: Method::POST,
            route,
            id: "",
            principal: Some(someone("user-1", OWNER)),
            headers: Vec::new(),
            body: Some(body),
        }
    }

    fn get(route: &'a str, id: &'a str) -> Self {
        Self {
            method: Method::GET,
            body: None,
            ..Self::post(route, Value::Null)
        }
        .id(id)
    }

    fn id(mut self, id: &'a str) -> Self {
        self.id = id;
        self
    }

    fn by(mut self, principal: auth::Principal) -> Self {
        self.principal = Some(principal);
        self
    }

    fn with(mut self, headers: &[(&'a str, &'a str)]) -> Self {
        self.headers.extend_from_slice(headers);
        self
    }

    /// The status, `ETag` and body, once the body validates against the
    /// schema the document names for the route and that status.
    async fn send(self, router: &Router) -> (StatusCode, Option<String>, Value) {
        let (method, route) = (self.method.as_str().to_ascii_lowercase(), self.route);
        let (status, etag, body) = self.answer(router).await;
        let document = admin_openapi_document();
        let operation = &document["paths"][route][&method];
        let schema = response_schema_name(&document, operation, status.as_str());
        let validator = admin_openapi_validator(&document, &schema);
        assert_valid(&validator, &body, &format!("{method} {route} {status}"));
        (status, etag, body)
    }

    /// [`Self::send`] for the policy and tools routes, whose own tests hold
    /// their answers to the document.
    async fn answer(self, router: &Router) -> (StatusCode, Option<String>, Value) {
        let mut request = Request::builder()
            .method(self.method.clone())
            .uri(self.route.replace("{id}", self.id))
            .header(header::AUTHORIZATION, "Bearer test-token");
        if self.body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        for (name, value) in &self.headers {
            request = request.header(*name, *value);
        }
        let body = self.body.map_or_else(Body::empty, |body| {
            Body::from(match body {
                // A text body is sent as it is.
                Value::String(text) => text,
                body => body.to_string(),
            })
        });
        let mut request = request.body(body).expect("request should build");
        if let Some(principal) = self.principal {
            request.extensions_mut().insert(principal);
        }
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("request should complete");
        let status = response.status();
        let etag = response
            .headers()
            .get(header::ETAG)
            .map(|etag| etag.to_str().expect("ASCII").to_owned());
        let body = json_body(response).await;
        (status, etag, body)
    }
}

fn files(policy: &str) -> Value {
    standalone_files(policy)
        .into_iter()
        .map(|(name, bytes)| {
            let text = String::from_utf8(bytes).expect("text");
            (name.as_str().to_owned(), Value::String(text))
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn renamed_policy() -> String {
    policy().replace("bundled-policy", "bundled-policy-2")
}

fn text<'a>(body: &'a Value, name: &str) -> &'a str {
    body[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name}: {body}"))
}

#[tokio::test]
async fn a_planned_bundle_is_staged_once_and_rolled_back() {
    let (router, mut events, root) = ledger_router();
    let candidate = files(&renamed_policy());

    let (status, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"files": candidate}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{plan}");
    assert_eq!(plan["operation"], "apply");
    assert_eq!(plan["changedSections"], json!(["policy"]));
    assert_eq!(plan["riskCodes"], json!([]));
    assert_eq!(
        plan["requiredPermissions"],
        json!([ADMIN_CONFIG_WRITE, ADMIN_POLICY_WRITE_PERMISSION])
    );
    let id = text(&plan, "id");
    let base = text(&plan, "base");
    let etag = text(&plan, "baseEtag");
    let (_, current, _) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
    assert_eq!(current.as_deref(), Some(etag));

    // Its creator reads it; to anyone else it does not exist.
    let (status, _, again) = Call::get(CONFIG_PLAN_ADMIN_ROUTE, id).send(&router).await;
    assert_eq!((status, &again), (StatusCode::OK, &plan));
    let (status, _, body) = Call::get(CONFIG_PLAN_ADMIN_ROUTE, id)
        .by(someone("user-2", OWNER))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "plan.unknown");

    let stage = || {
        Call::post(
            CONFIG_REVISIONS_ADMIN_ROUTE,
            json!({"planId": id, "files": candidate}),
        )
    };
    let key = ("idempotency-key", "stage-1");
    let stale = format!("\"sha256:{}\"", "0".repeat(64));
    let weak = format!("W/{etag}");
    for (headers, by, expected, reason) in [
        (
            vec![key],
            someone("user-1", OWNER),
            StatusCode::PRECONDITION_REQUIRED,
            "apply.if_match_required",
        ),
        (
            vec![("if-match", etag)],
            someone("user-1", OWNER),
            StatusCode::PRECONDITION_REQUIRED,
            "apply.idempotency_key_required",
        ),
        (
            vec![("if-match", stale.as_str()), key],
            someone("user-1", OWNER),
            StatusCode::PRECONDITION_FAILED,
            "apply.precondition_failed",
        ),
        (
            vec![("if-match", weak.as_str()), key],
            someone("user-1", OWNER),
            StatusCode::BAD_REQUEST,
            "invalid_if_match",
        ),
        (
            vec![("if-match", etag), key],
            someone("user-2", OWNER),
            StatusCode::CONFLICT,
            "plan.unknown",
        ),
        // The same caller without the policy section's own permission.
        (
            vec![("if-match", etag), key],
            someone("user-1", STAGER),
            StatusCode::FORBIDDEN,
            "apply.permission_denied",
        ),
    ] {
        let (status, _, body) = stage().by(by).with(&headers).send(&router).await;
        assert_eq!(status, expected, "{reason}: {body}");
        assert_eq!(body["reason"], reason);
    }
    // A different bundle is not what was planned.
    let other = files(&policy().replace("bundled-policy", "bundled-policy-3"));
    let (status, _, body) = Call::post(
        CONFIG_REVISIONS_ADMIN_ROUTE,
        json!({"planId": id, "files": other}),
    )
    .with(&[("if-match", etag), key])
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "plan.stale");

    let (status, staged_etag, staged) =
        stage().with(&[("if-match", etag), key]).send(&router).await;
    assert_eq!(status, StatusCode::CREATED, "{staged}");
    assert_eq!(staged["replayed"], false);
    assert_eq!(staged["desired"], true);
    assert_eq!(staged["active"], false);
    assert_eq!(staged["restartPending"], true);
    let revision = text(&staged["revision"], "revision");
    let (_, current, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
    assert_eq!(current, staged_etag);
    assert_eq!(state["ledger"]["active"], json!(base));
    assert_eq!(state["ledger"]["desired"]["revision"], json!(revision));

    // A lost answer is read back, or asked for again, without a second
    // revision or a second event.
    let (status, replay_etag, replay) =
        stage().with(&[("if-match", etag), key]).send(&router).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["revision"], staged["revision"]);
    assert_eq!(replay_etag, staged_etag);
    let (status, _, found) = Call::get(CONFIG_OPERATION_ADMIN_ROUTE, "stage-1")
        .send(&router)
        .await;
    assert_eq!((status, &found), (StatusCode::OK, &replay));
    let (status, _, body) = Call::get(CONFIG_OPERATION_ADMIN_ROUTE, "stage-2")
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "operation_not_found");
    // The refusals before it emitted nothing.
    let recorded = next_config_event(&mut events).await;
    assert_eq!(recorded.event_type, "config.revision_staged");
    assert_eq!(
        recorded.payload,
        json!({
            "revision": revision,
            "parent": base,
            "plan": id,
            "api_version": "greengateway.dev/v1alpha1",
            "changed_sections": ["policy"],
            "risk_codes": [],
            "restart_pending": true,
        })
    );

    // The key names that change only.
    let (status, _, back) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"rollbackTo": base}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{back}");
    assert_eq!(back["operation"], "rollback");
    assert_eq!(back["rollbackOf"], json!(base));
    let etag = text(&back, "baseEtag");
    let roll_back = || {
        Call::post(
            CONFIG_ROLLBACK_ADMIN_ROUTE,
            json!({"planId": text(&back, "id")}),
        )
        .id(base)
    };
    let (status, _, body) = roll_back()
        .with(&[("if-match", etag), key])
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "apply.idempotency_conflict");
    let (status, _, rolled) = roll_back()
        .with(&[("if-match", etag), ("idempotency-key", "rollback-1")])
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{rolled}");
    // History only grows.
    assert_eq!(rolled["revision"]["sequence"], 3);
    // The replay emitted nothing: this is the next one.
    let recorded = next_config_event(&mut events).await;
    assert_eq!(recorded.event_type, "config.rolled_back");
    assert_eq!(recorded.payload["rollback_of"], json!(base));

    for target in ["rev-00000000000000000000000000000000", "not-an-id"] {
        let (status, _, body) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"rollbackTo": target}))
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["reason"], "plan.rollback_target_unknown");
    }
    drop(router);
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

#[tokio::test]
async fn risks_are_acknowledged_exactly_or_not_online_at_all() {
    let (router, _events, root) = ledger_router();
    let base: Value = serde_json::from_str(&policy()).expect("a policy");
    let mut broader = base.clone();
    broader["roles"]["auditor"] = json!({"permissions": [ADMIN_STATUS_READ_PERMISSION]});
    let mut locked_out = base;
    locked_out["roles"]["owner"]["permissions"] = json!([ADMIN_STATUS_READ_PERMISSION]);
    locked_out["roles"]["stager"]["permissions"] = json!([ADMIN_STATUS_READ_PERMISSION]);

    for (policy, risk, online) in [
        (broader, "risk.policy_broadened", true),
        (locked_out, "risk.admin_access_path_removed", false),
    ] {
        let candidate = files(&policy.to_string());
        let (status, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"files": candidate}))
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{plan}");
        let codes = &plan["riskCodes"];
        assert!(
            codes.as_array().expect("codes").contains(&json!(risk)),
            "{plan}"
        );
        assert_eq!(plan["acknowledgeableOnline"], online, "{plan}");
        let id = text(&plan, "id");
        let acknowledge = |codes: Value| {
            Call::post(
                CONFIG_ACKNOWLEDGEMENTS_ADMIN_ROUTE,
                json!({"riskCodes": codes}),
            )
            .id(id)
        };
        let (status, _, body) = Call::post(
            CONFIG_REVISIONS_ADMIN_ROUTE,
            json!({"planId": id, "files": candidate}),
        )
        .with(&[
            ("if-match", text(&plan, "baseEtag")),
            ("idempotency-key", "risky-1"),
        ])
        .send(&router)
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, _, body) = acknowledge(codes.clone())
            .by(someone("user-2", OWNER))
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["reason"], "plan.unknown");
        let (status, _, body) = acknowledge(codes.clone()).send(&router).await;
        if !online {
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["reason"], "plan.risk_not_acknowledgeable");
            continue;
        }
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(&body["acknowledgement"]["riskCodes"], codes);
        let (status, _, body) = acknowledge(json!(["risk.unknown_impact"]))
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["reason"], "plan.acknowledgement_mismatch");
        let (status, _, body) = Call::post(
            CONFIG_REVISIONS_ADMIN_ROUTE,
            json!({"planId": id, "files": candidate}),
        )
        .with(&[
            ("if-match", text(&plan, "baseEtag")),
            ("idempotency-key", "risky-2"),
        ])
        .send(&router)
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(&body["revision"]["riskCodes"], codes);
    }
    drop(router);
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

#[tokio::test]
async fn an_invalid_bundle_or_body_is_refused_without_an_echo() {
    let (router, _events, root) = ledger_router();
    let (status, _, body) = Call::post(
        CONFIG_VALIDATE_ADMIN_ROUTE,
        json!({"files": files(&policy())}),
    )
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["valid"], true, "{body}");
    assert_eq!(body["diagnostics"], json!([]));

    // The policy no longer matches its pin.
    let mut broken = files(&policy());
    broken["policy.json"] = json!("{\"private-marker\": 1}");
    let (status, _, body) = Call::post(CONFIG_VALIDATE_ADMIN_ROUTE, json!({"files": broken}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["valid"], false);
    assert_eq!(body["bundle"], Value::Null);
    assert_eq!(body["diagnostics"][0]["code"], "bundle.digest_mismatch");
    assert!(!body.to_string().contains("private-marker"));
    let (status, _, refused) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"files": broken}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["reason"], "plan.candidate_invalid");
    assert_eq!(refused["diagnostics"], body["diagnostics"]);

    for body in [
        json!("not JSON private-marker"),
        json!([]),
        json!({}),
        json!({"files": {}, "rollbackTo": "rev-1"}),
        json!({"files": {}, "private-marker": 1}),
        json!({"files": {"../private-marker": ""}}),
        json!("{\"files\": {\"bundle.yaml\": \"a\", \"bundle.yaml\": \"b\"}}"),
    ] {
        let (status, _, answer) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, body.clone())
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert_eq!(answer["reason"], "invalid_body", "{body}");
        assert!(!answer.to_string().contains("private-marker"));
    }
    let mut untyped = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({}));
    untyped.body = None;
    let (status, _, body) = untyped.send(&router).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
    let large = "x".repeat(65 * 1024);
    let (status, _, body) = Call::post(CONFIG_ROLLBACK_ADMIN_ROUTE, json!({"planId": large}))
        .id("rev-00000000000000000000000000000000")
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    drop(router);
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// A bundle is compared with the one a gateway is configured with, in the
/// change's own direction, and nothing is kept.
#[tokio::test]
async fn a_bundle_is_compared_with_the_configured_one() {
    let (ledger, _events, root) = ledger_router();
    let mut mounted = test_config(Vec::new());
    mounted.auth_enabled = false;
    mounted.bundle = config::bundle::BundleAuthority::new(standalone(), None, None);
    let mounted = status_router(mounted, Instant::now());
    let mut opened: Value = serde_json::from_str(&policy()).expect("JSON");
    opened["roles"]["viewer"]["permissions"] =
        json!([ADMIN_STATUS_READ_PERMISSION, ADMIN_POLICY_WRITE_PERMISSION]);
    for (router, mode) in [(&ledger, "ledger"), (&mounted, "bundle")] {
        let (_, _, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(router).await;
        let compare = |policy: String| {
            Call::post(
                CONFIG_COMPARISONS_ADMIN_ROUTE,
                json!({"files": files(&policy)}),
            )
        };
        let (status, _, same) = compare(policy()).send(router).await;
        assert_eq!(status, StatusCode::OK, "{same}");
        assert_eq!(same["sourceMode"], mode);
        assert_eq!(same["base"], state["bundle"]);
        assert_eq!(same["candidate"], state["bundle"]);
        assert_eq!(same["diff"]["changed"], false);
        assert_eq!(
            same["revision"], state["ledger"]["desired"]["revision"],
            "null outside ledger mode"
        );

        let (status, _, body) = compare(opened.to_string()).send(router).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["base"], state["bundle"]);
        assert_ne!(body["candidate"], state["bundle"]);
        assert_eq!(body["diff"]["changed"], true);
        assert_ne!(body["diff"]["riskCodes"], json!([]), "{body}");

        let mut broken = files(&policy());
        broken["policy.json"] = json!("{\"private-marker\": 1}");
        let (status, _, body) =
            Call::post(CONFIG_COMPARISONS_ADMIN_ROUTE, json!({"files": broken}))
                .send(router)
                .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["reason"], "plan.candidate_invalid");
        assert!(!body.to_string().contains("private-marker"));
    }
    drop((ledger, mounted));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// Outside ledger mode a bundle can still be validated, and nothing can be
/// planned or changed.
#[tokio::test]
async fn other_modes_validate_and_change_nothing() {
    let mut bundle = test_config(Vec::new());
    bundle.auth_enabled = false;
    bundle.bundle = config::bundle::BundleAuthority::new(standalone(), None, None);
    let file = TempPolicyFile::new(&policy());
    let mut environment = test_config(Vec::new());
    environment.auth_enabled = false;
    environment.policy_file = Some(file.path.to_string_lossy().into_owned());
    for config in [bundle, environment] {
        let router = status_router(config, Instant::now());
        let (status, _, body) = Call::post(
            CONFIG_VALIDATE_ADMIN_ROUTE,
            json!({"files": files(&policy())}),
        )
        .send(&router)
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["valid"], true, "{body}");
        for route in [
            CONFIG_PLANS_ADMIN_ROUTE,
            CONFIG_ACKNOWLEDGEMENTS_ADMIN_ROUTE,
            CONFIG_REVISIONS_ADMIN_ROUTE,
            CONFIG_ROLLBACK_ADMIN_ROUTE,
        ] {
            let (status, _, body) = Call::post(route, json!({})).id("any").send(&router).await;
            assert_eq!(status, StatusCode::CONFLICT, "{route}");
            assert_eq!(body["reason"], "config_source_read_only", "{route}");
        }
        for route in [CONFIG_PLAN_ADMIN_ROUTE, CONFIG_OPERATION_ADMIN_ROUTE] {
            let (status, _, _) = Call::get(route, "any").send(&router).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{route}");
        }
    }
}

/// Each route refuses a caller without a principal, without the permission and
/// without a policy, before it reads the body.
#[tokio::test]
async fn the_change_routes_need_their_permission() {
    let document = admin_openapi_document();
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    let unconfigured = status_router(config.clone(), Instant::now());
    let file = TempPolicyFile::new(&policy());
    config.policy_file = Some(file.path.to_string_lossy().into_owned());
    // The handler's own check decides, not the route rule before it.
    for path in ["/v1/admin/config", DIAGNOSTICS_ADMIN_ROUTE] {
        config.rbac_exempt_paths.push(path.to_owned());
    }
    let router = status_router(config, Instant::now());
    for (method, route) in ROUTES {
        let permission = match route {
            CONFIG_VALIDATE_ADMIN_ROUTE
            | CONFIG_COMPARISONS_ADMIN_ROUTE
            | CONFIG_PLANS_ADMIN_ROUTE => ADMIN_CONFIG_VALIDATE_PERMISSION,
            CONFIG_PLAN_ADMIN_ROUTE | CONFIG_OPERATION_ADMIN_ROUTE => ADMIN_CONFIG_READ_PERMISSION,
            CONFIG_EXPORTS_ADMIN_ROUTE => ADMIN_CONFIG_EXPORT_PERMISSION,
            DIAGNOSTICS_ADMIN_ROUTE => ADMIN_DIAGNOSTICS_RUN_PERMISSION,
            _ => ADMIN_CONFIG_WRITE,
        };
        assert_eq!(
            document["paths"][route][method]["x-greengateway-permission"],
            permission
        );
        for (router, role, expected) in [
            (&router, None, StatusCode::UNAUTHORIZED),
            (&router, Some("viewer"), StatusCode::FORBIDDEN),
            (&unconfigured, Some(OWNER), StatusCode::NOT_FOUND),
        ] {
            let mut call = if method == "get" {
                Call::get(route, "any")
            } else {
                Call::post(route, json!("not JSON")).id("any")
            };
            call.principal = role.map(|role| test_principal(&[role]));
            let (status, _, _) = call.send(router).await;
            assert_eq!(status, expected, "{method} {route} as {role:?}");
        }
    }
}

/// The policy and tools documents the next start would read from the ledger.
fn recorded(authority: &config::bundle::BundleAuthority) -> (Value, Value) {
    let mut ledger = authority.revisions().expect("a ledger");
    let desired = ledger.state().expect("state").desired.revision;
    let stored = ledger.content(&desired).expect("read").expect("stored");
    let document = |role| {
        let file = stored
            .iter()
            .find(|file| file.role == role)
            .expect("a file");
        serde_json::from_slice(&file.bytes).expect("JSON")
    };
    (
        document(gateway_config::bundle::FileRole::Policy),
        document(gateway_config::bundle::FileRole::Tools),
    )
}

/// The policy and tools admin APIs keep working in ledger mode: each change is
/// the ledger's active revision before it is served, needs only the
/// resource's own permission, and takes effect without a restart.
#[tokio::test]
async fn policy_and_tools_edits_become_active_revisions() {
    let (router, mut events, root, authority) = served_ledger_router();
    let state = || Call::get(CONFIG_ADMIN_ROUTE, "").send(&router);
    let (_, _, before) = state().await;

    // The viewer may not read the configuration until the policy says so.
    let viewer = || Call::get(CONFIG_ADMIN_ROUTE, "").by(someone("user-3", "viewer"));
    assert_eq!(viewer().send(&router).await.0, StatusCode::FORBIDDEN);
    let mut next: Value = serde_json::from_str(&policy()).expect("JSON");
    next["roles"]["viewer"]["permissions"]
        .as_array_mut()
        .expect("permissions")
        .push(json!(ADMIN_CONFIG_READ_PERMISSION));
    // An editor of the policy who may change no other configuration.
    next["roles"]["editor"] = json!({"permissions": [
        ADMIN_STATUS_READ_PERMISSION,
        ADMIN_POLICY_READ_PERMISSION,
        ADMIN_POLICY_WRITE_PERMISSION
    ]});
    let (_, etag, _) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    let etag = etag.expect("an ETag");
    let put = |document: &Value, etag: &str, role: &str| {
        let (document, etag) = (document.clone(), etag.to_owned());
        let (router, by) = (router.clone(), someone("user-1", role));
        async move {
            Call {
                method: Method::PUT,
                ..Call::post(POLICY_ADMIN_ROUTE, document)
            }
            .by(by)
            .with(&[("if-match", &etag)])
            .answer(&router)
            .await
        }
    };
    let (status, first_etag, body) = put(&next, &etag, OWNER).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(viewer().send(&router).await.0, StatusCode::OK);

    let (_, _, after) = state().await;
    let active = after["ledger"]["active"].clone();
    assert_eq!(after["ledger"]["restartPending"], false);
    assert_eq!(after["ledger"]["desired"]["revision"], active);
    assert_eq!(after["ledger"]["desired"]["activation"], "live");
    assert_eq!(after["ledger"]["desired"]["appliedOnline"], true);
    assert_eq!(
        after["ledger"]["desired"]["bundle"]["sourceDigest"],
        after["bundle"]["sourceDigest"]
    );
    assert_ne!(
        after["bundle"]["sourceDigest"],
        before["bundle"]["sourceDigest"]
    );
    let event = next_config_event(&mut events).await;
    assert_eq!(event.event_type, "config.activated");
    assert_eq!(event.payload["revision"], active);
    assert_eq!(event.payload["parent"], before["ledger"]["active"]);
    assert_eq!(event.payload["changed_sections"], json!(["policy"]));
    assert_eq!(event.actor.expect("an actor").user_id, "user-1");

    // Someone who holds only the policy's permission edits it too, and an
    // edit of what is no longer served is refused.
    let (status, _, body) = put(&next, &etag, "editor").await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    next["id"] = json!("edited-again");
    let first_etag = first_etag.expect("an ETag");
    let (status, second_etag, body) = put(&next, &first_etag, "editor").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        next_config_event(&mut events).await.event_type,
        "config.activated"
    );

    // The tools document, through the registry a call would use.
    let preview = Call::post(
        TOOLS_OPENAPI_PREVIEW_ADMIN_ROUTE,
        json!(widget_openapi_spec()),
    );
    let (status, tools_etag, body) = preview.answer(&router).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tools_etag = tools_etag.expect("an ETag");
    let register = |name: &str| {
        Call::post(
            TOOLS_OPENAPI_REGISTER_ADMIN_ROUTE,
            json!({"spec": widget_openapi_spec(), "selected_tool_names": [name]}),
        )
    };
    let (status, _, body) = register("createWidget")
        .with(&[("if-match", &tools_etag)])
        .answer(&router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let event = next_config_event(&mut events).await;
    assert_eq!(event.payload["changed_sections"], json!(["tools"]));
    let (_, _, listed) = Call::get("/v1/admin/tools", "").answer(&router).await;
    assert!(listed.to_string().contains("createWidget"), "{listed}");

    // What is served is what the next start reads.
    let (policy_document, tools_document) = recorded(&authority);
    assert_eq!(policy_document["id"], "edited-again");
    assert_eq!(tools_document["tools"][0]["name"], "createWidget");
    let (_, _, state_now) = state().await;
    assert_eq!(state_now["ledger"]["revisions"], 4);
    let served = authority.served();
    assert_eq!(
        served
            .revision
            .as_ref()
            .map(|revision| json!(revision.as_str())),
        Some(state_now["ledger"]["active"].clone())
    );
    assert_eq!(
        served.tools.as_ref().expect("tools").document,
        tools_document
    );

    // The same policy again records nothing.
    let second_etag = second_etag.expect("an ETag");
    let (status, _, body) = put(&next, &second_etag, OWNER).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, _, unchanged) = state().await;
    assert_eq!(unchanged["ledger"], state_now["ledger"]);

    // The policy's own history and drafts work beside the ledger. A rollback
    // there is one more revision.
    let (status, _, history) = Call::get(POLICY_HISTORY_ADMIN_ROUTE, "")
        .answer(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let versions = history["versions"].as_array().expect("versions");
    let first = versions.last().expect("a version")["version"].to_string();
    let (_, etag, _) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    let rollback = format!("{POLICY_ADMIN_ROUTE}/rollback/{first}");
    let (status, _, body) = Call::post(&rollback, json!({}))
        .with(&[("if-match", &etag.expect("an ETag"))])
        .answer(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(recorded(&authority).0["id"], "bundled-policy");
    let (_, _, rolled_back) = state().await;
    assert_eq!(rolled_back["ledger"]["revisions"], 5);
    let (status, _, body) = Call::get("/v1/admin/policy/drafts", "")
        .answer(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Windows removes no directory with an open file, and both hold the ledger.
    drop((router, authority));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// Plans `subject`, accepts its risks, and sends it with `stageOnly`: the
/// plan, and what the change was answered with.
async fn change(
    router: &Router,
    subject: Value,
    stage_only: bool,
    key: &str,
) -> (Value, StatusCode, Value) {
    let (status, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, subject.clone())
        .send(router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{plan}");
    let id = text(&plan, "id");
    if plan["riskCodes"] != json!([]) {
        let accept = json!({"riskCodes": plan["riskCodes"]});
        let (status, _, body) = Call::post(CONFIG_ACKNOWLEDGEMENTS_ADMIN_ROUTE, accept)
            .id(id)
            .send(router)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let mut body = json!({"planId": id, "stageOnly": stage_only});
    let call = match subject["rollbackTo"].as_str() {
        Some(target) => Call::post(CONFIG_ROLLBACK_ADMIN_ROUTE, body).id(target),
        None => {
            body["files"] = subject["files"].clone();
            Call::post(CONFIG_REVISIONS_ADMIN_ROUTE, body)
        }
    };
    let (status, _, body) = call
        .with(&[
            ("if-match", text(&plan, "baseEtag")),
            ("idempotency-key", key),
        ])
        .send(router)
        .await;
    (plan, status, body)
}

/// A planned change of the policy, or of the tools, is recorded as the active
/// revision and served at once when the request asks for it.
#[tokio::test]
async fn a_planned_change_of_one_document_takes_effect_at_once() {
    let (router, mut events, root, authority) = served_ledger_router();
    let seed = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await.2["ledger"]["active"].clone();
    let subject = json!({"files": files(&renamed_policy())});
    let (plan, status, applied) = change(&router, subject, false, "live-1").await;
    assert_eq!(plan["activation"], "live", "{plan}");
    assert_eq!(status, StatusCode::CREATED, "{applied}");
    assert_eq!(applied["active"], true);
    assert_eq!(applied["restartPending"], false);
    let (_, _, live) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    assert_eq!(live["id"], "bundled-policy-2");
    let event = next_config_event(&mut events).await;
    assert_eq!(event.event_type, "config.activated");
    assert_eq!(event.payload["plan"], plan["id"]);
    assert_eq!(event.payload["parent"], seed);
    assert_eq!(event.payload["revision"], applied["revision"]["revision"]);
    // The policy's own history has it too.
    let (_, _, history) = Call::get(POLICY_HISTORY_ADMIN_ROUTE, "")
        .answer(&router)
        .await;
    assert!(
        history.to_string().contains("configuration_applied"),
        "{history}"
    );

    // The same request again changes nothing.
    let (status, _, replay) = Call::post(
        CONFIG_REVISIONS_ADMIN_ROUTE,
        json!({"planId": plan["id"], "stageOnly": false, "files": files(&renamed_policy())}),
    )
    .with(&[
        ("if-match", text(&plan, "baseEtag")),
        ("idempotency-key", "live-1"),
    ])
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["replayed"], true);

    // A tools change: roll back what an OpenAPI registration added.
    let (_, tools_etag, _) = Call::post(
        TOOLS_OPENAPI_PREVIEW_ADMIN_ROUTE,
        json!(widget_openapi_spec()),
    )
    .answer(&router)
    .await;
    let (status, _, body) = Call::post(
        TOOLS_OPENAPI_REGISTER_ADMIN_ROUTE,
        json!({"spec": widget_openapi_spec(), "selected_tool_names": ["createWidget"]}),
    )
    .with(&[("if-match", &tools_etag.expect("an ETag"))])
    .answer(&router)
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let registered = next_config_event(&mut events).await;
    assert_eq!(registered.payload["changed_sections"], json!(["tools"]));
    let subject = json!({"rollbackTo": applied["revision"]["revision"]});
    let (plan, status, body) = change(&router, subject, false, "live-2").await;
    assert_eq!(plan["changedSections"], json!(["tools"]));
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["active"], true);
    let (_, _, listed) = Call::get("/v1/admin/tools", "").answer(&router).await;
    assert!(!listed.to_string().contains("createWidget"), "{listed}");
    for expected in ["config.activated", "config.rolled_back"] {
        let event = next_config_event(&mut events).await;
        assert_eq!(event.event_type, expected);
        assert_eq!(event.payload["plan"], plan["id"]);
    }

    // What is served is what the next start reads.
    let served = authority.served();
    let revision = served.revision.as_ref().expect("a revision");
    assert_eq!(body["revision"]["revision"], json!(revision.as_str()));
    assert_eq!(
        recorded(&authority).1,
        served.tools.as_ref().expect("tools").document
    );
    drop((served, router, authority));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// A change that cannot take effect at once is refused whole when the request
/// asks for that, and so is one the policy API itself would refuse.
#[tokio::test]
async fn a_planned_change_that_cannot_take_effect_at_once_is_refused() {
    let (router, _events, root, authority) =
        ledger_router_with(|config| config.policy_tests_required = true);
    let seed = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await.2["ledger"].clone();
    let unchanged = || async {
        let (_, _, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
        assert_eq!(state["ledger"], seed);
        let (_, _, served) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
        assert_eq!(served["id"], "bundled-policy");
    };
    // No stored suite passes, so the policy API would refuse this policy.
    let renamed = json!({"files": files(&renamed_policy())});
    let (_, status, body) = change(&router, renamed.clone(), false, "refused-1").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["reason"], "apply.policy_refused");
    assert!(body["checks"]["required_tests"].is_object(), "{body}");
    unchanged().await;

    // Both documents at once wait for a start.
    let mut both = files(&renamed_policy());
    let tools = text(&both, "tools.json").to_owned();
    let mut document: Value = serde_json::from_str(&tools).expect("JSON");
    document["tools"]
        .as_array_mut()
        .expect("tools")
        .push(json!({
            "name": "added", "description": "Added.",
            "input_json_schema": {
                "type": "object",
                "properties": {"note": {"type": "string"}},
                "additionalProperties": false
            },
            "upstream": {
                "method": "POST",
                "path_template": "/v1/added",
                "body": {"mode": "whole_args_json"}
            }
        }));
    let changed = document.to_string();
    both["bundle.yaml"] = json!(text(&both, "bundle.yaml").replace(
        &gateway_config::bundle::sha256_pin(tools.as_bytes()),
        &gateway_config::bundle::sha256_pin(changed.as_bytes()),
    ));
    both["tools.json"] = json!(changed);
    let both = json!({"files": both});
    let (plan, status, body) = change(&router, both, false, "refused-2").await;
    assert_eq!(plan["activation"], "restart", "{plan}");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "apply.restart_required");
    unchanged().await;

    // Nor does a change jump a staged one.
    let (_, status, body) = change(&router, renamed, true, "staged-1").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let again = files(&policy().replace("bundled-policy", "bundled-policy-3"));
    let (_, status, body) = change(&router, json!({"files": again}), false, "refused-3").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "apply.restart_pending");
    drop((router, authority));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// `POLICY_APPROVAL_REQUIRED` holds for a change of the configuration too: a
/// policy change that takes effect at once waits for a second person, one
/// that is only staged is refused, since the next start would serve it with
/// nobody asked, and no online change turns the setting off.
#[tokio::test]
async fn a_planned_policy_change_waits_for_a_second_person() {
    let (router, _events, root, authority) =
        ledger_router_with(|config| config.policy_approval_required = true);
    let seed = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await.2["ledger"].clone();
    let unchanged = || async {
        let (_, _, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
        assert_eq!(state["ledger"], seed);
        let (_, _, served) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
        assert_eq!(served["id"], "bundled-policy");
    };
    let renamed = json!({"files": files(&renamed_policy())});
    let (_, status, body) = change(&router, renamed.clone(), true, "staged-1").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_approval_stage_refused");
    unchanged().await;
    // Nobody in particular asked, so nothing is filed.
    let (_, status, body) = change(&router, renamed.clone(), false, "live-1").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_approval_required");
    assert_eq!(body["approval"], Value::Null);
    unchanged().await;

    let person = |name| {
        let mut principal = someone(name, OWNER);
        principal.issuer = Some("https://idp.example.test".to_owned());
        principal
    };
    let (_, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, renamed.clone())
        .by(person("asker"))
        .send(&router)
        .await;
    let apply = |key: &'static str| {
        let body = json!({
            "planId": plan["id"], "stageOnly": false, "files": files(&renamed_policy())
        });
        Call::post(CONFIG_REVISIONS_ADMIN_ROUTE, body)
            .by(person("asker"))
            .with(&[
                ("if-match", text(&plan, "baseEtag")),
                ("idempotency-key", key),
            ])
            .send(&router)
    };
    let (status, _, body) = apply("live-2").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let id = text(&body["approval"], "approval_id").to_owned();
    unchanged().await;
    let (status, _, body) = Call::post(
        POLICY_APPROVAL_DECISION_ADMIN_ROUTE,
        json!({"decision": "approve"}),
    )
    .id(&id)
    .by(person("approver"))
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = apply("live-3").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["active"], true);
    let (_, _, served) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    assert_eq!(served["id"], "bundled-policy-2");
    drop((router, authority));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// What a running ledger gateway cannot serve is refused with nothing
/// recorded and nothing changed.
#[tokio::test]
async fn an_edit_the_ledger_cannot_activate_is_refused() {
    let (router, _events, root, authority) = served_ledger_router();
    let (_, etag, _) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    let etag = etag.expect("an ETag");
    let put = |document: Value| {
        let etag = etag.clone();
        let router = router.clone();
        async move {
            Call {
                method: Method::PUT,
                ..Call::post(POLICY_ADMIN_ROUTE, document)
            }
            .with(&[("if-match", &etag)])
            .answer(&router)
            .await
        }
    };
    let served: Value = serde_json::from_str(&policy()).expect("JSON");
    // The production profile holds for an edit as it does for a bundle.
    let mut open = served.clone();
    open["default_action"] = json!("allow");
    let (status, _, body) = put(open).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("/default_action"), "{body}");
    let mut egress = served.clone();
    egress["egress"] = json!({"hosts": ["api.example.test"]});
    let (status, _, body) = put(egress).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // While a staged revision waits for a restart, an edit of what is
    // served now would be lost at that restart.
    let (status, _, plan) = Call::post(
        CONFIG_PLANS_ADMIN_ROUTE,
        json!({"files": files(&renamed_policy())}),
    )
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::CREATED, "{plan}");
    let (status, _, staged) = Call::post(
        CONFIG_REVISIONS_ADMIN_ROUTE,
        json!({"planId": plan["id"], "files": files(&renamed_policy())}),
    )
    .with(&[
        ("if-match", text(&plan, "baseEtag")),
        ("idempotency-key", "stage-before-edit"),
    ])
    .send(&router)
    .await;
    assert_eq!(status, StatusCode::CREATED, "{staged}");
    let mut edited = served;
    edited["id"] = json!("edited");
    let (status, _, body) = put(edited).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "apply.restart_pending");
    let (_, tools_etag, _) = Call::post(
        TOOLS_OPENAPI_PREVIEW_ADMIN_ROUTE,
        json!(widget_openapi_spec()),
    )
    .answer(&router)
    .await;
    let (status, _, body) = Call::post(
        TOOLS_OPENAPI_REGISTER_ADMIN_ROUTE,
        json!({"spec": widget_openapi_spec(), "selected_tool_names": ["createWidget"]}),
    )
    .with(&[("if-match", &tools_etag.expect("an ETag"))])
    .answer(&router)
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "apply.restart_pending");
    let (_, _, listed) = Call::get("/v1/admin/tools", "").answer(&router).await;
    assert!(!listed.to_string().contains("createWidget"), "{listed}");

    let (_, unchanged, _) = Call::get(POLICY_ADMIN_ROUTE, "").answer(&router).await;
    assert_eq!(unchanged, Some(etag));
    assert_eq!(recorded(&authority).0["id"], "bundled-policy-2");
    let (_, _, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
    assert_eq!(state["ledger"]["revisions"], 2);

    // Windows removes no directory with an open file, and both hold the ledger.
    drop((router, authority));
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// The files of an export, read as `ggctl` and a gateway read a bundle.
fn read_export(
    body: &Value,
) -> gateway_config::bundle::BundleReport<rbac::Policy, Vec<tools::definitions::ToolDefinition>> {
    let files = body["files"]
        .as_object()
        .expect("files")
        .iter()
        .map(|(name, text)| {
            let name = gateway_config::bundle::FileName::parse(name).expect("a file name");
            (name, text.as_str().expect("text").as_bytes().to_vec())
        })
        .collect();
    gateway_config::bundle::read_bundle_files(
        files,
        gateway_config::bundle::ReadOptions { strict: true },
        &gateway_config::bundle::ProductionValidators,
    )
}

/// A ledger exports its desired revision, which imports back as no change,
/// and says so in the audit log.
#[tokio::test]
async fn a_ledger_exports_its_desired_revision() {
    let (router, mut events, root) = ledger_router();
    let (_, _, state) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
    let (status, _, body) = Call::post(CONFIG_EXPORTS_ADMIN_ROUTE, json!({}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sourceMode"], "ledger");
    assert_eq!(body["revision"], state["ledger"]["desired"]["revision"]);
    assert_eq!(body["unresolved"], json!([]));
    let exported = read_export(&body);
    assert!(exported.bundle.is_some(), "{:?}", exported.diagnostics);

    let recorded = next_config_event(&mut events).await;
    assert_eq!(recorded.event_type, "config.exported");
    let payload = serde_json::to_value(&recorded.payload).expect("JSON");
    assert_eq!(payload["revision"], body["revision"]);
    assert_eq!(payload["files"], 4);
    assert_eq!(payload["template"], false);
    assert!(!payload.to_string().contains("bundled-policy"), "{payload}");

    // The manifest is written out again, so only its own digest differs.
    let (status, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"files": body["files"]}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{plan}");
    let changed: Vec<_> = plan["diff"]["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .map(|change| change["field"].clone())
        .collect();
    assert_eq!(changed, [json!("deployment.sha256")]);
    assert_eq!(plan["riskCodes"], json!([]));
    let (status, _, _) = Call::post(CONFIG_EXPORTS_ADMIN_ROUTE, json!({"path": "/tmp"}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// An environment exports the documents it amounts to, with every value a
/// bundle must not hold left out by name.
#[tokio::test]
async fn an_environment_exports_what_it_amounts_to() {
    const CANARY: &str = "zqcanary";
    let file = TempPolicyFile::new(&policy());
    let settings = [
        ("AUTH_ENABLED", "false".to_owned()),
        ("POLICY_FILE", file.path.to_string_lossy().into_owned()),
        ("MAX_BODY_SIZE", "4096".to_owned()),
        (
            "UPSTREAM_ROUTES",
            json!([{
                "id": "a",
                "path_prefix": "/a",
                "upstream_url": "https://a.example.test",
                "add_request_headers": {"x-key": CANARY},
            }])
            .to_string(),
        ),
    ];
    let config = config::Config::from_env_vars(|name| {
        settings
            .iter()
            .find(|(set, _)| *set == name)
            .map(|(_, value)| value.clone())
            .ok_or(std::env::VarError::NotPresent)
    })
    .expect("the environment compiles");
    let router = status_router(config, Instant::now());
    let (status, _, body) = Call::post(CONFIG_EXPORTS_ADMIN_ROUTE, json!({"template": false}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sourceMode"], "environment");
    assert_eq!(body["revision"], Value::Null);
    assert_eq!(
        body["unresolved"],
        json!([
            {
                "pointer": "/spec/upstream/routes/0/add_request_headers",
                "reason": "legacy_inline_secret",
            },
            {
                "pointer": "/spec/upstream/routes/0/upstream_url",
                "reason": "legacy_inline_secret",
            },
        ])
    );
    let all = body.to_string();
    assert!(!all.contains(CANARY) && !all.contains(file.path.to_str().expect("a path")));
    assert!(body["files"]["deployment.yaml"]
        .as_str()
        .is_some_and(|text| text.contains("max_body_bytes: 4096")));
    assert!(body["files"]["policy.json"]
        .as_str()
        .is_some_and(|text| text.contains("bundled-policy")));
    let report = read_export(&body);
    assert!(report.bundle.is_none());
    assert!(report
        .diagnostics
        .iter()
        .any(|issue| issue.code.as_str() == "reference.unresolved"));
}

/// The documents an export holds need their own read permissions too.
#[tokio::test]
async fn an_export_needs_the_permissions_that_read_its_documents() {
    let mut document: Value = serde_json::from_str(&policy()).expect("JSON");
    document["roles"]["exporter"] = json!({"permissions": [ADMIN_CONFIG_EXPORT_PERMISSION, ADMIN_STATUS_READ_PERMISSION, ADMIN_POLICY_READ_PERMISSION]});
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    let file = TempPolicyFile::new(&document.to_string());
    config.policy_file = Some(file.path.to_string_lossy().into_owned());
    let router = status_router(config, Instant::now());
    let (status, _, _) = Call::post(CONFIG_EXPORTS_ADMIN_ROUTE, json!({}))
        .by(someone("user-4", "exporter"))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A gateway that reaches a signing key server and an MCP server, and cannot
/// reach the rest of what it is configured with.
async fn diagnosed_config(policy: &TempPolicyFile, mcp: &str) -> config::Config {
    let jwks = spawn_test_jwks_server().await;
    let settings = [
        ("POLICY_FILE", policy.path.to_string_lossy().into_owned()),
        (
            "AUTH_PROVIDERS",
            json!([
                {"name": "keys", "type": "jwt", "audience": "greengateway", "issuer": "https://idp.example.test",
                 "jwks_url": format!("http://{jwks}/jwks.json")},
                {"name": "missing", "type": "jwt", "audience": "greengateway", "issuer": "https://other-idp.example.test",
                 "jwks_url": format!("http://{jwks}/zqcanary")},
                {"name": "cookies", "type": "cookie_session", "user_id_claim": "sub",
                 "introspection_url": "http://127.0.0.1:9/zqcanary"},
            ])
            .to_string(),
        ),
        (
            "UPSTREAM_ROUTES",
            json!([{"id": "orders", "path_prefix": "/orders",
                    "upstream_url": "http://127.0.0.1:9"}])
            .to_string(),
        ),
        (
            "MCP_UPSTREAM_SERVERS",
            json!([{"name": "tools", "url": mcp}]).to_string(),
        ),
    ];
    let mut config = config::Config::from_env_vars(|name| {
        settings
            .iter()
            .find(|(set, _)| *set == name)
            .map(|(_, value)| value.clone())
            .ok_or(std::env::VarError::NotPresent)
    })
    .expect("the environment compiles");
    config.auth_enabled = false;
    config.egress_deny_private_ips = false;
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnostics_check_the_configured_targets_and_name_no_address() {
    let mcp = spawn_test_mcp_upstream("remote_echo").await;
    let file = TempPolicyFile::new(&policy());
    let config = diagnosed_config(&file, &mcp.url).await;
    let (sender, mut events) = tokio::sync::broadcast::channel(1024);
    let audit_log = audit::AuditLog::new(
        Arc::new(audit::sink::BroadcastSink::new(sender.clone())) as Arc<dyn audit::AuditSink>
    );
    let recorder = PrometheusBuilder::new().build_recorder();
    let router =
        app_with_process_started_at(config, recorder.handle(), audit_log, sender, Instant::now())
            .expect("app should build");

    // A caller names checks, never a target, and a refused body runs nothing.
    for body in [
        json!({"checks": ["https://attacker.example.test"]}),
        json!({"url": "https://attacker.example.test"}),
    ] {
        let (status, _, _) = Call::post(DIAGNOSTICS_ADMIN_ROUTE, body)
            .send(&router)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _, body) = Call::post(DIAGNOSTICS_ADMIN_ROUTE, json!({}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found: Vec<_> = body["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| {
            ["id", "target", "status", "reason"]
                .map(|member| check[member].as_str().unwrap_or_default().to_owned())
        })
        .collect();
    assert_eq!(
        found,
        [
            ["identity.key_set", "keys", "pass", "passed"],
            ["identity.key_set", "missing", "fail", "unexpected_status"],
            ["identity.introspection", "cookies", "pass", "passed"],
            ["upstream.destination", "orders/primary", "pass", "passed"],
            ["mcp_server.session", "tools", "pass", "passed"],
        ]
    );
    let text = body.to_string();
    assert!(!text.contains("127.0.0.1") && !text.contains("zqcanary"));
    let recorded = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = events.recv().await.expect("an event");
            if event.event_type == "diagnostic.run" {
                return event;
            }
        }
    })
    .await
    .expect("the run is recorded");
    assert_eq!(
        serde_json::to_value(&recorded.payload).expect("JSON"),
        json!({"targets": 5})
    );
    assert!(mcp.calls.lock().expect("calls").is_empty());

    // The next run has to wait.
    let (status, _, body) = Call::post(DIAGNOSTICS_ADMIN_ROUTE, json!({}))
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["reason"], "diagnostics_busy");
}

/// The checks are held to the egress policy the gateway's traffic is.
#[tokio::test(flavor = "multi_thread")]
async fn diagnostics_do_not_get_past_the_egress_policy() {
    let file = TempPolicyFile::new(&policy());
    let mut config = diagnosed_config(&file, "http://127.0.0.1:9/mcp").await;
    config.mcp_upstream_servers.clear();
    config.egress_deny_private_ips = true;
    let router = status_router(config, Instant::now());
    let checks = json!({"checks": ["identity.key_set", "upstream.destination"]});
    let (status, _, body) = Call::post(DIAGNOSTICS_ADMIN_ROUTE, checks)
        .send(&router)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (index, (id, status, reason)) in [
        ("identity.key_set", "fail", "non_global_ip_blocked"),
        ("identity.key_set", "fail", "non_global_ip_blocked"),
        ("upstream.destination", "fail", "non_global_ip_blocked"),
        ("identity.introspection", "skipped", "not_requested"),
        ("mcp_server.session", "skipped", "not_requested"),
    ]
    .into_iter()
    .enumerate()
    {
        let check = &body["checks"][index];
        assert_eq!(check["id"], id, "{body}");
        assert_eq!(check["status"], status, "{body}");
        assert_eq!(check["reason"], reason, "{body}");
    }
}

// --- metrics --------------------------------------------------------------------------

#[test]
fn recorded_changes_are_counted_by_operation_and_result_and_nothing_else() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (plan, root) = ::metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let (router, _events, root) = ledger_router();
            let candidate = files(&renamed_policy());
            let (_, _, plan) = Call::post(CONFIG_PLANS_ADMIN_ROUTE, json!({"files": candidate}))
                .send(&router)
                .await;
            let stage = || {
                Call::post(
                    CONFIG_REVISIONS_ADMIN_ROUTE,
                    json!({"planId": plan["id"], "files": candidate}),
                )
            };
            // Without If-Match and Idempotency-Key it is refused.
            let (status, _, _) = stage().send(&router).await;
            assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
            let (status, _, body) = stage()
                .with(&[("if-match", text(&plan, "baseEtag"))])
                .with(&[("idempotency-key", "counted-1")])
                .send(&router)
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            publish_ledger(Some((true, 2)));
            (plan, root)
        })
    });
    let lines = handle.render();
    for line in [
        r#"greengateway_config_changes_total{operation="apply",result="refused"} 1"#,
        r#"greengateway_config_changes_total{operation="apply",result="recorded"} 1"#,
        "greengateway_config_restart_pending 1",
        "greengateway_config_ledger_healthy 1",
        "greengateway_config_ledger_revisions 2",
    ] {
        assert!(lines.contains(line), "{line} is missing from:\n{lines}");
    }
    assert!(!lines.contains(text(&plan, "id")));
    assert!(!lines.contains("counted-1"));
    // A ledger that stops answering keeps the last known restart state.
    ::metrics::with_local_recorder(&recorder, || publish_ledger(None));
    let lines = handle.render();
    assert!(lines.contains("greengateway_config_ledger_healthy 0"));
    assert!(lines.contains("greengateway_config_restart_pending 1"));
    std::fs::remove_dir_all(root).expect("the directory is removed");
}

/// What a gateway leaves running does not hold its ledger open. Windows
/// refuses to delete or replace a file that is, and no other platform says so.
#[tokio::test]
async fn a_dropped_gateway_closes_its_ledger() {
    let (router, _events, root, authority) = served_ledger_router();
    let (status, _, body) = Call::get(CONFIG_ADMIN_ROUTE, "").send(&router).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ledger = Arc::downgrade(&authority);
    drop((router, authority));
    assert_eq!(ledger.strong_count(), 0, "the ledger is still held");
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}

/// A browser sends its session cookie with any request another site makes it
/// send, so every configuration `POST` made with one needs the CSRF pair too.
#[tokio::test]
async fn a_cookie_session_needs_the_csrf_pair_on_every_post() {
    const REFUSAL: &str = "csrf token missing or invalid";
    // More writes than one client may make at once.
    let (router, _events, root, _) = ledger_router_with(|config| {
        config.rate_limit_write_burst = 1000;
        config.rate_limit_write_rps = 1000.0;
    });
    let post = |route: &'static str, headers: &'static [(&str, &str)]| {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(route.replace("{id}", "rev-00000000000000000000000000000000"))
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::from("{}")).expect("a request");
        request.extensions_mut().insert(someone("user-1", OWNER));
        let answer = router.clone().oneshot(request);
        async move {
            let response = answer.await.expect("an answer");
            (response.status(), json_body(response).await)
        }
    };
    for (_, route) in ROUTES.iter().filter(|(method, _)| *method == "post") {
        for headers in [
            &[("cookie", "session=browser")][..],
            &[("cookie", "session=browser; csrf_token=pair")],
            &[
                ("cookie", "session=browser; csrf_token=pair"),
                ("x-csrf-token", "other"),
            ],
        ] {
            let (status, body) = post(route, headers).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{route}: {body}");
            assert_eq!(body["error"], REFUSAL, "{route}");
        }
        let (_, body) = post(
            route,
            &[
                ("cookie", "session=browser; csrf_token=pair"),
                ("x-csrf-token", "pair"),
            ],
        )
        .await;
        assert_ne!(body["error"], REFUSAL, "{route}");
    }
    drop(router);
    std::fs::remove_dir_all(root).expect("the directory should be removed");
}
