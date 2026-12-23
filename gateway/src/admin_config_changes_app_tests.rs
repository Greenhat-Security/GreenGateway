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

const ROUTES: [(&str, &str); 7] = [
    ("post", CONFIG_VALIDATE_ADMIN_ROUTE),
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
    let (config, root) = ledger_config();
    // Holds every request's own event, so no configuration event is dropped.
    let (sender, events) = tokio::sync::broadcast::channel(1024);
    let audit_log = audit::AuditLog::new(
        Arc::new(audit::sink::BroadcastSink::new(sender.clone())) as Arc<dyn audit::AuditSink>
    );
    let recorder = PrometheusBuilder::new().build_recorder();
    let router =
        app_with_process_started_at(config, recorder.handle(), audit_log, sender, Instant::now())
            .expect("app should build");
    (router, events, root)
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
        let document = admin_openapi_document();
        let method = self.method.as_str().to_ascii_lowercase();
        let operation = &document["paths"][self.route][&method];
        let schema = response_schema_name(&document, operation, status.as_str());
        let validator = admin_openapi_validator(&document, &schema);
        assert_valid(
            &validator,
            &body,
            &format!("{method} {} {status}", self.route),
        );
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

/// Outside ledger mode a bundle can still be validated, and nothing can be
/// planned or changed.
#[tokio::test]
async fn other_modes_validate_and_change_nothing() {
    let mut bundle = test_config(Vec::new());
    bundle.auth_enabled = false;
    bundle.bundle = config::bundle::BundleAuthority::new(standalone(), None);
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
    config.rbac_exempt_paths.push("/v1/admin/config".to_owned());
    let router = status_router(config, Instant::now());
    for (method, route) in ROUTES {
        let permission = match route {
            CONFIG_VALIDATE_ADMIN_ROUTE | CONFIG_PLANS_ADMIN_ROUTE => {
                ADMIN_CONFIG_VALIDATE_PERMISSION
            }
            CONFIG_PLAN_ADMIN_ROUTE | CONFIG_OPERATION_ADMIN_ROUTE => ADMIN_CONFIG_READ_PERMISSION,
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
