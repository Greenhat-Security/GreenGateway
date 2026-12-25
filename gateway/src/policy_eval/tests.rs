use std::{sync::Arc, time::Duration};

use axum::{body::Body, middleware::from_fn_with_state, routing::any, Router};
use http::{header, HeaderMap, HeaderValue, Request, StatusCode, Uri};
use proptest::prelude::*;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::*;
use crate::{
    audit::{sink::tests::CaptureSink, AuditLog, AuditSink},
    auth::principal::{
        check_principal_shape, MAX_PRINCIPAL_ROLES, MAX_PRINCIPAL_ROLE_BYTES,
        MAX_PRINCIPAL_SUBJECT_BYTES,
    },
    config::DEFAULT_MAX_REQUEST_PATH_BYTES,
    middleware::{
        decision::{PolicyDecision, PolicyDecisionOutcome},
        rbac::{rbac_middleware, RbacState},
        validate::{request_shape_problem, RequestShapeProblem},
    },
    upstream_route::{
        request_host_without_port, ProxyRouteClassificationCompleted, ProxyRouteObservationContext,
    },
};

fn compile(value: Value) -> CompiledPolicy {
    CompiledPolicy::compile(
        &serde_json::to_vec(&value).unwrap(),
        PolicyAuthority::Standalone,
    )
    .unwrap()
}

fn basic_policy() -> Value {
    json!({"schema_version":"0.1.0", "default_action":"deny"})
}

fn principal(roles: &[&str]) -> Principal {
    Principal {
        user_id: "synthetic-user".to_owned(),
        issuer: Some("https://idp.example.test".to_owned()),
        roles: roles.iter().map(|role| (*role).to_owned()).collect(),
        auth_method: AuthMethod::Bearer,
        email: None,
        org_id: None,
        session_id: "synthetic-session".to_owned(),
        scopes: None,
        verified_claims: Vec::new(),
    }
}

fn context(compiled: &CompiledPolicy) -> PolicyEvaluationContext {
    PolicyEvaluationContext {
        version: CONTEXT_VERSION,
        snapshot: compiled.snapshot(),
        method: Some(Method::GET),
        path: Some("/data/item".to_owned()),
        principal: PrincipalFact::Anonymous,
        target: HttpTarget::Contextless,
        request_host: HostFact::Absent,
        dispatch: None,
    }
}

#[tokio::test]
async fn http_lane_matches_current_middleware_decisions_reasons_order_and_shadow_events() {
    http_lane_matches_current_middleware_decisions_reasons_order_and_shadow_events_matrix(true)
        .await;
    http_lane_matches_current_middleware_decisions_reasons_order_and_shadow_events_matrix(false)
        .await;
}

async fn http_lane_matches_current_middleware_decisions_reasons_order_and_shadow_events_matrix(
    legacy: bool,
) {
    // Exercise the actual authoritative middleware, never a second hand-written
    // expected evaluator. No listener is bound and the terminal handler is local.
    for global in ["enforce", "shadow"] {
        for default in ["allow", "deny"] {
            for route_override in [None, Some("enforce"), Some("shadow")] {
                for direct in [None, Some("allow"), Some("deny"), Some("shadow")] {
                    // The frozen middleware keeps the semantics it was frozen
                    // with, under which a first-matching shadow rule decided
                    // the request and let it through. The kernel no longer
                    // does (`HTTP_SEMANTICS_VERSION` v2), so the two are
                    // compared wherever no shadow rule is involved, and the
                    // live middleware is compared everywhere.
                    if legacy && direct == Some("shadow") {
                        continue;
                    }
                    let mut first_route =
                        json!({"methods":[" get "],"path_prefix":"/data","permission":"read"});
                    if let Some(mode) = route_override {
                        first_route["enforcement_mode"] = json!(mode);
                    }
                    let mut value = json!({
                        "schema_version":"0.1.0", "default_action":default,"enforcement_mode":global,
                        "roles":{
                            "reader":{"permissions":["read"],"issuers":["https://idp.example.test/"],"auth_methods":["bearer_token"]},
                            "admin":{"permissions":["*"]}
                        },
                        "routes":[first_route,{"path_prefix":"/data/item","permission":"never"}],
                        "rules":[
                            {"id":"disabled","enabled":false,"path":"/**","action":"deny"},
                            {"tool_name":"sample","action":"deny"}
                        ]
                    });
                    if let Some(action) = direct {
                        value["rules"].as_array_mut().unwrap().extend([
                            json!({"path":"/direct/{id}","methods":["GET"],"action":action}),
                            json!({"id":"later-deny","path":"/direct/**","action":"deny"}),
                        ]);
                    }
                    let policy = Policy::validate_json_value(value).unwrap();
                    let capture = CaptureSink::new();
                    let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
                    let state = RbacState::new(policy.clone(), Vec::new(), false, audit.clone());
                    // Compare the kernel instance this state installed, not a
                    // separately compiled copy of the same policy: a copy could
                    // agree with the middleware while the installed one diverged,
                    // and the comparison would not notice.
                    let installed = state.installed_compiled_policy();
                    let compiled = installed.compiled();
                    let router = parity_router(state, legacy);
                    let mut expected_events = Vec::new();
                    for path in [
                        "/data/item",
                        "/database",
                        "/data/",
                        "/direct/42",
                        "/direct/42/child",
                        "/elsewhere",
                    ] {
                        for method in [Method::GET, Method::POST] {
                            let mut inactive = principal(&["reader"]);
                            inactive.auth_method = AuthMethod::Cookie;
                            for identity in [
                                None,
                                Some(principal(&["reader"])),
                                Some(principal(&["admin"])),
                                Some(inactive),
                            ] {
                                let mut input = context(compiled);
                                input.method = Some(method.clone());
                                input.path = Some(path.to_owned());
                                input.principal = identity.as_ref().map_or(
                                    PrincipalFact::Anonymous,
                                    |identity| {
                                        PrincipalFact::Authenticated(
                                            PrincipalIdentity::from_principal(identity),
                                        )
                                    },
                                );
                                let result = compiled.evaluate(&input).unwrap();
                                let mut request = Request::builder()
                                    .method(method.clone())
                                    .uri(path)
                                    .body(Body::empty())
                                    .unwrap();
                                request
                                    .extensions_mut()
                                    .insert(ProxyRouteClassificationCompleted);
                                if let Some(identity) = identity {
                                    request.extensions_mut().insert(identity);
                                }
                                let response = router.clone().oneshot(request).await.unwrap();
                                let live = response.extensions().get::<PolicyDecision>().unwrap();
                                let (outcome, status, event) = match result.effect {
                                    PolicyEffect::Allow => (
                                        PolicyDecisionOutcome::Allowed,
                                        StatusCode::OK,
                                        "authz.allowed",
                                    ),
                                    PolicyEffect::Observe => (
                                        PolicyDecisionOutcome::WouldDeny,
                                        StatusCode::OK,
                                        "authz.would_deny",
                                    ),
                                    PolicyEffect::Block => (
                                        PolicyDecisionOutcome::Denied,
                                        StatusCode::FORBIDDEN,
                                        "authz.denied",
                                    ),
                                };
                                assert_eq!(live.outcome, outcome, "{global}/{default}/{route_override:?}/{direct:?} {method} {path}");
                                assert_eq!(response.status(), status);
                                assert_eq!(live.reason, result.reason.as_str());
                                assert_eq!(
                                    result.logical,
                                    if outcome == PolicyDecisionOutcome::Allowed {
                                        LogicalDecision::Allow
                                    } else {
                                        LogicalDecision::Deny
                                    }
                                );
                                match result.matched {
                                    Some(RuleReference::Direct(index)) => {
                                        assert_eq!(
                                            live.matched_rule_id,
                                            Some(
                                                policy.rules[index]
                                                    .id
                                                    .clone()
                                                    .unwrap_or_else(|| index.to_string())
                                            )
                                        );
                                        assert_eq!(live.permission, None);
                                    }
                                    Some(RuleReference::Route(index)) => {
                                        assert_eq!(
                                            live.permission.as_deref(),
                                            Some(policy.routes[index].permission.as_str())
                                        );
                                        assert_eq!(
                                            live.path_prefix.as_deref(),
                                            Some(policy.routes[index].path_prefix.as_str())
                                        );
                                        assert_eq!(live.matched_rule_id, None);
                                    }
                                    None => {
                                        assert_eq!(live.matched_rule_id, None);
                                        assert_eq!(live.permission, None);
                                    }
                                }
                                assert!(result.complete);
                                // A shadow rule that did not decide is
                                // recorded before the verdict.
                                if result.observation.is_some() {
                                    expected_events.push("authz.would_deny");
                                }
                                expected_events.push(event);
                            }
                        }
                    }
                    audit.close_and_drain(Duration::from_secs(5)).await.unwrap();
                    let events = capture.events();
                    assert_eq!(events.len(), expected_events.len());
                    for (event, expected) in events.iter().zip(expected_events) {
                        assert_eq!(event.event_type, expected);
                    }
                }
            }
        }
    }
}

#[test]
fn missing_facts_are_indeterminate_and_never_reusable_or_permitted() {
    let compiled = compile(json!({"schema_version":"0.1.0","default_action":"allow"}));
    let baseline = context(&compiled);
    let mut cases = Vec::new();
    let mut input = baseline.clone();
    input.method = None;
    cases.push((input, Limitation::MissingMethod));
    let mut input = baseline.clone();
    input.path = None;
    cases.push((input, Limitation::MissingPath));
    let mut input = baseline.clone();
    input.principal = PrincipalFact::Missing;
    cases.push((input, Limitation::MissingPrincipalFact));
    let mut input = baseline.clone();
    input.target = HttpTarget::Missing;
    cases.push((input, Limitation::MissingDispatchFact));
    // A classified dispatch is supported now, but only with its facts supplied.
    let mut input = baseline.clone();
    input.target = HttpTarget::ProxyDispatch;
    cases.push((input, Limitation::MissingDispatchFact));
    for (input, limitation) in cases {
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.logical, LogicalDecision::Indeterminate);
        assert_eq!(result.effect, PolicyEffect::Block);
        assert_eq!(result.limitation, Some(limitation));
        assert!(!result.complete);
        assert!(!result.reusable_for(&input));
    }
    assert_eq!(
        compiled.evaluate(&baseline).unwrap().logical,
        LogicalDecision::Allow
    );
}

#[test]
fn an_uncaptured_host_is_unanswerable_only_when_a_route_could_turn_on_it() {
    // A host-qualified route makes the request host decisive, so not having it
    // is a question this kernel cannot answer -- even under `default_action:
    // allow`, where guessing would be the permissive direction.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "routes":[{"hosts":["api.example.test"],"path_prefix":"/","permission":"read"}]
    }));
    let mut input = context(&compiled);
    input.request_host = HostFact::Missing;
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.limitation, Some(Limitation::MissingHostFact));
    assert_eq!(result.logical, LogicalDecision::Indeterminate);
    assert_eq!(result.effect, PolicyEffect::Block);
    assert!(!result.complete);

    // The same absent fact against a policy no route binds on is not a
    // limitation at all: it cannot change the answer, so it is not demanded.
    let unbound = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "routes":[{"path_prefix":"/","permission":"read"}]
    }));
    let mut input = context(&unbound);
    input.request_host = HostFact::Missing;
    let result = unbound.evaluate(&input).unwrap();
    assert_eq!(result.limitation, None);
    assert!(result.complete);
}

#[test]
fn a_classified_dispatch_without_its_facts_is_indeterminate() {
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "rules":[{"path":"/**","dispatch":{"kind":"contextless"},"action":"allow"}]
    }));
    let mut input = context(&compiled);
    input.target = HttpTarget::ProxyDispatch;
    input.dispatch = None;
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.limitation, Some(Limitation::MissingDispatchFact));
    assert_eq!(result.effect, PolicyEffect::Block);

    // Routing that was never classified stays unanswerable: a dispatch-scoped
    // rule would silently not apply, which is not the same as not matching.
    let mut input = context(&compiled);
    input.target = HttpTarget::Missing;
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.limitation, Some(Limitation::MissingDispatchFact));

    // An MCP alias is answered now: it names its canonical identity in the
    // target, so both identities are present and nothing has to be guessed.
    let mut input = context(&compiled);
    input.target = HttpTarget::McpAlias {
        canonical_path: "/mcp".to_owned(),
    };
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.limitation, None);
    assert!(result.complete);
}

#[test]
fn malformed_and_oversized_contexts_reject_before_missing_fact_results() {
    let compiled = compile(basic_policy());
    for path in [
        "",
        "relative",
        "https://example.test/data",
        "/data?query",
        "/data#fragment",
        "/data\n",
        // Any escape but the canonical spelling of ADR-0012.
        "/data%2Fitem",
        "/data%2e%2e/item",
        "/data%c3%a9",
        "/data%40item",
        "/data%",
        "/data//item",
        "/data/../item",
    ] {
        let mut input = context(&compiled);
        input.path = Some(path.to_owned());
        input.principal = PrincipalFact::Missing;
        assert_eq!(
            compiled.evaluate(&input),
            Err(EvaluationError::MalformedPath)
        );
    }
    // The canonical spelling an opted-in route produces is a path like any
    // other: it is evaluated, not refused as malformed.
    for path in ["/data%20item", "/data/caf%C3%A9"] {
        let mut input = context(&compiled);
        input.path = Some(path.to_owned());
        assert!(compiled.evaluate(&input).is_ok(), "{path}");
    }
    let mut input = context(&compiled);
    input.path = Some(format!("/{}", "a".repeat(8192)));
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );
    let mut input = context(&compiled);
    input.version += 1;
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::UnsupportedContextVersion)
    );
    let mut input = context(&compiled);
    let mut identity = principal(&["reader"]);
    identity.user_id.clear();
    input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::InvalidPrincipal)
    );
}

#[test]
fn results_bind_exact_source_context_semantics_and_available_revision() {
    let source = serde_json::to_vec(&basic_policy()).unwrap();
    let compiled = CompiledPolicy::compile(&source, PolicyAuthority::Standalone).unwrap();
    let input = context(&compiled);
    let result = compiled.evaluate(&input).unwrap();
    assert!(result.reusable_for(&input));
    let mut formatted_source = source.clone();
    formatted_source.push(b'\n');
    let reformatted =
        CompiledPolicy::compile(&formatted_source, PolicyAuthority::Standalone).unwrap();
    assert_ne!(compiled.snapshot(), reformatted.snapshot());
    assert_eq!(
        reformatted.evaluate(&input),
        Err(EvaluationError::SnapshotMismatch)
    );
    assert!(!result.reusable_for(&context(&reformatted)));
    for revision in [0, 1, 2] {
        let revised = CompiledPolicy::compile(
            &source,
            PolicyAuthority::PostgreSql {
                security_revision: revision,
            },
        )
        .unwrap();
        assert!(!result.reusable_for(&context(&revised)));
        assert_eq!(
            revised.evaluate(&input),
            Err(EvaluationError::SnapshotMismatch)
        );
    }
    let mut changed = input.clone();
    changed.method = Some(Method::POST);
    assert!(!result.reusable_for(&changed));
    let mut changed = input.clone();
    changed.path = Some("/elsewhere".to_owned());
    assert!(!result.reusable_for(&changed));
    let mut changed = input.clone();
    changed.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    assert!(!result.reusable_for(&changed));
    let mut changed = input.clone();
    changed.snapshot.semantics_version = "future";
    assert_eq!(
        compiled.evaluate(&changed),
        Err(EvaluationError::SnapshotMismatch)
    );
    assert!(!result.reusable_for(&changed));
    assert_eq!(
        CompiledPolicy::compile(
            &source,
            PolicyAuthority::PostgreSql {
                security_revision: -1
            }
        )
        .unwrap_err(),
        CompileError::InvalidRevision
    );
}

#[test]
fn pure_evaluation_is_thread_safe_deterministic_bounded_and_redacted_without_a_runtime() {
    let canary = "synthetic-private-value";
    let compiled = compile(json!({
        "schema_version":"0.1.0", "id":canary,
        "rules":[{"id":canary,"path":"/**","action":"shadow"}]
    }));
    let mut identity = principal(&[canary]);
    identity.user_id = canary.to_owned();
    identity.session_id = canary.to_owned();
    identity.email = Some(canary.to_owned());
    identity.org_id = Some(canary.to_owned());
    let projected = PrincipalIdentity::from_principal(&identity);
    assert!(projected.0.session_id.is_empty());
    assert!(projected.0.email.is_none());
    assert!(projected.0.org_id.is_none());
    let mut input = context(&compiled);
    input.path = Some(format!("/{canary}"));
    input.principal = PrincipalFact::Authenticated(projected);
    let expected = compiled.evaluate(&input).unwrap();
    let bytes = expected.canonical_trace_bytes().unwrap();
    assert!(bytes.len() <= MAX_TRACE_BYTES);
    assert!(!String::from_utf8(bytes.clone()).unwrap().contains(canary));
    assert!(!format!("{compiled:?} {input:?} {expected:?}").contains(canary));
    let trace: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(trace["domain"], HTTP_DOMAIN);
    for stage in [
        "authentication",
        "csrf",
        "mutable_capacity",
        "dns",
        "transport",
        "live_revision_freshness",
    ] {
        assert!(trace["not_evaluated"]
            .as_array()
            .unwrap()
            .contains(&json!(stage)));
    }
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..20 {
                    let actual = compiled.evaluate(&input).unwrap();
                    assert_eq!(actual, expected);
                    assert_eq!(actual.canonical_trace_bytes().unwrap(), bytes);
                }
            });
        }
    });
    identity.session_id = "different-unused-session".to_owned();
    input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
    assert!(expected.reusable_for(&input));
}

#[test]
fn strict_offline_compiler_rejects_ambiguous_or_future_sources_with_safe_errors() {
    for source in [
        r#"{"schema_version":"0.1.0","default_action":"allow","default_action":"deny"}"#,
        r#"{"schema_version":"0.1.0","roles":{"reader":{"permissions":[],"permissions":["*"]}}}"#,
        r#"{"schema_version":"0.1.0"} {}"#,
    ] {
        assert_eq!(
            CompiledPolicy::compile(source.as_bytes(), PolicyAuthority::Standalone).unwrap_err(),
            CompileError::InvalidJson
        );
    }
    for version in ["0.1.1", "0.99.0", "1.0.0"] {
        let source = serde_json::to_vec(&json!({"schema_version":version})).unwrap();
        assert_eq!(
            CompiledPolicy::compile(&source, PolicyAuthority::Standalone).unwrap_err(),
            CompileError::UnsupportedSchema
        );
    }
    for extra in [
        json!({"future":"synthetic-private-value"}),
        json!({"rules":[{"path":"/**","action":"allow","future":"synthetic-private-value"}]}),
    ] {
        let mut value = basic_policy();
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let error = CompiledPolicy::compile(
            &serde_json::to_vec(&value).unwrap(),
            PolicyAuthority::Standalone,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CompileError::UnknownField | CompileError::InvalidPolicy
        ));
        assert!(!format!("{error:?}").contains("synthetic-private-value"));
    }
    assert_eq!(
        CompiledPolicy::compile(&vec![b' '; 1_048_577], PolicyAuthority::Standalone).unwrap_err(),
        CompileError::InputTooLarge
    );
}

#[test]
fn offline_compiler_preserves_fractional_and_exponent_numeric_fields() {
    for rate in ["0.5", "1.0", "1e1"] {
        let source = format!(
            r#"{{"schema_version":"0.1.0","rate_limits":[{{"requests_per_second":{rate},"burst":2}}]}}"#
        );
        let compiled =
            CompiledPolicy::compile(source.as_bytes(), PolicyAuthority::Standalone).unwrap();
        let legacy =
            Policy::validate_json_value(serde_json::from_slice(source.as_bytes()).unwrap())
                .unwrap();
        assert_eq!(compiled.engine.policy(), &legacy);
        assert_eq!(
            compiled.evaluate(&context(&compiled)).unwrap().reason,
            Reason::DefaultDeny
        );
    }
    let object_number = br#"{"schema_version":"0.1.0","rate_limits":[{"requests_per_second":{"$serde_json::private::Number":"0.5"},"burst":2}]}"#;
    assert_eq!(
        CompiledPolicy::compile(object_number, PolicyAuthority::Standalone).unwrap_err(),
        CompileError::InvalidPolicy
    );
}

#[test]
fn direct_principal_constraints_use_existing_identity_and_method_semantics() {
    let compiled = compile(json!({"schema_version":"0.1.0", "rules":[{
        "path":"/**", "action":"allow", "principal":{
            "roles":["reader"], "issuers":["https://idp.example.test///"],
            "principal_ids":["synthetic-user"], "auth_methods":["bearer_token"]
        }
    }]}));
    let mut input = context(&compiled);
    let identity = principal(&["reader"]);
    input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
    assert_eq!(
        compiled.evaluate(&input).unwrap().logical,
        LogicalDecision::Allow
    );
    for altered in 0..4 {
        let mut denied = identity.clone();
        match altered {
            0 => denied.roles.clear(),
            1 => denied.issuer = None,
            2 => denied.user_id = "another-user".to_owned(),
            _ => denied.auth_method = AuthMethod::Cookie,
        }
        input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&denied));
        assert_eq!(
            compiled.evaluate(&input).unwrap().reason,
            Reason::DefaultDeny
        );
    }
}

#[tokio::test]
async fn routing_lane_matches_current_middleware_for_host_bound_and_dispatch_scoped_requests() {
    routing_lane_matches_current_middleware_for_host_bound_and_dispatch_scoped_requests_matrix(
        true,
    )
    .await;
    routing_lane_matches_current_middleware_for_host_bound_and_dispatch_scoped_requests_matrix(
        false,
    )
    .await;
}

async fn routing_lane_matches_current_middleware_for_host_bound_and_dispatch_scoped_requests_matrix(
    legacy: bool,
) {
    // Same discipline as the contextless lane: the authoritative middleware is
    // the oracle. A second hand-written evaluator would only prove the kernel
    // agrees with a copy of itself, and the asymmetry under test -- a direct
    // allow losing its authority once an upstream is selected -- is exactly the
    // kind of rule a copy quietly gets wrong.
    const UPSTREAM: &str = "https://upstream.internal.test";
    for default in ["allow", "deny"] {
        for direct in [None, Some("allow"), Some("deny"), Some("shadow")] {
            // The frozen middleware lets a first-matching shadow rule decide;
            // the kernel no longer does. See the contextless matrix.
            if legacy && direct == Some("shadow") {
                continue;
            }
            let mut value = json!({
                "schema_version":"0.1.0","default_action":default,
                "roles":{"reader":{"permissions":["read"]}},
                "routes":[
                    {"hosts":["api.example.test"],"path_prefix":"/data","permission":"read"},
                    {"path_prefix":"/data","permission":"read"}
                ],
                "rules":[
                    {"id":"scoped","path":"/scoped/**","dispatch":{"kind":"route","route_id":"route-1"},"action":"deny"}
                ]
            });
            if let Some(action) = direct {
                value["rules"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"id":"broad","path":"/data/**","action":action}));
            }
            let policy = Policy::validate_json_value(value).unwrap();
            let capture = CaptureSink::new();
            let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
            let state = RbacState::new(policy.clone(), Vec::new(), false, audit.clone());
            let installed = state.installed_compiled_policy();
            let compiled = installed.compiled();
            let router = parity_router(state, legacy);

            let mut expected_events = Vec::new();
            for route_host in [None, Some("api.example.test"), Some("other.example.test")] {
                for request_host in ["api.example.test", "API.EXAMPLE.TEST", "other.example.test"] {
                    for path in ["/data/item", "/scoped/item"] {
                        for identity in [None, Some(principal(&["reader"]))] {
                            let observation = ProxyRouteObservationContext::new_with_route_id(
                                "route-1".to_owned(),
                                route_host.map(str::to_owned),
                                Some("/".to_owned()),
                                UPSTREAM.to_owned(),
                            );
                            // Production derives the authorization context from
                            // the observation context, so a bound route host is
                            // what makes a virtual upstream selected.
                            let authorization = observation.authorization_context();

                            let mut input = context(compiled);
                            input.path = Some(path.to_owned());
                            input.target = HttpTarget::ProxyDispatch;
                            input.request_host = HostFact::Present(request_host.to_owned());
                            input.dispatch = Some(DispatchFacts {
                                route_id: Some("route-1".to_owned()),
                                route_host: route_host.map(str::to_owned),
                                route_path_prefix: Some("/".to_owned()),
                                upstream_origin: UPSTREAM.to_owned(),
                            });
                            input.principal =
                                identity
                                    .as_ref()
                                    .map_or(PrincipalFact::Anonymous, |identity| {
                                        PrincipalFact::Authenticated(
                                            PrincipalIdentity::from_principal(identity),
                                        )
                                    });
                            let result = compiled.evaluate(&input).unwrap();

                            let mut request = Request::builder()
                                .method(Method::GET)
                                .uri(path)
                                .header("host", request_host)
                                .body(Body::empty())
                                .unwrap();
                            request
                                .extensions_mut()
                                .insert(ProxyRouteClassificationCompleted);
                            request.extensions_mut().insert(observation);
                            if let Some(authorization) = authorization {
                                request.extensions_mut().insert(authorization);
                            }
                            if let Some(identity) = identity {
                                request.extensions_mut().insert(identity);
                            }
                            let response = router.clone().oneshot(request).await.unwrap();
                            let live = response.extensions().get::<PolicyDecision>().unwrap();

                            let label = format!(
                                "{default}/{direct:?} route_host={route_host:?} request_host={request_host} {path}"
                            );
                            let (outcome, status, event) = match result.effect {
                                PolicyEffect::Allow => (
                                    PolicyDecisionOutcome::Allowed,
                                    StatusCode::OK,
                                    "authz.allowed",
                                ),
                                PolicyEffect::Observe => (
                                    PolicyDecisionOutcome::WouldDeny,
                                    StatusCode::OK,
                                    "authz.would_deny",
                                ),
                                PolicyEffect::Block => (
                                    PolicyDecisionOutcome::Denied,
                                    StatusCode::FORBIDDEN,
                                    "authz.denied",
                                ),
                            };
                            assert_eq!(live.outcome, outcome, "{label}");
                            assert_eq!(response.status(), status, "{label}");
                            assert_eq!(live.reason, result.reason.as_str(), "{label}");
                            match result.matched {
                                Some(RuleReference::Direct(index)) => assert_eq!(
                                    live.matched_rule_id,
                                    Some(
                                        policy.rules[index]
                                            .id
                                            .clone()
                                            .unwrap_or_else(|| index.to_string())
                                    ),
                                    "{label}"
                                ),
                                Some(RuleReference::Route(index)) => {
                                    assert_eq!(
                                        live.permission.as_deref(),
                                        Some(policy.routes[index].permission.as_str()),
                                        "{label}"
                                    );
                                    assert_eq!(
                                        live.path_prefix.as_deref(),
                                        Some(policy.routes[index].path_prefix.as_str()),
                                        "{label}"
                                    );
                                }
                                None => {
                                    assert_eq!(live.matched_rule_id, None, "{label}");
                                    assert_eq!(live.permission, None, "{label}");
                                }
                            }
                            assert!(result.complete, "{label}");
                            // A shadow rule the host binding stripped of its
                            // authority still records a would-deny first.
                            if result.observation.is_some() {
                                expected_events.push("authz.would_deny");
                            }
                            expected_events.push(event);
                        }
                    }
                }
            }
            audit.close_and_drain(Duration::from_secs(5)).await.unwrap();
            let events = capture.events();
            let observed: Vec<&str> = events
                .iter()
                .map(|event| event.event_type.as_str())
                .collect();
            assert_eq!(observed, expected_events, "{default}/{direct:?}");
        }
    }
}

#[tokio::test]
async fn a_direct_allow_cannot_authorize_a_selected_upstream_but_a_deny_still_blocks() {
    // The asymmetry stated plainly, so a future simplification that collapses
    // it fails here with an obvious name rather than deep inside a matrix.
    const UPSTREAM: &str = "https://upstream.internal.test";
    for (action, expected) in [
        (json!("allow"), PolicyEffect::Block),
        (json!("deny"), PolicyEffect::Block),
    ] {
        let compiled = compile(json!({
            "schema_version":"0.1.0","default_action":"deny",
            "routes":[{"hosts":["other.example.test"],"path_prefix":"/data","permission":"read"}],
            "rules":[{"id":"broad","path":"/data/**","action":action}]
        }));
        let mut input = context(&compiled);
        input.path = Some("/data/item".to_owned());
        input.target = HttpTarget::ProxyDispatch;
        input.request_host = HostFact::Present("api.example.test".to_owned());
        input.dispatch = Some(DispatchFacts {
            route_id: None,
            route_host: Some("api.example.test".to_owned()),
            route_path_prefix: Some("/".to_owned()),
            upstream_origin: UPSTREAM.to_owned(),
        });
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.effect, expected, "{action}");
        // The allow did not decide, and no host-bound route authorized the
        // selected upstream, so the refusal is the host-binding one rather than
        // the policy default -- which here would have been the same answer, and
        // under `default_action: allow` would not have been.
        if action == json!("allow") {
            assert_eq!(result.matched, None);
            assert_eq!(result.reason, Reason::HostPolicyRequired);
        } else {
            assert_eq!(result.matched, Some(RuleReference::Direct(0)));
        }

        // Without a selected upstream the same allow decides, as it always has.
        let mut unbound = input.clone();
        unbound.target = HttpTarget::Contextless;
        unbound.dispatch = None;
        let result = compiled.evaluate(&unbound).unwrap();
        assert_eq!(result.matched, Some(RuleReference::Direct(0)));
    }
}

#[test]
fn a_permissive_default_does_not_authorize_an_unrouted_virtual_upstream() {
    // The case where the host-binding refusal is not merely the same answer the
    // default would have given. `default_action: allow` means "allow what this
    // gateway serves directly", not "allow any virtual host reachable through
    // it", and shadow enforcement must not forward on that basis either.
    for mode in ["enforce", "shadow"] {
        let compiled = compile(json!({
            "schema_version":"0.1.0","default_action":"allow","enforcement_mode":mode,
            "routes":[{"hosts":["other.example.test"],"path_prefix":"/data","permission":"read"}]
        }));
        let mut input = context(&compiled);
        input.path = Some("/data/item".to_owned());
        input.target = HttpTarget::ProxyDispatch;
        input.request_host = HostFact::Present("api.example.test".to_owned());
        input.dispatch = Some(DispatchFacts {
            route_id: None,
            route_host: Some("api.example.test".to_owned()),
            route_path_prefix: Some("/".to_owned()),
            upstream_origin: "https://upstream.internal.test".to_owned(),
        });
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.logical, LogicalDecision::Deny, "{mode}");
        assert_eq!(result.effect, PolicyEffect::Block, "{mode}");
        assert_eq!(result.reason, Reason::HostPolicyRequired, "{mode}");
        assert!(result.complete, "{mode}");

        // The identical request with no upstream selected takes the default.
        let mut direct = input.clone();
        direct.target = HttpTarget::Contextless;
        direct.dispatch = None;
        let result = compiled.evaluate(&direct).unwrap();
        assert_eq!(result.logical, LogicalDecision::Allow, "{mode}");
        assert_eq!(result.reason, Reason::DefaultAllow, "{mode}");
    }
}

#[test]
fn dispatch_facts_on_a_non_dispatch_target_are_rejected_rather_than_ignored() {
    // Two readings of one context is the bug: the target says there is no
    // dispatch, the facts say a virtual upstream was selected. Ignoring the
    // facts would drop the `route_host` that makes a refusal a refusal.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "routes":[{"hosts":["other.example.test"],"path_prefix":"/data","permission":"read"}]
    }));
    let facts = DispatchFacts {
        route_id: None,
        route_host: Some("api.example.test".to_owned()),
        route_path_prefix: Some("/".to_owned()),
        upstream_origin: "https://upstream.internal.test".to_owned(),
    };
    for target in [
        HttpTarget::Contextless,
        HttpTarget::Missing,
        HttpTarget::McpAlias {
            canonical_path: "/mcp".to_owned(),
        },
    ] {
        let mut input = context(&compiled);
        input.target = target.clone();
        input.dispatch = Some(facts.clone());
        assert_eq!(
            compiled.evaluate(&input),
            Err(EvaluationError::InconsistentContext),
            "{target:?}"
        );
    }

    // The same facts under the target that evaluates them are accepted.
    let mut input = context(&compiled);
    input.target = HttpTarget::ProxyDispatch;
    input.dispatch = Some(facts);
    assert!(compiled.evaluate(&input).is_ok());
}

fn dispatch_with_host(route_host: Option<&str>) -> DispatchFacts {
    DispatchFacts {
        route_id: None,
        route_host: route_host.map(str::to_owned),
        route_path_prefix: Some("/".to_owned()),
        upstream_origin: "https://upstream.internal.test".to_owned(),
    }
}

#[test]
fn the_kernel_bounds_are_exactly_the_bounds_admission_and_authentication_enforce() {
    // Issue #488: each bound is pinned on both sides of the same byte, so a
    // request the gateway admits and a principal it authenticates are inside
    // what the kernel evaluates, and one byte past admission is one byte past
    // the kernel. The ceiling of the configurable path bound is the kernel's.
    assert_eq!(DEFAULT_MAX_REQUEST_PATH_BYTES, MAX_REQUEST_PATH_BYTES);
    let compiled = compile(basic_policy());
    let no_headers = HeaderMap::new();
    let origin = Uri::from_static("/");

    let at_bound = format!("/{}", "a".repeat(MAX_REQUEST_PATH_BYTES - 1));
    let past_bound = format!("/{}", "a".repeat(MAX_REQUEST_PATH_BYTES));
    assert_eq!(
        request_shape_problem(
            &Method::GET,
            &at_bound.parse::<Uri>().unwrap(),
            &no_headers,
            MAX_REQUEST_PATH_BYTES
        ),
        None
    );
    assert_eq!(
        request_shape_problem(
            &Method::GET,
            &past_bound.parse::<Uri>().unwrap(),
            &no_headers,
            MAX_REQUEST_PATH_BYTES
        ),
        Some(RequestShapeProblem::PathTooLong)
    );
    let mut input = context(&compiled);
    input.path = Some(at_bound);
    assert!(compiled.evaluate(&input).is_ok());
    let mut input = context(&compiled);
    input.path = Some(past_bound);
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );

    let at_bound = Method::from_bytes("M".repeat(MAX_REQUEST_METHOD_BYTES).as_bytes()).unwrap();
    let past_bound =
        Method::from_bytes("M".repeat(MAX_REQUEST_METHOD_BYTES + 1).as_bytes()).unwrap();
    assert_eq!(
        request_shape_problem(&at_bound, &origin, &no_headers, MAX_REQUEST_PATH_BYTES),
        None
    );
    assert_eq!(
        request_shape_problem(&past_bound, &origin, &no_headers, MAX_REQUEST_PATH_BYTES),
        Some(RequestShapeProblem::MethodTooLong)
    );
    let mut input = context(&compiled);
    input.method = Some(at_bound);
    assert!(compiled.evaluate(&input).is_ok());
    let mut input = context(&compiled);
    input.method = Some(past_bound);
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );

    let at_bound = "h".repeat(MAX_REQUEST_HOST_BYTES);
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_str(&at_bound).unwrap());
    assert_eq!(
        request_shape_problem(&Method::GET, &origin, &headers, MAX_REQUEST_PATH_BYTES),
        None
    );
    assert_eq!(
        request_host_without_port(&origin, &headers).as_deref(),
        Some(at_bound.as_str())
    );
    let mut input = context(&compiled);
    input.request_host = HostFact::Present(at_bound.clone());
    assert!(compiled.evaluate(&input).is_ok());
    headers.insert(
        header::HOST,
        HeaderValue::from_str(&format!("{at_bound}h")).unwrap(),
    );
    assert_eq!(
        request_shape_problem(&Method::GET, &origin, &headers, MAX_REQUEST_PATH_BYTES),
        Some(RequestShapeProblem::HostTooLong)
    );
    let mut input = context(&compiled);
    input.request_host = HostFact::Present(format!("{at_bound}h"));
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );

    // Dispatch facts are configuration, bounded at startup (`config.rs` refuses
    // a route `path_prefix` or upstream URL over the bound); the kernel's own
    // arm is pinned here at the same byte.
    let mut input = context(&compiled);
    input.target = HttpTarget::ProxyDispatch;
    let mut facts = dispatch_with_host(None);
    facts.route_path_prefix = Some(format!("/{}", "p".repeat(MAX_DISPATCH_FACT_BYTES - 1)));
    input.dispatch = Some(facts.clone());
    assert!(compiled.evaluate(&input).is_ok());
    facts.route_path_prefix = Some(format!("/{}", "p".repeat(MAX_DISPATCH_FACT_BYTES)));
    input.dispatch = Some(facts);
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );

    let mut identity = principal(&[]);
    identity.user_id = "u".repeat(MAX_PRINCIPAL_SUBJECT_BYTES);
    identity.roles = vec!["r".repeat(MAX_PRINCIPAL_ROLE_BYTES); MAX_PRINCIPAL_ROLES];
    assert_eq!(identity.check_shape(), Ok(()));
    let mut input = context(&compiled);
    input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
    assert!(compiled.evaluate(&input).is_ok());
    identity.roles.push("r".to_owned());
    assert!(identity.check_shape().is_err());
    let mut input = context(&compiled);
    input.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::ContextTooLarge)
    );
}

fn host_header_strategy() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        (0usize..=MAX_REQUEST_HOST_BYTES + 100).prop_map(|len| Some("h".repeat(len))),
        (0usize..=MAX_REQUEST_HOST_BYTES + 100)
            .prop_map(|len| Some(format!("{}:8443", "h".repeat(len)))),
        Just(Some("[2001:db8::1]:8443".to_owned())),
        Just(Some("[a:b:c]".to_owned())),
        Just(Some("api.example.test/data".to_owned())),
        Just(Some("api.example.test:x".to_owned())),
        Just(Some("2001:db8::1".to_owned())),
        Just(Some("API.Example.Test".to_owned())),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Issue #488's acceptance criterion as a property: whatever request
    /// admission (`request_shape_problem`) and authentication
    /// (`check_principal_shape`) accept, the kernel never answers with
    /// `ContextTooLarge`, `InvalidPrincipal` or `InvalidHost`. Lengths are
    /// drawn past every bound so both sides of each are exercised, and hosts
    /// are drawn from the forms the strict parser distinguishes.
    #[test]
    fn a_request_and_principal_that_pass_admission_and_authentication_cannot_be_refused_by_the_kernel_for_shape(
        method_len in 1usize..=MAX_REQUEST_METHOD_BYTES + 16,
        path_len in 0usize..=MAX_REQUEST_PATH_BYTES + 100,
        host in host_header_strategy(),
        subject_len in 0usize..=MAX_PRINCIPAL_SUBJECT_BYTES + 100,
        role_count in 0usize..=MAX_PRINCIPAL_ROLES + 10,
        role_len in 0usize..=MAX_PRINCIPAL_ROLE_BYTES + 10,
    ) {
        let compiled = compile(basic_policy());
        let method = Method::from_bytes("M".repeat(method_len).as_bytes()).unwrap();
        let path = format!("/{}", "a".repeat(path_len));
        let uri = path.parse::<Uri>().unwrap();
        let mut headers = HeaderMap::new();
        if let Some(host) = host.as_deref() {
            headers.insert(header::HOST, HeaderValue::from_str(host).unwrap());
        }
        let user_id = "u".repeat(subject_len);
        let roles = vec!["r".repeat(role_len); role_count];
        let issuer = "https://idp.example.test";

        let admitted =
            request_shape_problem(&method, &uri, &headers, DEFAULT_MAX_REQUEST_PATH_BYTES)
                .is_none();
        let authenticated = check_principal_shape(&user_id, Some(issuer), &roles).is_ok();
        if !(admitted && authenticated) {
            return Ok(());
        }

        let identity = Principal {
            user_id,
            issuer: Some(issuer.to_owned()),
            roles,
            auth_method: AuthMethod::Bearer,
            email: None,
            org_id: None,
            session_id: String::new(),
            scopes: None,
            verified_claims: Vec::new(),
        };
        let mut input = context(&compiled);
        input.method = Some(method);
        input.path = Some(path);
        input.principal =
            PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&identity));
        input.request_host = match request_host_without_port(&uri, &headers) {
            Some(host) => HostFact::Present(host),
            None => HostFact::Absent,
        };

        let result = compiled.evaluate(&input);
        prop_assert!(
            !matches!(
                result,
                Err(EvaluationError::ContextTooLarge
                    | EvaluationError::InvalidPrincipal
                    | EvaluationError::InvalidHost)
            ),
            "admitted and authenticated, yet refused for shape: {result:?}"
        );
    }
}

#[test]
fn a_host_that_is_not_a_bare_hostname_is_rejected() {
    // The routing lane compares hosts with port and brackets already stripped.
    // A value still carrying either would silently fail every comparison, which
    // looks like a policy decision rather than the malformed input it is.
    let compiled = compile(basic_policy());
    // Note `2001:db8::1:8443` is absent on purpose: it is a valid IPv6 address,
    // indistinguishable from a host with a port, and the helper never strips a
    // port from an unbracketed value. Refusing it would refuse a real host.
    for host in [
        "",
        "api.example.test:8443",
        "api.example.test/data",
        "[2001:db8::1]",
        "[2001:db8::1]:8443",
    ] {
        let mut input = context(&compiled);
        input.request_host = HostFact::Present(host.to_owned());
        assert_eq!(
            compiled.evaluate(&input),
            Err(EvaluationError::InvalidHost),
            "request host {host}"
        );

        let mut input = context(&compiled);
        input.target = HttpTarget::ProxyDispatch;
        input.dispatch = Some(dispatch_with_host(Some(host)));
        assert_eq!(
            compiled.evaluate(&input),
            Err(EvaluationError::InvalidHost),
            "route host {host}"
        );
    }
}

#[test]
fn an_ipv6_request_host_is_evaluated_rather_than_refused_as_malformed() {
    // `request_host_without_port` turns `[2001:db8::1]:8443` into the bare
    // literal, colons intact. Refusing every colon would leave the kernel unable
    // to answer for an IPv6 request at all -- including one whose policy has no
    // host-qualified route, where the host could not have changed the decision.
    //
    // A policy cannot bind a route to an IPv6 literal: route hosts must be DNS
    // hostnames (`is_valid_hostname_without_port`). So the request host is the
    // only place such a value appears, and the decision it must not break is the
    // ordinary direct-rule, unbound-route or default one.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"deny",
        "roles":{"reader":{"permissions":["read"]}},
        "routes":[
            {"hosts":["api.example.test"],"path_prefix":"/bound","permission":"read"},
            {"path_prefix":"/data","permission":"read"}
        ],
        "rules":[{"id":"broad","path":"/direct/**","action":"allow"}]
    }));
    for host in [
        "2001:db8::1",
        "::1",
        "2001:DB8::1",
        "fe80::1ff:fe23:4567:890a",
    ] {
        for (path, expected) in [
            ("/direct/item", Some(RuleReference::Direct(0))),
            ("/data/item", Some(RuleReference::Route(1))),
            ("/elsewhere", None),
        ] {
            let mut input = context(&compiled);
            input.path = Some(path.to_owned());
            input.request_host = HostFact::Present(host.to_owned());
            let result = compiled
                .evaluate(&input)
                .unwrap_or_else(|error| panic!("{host} {path} rejected as {error:?}"));
            assert!(result.complete, "{host} {path}");
            assert_eq!(result.matched, expected, "{host} {path}");
        }

        // The host-qualified route simply does not match, which is a decision
        // rather than an error -- the distinction this whole fix is about.
        let mut input = context(&compiled);
        input.path = Some("/bound/item".to_owned());
        input.request_host = HostFact::Present(host.to_owned());
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.matched, None, "{host}");
        assert_eq!(result.reason, Reason::DefaultDeny, "{host}");
    }
}

#[test]
fn a_classified_dispatch_with_no_upstream_identity_is_rejected() {
    // An origin-less dispatch has no identity at all, and a `kind: contextless`
    // rule matches exactly that shape -- so a contextless-only allow would
    // authorize what the caller labeled a proxy dispatch. Production's
    // observation context always carries an origin; so must this.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"deny",
        "rules":[{"id":"ctx","path":"/**","dispatch":{"kind":"contextless"},"action":"allow"}]
    }));
    let mut input = context(&compiled);
    input.target = HttpTarget::ProxyDispatch;
    input.dispatch = Some(DispatchFacts {
        route_id: None,
        route_host: None,
        route_path_prefix: None,
        upstream_origin: String::new(),
    });
    assert_eq!(
        compiled.evaluate(&input),
        Err(EvaluationError::InconsistentContext)
    );

    // With an origin the same rule correctly does not match, because the
    // dispatch is no longer contextless.
    let mut input = context(&compiled);
    input.target = HttpTarget::ProxyDispatch;
    input.dispatch = Some(dispatch_with_host(None));
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.matched, None);
    assert_eq!(result.reason, Reason::DefaultDeny);
}

#[test]
fn a_route_host_alone_makes_the_host_binding_mandatory() {
    // The host binding is derived from `route_host`, never carried twice, so a
    // caller cannot supply the route host and omit the fact that enforces it.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "routes":[{"hosts":["other.example.test"],"path_prefix":"/data","permission":"read"}],
        "rules":[{"id":"broad","path":"/data/**","action":"allow"}]
    }));
    let mut input = context(&compiled);
    input.path = Some("/data/item".to_owned());
    input.target = HttpTarget::ProxyDispatch;
    input.request_host = HostFact::Present("api.example.test".to_owned());
    input.dispatch = Some(dispatch_with_host(Some("api.example.test")));
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.reason, Reason::HostPolicyRequired);
    assert_eq!(result.effect, PolicyEffect::Block);

    // No bound route host is no selected upstream, so the broad allow decides.
    let mut input = context(&compiled);
    input.path = Some("/data/item".to_owned());
    input.target = HttpTarget::ProxyDispatch;
    input.request_host = HostFact::Present("api.example.test".to_owned());
    input.dispatch = Some(dispatch_with_host(None));
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.matched, Some(RuleReference::Direct(0)));
    assert_eq!(result.effect, PolicyEffect::Allow);
}

#[test]
fn an_unbound_permission_route_cannot_authorize_a_selected_virtual_host() {
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"deny",
        "roles":{"reader":{"permissions":["read"]}},
        "routes":[{"path_prefix":"/data","permission":"read"}]
    }));
    let mut input = context(&compiled);
    input.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    input.request_host = HostFact::Present("api.example.test".to_owned());

    // This caller has the route permission: without a selected virtual host,
    // the unbound route is a legitimate authorization path.
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.logical, LogicalDecision::Allow);
    assert_eq!(result.effect, PolicyEffect::Allow);
    assert_eq!(result.reason, Reason::MatchedRule);
    assert_eq!(result.matched, Some(RuleReference::Route(0)));
    assert!(result.complete);

    // Selecting a virtual host requires a host-qualified permission route.
    // Possessing the permission alone cannot supply that missing binding.
    input.target = HttpTarget::ProxyDispatch;
    input.dispatch = Some(dispatch_with_host(Some("api.example.test")));
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.logical, LogicalDecision::Deny);
    assert_eq!(result.effect, PolicyEffect::Block);
    assert_eq!(result.reason, Reason::HostPolicyRequired);
    assert_eq!(result.matched, None);
    assert!(result.complete);
}

#[test]
fn a_host_qualified_permission_route_requires_a_present_matching_host() {
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"deny",
        "roles":{"reader":{"permissions":["read"]}},
        "routes":[{"hosts":["api.example.test"],"path_prefix":"/data","permission":"read"}]
    }));
    let mut input = context(&compiled);
    input.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));

    // A permission cannot make a host-qualified route match an absent or
    // different host. Neither request may inherit that route's authority.
    for host in [
        HostFact::Absent,
        HostFact::Present("other.example.test".to_owned()),
    ] {
        input.request_host = host;
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.logical, LogicalDecision::Deny);
        assert_eq!(result.effect, PolicyEffect::Block);
        assert_eq!(result.reason, Reason::DefaultDeny);
        assert_eq!(result.matched, None);
        assert!(result.complete);
    }

    input.request_host = HostFact::Present("api.example.test".to_owned());
    let result = compiled.evaluate(&input).unwrap();
    assert_eq!(result.logical, LogicalDecision::Allow);
    assert_eq!(result.effect, PolicyEffect::Allow);
    assert_eq!(result.reason, Reason::MatchedRule);
    assert_eq!(result.matched, Some(RuleReference::Route(0)));
    assert!(result.complete);
}

#[test]
fn a_permission_route_never_grants_an_anonymous_caller() {
    // Only a principal can hold a permission, so a matching route refuses an
    // anonymous caller itself. `default_action: allow` governs only requests no
    // route matches, so it must not soften that refusal.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "roles":{"reader":{"permissions":["read"]}},
        "routes":[{"path_prefix":"/data","permission":"read"}]
    }));
    let anonymous = context(&compiled);
    let result = compiled.evaluate(&anonymous).unwrap();
    assert_eq!(result.matched, Some(RuleReference::Route(0)));
    assert_eq!(result.logical, LogicalDecision::Deny);
    assert_eq!(result.effect, PolicyEffect::Block);
    assert_eq!(result.reason, Reason::MissingPrincipal);
    assert!(result.complete);

    // The same route grants a caller who holds its permission.
    let mut reader = context(&compiled);
    reader.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    let result = compiled.evaluate(&reader).unwrap();
    assert_eq!(result.matched, Some(RuleReference::Route(0)));
    assert_eq!(result.logical, LogicalDecision::Allow);
    assert_eq!(result.effect, PolicyEffect::Allow);
    assert_eq!(result.reason, Reason::MatchedRule);
}

#[test]
fn a_route_or_default_denial_is_observed_only_in_shadow_mode() {
    // Enforcement mode decides what a denial does, and nothing else: shadow
    // mode forwards it as a would-deny, enforce mode blocks it, and neither
    // turns it into an allow. A route's own mode overrides the policy's for
    // that route; the default lane always uses the policy's.
    for (global, route_mode, route_effect) in [
        ("enforce", None, PolicyEffect::Block),
        ("shadow", None, PolicyEffect::Observe),
        ("enforce", Some("shadow"), PolicyEffect::Observe),
        ("shadow", Some("enforce"), PolicyEffect::Block),
    ] {
        let mut route = json!({"path_prefix":"/data","permission":"read"});
        if let Some(mode) = route_mode {
            route["enforcement_mode"] = json!(mode);
        }
        let compiled = compile(json!({
            "schema_version":"0.1.0","default_action":"deny","enforcement_mode":global,
            "roles":{"reader":{"permissions":["read"]},"writer":{"permissions":["write"]}},
            "routes":[route]
        }));
        let label = format!("{global}/{route_mode:?}");

        let writer = principal(&["writer"]);
        let mut denied = context(&compiled);
        denied.principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&writer));
        let result = compiled.evaluate(&denied).unwrap();
        assert_eq!(result.matched, Some(RuleReference::Route(0)), "{label}");
        assert_eq!(result.logical, LogicalDecision::Deny, "{label}");
        assert_eq!(result.reason, Reason::MissingPermission, "{label}");
        assert_eq!(result.effect, route_effect, "{label}");

        // A granted route is allowed in either mode.
        let reader = principal(&["reader"]);
        let mut granted = denied.clone();
        granted.principal =
            PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&reader));
        assert_eq!(
            compiled.evaluate(&granted).unwrap().effect,
            PolicyEffect::Allow,
            "{label}"
        );

        let mut unrouted = denied.clone();
        unrouted.path = Some("/elsewhere".to_owned());
        let result = compiled.evaluate(&unrouted).unwrap();
        assert_eq!(result.matched, None, "{label}");
        assert_eq!(result.logical, LogicalDecision::Deny, "{label}");
        assert_eq!(result.reason, Reason::DefaultDeny, "{label}");
        assert_eq!(
            result.effect,
            if global == "shadow" {
                PolicyEffect::Observe
            } else {
                PolicyEffect::Block
            },
            "{label}"
        );
    }
}

#[test]
fn the_in_memory_constructor_accepts_what_production_accepts() {
    // Trap this deliberately: `compile` has exact `0.1.0` dispatch and rejects
    // unknown top-level keys, which is right for untrusted bytes. The live parser
    // accepts any `0.x`. Routing production through `compile` would therefore
    // fail-close policies this gateway serves today -- narrowing what production
    // accepts, as a side effect of reusing a constructor.
    let value = json!({"schema_version":"0.2.0","default_action":"allow"});
    let source = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        CompiledPolicy::compile(&source, PolicyAuthority::Standalone).unwrap_err(),
        CompileError::UnsupportedSchema
    );

    let policy = Policy::validate_json_value(value).expect("the live parser accepts any 0.x");
    let compiled =
        CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone).unwrap();
    let result = compiled.evaluate(&context(&compiled)).unwrap();
    assert!(result.complete);
    assert_eq!(result.logical, LogicalDecision::Allow);
}

#[test]
fn an_in_memory_policy_digest_is_stable_across_role_map_iteration_order() {
    // `Policy::roles` is a `HashMap`, so a digest that inherited its iteration
    // order would identify nothing and differ per process. Build the same policy
    // from role sets written in different orders and require one digest.
    let orders = [
        json!({"alpha":{"permissions":["read"]},"beta":{"permissions":["write"]},"gamma":{"permissions":["*"]}}),
        json!({"gamma":{"permissions":["*"]},"alpha":{"permissions":["read"]},"beta":{"permissions":["write"]}}),
        json!({"beta":{"permissions":["write"]},"gamma":{"permissions":["*"]},"alpha":{"permissions":["read"]}}),
    ];
    let digests: Vec<_> = orders
        .iter()
        .map(|roles| {
            let policy = Policy::validate_json_value(json!({
                "schema_version":"0.1.0","default_action":"deny","roles":roles
            }))
            .expect("policy validates");
            CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone)
                .unwrap()
                .snapshot()
        })
        .collect();
    assert!(
        digests.windows(2).all(|pair| pair[0] == pair[1]),
        "role map order changed the snapshot"
    );

    // Repeating one of them many times would also catch a per-process hash seed.
    for _ in 0..32 {
        let policy = Policy::validate_json_value(json!({
            "schema_version":"0.1.0","default_action":"deny","roles":orders[0]
        }))
        .unwrap();
        assert_eq!(
            CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone)
                .unwrap()
                .snapshot(),
            digests[0]
        );
    }

    // And a policy that decides differently must not share the digest.
    let different = Policy::validate_json_value(json!({
        "schema_version":"0.1.0","default_action":"allow","roles":orders[0]
    }))
    .unwrap();
    assert_ne!(
        CompiledPolicy::from_validated_policy(different, PolicyAuthority::Standalone)
            .unwrap()
            .snapshot(),
        digests[0]
    );
}

#[test]
fn a_source_digest_and_an_in_memory_digest_never_stand_in_for_each_other() {
    // The two paths produce different identities for the same policy on purpose:
    // the in-memory one cannot reconstruct the bytes, because loading a `Policy`
    // canonicalizes. A result bound to one must not be reusable under the other,
    // or an offline trace and a production trace would silently claim to be the
    // same evaluation.
    let value = json!({
        "schema_version":"0.1.0","default_action":"deny",
        "roles":{"reader":{"permissions":["read"],"issuers":["https://idp.example.test/"]}}
    });
    let source = serde_json::to_vec(&value).unwrap();
    let from_bytes = CompiledPolicy::compile(&source, PolicyAuthority::Standalone).unwrap();
    let from_memory = CompiledPolicy::from_validated_policy(
        Policy::validate_json_value(value).unwrap(),
        PolicyAuthority::Standalone,
    )
    .unwrap();
    assert_ne!(from_bytes.snapshot(), from_memory.snapshot());

    // A context pinned to one is rejected by the other rather than answered.
    let mut input = context(&from_bytes);
    assert!(from_bytes.evaluate(&input).is_ok());
    assert_eq!(
        from_memory.evaluate(&input),
        Err(EvaluationError::SnapshotMismatch)
    );

    // And a completed result is not reusable across the boundary either.
    let evaluation = from_bytes.evaluate(&input).unwrap();
    assert!(evaluation.reusable_for(&input));
    input.snapshot = from_memory.snapshot();
    assert!(!evaluation.reusable_for(&input));
}

#[test]
fn the_published_trace_names_which_digest_it_bound() {
    // The trace has to say which kind it carries. Two digests under one label,
    // with nothing to tell them apart, is the failure this split exists to avoid.
    let policy = Policy::validate_json_value(basic_policy()).unwrap();
    let compiled =
        CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone).unwrap();
    let bytes = compiled
        .evaluate(&context(&compiled))
        .unwrap()
        .canonical_trace_bytes()
        .unwrap();
    let trace: Value = serde_json::from_slice(&bytes).unwrap();
    let digest = &trace["binding"]["snapshot"]["digest"];
    assert!(
        digest.get("validated_policy").is_some(),
        "trace did not name the digest kind: {digest}"
    );
    // Never under the reserved name: that belongs to the RFC 8785 contract.
    assert!(digest.get("semantic").is_none());
    assert!(digest.get("source").is_none());
}

#[test]
fn both_constructors_refuse_a_revision_that_cannot_be_a_watermark() {
    // The policy is validated before either constructor sees it; the authority is
    // not. It is a caller-supplied integer and `policy_active.security_revision`
    // carries no database CHECK, so a corrupt or out-of-band-edited row arrives
    // here as a negative watermark. A constructor that accepted it would produce
    // a complete allow bound to an invalid revision -- and the adapter uses the
    // in-memory one, so it is the path that must not be the lenient one.
    let value = basic_policy();
    let source = serde_json::to_vec(&value).unwrap();
    let invalid = PolicyAuthority::PostgreSql {
        security_revision: -1,
    };
    assert_eq!(
        CompiledPolicy::compile(&source, invalid).unwrap_err(),
        CompileError::InvalidRevision
    );
    assert_eq!(
        CompiledPolicy::from_validated_policy(
            Policy::validate_json_value(value.clone()).unwrap(),
            invalid
        )
        .unwrap_err(),
        CompileError::InvalidRevision
    );

    // Zero is the initialized ledger value, not an error.
    for revision in [0, 1, i64::MAX] {
        let authority = PolicyAuthority::PostgreSql {
            security_revision: revision,
        };
        assert!(
            CompiledPolicy::compile(&source, authority).is_ok(),
            "{revision}"
        );
        assert!(
            CompiledPolicy::from_validated_policy(
                Policy::validate_json_value(value.clone()).unwrap(),
                authority
            )
            .is_ok(),
            "{revision}"
        );
    }
}

#[test]
fn the_digest_frame_carries_the_policy_its_own_schema_version() {
    // This path serves any `0.x`, and the frame's schema-version field is defined
    // as the exact schema version. Framing a `0.2.0` policy as `0.1.0` would make
    // two policies that differ only by version share one identity, and would make
    // the trace misdescribe its own input.
    let snapshots: Vec<_> = ["0.1.0", "0.2.0", "0.1.1"]
        .iter()
        .map(|version| {
            let policy = Policy::validate_json_value(json!({
                "schema_version": version, "default_action":"deny"
            }))
            .expect("the live parser accepts any 0.x");
            CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone)
                .unwrap()
                .snapshot()
        })
        .collect();
    for (index, left) in snapshots.iter().enumerate() {
        for right in snapshots.iter().skip(index + 1) {
            assert_ne!(left, right, "two schema versions shared one digest");
        }
    }
}
#[tokio::test]
async fn alias_lane_matches_current_middleware_including_its_two_precedence_orders() {
    alias_lane_matches_current_middleware_including_its_two_precedence_orders_matrix(true).await;
    alias_lane_matches_current_middleware_including_its_two_precedence_orders_matrix(false).await;
}

async fn alias_lane_matches_current_middleware_including_its_two_precedence_orders_matrix(
    legacy: bool,
) {
    // The alias pair and the single identity use different precedence orders, so
    // this matrix deliberately includes rulebases where they disagree: a policy
    // whose first matching rule allows while a later rule denies answers `allow`
    // for a single path and `deny` for a pair. Only the real middleware settles
    // which applies where, which is why it is the oracle again.
    const MCP: &str = "/mcp";
    for default in ["allow", "deny"] {
        for rules in [
            // No direct rules: the route lane decides, exercising the
            // exact-then-canonical-prefix asymmetry on its own.
            json!([]),
            // Allow before deny, both on the alias path. Rule-index-major says
            // allow; action-major says deny.
            json!([
                {"id":"allow-alias","path":"/base/mcp","action":"allow"},
                {"id":"deny-alias","path":"/base/mcp","action":"deny"}
            ]),
            // The same inversion split across the two identities, which is the
            // case the pair exists for: an allow written against one identity
            // must not suppress a deny written against the other.
            json!([
                {"id":"allow-alias","path":"/base/mcp","action":"allow"},
                {"id":"deny-canonical","path":"/mcp","action":"deny"}
            ]),
            // Shadow on one identity, allow on the other: shadow outranks allow.
            json!([
                {"id":"allow-alias","path":"/base/mcp","action":"allow"},
                {"id":"shadow-canonical","path":"/mcp","action":"shadow"}
            ]),
            // A deny on the canonical identity only.
            json!([{"id":"deny-canonical","path":"/mcp","action":"deny"}]),
        ] {
            // The frozen middleware lets a first-matching shadow rule decide;
            // the kernel no longer does. See the contextless matrix.
            if legacy
                && rules
                    .as_array()
                    .is_some_and(|rules| rules.iter().any(|rule| rule["action"] == "shadow"))
            {
                continue;
            }
            let value = json!({
                "schema_version":"0.1.0","default_action":default,
                "roles":{
                    "base-reader":{"permissions":["base:read"]},
                    "mcp-user":{"permissions":["admin:mcp:use"]}
                },
                // A broad public prefix route whose permission the MCP endpoint
                // underneath it must not inherit, then the canonical MCP route.
                "routes":[
                    {"methods":["POST"],"path_prefix":"/base","permission":"base:read"},
                    {"methods":["POST"],"path_prefix":"/mcp","permission":"admin:mcp:use"}
                ],
                "rules":rules
            });
            let policy = Policy::validate_json_value(value).unwrap();
            let capture = CaptureSink::new();
            let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
            let state = RbacState::new_with_mcp_route_paths(
                policy.clone(),
                Vec::new(),
                crate::client_ip::ClientIpPolicy::default(),
                audit.clone(),
                vec![MCP.to_owned(), "/base/mcp".to_owned()],
            );
            let installed = state.installed_compiled_policy();
            let compiled = installed.compiled();
            let router = parity_router(state, legacy);

            let mut expected_events = Vec::new();
            for path in [
                // The alias: policy identity is `/mcp`, request path is this.
                "/base/mcp",
                // The canonical path itself, which is not an alias.
                MCP,
                // A subpath of the alias, which is not an MCP route at all and
                // must keep taking the broad prefix route.
                "/base/mcp/assets",
            ] {
                for identity in [
                    None,
                    Some(principal(&["base-reader"])),
                    Some(principal(&["mcp-user"])),
                ] {
                    let mut input = context(compiled);
                    input.method = Some(Method::POST);
                    input.path = Some(path.to_owned());
                    // Production maps an MCP route path to the canonical identity
                    // and leaves everything else alone; mirror exactly that.
                    input.target = if path == "/base/mcp" {
                        HttpTarget::McpAlias {
                            canonical_path: MCP.to_owned(),
                        }
                    } else {
                        HttpTarget::Contextless
                    };
                    input.principal =
                        identity
                            .as_ref()
                            .map_or(PrincipalFact::Anonymous, |identity| {
                                PrincipalFact::Authenticated(PrincipalIdentity::from_principal(
                                    identity,
                                ))
                            });
                    let result = compiled.evaluate(&input).unwrap();

                    let mut request = Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap();
                    request
                        .extensions_mut()
                        .insert(ProxyRouteClassificationCompleted);
                    if let Some(identity) = identity {
                        request.extensions_mut().insert(identity);
                    }
                    let response = router.clone().oneshot(request).await.unwrap();
                    let live = response.extensions().get::<PolicyDecision>().unwrap();

                    let label = format!("{default} {rules} {path}");
                    let (outcome, status, event) = match result.effect {
                        PolicyEffect::Allow => (
                            PolicyDecisionOutcome::Allowed,
                            StatusCode::OK,
                            "authz.allowed",
                        ),
                        PolicyEffect::Observe => (
                            PolicyDecisionOutcome::WouldDeny,
                            StatusCode::OK,
                            "authz.would_deny",
                        ),
                        PolicyEffect::Block => (
                            PolicyDecisionOutcome::Denied,
                            StatusCode::FORBIDDEN,
                            "authz.denied",
                        ),
                    };
                    assert_eq!(live.outcome, outcome, "{label}");
                    assert_eq!(response.status(), status, "{label}");
                    assert_eq!(live.reason, result.reason.as_str(), "{label}");
                    match result.matched {
                        Some(RuleReference::Direct(index)) => assert_eq!(
                            live.matched_rule_id,
                            Some(
                                policy.rules[index]
                                    .id
                                    .clone()
                                    .unwrap_or_else(|| index.to_string())
                            ),
                            "{label}"
                        ),
                        Some(RuleReference::Route(index)) => {
                            assert_eq!(
                                live.permission.as_deref(),
                                Some(policy.routes[index].permission.as_str()),
                                "{label}"
                            );
                            assert_eq!(
                                live.path_prefix.as_deref(),
                                Some(policy.routes[index].path_prefix.as_str()),
                                "{label}"
                            );
                        }
                        None => {
                            assert_eq!(live.matched_rule_id, None, "{label}");
                            assert_eq!(live.permission, None, "{label}");
                        }
                    }
                    assert!(result.complete, "{label}");
                    if result.observation.is_some() {
                        expected_events.push("authz.would_deny");
                    }
                    expected_events.push(event);
                }
            }
            audit.close_and_drain(Duration::from_secs(5)).await.unwrap();
            let events = capture.events();
            let observed: Vec<&str> = events
                .iter()
                .map(|event| event.event_type.as_str())
                .collect();
            assert_eq!(observed, expected_events, "{default} {rules}");
        }
    }
}

#[test]
fn an_alias_uses_the_most_restrictive_action_across_both_identities() {
    // The pair's precedence order, stated on its own so a future simplification
    // to "evaluate the canonical path instead" fails here by name. Rule order is
    // allow-first in every case; only action-major precedence makes these denies.
    for (rules, expected) in [
        (
            json!([
                {"id":"allow-alias","path":"/base/mcp","action":"allow"},
                {"id":"deny-canonical","path":"/mcp","action":"deny"}
            ]),
            (PolicyEffect::Block, 1usize),
        ),
        (
            json!([
                {"id":"allow-canonical","path":"/mcp","action":"allow"},
                {"id":"deny-alias","path":"/base/mcp","action":"deny"}
            ]),
            (PolicyEffect::Block, 1),
        ),
        (
            json!([
                {"id":"allow-alias","path":"/base/mcp","action":"allow"},
                {"id":"shadow-canonical","path":"/mcp","action":"shadow"}
            ]),
            (PolicyEffect::Observe, 1),
        ),
    ] {
        let compiled = compile(json!({
            "schema_version":"0.1.0","default_action":"deny","rules":rules
        }));
        let mut input = context(&compiled);
        input.path = Some("/base/mcp".to_owned());
        input.target = HttpTarget::McpAlias {
            canonical_path: "/mcp".to_owned(),
        };
        let result = compiled.evaluate(&input).unwrap();
        assert_eq!(result.effect, expected.0, "{rules}");
        assert_eq!(
            result.matched,
            Some(RuleReference::Direct(expected.1)),
            "{rules}"
        );

        // The same rulebase on a single identity keeps rule-index-major order, so
        // the earlier allow wins. The two orders genuinely differ.
        let mut single = context(&compiled);
        single.path = Some("/base/mcp".to_owned());
        let result = compiled.evaluate(&single).unwrap();
        if rules[0]["path"] == json!("/base/mcp") {
            assert_eq!(result.effect, PolicyEffect::Allow, "{rules}");
            assert_eq!(result.matched, Some(RuleReference::Direct(0)), "{rules}");
        }
    }
}

#[test]
fn an_alias_never_inherits_a_broad_prefix_permission_from_its_request_path() {
    // `/base/mcp` sits under a `/base` route granting something weaker. Prefix
    // matching the request path would hand the MCP endpoint the `/base`
    // permission and quietly widen who may reach it, so the request path is only
    // ever matched exactly and the prefix search runs on the canonical identity.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"deny",
        "roles":{"base-reader":{"permissions":["base:read"]}},
        "routes":[
            {"methods":["POST"],"path_prefix":"/base","permission":"base:read"},
            {"methods":["POST"],"path_prefix":"/mcp","permission":"admin:mcp:use"}
        ]
    }));
    let mut input = context(&compiled);
    input.method = Some(Method::POST);
    input.path = Some("/base/mcp".to_owned());
    input.target = HttpTarget::McpAlias {
        canonical_path: "/mcp".to_owned(),
    };
    input.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&[
            "base-reader",
        ])));
    let result = compiled.evaluate(&input).unwrap();
    // The canonical MCP route, not the broad one, and `base:read` does not satisfy it.
    assert_eq!(result.matched, Some(RuleReference::Route(1)));
    assert_eq!(result.logical, LogicalDecision::Deny);
    assert_eq!(result.reason, Reason::MissingPermission);

    // A non-MCP subpath is not an alias and does take the broad prefix route.
    let mut subpath = context(&compiled);
    subpath.method = Some(Method::POST);
    subpath.path = Some("/base/mcp/assets".to_owned());
    subpath.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&[
            "base-reader",
        ])));
    let result = compiled.evaluate(&subpath).unwrap();
    assert_eq!(result.matched, Some(RuleReference::Route(0)));
    assert_eq!(result.logical, LogicalDecision::Allow);
}

#[test]
fn a_canonical_alias_identity_is_checked_exactly_as_the_request_path_is() {
    // The second identity is matched against direct rules and routes just as the
    // first one is, so validating only the first would let a malformed or
    // oversized second identity reach matching and produce a complete decision --
    // an allow, under a permissive default -- and escape the context size bound.
    let compiled = compile(json!({"schema_version":"0.1.0","default_action":"allow"}));
    for (canonical, expected) in [
        ("", EvaluationError::MalformedPath),
        ("mcp", EvaluationError::MalformedPath),
        ("/mcp?x=1", EvaluationError::MalformedPath),
        ("/mcp#frag", EvaluationError::MalformedPath),
        ("/mcp\n", EvaluationError::MalformedPath),
        ("/../mcp", EvaluationError::MalformedPath),
    ] {
        let mut input = context(&compiled);
        input.target = HttpTarget::McpAlias {
            canonical_path: canonical.to_owned(),
        };
        assert_eq!(
            compiled.evaluate(&input),
            Err(expected),
            "canonical {canonical:?} was accepted"
        );
    }

    let mut oversized = context(&compiled);
    oversized.target = HttpTarget::McpAlias {
        canonical_path: format!("/{}", "a".repeat(8192)),
    };
    assert_eq!(
        compiled.evaluate(&oversized),
        Err(EvaluationError::ContextTooLarge)
    );

    // A well-formed canonical identity still evaluates.
    let mut valid = context(&compiled);
    valid.target = HttpTarget::McpAlias {
        canonical_path: "/mcp".to_owned(),
    };
    assert!(compiled.evaluate(&valid).unwrap().complete);
}

#[test]
fn rate_lane_selection_matches_the_frozen_selector() {
    // Compared against the frozen pre-cutover selector directly rather than
    // inferred from whether a burst was exhausted: the question is which
    // override governs a request, and exhaustion only reveals that indirectly
    // and after the fact. The live middleware is compared against the frozen
    // one, bucket for bucket, in `middleware::rate_limit::differential`.
    let value = json!({
        "schema_version":"0.1.0","default_action":"allow",
        "roles":{"reader":{"permissions":["read"]},"admin":{"permissions":["*"]}},
        "rate_limits":[
            // Principal-constrained, so an anonymous caller skips it.
            {"principal":{"roles":["admin"]},"requests_per_second":1.0,"burst":1},
            // Method- and path-constrained.
            {"methods":["GET"],"path":"/first/**","requests_per_second":2.0,"burst":2},
            // Same path, later in source order: the earlier one must win.
            {"methods":["GET"],"path":"/first/**","requests_per_second":3.0,"burst":3},
            // No path at all, which matches any path.
            {"methods":["POST"],"requests_per_second":4.0,"burst":4}
        ]
    });
    let compiled = compile(value.clone());
    let policy = Policy::validate_json_value(value).unwrap();
    let frozen =
        crate::middleware::rate_limit::RateLimitPolicyState::legacy_for_selection_parity(&policy);

    for path in ["/first/item", "/first", "/elsewhere", "/"] {
        for method in [Method::GET, Method::POST, Method::DELETE] {
            for identity in [
                None,
                Some(principal(&["reader"])),
                Some(principal(&["admin"])),
            ] {
                let mut input = context(&compiled);
                input.method = Some(method.clone());
                input.path = Some(path.to_owned());
                input.principal = identity
                    .as_ref()
                    .map_or(PrincipalFact::Anonymous, |identity| {
                        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(identity))
                    });
                let selection = compiled.select_rate_lane(&input).unwrap();

                // The oracle is the frozen path's behaviour, guard included:
                // `policy_rate_limit_request` returned before consulting the
                // selector when a request carried no principal, so an anonymous
                // caller reaches no override however permissive the rules are.
                // Comparing against the bare selector is what hid that.
                let expected = identity.as_ref().and_then(|identity| {
                    frozen.legacy_selected_override_limit(method.as_str(), path, Some(identity))
                });
                let label = format!("{method} {path} {:?}", identity.as_ref().map(|p| &p.roles));
                match expected {
                    Some((index, requests_per_second, burst)) => {
                        assert_eq!(selection.matched(), Some(index), "{label}");
                        let limit = selection.limit().expect("a matched lane declares a limit");
                        assert_eq!(limit.requests_per_second(), requests_per_second, "{label}");
                        assert_eq!(limit.burst(), burst, "{label}");
                    }
                    None => {
                        assert_eq!(selection.matched(), None, "{label}");
                        assert!(selection.limit().is_none(), "{label}");
                    }
                }
            }
        }
    }
}

#[test]
fn the_rate_lane_refuses_to_select_without_the_facts_it_matches_on() {
    // A rule may constrain the principal, so not knowing the principal is not the
    // same as there being none -- and guessing "anonymous" would silently pick a
    // different lane. No decision at all is the honest answer.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "rate_limits":[{"requests_per_second":1.0,"burst":1}]
    }));
    for (mutate, expected) in [
        (
            (|input: &mut PolicyEvaluationContext| input.method = None) as fn(&mut _),
            Limitation::MissingMethod,
        ),
        (
            |input: &mut PolicyEvaluationContext| input.path = None,
            Limitation::MissingPath,
        ),
        (
            |input: &mut PolicyEvaluationContext| input.principal = PrincipalFact::Missing,
            Limitation::MissingPrincipalFact,
        ),
    ] {
        let mut input = context(&compiled);
        mutate(&mut input);
        let selection = compiled
            .select_rate_lane(&input)
            .expect("an unavailable fact is an incomplete result, not an evaluator error");
        assert_eq!(selection.limitation(), Some(expected));
        assert_eq!(selection.matched(), None);
        // Never reusable: it is the absence of an answer, and the facts may
        // since have arrived.
        assert!(!selection.reusable_for(&input));
    }

    // With every fact present, and an authenticated caller, the single lane is
    // selected. Anonymous reaches no override at all -- the live bypass.
    let mut authenticated = context(&compiled);
    authenticated.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    let selection = compiled.select_rate_lane(&authenticated).unwrap();
    assert_eq!(selection.matched(), Some(0));
    assert!(selection.reusable_for(&authenticated));

    let anonymous = compiled.select_rate_lane(&context(&compiled)).unwrap();
    assert_eq!(anonymous.outcome(), RateLaneOutcome::NoOverride);
}

#[test]
fn an_anonymous_caller_reaches_no_rate_override_however_permissive_the_rules() {
    // The live path returns before consulting the selector when a request has no
    // principal, so an unconstrained override does not govern anonymous traffic.
    // Matching one here would have simulation and replay report a lane governing
    // traffic production never rate-limits.
    let compiled = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "rate_limits":[
            {"requests_per_second":1.0,"burst":1},
            {"path":"/**","requests_per_second":2.0,"burst":2}
        ]
    }));
    let anonymous = compiled.select_rate_lane(&context(&compiled)).unwrap();
    assert_eq!(anonymous.outcome(), RateLaneOutcome::NoOverride);
    assert!(anonymous.limit().is_none());

    // The same request authenticated does reach the first override.
    let mut authenticated = context(&compiled);
    authenticated.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    assert_eq!(
        compiled.select_rate_lane(&authenticated).unwrap().matched(),
        Some(0)
    );
}

#[test]
fn rate_lane_selection_is_pinned_to_its_snapshot_like_every_other_lane() {
    // Selecting a lane under one policy and applying it under another is the
    // same class of mistake as reusing a decision across snapshots.
    let first = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "rate_limits":[{"requests_per_second":1.0,"burst":1}]
    }));
    let second = compile(json!({
        "schema_version":"0.1.0","default_action":"allow",
        "rate_limits":[{"requests_per_second":2.0,"burst":2}]
    }));
    let mut input = context(&first);
    input.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    let selection = first.select_rate_lane(&input).unwrap();
    assert_eq!(selection.matched(), Some(0));
    assert_eq!(
        second.select_rate_lane(&input),
        Err(EvaluationError::SnapshotMismatch)
    );

    // And the selection itself refuses to be applied under the other policy,
    // which is the case validating the context before producing it cannot cover.
    let mut under_second = context(&second);
    under_second.principal =
        PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal(&["reader"])));
    assert!(selection.reusable_for(&input));
    assert!(!selection.reusable_for(&under_second));
}

// Exercise the frozen original implementation and the new adapter separately
// against the same matrices, so the kernel never becomes its own parity oracle.
fn parity_router(state: RbacState, legacy: bool) -> Router {
    let router = Router::new().fallback(any(|| async { "local" }));
    if legacy {
        router.layer(from_fn_with_state(
            state,
            crate::middleware::rbac::legacy::rbac_middleware,
        ))
    } else {
        router.layer(from_fn_with_state(Arc::new(state), rbac_middleware))
    }
}

/// The gateway source files outside test code that contain `needle`: every
/// `.rs` file under `src` except test files, an in-file `#[cfg(test)] mod
/// tests` block, and a statement gated by its own `#[cfg(test)]`.
fn serving_sources_containing(needle: &str) -> Vec<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut serving = Vec::new();
    let mut pending = vec![root.clone()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let name = path.file_name().and_then(|name| name.to_str()).unwrap();
            if !name.ends_with(".rs") || name.ends_with("tests.rs") {
                continue;
            }
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(&path).unwrap();
            let mut previous = "";
            for line in source.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if previous == "#[cfg(test)]" && line.starts_with("mod tests {") {
                    break;
                }
                if trimmed.contains(needle) && previous != "#[cfg(test)]" {
                    serving.push(relative.clone());
                }
                previous = trimmed;
            }
        }
    }
    serving
}

/// Since the #422 legacy retirement the evaluator holds the only serving
/// `RuleMatcher`, one per compiled snapshot. Every other construction must be
/// test code: a test file, an in-file `#[cfg(test)] mod tests` block, or a
/// statement gated by its own `#[cfg(test)]`. A new serving construction
/// would be a second rule-matching authority beside the evaluator, so it fails
/// here rather than relying on review to notice it.
#[test]
fn the_evaluator_holds_the_only_serving_rule_matcher() {
    assert_eq!(
        serving_sources_containing("RuleMatcher::new("),
        ["policy_eval/mod.rs"]
    );
}

/// The evaluator also holds the only serving `PolicyEngine`, one per compiled
/// snapshot. The live lane's management permissions, delegated-role checks
/// and policy copies ask that engine, and the HTTP adapter resolves route
/// references on the same instance, so route attribution and management
/// permissions agree with the decision structurally rather than by
/// construction. A second serving engine would bring back a copy that could
/// describe another policy than the one that decided.
#[test]
fn the_evaluator_holds_the_only_serving_policy_engine() {
    assert_eq!(
        serving_sources_containing("PolicyEngine::new("),
        ["policy_eval/mod.rs"]
    );
}
