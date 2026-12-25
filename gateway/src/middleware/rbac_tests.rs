use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    middleware::{from_fn, from_fn_with_state},
    routing::any,
    Router,
};
use http::Request;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::legacy::matching_route;
use super::*;
use crate::{
    audit::{
        sink::tests::{CaptureSink, DurableBehaviour, DurableCaptureSink},
        AuditSink,
    },
    auth::{AuthMethod, Principal},
    rbac::{
        policy::{EgressPolicy, PolicyError, RoleEntry, ToolPolicyEntry},
        PrincipalMatcher, Rule, RuleAction,
    },
};

#[test]
fn tool_policy_eligibility_returns_bounded_safe_reasons_without_auditing() {
    let principal = test_principal(&["operator"]);

    let (missing_state, missing_capture) =
        test_state(test_policy(DefaultAction::Deny, &[], &[]), &[]);
    assert_eq!(
        missing_state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "not_in_policy",
        }
    );
    assert!(missing_capture.events().is_empty());

    let (disabled_state, disabled_capture) =
        tool_eligibility_state(tool_policy_entry(false, &["operator"], &[], &[]), None);
    assert_eq!(
        disabled_state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "policy_disabled",
        }
    );
    assert!(disabled_capture.events().is_empty());

    let (role_state, role_capture) =
        tool_eligibility_state(tool_policy_entry(true, &["admin"], &[], &[]), None);
    assert_eq!(
        role_state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "principal_not_eligible",
        }
    );
    assert!(role_capture.events().is_empty());

    let (issuer_state, issuer_capture) = tool_eligibility_state(
        tool_policy_entry(true, &[], &["https://idp.example/"], &[]),
        None,
    );
    assert_eq!(
        issuer_state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "principal_not_eligible",
        }
    );
    assert!(issuer_capture.events().is_empty());

    let (auth_method_state, auth_method_capture) =
        tool_eligibility_state(tool_policy_entry(true, &[], &[], &["service_token"]), None);
    assert_eq!(
        auth_method_state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "principal_not_eligible",
        }
    );
    assert!(auth_method_capture.events().is_empty());

    let (deny_state, deny_capture) = tool_eligibility_state(
        tool_policy_entry(true, &["operator"], &[], &["bearer_token"]),
        Some(RuleAction::Deny),
    );
    let denied = deny_state.tool_policy_eligibility("reports.export", &principal);
    assert_eq!(
        denied,
        ToolPolicyEligibility {
            eligible: false,
            reason: "policy_denied",
        }
    );
    assert_eq!(
        serde_json::to_value(denied).expect("eligibility should serialize"),
        json!({
            "eligible": false,
            "reason": "policy_denied"
        })
    );
    assert!(deny_capture.events().is_empty());
}

#[test]
fn tool_policy_eligibility_treats_allow_and_shadow_rules_as_eligible() {
    let principal = test_principal(&["operator"]);

    for action in [None, Some(RuleAction::Allow), Some(RuleAction::Shadow)] {
        let (state, capture) = tool_eligibility_state(
            tool_policy_entry(true, &["operator"], &[], &["bearer_token"]),
            action,
        );

        assert_eq!(
            state.tool_policy_eligibility("reports.export", &principal),
            ToolPolicyEligibility {
                eligible: true,
                reason: "eligible",
            }
        );
        assert!(capture.events().is_empty());
    }
}

/// The admin playground's precondition judges the execute permission and the
/// tool eligibility behind its etag together, inside
/// [`RbacState::with_request_policy_snapshot`] (#422). A revocation installed
/// inside that scope must not reach either answer, or the two could come from
/// two installs and grant what neither grants alone. The management lane
/// ([`RbacState::principal_has_permission`]) reads live on purpose, so it sees
/// the revocation and can refuse.
#[tokio::test]
async fn a_pinned_request_snapshot_answers_permission_and_eligibility_while_the_management_lane_reads_live(
) {
    const EXECUTE: &str = "admin:tools:execute";
    let principal = test_principal(&["operator"]);
    let mut granting = test_policy(DefaultAction::Deny, &[("operator", &[EXECUTE])], &[]);
    granting.tools.insert(
        "reports.export".to_owned(),
        tool_policy_entry(true, &["operator"], &[], &[]),
    );
    let mut revoking = test_policy(DefaultAction::Deny, &[("operator", &[])], &[]);
    revoking.tools.insert(
        "reports.export".to_owned(),
        tool_policy_entry(false, &["operator"], &[], &[]),
    );
    let (state, _capture) = test_state(granting, &[]);
    let eligible = ToolPolicyEligibility {
        eligible: true,
        reason: "eligible",
    };

    let inside = state
        .with_request_policy_snapshot(async {
            state.replace_policy(revoking);
            (
                state.request_snapshot_grants_permission(&principal, EXECUTE),
                state
                    .tool_eligibility_snapshot()
                    .eligibility("reports.export", &principal),
                state.tool_policy_eligibility("reports.export", &principal),
                state.principal_has_permission(&principal, EXECUTE),
            )
        })
        .await;
    assert_eq!(
        inside,
        (true, eligible, eligible, false),
        "the pinned snapshot answers the precondition; the management lane is live"
    );

    assert!(!state.request_snapshot_grants_permission(&principal, EXECUTE));
    assert_eq!(
        state.tool_policy_eligibility("reports.export", &principal),
        ToolPolicyEligibility {
            eligible: false,
            reason: "policy_disabled",
        }
    );
}

#[tokio::test]
async fn mutation_approval_dispatch_guard_refuses_an_install_even_if_execute_permission_survives() {
    const EXECUTE: &str = "admin:tools:execute";
    let caller = test_principal(&["operator"]);
    let policy = test_policy(DefaultAction::Allow, &[("operator", &[EXECUTE])], &[]);
    let (state, _) = test_state(policy, &[]);
    state
        .with_request_policy_snapshot(async {
            let guard = state.mutation_dispatch_guard(caller.clone(), EXECUTE);
            assert_eq!(guard(), Some(0));
            state.replace_policy(test_policy(
                DefaultAction::Deny,
                &[("operator", &[EXECUTE])],
                &[],
            ));
            assert!(state.principal_has_permission(&caller, EXECUTE));
            assert_eq!(guard(), None);
            assert_eq!(
                state.mutation_dispatch_guard(caller.clone(), EXECUTE)(),
                None
            );
        })
        .await;
    assert_eq!(state.mutation_dispatch_guard(caller, EXECUTE)(), Some(0));
}

/// Inventory takes one eligibility snapshot per listing, so a listing cannot
/// straddle an install between two of its tools: a snapshot taken before an
/// install answers every tool from the policy it was taken from.
#[test]
fn a_tool_eligibility_snapshot_taken_before_an_install_answers_every_tool_from_it() {
    let principal = test_principal(&["operator"]);
    let mut before = test_policy(DefaultAction::Deny, &[], &[]);
    for name in ["kept", "disabled_later", "denied_before"] {
        before.tools.insert(
            name.to_owned(),
            tool_policy_entry(true, &["operator"], &[], &[]),
        );
    }
    before.rules.push(Rule {
        case_insensitive: false,
        id: Some("deny-denied-before".to_owned()),
        metadata: None,
        enabled: true,
        methods: Vec::new(),
        path: String::new(),
        tool_name: Some("denied_before".to_owned()),
        dispatch: None,
        principal: PrincipalMatcher::default(),
        action: RuleAction::Deny,
        conditions: None,
    });
    let mut after = test_policy(DefaultAction::Deny, &[], &[]);
    for (name, enabled) in [
        ("kept", true),
        ("disabled_later", false),
        ("denied_before", true),
        ("added_later", true),
    ] {
        after.tools.insert(
            name.to_owned(),
            tool_policy_entry(enabled, &["operator"], &[], &[]),
        );
    }
    let (state, _capture) = test_state(before, &[]);

    let snapshot = state.tool_eligibility_snapshot();
    state.replace_policy(after);

    let answer = |eligibility: ToolPolicyEligibility| (eligibility.eligible, eligibility.reason);
    let names = ["kept", "disabled_later", "denied_before", "added_later"];
    assert_eq!(
        names.map(|name| answer(snapshot.eligibility(name, &principal))),
        [
            (true, "eligible"),
            (true, "eligible"),
            (false, "policy_denied"),
            (false, "not_in_policy"),
        ],
        "the snapshot answers every tool from the policy it was taken from"
    );
    assert_eq!(
        names.map(|name| answer(state.tool_policy_eligibility(name, &principal))),
        [
            (true, "eligible"),
            (false, "policy_disabled"),
            (true, "eligible"),
            (true, "eligible"),
        ],
        "a fresh read answers from the installed policy"
    );
}

#[tokio::test]
async fn exempt_path_returns_ok_without_authz_event() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &["/health"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/health"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(capture.events().is_empty());
}

#[tokio::test]
async fn default_probe_exempt_paths_return_ok_without_authz_event() {
    let (state, capture) = test_state(
        test_policy(DefaultAction::Deny, &[], &[]),
        &["/health", "/version", "/metrics"],
    );
    let router = test_router(state, None);

    for path in ["/health", "/version", "/metrics"] {
        let response = router
            .clone()
            .oneshot(request(Method::GET, path))
            .await
            .expect("request should complete");

        assert_eq!(response.status(), StatusCode::OK);
    }

    assert!(capture.events().is_empty());
}

#[tokio::test]
async fn admin_exempt_path_matches_subpaths_but_not_lookalikes() {
    let (state, capture) = test_state(test_policy(DefaultAction::Deny, &[], &[]), &["/admin"]);
    let router = test_router(state, None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/admin/assets/app.js"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(capture.events().is_empty());

    for path in ["/administrator", "/admin-panel"] {
        let response = router
            .clone()
            .oneshot(request(Method::GET, path))
            .await
            .expect("request should complete");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn mcp_alias_under_exempt_prefix_is_not_exempt_from_rbac() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy(
            DefaultAction::Deny,
            &[("mcp-user", &["admin:mcp:use"])],
            &[route(&["POST"], "/mcp", "admin:mcp:use")],
        ),
        &["/admin"],
        &["/mcp", "/admin/mcp"],
    );

    let denied_response = test_router(state.clone(), None)
        .oneshot(request(Method::POST, "/admin/mcp"))
        .await
        .expect("unauthenticated MCP alias request should complete");

    assert_eq!(denied_response.status(), StatusCode::FORBIDDEN);
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["reason"], json!("missing_principal"));
    assert_eq!(denied.payload["path"], json!("/admin/mcp"));
    assert_eq!(denied.payload["path_prefix"], json!("/mcp"));
    assert_eq!(denied.payload["permission"], json!("admin:mcp:use"));

    let allowed_response = test_router(state, Some(test_principal(&["mcp-user"])))
        .oneshot(request(Method::POST, "/admin/mcp"))
        .await
        .expect("authorized MCP alias request should complete");

    assert_eq!(allowed_response.status(), StatusCode::OK);
    let allowed = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(allowed.payload["path"], json!("/admin/mcp"));
    assert_eq!(allowed.payload["path_prefix"], json!("/mcp"));
    assert_eq!(allowed.payload["permission"], json!("admin:mcp:use"));
}

#[tokio::test]
async fn mcp_alias_subpath_under_exempt_prefix_remains_exempt() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy(DefaultAction::Deny, &[], &[]),
        &["/admin"],
        &["/mcp", "/admin/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/admin/mcp/assets"))
        .await
        .expect("non-MCP subpath request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(capture.events().is_empty());
}

#[tokio::test]
async fn principal_with_required_permission_is_allowed_and_audited() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["path_prefix"], json!("/data"));
    assert_eq!(event.payload["permission"], json!("data:read"));
    assert!(event.actor.is_some());
}

#[tokio::test]
async fn prefixed_mcp_route_does_not_use_broad_public_prefix_permission() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy(
            DefaultAction::Deny,
            &[
                ("base-reader", &["base:read"]),
                ("mcp-user", &["admin:mcp:use"]),
            ],
            &[
                route(&["POST"], "/base", "base:read"),
                route(&["POST"], "/mcp", "admin:mcp:use"),
            ],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );
    let router = test_router(state.clone(), Some(test_principal(&["base-reader"])));

    let response = router
        .clone()
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path"], json!("/base/mcp"));
    assert_eq!(denied.payload["path_prefix"], json!("/mcp"));
    assert_eq!(denied.payload["permission"], json!("admin:mcp:use"));

    let allowed_response = test_router(state, Some(test_principal(&["mcp-user"])))
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request with MCP permission should complete");

    assert_eq!(allowed_response.status(), StatusCode::OK);
    let allowed = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(allowed.payload["path"], json!("/base/mcp"));
    assert_eq!(allowed.payload["path_prefix"], json!("/mcp"));
    assert_eq!(allowed.payload["permission"], json!("admin:mcp:use"));
}

#[tokio::test]
async fn prefixed_mcp_route_canonical_direct_deny_precedes_raw_prefix_allow() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy_with_rules(
            DefaultAction::Allow,
            &[],
            &[],
            &[
                direct_rule(
                    Some("allow-public-prefix"),
                    &["POST"],
                    "/base/**",
                    RuleAction::Allow,
                ),
                direct_rule(
                    Some("deny-canonical-mcp"),
                    &["POST"],
                    "/mcp",
                    RuleAction::Deny,
                ),
            ],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("deny-canonical-mcp")
    );

    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path"], json!("/base/mcp"));
    assert_eq!(
        denied.payload["matched_rule_id"],
        json!("deny-canonical-mcp")
    );
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.payload["matched_rule_id"] == json!("allow-public-prefix")));
}

#[tokio::test]
async fn prefixed_mcp_route_canonical_shadow_precedes_raw_prefix_allow() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[
                direct_rule(
                    Some("allow-public-prefix"),
                    &["POST"],
                    "/base/**",
                    RuleAction::Allow,
                ),
                direct_rule(
                    Some("shadow-canonical-mcp"),
                    &["POST"],
                    "/mcp",
                    RuleAction::Shadow,
                ),
            ],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::WouldDeny);
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("shadow-canonical-mcp")
    );

    let shadow = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(shadow.payload["path"], json!("/base/mcp"));
    assert_eq!(
        shadow.payload["matched_rule_id"],
        json!("shadow-canonical-mcp")
    );
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.payload["matched_rule_id"] == json!("allow-public-prefix")));
}

#[tokio::test]
async fn prefixed_mcp_route_raw_direct_deny_precedes_canonical_allow() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[
                direct_rule(
                    Some("allow-canonical-mcp"),
                    &["POST"],
                    "/mcp",
                    RuleAction::Allow,
                ),
                direct_rule(
                    Some("deny-public-alias"),
                    &["POST"],
                    "/base/**",
                    RuleAction::Deny,
                ),
            ],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("deny-public-alias")
    );

    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path"], json!("/base/mcp"));
    assert_eq!(
        denied.payload["matched_rule_id"],
        json!("deny-public-alias")
    );
}

#[tokio::test]
async fn prefixed_mcp_route_raw_direct_deny_precedes_canonical_shadow() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[
                direct_rule(
                    Some("shadow-canonical-mcp"),
                    &["POST"],
                    "/mcp",
                    RuleAction::Shadow,
                ),
                direct_rule(
                    Some("deny-exact-alias"),
                    &["POST"],
                    "/base/mcp",
                    RuleAction::Deny,
                ),
            ],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("deny-exact-alias")
    );

    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path"], json!("/base/mcp"));
    assert_eq!(denied.payload["matched_rule_id"], json!("deny-exact-alias"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.payload["matched_rule_id"] == json!("shadow-canonical-mcp")));
}

#[tokio::test]
async fn prefixed_mcp_route_uses_raw_direct_rule_when_canonical_has_no_match() {
    let (state, capture) = test_state_with_mcp_route_paths(
        test_policy_with_rules(
            DefaultAction::Allow,
            &[],
            &[],
            &[direct_rule(
                Some("deny-exact-alias"),
                &["POST"],
                "/base/mcp",
                RuleAction::Deny,
            )],
        ),
        &[],
        &["/mcp", "/base/mcp"],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::POST, "/base/mcp"))
        .await
        .expect("prefixed MCP request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("deny-exact-alias")
    );

    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path"], json!("/base/mcp"));
    assert_eq!(denied.payload["matched_rule_id"], json!("deny-exact-alias"));
}

#[tokio::test]
async fn principal_without_required_permission_is_denied_without_leaking_permission() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/admin", "admin:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/admin/settings"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = body_string(response).await;
    assert_eq!(body, r#"{"error":"forbidden"}"#);
    assert!(!body.contains("admin:read"));

    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("missing_permission"));
    assert_eq!(event.payload["permission"], json!("admin:read"));
    assert_eq!(event.payload["path"], json!("/admin/settings"));
    assert!(event.actor.is_some());
}

#[tokio::test]
async fn admin_wildcard_role_is_allowed_on_any_matched_route() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("admin", &["*"])],
            &[route(&[], "/admin", "admin:write")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["admin"])))
        .oneshot(request(Method::DELETE, "/admin/settings"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["permission"], json!("admin:write"));
}

#[tokio::test]
async fn missing_principal_on_matching_route_fails_closed() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("missing_principal"));
    assert!(event.actor.is_none());
}

#[tokio::test]
async fn global_shadow_mode_forwards_matched_rule_denial_and_emits_would_deny() {
    let (state, capture) = test_state(
        test_policy_with_enforcement(
            DefaultAction::Deny,
            EnforcementMode::Shadow,
            &[("reader", &["data:read"])],
            &[route(&[], "/admin", "admin:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/admin/settings"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::WouldDeny);
    assert_eq!(decision.reason, "missing_permission");
    assert_eq!(decision.path_prefix.as_deref(), Some("/admin"));
    assert_eq!(decision.permission.as_deref(), Some("admin:read"));

    let event = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(event.payload["reason"], json!("missing_permission"));
    assert_eq!(event.payload["path_prefix"], json!("/admin"));
    assert_eq!(event.payload["permission"], json!("admin:read"));
    assert_eq!(event.payload["path"], json!("/admin/settings"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_DENIED));
}

#[tokio::test]
async fn global_shadow_mode_forwards_default_deny_and_emits_would_deny() {
    let (state, capture) = test_state(
        test_policy_with_enforcement(
            DefaultAction::Deny,
            EnforcementMode::Shadow,
            &[("reader", &["data:read"])],
            &[],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::WouldDeny);
    assert_eq!(decision.reason, "default_deny");
    assert!(decision.path_prefix.is_none());
    assert!(decision.permission.is_none());

    let event = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(event.payload["reason"], json!("default_deny"));
    assert_eq!(event.payload["path"], json!("/unmatched"));
    assert!(event.payload.get("path_prefix").is_none());
    assert!(event.payload.get("permission").is_none());
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_DENIED));
}

#[tokio::test]
async fn rule_shadow_override_forwards_only_that_rule_when_global_mode_enforces() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[
                route_with_enforcement(
                    &[],
                    "/shadow",
                    "shadow:read",
                    Some(EnforcementMode::Shadow),
                ),
                route(&[], "/strict", "strict:read"),
            ],
        ),
        &[],
    );
    let router = test_router(state, Some(test_principal(&["reader"])));

    let shadow_response = router
        .clone()
        .oneshot(request(Method::GET, "/shadow/item"))
        .await
        .expect("request should complete");
    assert_eq!(shadow_response.status(), StatusCode::OK);
    assert_eq!(
        shadow_response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .outcome,
        PolicyDecisionOutcome::WouldDeny
    );

    let strict_response = router
        .oneshot(request(Method::GET, "/strict/item"))
        .await
        .expect("request should complete");
    assert_eq!(strict_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        strict_response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .outcome,
        PolicyDecisionOutcome::Denied
    );

    let would_deny = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(would_deny.payload["path_prefix"], json!("/shadow"));
    assert_eq!(would_deny.payload["permission"], json!("shadow:read"));
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["path_prefix"], json!("/strict"));
    assert_eq!(denied.payload["permission"], json!("strict:read"));
}

#[tokio::test]
async fn rule_enforce_override_blocks_when_global_mode_is_shadow() {
    let (state, capture) = test_state(
        test_policy_with_enforcement(
            DefaultAction::Deny,
            EnforcementMode::Shadow,
            &[("reader", &["data:read"])],
            &[route_with_enforcement(
                &[],
                "/strict",
                "strict:read",
                Some(EnforcementMode::Enforce),
            )],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/strict/item"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .outcome,
        PolicyDecisionOutcome::Denied
    );

    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["path_prefix"], json!("/strict"));
    assert_eq!(event.payload["permission"], json!("strict:read"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_WOULD_DENY));
}

#[tokio::test]
async fn shadow_mode_does_not_change_allowed_matched_rule_path() {
    let (state, capture) = test_state(
        test_policy_with_enforcement(
            DefaultAction::Deny,
            EnforcementMode::Shadow,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .outcome,
        PolicyDecisionOutcome::Allowed
    );
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["path_prefix"], json!("/data"));
    assert_eq!(event.payload["permission"], json!("data:read"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_WOULD_DENY));
}

#[tokio::test]
async fn direct_allow_rule_takes_precedence_over_route_and_default_deny() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/direct", "admin:read")],
            &[direct_rule(
                Some("allow-public-direct"),
                &["GET"],
                "/direct/**",
                RuleAction::Allow,
            )],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/direct/report"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Allowed);
    assert_eq!(decision.reason, "matched_rule");
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("allow-public-direct")
    );
    assert!(decision.permission.is_none());
    assert!(decision.path_prefix.is_none());

    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(
        event.payload["matched_rule_id"],
        json!("allow-public-direct")
    );
    assert_eq!(event.payload["reason"], json!("matched_rule"));
    assert!(event.payload.get("permission").is_none());
    assert!(event.payload.get("path_prefix").is_none());
}

#[tokio::test]
async fn direct_deny_rule_takes_precedence_over_route_allow() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
            &[direct_rule(
                Some("deny-data-direct"),
                &["GET"],
                "/data/**",
                RuleAction::Deny,
            )],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/report"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(decision.reason, "matched_rule");
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("deny-data-direct")
    );
    assert!(decision.permission.is_none());
    assert!(decision.path_prefix.is_none());

    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["matched_rule_id"], json!("deny-data-direct"));
    assert_eq!(event.payload["reason"], json!("matched_rule"));
    assert!(event.payload.get("permission").is_none());
    assert!(event.payload.get("path_prefix").is_none());
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_ALLOWED));
}

#[tokio::test]
async fn direct_shadow_rule_emits_would_deny_and_forwards() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Allow,
            &[],
            &[],
            &[direct_rule(
                Some("shadow-admin-direct"),
                &["GET"],
                "/admin/**",
                RuleAction::Shadow,
            )],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/admin/report"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::WouldDeny);
    assert_eq!(decision.reason, "matched_rule");
    assert_eq!(
        decision.matched_rule_id.as_deref(),
        Some("shadow-admin-direct")
    );

    let event = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(
        event.payload["matched_rule_id"],
        json!("shadow-admin-direct")
    );
    assert_eq!(event.payload["reason"], json!("matched_rule"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_DENIED));
}

/// A shadow rule observes and never opens access: on a path the policy
/// refuses without it, the refusal stands and the rule is recorded beside it.
#[tokio::test]
async fn a_shadow_rule_does_not_let_through_what_the_policy_denies_by_default() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[direct_rule(
                Some("shadow-admin-direct"),
                &["GET"],
                "/admin/**",
                RuleAction::Shadow,
            )],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/admin/report"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(decision.reason, "default_deny");
    assert!(decision.matched_rule_id.is_none());

    let observed = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(
        observed.payload["matched_rule_id"],
        json!("shadow-admin-direct")
    );
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["reason"], json!("default_deny"));
}

/// A shadow rule above a deny does not keep the deny from deciding.
#[tokio::test]
async fn a_deny_below_a_shadow_rule_still_denies_and_both_are_recorded() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Allow,
            &[],
            &[],
            &[
                direct_rule(
                    Some("first-shadow"),
                    &["GET"],
                    "/admin/**",
                    RuleAction::Shadow,
                ),
                direct_rule(Some("second-deny"), &["GET"], "/admin/**", RuleAction::Deny),
            ],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/admin/settings"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(decision.matched_rule_id.as_deref(), Some("second-deny"));

    let observed = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(observed.payload["matched_rule_id"], json!("first-shadow"));
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["matched_rule_id"], json!("second-deny"));
}

/// Source order still decides among the rules that enforce, and a shadow
/// rule above an allow stands: the request is forwarded either way.
#[tokio::test]
async fn a_shadow_rule_above_an_allow_is_the_recorded_decision() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[
                direct_rule(
                    Some("first-shadow"),
                    &["GET"],
                    "/admin/**",
                    RuleAction::Shadow,
                ),
                direct_rule(
                    Some("second-allow"),
                    &["GET"],
                    "/admin/**",
                    RuleAction::Allow,
                ),
            ],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/admin/settings"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::WouldDeny);
    assert_eq!(decision.matched_rule_id.as_deref(), Some("first-shadow"));

    let event = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(event.payload["matched_rule_id"], json!("first-shadow"));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.payload["matched_rule_id"] == json!("second-allow")));
    assert!(!capture
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_DENIED));
}

#[tokio::test]
async fn direct_rule_without_id_records_index_fallback() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[],
            &[],
            &[direct_rule(None, &["GET"], "/public/**", RuleAction::Allow)],
        ),
        &[],
    );

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/public/status"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.matched_rule_id.as_deref(), Some("0"));

    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["matched_rule_id"], json!("0"));
}

#[tokio::test]
async fn unmatched_direct_rules_fall_through_to_routes_and_default_action() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
            &[direct_rule(
                Some("admin-only-direct"),
                &["GET"],
                "/admin/**",
                RuleAction::Deny,
            )],
        ),
        &[],
    );
    let router = test_router(state, Some(test_principal(&["reader"])));

    let route_response = router
        .clone()
        .oneshot(request(Method::GET, "/data/report"))
        .await
        .expect("route request should complete");
    assert_eq!(route_response.status(), StatusCode::OK);
    let route_decision = route_response
        .extensions()
        .get::<PolicyDecision>()
        .expect("route policy decision should be attached");
    assert_eq!(route_decision.outcome, PolicyDecisionOutcome::Allowed);
    assert_eq!(route_decision.permission.as_deref(), Some("data:read"));
    assert_eq!(route_decision.path_prefix.as_deref(), Some("/data"));
    assert!(route_decision.matched_rule_id.is_none());

    let default_response = router
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("default request should complete");
    assert_eq!(default_response.status(), StatusCode::FORBIDDEN);
    let default_decision = default_response
        .extensions()
        .get::<PolicyDecision>()
        .expect("default policy decision should be attached");
    assert_eq!(default_decision.reason, "default_deny");
    assert!(default_decision.permission.is_none());
    assert!(default_decision.path_prefix.is_none());
    assert!(default_decision.matched_rule_id.is_none());

    let allowed = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(allowed.payload["permission"], json!("data:read"));
    assert!(allowed.payload.get("matched_rule_id").is_none());
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["reason"], json!("default_deny"));
    assert!(denied.payload.get("matched_rule_id").is_none());
}

#[tokio::test]
async fn same_path_on_different_upstream_hosts_uses_host_bound_permissions() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"]), ("admin", &["admin:read"])],
            &[
                host_route(&["GET"], &["admin.example.test"], "/data", "admin:read"),
                route(&["GET"], "/data", "data:read"),
            ],
        ),
        &[],
    );
    let denied = test_router(state.clone(), Some(test_principal(&["reader"])))
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test:443",
        ))
        .await
        .expect("host-qualified request should complete");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied_decision = denied
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(denied_decision.reason, "missing_permission");
    assert_eq!(denied_decision.permission.as_deref(), Some("admin:read"));

    let host_allowed = test_router(state.clone(), Some(test_principal(&["admin"])))
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "ADMIN.EXAMPLE.TEST",
        ))
        .await
        .expect("authorized host-qualified request should complete");
    assert_eq!(host_allowed.status(), StatusCode::OK);
    assert_eq!(
        host_allowed
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .permission
            .as_deref(),
        Some("admin:read")
    );

    let allowed = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request_with_host(
            Method::GET,
            "/data/report",
            "public.example.test",
        ))
        .await
        .expect("path-only upstream request should complete");
    assert_eq!(allowed.status(), StatusCode::OK);
    let allowed_decision = allowed
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(allowed_decision.permission.as_deref(), Some("data:read"));

    assert_eq!(
        captured_event(&capture, AUTHZ_DENIED).await.payload["permission"],
        json!("admin:read")
    );
    assert_eventually(Duration::from_secs(1), || {
        let events = capture.events();
        ["admin:read", "data:read"].iter().all(|permission| {
            events.iter().any(|event| {
                event.event_type == AUTHZ_ALLOWED
                    && event.payload["permission"] == json!(permission)
            })
        })
    });
    let events = capture.events();
    assert!(events.iter().any(|event| {
        event.event_type == AUTHZ_ALLOWED && event.payload["permission"] == json!("admin:read")
    }));
    assert!(events.iter().any(|event| {
        event.event_type == AUTHZ_ALLOWED && event.payload["permission"] == json!("data:read")
    }));
}

#[tokio::test]
async fn host_qualified_proxy_binding_applies_on_rbac_exempt_path() {
    let (state, capture) = test_state(test_policy(DefaultAction::Allow, &[], &[]), &["/data"]);

    let response = test_router(state, None)
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("host-qualified exempt request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.reason, "host_policy_required");
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("host_policy_required"));
    assert_eq!(event.payload["upstream_host"], json!("admin.example.test"));
    assert_eq!(
        event.payload["upstream_origin"],
        json!("https://upstream.example.test")
    );
}

#[tokio::test]
async fn direct_shadow_keeps_telemetry_before_host_bound_route_allows() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[("admin", &["admin:read"])],
            &[host_route(
                &["GET"],
                &["admin.example.test"],
                "/data",
                "admin:read",
            )],
            &[direct_rule(
                Some("shadow-data"),
                &["GET"],
                "/data/**",
                RuleAction::Shadow,
            )],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["admin"])))
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("host-qualified shadow request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Allowed);
    assert_eq!(decision.permission.as_deref(), Some("admin:read"));
    let shadow = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(shadow.payload["matched_rule_id"], json!("shadow-data"));
    let allowed = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(allowed.payload["permission"], json!("admin:read"));
}

#[tokio::test]
async fn direct_shadow_keeps_telemetry_when_later_deny_blocks_host_route() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Deny,
            &[("admin", &["admin:read"])],
            &[host_route(
                &["GET"],
                &["admin.example.test"],
                "/data",
                "admin:read",
            )],
            &[
                direct_rule(
                    Some("shadow-data"),
                    &["GET"],
                    "/data/**",
                    RuleAction::Shadow,
                ),
                direct_rule(Some("deny-data"), &["GET"], "/data/**", RuleAction::Deny),
            ],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["admin"])))
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("host-qualified shadow request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(decision.matched_rule_id.as_deref(), Some("deny-data"));
    let shadow = captured_event(&capture, AUTHZ_WOULD_DENY).await;
    assert_eq!(shadow.payload["matched_rule_id"], json!("shadow-data"));
    let denied = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(denied.payload["matched_rule_id"], json!("deny-data"));
}

#[tokio::test]
async fn policy_reload_adds_and_removes_live_host_bindings() {
    let host_policy = test_policy(
        DefaultAction::Deny,
        &[("admin", &["admin:read"])],
        &[host_route(
            &["GET"],
            &["admin.example.test"],
            "/data",
            "admin:read",
        )],
    );
    let policy_file = TempPolicyFile::new(
        &serde_json::to_string(&host_policy).expect("host policy should serialize"),
    );
    let (state, _capture) = test_state(host_policy.clone(), &[]);
    let router = test_router(state.clone(), Some(test_principal(&["admin"])));

    let allowed = router
        .clone()
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("initial host-bound request should complete");
    assert_eq!(allowed.status(), StatusCode::OK);

    let unbound_policy = test_policy(
        DefaultAction::Allow,
        &[("admin", &["admin:read"])],
        &[route(&["GET"], "/data", "admin:read")],
    );
    policy_file
        .write(&serde_json::to_string(&unbound_policy).expect("unbound policy should serialize"));
    reload_policy_from_file(&state, policy_file.path())
        .await
        .expect("removing the host binding should reload");
    let denied = router
        .clone()
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("request after removing host binding should complete");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        denied
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .reason,
        "host_policy_required"
    );

    policy_file.write(&serde_json::to_string(&host_policy).expect("host policy should serialize"));
    reload_policy_from_file(&state, policy_file.path())
        .await
        .expect("restoring the host binding should reload");
    let restored = router
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("request after restoring host binding should complete");
    assert_eq!(restored.status(), StatusCode::OK);
}

#[tokio::test]
async fn broad_allow_and_default_allow_cannot_authorize_host_qualified_upstream() {
    for action in [RuleAction::Allow, RuleAction::Shadow] {
        let (state, capture) = test_state(
            test_policy_with_rules(
                DefaultAction::Allow,
                &[],
                &[],
                &[direct_rule(Some("broad-rule"), &["GET"], "/**", action)],
            ),
            &[],
        );
        let response = test_router(state, None)
            .oneshot(proxy_request(
                Method::GET,
                "/data/report",
                "admin.example.test",
            ))
            .await
            .expect("host-qualified request should complete");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let decision = response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached");
        assert_eq!(decision.reason, "host_policy_required");
        assert!(decision.matched_rule_id.is_none());
        let event = captured_event(&capture, AUTHZ_DENIED).await;
        assert_eq!(event.payload["reason"], json!("host_policy_required"));
    }
}

#[tokio::test]
async fn direct_deny_still_applies_to_host_qualified_upstream() {
    let (state, capture) = test_state(
        test_policy_with_rules(
            DefaultAction::Allow,
            &[],
            &[],
            &[
                direct_rule(Some("broad-allow"), &["GET"], "/**", RuleAction::Allow),
                direct_rule(
                    Some("deny-admin-host"),
                    &["GET"],
                    "/data/**",
                    RuleAction::Deny,
                ),
            ],
        ),
        &[],
    );
    let response = test_router(state, None)
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("host-qualified request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .expect("policy decision should be attached");
    assert_eq!(decision.reason, "matched_rule");
    assert_eq!(decision.matched_rule_id.as_deref(), Some("deny-admin-host"));
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["matched_rule_id"], json!("deny-admin-host"));
}

#[tokio::test]
async fn absent_and_empty_rules_lists_have_identical_route_behavior() {
    let absent_file = TempPolicyFile::new(&route_policy_document_without_rules());
    let empty_file = TempPolicyFile::new(&route_policy_document_with_empty_rules());
    let absent_policy =
        Policy::from_file(absent_file.path()).expect("absent-rules policy should parse");
    let empty_policy =
        Policy::from_file(empty_file.path()).expect("empty-rules policy should parse");

    let absent_route = behavior_snapshot(absent_policy.clone(), "/data/report").await;
    let empty_route = behavior_snapshot(empty_policy.clone(), "/data/report").await;
    let absent_default = behavior_snapshot(absent_policy, "/unmatched").await;
    let empty_default = behavior_snapshot(empty_policy, "/unmatched").await;

    assert_eq!(empty_route, absent_route);
    assert_eq!(empty_default, absent_default);
    assert!(absent_route.decision.matched_rule_id.is_none());
    assert!(absent_route.event_payload.get("matched_rule_id").is_none());
    assert!(absent_default.decision.matched_rule_id.is_none());
    assert!(absent_default
        .event_payload
        .get("matched_rule_id")
        .is_none());
}

#[test]
fn route_prefix_matches_only_at_segment_boundary() {
    let routes = vec![
        route(&[], "/data", "data:read"),
        route(&[], "/database", "database:read"),
        route(&[], "/data-export", "data:export"),
    ];

    let rule = matching_route(&routes, &Method::GET, "/data").expect("rule should match");
    assert_eq!(rule.path_prefix, "/data");

    let rule = matching_route(&routes, &Method::GET, "/data/report").expect("rule should match");
    assert_eq!(rule.path_prefix, "/data");

    let rule = matching_route(&routes, &Method::GET, "/database").expect("rule should match");
    assert_eq!(rule.path_prefix, "/database");

    let rule = matching_route(&routes, &Method::GET, "/data-export").expect("rule should match");
    assert_eq!(rule.path_prefix, "/data-export");
}

#[tokio::test]
async fn unsafe_paths_fail_closed_with_unsafe_path_reason() {
    for path in [
        "/data/../admin",
        "/data/..\\admin",
        "/%61dmin",
        "/a/./b",
        "/data/..;/admin",
        "/admin;x/secrets",
    ] {
        let (state, capture) = test_state(
            test_policy(
                DefaultAction::Allow,
                &[("reader", &["data:read"])],
                &[route(&[], "/data", "data:read")],
            ),
            &[],
        );

        let response = test_router(state, Some(test_principal(&["reader"])))
            .oneshot(request(Method::GET, path))
            .await
            .expect("request should complete");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let event = captured_event(&capture, AUTHZ_DENIED).await;
        assert_eq!(event.payload["reason"], json!("unsafe_path"));
        assert_eq!(event.payload["path"], json!(path));
    }
}

#[tokio::test]
async fn an_unsafe_path_on_a_proxied_route_tells_the_caller_why() {
    let body = axum::body::to_bytes(unsafe_path_forbidden().into_body(), usize::MAX)
        .await
        .expect("body should read");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("body should be JSON");
    assert_eq!(body["error"], json!("forbidden"));
    assert_eq!(body["reason"], json!("unsafe_path"));
    assert!(body["detail"].is_string());

    // Only an unsafe path on a proxied route is explained; the gateway's own
    // routes and every other reason keep the bare body.
    for (reason, proxied, explained) in [
        ("unsafe_path", true, true),
        ("unsafe_path", false, false),
        ("default_deny", true, false),
    ] {
        let (state, _capture) = test_state(test_policy(DefaultAction::Deny, &[], &[]), &[]);
        let receipt = state.audit.record(AuditEvent::new(
            AUTHZ_DENIED,
            "request",
            "127.0.0.1",
            None,
            json!({}),
        ));
        let response = RecordedRefusal::forbidden(&state.audit, receipt, reason)
            .explained_to(proxied)
            .answer()
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should read");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("body should be JSON");
        assert_eq!(
            body.get("reason").is_some(),
            explained,
            "{reason} {proxied}"
        );
    }
}

#[tokio::test]
async fn safe_paths_continue_to_normal_rule_evaluation() {
    let (state, capture) = test_state(test_policy(DefaultAction::Deny, &[], &[]), &[]);

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/file.json"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("default_deny"));
    assert_eq!(event.payload["path"], json!("/file.json"));

    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/report"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["path_prefix"], json!("/data"));
    assert_eq!(event.payload["path"], json!("/data/report"));
}

#[tokio::test]
async fn unmatched_route_with_default_deny_is_denied_and_audited() {
    let (state, capture) = test_state(
        test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("default_deny"));
    assert_eq!(event.payload["path"], json!("/unmatched"));
}

#[tokio::test]
async fn unmatched_route_with_default_allow_is_allowed_and_audited() {
    let (state, capture) = test_state(test_policy(DefaultAction::Allow, &[], &[]), &[]);

    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["reason"], json!("default_allow"));
    assert_eq!(event.payload["default_allow"], json!(true));
    assert_eq!(event.payload["path"], json!("/unmatched"));
    assert!(event.actor.is_none());
}

#[tokio::test]
async fn invalid_policy_reload_is_rejected_and_old_policy_still_serves() {
    let file = TempPolicyFile::new(&default_policy_document("allow"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    let router = test_router(state.clone(), None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete before reload");
    assert_eq!(response.status(), StatusCode::OK);

    file.write(r#"{ "schema_version": "#);
    let error = reload_policy_from_file(&state, file.path())
        .await
        .expect_err("invalid policy reload should be rejected");

    assert!(
        error.to_string().contains("failed to parse policy file"),
        "unexpected reload error: {error}"
    );

    let response = router
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete after rejected reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .reason,
        "default_allow"
    );
}

#[tokio::test]
async fn policy_reload_waits_for_the_policy_write_guard() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial = Policy::from_file(file.path()).expect("initial policy should parse");
    let (state, _capture) = test_state(initial, &[]);
    file.write(&default_policy_document("allow"));

    let guard = state.policy_write_guard().await;
    let reload_state = state.clone();
    let reload_path = file.path().to_owned();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let reload = tokio::spawn(async move {
        let _ = started_tx.send(());
        reload_policy_from_file(&reload_state, reload_path).await
    });

    started_rx.await.expect("reload task should start");
    tokio::task::yield_now().await;
    assert!(
        !reload.is_finished(),
        "reload must wait while another policy writer owns the lane"
    );
    assert_eq!(state.current_policy().default_action, DefaultAction::Deny);

    drop(guard);
    tokio::time::timeout(Duration::from_secs(1), reload)
        .await
        .expect("reload should finish after the guard is released")
        .expect("reload task should join")
        .expect("valid policy reload should succeed");
    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
}

#[test]
fn current_egress_policy_reflects_live_policy() {
    let file = TempPolicyFile::new(&egress_policy_document("deny", "initial.example.test"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);

    assert_eq!(
        state.current_egress_policy(),
        EgressPolicy {
            hosts: vec!["initial.example.test".to_owned()],
            ..EgressPolicy::default()
        }
    );
}

#[tokio::test]
async fn reload_rejected_when_egress_section_changes() {
    let file = TempPolicyFile::new(&egress_policy_document("deny", "initial.example.test"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);

    file.write(&egress_policy_document("allow", "replacement.example.test"));
    let error = reload_policy_from_file(&state, file.path())
        .await
        .expect_err("egress-changing reload should be rejected");

    assert!(matches!(error, PolicyError::EgressReloadRejected));
    assert!(error.to_string().contains("restart"));
    assert_eq!(state.current_policy().default_action, DefaultAction::Deny);
    assert_eq!(
        state.current_egress_policy().hosts,
        vec!["initial.example.test".to_owned()]
    );
}

#[tokio::test]
async fn reload_accepted_when_egress_section_is_unchanged() {
    let file = TempPolicyFile::new(&egress_policy_document("deny", "unchanged.example.test"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);

    file.write(&egress_policy_document("allow", "unchanged.example.test"));
    reload_policy_from_file(&state, file.path())
        .await
        .expect("RBAC-only reload should be accepted when egress is unchanged");

    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
    assert_eq!(
        state.current_egress_policy().hosts,
        vec!["unchanged.example.test".to_owned()]
    );
}

#[tokio::test]
async fn reload_accepted_when_both_policies_have_empty_egress() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);

    file.write(&default_policy_document("allow"));
    reload_policy_from_file(&state, file.path())
        .await
        .expect("RBAC-only reload should be accepted for empty egress policies");

    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
    assert_eq!(state.current_egress_policy(), EgressPolicy::default());
}

#[tokio::test]
async fn valid_policy_reload_updates_default_action() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    let router = test_router(state.clone(), None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete before reload");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    file.write(&default_policy_document("allow"));
    reload_policy_from_file(&state, file.path())
        .await
        .expect("valid policy reload should succeed");

    let response = router
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete after reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .reason,
        "default_allow"
    );
}

#[tokio::test]
async fn valid_policy_reload_swaps_routes_and_engine_together() {
    let file = TempPolicyFile::new(&swap_policy_document("old:read"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    let router = test_router(state.clone(), Some(test_principal(&["user"])));

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/swap/item"))
        .await
        .expect("request should complete before reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .permission
            .as_deref(),
        Some("old:read")
    );

    file.write(&swap_policy_document("new:read"));
    reload_policy_from_file(&state, file.path())
        .await
        .expect("valid policy reload should succeed");

    let response = router
        .oneshot(request(Method::GET, "/swap/item"))
        .await
        .expect("request should complete after reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .permission
            .as_deref(),
        Some("new:read")
    );
}

#[tokio::test]
async fn valid_policy_reload_swaps_direct_rule_matcher_together() {
    let file = TempPolicyFile::new(&direct_rule_policy_document("old-deny", "deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    let router = test_router(state.clone(), None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/swap/item"))
        .await
        .expect("request should complete before reload");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .matched_rule_id
            .as_deref(),
        Some("old-deny")
    );

    file.write(&direct_rule_policy_document("new-allow", "allow"));
    reload_policy_from_file(&state, file.path())
        .await
        .expect("valid policy reload should succeed");

    let response = router
        .oneshot(request(Method::GET, "/swap/item"))
        .await
        .expect("request should complete after reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .matched_rule_id
            .as_deref(),
        Some("new-allow")
    );
}

#[tokio::test]
async fn file_watch_reload_applies_valid_policy_update() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    spawn_policy_reload_tasks(file.path().to_owned(), state.clone())
        .expect("policy file watcher should start");
    let router = test_router(state, None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete before reload");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    file.write(&default_policy_document("allow"));
    wait_for_status(router, "/unmatched", StatusCode::OK).await;
}

#[tokio::test]
async fn file_watch_reload_applies_policy_persisted_atomically() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    spawn_policy_reload_tasks(file.path().to_owned(), state.clone())
        .expect("policy file watcher should start");
    let router = test_router(state, None);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete before persisted reload");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let persisted_policy = test_policy(DefaultAction::Allow, &[], &[]);
    persisted_policy
        .persist_to_file(file.path())
        .expect("policy should persist atomically");

    wait_for_status(router, "/unmatched", StatusCode::OK).await;
}

#[tokio::test]
async fn file_watch_invalid_update_keeps_old_policy_and_accepts_later_valid_update() {
    let file = TempPolicyFile::new(&default_policy_document("allow"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    spawn_policy_reload_tasks(file.path().to_owned(), state.clone())
        .expect("policy file watcher should start");
    let router = test_router(state, None);

    file.write(r#"{ "schema_version": "#);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/unmatched"))
        .await
        .expect("request should complete after rejected watched reload");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .expect("policy decision should be attached")
            .reason,
        "default_allow"
    );

    file.write(&default_policy_document("deny"));
    wait_for_status(router, "/unmatched", StatusCode::FORBIDDEN).await;
}

/// Required authority evidence refuses a standalone file reload (issue
/// #425, PR 4): the gate audits the refusal and the active policy stays;
/// best effort, and a reload with no gate, reload as before.
#[tokio::test]
async fn required_authority_evidence_refuses_a_policy_file_reload_and_keeps_the_policy() {
    use crate::authority_events::required::{AuthorityEvidenceGate, BackgroundEvidenceGate};
    use crate::config::{AuthorityEvidenceDurability, StateBackend};

    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _state_capture) = test_state(initial_policy, &[]);
    let capture = CaptureSink::new();
    let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
    let required = BackgroundEvidenceGate::new(
        AuthorityEvidenceGate::new(AuthorityEvidenceDurability::Required, StateBackend::Sqlite),
        audit.clone(),
    );
    file.write(&default_policy_document("allow"));

    for trigger in ["file_watch", "signal"] {
        assert!(
            !reload_policy_file_if_admitted(&state, file.path(), Some(&required), trigger).await
        );
        assert_eq!(state.current_policy().default_action, DefaultAction::Deny);
    }
    let refusals = || {
        capture
            .events()
            .into_iter()
            .filter(|event| {
                event.event_type == crate::audit::event::AUTHORITY_EVIDENCE_OPERATION_REFUSED
            })
            .map(|event| event.payload)
            .collect::<Vec<_>>()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while refusals().len() < 2 {
        assert!(Instant::now() < deadline, "both refusals are audited");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for (payload, trigger) in refusals().iter().zip(["file_watch", "signal"]) {
        assert_eq!(payload["operation"], json!("policy.file_reload"));
        assert_eq!(payload["trigger"], json!(trigger));
        assert_eq!(payload["deployment_mode"], json!("standalone"));
    }

    let best_effort = BackgroundEvidenceGate::new(AuthorityEvidenceGate::best_effort(), audit);
    assert!(
        reload_policy_file_if_admitted(&state, file.path(), Some(&best_effort), "signal").await
    );
    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
    file.write(&default_policy_document("deny"));
    assert!(reload_policy_file_if_admitted(&state, file.path(), None, "file_watch").await);
    assert_eq!(state.current_policy().default_action, DefaultAction::Deny);
}

/// An edit to the policy file bypasses the admin API and its
/// `policy.changed` record, so the reload itself is audited: once per real
/// change with both ETags, never for a reload that finds the file already
/// live, and with a failure record when the file is refused.
#[test]
fn policy_file_reloads_are_counted_by_outcome() {
    let recorder = crate::audit::sink::tests::CountingRecorder::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    ::metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let file = TempPolicyFile::new(&default_policy_document("deny"));
            let initial = Policy::from_file(file.path()).expect("initial policy parses");
            let (state, _capture) = test_state(initial, &[]);
            assert!(reload_policy_file_if_admitted(&state, file.path(), None, "signal").await);
            file.write(&default_policy_document("allow"));
            assert!(reload_policy_file_if_admitted(&state, file.path(), None, "signal").await);
            file.write("{ not a policy");
            assert!(!reload_policy_file_if_admitted(&state, file.path(), None, "signal").await);
        });
    });
    let count = |outcome| {
        recorder.count(
            crate::metrics::POLICY_FILE_RELOADS_TOTAL,
            &[("outcome", outcome)],
        )
    };
    assert_eq!(
        (count("unchanged"), count("applied"), count("failed")),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn a_policy_file_reload_that_changes_the_live_policy_is_audited() {
    let file = TempPolicyFile::new(&default_policy_document("deny"));
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let deny_etag = crate::admin_policy::policy_etag(&initial_policy).expect("etag");
    let (state, capture) = test_state(initial_policy, &[]);
    let of_type = |event_type: &'static str| {
        capture
            .events()
            .into_iter()
            .filter(|event| event.event_type == event_type)
            .collect::<Vec<_>>()
    };
    let wait_for = |event_type: &'static str, count: usize| {
        let capture = capture.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let seen = capture
                    .events()
                    .into_iter()
                    .filter(|event| event.event_type == event_type)
                    .count();
                if seen >= count {
                    return;
                }
                assert!(Instant::now() < deadline, "{event_type} is audited");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };

    // Unchanged file: the reload an admin write triggers. Nothing to record.
    assert!(reload_policy_file_if_admitted(&state, file.path(), None, "file_watch").await);

    file.write(&default_policy_document("allow"));
    assert!(reload_policy_file_if_admitted(&state, file.path(), None, "file_watch").await);
    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
    wait_for(crate::audit::event::POLICY_FILE_RELOADED, 1).await;
    let allow_etag = crate::admin_policy::policy_etag(&state.current_policy()).expect("etag");
    let reloaded = of_type(crate::audit::event::POLICY_FILE_RELOADED);
    assert_eq!(reloaded.len(), 1, "the unchanged reload recorded nothing");
    let payload = &reloaded[0].payload;
    assert_eq!(payload["trigger"], json!("file_watch"));
    assert_eq!(payload["outcome"], json!("success"));
    assert_eq!(payload["previous_etag"], json!(deny_etag));
    assert_eq!(payload["etag"], json!(allow_etag));
    assert_ne!(payload["previous_etag"], payload["etag"]);
    assert_eq!(payload["default_action"], json!("allow"));
    assert_eq!(
        payload["policy_file"],
        json!(file.path().display().to_string())
    );
    assert!(reloaded[0].actor.is_none());

    file.write("{ not a policy");
    assert!(!reload_policy_file_if_admitted(&state, file.path(), None, "signal").await);
    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
    wait_for(crate::audit::event::POLICY_FILE_RELOAD_FAILED, 1).await;
    let failed = of_type(crate::audit::event::POLICY_FILE_RELOAD_FAILED);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].payload["trigger"], json!("signal"));
    assert_eq!(failed[0].payload["outcome"], json!("failure"));
    assert!(failed[0].payload["reason"].is_string());
    assert_eq!(of_type(crate::audit::event::POLICY_FILE_RELOADED).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_complete_during_policy_swaps() {
    let old_policy = swap_policy_document("old:read");
    let new_policy = swap_policy_document("new:read");
    let file = TempPolicyFile::new(&old_policy);
    let initial_policy =
        Policy::from_file(file.path()).expect("initial policy should parse before test");
    let (state, _capture) = test_state(initial_policy, &[]);
    let router = test_router(state.clone(), Some(test_principal(&["user"])));

    let reload_state = state.clone();
    let reload_path = file.path().to_owned();
    let reload_task = tokio::spawn(async move {
        for iteration in 0..100 {
            let policy = if iteration % 2 == 0 {
                &new_policy
            } else {
                &old_policy
            };
            fs::write(&reload_path, policy)
                .unwrap_or_else(|err| panic!("failed to write reload policy: {err}"));
            reload_policy_from_file(&reload_state, &reload_path)
                .await
                .expect("valid reload policy should be accepted");
            tokio::task::yield_now().await;
        }
    });

    let mut request_tasks = Vec::new();
    for _ in 0..500 {
        let router = router.clone();
        request_tasks.push(tokio::spawn(async move {
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                router.oneshot(request(Method::GET, "/swap/item")),
            )
            .await
            .expect("request should not hang")
            .expect("request should complete");
            let status = response.status();
            let decision = response
                .extensions()
                .get::<PolicyDecision>()
                .cloned()
                .expect("policy decision should be attached");
            (status, decision)
        }));
    }

    let mut old_decisions = 0;
    let mut new_decisions = 0;
    for task in request_tasks {
        let (status, decision) = task.await.expect("request task should join");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(decision.outcome, PolicyDecisionOutcome::Allowed);
        assert_eq!(decision.reason, "matched_rule");
        assert_eq!(decision.path_prefix.as_deref(), Some("/swap"));
        match decision.permission.as_deref() {
            Some("old:read") => old_decisions += 1,
            Some("new:read") => new_decisions += 1,
            other => panic!("unexpected permission decision: {other:?}"),
        }
    }

    reload_task.await.expect("reload task should join");
    assert_eq!(old_decisions + new_decisions, 500);
}

#[tokio::test]
async fn first_matching_route_rule_wins() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[
                route(&[], "/admin", "admin:read"),
                route(&[], "/admin/reports", "data:read"),
            ],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/admin/reports"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["path_prefix"], json!("/admin"));
    assert_eq!(event.payload["permission"], json!("admin:read"));
}

#[tokio::test]
async fn method_specific_rule_does_not_match_other_methods() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("writer", &["data:write"])],
            &[route(&["POST"], "/data", "data:write")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["writer"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], json!("default_deny"));
    assert!(event.payload.get("permission").is_none());
}

fn test_router(state: RbacState, principal: Option<Principal>) -> Router {
    async fn ok() -> &'static str {
        "ok"
    }

    Router::new()
        .fallback(any(ok))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware))
        .layer(from_fn_with_state(principal, inject_principal))
        // Later axum layers run earlier, so this runs first. Production always
        // completes proxy-route classification before RBAC can short-circuit a
        // request -- `proxy_dispatch_context_middleware` is layered after the RBAC
        // layer in `routing.rs` precisely so it runs before it -- and
        // `routing_classification_completes_before_rbac_in_the_production_stack`
        // holds that ordering in place. Without this the suite would be asserting
        // behavior for an unclassified request, a state production cannot produce.
        .layer(from_fn(mark_routing_classified))
}

async fn mark_routing_classified(mut req: Request<Body>, next: Next) -> Response {
    req.extensions_mut()
        .insert(upstream_route::ProxyRouteClassificationCompleted);
    next.run(req).await
}

/// A deterministic revision gate for the middleware's cluster-mode
/// behavior tests: no database, just the outcome under test.
#[cfg(feature = "postgres")]
struct MockRevisionGate(Result<i64, SecurityRevisionCheckError>);

#[cfg(feature = "postgres")]
#[async_trait]
impl SecurityRevisionGate for MockRevisionGate {
    async fn ensure_current_revision(&self) -> Result<i64, SecurityRevisionCheckError> {
        self.0
    }
}

#[cfg(feature = "postgres")]
async fn gated_state(
    policy: Policy,
    revision: i64,
    gate: Result<i64, SecurityRevisionCheckError>,
) -> (RbacState, Arc<crate::audit::sink::tests::CaptureSink>) {
    let (state, capture) = test_state(policy.clone(), &[]);
    state
        .install_revision_snapshot(policy, revision)
        .await
        .expect("the revision installs");
    (
        state.with_revision_gate(Arc::new(MockRevisionGate(gate))),
        Arc::new(capture),
    )
}

/// The policy resource view records the security revision of the snapshot
/// a gated state installed, and a standalone state, whose snapshots are not
/// revisioned, records none (issue #243, slice 8).
#[cfg(feature = "postgres")]
#[tokio::test]
async fn the_policy_resource_view_records_the_installed_security_revision() {
    let policy = test_policy(DefaultAction::Deny, &[], &[]);
    let (standalone, _capture) = test_state(policy.clone(), &[]);
    assert_eq!(standalone.policy_resource_view().security_revision, None);

    let (gated, _capture) = gated_state(policy, 7, Ok(7)).await;
    assert_eq!(gated.policy_resource_view().security_revision, Some(7));
}

/// A gate that publishes bundles: admits at the bundle's revision and
/// hands the bundle out, exactly as the cluster runtime does.
#[cfg(feature = "postgres")]
struct BundleGate(Arc<crate::security_cluster::SecurityBundle>);

#[cfg(feature = "postgres")]
#[async_trait]
impl SecurityRevisionGate for BundleGate {
    async fn ensure_current_revision(&self) -> Result<i64, SecurityRevisionCheckError> {
        Ok(self.0.revision)
    }

    async fn admit(&self) -> Result<Admission, SecurityRevisionCheckError> {
        Ok(Admission {
            revision: self.0.revision,
            bundle: Some(Arc::clone(&self.0)),
        })
    }
}

#[cfg(feature = "postgres")]
fn bundle_with_policy(
    policy: Policy,
    revision: i64,
) -> Arc<crate::security_cluster::SecurityBundle> {
    let registry = crate::tools::definitions::ToolRegistry::from_config(
        &crate::config::Config::test_defaults(),
    )
    .expect("an empty registry");
    Arc::new(crate::security_cluster::SecurityBundle {
        revision,
        policy: Arc::new(RbacPolicyState::from_policy(policy)),
        tools: registry.state_handle().load_full(),
        connections: Arc::new(
            crate::connections::control_plane::ConnectionRuntimeSnapshot::empty_for_test(),
        ),
    })
}

/// An admitted request is judged by the policy in the bundle the gate
/// published at its watermark, never by the live lane -- which a
/// concurrent reconcile may have swapped since admission.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn an_admitted_request_is_judged_by_the_bundles_policy_not_the_live_lane() {
    let allowing = test_policy(
        DefaultAction::Deny,
        &[("reader", &["data:read"])],
        &[route(&[], "/data", "data:read")],
    );
    let denying = test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]);

    // The live lane denies (swapped after admission); the bundle allows.
    let (state, _capture) = test_state(denying.clone(), &[]);
    state
        .install_revision_snapshot(denying.clone(), 7)
        .await
        .expect("the revision installs");
    let state = state.with_revision_gate(Arc::new(BundleGate(bundle_with_policy(
        allowing.clone(),
        7,
    ))));
    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the bundle's policy authorizes the admitted request"
    );

    // The inverse: the live lane allows, the bundle denies.
    let (state, _capture) = test_state(allowing.clone(), &[]);
    state
        .install_revision_snapshot(allowing, 7)
        .await
        .expect("the revision installs");
    let state = state.with_revision_gate(Arc::new(BundleGate(bundle_with_policy(denying, 7))));
    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "the bundle's policy denies even though the live lane would allow"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn revision_gate_failure_returns_503_with_zero_upstream_and_a_distinct_audit_event() {
    // The gate failing is a dependency state, not a policy decision:
    // the response is 503 (never 401/403), the upstream handler is
    // never reached, and the audit trail records a dedicated
    // revision-check event rather than laundering the failure into an
    // authz denial.
    let (state, capture) = gated_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        4,
        Err(SecurityRevisionCheckError::Unavailable),
    )
    .await;

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body should read");
    assert_ne!(
        body.as_ref(),
        b"ok",
        "a request the gate refused must never reach the upstream handler"
    );
    let event = captured_event(&capture, AUTHZ_REVISION_CHECK_FAILED).await;
    assert_eq!(
        event.payload["reason"],
        json!("security_revision_unavailable")
    );
    assert_eq!(event.payload["outcome"], json!("service_unavailable"));
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn revision_gate_success_allows_the_request_and_records_the_served_revision() {
    let policy = test_policy(
        DefaultAction::Deny,
        &[("reader", &["data:read"])],
        &[route(&[], "/data", "data:read")],
    );
    let (state, capture) = gated_state(policy, 6, Ok(6)).await;

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(
        event.payload["security_revision"],
        json!(6),
        "the audit event must record the revision the request served under"
    );
}

#[tokio::test]
async fn audit_payloads_omit_the_revision_in_standalone_mode() {
    // No gate, no revision: the standalone audit shape is unchanged.
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Deny,
            &[("reader", &["data:read"])],
            &[route(&[], "/data", "data:read")],
        ),
        &[],
    );

    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");

    assert_eq!(response.status(), StatusCode::OK);
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert!(event.payload.get("security_revision").is_none());
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn install_revision_snapshot_never_regresses_the_compiled_state() {
    let (state, _capture) = test_state(
        test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
        &[],
    );
    state
        .install_revision_snapshot(
            test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
            5,
        )
        .await
        .expect("the revision installs");
    assert_eq!(state.snapshot_security_revision(), 5);
    // A stale reconciler delivering an older revision must not
    // overwrite a newer compiled snapshot.
    state
        .install_revision_snapshot(
            test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
            3,
        )
        .await
        .expect("the revision installs");
    assert_eq!(state.snapshot_security_revision(), 5);
    state
        .install_revision_snapshot(
            test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
            9,
        )
        .await
        .expect("the revision installs");
    assert_eq!(state.snapshot_security_revision(), 9);
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn revision_snapshot_install_waits_for_the_policy_write_guard() {
    let (state, _capture) = test_state(
        test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
        &[],
    );
    let guard = state.policy_write_guard().await;
    let install_state = state.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let install = tokio::spawn(async move {
        let _ = started_tx.send(());
        install_state
            .install_revision_snapshot(
                test_policy(DefaultAction::Allow, &[("reader", &["data:read"])], &[]),
                7,
            )
            .await
            .expect("the revision installs");
    });

    started_rx.await.expect("install task should start");
    tokio::task::yield_now().await;
    assert!(
        !install.is_finished(),
        "cluster install must wait while another policy writer owns the lane"
    );
    assert_eq!(state.snapshot_security_revision(), 0);
    assert_eq!(state.current_policy().default_action, DefaultAction::Deny);

    drop(guard);
    tokio::time::timeout(Duration::from_secs(1), install)
        .await
        .expect("install should finish after the guard is released")
        .expect("install task should join");
    assert_eq!(state.snapshot_security_revision(), 7);
    assert_eq!(state.current_policy().default_action, DefaultAction::Allow);
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn concurrent_snapshot_installs_converge_on_the_higher_revision() {
    let (state, _capture) = test_state(
        test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
        &[],
    );
    let low = state.clone();
    let high = state.clone();
    let (low, high) = tokio::join!(
        tokio::spawn(async move {
            low.install_revision_snapshot(
                test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
                7,
            )
            .await
            .expect("the revision installs");
        }),
        tokio::spawn(async move {
            high.install_revision_snapshot(
                test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
                8,
            )
            .await
            .expect("the revision installs");
        })
    );
    low.expect("low install should join");
    high.expect("high install should join");
    assert_eq!(state.snapshot_security_revision(), 8);
}

async fn inject_principal(
    State(principal): State<Option<Principal>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(principal) = principal {
        req.extensions_mut().insert(principal);
    }

    next.run(req).await
}

#[derive(Debug, PartialEq, Eq)]
struct BehaviorSnapshot {
    status: StatusCode,
    body: String,
    decision: PolicyDecision,
    event_type: String,
    event_payload: Value,
}

async fn behavior_snapshot(policy: Policy, path: &str) -> BehaviorSnapshot {
    let (state, capture) = test_state(policy, &[]);
    let response = test_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, path))
        .await
        .expect("request should complete");
    let status = response.status();
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .cloned()
        .expect("policy decision should be attached");
    let body = body_string(response).await;
    let event_type = if status == StatusCode::OK {
        AUTHZ_ALLOWED
    } else {
        AUTHZ_DENIED
    };
    let event = captured_event(&capture, event_type).await;

    BehaviorSnapshot {
        status,
        body,
        decision,
        event_type: event.event_type,
        event_payload: event.payload,
    }
}

fn test_state(policy: Policy, exempt_paths: &[&str]) -> (RbacState, CaptureSink) {
    test_state_with_mcp_route_paths(
        policy,
        exempt_paths,
        &[protected_resource::MCP_RESOURCE_PATH],
    )
}

fn test_state_with_mcp_route_paths(
    policy: Policy,
    exempt_paths: &[&str],
    mcp_route_paths: &[&str],
) -> (RbacState, CaptureSink) {
    let capture = CaptureSink::new();
    let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);

    (
        RbacState::new_with_mcp_route_paths(
            policy,
            exempt_paths.iter().map(|path| (*path).to_owned()).collect(),
            ClientIpPolicy::default(),
            audit,
            mcp_route_paths
                .iter()
                .map(|path| (*path).to_owned())
                .collect(),
        ),
        capture,
    )
}

async fn wait_for_status(router: Router, path: &str, expected: StatusCode) {
    let started = Instant::now();

    loop {
        let response = router
            .clone()
            .oneshot(request(Method::GET, path))
            .await
            .expect("request should complete while waiting for status");
        if response.status() == expected {
            return;
        }

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "status {expected} did not become active within the reload window"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn test_policy(
    default_action: DefaultAction,
    roles: &[(&str, &[&str])],
    routes: &[RouteRule],
) -> Policy {
    test_policy_with_enforcement(default_action, EnforcementMode::Enforce, roles, routes)
}

fn test_policy_with_rules(
    default_action: DefaultAction,
    roles: &[(&str, &[&str])],
    routes: &[RouteRule],
    rules: &[Rule],
) -> Policy {
    let mut policy = test_policy(default_action, roles, routes);
    policy.rules = rules.to_vec();
    policy
}

fn test_policy_with_enforcement(
    default_action: DefaultAction,
    enforcement_mode: EnforcementMode,
    roles: &[(&str, &[&str])],
    routes: &[RouteRule],
) -> Policy {
    Policy {
        schema_version: "0.1.0".to_owned(),
        id: Some("test-policy".to_owned()),
        default_action,
        enforcement_mode,
        roles: roles
            .iter()
            .map(|(role, permissions)| {
                (
                    (*role).to_owned(),
                    RoleEntry {
                        permissions: permissions
                            .iter()
                            .map(|permission| (*permission).to_owned())
                            .collect(),
                        issuers: Vec::new(),
                        auth_methods: Vec::new(),
                        description: None,
                    },
                )
            })
            .collect::<HashMap<_, _>>(),
        routes: routes.to_vec(),
        rules: Vec::new(),
        egress: EgressPolicy::default(),
        rate_limits: Vec::new(),
        tools: HashMap::new(),
        identity_mappings: None,
    }
}

fn route(methods: &[&str], path_prefix: &str, permission: &str) -> RouteRule {
    route_with_enforcement(methods, path_prefix, permission, None)
}

fn host_route(methods: &[&str], hosts: &[&str], path_prefix: &str, permission: &str) -> RouteRule {
    let mut rule = route(methods, path_prefix, permission);
    rule.hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
    rule
}

fn direct_rule(id: Option<&str>, methods: &[&str], path: &str, action: RuleAction) -> Rule {
    Rule {
        case_insensitive: false,
        id: id.map(str::to_owned),
        metadata: None,
        enabled: true,
        methods: methods.iter().map(|method| (*method).to_owned()).collect(),
        path: path.to_owned(),
        tool_name: None,
        dispatch: None,
        principal: PrincipalMatcher::default(),
        action,
        conditions: None,
    }
}

fn route_with_enforcement(
    methods: &[&str],
    path_prefix: &str,
    permission: &str,
    enforcement_mode: Option<EnforcementMode>,
) -> RouteRule {
    RouteRule {
        id: None,
        metadata: None,
        methods: methods.iter().map(|method| (*method).to_owned()).collect(),
        hosts: Vec::new(),
        path_prefix: path_prefix.to_owned(),
        permission: permission.to_owned(),
        enforcement_mode,
    }
}

fn test_principal(roles: &[&str]) -> Principal {
    Principal {
        user_id: "user-123".to_owned(),
        issuer: None,
        email: Some("user@example.test".to_owned()),
        org_id: None,
        roles: roles.iter().map(|role| (*role).to_owned()).collect(),
        session_id: "session-123".to_owned(),
        auth_method: AuthMethod::Bearer,
        scopes: None,
        verified_claims: Vec::new(),
    }
}

fn tool_eligibility_state(
    tool: ToolPolicyEntry,
    rule_action: Option<RuleAction>,
) -> (RbacState, CaptureSink) {
    let mut policy = test_policy(DefaultAction::Deny, &[], &[]);
    policy.tools.insert("reports.export".to_owned(), tool);
    if let Some(action) = rule_action {
        policy.rules.push(Rule {
            case_insensitive: false,
            id: Some("reports-export-rule".to_owned()),
            metadata: None,
            enabled: true,
            methods: Vec::new(),
            path: String::new(),
            tool_name: Some("reports.export".to_owned()),
            dispatch: None,
            principal: PrincipalMatcher::default(),
            action,
            conditions: None,
        });
    }
    test_state(policy, &[])
}

fn tool_policy_entry(
    enabled: bool,
    allowed_roles: &[&str],
    issuers: &[&str],
    auth_methods: &[&str],
) -> ToolPolicyEntry {
    ToolPolicyEntry {
        enabled,
        allowed_roles: allowed_roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect(),
        issuers: issuers.iter().map(|issuer| (*issuer).to_owned()).collect(),
        auth_methods: auth_methods
            .iter()
            .map(|auth_method| (*auth_method).to_owned())
            .collect(),
        timeout_ms: 1_000,
        max_concurrent: 1,
    }
}

fn request(method: Method, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request should build")
}

fn request_with_host(method: Method, uri: &str, host: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host)
        .body(Body::empty())
        .expect("request should build")
}

fn proxy_request(method: Method, uri: &str, host: &str) -> Request<Body> {
    let normalized_host = host
        .split_once(':')
        .map_or(host, |(hostname, _)| hostname)
        .to_ascii_lowercase();
    let mut request = request_with_host(method, uri, host);
    let observation = ProxyRouteObservationContext::new(
        Some(normalized_host),
        Some("/data".to_owned()),
        "https://upstream.example.test".to_owned(),
    );
    request
        .extensions_mut()
        .insert(observation.authorization_context().unwrap());
    request.extensions_mut().insert(observation);
    request
}

fn default_policy_document(default_action: &str) -> String {
    format!(
        r#"{{
                "schema_version": "0.1.0",
                "default_action": "{default_action}",
                "roles": {{}}
            }}"#
    )
}

fn egress_policy_document(default_action: &str, host: &str) -> String {
    format!(
        r#"{{
                "schema_version": "0.1.0",
                "default_action": "{default_action}",
                "roles": {{}},
                "egress": {{
                    "hosts": ["{host}"]
                }}
            }}"#
    )
}

fn swap_policy_document(permission: &str) -> String {
    format!(
        r#"{{
                "schema_version": "0.1.0",
                "default_action": "deny",
                "roles": {{
                    "user": {{ "permissions": ["{permission}"] }}
                }},
                "routes": [
                    {{
                        "path_prefix": "/swap",
                        "permission": "{permission}"
                    }}
                ]
            }}"#
    )
}

fn direct_rule_policy_document(rule_id: &str, action: &str) -> String {
    format!(
        r#"{{
                "schema_version": "0.1.0",
                "default_action": "deny",
                "rules": [
                    {{
                        "id": "{rule_id}",
                        "path": "/swap/**",
                        "action": "{action}"
                    }}
                ]
            }}"#
    )
}

fn route_policy_document_without_rules() -> String {
    r#"{
            "schema_version": "0.1.0",
            "default_action": "deny",
            "roles": {
                "reader": { "permissions": ["data:read"] }
            },
            "routes": [
                {
                    "path_prefix": "/data",
                    "permission": "data:read"
                }
            ]
        }"#
    .to_owned()
}

fn route_policy_document_with_empty_rules() -> String {
    r#"{
            "schema_version": "0.1.0",
            "default_action": "deny",
            "roles": {
                "reader": { "permissions": ["data:read"] }
            },
            "routes": [
                {
                    "path_prefix": "/data",
                    "permission": "data:read"
                }
            ],
            "rules": []
        }"#
    .to_owned()
}

async fn captured_event(capture: &CaptureSink, event_type: &str) -> AuditEvent {
    assert_eventually(Duration::from_secs(1), || {
        capture
            .events()
            .iter()
            .any(|event| event.event_type == event_type)
    });

    capture
        .events()
        .into_iter()
        .find(|event| event.event_type == event_type)
        .expect("event should be captured")
}

fn assert_eventually(timeout: Duration, condition: impl Fn() -> bool) {
    let started = Instant::now();

    while started.elapsed() < timeout {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(
        condition(),
        "condition did not become true within {timeout:?}"
    );
}

async fn body_string(response: Response) -> String {
    String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should read")
            .to_vec(),
    )
    .expect("body should be UTF-8")
}

struct TempPolicyFile {
    path: PathBuf,
}

impl TempPolicyFile {
    fn new(contents: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "greengateway-rbac-reload-test-{}.json",
            uuid::Uuid::new_v4()
        ));
        fs::write(&path, contents)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, contents: &str) {
        fs::write(&self.path, contents)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", self.path.display()));
    }
}

impl Drop for TempPolicyFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_revision_that_cannot_exist_is_refused_and_the_installed_snapshot_keeps_serving() {
    // `policy_active.security_revision` carries no database CHECK, so a corrupt
    // or out-of-band-edited row reaches the install path as a watermark that
    // cannot exist. The monotonic guard would have discarded such a candidate
    // anyway; refusing to build it is what makes that visible rather than silent.
    let (state, _capture) = test_state(
        test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
        &[],
    );
    state
        .install_revision_snapshot(
            test_policy(DefaultAction::Allow, &[("reader", &["data:read"])], &[]),
            4,
        )
        .await
        .expect("a valid revision installs");
    assert_eq!(state.snapshot_security_revision(), 4);
    let before = state.current_policy().default_action.clone();

    let refused = state
        .install_revision_snapshot(
            test_policy(DefaultAction::Deny, &[("reader", &["data:read"])], &[]),
            -1,
        )
        .await;
    assert_eq!(
        refused,
        Err(crate::policy_eval::CompileError::InvalidRevision)
    );

    // The previous snapshot still serves, unchanged in both its revision and the
    // policy it decides by.
    assert_eq!(state.snapshot_security_revision(), 4);
    assert_eq!(state.current_policy().default_action, before);

    // And the kernel the snapshot carries is still keyed to the revision that
    // installed it, not to the refused one.
    let installed = state.installed_compiled_policy();
    assert_eq!(
        installed.compiled().snapshot(),
        crate::policy_eval::CompiledPolicy::from_validated_policy(
            test_policy(DefaultAction::Allow, &[("reader", &["data:read"])], &[]),
            crate::policy_eval::PolicyAuthority::PostgreSql {
                security_revision: 4
            },
        )
        .expect("the installed revision recompiles")
        .snapshot()
    );
}
/// Evaluating a policy emits nothing.
///
/// ADR-0004 forbids every pure path from emitting normal data-plane
/// authorization events, and the kernel is meant to hand a decision back for a
/// caller to act on rather than act itself. It holds no audit sink, so this is
/// structural -- but structure is what changes when somebody adds a field, and
/// the observation output exists precisely because a caller is expected to emit
/// on the kernel's behalf, which is the shape that invites emitting here instead.
///
/// The outcomes reached are asserted rather than asserted-in-a-comment. An
/// earlier version of this test claimed four decision shapes and reached two,
/// with no rate override at all, so an emission added specifically to the allow
/// branch or the matched-override branch would have left it passing.
#[tokio::test]
async fn evaluating_a_policy_emits_no_audit_events() {
    let mut policy = test_policy_with_rules(
        DefaultAction::Deny,
        &[("reader", &["data:read"])],
        &[route(&["GET"], "/data", "data:read")],
        // Scoped to its own prefix, so it observes without shadowing the route
        // the allow case needs. The allow below it is what lets the request
        // through: a shadow rule alone leaves the default's refusal standing.
        &[
            direct_rule(Some("shadowed"), &["GET"], "/shadow/**", RuleAction::Shadow),
            direct_rule(
                Some("shadowed-allow"),
                &["GET"],
                "/shadow/**",
                RuleAction::Allow,
            ),
        ],
    );
    policy.rate_limits = vec![crate::rbac::policy::RateLimitRule {
        id: None,
        metadata: None,
        principal: PrincipalMatcher::default(),
        methods: Vec::new(),
        path: Some("/data/**".to_owned()),
        requests_per_second: 1.0,
        burst: 1,
    }];
    let capture = CaptureSink::new();
    let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
    let state = RbacState::new(policy, Vec::new(), false, audit.clone());
    let installed = state.installed_compiled_policy();
    let compiled = installed.compiled();

    let mut effects = Vec::new();
    let mut rate_outcomes = Vec::new();
    let mut limitations = Vec::new();
    for path in ["/data/items", "/shadow/item", "/elsewhere"] {
        for identity in [None, Some(test_principal(&["reader"]))] {
            let mut input = crate::policy_eval::PolicyEvaluationContext {
                version: crate::policy_eval::CONTEXT_VERSION,
                snapshot: compiled.snapshot(),
                method: Some(Method::GET),
                path: Some(path.to_owned()),
                principal: identity.as_ref().map_or(
                    crate::policy_eval::PrincipalFact::Anonymous,
                    |identity| {
                        crate::policy_eval::PrincipalFact::Authenticated(
                            crate::policy_eval::PrincipalIdentity::from_principal(identity),
                        )
                    },
                ),
                target: crate::policy_eval::HttpTarget::Contextless,
                request_host: crate::policy_eval::HostFact::Absent,
                dispatch: None,
            };
            let evaluation = compiled.evaluate(&input).expect("evaluates");
            effects.push(evaluation.effect());
            // A shadow observation is reported, not emitted: the caller owns that.
            let _ = evaluation.observation();
            rate_outcomes.push(
                compiled
                    .select_rate_lane(&input)
                    .expect("selects")
                    .outcome(),
            );

            // And the indeterminate path emits nothing either.
            input.target = crate::policy_eval::HttpTarget::Missing;
            let indeterminate = compiled.evaluate(&input).expect("evaluates");
            limitations.push(indeterminate.limitation());
        }
    }

    // The branches this test claims to cover are the ones it actually reached.
    for effect in [
        crate::policy_eval::PolicyEffect::Allow,
        crate::policy_eval::PolicyEffect::Block,
        crate::policy_eval::PolicyEffect::Observe,
    ] {
        assert!(
            effects.contains(&effect),
            "no evaluation produced {effect:?}"
        );
    }
    assert!(
        rate_outcomes.iter().any(|outcome| matches!(
            outcome,
            crate::policy_eval::RateLaneOutcome::Override { .. }
        )),
        "no rate selection matched an override"
    );
    assert!(
        rate_outcomes
            .iter()
            .any(|outcome| matches!(outcome, crate::policy_eval::RateLaneOutcome::NoOverride)),
        "no rate selection fell through to the default lane"
    );
    assert!(
        limitations
            .iter()
            .all(|limitation| *limitation
                == Some(crate::policy_eval::Limitation::MissingDispatchFact)),
        "the indeterminate branch was not reached for every case"
    );

    audit
        .close_and_drain(Duration::from_secs(5))
        .await
        .expect("audit drains");
    let events = capture.events();
    assert!(
        events.is_empty(),
        "evaluation emitted {} audit event(s): {:?}",
        events.len(),
        events
            .iter()
            .map(|event| event.event_type.clone())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn kernel_adapter_blocks_missing_routing_facts_even_under_shadow_allow() {
    let mut policy = test_policy(DefaultAction::Allow, &[], &[]);
    policy.enforcement_mode = EnforcementMode::Shadow;
    let (state, capture) = test_state(policy, &[]);
    // No classifier: this cannot occur in the production stack. It must never
    // turn into a contextless/default allow if the middleware order regresses.
    let router = Router::new()
        .fallback(any(unreachable_downstream))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware));
    let response = router.oneshot(request(Method::GET, "/data")).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .unwrap()
            .reason,
        "policy_evaluation_incomplete"
    );
    let event = captured_event(&capture, AUTHZ_DENIED).await;
    assert_eq!(event.payload["reason"], "policy_evaluation_incomplete");
}

#[tokio::test]
async fn kernel_adapter_errors_block_without_downstream_effects_or_sensitive_diagnostics() {
    for inconsistent_dispatch in [false, true] {
        let (state, capture) = test_state(test_policy(DefaultAction::Allow, &[], &[]), &[]);
        let router = Router::new()
            .fallback(any(unreachable_downstream))
            .layer(from_fn_with_state(Arc::new(state), rbac_middleware));
        let mut req = request(Method::GET, "/data");
        req.extensions_mut()
            .insert(ProxyRouteClassificationCompleted);
        if inconsistent_dispatch {
            // A host-binding context with no matching classifier observation
            // must not be discarded and authorized by the permissive default.
            req.extensions_mut()
                .insert(ProxyRouteAuthorizationContext::new(
                    "synthetic-secret-host.example".to_owned(),
                    None,
                    "https://synthetic-secret-origin.example".to_owned(),
                ));
        } else {
            // Principal shape is bounded at authentication in production. An
            // impossible input reaching this adapter still fails closed.
            let mut principal = test_principal(&["reader"]);
            principal.roles = vec!["synthetic-sensitive-role".repeat(30)];
            req.extensions_mut().insert(principal);
        }
        let response = router.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .extensions()
                .get::<PolicyDecision>()
                .unwrap()
                .reason,
            "policy_evaluation_error"
        );
        assert_eq!(body_string(response).await, "{\"error\":\"forbidden\"}");
        let event = captured_event(&capture, AUTHZ_DENIED).await;
        assert_eq!(event.payload["reason"], "policy_evaluation_error");
        assert!(!event.payload.to_string().contains("synthetic-sensitive"));
        assert!(!event.payload.to_string().contains("synthetic-secret"));
    }
}

#[tokio::test]
async fn kernel_adapter_preserves_absent_host_as_a_known_fact() {
    let (state, capture) = test_state(
        test_policy(
            DefaultAction::Allow,
            &[],
            &[host_route(&["GET"], &["api.example.test"], "/data", "read")],
        ),
        &[],
    );
    let response = test_router(state, None)
        .oneshot(request(Method::GET, "/data"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<PolicyDecision>()
            .unwrap()
            .reason,
        "default_allow"
    );
    let event = captured_event(&capture, AUTHZ_ALLOWED).await;
    assert_eq!(event.payload["reason"], "default_allow");
}

async fn unreachable_downstream() -> &'static str {
    panic!("rejected admission reached downstream effects")
}

// ---------------------------------------------------------------------------
// Required audit durability (issue #425).
// ---------------------------------------------------------------------------

/// An RBAC state whose audit log waits for a store of record the test
/// controls, with a short bound so a held record times out promptly.
fn required_test_state(policy: Policy) -> (RbacState, DurableCaptureSink) {
    let durable = DurableCaptureSink::new();
    let audit = AuditLog::new_required(
        Arc::new(durable.clone()) as Arc<dyn AuditSink>,
        Duration::from_millis(500),
    );
    (
        RbacState::new_with_mcp_route_paths(
            policy,
            Vec::new(),
            ClientIpPolicy::default(),
            audit,
            vec![protected_resource::MCP_RESOURCE_PATH.to_owned()],
        ),
        durable,
    )
}

/// The event types each downstream run found already stored.
type DownstreamRuns = Arc<std::sync::Mutex<Vec<Vec<String>>>>;

/// A router whose downstream records, each time it runs, the event types
/// the store already held -- so a test can see the decision was durable
/// before anything past this stage happened.
fn durable_probe_router(
    state: RbacState,
    principal: Option<Principal>,
    durable: &DurableCaptureSink,
) -> (Router, DownstreamRuns) {
    let runs: DownstreamRuns = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&runs);
    let store = durable.clone();
    let router = Router::new()
        .fallback(any(move || {
            let seen = Arc::clone(&seen);
            let store = store.clone();
            async move {
                seen.lock().expect("runs lock").push(
                    store
                        .events()
                        .iter()
                        .map(|event| event.event_type.clone())
                        .collect(),
                );
                "ok"
            }
        }))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware))
        .layer(from_fn_with_state(principal, inject_principal))
        .layer(from_fn(mark_routing_classified));
    (router, runs)
}

/// A router whose downstream must never run.
fn unreachable_router(state: RbacState, principal: Option<Principal>) -> Router {
    Router::new()
        .fallback(any(unreachable_downstream))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware))
        .layer(from_fn_with_state(principal, inject_principal))
        .layer(from_fn(mark_routing_classified))
}

async fn assert_audit_unavailable(response: Response) {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let decision = response
        .extensions()
        .get::<PolicyDecision>()
        .cloned()
        .expect("the refusal should carry a policy decision");
    assert_eq!(decision.outcome, PolicyDecisionOutcome::Denied);
    assert_eq!(decision.reason, AUDIT_UNAVAILABLE_REASON);
    assert_eq!(
        body_string(response).await,
        r#"{"error":"audit unavailable","reason":"audit_unavailable"}"#
    );
}

fn reader_policy() -> Policy {
    test_policy(
        DefaultAction::Deny,
        &[("reader", &["data:read"])],
        &[route(&[], "/data", "data:read")],
    )
}

/// An allowed request is forwarded only once its decision is in the store
/// of record; a decision the store cannot take refuses the request with no
/// downstream work at all; and the first request after the store recovers
/// is served again, with nothing to reset.
#[tokio::test]
async fn required_durability_forwards_an_allowed_request_only_after_its_decision_commits() {
    let (state, durable) = required_test_state(reader_policy());
    let (router, runs) = durable_probe_router(state, Some(test_principal(&["reader"])), &durable);

    let response = router
        .clone()
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        *runs.lock().expect("runs lock"),
        vec![vec![AUTHZ_ALLOWED.to_owned()]],
        "the decision must already be stored when downstream runs"
    );

    durable.set(DurableBehaviour::Refuse);
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;
    assert_eq!(
        runs.lock().expect("runs lock").len(),
        1,
        "a decision that is not durable must not reach downstream"
    );

    durable.set(DurableBehaviour::Store);
    let response = router
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(runs.lock().expect("runs lock").len(), 2);
}

/// A store that never answers costs the request its bound, then the same
/// refusal, still with no downstream work.
#[tokio::test]
async fn required_durability_refuses_when_the_decision_does_not_commit_in_time() {
    let (state, durable) = required_test_state(reader_policy());
    durable.set(DurableBehaviour::Hold);

    let started = Instant::now();
    let response = unreachable_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the wait is bounded by AUDIT_DURABILITY_TIMEOUT_MS, took {:?}",
        started.elapsed()
    );
    durable.release();
}

/// A denial is answered `403` only once it is recorded; while it cannot
/// be, the answer is the outage rather than a policy answer the gateway
/// cannot evidence.
#[tokio::test]
async fn required_durability_answers_a_denial_only_after_its_record_commits() {
    let (state, durable) = required_test_state(reader_policy());
    let router = unreachable_router(state, Some(test_principal(&["writer"])));

    durable.set(DurableBehaviour::Refuse);
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;

    durable.set(DurableBehaviour::Store);
    let response = router
        .oneshot(request(Method::GET, "/data/items"))
        .await
        .expect("request should complete");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(durable
        .events()
        .iter()
        .any(|event| event.event_type == AUTHZ_DENIED));
}

/// A direct shadow rule in front of a host-bound route writes two records
/// -- the observation, then the route verdict -- and the request is
/// forwarded only once both are stored. Either one failing refuses it.
#[tokio::test]
async fn required_durability_confirms_both_records_of_a_shadowed_decision() {
    let policy = test_policy_with_rules(
        DefaultAction::Deny,
        &[("admin", &["admin:read"])],
        &[host_route(
            &["GET"],
            &["admin.example.test"],
            "/data",
            "admin:read",
        )],
        &[direct_rule(
            Some("shadow-data"),
            &["GET"],
            "/data/**",
            RuleAction::Shadow,
        )],
    );
    let (state, durable) = required_test_state(policy);
    let (router, runs) = durable_probe_router(state, Some(test_principal(&["admin"])), &durable);

    let response = router
        .clone()
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("request should complete");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        *runs.lock().expect("runs lock"),
        vec![vec![AUTHZ_WOULD_DENY.to_owned(), AUTHZ_ALLOWED.to_owned()]],
        "both records must be stored, in order, before downstream runs"
    );

    durable.set(DurableBehaviour::Refuse);
    let response = router
        .oneshot(proxy_request(
            Method::GET,
            "/data/report",
            "admin.example.test",
        ))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;
    assert_eq!(runs.lock().expect("runs lock").len(), 1);
}

/// The refusals this stage makes before it has a verdict -- an unsafe
/// path, an evaluation that cannot complete, an evaluator error -- wait
/// for their records too.
#[tokio::test]
async fn required_durability_holds_every_early_refusal_to_its_record() {
    // Unsafe path.
    let (state, durable) = required_test_state(reader_policy());
    durable.set(DurableBehaviour::Refuse);
    let response = unreachable_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/../admin"))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;

    // Incomplete evaluation: no routing facts.
    let (state, durable) = required_test_state(reader_policy());
    durable.set(DurableBehaviour::Refuse);
    let response = Router::new()
        .fallback(any(unreachable_downstream))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware))
        .oneshot(request(Method::GET, "/data"))
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;

    // Evaluator error: a host-binding context with no observation.
    let (state, durable) = required_test_state(reader_policy());
    durable.set(DurableBehaviour::Refuse);
    let mut req = request(Method::GET, "/data");
    req.extensions_mut()
        .insert(ProxyRouteClassificationCompleted);
    req.extensions_mut()
        .insert(ProxyRouteAuthorizationContext::new(
            "api.example.test".to_owned(),
            None,
            "https://api.example.test".to_owned(),
        ));
    let response = Router::new()
        .fallback(any(unreachable_downstream))
        .layer(from_fn_with_state(Arc::new(state), rbac_middleware))
        .oneshot(req)
        .await
        .expect("request should complete");
    assert_audit_unavailable(response).await;

    // And with the store healthy the same refusal keeps its own answer.
    let (state, _durable) = required_test_state(reader_policy());
    let response = unreachable_router(state, Some(test_principal(&["reader"])))
        .oneshot(request(Method::GET, "/data/../admin"))
        .await
        .expect("request should complete");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The cluster gate refusal is recorded before it is answered: a healthy
/// store keeps its `503 policy state unavailable`, a failing one turns it
/// into the audit outage it also is.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn required_durability_holds_the_revision_gate_refusal_to_its_record() {
    for (behaviour, expected_error) in [
        (DurableBehaviour::Store, "policy state unavailable"),
        (DurableBehaviour::Refuse, "audit unavailable"),
    ] {
        let (state, durable) = required_test_state(reader_policy());
        state
            .install_revision_snapshot(reader_policy(), 3)
            .await
            .expect("the revision installs");
        let state = state.with_revision_gate(Arc::new(MockRevisionGate(Err(
            SecurityRevisionCheckError::Unavailable,
        ))));
        durable.set(behaviour);
        let response = unreachable_router(state, Some(test_principal(&["reader"])))
            .oneshot(request(Method::GET, "/data/items"))
            .await
            .expect("request should complete");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_str(&body_string(response).await).expect("the body is JSON");
        assert_eq!(body["error"], json!(expected_error));
    }
}

const TOOL_REASONS: [ToolReason; 12] = [
    ToolReason::UnknownTool,
    ToolReason::Disabled,
    ToolReason::RoleNotAllowed,
    ToolReason::MatchedRule,
    ToolReason::Allowed,
    ToolReason::NotInPolicy,
    ToolReason::PolicyDisabled,
    ToolReason::PrincipalNotEligible,
    ToolReason::PolicyDenied,
    ToolReason::Eligible,
    ToolReason::NoHttpRule,
    ToolReason::Incomplete,
];
const EFFECTS: [PolicyEffect; 3] = [
    PolicyEffect::Allow,
    PolicyEffect::Block,
    PolicyEffect::Observe,
];
const LOGICAL_DECISIONS: [LogicalDecision; 3] = [
    LogicalDecision::Allow,
    LogicalDecision::Deny,
    LogicalDecision::Indeterminate,
];
/// A direct rule the snapshot has, one past its direct rules, and a route
/// reference, which no tool answer carries.
const TOOL_REFERENCES: [Option<RuleReference>; 4] = [
    None,
    Some(RuleReference::Direct(0)),
    Some(RuleReference::Direct(1)),
    Some(RuleReference::Route(0)),
];

/// The action a matched rule's answer is enforced as, for the three pairs of
/// effect and logical decision the kernel gives; `None` for every other pair.
fn rule_action_for(effect: PolicyEffect, logical: LogicalDecision) -> Option<RuleAction> {
    match (effect, logical) {
        (PolicyEffect::Allow, LogicalDecision::Allow) => Some(RuleAction::Allow),
        (PolicyEffect::Block, LogicalDecision::Deny) => Some(RuleAction::Deny),
        (PolicyEffect::Observe, LogicalDecision::Deny) => Some(RuleAction::Shadow),
        _ => None,
    }
}

fn tool_rule(id: &str, tool_name: Option<&str>, path: &str, action: RuleAction) -> Rule {
    Rule {
        case_insensitive: false,
        id: Some(id.to_owned()),
        metadata: None,
        enabled: true,
        methods: Vec::new(),
        path: path.to_owned(),
        tool_name: tool_name.map(str::to_owned),
        dispatch: None,
        principal: PrincipalMatcher::default(),
        action,
        conditions: None,
    }
}

/// The invocation adapter admits only an answer the kernel gives: its own
/// unmatched allow for a tool the snapshot has an entry for, or a matched
/// rule the snapshot can attribute whose effect and logical decision agree.
/// Every answer naming an admitting reason in any other shape is refused as
/// an internal invariant, and every other reason is the refusal it names.
/// The kernel gives none of the crafted shapes (#422), so a served call
/// cannot reach these guards; this test is what keeps them exercised.
#[test]
fn an_invocation_answer_the_kernel_never_gives_is_refused() {
    let mut policy = test_policy(DefaultAction::Allow, &[], &[]);
    policy.tools.insert(
        "reports.open".to_owned(),
        tool_policy_entry(true, &[], &[], &[]),
    );
    policy.tools.insert(
        "reports.closed".to_owned(),
        tool_policy_entry(false, &[], &[], &[]),
    );
    policy.rules = vec![tool_rule(
        "tool-rule",
        Some("reports.open"),
        "",
        RuleAction::Allow,
    )];
    let snapshot = RbacPolicyState::from_policy(policy);
    let mut admitted = 0;
    for name in ["reports.open", "reports.closed", "reports.absent"] {
        let has_entry = name != "reports.absent";
        let genuine = snapshot
            .evaluate_tool(ToolOperation::Invocation, name, None, no_call_facts(), None)
            .expect("the kernel answers a bounded question");
        for reason in TOOL_REASONS {
            for effect in EFFECTS {
                for logical in LOGICAL_DECISIONS {
                    for matched in TOOL_REFERENCES {
                        let answer = genuine.clone().crafted(logical, effect, reason, matched);
                        let shape = format!("{name} {reason:?} {effect:?} {logical:?} {matched:?}");
                        let unmatched_allow = reason == ToolReason::Allowed
                            && effect == PolicyEffect::Allow
                            && logical == LogicalDecision::Allow
                            && matched.is_none();
                        let attributable_rule = reason == ToolReason::MatchedRule
                            && matched == Some(RuleReference::Direct(0))
                            && rule_action_for(effect, logical).is_some();
                        let (verdict, facts) = snapshot.answered_invocation(
                            name,
                            &answer,
                            &crate::policy_eval::PolicyFacts::uncaptured(),
                        );
                        // Facts name a verdict, in a shape the kernel gives;
                        // a refusal has none.
                        let kernel_shaped = matched.is_none()
                            || (reason == ToolReason::MatchedRule
                                && matches!(matched, Some(RuleReference::Direct(_))));
                        if matches!(verdict, ToolInvocationVerdict::Refused(_)) {
                            assert!(facts.is_none(), "{shape}");
                        } else {
                            assert_eq!(facts.is_some(), kernel_shaped, "{shape}");
                        }
                        match &verdict {
                            ToolInvocationVerdict::Entry {
                                rule_decision: None,
                                ..
                            } => {
                                assert!(has_entry && unmatched_allow, "{shape}");
                                admitted += 1;
                            }
                            ToolInvocationVerdict::Entry {
                                rule_decision: Some(decision),
                                ..
                            } => {
                                assert!(has_entry && attributable_rule, "{shape}");
                                assert_eq!(
                                    Some(decision.action.clone()),
                                    rule_action_for(effect, logical),
                                    "{shape}"
                                );
                                assert_eq!(decision.matched_rule_id, "tool-rule", "{shape}");
                                admitted += 1;
                            }
                            ToolInvocationVerdict::UnknownTool => {
                                assert!(reason == ToolReason::UnknownTool && !has_entry, "{shape}");
                            }
                            ToolInvocationVerdict::Disabled => {
                                assert!(reason == ToolReason::Disabled && has_entry, "{shape}");
                            }
                            ToolInvocationVerdict::RoleNotAllowed { .. } => {
                                assert!(
                                    reason == ToolReason::RoleNotAllowed && has_entry,
                                    "{shape}"
                                );
                            }
                            ToolInvocationVerdict::Refused(refusal) => {
                                assert_eq!(
                                    *refusal,
                                    ToolPolicyRefusal::Error(EvaluationError::InternalInvariant),
                                    "{shape}"
                                );
                            }
                        }
                        if matches!(reason, ToolReason::Allowed | ToolReason::MatchedRule)
                            && !(has_entry && (unmatched_allow || attributable_rule))
                        {
                            assert_eq!(
                                verdict,
                                ToolInvocationVerdict::Refused(ToolPolicyRefusal::Error(
                                    EvaluationError::InternalInvariant
                                )),
                                "{shape}"
                            );
                        }
                    }
                }
            }
        }
    }
    // Two tools with an entry, each admitted by one unmatched allow and by
    // the three rule answers.
    assert_eq!(admitted, 8);
}

/// The rendered-HTTP adapter answers only the kernel's own no-rule allow and
/// a matched rule it can attribute whose effect and logical decision agree.
/// Every other answer -- a block or an observation with no rule, a rule
/// reference without `MatchedRule`, a reason another operation gives -- is
/// refused as an internal invariant rather than let the rendered request
/// through. The kernel gives none of them (#422); they are crafted here.
#[test]
fn a_rendered_http_answer_the_kernel_never_gives_is_refused() {
    let mut policy = test_policy(DefaultAction::Deny, &[], &[]);
    policy.tools.insert(
        "reports.open".to_owned(),
        tool_policy_entry(true, &[], &[], &[]),
    );
    policy.rules = vec![tool_rule(
        "http-rule",
        None,
        "/reports/**",
        RuleAction::Deny,
    )];
    let snapshot = RbacPolicyState::from_policy(policy);
    let genuine = snapshot
        .evaluate_tool(
            ToolOperation::RenderedHttp,
            "reports.open",
            None,
            no_call_facts(),
            Some((Method::GET, "/elsewhere".to_owned())),
        )
        .expect("the kernel answers a bounded question");
    assert_eq!(snapshot.rendered_http_rule(&genuine), Ok(None));
    let mut answered = 0;
    for reason in TOOL_REASONS {
        for effect in EFFECTS {
            for logical in LOGICAL_DECISIONS {
                for matched in TOOL_REFERENCES {
                    let answer = genuine.clone().crafted(logical, effect, reason, matched);
                    let shape = format!("{reason:?} {effect:?} {logical:?} {matched:?}");
                    match snapshot.rendered_http_rule(&answer) {
                        Ok(None) => {
                            assert!(
                                reason == ToolReason::NoHttpRule
                                    && effect == PolicyEffect::Allow
                                    && logical == LogicalDecision::Allow
                                    && matched.is_none(),
                                "{shape}"
                            );
                            answered += 1;
                        }
                        Ok(Some(decision)) => {
                            assert!(
                                reason == ToolReason::MatchedRule
                                    && matched == Some(RuleReference::Direct(0)),
                                "{shape}"
                            );
                            assert_eq!(
                                Some(decision.action),
                                rule_action_for(effect, logical),
                                "{shape}"
                            );
                            assert_eq!(decision.matched_rule_id, "http-rule", "{shape}");
                            answered += 1;
                        }
                        Err(refusal) => assert_eq!(
                            refusal,
                            ToolPolicyRefusal::Error(EvaluationError::InternalInvariant),
                            "{shape}"
                        ),
                    }
                }
            }
        }
    }
    // One unmatched allow and the three rule answers.
    assert_eq!(answered, 4);
}

/// The HTTP adapter resolves the evaluator's route and rule references on the
/// compiled instance that returned them (#422), so the permission and path
/// prefix a decision records are those of the route that matched, and a
/// reference that instance does not have is refused before anything is
/// audited. The kernel returns no such reference, so those answers are
/// crafted over a genuine one.
#[tokio::test]
async fn http_attribution_resolves_references_on_the_instance_that_decided() {
    use crate::policy_eval::{Evaluation, HostFact, HttpTarget, PolicyEvaluationContext, Reason};

    let policy = test_policy_with_rules(
        DefaultAction::Deny,
        &[("reader", &["first:read", "second:read"])],
        &[
            route(&["GET"], "/first", "first:read"),
            route(&["GET"], "/second", "second:read"),
        ],
        &[direct_rule(
            Some("named"),
            &["GET"],
            "/direct",
            RuleAction::Shadow,
        )],
    );
    let capture = CaptureSink::new();
    let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
    let state = RbacState::new(policy, Vec::new(), false, audit.clone());
    let snapshot = state.installed_compiled_policy();
    let compiled = snapshot.compiled();
    let principal = test_principal(&["reader"]);
    let context = AuditContext {
        request_id: "attribution-fixture".to_owned(),
        source_ip: "192.0.2.10".to_owned(),
        path: "/second/item".to_owned(),
        method: "GET".to_owned(),
        security_revision: None,
    };
    let input = PolicyEvaluationContext {
        version: crate::policy_eval::CONTEXT_VERSION,
        snapshot: compiled.snapshot(),
        method: Some(Method::GET),
        path: Some("/second/item".to_owned()),
        principal: PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal)),
        target: HttpTarget::Contextless,
        request_host: HostFact::Absent,
        dispatch: None,
    };
    let genuine = compiled.evaluate(&input).expect("evaluates");
    assert_eq!(genuine.matched(), Some(RuleReference::Route(1)));
    assert_eq!(genuine.effect(), PolicyEffect::Allow);
    // A best-effort log settles every receipt at once, so there is nothing
    // to confirm; the records are read back from the sink below.
    let attribute = |answer: &Evaluation| {
        apply_http_evaluation(&state, &snapshot, &context, Some(&principal), None, answer)
            .map(|(decision, _records)| decision)
    };

    let decision = attribute(&genuine).expect("a genuine answer is attributed");
    assert_eq!(decision.permission.as_deref(), Some("second:read"));
    assert_eq!(decision.path_prefix.as_deref(), Some("/second"));
    for (index, route) in compiled.routes().iter().enumerate() {
        let answer =
            genuine
                .clone()
                .crafted(Reason::MatchedRule, Some(RuleReference::Route(index)), None);
        let decision = attribute(&answer).expect("every route the instance has resolves");
        assert_eq!(
            decision.permission.as_deref(),
            Some(route.permission.as_str())
        );
        assert_eq!(
            decision.path_prefix.as_deref(),
            Some(route.path_prefix.as_str())
        );
    }
    let route_count = compiled.routes().len();
    for (reason, matched, observation) in [
        (
            Reason::MatchedRule,
            Some(RuleReference::Route(route_count)),
            None,
        ),
        (Reason::MatchedRule, Some(RuleReference::Direct(1)), None),
        (
            Reason::MatchedRule,
            Some(RuleReference::Route(0)),
            Some(RuleReference::Route(0)),
        ),
        (
            Reason::MatchedRule,
            Some(RuleReference::Route(0)),
            Some(RuleReference::Direct(1)),
        ),
        // A host-policy refusal is only ever answered for a selected upstream.
        (Reason::HostPolicyRequired, None, None),
    ] {
        let answer = genuine.clone().crafted(reason, matched, observation);
        assert_eq!(
            attribute(&answer).err(),
            Some(EvaluationError::InternalInvariant),
            "{reason:?} {matched:?} {observation:?}"
        );
    }

    audit
        .close_and_drain(Duration::from_secs(5))
        .await
        .expect("audit drains");
    let events: Vec<_> = capture
        .events()
        .iter()
        .map(|event| {
            (
                event.event_type.clone(),
                event.payload["permission"].as_str().map(str::to_owned),
            )
        })
        .collect();
    // One record per attributed answer, none for a refused one.
    assert_eq!(
        events,
        [
            (AUTHZ_ALLOWED.to_owned(), Some("second:read".to_owned())),
            (AUTHZ_ALLOWED.to_owned(), Some("first:read".to_owned())),
            (AUTHZ_ALLOWED.to_owned(), Some("second:read".to_owned())),
        ]
    );
}

#[path = "rbac_identity_mapping_tests.rs"]
mod identity_mappings;

#[path = "rbac_condition_tests.rs"]
mod conditions;

#[path = "rbac_scope_claim_tests.rs"]
mod scopes_and_claims;

#[path = "rbac_decision_facts_tests.rs"]
mod decision_facts;

/// A tool call with no address, judged by the system clock: what a policy
/// without conditions never reads.
fn no_call_facts() -> ToolCallFacts<'static> {
    static CLOCK: PolicyClock = PolicyClock::System;
    ToolCallFacts {
        source_address: None,
        clock: &CLOCK,
    }
}
