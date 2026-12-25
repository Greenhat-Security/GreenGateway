use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{
    report::{self, PolicyBinding, PolicySource, RunReport},
    run_against_policy,
    runner::{CaseStatus, RunStatus, Summary},
    suite::{parse_suite, Diagnostics, MAX_CASES, SUITE_SCHEMA_VERSION},
    synthetic::{active_test_resources, test_active_section, test_resources, SyntheticResources},
    RunError,
};
use crate::{
    policy_eval::PolicyAuthority,
    policy_simulation::request::StoredCandidate,
    rbac::{
        policy_resources::{
            AdminSurface, ClaimAllowlists, ConnectionInventory, PolicyResourceSnapshot,
            PolicyResourceView, ToolInventory,
        },
        Policy,
    },
};

/// Values a case supplies that no rendering may repeat. Each is unusual
/// enough that finding it in output can only mean it leaked from a fixture.
const SUBJECT_CANARY: &str = "subject-canary-7f3a";
const HOST_CANARY: &str = "tenant-canary.example.test";
const PATH_CANARY: &str = "/orders/path-canary-91c2";

fn policy() -> Policy {
    Policy::validate_json_value(json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": {
            "reader": { "permissions": ["orders:read"] },
            "auditor": { "permissions": ["audit:read"] }
        },
        "rules": [
            { "id": "deny-internal", "methods": ["*"], "path": "/internal/**", "action": "deny" },
            { "id": "public-health", "methods": ["GET"], "path": "/health", "action": "allow" },
            { "id": "shadow-reports", "methods": ["GET"], "path": "/reports/**", "action": "shadow" },
            {
                "id": "deny-export-for-auditors",
                "tool_name": "reports.export",
                "principal": { "roles": ["auditor"] },
                "action": "deny"
            },
            { "methods": ["POST"], "path": "/render/blocked", "action": "deny" },
            // What lets a report through: the shadow rule above it observes
            // and would not open the path on its own.
            { "id": "reports-open", "methods": ["GET"], "path": "/reports/**", "action": "allow" }
        ],
        "routes": [
            { "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" },
            {
                "methods": ["GET"],
                "hosts": [HOST_CANARY],
                "path_prefix": "/tenant",
                "permission": "orders:read"
            }
        ],
        "tools": {
            "reports.export": { "allowed_roles": ["reader", "auditor"] },
            "disabled.tool": { "enabled": false }
        },
        "rate_limits": [
            {
                "principal": { "roles": ["reader"] },
                "methods": ["GET"],
                "path": "/orders/**",
                "requests_per_second": 5,
                "burst": 10
            }
        ]
    }))
    .expect("the test policy is valid")
}

fn reader() -> Value {
    json!({
        "subject": SUBJECT_CANARY,
        "issuer": "https://idp.example.test/",
        "roles": ["reader"],
        "auth_method": "bearer_token"
    })
}

fn auditor() -> Value {
    json!({
        "subject": "auditor-1",
        "roles": ["auditor"],
        "auth_method": "session_cookie"
    })
}

fn suite(cases: Vec<Value>) -> Value {
    json!({ "schema_version": SUITE_SCHEMA_VERSION, "cases": cases })
}

/// One case of every kind and most outcomes, all expected to pass.
fn passing_cases() -> Vec<Value> {
    vec![
        json!({
            "id": "health-is-public",
            "kind": "http",
            "request": { "method": "GET", "path": "/health" },
            "principal": "anonymous",
            "expect": { "logical": "allow", "effect": "allow", "reason": "matched_rule", "matched": { "rule": "public-health" } }
        }),
        json!({
            "id": "reader-reads-orders",
            "description": "the orders route grants orders:read",
            "kind": "http",
            "request": { "method": "GET", "path": PATH_CANARY },
            "principal": reader(),
            "expect": { "logical": "allow", "reason": "matched_rule", "matched": { "route": 0 } }
        }),
        json!({
            "id": "anonymous-orders-denied",
            "kind": "http",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": "anonymous",
            "expect": { "logical": "deny", "effect": "block", "reason": "missing_principal", "matched": { "route": 0 } }
        }),
        json!({
            "id": "internal-denied-even-for-readers",
            "kind": "http",
            "request": { "method": "GET", "path": "/internal/metrics" },
            "principal": reader(),
            "expect": { "logical": "deny", "effect": "block", "matched": { "rule": "deny-internal" } }
        }),
        json!({
            "id": "reports-are-shadowed",
            "kind": "http",
            "request": { "method": "GET", "path": "/reports/q3" },
            "principal": reader(),
            "expect": { "logical": "deny", "effect": "observe", "matched": { "rule": "shadow-reports" } }
        }),
        json!({
            "id": "unmatched-falls-to-default",
            "kind": "http",
            "request": { "method": "DELETE", "path": "/elsewhere" },
            "principal": reader(),
            "expect": { "logical": "deny", "reason": "default_deny", "matched": "none" }
        }),
        json!({
            "id": "host-bound-route",
            "kind": "http",
            "request": {
                "method": "GET",
                "path": "/tenant/a",
                "host": HOST_CANARY,
                "target": {
                    "kind": "proxy_dispatch",
                    "upstream_origin": "https://tenant.internal.example.test:443/",
                    "route_id": "tenant",
                    "route_host": HOST_CANARY,
                    "route_path_prefix": "/tenant"
                }
            },
            "principal": reader(),
            "expect": { "logical": "allow", "matched": { "route": 1 } }
        }),
        json!({
            "id": "host-bound-upstream-without-route",
            "kind": "http",
            "request": {
                "method": "GET",
                "path": "/health",
                "host": "other.example.test",
                "target": {
                    "kind": "proxy_dispatch",
                    "upstream_origin": "pool:other",
                    "route_id": "other",
                    "route_host": "other.example.test"
                }
            },
            "principal": "anonymous",
            "expect": { "logical": "deny", "effect": "block", "reason": "host_policy_required" }
        }),
        json!({
            "id": "mcp-alias-takes-the-restrictive-identity",
            "kind": "http",
            "request": {
                "method": "GET",
                "path": "/health",
                "target": { "kind": "mcp_alias", "canonical_path": "/internal/mcp" }
            },
            "principal": "anonymous",
            "expect": { "logical": "deny", "matched": { "rule": "deny-internal" } }
        }),
        json!({
            "id": "reader-invokes-export",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": reader(),
            "expect": { "logical": "allow", "reason": "allowed", "matched": "none" }
        }),
        json!({
            "id": "auditor-export-denied-by-rule",
            "kind": "tool",
            "tool": { "name": "reports.export", "operation": "invocation" },
            "principal": auditor(),
            "expect": { "logical": "deny", "reason": "matched_rule", "matched": { "rule": "deny-export-for-auditors" } }
        }),
        json!({
            "id": "unknown-tool",
            "kind": "tool",
            "tool": { "name": "no.such.tool" },
            "principal": reader(),
            "expect": { "logical": "deny", "reason": "unknown_tool" }
        }),
        json!({
            "id": "disabled-tool-hidden",
            "kind": "tool",
            "tool": { "name": "disabled.tool", "operation": "visibility" },
            "principal": reader(),
            "expect": { "logical": "deny", "reason": "policy_disabled" }
        }),
        json!({
            "id": "auditor-ineligible-by-rule",
            "kind": "tool",
            "tool": { "name": "reports.export", "operation": "eligibility" },
            "principal": auditor(),
            "expect": { "logical": "deny", "reason": "policy_denied" }
        }),
        json!({
            "id": "rendered-request-blocked",
            "kind": "tool_http",
            "tool": { "name": "reports.export" },
            "request": { "method": "POST", "path": "/render/blocked" },
            "principal": reader(),
            "expect": { "logical": "deny", "matched": { "rule": "4" } }
        }),
        json!({
            "id": "rendered-escaped-path-has-no-rule",
            "kind": "tool_http",
            "tool": { "name": "reports.export" },
            "request": { "method": "POST", "path": "/render/a%20b" },
            "principal": reader(),
            "expect": { "logical": "allow", "reason": "no_http_rule" }
        }),
        json!({
            "id": "reader-rate-override",
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": reader(),
            "expect": { "rate_override": 0 }
        }),
        json!({
            "id": "anonymous-never-reaches-an-override",
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": "anonymous",
            "expect": { "rate_override": null }
        }),
        json!({
            "id": "reader-burst-then-refill",
            "description": "burst 10 at 5/s: the eleventh request waits for a token",
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": reader(),
            "sequence": { "at_ms": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200] },
            "expect": {
                "rate_override": 0,
                "steps": [
                    "allowed", "allowed", "allowed", "allowed", "allowed",
                    "allowed", "allowed", "allowed", "allowed", "allowed",
                    "limited", "allowed"
                ]
            }
        }),
        json!({
            "id": "anonymous-sequence-meets-the-read-lane",
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": "anonymous",
            "sequence": { "at_ms": [0, 0, 0, 1000] },
            "expect": { "rate_override": null, "steps": ["allowed", "allowed", "limited", "allowed"] }
        }),
        json!({
            "id": "egress-public-hypothetical-address",
            "kind": "egress",
            "destination": { "scheme": "https", "host": "api.example.test", "port": 443 },
            "resolution": { "hypothetical_addresses": ["93.184.216.34:443"] },
            "expect": { "logical": "allow", "reason": "allowed" }
        }),
        json!({
            "id": "egress-unlisted-host-needs-no-evidence",
            "kind": "egress",
            "destination": { "scheme": "https", "host": "other.example.test", "port": 443 },
            "expect": { "logical": "deny", "reason": "host_not_allowed" }
        }),
        json!({
            "id": "egress-private-address-refused",
            "kind": "egress",
            "destination": { "scheme": "https", "host": "billing.svc.example.test", "port": 443 },
            "resolution": { "hypothetical_addresses": ["93.184.216.34:443", "10.0.0.5:443"] },
            "expect": { "logical": "deny", "reason": "non_global_address" }
        }),
    ]
}

/// What every run here decides egress cases and sequences by.
fn resources() -> SyntheticResources {
    test_resources()
}

fn binding() -> PolicyBinding {
    PolicyBinding {
        source: PolicySource::Active,
        etag: "\"sha256:test\"".to_owned(),
        security_revision: None,
        stored: None,
    }
}

/// A deadline no test run comes near: these tests are about verdicts, and
/// `a_run_past_its_deadline_returns_nothing` about the bound.
fn far_deadline() -> Instant {
    Instant::now() + Duration::from_secs(600)
}

fn run(document: &Value) -> RunReport {
    run_with(document, &resources())
}

fn run_with(document: &Value, resources: &SyntheticResources) -> RunReport {
    let suite = parse_suite(document).expect("the suite is valid");
    let digest = suite.digest.clone();
    let outcome = run_against_policy(
        policy(),
        PolicyAuthority::Standalone,
        &suite,
        resources,
        far_deadline(),
    )
    .expect("policy compiles and the run finishes");
    RunReport::new(digest, binding(), outcome)
}

fn refused(document: &Value) -> Diagnostics {
    parse_suite(document).expect_err("the suite is refused")
}

fn codes(diagnostics: &Diagnostics) -> Vec<(&'static str, String)> {
    diagnostics
        .diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.pointer.clone()))
        .collect()
}

#[test]
fn every_case_kind_decides_through_the_evaluator_and_passes() {
    let report = run(&suite(passing_cases()));
    let failures: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| {
            (
                case.id.clone(),
                case.status,
                case.mismatches.clone(),
                case.actual.clone(),
            )
        })
        .collect();
    assert!(failures.is_empty(), "unexpected outcomes: {failures:?}");
    assert_eq!(report.status, RunStatus::Passed);
    assert_eq!(
        report.summary,
        Summary {
            total: passing_cases().len(),
            passed: passing_cases().len(),
            failed: 0,
            incomplete: 0,
            errors: 0,
        }
    );
}

/// A case's `organization` is the organization authentication verified for
/// its principal, and decides an identity mapping in every lane exactly as
/// it would on a live one (#243): stated, it is captured; omitted, the
/// principal has none; another issuer's never applies. No rendering repeats
/// it.
#[test]
fn a_case_organization_decides_identity_mappings_as_a_live_lane_does() {
    const ORGANIZATION_CANARY: &str = "organization-canary-5d1e";
    let mapped = Policy::validate_json_value(json!({
        "schema_version": "1.0.0",
        "default_action": "deny",
        "roles": { "reader": { "permissions": ["orders:read"] } },
        "identity_mappings": [{
            "id": "canary-readers",
            "issuer": "https://idp.example.test",
            "organizations": [ORGANIZATION_CANARY],
            "grant_roles": ["reader"]
        }],
        "routes": [{ "id": "orders", "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" }],
        "rate_limits": [{
            "id": "readers",
            "principal": { "roles": ["reader"] },
            "requests_per_second": 5,
            "burst": 10
        }],
        "tools": { "reports.export": { "allowed_roles": ["reader"] } }
    }))
    .expect("the mapped policy is valid");
    let member = json!({
        "subject": SUBJECT_CANARY,
        "issuer": "https://idp.example.test/",
        "organization": ORGANIZATION_CANARY,
        "auth_method": "bearer_token"
    });
    let mut outsider = member.clone();
    outsider["organization"] = json!("another-organization");
    let mut unverified = member.clone();
    unverified
        .as_object_mut()
        .expect("object")
        .remove("organization");
    let mut elsewhere = member.clone();
    elsewhere["issuer"] = json!("https://other.example.test");
    let mut cases = Vec::new();
    for (name, principal, admitted) in [
        ("member", member, true),
        ("outsider", outsider, false),
        ("unverified", unverified, false),
        ("elsewhere", elsewhere, false),
    ] {
        let (logical, reason, tool_reason, rate_override) = if admitted {
            ("allow", "matched_rule", "allowed", json!(0))
        } else {
            (
                "deny",
                "missing_permission",
                "role_not_allowed",
                Value::Null,
            )
        };
        cases.push(json!({
            "id": format!("{name}-reads-orders"),
            "kind": "http",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": principal,
            "expect": { "logical": logical, "reason": reason }
        }));
        cases.push(json!({
            "id": format!("{name}-invokes-export"),
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": principal,
            "expect": { "logical": logical, "reason": tool_reason }
        }));
        cases.push(json!({
            "id": format!("{name}-rate-override"),
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": principal,
            "expect": { "rate_override": rate_override }
        }));
    }
    let document = suite(cases);
    let parsed = parse_suite(&document).expect("the suite is valid");
    let outcome = run_against_policy(
        mapped,
        PolicyAuthority::Standalone,
        &parsed,
        &resources(),
        far_deadline(),
    )
    .expect("policy compiles and the run finishes");
    let report = RunReport::new(parsed.digest.clone(), binding(), outcome);
    let failures: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| (case.id.clone(), case.status, case.actual.clone()))
        .collect();
    assert!(failures.is_empty(), "unexpected outcomes: {failures:?}");
    let rendered = serde_json::to_string(&report::to_json(&report).expect("json")).expect("text");
    assert!(!rendered.contains(ORGANIZATION_CANARY));

    // Under a policy without mappings the organization reads nothing.
    let mut claimed = suite(vec![json!({
        "id": "organization-is-not-a-role",
        "kind": "http",
        "request": { "method": "GET", "path": "/orders/1" },
        "principal": {
            "subject": "subject-1",
            "organization": ORGANIZATION_CANARY,
            "roles": ["reader"],
            "auth_method": "bearer_token"
        },
        "expect": { "logical": "allow", "matched": { "route": 0 } }
    })]);
    assert_eq!(run(&claimed).status, RunStatus::Passed);
    // An organization is a bounded, non-empty string, refused at its pointer.
    for value in [
        json!(""),
        json!(7),
        json!("o".repeat(crate::policy_eval::MAX_FACT_VALUE_BYTES + 1)),
    ] {
        claimed["cases"][0]["principal"]["organization"] = value;
        let diagnostics = refused(&claimed);
        assert_eq!(
            codes(&diagnostics)
                .into_iter()
                .map(|(_, pointer)| pointer)
                .collect::<Vec<_>>(),
            vec!["/cases/0/principal/organization".to_owned()]
        );
    }
}

/// A case's `scopes` and `claims` are the verified facts its principal's JWT
/// validation captured, and decide scope and claim conditions and an
/// identity mapping's `scopes` in every lane as a live one does: stated, they
/// are captured; another issuer's never match; omitted, they were not
/// captured, so the answer is incomplete, never a pass. No rendering repeats
/// a claim value.
#[test]
fn case_scopes_and_claims_decide_identity_matchers_as_a_live_lane_does() {
    const CLAIM_CANARY: &str = "claim-canary-77e1";
    let policy = Policy::validate_json_value(json!({
        "schema_version": "1.0.0",
        "default_action": "deny",
        "roles": {
            "writer": { "permissions": ["orders:write"] },
            "reader": { "permissions": ["orders:read"] }
        },
        "identity_mappings": [
            { "id": "writers", "issuer": "https://idp.example.test", "scopes": ["orders.write"], "grant_roles": ["writer"] },
            { "id": "everyone", "issuer": "https://idp.example.test", "grant_roles": ["reader"] }
        ],
        "rules": [
            {
                "id": "engineering-reports",
                "path": "/reports/**",
                "action": "allow",
                "conditions": { "claim": {
                    "issuer": "https://idp.example.test",
                    "name": "department",
                    "in": ["engineering"]
                } }
            },
            { "id": "reports-closed", "path": "/reports/**", "action": "deny" },
            {
                "id": "exports-need-a-scope",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "not": { "scope": {
                    "issuer": "https://idp.example.test",
                    "in": ["reports.export"]
                } } }
            }
        ],
        "routes": [
            { "id": "orders-write", "methods": ["PUT"], "path_prefix": "/orders", "permission": "orders:write" },
            { "id": "orders-read", "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" }
        ],
        "tools": { "reports.export": { "allowed_roles": ["reader"] } }
    }))
    .expect("the policy is valid");
    let principal = |scopes: Option<Value>, claims: Option<Value>, issuer: &str| {
        let mut principal = json!({
            "subject": SUBJECT_CANARY,
            "issuer": issuer,
            "auth_method": "bearer_token"
        });
        if let Some(scopes) = scopes {
            principal["scopes"] = scopes;
        }
        if let Some(claims) = claims {
            principal["claims"] = claims;
        }
        principal
    };
    let issuer = "https://idp.example.test";
    let engineer = principal(
        Some(json!(["orders.write", "reports.export"])),
        Some(json!({ "department": "engineering", "nickname": CLAIM_CANARY })),
        issuer,
    );
    let seller = principal(
        Some(json!(["orders.read"])),
        Some(json!({ "department": [CLAIM_CANARY, "sales"] })),
        issuer,
    );
    let elsewhere = principal(
        Some(json!(["orders.write", "reports.export"])),
        Some(json!({ "department": "engineering" })),
        "https://other.example.test",
    );
    let http = |id: &str, method: &str, path: &str, principal: &Value, expect: Value| {
        json!({
            "id": id,
            "kind": "http",
            "request": { "method": method, "path": path },
            "principal": principal,
            "expect": expect
        })
    };
    let tool = |id: &str, principal: &Value, expect: Value| {
        json!({
            "id": id,
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": principal,
            "expect": expect
        })
    };
    let decided = suite(vec![
        http(
            "engineer-writes",
            "PUT",
            "/orders/1",
            &engineer,
            json!({ "logical": "allow", "matched": { "route": 0 } }),
        ),
        http(
            "seller-cannot-write",
            "PUT",
            "/orders/1",
            &seller,
            json!({ "logical": "deny", "reason": "missing_permission" }),
        ),
        http(
            "seller-reads",
            "GET",
            "/orders/1",
            &seller,
            json!({ "logical": "allow", "matched": { "route": 1 } }),
        ),
        http(
            "engineer-reports",
            "GET",
            "/reports/q3",
            &engineer,
            json!({ "logical": "allow", "matched": { "rule": "engineering-reports" } }),
        ),
        http(
            "seller-no-reports",
            "GET",
            "/reports/q3",
            &seller,
            json!({ "logical": "deny", "matched": { "rule": "reports-closed" } }),
        ),
        http(
            "elsewhere-no-reports",
            "GET",
            "/reports/q3",
            &elsewhere,
            json!({ "logical": "deny", "matched": { "rule": "reports-closed" } }),
        ),
        tool("engineer-exports", &engineer, json!({ "logical": "allow" })),
        tool(
            "seller-no-export",
            &seller,
            json!({ "logical": "deny", "matched": { "rule": "exports-need-a-scope" } }),
        ),
    ]);
    let run = |document: &Value| {
        let parsed = parse_suite(document).expect("the suite is valid");
        let outcome = run_against_policy(
            policy.clone(),
            PolicyAuthority::Standalone,
            &parsed,
            &resources(),
            far_deadline(),
        )
        .expect("policy compiles and the run finishes");
        RunReport::new(parsed.digest.clone(), binding(), outcome)
    };
    let report = run(&decided);
    let failures: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| (case.id.clone(), case.status, case.actual.clone()))
        .collect();
    assert!(failures.is_empty(), "unexpected outcomes: {failures:?}");
    let rendered = serde_json::to_string(&report::to_json(&report).expect("json")).expect("text");
    assert!(!rendered.contains(CLAIM_CANARY));

    // Facts the case does not state were not captured: whatever the case
    // expects, the answer is incomplete.
    let unstated = principal(None, None, issuer);
    let undecided = run(&suite(vec![
        http(
            "scopes-unstated",
            "GET",
            "/orders/1",
            &unstated,
            json!({ "logical": "allow" }),
        ),
        http(
            "claim-unstated",
            "GET",
            "/reports/q3",
            &principal(Some(json!([])), None, issuer),
            json!({ "logical": "deny" }),
        ),
        tool(
            "export-scopes-unstated",
            &principal(None, Some(json!({})), issuer),
            json!({ "logical": "deny" }),
        ),
    ]));
    assert_eq!(undecided.status, RunStatus::Incomplete);
    for case in &undecided.cases {
        assert_eq!(case.status, CaseStatus::Incomplete, "{}", case.id);
        let actual = case.actual.as_ref().expect("an indeterminate answer");
        assert_eq!(
            actual.limitation,
            Some("missing_matcher_fact"),
            "{}",
            case.id
        );
    }

    // Scopes and claims are bounded and typed; a claim no allowlist may list
    // is refused as a credential is, and no refused value is repeated.
    for (member, value, pointer, code) in [
        (
            "scopes",
            json!("orders.write"),
            "/cases/0/principal/scopes",
            "invalid_type",
        ),
        (
            "scopes",
            json!(["orders write"]),
            "/cases/0/principal/scopes/0",
            "invalid_value",
        ),
        (
            "scopes",
            json!(vec!["s"; crate::auth::principal::MAX_PRINCIPAL_SCOPES + 1]),
            "/cases/0/principal/scopes",
            "too_many_facts",
        ),
        (
            "claims",
            json!(["department"]),
            "/cases/0/principal/claims",
            "invalid_type",
        ),
        (
            "claims",
            json!({ "jti": CLAIM_CANARY }),
            "/cases/0/principal/claims/jti",
            "forbidden_field",
        ),
        (
            "claims",
            json!({ "department": { "name": CLAIM_CANARY } }),
            "/cases/0/principal/claims/department",
            "invalid_value",
        ),
        (
            "claims",
            json!({ "department": "x".repeat(crate::auth::principal::MAX_VERIFIED_CLAIM_VALUE_BYTES + 1) }),
            "/cases/0/principal/claims/department",
            "invalid_value",
        ),
        (
            "claims",
            json!({ "groups": vec!["g"; crate::auth::principal::MAX_VERIFIED_CLAIM_VALUES + 1] }),
            "/cases/0/principal/claims/groups",
            "invalid_value",
        ),
    ] {
        let mut principal = engineer.clone();
        principal[member] = value;
        let document = suite(vec![http(
            "refused",
            "GET",
            "/orders/1",
            &principal,
            json!({ "logical": "allow" }),
        )]);
        let diagnostics = refused(&document);
        assert_eq!(
            codes(&diagnostics),
            vec![(code, pointer.to_owned())],
            "{member}"
        );
        let rendered =
            serde_json::to_string(&diagnostics.diagnostics).expect("diagnostics serialize");
        assert!(!rendered.contains(CLAIM_CANARY), "{rendered}");
    }
}

#[test]
fn a_wrong_expectation_fails_and_names_every_mismatch_in_order() {
    let report = run(&suite(vec![json!({
        "id": "wrong",
        "kind": "http",
        "request": { "method": "GET", "path": "/internal/x" },
        "principal": "anonymous",
        "expect": {
            "logical": "allow",
            "effect": "allow",
            "reason": "default_allow",
            "matched": { "rule": "public-health" }
        }
    })]));
    let case = &report.cases[0];
    assert_eq!(case.status, CaseStatus::Failed);
    assert_eq!(case.mismatches, ["logical", "effect", "reason", "matched"]);
    assert_eq!(report.status, RunStatus::Failed);
    let actual = case
        .actual
        .as_ref()
        .expect("a decided case reports its answer");
    assert_eq!(actual.logical, Some("deny"));
    assert_eq!(actual.effect, Some("block"));
}

#[test]
fn an_expectation_on_one_field_ignores_the_others() {
    let report = run(&suite(vec![json!({
        "id": "logical-only",
        "kind": "http",
        "request": { "method": "GET", "path": "/reports/x" },
        "principal": "anonymous",
        "expect": { "logical": "deny" }
    })]));
    assert_eq!(report.cases[0].status, CaseStatus::Passed);
}

#[test]
fn a_wrong_rate_override_fails() {
    let report = run(&suite(vec![json!({
        "id": "rate",
        "kind": "rate",
        "request": { "method": "POST", "path": "/orders/1" },
        "principal": reader(),
        "expect": { "rate_override": 0 }
    })]));
    assert_eq!(report.cases[0].status, CaseStatus::Failed);
    assert_eq!(report.cases[0].mismatches, ["rate_override"]);
}

#[test]
fn run_status_is_the_worst_outcome_and_never_passes_an_empty_run() {
    let summary = |passed, failed, incomplete, errors| Summary {
        total: passed + failed + incomplete + errors,
        passed,
        failed,
        incomplete,
        errors,
    };
    assert_eq!(summary(3, 0, 0, 0).status(), RunStatus::Passed);
    assert_eq!(summary(2, 1, 0, 0).status(), RunStatus::Failed);
    assert_eq!(summary(1, 1, 1, 0).status(), RunStatus::Incomplete);
    assert_eq!(summary(1, 1, 1, 1).status(), RunStatus::Error);
    assert_eq!(summary(0, 0, 0, 0).status(), RunStatus::Failed);
}

/// A run is a cooperative bound on CPU time, like a simulation: past its
/// deadline it decides no further case and returns no partial report, which
/// could read as a smaller suite that passed.
#[test]
fn a_run_past_its_deadline_returns_nothing() {
    let suite = parse_suite(&suite(passing_cases())).expect("the suite is valid");
    let past = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    assert!(matches!(
        run_against_policy(
            policy(),
            PolicyAuthority::Standalone,
            &suite,
            &resources(),
            past
        ),
        Err(RunError::DeadlineExceeded)
    ));
    // The same suite inside its deadline decides every case.
    let outcome = run_against_policy(
        policy(),
        PolicyAuthority::Standalone,
        &suite,
        &resources(),
        far_deadline(),
    )
    .expect("the run finishes");
    assert_eq!(outcome.summary.total, passing_cases().len());
}

#[test]
fn the_digest_is_the_jcs_digest_of_the_document_and_ignores_member_order() {
    let first = parse_suite(&suite(passing_cases())).expect("valid");
    let reordered: Value = serde_json::from_str(
        r#"{"cases":[{"principal":"anonymous","expect":{"effect":"allow","logical":"allow"},"request":{"path":"/health","method":"GET"},"kind":"http","id":"a"}],"schema_version":"policy-tests.v1"}"#,
    )
    .expect("json");
    let canonical = suite(vec![json!({
        "id": "a",
        "kind": "http",
        "request": { "method": "GET", "path": "/health" },
        "principal": "anonymous",
        "expect": { "logical": "allow", "effect": "allow" }
    })]);
    let reordered = parse_suite(&reordered).expect("valid");
    let canonical = parse_suite(&canonical).expect("valid");
    assert_eq!(reordered.digest, canonical.digest);
    assert_ne!(first.digest, canonical.digest);
    assert!(first.digest.starts_with("sha256:"));
    assert_eq!(first.digest.len(), "sha256:".len() + 64);
}

#[test]
fn schema_dispatch_is_exact() {
    for version in [
        json!("policy-tests.v2"),
        json!("policy-tests.v1.0"),
        json!("Policy-Tests.v1"),
        json!(1),
    ] {
        let mut document = suite(passing_cases());
        document["schema_version"] = version;
        let diagnostics = refused(&document);
        assert_eq!(
            codes(&diagnostics),
            [("unsupported_schema_version", "/schema_version".to_owned())]
        );
    }
    let mut document = suite(passing_cases());
    document
        .as_object_mut()
        .expect("object")
        .remove("schema_version");
    assert!(codes(&refused(&document)).contains(&("missing_field", "/schema_version".to_owned())));
}

#[test]
fn an_empty_or_oversized_suite_is_refused() {
    assert_eq!(
        codes(&refused(&suite(Vec::new()))),
        [("empty_suite", "/cases".to_owned())]
    );
    let case = passing_cases().remove(0);
    let many = (0..=MAX_CASES)
        .map(|index| {
            let mut case = case.clone();
            case["id"] = json!(format!("case-{index}"));
            case
        })
        .collect();
    assert_eq!(
        codes(&refused(&suite(many))),
        [("too_many_cases", "/cases".to_owned())]
    );
}

#[test]
fn case_ids_are_unique_and_restricted() {
    let mut cases = passing_cases();
    cases[1]["id"] = cases[0]["id"].clone();
    assert_eq!(
        codes(&refused(&suite(cases))),
        [("duplicate_case_id", "/cases/1/id".to_owned())]
    );
    for id in ["", "-leading", "has space", "quote\"", "<xml>"] {
        let mut cases = passing_cases();
        cases[0]["id"] = json!(id);
        let diagnostics = refused(&suite(cases));
        assert_eq!(diagnostics.diagnostics.len(), 1, "{id}");
        assert_eq!(diagnostics.diagnostics[0].pointer, "/cases/0/id");
    }
}

#[test]
fn credentials_have_no_field_and_naming_one_is_refused_without_echoing_it() {
    const CANARY: &str = "credential-value-canary-c0ffee";
    let mut cases = passing_cases();
    cases[1]["principal"]["token"] = json!(CANARY);
    cases[2]["Authorization"] = json!(CANARY);
    cases[3]["request"]["headers"] = json!({ "cookie": CANARY });
    cases[4]["request"]["query"] = json!(CANARY);
    let diagnostics = refused(&suite(cases));
    assert_eq!(
        codes(&diagnostics),
        [
            ("forbidden_field", "/cases/1/principal/token".to_owned()),
            ("forbidden_field", "/cases/2/Authorization".to_owned()),
            ("forbidden_field", "/cases/3/request/headers".to_owned()),
            ("unknown_field", "/cases/4/request/query".to_owned()),
        ]
    );
    let rendered = serde_json::to_string(&diagnostics).expect("diagnostics serialize");
    assert!(!rendered.contains(CANARY));
}

#[test]
fn invalid_inputs_are_refused_with_pointers_and_never_echoed() {
    const CANARY: &str = "value-canary-5a5a";
    let mut cases = passing_cases();
    cases[0]["request"]["path"] = json!(format!("/health?{CANARY}"));
    cases[1]["request"]["method"] = json!(format!("GET {CANARY}"));
    cases[2]["request"]["host"] = json!(format!("{CANARY}.example.test:8443"));
    cases[3]["principal"]["auth_method"] = json!(CANARY);
    cases[4]["expect"]["logical"] = json!("indeterminate");
    cases[5]["expect"]["reason"] = json!(CANARY);
    cases[6]["request"]["target"]["upstream_origin"] =
        json!(format!("https://user:{CANARY}@upstream.example.test"));
    cases[7]["request"]["target"]["kind"] = json!(CANARY);
    cases[8]["request"]["target"]["canonical_path"] = json!("relative/path");
    cases[9]["tool"]["operation"] = json!(CANARY);
    cases[10]["expect"]["matched"] = json!({ "route": 0 });
    cases[16]["expect"]["rate_override"] = json!(-1);
    cases[17]["kind"] = json!(CANARY);
    let diagnostics = refused(&suite(cases));
    assert_eq!(
        codes(&diagnostics),
        [
            ("invalid_path", "/cases/0/request/path".to_owned()),
            ("invalid_method", "/cases/1/request/method".to_owned()),
            ("invalid_host", "/cases/2/request/host".to_owned()),
            ("invalid_value", "/cases/3/principal/auth_method".to_owned()),
            ("invalid_value", "/cases/4/expect/logical".to_owned()),
            ("invalid_value", "/cases/5/expect/reason".to_owned()),
            (
                "invalid_origin",
                "/cases/6/request/target/upstream_origin".to_owned()
            ),
            ("invalid_value", "/cases/7/request/target/kind".to_owned()),
            (
                "invalid_path",
                "/cases/8/request/target/canonical_path".to_owned()
            ),
            ("invalid_value", "/cases/9/tool/operation".to_owned()),
            ("invalid_value", "/cases/10/expect/matched".to_owned()),
            ("invalid_value", "/cases/16/expect/rate_override".to_owned()),
            ("invalid_value", "/cases/17/kind".to_owned()),
        ]
    );
    let rendered = serde_json::to_string(&diagnostics).expect("diagnostics serialize");
    assert!(!rendered.contains(CANARY));
}

#[test]
fn eligibility_requires_an_authenticated_principal() {
    let mut cases = passing_cases();
    cases[13]["principal"] = json!("anonymous");
    assert_eq!(
        codes(&refused(&suite(cases))),
        [("inconsistent_case", "/cases/13/principal".to_owned())]
    );
}

#[test]
fn a_principal_outside_the_authenticated_shape_is_refused() {
    let mut cases = passing_cases();
    cases[1]["principal"]["roles"] = json!((0..257)
        .map(|index| format!("role-{index}"))
        .collect::<Vec<_>>());
    cases[3]["principal"]["subject"] = json!("x".repeat(4097));
    let diagnostics = refused(&suite(cases));
    assert_eq!(
        codes(&diagnostics),
        [
            ("invalid_principal", "/cases/1/principal".to_owned()),
            ("invalid_principal", "/cases/3/principal".to_owned()),
        ]
    );
}

#[test]
fn diagnostics_are_bounded() {
    let cases = (0..200)
        .map(|index| json!({ "id": format!("c{index}"), "kind": "nope" }))
        .collect();
    let diagnostics = refused(&suite(cases));
    assert_eq!(diagnostics.diagnostics.len(), super::suite::MAX_DIAGNOSTICS);
    assert!(diagnostics.truncated);
}

#[test]
fn reports_are_deterministic_and_carry_no_fixture_values() {
    let document = suite(passing_cases());
    let first = run(&document);
    let second = run(&document);
    let json_first = serde_json::to_vec(&report::to_json(&first).expect("json")).expect("bytes");
    let json_second = serde_json::to_vec(&report::to_json(&second).expect("json")).expect("bytes");
    assert_eq!(json_first, json_second);
    let sarif = serde_json::to_string(&report::to_sarif(&first)).expect("sarif");
    let junit = report::to_junit(&first);
    assert_eq!(junit, report::to_junit(&second));
    let json_text = String::from_utf8(json_first).expect("utf-8");
    for rendering in [&json_text, &sarif, &junit] {
        for canary in [SUBJECT_CANARY, HOST_CANARY, PATH_CANARY, "idp.example.test"] {
            assert!(
                !rendering.contains(canary),
                "a rendering repeats the fixture value {canary}"
            );
        }
    }
}

#[test]
fn the_json_report_binds_suite_policy_and_evaluator() {
    let report = run(&suite(passing_cases()));
    let value = report::to_json(&report).expect("json");
    assert_eq!(value["schema_version"], json!("policy-test-results.v1"));
    assert_eq!(value["status"], json!("passed"));
    assert_eq!(value["mode"], json!("test"));
    assert_eq!(
        value["suite"]["schema_version"],
        json!(SUITE_SCHEMA_VERSION)
    );
    assert_eq!(value["suite"]["digest"], json!(report.suite.digest));
    assert_eq!(value["policy"]["source"], json!("active"));
    assert_eq!(value["policy"]["etag"], json!("\"sha256:test\""));
    assert!(value["policy"].get("security_revision").is_none());
    assert_eq!(
        value["evaluator"]["http_semantics_version"],
        json!(crate::policy_eval::HTTP_SEMANTICS_VERSION)
    );
    assert!(value["not_evaluated"]
        .as_array()
        .expect("list")
        .contains(&json!("authentication")));
    let health = &value["cases"][0];
    assert_eq!(health["id"], json!("health-is-public"));
    assert_eq!(health["pointer"], json!("/cases/0"));
    assert_eq!(health["kind"], json!("http"));
    assert_eq!(
        health["actual"]["matched"],
        json!({ "rule": "public-health" })
    );
    assert_eq!(health["actual"]["complete"], json!(true));
    let rate = value["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["id"] == json!("anonymous-never-reaches-an-override"))
        .expect("rate case");
    assert_eq!(rate["expected"]["rate_override"], Value::Null);
    assert_eq!(rate["actual"]["rate_override"], Value::Null);
}

#[test]
fn sarif_reports_only_cases_that_did_not_pass() {
    let mut cases = passing_cases();
    cases[0]["expect"]["logical"] = json!("deny");
    let report = run(&suite(cases));
    let sarif = report::to_sarif(&report);
    assert_eq!(sarif["version"], json!("2.1.0"));
    let run = &sarif["runs"][0];
    assert_eq!(
        run["tool"]["driver"]["name"],
        json!("greengateway-policy-tests")
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], json!("policy-test/failed"));
    assert_eq!(results[0]["ruleIndex"], json!(0));
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["id"],
        json!("policy-test/failed")
    );
    assert_eq!(
        results[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        json!("/cases/0")
    );
    assert_eq!(
        results[0]["message"]["text"],
        json!("Case health-is-public failed: logical expected deny, got allow.")
    );
    assert_eq!(run["properties"]["status"], json!("failed"));
    assert_eq!(run["properties"]["summary"]["failed"], json!(1));
    let passing = report::to_sarif(&run_passing());
    assert_eq!(passing["runs"][0]["results"], json!([]));
    assert_eq!(passing["runs"][0]["properties"]["status"], json!("passed"));
}

fn run_passing() -> RunReport {
    run(&suite(passing_cases()))
}

#[test]
fn junit_counts_failures_and_escapes_attributes() {
    let mut cases = passing_cases();
    cases[0]["expect"]["logical"] = json!("deny");
    let mut report = run(&suite(cases));
    report.policy.etag = "\"<&'>\"".to_owned();
    let xml = report::to_junit(&report);
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    let total = passing_cases().len();
    assert!(xml.contains(&format!(
        "<testsuites name=\"greengateway-policy-tests\" tests=\"{total}\" failures=\"1\" errors=\"0\" skipped=\"0\">"
    )));
    assert!(
        xml.contains("<property name=\"policy_etag\" value=\"&quot;&lt;&amp;&apos;&gt;&quot;\"/>")
    );
    assert!(xml.contains("<testcase classname=\"policy.http\" name=\"health-is-public\">"));
    assert!(xml.contains(
        "<failure type=\"expectation_mismatch\" message=\"Case health-is-public failed: logical expected deny, got allow.\"/>"
    ));
    assert!(xml.contains("<testcase classname=\"policy.rate\" name=\"reader-rate-override\"/>"));
    assert_eq!(xml.matches("<testcase ").count(), total);
}

/// A stored candidate is named in every rendering by its identifiers: a
/// draft by id and revision, a history version by number. An active or
/// inline policy has no stored identity, and no rendering invents one.
#[test]
fn every_rendering_names_the_stored_candidate_it_judged() {
    let mut report = run_passing();
    report.policy.source = PolicySource::Draft;
    report.policy.stored = Some(StoredCandidate::Draft {
        draft_id: "pd_0123456789abcdef0123456789abcdef".to_owned(),
        revision: 2,
    });
    let json = report::to_json(&report).expect("json");
    assert_eq!(
        json["policy"],
        json!({
            "source": "draft",
            "etag": "\"sha256:test\"",
            "draft_id": "pd_0123456789abcdef0123456789abcdef",
            "draft_revision": 2
        })
    );
    let sarif = report::to_sarif(&report);
    let properties = &sarif["runs"][0]["properties"];
    assert_eq!(properties["policy_source"], json!("draft"));
    assert_eq!(
        properties["policy_draft_id"],
        json!("pd_0123456789abcdef0123456789abcdef")
    );
    assert_eq!(properties["policy_draft_revision"], json!(2));
    let xml = report::to_junit(&report);
    assert!(xml.contains("<property name=\"policy_source\" value=\"draft\"/>"));
    assert!(xml.contains(
        "<property name=\"policy_draft_id\" value=\"pd_0123456789abcdef0123456789abcdef\"/>"
    ));
    assert!(xml.contains("<property name=\"policy_draft_revision\" value=\"2\"/>"));

    report.policy.source = PolicySource::Revision;
    report.policy.stored = Some(StoredCandidate::Revision { version: 9 });
    let json = report::to_json(&report).expect("json");
    assert_eq!(
        json["policy"],
        json!({ "source": "revision", "etag": "\"sha256:test\"", "version": 9 })
    );
    assert_eq!(
        report::to_sarif(&report)["runs"][0]["properties"]["policy_version"],
        json!(9)
    );
    assert!(report::to_junit(&report).contains("<property name=\"policy_version\" value=\"9\"/>"));

    let active = report::to_json(&run_passing()).expect("json");
    assert_eq!(
        active["policy"],
        json!({ "source": "active", "etag": "\"sha256:test\"" })
    );
    assert!(!report::to_junit(&run_passing()).contains("policy_version"));
}

/// Every resource a snapshot reads, present, so its snapshot is complete.
fn complete_resource_view(connections_etag: &str) -> PolicyResourceView {
    PolicyResourceView {
        configuration: Some("sha256:configuration".to_owned()),
        egress: Some(std::sync::Arc::new(
            crate::policy_eval::egress::CompiledEgressPolicy::new(
                crate::policy_eval::egress::EgressControls {
                    allowed_hosts: std::collections::HashSet::new(),
                    allowed_host_globs: Vec::new(),
                    allowed_ports: std::collections::HashSet::new(),
                    deny_private_ips: true,
                    nat64_prefixes: Vec::new(),
                    private_ip_allow_cidrs: Vec::new(),
                },
            ),
        )),
        tools: Some(ToolInventory {
            names: std::collections::BTreeSet::new(),
            definitions: std::collections::BTreeMap::new(),
            digest: "sha256:tools".to_owned(),
        }),
        connections: Some(ConnectionInventory {
            etag: connections_etag.to_owned(),
            endpoints: Vec::new(),
        }),
        admin: Some(AdminSurface {
            policy_route: "/v1/admin/policy".to_owned(),
            policy_route_exempt: false,
        }),
        security_revision: None,
        verified_claims: ClaimAllowlists::default(),
        principal_issuers: None,
    }
}

fn junit_property_names(xml: &str) -> Vec<&str> {
    xml.split("<property name=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

/// A run's report names the resource snapshot it was evaluated against and
/// whether the resources changed during the run, in every rendering.
#[test]
fn a_report_with_resources_renders_them_in_every_format() {
    let snapshot = PolicyResourceSnapshot::of(&complete_resource_view("\"connections\""));
    let digest = snapshot.digest().expect("a complete snapshot has a digest");
    let current = snapshot.freshness_against(&snapshot);
    let mut report = run_passing().with_resources(snapshot.clone(), current);

    let json = report::to_json(&report).expect("json");
    assert_eq!(
        json["resource_snapshot"],
        serde_json::to_value(&snapshot).expect("snapshot serializes")
    );
    assert_eq!(json["resource_snapshot"]["complete"], json!(true));
    assert_eq!(json["resource_snapshot"]["digest"], json!(digest));
    assert_eq!(
        json["resource_freshness"],
        json!({ "status": "current", "reasons": [] })
    );

    let sarif = report::to_sarif(&report);
    let properties = &sarif["runs"][0]["properties"];
    assert_eq!(properties["resource_snapshot_complete"], json!(true));
    assert_eq!(properties["resource_snapshot_digest"], json!(digest));
    assert_eq!(properties["resource_freshness_status"], json!("current"));

    // After the security revision, before a stored candidate's identifiers.
    report.policy.security_revision = Some(7);
    report.policy.source = PolicySource::Draft;
    report.policy.stored = Some(StoredCandidate::Draft {
        draft_id: "pd_0123456789abcdef0123456789abcdef".to_owned(),
        revision: 2,
    });
    let xml = report::to_junit(&report);
    assert_eq!(
        junit_property_names(&xml),
        [
            "status",
            "suite_digest",
            "policy_source",
            "policy_etag",
            "gateway_version",
            "http_semantics_version",
            "tool_semantics_version",
            "security_revision",
            "resource_snapshot_complete",
            "resource_snapshot_digest",
            "resource_freshness_status",
            // The run's egress lane layered no known section.
            "egress_section",
            "policy_draft_id",
            "policy_draft_revision",
        ]
    );
    assert!(xml.contains("<property name=\"resource_snapshot_complete\" value=\"true\"/>"));
    assert!(xml.contains(&format!(
        "<property name=\"resource_snapshot_digest\" value=\"{digest}\"/>"
    )));
    assert!(xml.contains("<property name=\"resource_freshness_status\" value=\"current\"/>"));

    // Resources that changed during the run are named stale, and the run's
    // own status does not change because of it.
    let changed = PolicyResourceSnapshot::of(&complete_resource_view("\"connections:2\""));
    let stale = snapshot.freshness_against(&changed);
    let report = run_passing().with_resources(snapshot, stale);
    assert_eq!(report.status, RunStatus::Passed);
    let json = report::to_json(&report).expect("json");
    assert_eq!(
        json["resource_freshness"],
        json!({ "status": "stale", "reasons": ["connections_changed"] })
    );
    assert_eq!(
        report::to_sarif(&report)["runs"][0]["properties"]["resource_freshness_status"],
        json!("stale")
    );
    assert!(report::to_junit(&report)
        .contains("<property name=\"resource_freshness_status\" value=\"stale\"/>"));
}

/// A report no endpoint gave resources and no egress controls decided, as
/// an evidence package builds it, renders exactly as it did before resources
/// and egress sections were reported.
#[test]
fn a_report_without_resources_renders_as_before() {
    let report = run_with(&suite(passing_cases()), &SyntheticResources::none());
    let json = report::to_json(&report).expect("json");
    assert!(json.get("resource_snapshot").is_none());
    assert!(json.get("resource_freshness").is_none());
    let bound = &json["synthetic_resources"];
    assert!(bound.get("egress_section").is_none(), "{bound}");
    assert!(bound.get("candidate_egress").is_none(), "{bound}");
    // Without resources the run cannot decide every case it holds.
    assert_eq!(report.status, RunStatus::Incomplete);
    assert_eq!(report.policy.security_revision, None);
    // The whole SARIF run properties object and the whole JUnit properties
    // block, values included: an extra or changed property fails here.
    let sarif = report::to_sarif(&report);
    assert_eq!(
        sarif["runs"][0]["properties"],
        json!({
            "status": "incomplete",
            "suite_schema_version": "policy-tests.v1",
            "suite_digest": report.suite.digest,
            "policy_source": report.policy.source.as_str(),
            "policy_etag": report.policy.etag,
            "summary": json["summary"],
            "not_evaluated": json["not_evaluated"],
        })
    );
    let xml = report::to_junit(&report);
    let block = xml
        .split_once("    <properties>\n")
        .and_then(|(_, rest)| rest.split_once("    </properties>\n"))
        .map(|(block, _)| block)
        .expect("the suite has a properties block");
    let expected: String = [
        ("status", "incomplete"),
        ("suite_digest", report.suite.digest.as_str()),
        ("policy_source", report.policy.source.as_str()),
        ("policy_etag", "&quot;sha256:test&quot;"),
        ("gateway_version", env!("CARGO_PKG_VERSION")),
        (
            "http_semantics_version",
            report.evaluator.http_semantics_version,
        ),
        (
            "tool_semantics_version",
            report.evaluator.tool_semantics_version,
        ),
    ]
    .iter()
    .map(|(name, value)| format!("      <property name=\"{name}\" value=\"{value}\"/>\n"))
    .collect();
    assert_eq!(block, expected);
}

/// A report whose egress cases a candidate's own section decided names that
/// section and the restart it needs in SARIF and JUnit too, with the values
/// the JSON report carries, after the resource members; a report judged by
/// the active section names only the section.
#[test]
fn a_candidate_egress_section_is_named_in_sarif_and_junit() {
    let active = test_active_section();
    let candidate = crate::rbac::EgressPolicy {
        ports: vec![8443],
        ..active.clone()
    };
    let resources = active_test_resources(&active);
    let parsed = parse_suite(&suite(vec![egress_case(
        json!({ "scheme": "https", "host": "api.example.test", "port": 443 }),
        Some(json!({ "hypothetical_addresses": ["93.184.216.34:443"] })),
        json!({ "logical": "allow", "reason": "allowed" }),
    )]))
    .expect("the suite is valid");
    let run_under = |section: &crate::rbac::EgressPolicy| {
        let mut under_test = policy();
        under_test.egress = section.clone();
        let outcome = run_against_policy(
            under_test,
            PolicyAuthority::Standalone,
            &parsed,
            &resources,
            far_deadline(),
        )
        .expect("policy compiles and the run finishes");
        RunReport::new(parsed.digest.clone(), binding(), outcome)
    };
    let fixed = [
        "status",
        "suite_digest",
        "policy_source",
        "policy_etag",
        "gateway_version",
        "http_semantics_version",
        "tool_semantics_version",
    ];

    let report = run_under(&candidate);
    let json = report::to_json(&report).expect("json");
    let bound = &json["synthetic_resources"];
    assert_eq!(bound["egress_section"], json!("candidate"));
    assert_eq!(
        bound["candidate_egress"],
        json!("egress_change_requires_restart")
    );
    let sarif = report::to_sarif(&report);
    let properties = &sarif["runs"][0]["properties"];
    assert_eq!(properties["egress_section"], bound["egress_section"]);
    assert_eq!(properties["candidate_egress"], bound["candidate_egress"]);
    // Without a resource snapshot, the two still follow the fixed members.
    let xml = report::to_junit(&report);
    let mut expected = fixed.to_vec();
    expected.extend(["egress_section", "candidate_egress"]);
    assert_eq!(junit_property_names(&xml), expected);
    assert!(xml.contains("<property name=\"egress_section\" value=\"candidate\"/>"));
    assert!(xml.contains(
        "<property name=\"candidate_egress\" value=\"egress_change_requires_restart\"/>"
    ));

    // With one, they follow the resource members.
    let snapshot = PolicyResourceSnapshot::of(&complete_resource_view("\"connections\""));
    let current = snapshot.freshness_against(&snapshot);
    let report = run_under(&candidate).with_resources(snapshot, current);
    let mut expected = fixed.to_vec();
    expected.extend([
        "resource_snapshot_complete",
        "resource_snapshot_digest",
        "resource_freshness_status",
        "egress_section",
        "candidate_egress",
    ]);
    assert_eq!(junit_property_names(&report::to_junit(&report)), expected);
    let sarif = report::to_sarif(&report);
    assert_eq!(
        sarif["runs"][0]["properties"]["candidate_egress"],
        json!("egress_change_requires_restart")
    );

    // The active section is named, and no restart is.
    let report = run_under(&active);
    let json = report::to_json(&report).expect("json");
    assert_eq!(
        json["synthetic_resources"]["egress_section"],
        json!("active")
    );
    let sarif = report::to_sarif(&report);
    let properties = &sarif["runs"][0]["properties"];
    assert_eq!(properties["egress_section"], json!("active"));
    assert!(properties.get("candidate_egress").is_none());
    let xml = report::to_junit(&report);
    let mut expected = fixed.to_vec();
    expected.push("egress_section");
    assert_eq!(junit_property_names(&xml), expected);
    assert!(xml.contains("<property name=\"egress_section\" value=\"active\"/>"));

    // A candidate section that leaves no lane: its egress cases are
    // incomplete, no section is named, and the restart still is.
    let report = run_under(&crate::rbac::EgressPolicy {
        cidrs: vec!["not-a-cidr".to_owned()],
        ..crate::rbac::EgressPolicy::default()
    });
    let json = report::to_json(&report).expect("json");
    let bound = &json["synthetic_resources"];
    assert!(bound.get("egress_section").is_none(), "{bound}");
    assert_eq!(
        bound["candidate_egress"],
        json!("egress_change_requires_restart")
    );
    let sarif = report::to_sarif(&report);
    let properties = &sarif["runs"][0]["properties"];
    assert!(properties.get("egress_section").is_none(), "{properties}");
    assert_eq!(properties["candidate_egress"], bound["candidate_egress"]);
    let xml = report::to_junit(&report);
    let mut expected = fixed.to_vec();
    expected.push("candidate_egress");
    assert_eq!(junit_property_names(&xml), expected);
    assert!(xml.contains(
        "<property name=\"candidate_egress\" value=\"egress_change_requires_restart\"/>"
    ));
}

fn suite_schema() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/schemas/policy-tests.v1.schema.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

/// The published schema and the parser agree on the documents both can
/// judge: everything the parser accepts in these tests, the schema accepts,
/// and the refusals JSON Schema can express are refused by both.
#[test]
fn the_published_schema_agrees_with_the_parser() {
    let schema = suite_schema();
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    // One document for every kind: an isolated sequence on a principal with
    // a verified organization and an egress case sit beside the others.
    let mut cases = passing_cases();
    cases[1]["principal"]["organization"] = json!("acme");
    let organized = cases[1]["principal"].clone();
    cases.push(json!({
        "id": "organized-sequence",
        "kind": "rate",
        "request": { "method": "GET", "path": "/orders/1" },
        "principal": organized.clone(),
        "sequence": { "at_ms": [0, 5, 5] },
        "expect": { "rate_override": null, "steps": ["allowed", "allowed", "limited"] }
    }));
    let mut egress = egress_case(
        json!({ "scheme": "https", "host": "api.example.test", "port": 443 }),
        Some(json!({ "hypothetical_addresses": ["203.0.113.7:443"] })),
        json!({ "logical": "allow" }),
    );
    egress["id"] = json!("organized-egress");
    cases.push(egress);
    let accepted = suite(cases);
    assert!(parse_suite(&accepted).is_ok());
    if let Err(error) = validator.validate(&accepted) {
        panic!("the schema refuses a suite the parser accepts: {error}");
    }
    let last = accepted["cases"].as_array().map_or(0, Vec::len) - 1;
    let mut refusals = Vec::new();
    // An egress case has no principal, so none with an organization either.
    let mut document = accepted.clone();
    document["cases"][last]["principal"] = organized;
    refusals.push(document);
    let mut document = accepted.clone();
    document["cases"][last - 1]["principal"]["organization"] = json!("");
    refusals.push(document);
    let mut document = suite(passing_cases());
    document["schema_version"] = json!("policy-tests.v2");
    refusals.push(document);
    refusals.push(suite(Vec::new()));
    for (index, member, value) in [(1, "token", json!("x")), (0, "unexpected", json!(true))] {
        let mut cases = passing_cases();
        cases[index][member] = value;
        refusals.push(suite(cases));
    }
    let mut cases = passing_cases();
    cases[4]["expect"]["logical"] = json!("indeterminate");
    refusals.push(suite(cases));
    let mut cases = passing_cases();
    cases[10]["expect"]["matched"] = json!({ "route": 0 });
    refusals.push(suite(cases));
    let mut cases = passing_cases();
    cases[0]["id"] = json!("-leading");
    refusals.push(suite(cases));
    let mut cases = passing_cases();
    cases[16]["expect"] = json!({});
    refusals.push(suite(cases));
    for organization in [json!(""), json!(["acme"])] {
        let mut cases = passing_cases();
        cases[1]["principal"]["organization"] = organization;
        refusals.push(suite(cases));
    }
    for document in refusals {
        assert!(parse_suite(&document).is_err(), "parser: {document}");
        assert!(!validator.is_valid(&document), "schema: {document}");
    }
}

/// Every reason code the schema lists is one the parser accepts for that
/// lane, and every decisive code the evaluator reports is listed.
#[test]
fn the_published_schema_lists_exactly_the_reason_codes_the_parser_accepts() {
    use crate::policy_eval::{tools::ToolReason, Reason};
    let schema = suite_schema();
    let listed = |definition: &str| -> Vec<String> {
        schema["$defs"][definition]["properties"]["reason"]["enum"]
            .as_array()
            .expect("a reason enum")
            .iter()
            .map(|code| code.as_str().expect("a code").to_owned())
            .collect()
    };
    let http = listed("http_expect");
    let decisive_http = [
        Reason::MatchedRule,
        Reason::MissingPermission,
        Reason::MissingPrincipal,
        Reason::DefaultAllow,
        Reason::DefaultDeny,
        Reason::HostPolicyRequired,
    ];
    assert_eq!(http.len(), decisive_http.len());
    for reason in decisive_http {
        assert!(http.contains(&reason.as_str().to_owned()));
        assert_eq!(
            super::suite::parse_http_reason(reason.as_str()),
            Some(reason)
        );
    }
    assert!(super::suite::parse_http_reason(Reason::Incomplete.as_str()).is_none());
    let tool = listed("tool_expect");
    let decisive_tool = [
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
    ];
    assert_eq!(tool.len(), decisive_tool.len());
    for reason in decisive_tool {
        assert!(tool.contains(&reason.as_str().to_owned()));
        assert_eq!(
            super::suite::parse_tool_reason(reason.as_str()),
            Some(reason)
        );
    }
    assert!(super::suite::parse_tool_reason(ToolReason::Incomplete.as_str()).is_none());
}

/// The runner and the live tool adapters ask the same evaluator the same
/// questions, so over a matrix of tools, principals and rendered requests
/// they must agree: a visibility case is allowed exactly when the live
/// listing shows the tool, and a rendered request is decided by exactly the
/// rule the live executor would report.
#[test]
fn tool_cases_agree_with_the_live_tool_adapters() {
    use crate::{
        audit::{sink::tests::CaptureSink, AuditLog, AuditSink},
        auth::{AuthMethod, Principal},
        middleware::rbac::RbacState,
    };
    use std::sync::Arc;

    let policy = policy();
    let audit = AuditLog::new(Arc::new(CaptureSink::new()) as Arc<dyn AuditSink>);
    let live = RbacState::new(policy.clone(), vec![], false, audit);
    let principals: Vec<(Value, Option<Principal>)> = vec![
        (json!("anonymous"), None),
        (
            reader(),
            Some(Principal {
                user_id: SUBJECT_CANARY.to_owned(),
                issuer: Some("https://idp.example.test".to_owned()),
                email: None,
                org_id: None,
                roles: vec!["reader".to_owned()],
                session_id: String::new(),
                auth_method: AuthMethod::Bearer,
                scopes: None,
                verified_claims: Vec::new(),
            }),
        ),
        (
            auditor(),
            Some(Principal {
                user_id: "auditor-1".to_owned(),
                issuer: None,
                email: None,
                org_id: None,
                roles: vec!["auditor".to_owned()],
                session_id: String::new(),
                auth_method: AuthMethod::Cookie,
                scopes: None,
                verified_claims: Vec::new(),
            }),
        ),
    ];
    let tools = ["reports.export", "disabled.tool", "no.such.tool"];
    let rendered = [
        ("POST", "/render/blocked"),
        ("GET", "/render/blocked"),
        ("DELETE", "/internal/x"),
        ("GET", "/health"),
        ("PUT", "/render/a%2Fb"),
    ];
    let mut cases = Vec::new();
    let mut expected = Vec::new();
    for (principal_index, (principal, live_principal)) in principals.iter().enumerate() {
        for tool in tools {
            cases.push(json!({
                "id": format!("visible-{principal_index}-{tool}"),
                "kind": "tool",
                "tool": { "name": tool, "operation": "visibility" },
                "principal": principal,
                "expect": { "logical": "allow" }
            }));
            expected.push(Ok(live.tool_visible(tool, live_principal.as_ref(), None)));
        }
        for (method, path) in rendered {
            cases.push(json!({
                "id": format!("rendered-{principal_index}-{method}-{}", cases.len()),
                "kind": "tool_http",
                "tool": { "name": "reports.export" },
                "request": { "method": method, "path": path },
                "principal": principal,
                "expect": { "logical": "allow" }
            }));
            expected.push(Err(live
                .evaluate_tool_http_rule(
                    "reports.export",
                    method,
                    path,
                    live_principal.as_ref(),
                    None,
                )
                .expect("the live adapter decides every rendered request here")));
        }
    }
    let report = run(&suite(cases));
    for (case, expected) in report.cases.iter().zip(expected) {
        let actual = case.actual.as_ref().expect("every case is decided");
        match expected {
            Ok(visible) => assert_eq!(actual.effect == Some("allow"), visible, "{}", case.id),
            Err(None) => {
                assert_eq!(actual.reason, Some("no_http_rule"), "{}", case.id);
                assert_eq!(actual.logical, Some("allow"), "{}", case.id);
            }
            Err(Some(decision)) => {
                assert_eq!(
                    actual.matched,
                    Some(super::runner::MatchedView::Rule(
                        decision.matched_rule_id.clone()
                    )),
                    "{}",
                    case.id
                );
                let effect = match decision.action {
                    crate::rbac::RuleAction::Allow => "allow",
                    crate::rbac::RuleAction::Deny => "block",
                    crate::rbac::RuleAction::Shadow => "observe",
                };
                assert_eq!(actual.effect, Some(effect), "{}", case.id);
            }
        }
    }
}

/// A policy whose rules carry request conditions, for the `facts` tests.
fn conditioned_policy() -> Policy {
    Policy::validate_json_value(json!({
        "schema_version": "1.0.0",
        "default_action": "allow",
        "rules": [
            {
                "id": "canary-only",
                "path": "/canary/**",
                "action": "deny",
                "conditions": { "not": { "header": { "name": "x-environment", "in": ["canary"] } } }
            },
            {
                "id": "office-csv-exports",
                "path": "/exports/**",
                "action": "allow",
                "conditions": { "all": [
                    { "source_network": { "cidrs": ["10.0.0.0/8"] } },
                    { "query": { "name": "format", "in": ["csv"] } }
                ] }
            },
            { "id": "exports-closed", "path": "/exports/**", "action": "deny" },
            {
                "id": "maintenance",
                "path": "/maintenance/**",
                "action": "deny",
                "conditions": { "time_window": {
                    "from": "2026-06-01T00:00:00Z",
                    "until": "2026-06-01T02:00:00Z"
                } }
            },
            {
                "id": "exports-from-the-office",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "not": { "source_network": { "cidrs": ["10.0.0.0/8"] } } }
            }
        ],
        "tools": { "reports.export": { "allowed_roles": [] } }
    }))
    .expect("the conditioned policy is valid")
}

fn run_conditioned(document: &Value) -> RunReport {
    let suite = parse_suite(document).expect("the suite is valid");
    let digest = suite.digest.clone();
    let outcome = run_against_policy(
        conditioned_policy(),
        PolicyAuthority::Standalone,
        &suite,
        &resources(),
        far_deadline(),
    )
    .expect("policy compiles and the run finishes");
    RunReport::new(digest, binding(), outcome)
}

fn conditioned_http_case(id: &str, path: &str, facts: Value, logical: &str, rule: &str) -> Value {
    let matched = if rule == "none" {
        json!("none")
    } else {
        json!({ "rule": rule })
    };
    json!({
        "id": id,
        "kind": "http",
        "request": { "method": "GET", "path": path },
        "principal": "anonymous",
        "facts": facts,
        "expect": { "logical": logical, "matched": matched }
    })
}

/// A case states the request facts a condition reads, and decides by them
/// exactly as the live lane would; a fact the case does not state leaves the
/// case incomplete, never passed, whatever it expected.
#[test]
fn case_facts_decide_request_conditions_and_a_missing_fact_is_never_a_pass() {
    const HEADER_CANARY: &str = "header-canary-77d1";
    const QUERY_CANARY: &str = "query-canary-3b8e";
    let report = run_conditioned(&suite(vec![
        conditioned_http_case(
            "canary",
            "/canary/x",
            json!({ "headers": { "x-environment": ["canary"] } }),
            "allow",
            "none",
        ),
        conditioned_http_case(
            "canary-second-line",
            "/canary/x",
            json!({ "headers": { "x-environment": ["prod", "canary"] } }),
            "allow",
            "none",
        ),
        conditioned_http_case(
            "canary-one-line",
            "/canary/x",
            json!({ "headers": { "x-environment": ["prod, canary"] } }),
            "deny",
            "canary-only",
        ),
        conditioned_http_case(
            "no-headers",
            "/canary/x",
            json!({ "headers": {} }),
            "deny",
            "canary-only",
        ),
        conditioned_http_case(
            "unread-header-value",
            "/canary/x",
            json!({ "headers": { "x-environment": [HEADER_CANARY] } }),
            "deny",
            "canary-only",
        ),
        conditioned_http_case(
            "office-csv",
            "/exports/x",
            json!({ "source_ip": "10.1.2.3", "query": { "format": ["pdf", "csv"] } }),
            "allow",
            "office-csv-exports",
        ),
        conditioned_http_case(
            "mapped-office",
            "/exports/x",
            json!({ "source_ip": "::ffff:10.1.2.3", "query": { "format": ["csv"] } }),
            "allow",
            "office-csv-exports",
        ),
        conditioned_http_case(
            "outside",
            "/exports/x",
            json!({ "source_ip": "203.0.113.9", "query": { "format": [QUERY_CANARY] } }),
            "deny",
            "exports-closed",
        ),
        conditioned_http_case(
            "window-opens",
            "/maintenance/x",
            json!({ "now": "2026-06-01T00:00:00Z" }),
            "deny",
            "maintenance",
        ),
        conditioned_http_case(
            "window-shut",
            "/maintenance/x",
            json!({ "now": "2026-06-01T02:00:00Z" }),
            "allow",
            "none",
        ),
        json!({
            "id": "tool-from-the-office",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": reader(),
            "facts": { "source_ip": "10.1.2.3" },
            "expect": { "logical": "allow", "reason": "allowed" }
        }),
        json!({
            "id": "tool-from-outside",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": reader(),
            "facts": { "source_ip": "203.0.113.9" },
            "expect": { "logical": "deny", "matched": { "rule": "exports-from-the-office" } }
        }),
    ]));
    let failures: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| (case.id.clone(), case.status, case.actual.clone()))
        .collect();
    assert!(failures.is_empty(), "unexpected outcomes: {failures:?}");
    let rendered = serde_json::to_string(&report::to_json(&report).expect("json")).expect("text");
    assert!(!rendered.contains(HEADER_CANARY));
    assert!(!rendered.contains(QUERY_CANARY));
    assert!(!rendered.contains("10.1.2.3"));

    // The same questions without the facts they read: incomplete, never a
    // pass, under `not` as much as anywhere, and the limitation says why.
    let report = run_conditioned(&suite(vec![
        json!({
            "id": "canary-unstated",
            "kind": "http",
            "request": { "method": "GET", "path": "/canary/x" },
            "principal": "anonymous",
            "expect": { "logical": "allow" }
        }),
        json!({
            "id": "office-unstated",
            "kind": "http",
            "request": { "method": "GET", "path": "/exports/x" },
            "principal": "anonymous",
            "facts": { "query": { "format": ["csv"] } },
            "expect": { "logical": "allow" }
        }),
        json!({
            "id": "window-unstated",
            "kind": "http",
            "request": { "method": "GET", "path": "/maintenance/x" },
            "principal": "anonymous",
            "facts": { "source_ip": "10.1.2.3" },
            "expect": { "logical": "allow" }
        }),
        json!({
            "id": "tool-unstated",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": reader(),
            "expect": { "logical": "allow" }
        }),
    ]));
    assert_eq!(report.status, RunStatus::Incomplete);
    for case in &report.cases {
        assert_eq!(case.status, CaseStatus::Incomplete, "{}", case.id);
        let actual = case.actual.as_ref().expect("an indeterminate answer");
        assert_eq!(actual.logical, Some("indeterminate"), "{}", case.id);
        assert_eq!(
            actual.limitation,
            Some("missing_matcher_fact"),
            "{}",
            case.id
        );
    }
}

/// Facts are typed and bounded, header and query names are held to the rule
/// conditions' credential check, and no refused value is ever repeated.
#[test]
fn case_facts_refuse_credential_names_and_malformed_values_without_echoing_them() {
    const CANARY: &str = "fact-canary-0f0f";
    let http = |facts: Value| {
        json!({
            "id": "http",
            "kind": "http",
            "request": { "method": "GET", "path": "/canary/x" },
            "principal": "anonymous",
            "facts": facts,
            "expect": { "logical": "allow" }
        })
    };
    let refusals = [
        (
            json!({ "headers": { "authorization": [CANARY] } }),
            ("forbidden_field", "/cases/0/facts/headers/authorization"),
        ),
        (
            json!({ "headers": { "Cookie": [CANARY] } }),
            ("forbidden_field", "/cases/0/facts/headers/Cookie"),
        ),
        (
            json!({ "headers": { "x-forwarded-for": ["10.1.2.3"] } }),
            ("forbidden_field", "/cases/0/facts/headers/x-forwarded-for"),
        ),
        (
            json!({ "headers": { "x-api-key": [CANARY] } }),
            ("forbidden_field", "/cases/0/facts/headers/x-api-key"),
        ),
        (
            json!({ "headers": { "connection": ["close"] } }),
            ("forbidden_field", "/cases/0/facts/headers/connection"),
        ),
        (
            json!({ "query": { "access_token": [CANARY] } }),
            ("forbidden_field", "/cases/0/facts/query/access_token"),
        ),
        (
            json!({ "query": { "State": [CANARY] } }),
            ("forbidden_field", "/cases/0/facts/query/State"),
        ),
        (
            json!({ "token": CANARY }),
            ("forbidden_field", "/cases/0/facts/token"),
        ),
        (
            json!({ "headers": { "X-Environment": [CANARY] } }),
            ("invalid_value", "/cases/0/facts/headers/X-Environment"),
        ),
        (
            json!({ "headers": { "x-environment": [] } }),
            ("invalid_value", "/cases/0/facts/headers/x-environment"),
        ),
        (
            json!({ "headers": { "x-environment": CANARY } }),
            ("invalid_type", "/cases/0/facts/headers/x-environment"),
        ),
        (
            json!({ "headers": { "x-environment": [format!("{CANARY}\n")] } }),
            ("invalid_value", "/cases/0/facts/headers/x-environment/0"),
        ),
        (
            json!({ "source_ip": format!("10.1.2.3:{CANARY}") }),
            ("invalid_value", "/cases/0/facts/source_ip"),
        ),
        (
            json!({ "now": format!("2026-06-01T00:00:00+00:00{CANARY}") }),
            ("invalid_value", "/cases/0/facts/now"),
        ),
        (
            json!({ "query": { "format": vec!["csv"; crate::policy_eval::MAX_FACT_ENTRIES + 1] } }),
            ("too_many_facts", "/cases/0/facts/query"),
        ),
    ];
    for (facts, expected) in refusals {
        let diagnostics = refused(&suite(vec![http(facts.clone())]));
        assert_eq!(
            codes(&diagnostics),
            [(expected.0, expected.1.to_owned())],
            "{facts}"
        );
        let rendered = serde_json::to_string(&diagnostics).expect("diagnostics serialize");
        assert!(!rendered.contains(CANARY), "{rendered}");
    }

    // A tool call has no headers or query; a rate override reads no fact.
    let diagnostics = refused(&suite(vec![
        json!({
            "id": "tool",
            "kind": "tool",
            "tool": { "name": "reports.export" },
            "principal": "anonymous",
            "facts": { "headers": { "x-environment": ["prod"] }, "query": { "format": ["csv"] } },
            "expect": { "logical": "allow" }
        }),
        json!({
            "id": "rate",
            "kind": "rate",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": "anonymous",
            "facts": { "now": "2026-06-01T00:00:00Z" },
            "expect": { "rate_override": null }
        }),
    ]));
    assert_eq!(
        codes(&diagnostics),
        [
            ("fact_not_applicable", "/cases/0/facts/headers".to_owned()),
            ("fact_not_applicable", "/cases/0/facts/query".to_owned()),
            ("unknown_field", "/cases/1/facts".to_owned()),
        ]
    );

    // The published schema reads facts as the parser does.
    let schema = suite_schema();
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    let accepted = suite(vec![http(json!({
        "source_ip": "fd00::7",
        "headers": { "x-environment": ["prod", "canary"] },
        "query": { "format": ["", "csv"] },
        "now": "2026-06-01T00:00:00Z"
    }))]);
    assert!(parse_suite(&accepted).is_ok());
    if let Err(error) = validator.validate(&accepted) {
        panic!("the schema refuses a suite the parser accepts: {error}");
    }
    for facts in [
        json!({ "headers": { "X-Environment": ["prod"] } }),
        json!({ "headers": { "x-environment": [] } }),
        json!({ "now": "2026-06-01T00:00:00.5Z" }),
        json!({ "cookie": "x" }),
    ] {
        let document = suite(vec![http(facts.clone())]);
        assert!(parse_suite(&document).is_err(), "parser: {facts}");
        assert!(!validator.is_valid(&document), "schema: {facts}");
    }
}

fn egress_case(destination: Value, resolution: Option<Value>, expect: Value) -> Value {
    let mut case = json!({
        "id": "egress",
        "kind": "egress",
        "destination": destination,
        "expect": expect
    });
    if let Some(resolution) = resolution {
        case["resolution"] = resolution;
    }
    case
}

/// A destination the static checks admit, with no resolution evidence, is
/// undecided: never a pass, and nothing is resolved to decide it. The same
/// destination with hypothetical evidence is decided over exactly that
/// evidence, and the report never repeats a host or an address.
#[test]
fn an_admitted_destination_without_resolution_evidence_is_incomplete() {
    let destination = json!({ "scheme": "https", "host": "api.example.test", "port": 443 });
    let report = run(&suite(vec![egress_case(
        destination.clone(),
        None,
        json!({ "logical": "allow" }),
    )]));
    let case = &report.cases[0];
    assert_eq!(case.status, CaseStatus::Incomplete);
    assert_eq!(report.status, RunStatus::Incomplete);
    let actual = case.actual.as_ref().expect("an undecided case reports why");
    assert_eq!(actual.logical, Some("indeterminate"));
    assert_eq!(actual.effect, Some("block"));
    assert_eq!(actual.reason, Some("incomplete"));
    assert_eq!(actual.limitation, Some("missing_resolution_evidence"));
    assert!(!actual.complete);

    // An answer on another port is refused, an empty answer set is refused,
    // and a non-global answer is refused by its position only.
    for (addresses, logical, reason) in [
        (json!(["93.184.216.34:443"]), "allow", "allowed"),
        (
            json!(["93.184.216.34:8443"]),
            "deny",
            "unexpected_resolved_port",
        ),
        (json!([]), "deny", "empty_resolution"),
        (json!(["[2001:db8::10]:443"]), "deny", "non_global_address"),
    ] {
        let report = run(&suite(vec![egress_case(
            destination.clone(),
            Some(json!({ "hypothetical_addresses": addresses })),
            json!({ "logical": logical, "reason": reason }),
        )]));
        assert_eq!(report.cases[0].status, CaseStatus::Passed, "{reason}");
        let rendered =
            serde_json::to_string(&report::to_json(&report).expect("json")).expect("serializes");
        for absent in ["api.example.test", "93.184.216.34", "2001:db8"] {
            assert!(!rendered.contains(absent), "the report repeats {absent}");
        }
    }
}

/// Static refusals decide without evidence, in the lane's own order.
#[test]
fn a_statically_refused_destination_is_decided_without_evidence() {
    let cases = [
        (
            json!({ "scheme": "ftp", "host": "api.example.test", "port": 21 }),
            "scheme_not_allowed",
        ),
        (
            json!({ "scheme": "https", "host": "api.example.test", "port": 8443 }),
            "port_not_allowed",
        ),
        (json!({ "scheme": "https", "port": 443 }), "missing_host"),
        (
            json!({ "scheme": "https", "host": "api.example.test", "port": 443, "userinfo": true }),
            "userinfo",
        ),
        (
            json!({ "scheme": "https", "host": "API.Example.Test", "port": 443, "fragment": true }),
            "fragment",
        ),
        (
            json!({ "scheme": "https", "host": "svc.example.test", "port": 443 }),
            "host_not_allowed",
        ),
        (
            json!({ "scheme": "https", "host": "api.example.test" }),
            "missing_port",
        ),
    ];
    for (destination, reason) in cases {
        let report = run(&suite(vec![egress_case(
            destination,
            None,
            json!({ "logical": "deny", "reason": reason }),
        )]));
        assert_eq!(report.cases[0].status, CaseStatus::Passed, "{reason}");
    }
}

/// Without the configuration they are decided by, egress cases and
/// sequences on a global lane are incomplete with a stable code. A sequence
/// on an override still runs: its limits are the policy's own.
#[test]
fn synthetic_cases_without_their_configuration_are_incomplete() {
    let cases = passing_cases();
    let pick = |id: &str| {
        cases
            .iter()
            .find(|case| case["id"] == json!(id))
            .cloned()
            .unwrap_or_else(|| panic!("no case {id}"))
    };
    let report = run_with(
        &suite(vec![
            pick("reader-burst-then-refill"),
            pick("anonymous-sequence-meets-the-read-lane"),
            pick("egress-public-hypothetical-address"),
        ]),
        &SyntheticResources::none(),
    );
    assert_eq!(report.cases[0].status, CaseStatus::Passed);
    for (case, limitation) in report.cases[1..]
        .iter()
        .zip(["missing_rate_lane_configuration", "missing_egress_controls"])
    {
        assert_eq!(case.status, CaseStatus::Incomplete, "{}", case.id);
        let actual = case.actual.as_ref().expect("reports why");
        assert_eq!(actual.limitation, Some(limitation), "{}", case.id);
        assert!(actual.steps.is_none(), "{}", case.id);
    }
    assert_eq!(report.status, RunStatus::Incomplete);
    let value = report::to_json(&report).expect("json");
    assert_eq!(
        value["synthetic_resources"],
        json!({ "egress_controls_digest": null, "global_rate_lanes": "unavailable" })
    );
    let configured = report::to_json(&run(&suite(passing_cases()))).expect("json");
    assert_eq!(
        configured["synthetic_resources"]["global_rate_lanes"],
        json!("configured")
    );
    assert!(configured["synthetic_resources"]["egress_controls_digest"]
        .as_str()
        .is_some_and(|digest| digest.starts_with("sha256:") && digest.len() == 71));
}

/// A test run judges egress cases by the `egress` section of the policy
/// under test: the same suite passes against the active section and fails
/// against one that narrows the ports, and the report's binding follows the
/// policy, marking the candidate's answers restart-required.
#[test]
fn a_test_run_judges_a_candidate_by_its_own_egress_section() {
    let section_a = test_active_section();
    let section_b = crate::rbac::EgressPolicy {
        ports: vec![8443],
        ..section_a.clone()
    };
    let resources = active_test_resources(&section_a);
    let document = suite(vec![egress_case(
        json!({ "scheme": "https", "host": "api.example.test", "port": 443 }),
        Some(json!({ "hypothetical_addresses": ["93.184.216.34:443"] })),
        json!({ "logical": "allow", "reason": "allowed" }),
    )]);
    let parsed = parse_suite(&document).expect("the suite is valid");
    let run_under = |section: &crate::rbac::EgressPolicy| {
        let mut under_test = policy();
        under_test.egress = section.clone();
        let outcome = run_against_policy(
            under_test,
            PolicyAuthority::Standalone,
            &parsed,
            &resources,
            far_deadline(),
        )
        .expect("policy compiles and the run finishes");
        let report = RunReport::new(parsed.digest.clone(), binding(), outcome);
        let value = report::to_json(&report).expect("json");
        (report, value)
    };

    let (report, value) = run_under(&section_a);
    assert_eq!(report.cases[0].status, CaseStatus::Passed);
    assert_eq!(report.status, RunStatus::Passed);
    let bound = &value["synthetic_resources"];
    assert_eq!(bound["egress_section"], json!("active"));
    assert!(bound.get("candidate_egress").is_none());
    assert_eq!(
        bound["egress_controls_digest"].as_str(),
        resources.binding().egress_controls_digest.as_deref()
    );

    let (report, value) = run_under(&section_b);
    assert_eq!(report.cases[0].status, CaseStatus::Failed);
    let actual = report.cases[0]
        .actual
        .as_ref()
        .expect("a failure reports why");
    assert_eq!(actual.reason, Some("port_not_allowed"));
    let bound = &value["synthetic_resources"];
    assert_eq!(bound["egress_section"], json!("candidate"));
    assert_eq!(
        bound["candidate_egress"],
        json!("egress_change_requires_restart")
    );
    let digest = bound["egress_controls_digest"]
        .as_str()
        .expect("the candidate's controls are named");
    assert!(digest.starts_with("sha256:") && digest.len() == 71);
    assert_ne!(
        Some(digest),
        resources.binding().egress_controls_digest.as_deref()
    );
}

/// A step outcome that does not hold fails the case, and the report names
/// the steps expected and found -- outcomes only.
#[test]
fn a_wrong_step_outcome_fails_and_names_the_steps() {
    let report = run(&suite(vec![json!({
        "id": "steps",
        "kind": "rate",
        "request": { "method": "GET", "path": "/orders/1" },
        "principal": "anonymous",
        "sequence": { "at_ms": [0, 0, 0] },
        "expect": { "rate_override": null, "steps": ["allowed", "allowed", "allowed"] }
    })]));
    let case = &report.cases[0];
    assert_eq!(case.status, CaseStatus::Failed);
    assert_eq!(case.mismatches, ["steps"]);
    assert_eq!(
        case.actual.as_ref().and_then(|actual| actual.steps.clone()),
        Some(vec!["allowed", "allowed", "limited"])
    );
    let junit = report::to_junit(&report);
    assert!(junit.contains(
        "Case steps failed: steps expected [allowed, allowed, allowed], got [allowed, allowed, limited]."
    ));
    // Without a steps expectation the same sequence asserts its lane only.
    let report = run(&suite(vec![json!({
        "id": "lane-only",
        "kind": "rate",
        "request": { "method": "GET", "path": "/orders/1" },
        "principal": "anonymous",
        "sequence": { "at_ms": [0, 0, 0] },
        "expect": { "rate_override": null }
    })]));
    assert_eq!(report.cases[0].status, CaseStatus::Passed);
}

fn rate_suite(sequence: Option<Value>, expect: Value) -> Value {
    let mut case = json!({
        "id": "rate",
        "kind": "rate",
        "request": { "method": "GET", "path": "/orders/1" },
        "principal": "anonymous",
        "expect": expect
    });
    if let Some(sequence) = sequence {
        case["sequence"] = sequence;
    }
    suite(vec![case])
}

fn egress_suite(destination: Value, resolution: Option<Value>, expect: Value) -> Value {
    suite(vec![egress_case(destination, resolution, expect)])
}

#[test]
fn sequences_and_egress_cases_are_parsed_strictly() {
    let no_override = || json!({ "rate_override": null });
    let deny = || json!({ "logical": "deny" });
    let https = || json!({ "scheme": "https", "host": "api.example.test" });
    let mut with_principal = egress_case(https(), None, deny());
    with_principal["principal"] = json!("anonymous");
    let refusals: Vec<(Value, &str, &str)> = vec![
        (
            rate_suite(None, json!({ "rate_override": null, "steps": ["allowed"] })),
            "inconsistent_case",
            "/cases/0/expect/steps",
        ),
        (
            rate_suite(
                Some(json!({ "at_ms": [0, 1] })),
                json!({ "rate_override": null, "steps": ["allowed"] }),
            ),
            "inconsistent_case",
            "/cases/0/expect/steps",
        ),
        (
            rate_suite(
                Some(json!({ "at_ms": [0] })),
                json!({ "rate_override": null, "steps": ["throttled"] }),
            ),
            "invalid_value",
            "/cases/0/expect/steps/0",
        ),
        (
            rate_suite(Some(json!({ "at_ms": [5, 4] })), no_override()),
            "sequence_not_monotonic",
            "/cases/0/sequence/at_ms/1",
        ),
        (
            rate_suite(Some(json!({ "at_ms": [] })), no_override()),
            "empty_sequence",
            "/cases/0/sequence/at_ms",
        ),
        (
            rate_suite(Some(json!({ "at_ms": vec![0; 65] })), no_override()),
            "too_many_steps",
            "/cases/0/sequence/at_ms",
        ),
        (
            rate_suite(Some(json!({ "at_ms": [86_400_001u64] })), no_override()),
            "invalid_value",
            "/cases/0/sequence/at_ms/0",
        ),
        (
            rate_suite(Some(json!({ "at_ms": [-1] })), no_override()),
            "invalid_value",
            "/cases/0/sequence/at_ms/0",
        ),
        (
            rate_suite(
                Some(json!({ "at_ms": [0], "clock": "wall" })),
                no_override(),
            ),
            "unknown_field",
            "/cases/0/sequence/clock",
        ),
        (
            suite(vec![with_principal]),
            "unknown_field",
            "/cases/0/principal",
        ),
        (
            suite(vec![
                json!({ "id": "e", "kind": "egress", "expect": { "logical": "deny" } }),
            ]),
            "missing_field",
            "/cases/0/destination",
        ),
        (
            egress_suite(
                json!({ "scheme": "HTTPS", "host": "api.example.test" }),
                None,
                deny(),
            ),
            "invalid_value",
            "/cases/0/destination/scheme",
        ),
        (
            egress_suite(
                json!({ "scheme": "https", "host": "user@api.example.test" }),
                None,
                deny(),
            ),
            "invalid_host",
            "/cases/0/destination/host",
        ),
        (
            egress_suite(
                json!({ "scheme": "https", "host": "api.example.test", "port": 70000 }),
                None,
                deny(),
            ),
            "invalid_value",
            "/cases/0/destination/port",
        ),
        (
            egress_suite(
                json!({ "scheme": "https", "url": "https://api.example.test/" }),
                None,
                deny(),
            ),
            "unknown_field",
            "/cases/0/destination/url",
        ),
        (
            egress_suite(
                https(),
                Some(json!({ "hypothetical_addresses": ["api.example.test:443"] })),
                deny(),
            ),
            "invalid_address",
            "/cases/0/resolution/hypothetical_addresses/0",
        ),
        (
            egress_suite(
                https(),
                Some(json!({ "hypothetical_addresses": vec!["192.0.2.1:443"; 17] })),
                deny(),
            ),
            "too_many_addresses",
            "/cases/0/resolution/hypothetical_addresses",
        ),
        (
            egress_suite(
                https(),
                Some(json!({ "addresses": ["192.0.2.1:443"] })),
                deny(),
            ),
            "unknown_field",
            "/cases/0/resolution/addresses",
        ),
        (
            egress_suite(https(), None, json!({ "logical": "indeterminate" })),
            "invalid_value",
            "/cases/0/expect/logical",
        ),
        (
            egress_suite(
                https(),
                None,
                json!({ "logical": "deny", "reason": "incomplete" }),
            ),
            "invalid_value",
            "/cases/0/expect/reason",
        ),
        (
            egress_suite(
                https(),
                None,
                json!({ "logical": "deny", "matched": "none" }),
            ),
            "unknown_field",
            "/cases/0/expect/matched",
        ),
    ];
    for (document, code, pointer) in refusals {
        let found = codes(&refused(&document));
        assert!(
            found.contains(&(code, pointer.to_owned())),
            "expected {code} at {pointer}, found {found:?} for {document}"
        );
    }
}

/// The egress reason codes the schema lists are exactly the ones an
/// expectation may name.
#[test]
fn the_published_schema_lists_exactly_the_egress_reason_codes() {
    let schema = suite_schema();
    let listed: Vec<&str> = schema["$defs"]["egress_expect"]["properties"]["reason"]["enum"]
        .as_array()
        .expect("an egress reason enum")
        .iter()
        .map(|code| code.as_str().expect("a code"))
        .collect();
    assert_eq!(listed, super::suite::EGRESS_REASONS);
}

fn argument_policy() -> Policy {
    Policy::validate_json_value(json!({
        "schema_version": "1.0.0",
        "rules": [
            {
                "id": "no-eu-exports",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "tool_argument": { "pointer": "/scope/region", "in": ["eu"] } }
            },
            {
                "id": "small-exports",
                "tool_name": "reports.export",
                "action": "allow",
                "conditions": { "tool_argument": { "pointer": "/limit", "in": [10, 100] } }
            },
            { "id": "exports-closed", "tool_name": "reports.export", "action": "deny" }
        ],
        "tools": { "reports.export": {} }
    }))
    .expect("the argument policy is valid")
}

fn tool_invocation(id: &str, arguments: Option<Value>, logical: &str, rule: &str) -> Value {
    let mut case = json!({
        "id": id,
        "kind": "tool",
        "tool": { "name": "reports.export" },
        "principal": "anonymous",
        "expect": { "logical": logical, "matched": { "rule": rule } }
    });
    if let Some(arguments) = arguments {
        case["facts"] = json!({ "arguments": arguments });
    }
    case
}

fn run_arguments(document: &Value) -> RunReport {
    let parsed = parse_suite(document).expect("the suite is valid");
    let digest = parsed.digest.clone();
    let outcome = run_against_policy(
        argument_policy(),
        PolicyAuthority::Standalone,
        &parsed,
        &resources(),
        far_deadline(),
    )
    .expect("policy compiles and the run finishes");
    RunReport::new(digest, binding(), outcome)
}

/// An invocation case states the arguments a validated call carried and is
/// decided by the scalars the rules read; one that states none leaves a rule
/// over them undetermined, never passed. No argument value is repeated.
#[test]
fn case_arguments_decide_tool_argument_conditions_and_are_never_echoed() {
    const ARGUMENT_CANARY: &str = "argument-canary-61d4";
    let report = run_arguments(&suite(vec![
        tool_invocation(
            "eu-export",
            Some(json!({ "scope": { "region": "eu" }, "limit": 10 })),
            "deny",
            "no-eu-exports",
        ),
        tool_invocation(
            "small-export",
            Some(json!({ "scope": { "region": ARGUMENT_CANARY }, "limit": 10.0 })),
            "allow",
            "small-exports",
        ),
        tool_invocation(
            "large-export",
            Some(json!({ "scope": { "region": "us" }, "limit": 5000, "note": ARGUMENT_CANARY })),
            "deny",
            "exports-closed",
        ),
        // A string is never the number a condition lists, nor an array the
        // scalar it lists.
        tool_invocation(
            "typed",
            Some(json!({ "scope": { "region": ["eu"] }, "limit": "10" })),
            "deny",
            "exports-closed",
        ),
    ]));
    let failures: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| (case.id.clone(), case.status, case.actual.clone()))
        .collect();
    assert!(failures.is_empty(), "unexpected outcomes: {failures:?}");
    let json_text = serde_json::to_string(&report::to_json(&report).expect("json")).expect("text");
    let sarif = serde_json::to_string(&report::to_sarif(&report)).expect("sarif");
    let junit = report::to_junit(&report);
    for rendering in [&json_text, &sarif, &junit] {
        assert!(!rendering.contains(ARGUMENT_CANARY), "{rendering}");
    }

    // Without the arguments the rules cannot be decided: incomplete.
    let report = run_arguments(&suite(vec![tool_invocation(
        "unstated",
        None,
        "deny",
        "no-eu-exports",
    )]));
    assert_eq!(report.status, RunStatus::Incomplete);
    let case = &report.cases[0];
    assert_eq!(case.status, CaseStatus::Incomplete);
    let actual = case.actual.as_ref().expect("an indeterminate answer");
    assert_eq!(actual.limitation, Some("missing_matcher_fact"));
}

/// Only an invocation has arguments, and they are bounded; a refusal names
/// where and never what.
#[test]
fn case_arguments_apply_only_to_invocations_and_are_bounded() {
    const CANARY: &str = "argument-canary-a07e";
    for operation in ["visibility", "eligibility"] {
        let preview = json!({
            "id": "preview",
            "kind": "tool",
            "tool": { "name": "reports.export", "operation": operation },
            "principal": reader(),
            "facts": { "arguments": { "region": CANARY } },
            "expect": { "logical": "allow" }
        });
        assert_eq!(
            codes(&refused(&suite(vec![preview]))),
            [("fact_not_applicable", "/cases/0/facts/arguments".to_owned())],
            "{operation}"
        );
    }
    let diagnostics = refused(&suite(vec![
        json!({
            "id": "http",
            "kind": "http",
            "request": { "method": "GET", "path": "/orders/1" },
            "principal": "anonymous",
            "facts": { "arguments": { "region": CANARY } },
            "expect": { "logical": "allow" }
        }),
        json!({
            "id": "rendered",
            "kind": "tool_http",
            "tool": { "name": "reports.export" },
            "request": { "method": "GET", "path": "/exports/1" },
            "principal": "anonymous",
            "facts": { "arguments": { "region": CANARY } },
            "expect": { "logical": "allow" }
        }),
    ]));
    assert_eq!(
        codes(&diagnostics),
        [
            ("fact_not_applicable", "/cases/0/facts/arguments".to_owned()),
            ("fact_not_applicable", "/cases/1/facts/arguments".to_owned()),
        ]
    );

    let mut deep = json!(CANARY);
    for _ in 0..9 {
        deep = json!({ "next": deep });
    }
    let many: serde_json::Map<String, Value> = (0..129)
        .map(|index| (format!("field{index}"), json!(CANARY)))
        .collect();
    for (arguments, expected) in [
        (json!([CANARY]), "invalid_type"),
        (json!(CANARY), "invalid_type"),
        (deep, "invalid_value"),
        (json!({ "region": CANARY.repeat(1024) }), "invalid_value"),
        (Value::Object(many), "too_many_facts"),
    ] {
        let diagnostics = refused(&suite(vec![tool_invocation(
            "bounded",
            Some(arguments),
            "allow",
            "small-exports",
        )]));
        assert_eq!(
            codes(&diagnostics),
            [(expected, "/cases/0/facts/arguments".to_owned())]
        );
        let rendered = serde_json::to_string(&diagnostics).expect("diagnostics serialize");
        assert!(!rendered.contains(CANARY), "{rendered}");
    }

    // The published schema reads arguments as the parser does.
    let schema = suite_schema();
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    let accepted = suite(vec![tool_invocation(
        "schema",
        Some(json!({ "scope": { "region": "eu" }, "labels": ["a"], "limit": 10 })),
        "allow",
        "small-exports",
    )]);
    assert!(parse_suite(&accepted).is_ok());
    if let Err(error) = validator.validate(&accepted) {
        panic!("the schema refuses a suite the parser accepts: {error}");
    }
    let refused_by_both = suite(vec![tool_invocation(
        "schema",
        Some(json!(["eu"])),
        "allow",
        "small-exports",
    )]);
    assert!(parse_suite(&refused_by_both).is_err());
    assert!(!validator.is_valid(&refused_by_both));
}

/// A stored suite and an evidence package must give the same answer on every
/// gateway, so neither takes a target read from the one that runs it.
#[test]
fn a_target_read_from_this_gateway_is_refused_outside_a_simulation() {
    use super::suite::{parse_portable_case, parse_synthetic_case, Diagnostics};
    let mut case = json!({
        "id": "derived", "kind": "http", "principal": "anonymous",
        "request": {
            "method": "GET", "path": "/orders/7", "target": { "kind": "gateway_routing" }
        }
    });
    let mut diagnostics = Diagnostics::new();
    assert!(parse_synthetic_case(&case, "/cases/0", &mut diagnostics).is_some());
    assert!(diagnostics.is_empty());
    assert!(parse_portable_case(&case, "/cases/0", &mut diagnostics).is_none());
    let refused = serde_json::to_string(&diagnostics.diagnostics).expect("serializes");
    assert!(
        refused.contains("/cases/0/request/target/kind"),
        "{refused}"
    );

    case["expect"] = json!({ "logical": "deny" });
    let suite = json!({ "schema_version": "policy-tests.v1", "cases": [case] });
    let Err(diagnostics) = parse_suite(&suite) else {
        panic!("a suite must not read this gateway's routing");
    };
    let refused = serde_json::to_string(&diagnostics.diagnostics).expect("serializes");
    assert!(
        refused.contains("/cases/0/request/target/kind"),
        "{refused}"
    );
}
