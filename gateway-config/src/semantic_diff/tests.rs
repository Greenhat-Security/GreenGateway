use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::*;
use crate::documents::{published_schema, API_VERSION_V1ALPHA1, REPORT_KIND};

const fn test_field(id: &'static str, risk: RiskCode, rule: Rule) -> Field {
    Field {
        id,
        section: Section::Lifecycle,
        class: ChangeClass::Restart,
        risk,
        rule,
    }
}

static ENABLED: Field = test_field(
    "TEST_ENABLED",
    RiskCode::AuthDisabled,
    Rule::LooserWhen(false),
);
static MODE: Field = test_field(
    "TEST_MODE",
    RiskCode::AuthObserveOnly,
    Rule::Ranked(&["required", "observe"]),
);
static LIMIT: Field = test_field("TEST_LIMIT", RiskCode::LimitsLoosened, Rule::HigherIsLooser);
static RETENTION: Field = test_field(
    "TEST_RETENTION",
    RiskCode::AuditDurabilityReduced,
    Rule::LowerIsLooser,
);
static HOSTS: Field = test_field(
    "TEST_HOSTS",
    RiskCode::EgressBroadened,
    Rule::GrowthIsLooser,
);
static ISSUERS: Field = test_field("TEST_ISSUERS", RiskCode::PolicyBroadened, Rule::Restriction);
static SINK: Field = test_field(
    "TEST_SINK",
    RiskCode::AuditDurabilityReduced,
    Rule::AbsenceIsLooser,
);
static ALIAS: Field = test_field(
    "TEST_ALIAS",
    RiskCode::CredentialBindingChanged,
    Rule::AnyChange,
);
static LABEL: Field = test_field("TEST_LABEL", RiskCode::UnknownImpact, Rule::Neutral);
static ROUTES: Field = test_field("TEST_ROUTES", RiskCode::RoutingChanged, Rule::AnyChange);
static ORDERED: Field = test_field(
    "TEST_ORDERED",
    RiskCode::LimitsLoosened,
    Rule::HigherIsLooser,
);
static PROVIDERS: Field = test_field(
    "TEST_PROVIDERS",
    RiskCode::AuthTrustChanged,
    Rule::Unclassified,
);

fn report(diff: &SemanticDiff) -> Value {
    serde_json::to_value(diff).expect("a diff serializes")
}

fn only(diff: &SemanticDiff) -> &Change {
    assert_eq!(diff.changes().len(), 1, "{:?}", report(diff));
    &diff.changes()[0]
}

fn risks(diff: &SemanticDiff) -> Vec<&'static str> {
    diff.risks().into_iter().map(RiskCode::as_str).collect()
}

#[test]
fn every_risk_code_is_stable_sorted_unique_and_described() {
    let texts: Vec<&str> = RiskCode::ALL.iter().map(|code| code.as_str()).collect();
    let mut sorted = texts.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(texts, sorted, "ALL is sorted by text and has no duplicate");
    for code in RiskCode::ALL {
        let reason = code
            .as_str()
            .strip_prefix("risk.")
            .expect("every code is in the risk family");
        assert!(!reason.is_empty());
        assert!(reason.starts_with(|c: char| c.is_ascii_lowercase()));
        assert!(reason
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'));
        assert!(!code.description().is_empty());
    }
    // The ADR's minimum set exists.
    for required in [
        "risk.auth_disabled",
        "risk.auth_observe_only",
        "risk.policy_default_allow",
        "risk.shadow_enabled",
        "risk.exemptions_broadened",
        "risk.listener_exposed",
        "risk.trusted_proxies_changed",
        "risk.public_origin_changed",
        "risk.cookie_or_csrf_weakened",
        "risk.cors_broadened",
        "risk.egress_broadened",
        "risk.private_egress_allowed",
        "risk.plaintext_transport",
        "risk.credential_binding_changed",
        "risk.audit_durability_reduced",
        "risk.limits_loosened",
        "risk.storage_changed",
        "risk.profile_changed",
        "risk.admin_access_path_removed",
        "risk.unknown_impact",
    ] {
        assert!(texts.contains(&required), "{required} is missing");
    }
}

#[test]
fn authentication_egress_policy_evidence_and_unknown_risks_are_high() {
    for code in [
        RiskCode::AuthDisabled,
        RiskCode::AuthObserveOnly,
        RiskCode::AuthTrustChanged,
        RiskCode::AdminAccessPathRemoved,
        RiskCode::EgressBroadened,
        RiskCode::PrivateEgressAllowed,
        RiskCode::PolicyDefaultAllow,
        RiskCode::ShadowEnabled,
        RiskCode::PolicyBroadened,
        RiskCode::ExemptionsBroadened,
        RiskCode::EvidenceNotRequired,
        RiskCode::PolicyTestsNotRequired,
        RiskCode::PolicyApprovalNotRequired,
        RiskCode::UnknownImpact,
    ] {
        assert_eq!(code.severity(), Severity::High, "{}", code.as_str());
    }
    assert_eq!(RiskCode::LimitsLoosened.severity(), Severity::Low);
}

#[test]
fn identical_values_record_nothing() {
    let mut comparison = Comparison::new();
    comparison.flag(&ENABLED, true, true);
    comparison.word(&MODE, "required", "required");
    comparison.count(&LIMIT, Some(5), Some(5));
    comparison.count(&RETENTION, None, None);
    comparison.rate(&LIMIT, 0.0, -0.0);
    comparison.set(&HOSTS, ["b", "a", "a"], ["a", "b"]);
    comparison.sequence(&ROUTES, &[1, 2], &[1, 2]);
    comparison.value(&LABEL, Some("x"), Some("x"));
    comparison.secret::<str>(&ALIAS, None, None);
    let entries = BTreeMap::from([("k", 1)]);
    comparison.entries(
        &PROVIDERS,
        Redaction::Withheld,
        &entries,
        &entries.clone(),
        |_, _| panic!("no entry differs"),
    );
    let diff = comparison.finish();
    assert!(diff.is_empty());
    assert_eq!(diff.severity(), None);
    assert_eq!(
        report(&diff),
        json!({"changed": false, "severity": "none", "riskCodes": [], "sections": [], "changes": []})
    );
}

#[test]
fn a_flag_loosens_only_towards_its_looser_value() {
    let mut comparison = Comparison::new();
    comparison.flag(&ENABLED, true, false);
    let diff = comparison.finish();
    let change = only(&diff);
    assert_eq!(change.effect(), Effect::Loosened);
    assert_eq!(risks(&diff), ["risk.auth_disabled"]);
    assert_eq!(
        change.display(),
        Display::Shown {
            before: Shown::Flag(true),
            after: Shown::Flag(false)
        }
    );

    let mut comparison = Comparison::new();
    comparison.flag(&ENABLED, false, true);
    let diff = comparison.finish();
    assert_eq!(only(&diff).effect(), Effect::Tightened);
    assert!(diff.risks().is_empty());
}

#[test]
fn ranked_words_order_and_an_unlisted_word_is_unknown() {
    let mut comparison = Comparison::new();
    comparison.word(&MODE, "required", "observe");
    assert_eq!(risks(&comparison.finish()), ["risk.auth_observe_only"]);

    let mut comparison = Comparison::new();
    comparison.word(&MODE, "observe", "required");
    assert_eq!(only(&comparison.finish()).effect(), Effect::Tightened);

    let mut comparison = Comparison::new();
    comparison.word(&MODE, "required", "something-else");
    let diff = comparison.finish();
    assert_eq!(only(&diff).effect(), Effect::Unknown);
    assert_eq!(risks(&diff), ["risk.unknown_impact"]);
}

#[test]
fn quantities_treat_unbounded_as_the_highest() {
    for (base, candidate, expected) in [
        (Some(10), Some(11), Effect::Loosened),
        (Some(11), Some(10), Effect::Tightened),
        (Some(10), None, Effect::Loosened),
        (None, Some(10), Effect::Tightened),
        (Some(u64::MAX - 1), Some(u64::MAX), Effect::Loosened),
    ] {
        let mut comparison = Comparison::new();
        comparison.count(&LIMIT, base, candidate);
        assert_eq!(only(&comparison.finish()).effect(), expected);
    }
    let mut comparison = Comparison::new();
    comparison.count(&RETENTION, None, Some(30));
    let diff = comparison.finish();
    assert_eq!(risks(&diff), ["risk.audit_durability_reduced"]);
    assert_eq!(
        report(&diff)["changes"][0]["value"],
        json!({"display": "shown", "before": "unbounded", "after": 30})
    );

    let mut comparison = Comparison::new();
    comparison.rate(&LIMIT, 50.0, 50.5);
    assert_eq!(risks(&comparison.finish()), ["risk.limits_loosened"]);
}

#[test]
fn a_set_is_judged_by_what_was_added_and_removed() {
    let mut comparison = Comparison::new();
    comparison.set(&HOSTS, ["a.test"], ["b.test"]);
    let diff = comparison.finish();
    let change = only(&diff);
    assert_eq!(change.effect(), Effect::Loosened);
    assert_eq!(change.display(), Display::Withheld);
    assert_eq!(
        change.entries(),
        Some(EntryCounts {
            added: 1,
            removed: 1,
            changed: 0
        })
    );

    let mut comparison = Comparison::new();
    comparison.set(&HOSTS, ["a.test", "b.test"], ["b.test"]);
    assert_eq!(only(&comparison.finish()).effect(), Effect::Tightened);
}

#[test]
fn an_emptied_restriction_is_unrestricted() {
    for (base, candidate, expected) in [
        (vec!["a"], vec![], Effect::Loosened),
        (vec![], vec!["a"], Effect::Tightened),
        (vec!["a"], vec!["a", "b"], Effect::Loosened),
        (vec!["a", "b"], vec!["a"], Effect::Tightened),
    ] {
        let mut comparison = Comparison::new();
        comparison.set(&ISSUERS, base, candidate);
        assert_eq!(only(&comparison.finish()).effect(), expected);
    }
}

#[test]
fn optional_values_follow_their_presence_rule() {
    for (base, candidate, kind, effect) in [
        (Some("a"), None, ChangeKind::Removed, Effect::Loosened),
        (None, Some("a"), ChangeKind::Added, Effect::Tightened),
        (Some("a"), Some("b"), ChangeKind::Modified, Effect::Neutral),
    ] {
        let mut comparison = Comparison::new();
        comparison.value(&SINK, base, candidate);
        let diff = comparison.finish();
        let change = only(&diff);
        assert_eq!((change.kind(), change.effect()), (kind, effect));
    }
}

#[test]
fn an_ordered_list_is_counted_and_only_any_change_or_neutral_orders_it() {
    for (field, base, candidate, effect, added, removed) in [
        (&ROUTES, vec![1, 2], vec![1, 2, 3], Effect::Loosened, 1, 0),
        (&ROUTES, vec![1, 2], vec![2, 1], Effect::Loosened, 0, 0),
        (&LABEL, vec![1, 2], vec![2], Effect::Neutral, 0, 1),
        (&ORDERED, vec![1, 2], vec![1, 2, 3], Effect::Unknown, 1, 0),
        (
            &ORDERED,
            vec![1, 1, 2],
            vec![1, 3, 3],
            Effect::Unknown,
            2,
            2,
        ),
    ] {
        let mut comparison = Comparison::new();
        comparison.sequence(field, &base, &candidate);
        let diff = comparison.finish();
        let change = only(&diff);
        assert_eq!(change.effect(), effect);
        assert_eq!(
            change.entries(),
            Some(EntryCounts {
                added,
                removed,
                changed: 0
            })
        );
    }
}

#[test]
fn a_secret_is_only_ever_a_changed_reference() {
    const CANARY: &str = "zqcanary-secret-value";
    let mut comparison = Comparison::new();
    comparison.secret(&ALIAS, Some(CANARY), Some("zqcanary-other"));
    let entries =
        |value: &str| BTreeMap::from([("zqcanary-key-name".to_owned(), value.to_owned())]);
    comparison.entries(
        &PROVIDERS,
        Redaction::Reference,
        &entries(CANARY),
        &entries("zqcanary-replacement"),
        |_, _| vec![Impact::Loosened(RiskCode::CredentialBindingChanged)],
    );
    let diff = comparison.finish();
    let text = serde_json::to_string(&diff).expect("serializes");
    assert!(!text.contains("zqcanary"), "{text}");
    assert!(!format!("{diff:?}").contains("zqcanary"));
    for change in diff.changes() {
        assert_eq!(change.display(), Display::Reference);
    }
    assert_eq!(risks(&diff), ["risk.credential_binding_changed"]);
}

#[test]
fn an_entry_that_differs_without_an_assessed_impact_is_unknown() {
    let mut comparison = Comparison::new();
    comparison.entries(
        &PROVIDERS,
        Redaction::Withheld,
        &BTreeMap::from([("a", 1), ("b", 2)]),
        &BTreeMap::from([("a", 1), ("b", 3), ("c", 4)]),
        |before, after| match (before, after) {
            (None, Some(_)) => vec![Impact::Loosened(RiskCode::AuthTrustChanged)],
            _ => Vec::new(),
        },
    );
    let diff = comparison.finish();
    let change = only(&diff);
    assert_eq!(change.effect(), Effect::Loosened);
    assert_eq!(
        risks(&diff),
        ["risk.auth_trust_changed", "risk.unknown_impact"]
    );
    assert_eq!(
        change.entries(),
        Some(EntryCounts {
            added: 1,
            removed: 0,
            changed: 1
        })
    );
}

#[test]
fn the_report_lists_sorted_risks_sections_and_value_free_changes() {
    let mut comparison = Comparison::new();
    comparison.set(&HOSTS, ["a.test"], ["a.test", "zqcanary.test"]);
    comparison.flag(&ENABLED, true, false);
    let diff = comparison.finish();
    assert_eq!(diff.severity(), Some(Severity::High));
    let report = report(&diff);
    assert_eq!(
        report,
        json!({
            "changed": true,
            "severity": "high",
            "riskCodes": ["risk.auth_disabled", "risk.egress_broadened"],
            "sections": ["lifecycle"],
            "changes": [
                {
                    "field": "TEST_ENABLED",
                    "section": "lifecycle",
                    "kind": "modified",
                    "class": "restart",
                    "effect": "loosened",
                    "severity": "high",
                    "riskCodes": ["risk.auth_disabled"],
                    "value": {"display": "shown", "before": true, "after": false}
                },
                {
                    "field": "TEST_HOSTS",
                    "section": "lifecycle",
                    "kind": "modified",
                    "class": "restart",
                    "effect": "loosened",
                    "severity": "high",
                    "riskCodes": ["risk.egress_broadened"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 1, "removed": 0, "changed": 0}
                }
            ]
        })
    );
    assert!(!report.to_string().contains("zqcanary"));
}

#[test]
fn every_report_fits_the_published_diff_result_schema() {
    let schema = published_schema(API_VERSION_V1ALPHA1, REPORT_KIND).expect("published");
    let mut schema: Value = serde_json::from_str(schema.json).expect("JSON");
    // Validate against the `diffResult` definition with the report schema's
    // other definitions in scope.
    schema["$ref"] = json!("#/$defs/diffResult");
    for member in [
        "type",
        "additionalProperties",
        "required",
        "properties",
        "allOf",
    ] {
        schema
            .as_object_mut()
            .expect("an object schema")
            .remove(member);
    }
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");

    let mut comparison = Comparison::new();
    comparison.flag(&ENABLED, true, false);
    comparison.word(&MODE, "required", "unlisted");
    comparison.count(&RETENTION, None, Some(3));
    comparison.rate(&LIMIT, 1.0, 2.5);
    comparison.set(&HOSTS, ["a"], ["b"]);
    comparison.sequence(&ROUTES, &[1], &[1, 2]);
    comparison.value(&SINK, Some("a"), None);
    comparison.secret(&ALIAS, None, Some("b"));
    let samples = [comparison.finish(), Comparison::new().finish()];
    for diff in samples {
        let report = report(&diff);
        let errors: Vec<String> = validator
            .iter_errors(&report)
            .map(|error| error.to_string())
            .collect();
        assert!(errors.is_empty(), "{errors:?}\n{report}");
    }
}

// --- Bundles and documents ----------------------------------------------------

fn policy_diff(base: &Value, candidate: &Value) -> SemanticDiff {
    let mut comparison = Comparison::new();
    compare_policy(&mut comparison, base, candidate);
    comparison.finish()
}

fn fields(diff: &SemanticDiff) -> Vec<&'static str> {
    diff.changes().iter().map(Change::field).collect()
}

fn base_policy() -> Value {
    json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "roles": {
            "operator": {"permissions": ["admin:status:read"], "issuers": ["provider:primary"]},
            "reader": {"permissions": ["mcp:tools"]}
        },
        "routes": [
            {"methods": ["GET"], "path_prefix": "/v1/admin/status", "permission": "admin:status:read"}
        ],
        "egress": {"hosts": ["api.example.test"], "ports": [443]},
        "rate_limits": [{"requests_per_second": 5.0, "burst": 10}],
        "tools": {"search": {"allowed_roles": ["reader"]}}
    })
}

fn edited(edit: impl FnOnce(&mut Value)) -> Value {
    let mut policy = base_policy();
    edit(&mut policy);
    policy
}

#[test]
fn a_policy_compared_with_itself_or_its_spelled_out_defaults_has_no_change() {
    assert!(policy_diff(&base_policy(), &base_policy()).is_empty());
    let spelled_out = edited(|policy| {
        policy["enforcement_mode"] = json!("enforce");
        policy["rules"] = json!([]);
        policy["egress"]["hosts"] = json!(["API.Example.test", "api.example.test"]);
        policy["egress"]["cidrs"] = json!([]);
        policy["roles"]["reader"]["issuers"] = json!([]);
        policy["tools"]["search"] = json!({
            "enabled": true,
            "allowed_roles": ["reader"],
            "timeout_ms": 30000,
            "max_concurrent": 8
        });
    });
    let diff = policy_diff(&base_policy(), &spelled_out);
    assert!(diff.is_empty(), "{}", report(&diff));
}

#[test]
fn each_known_policy_weakening_carries_its_code() {
    type Edit = fn(&mut Value);
    let cases: &[(Edit, &str, &[&str])] = &[
        (
            |p| p["default_action"] = json!("allow"),
            "policy.default_action",
            &["risk.policy_default_allow"],
        ),
        (
            |p| p["enforcement_mode"] = json!("shadow"),
            "policy.enforcement_mode",
            &["risk.shadow_enabled"],
        ),
        (
            |p| p["roles"]["reader"]["permissions"] = json!(["mcp:tools", "admin:policy:write"]),
            "policy.roles",
            &["risk.policy_broadened"],
        ),
        // `operator` grants an admin permission, so changing who may
        // activate it is also a change to an admin authentication path.
        (
            |p| p["roles"]["operator"]["issuers"] = json!([]),
            "policy.roles",
            &["risk.admin_access_path_removed", "risk.policy_broadened"],
        ),
        (
            |p| p["roles"]["new"] = json!({"permissions": ["admin:config:read"]}),
            "policy.roles",
            &["risk.policy_broadened"],
        ),
        (
            |p| p["egress"]["hosts"] = json!(["api.example.test", "*.example.test"]),
            "policy.egress.hosts",
            &["risk.egress_broadened"],
        ),
        (
            |p| p["egress"]["cidrs"] = json!(["10.0.0.0/8"]),
            "policy.egress.cidrs",
            &["risk.private_egress_allowed"],
        ),
        (
            |p| p["egress"]["ports"] = json!([]),
            "policy.egress.ports",
            &["risk.egress_broadened"],
        ),
        (
            |p| p["rate_limits"][0]["requests_per_second"] = json!(50.0),
            "policy.rate_limits",
            &["risk.limits_loosened"],
        ),
        (
            |p| p["rate_limits"][0]["burst"] = json!(11),
            "policy.rate_limits",
            &["risk.limits_loosened"],
        ),
        (
            |p| p["rate_limits"] = json!([]),
            "policy.rate_limits",
            &["risk.unknown_impact"],
        ),
        (
            |p| p["rate_limits"][0]["methods"] = json!(["GET"]),
            "policy.rate_limits",
            &["risk.unknown_impact"],
        ),
        (
            |p| p["tools"]["search"]["allowed_roles"] = json!([]),
            "policy.tools",
            &["risk.policy_broadened"],
        ),
        (
            |p| p["tools"]["write"] = json!({}),
            "policy.tools",
            &["risk.policy_broadened"],
        ),
        (
            |p| p["tools"]["search"]["timeout_ms"] = json!(60000),
            "policy.tools",
            &["risk.limits_loosened"],
        ),
        (
            |p| p["routes"][0]["permission"] = json!("admin:status:write"),
            "policy.routes",
            &["risk.unknown_impact"],
        ),
        (
            |p| p["future_member"] = json!(true),
            "policy.unmodelled_members",
            &["risk.unknown_impact"],
        ),
    ];
    for (edit, field, expected) in cases {
        let diff = policy_diff(&base_policy(), &edited(*edit));
        assert_eq!(fields(&diff), [*field], "{}", report(&diff));
        assert_eq!(risks(&diff), *expected, "{field}");
    }
}

/// Metadata decides nothing, so changing it is reported as one neutral change
/// that names no section, carries no risk and shows none of the text; a real
/// change beside it is still classified as it is without the metadata.
#[test]
fn element_metadata_is_a_neutral_change_of_its_own() {
    let policy = |metadata: Value, burst: u64| {
        let mut policy = json!({
            "schema_version": "1.0.0",
            "roles": { "admin": { "permissions": ["*"] } },
            "identity_mappings": [{ "id": "m", "issuer": "i", "grant_roles": ["admin"] }],
            "routes": [{ "id": "a", "path_prefix": "/", "permission": "p" }],
            "rules": [{ "id": "b", "path": "/x", "action": "deny" }],
            "rate_limits": [{ "id": "c", "requests_per_second": 1, "burst": burst }]
        });
        for section in ["identity_mappings", "routes", "rules", "rate_limits"] {
            if !metadata.is_null() {
                policy[section][0]["metadata"] = metadata.clone();
            }
        }
        policy
    };
    let plain = policy(Value::Null, 1);
    let named = policy(json!({ "owner": "zqcanary-team" }), 1);
    for (base, candidate) in [
        (&plain, &named),
        (&named, &plain),
        (&named, &policy(json!({ "owner": "other" }), 1)),
    ] {
        let diff = policy_diff(base, candidate);
        assert_eq!(fields(&diff), ["policy.element_metadata"]);
        assert!(diff.risks().is_empty(), "{}", report(&diff));
        assert!(!report(&diff).to_string().contains("zqcanary"));
    }
    assert!(policy_diff(&named, &named).is_empty());

    let diff = policy_diff(&plain, &policy(json!({ "owner": "other" }), 2));
    assert_eq!(
        fields(&diff),
        ["policy.element_metadata", "policy.rate_limits"]
    );
    assert_eq!(risks(&diff), ["risk.limits_loosened"]);
}

#[test]
fn a_route_shadow_override_is_a_shadow_risk() {
    let diff = policy_diff(
        &base_policy(),
        &edited(|p| p["routes"][0]["enforcement_mode"] = json!("shadow")),
    );
    assert_eq!(
        fields(&diff),
        ["policy.routes", "policy.routes.shadow_overrides"]
    );
    assert_eq!(risks(&diff), ["risk.shadow_enabled", "risk.unknown_impact"]);
}

#[test]
fn tightening_a_policy_carries_no_risk() {
    let tightened = edited(|p| {
        p["roles"]["reader"]["permissions"] = json!([]);
        p["egress"]["hosts"] = json!([]);
        p["rate_limits"] = json!([{"requests_per_second": 1.0, "burst": 2}]);
        p["tools"]["search"]["enabled"] = json!(false);
        p["tools"]["search"]["max_concurrent"] = json!(0);
    });
    let diff = policy_diff(&base_policy(), &tightened);
    assert!(!diff.is_empty());
    assert!(diff.risks().is_empty(), "{}", report(&diff));
    for change in diff.changes() {
        assert_eq!(change.effect(), Effect::Tightened, "{}", change.field());
    }
}

#[test]
fn policy_names_and_values_never_reach_the_report() {
    let base = edited(|p| {
        p["id"] = json!("zqcanary-policy-id");
        p["roles"]["zqcanary-role"] = json!({"permissions": ["zqcanary:permission"]});
    });
    let candidate = edited(|p| {
        p["id"] = json!("zqcanary-other-id");
        p["roles"]["zqcanary-role"] = json!({"permissions": ["zqcanary:other"]});
        p["egress"]["hosts"] = json!(["zqcanary.example.test"]);
    });
    let diff = policy_diff(&base, &candidate);
    assert!(!diff.is_empty());
    assert!(!report(&diff).to_string().contains("zqcanary"));
}

fn tools(names: &[(&str, &str)]) -> Value {
    json!({
        "schema_version": "0.1.0",
        "tools": names
            .iter()
            .map(|(name, path)| json!({"name": name, "path": path}))
            .collect::<Vec<_>>()
    })
}

#[test]
fn tool_definitions_are_compared_by_name() {
    let run = |base: Value, candidate: Value| {
        let mut comparison = Comparison::new();
        compare_tools(&mut comparison, &base, &candidate);
        comparison.finish()
    };
    let base = tools(&[("a", "/a"), ("b", "/b")]);
    assert!(run(base.clone(), tools(&[("b", "/b"), ("a", "/a")])).is_empty());
    let added = run(
        base.clone(),
        tools(&[("a", "/a"), ("b", "/b"), ("c", "/c")]),
    );
    assert_eq!(risks(&added), ["risk.tool_surface_broadened"]);
    let removed = run(base.clone(), tools(&[("a", "/a")]));
    assert_eq!(only(&removed).effect(), Effect::Tightened);
    let changed = run(base, tools(&[("a", "/a"), ("b", "/elsewhere")]));
    assert_eq!(risks(&changed), ["risk.unknown_impact"]);
}

const PRODUCTION: &[u8] = br#"{"apiVersion":"greengateway.dev/v1alpha1","kind":"GatewayDeployment","spec":{"profile":"production"}}"#;
const DEVELOPMENT: &[u8] = br#"{"apiVersion":"greengateway.dev/v1alpha1","kind":"GatewayDeployment","spec":{"profile":"development"}}"#;

fn bundle<'a>(policy: ResourceView<'a>) -> BundleView<'a> {
    BundleView {
        api_version: API_VERSION_V1ALPHA1,
        name: "local",
        profile: "production",
        deployment_sha256: "aa",
        deployment_canonical_json: PRODUCTION,
        policy,
        tools: ResourceView::Undeclared,
        connections_from_server: true,
    }
}

fn bundle_diff(base: &BundleView<'_>, candidate: &BundleView<'_>) -> SemanticDiff {
    let mut comparison = Comparison::new();
    compare_bundles(&mut comparison, base, candidate);
    comparison.finish()
}

#[test]
fn deployment_controls_use_the_compiler_risks_and_defaults_in_both_directions() {
    let base = bundle(ResourceView::Undeclared);
    let settings = json!({
        "profile": "production", "authentication":{"enabled": false, "mode":"observe", "exempt_paths":["/"]},
        "authorization":{"exempt_paths":["/"]},
        "csrf":{"enabled":false,"exempt_paths":["/health","/livez","/startupz","/readyz","/version","/metrics","/tenant"]}, "egress":{"deny_private_addresses":false},
        "audit":{"durability":"best_effort"}
    });
    let document = serde_json::to_vec(
        &json!({"apiVersion":API_VERSION_V1ALPHA1,"kind":"GatewayDeployment","spec":settings}),
    )
    .unwrap();
    let candidate = BundleView {
        deployment_canonical_json: &document,
        ..base
    };
    assert_eq!(
        risks(&bundle_diff(&base, &candidate)),
        [
            "risk.auth_disabled",
            "risk.auth_observe_only",
            "risk.cookie_or_csrf_weakened",
            "risk.evidence_not_required",
            "risk.exemptions_broadened",
            "risk.private_egress_allowed"
        ]
    );
    let reverse = bundle_diff(&candidate, &base);
    assert_eq!(reverse.changes().len(), 8);
    assert!(reverse
        .changes()
        .iter()
        .all(|change| change.effect() == Effect::Tightened));

    let mut mixed = settings;
    mixed["authentication"]["unclassified"] = json!("withheld");
    let document = serde_json::to_vec(
        &json!({"apiVersion":API_VERSION_V1ALPHA1,"kind":"GatewayDeployment","spec":mixed}),
    )
    .unwrap();
    let mixed = BundleView {
        deployment_canonical_json: &document,
        ..base
    };
    assert!(risks(&bundle_diff(&base, &mixed)).contains(&"risk.unknown_impact"));
}

#[test]
fn bundle_settings_and_resource_sources_are_compared() {
    let policy = base_policy();
    let pinned = |sha256, document| ResourceView::Bundle { sha256, document };
    let base = bundle(pinned("11", Some(&policy)));
    assert!(bundle_diff(&base, &base).is_empty());

    let development = BundleView {
        profile: "development",
        deployment_sha256: "bb",
        deployment_canonical_json: DEVELOPMENT,
        ..base
    };
    let diff = bundle_diff(&base, &development);
    assert_eq!(fields(&diff), ["deployment.profile", "deployment.sha256"]);
    assert_eq!(risks(&diff), ["risk.profile_changed"]);
    let back = bundle_diff(&development, &base);
    assert_eq!(back.changes()[0].field(), "deployment.profile");
    assert_eq!(back.changes()[0].effect(), Effect::Tightened);
    assert!(back.risks().is_empty());

    let reformatted = BundleView {
        policy: pinned("22", Some(&policy)),
        ..base
    };
    let diff = bundle_diff(&base, &reformatted);
    assert_eq!(fields(&diff), ["resources.policy.sha256"]);
    assert_eq!(only(&diff).effect(), Effect::Neutral);

    // A policy the diff cannot see into can hold other admin role bindings.
    let unreadable = BundleView {
        policy: pinned("22", None),
        ..base
    };
    let diff = bundle_diff(&base, &unreadable);
    assert_eq!(
        fields(&diff),
        ["policy.document", "resources.policy.sha256"]
    );
    assert_eq!(
        risks(&diff),
        ["risk.admin_access_path_removed", "risk.unknown_impact"]
    );

    let server = BundleView {
        policy: ResourceView::Server,
        ..base
    };
    assert_eq!(
        risks(&bundle_diff(&base, &server)),
        ["risk.admin_access_path_removed", "risk.unknown_impact"]
    );

    // Nothing maps a bundle onto the compiler yet to say that declaring no
    // policy means having none, so an undeclared policy counts as one the
    // diff cannot see, as the server's does, and declaring one is no
    // addition.
    let undeclared = bundle(ResourceView::Undeclared);
    for (before, after) in [
        (&undeclared, &base),
        (&base, &undeclared),
        (&undeclared, &server),
    ] {
        assert_eq!(
            risks(&bundle_diff(before, after)),
            ["risk.admin_access_path_removed", "risk.unknown_impact"]
        );
    }
    // The tools document binds no role.
    let tools_from_server = BundleView {
        tools: ResourceView::Server,
        ..base
    };
    assert_eq!(
        risks(&bundle_diff(&base, &tools_from_server)),
        ["risk.unknown_impact"]
    );

    let other_member = BundleView {
        deployment_sha256: "cc",
        deployment_canonical_json: br#"{"apiVersion":"greengateway.dev/v1alpha1","kind":"GatewayDeployment","spec":{"later":1,"profile":"production"}}"#,
        ..base
    };
    let diff = bundle_diff(&base, &other_member);
    assert_eq!(fields(&diff), ["deployment.document", "deployment.sha256"]);
    assert_eq!(risks(&diff), ["risk.unknown_impact"]);

    // A profile change does not hide another member's.
    let both = BundleView {
        profile: "development",
        deployment_sha256: "dd",
        deployment_canonical_json: br#"{"apiVersion":"greengateway.dev/v1alpha1","kind":"GatewayDeployment","spec":{"later":1,"profile":"development"}}"#,
        ..base
    };
    let diff = bundle_diff(&base, &both);
    assert_eq!(
        fields(&diff),
        [
            "deployment.document",
            "deployment.profile",
            "deployment.sha256"
        ]
    );
    assert_eq!(
        risks(&diff),
        ["risk.profile_changed", "risk.unknown_impact"]
    );
}

/// A small deterministic generator, so the property below needs no
/// dependency and fails the same way every time.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn pick<'a>(&mut self, words: &[&'a str]) -> &'a str {
        words[self.below(words.len() as u64) as usize]
    }

    fn words(&mut self, words: &[&'static str]) -> Vec<&'static str> {
        (0..self.below(4)).map(|_| self.pick(words)).collect()
    }

    fn policy(&mut self) -> Value {
        const PERMISSIONS: &[&str] = &["mcp:tools", "admin:status:read", "admin:policy:write"];
        const HOSTS: &[&str] = &["a.test", "B.test", "*.c.test"];
        let mut roles = serde_json::Map::new();
        for name in ["one", "two", "three"] {
            if self.below(2) == 0 {
                roles.insert(
                    name.to_owned(),
                    json!({"permissions": self.words(PERMISSIONS), "auth_methods": self.words(&["bearer_token", "service_token"])}),
                );
            }
        }
        json!({
            "schema_version": "0.1.0",
            "default_action": self.pick(&["allow", "deny"]),
            "enforcement_mode": self.pick(&["enforce", "shadow"]),
            "roles": roles,
            "routes": (0..self.below(3)).map(|index| json!({"path_prefix": format!("/r{index}"), "permission": self.pick(PERMISSIONS)})).collect::<Vec<_>>(),
            "egress": {"hosts": self.words(HOSTS), "ports": (0..self.below(3)).map(|_| 400 + self.below(3)).collect::<Vec<_>>()},
            "tools": {"t": {"enabled": self.below(2) == 0, "max_concurrent": self.below(3)}}
        })
    }
}

/// The same policy with every unordered list reversed and its host patterns
/// in another case.
fn reordered(policy: &Value) -> Value {
    let mut policy = policy.clone();
    let reverse = |value: &mut Value| {
        if let Some(items) = value.as_array_mut() {
            items.reverse();
        }
    };
    if let Some(roles) = policy["roles"].as_object_mut() {
        for role in roles.values_mut() {
            reverse(&mut role["permissions"]);
            reverse(&mut role["auth_methods"]);
        }
    }
    reverse(&mut policy["egress"]["ports"]);
    if let Some(hosts) = policy["egress"]["hosts"].as_array_mut() {
        hosts.reverse();
        for host in hosts.iter_mut() {
            if let Some(text) = host.as_str() {
                *host = json!(text.to_ascii_uppercase());
            }
        }
    }
    policy
}

#[test]
fn generated_policies_have_no_change_against_themselves_or_their_reordering() {
    let mut seeded = Seeded(0x9e37_79b9_7f4a_7c15);
    for _ in 0..500 {
        let policy = seeded.policy();
        assert!(policy_diff(&policy, &policy).is_empty());
        let diff = policy_diff(&policy, &reordered(&policy));
        assert!(diff.is_empty(), "{policy}\n{}", report(&diff));
        // A diff and its reverse name the same fields.
        let other = seeded.policy();
        assert_eq!(
            fields(&policy_diff(&policy, &other)),
            fields(&policy_diff(&other, &policy))
        );
    }
}

/// Known weakenings of a policy, each with the risk code it must carry. Each
/// only adds to what a policy allows, so applying more of them never removes
/// a risk.
const WEAKENINGS: &[(fn(&mut Value), &str)] = &[
    (
        |p| p["default_action"] = json!("allow"),
        "risk.policy_default_allow",
    ),
    (
        |p| p["enforcement_mode"] = json!("shadow"),
        "risk.shadow_enabled",
    ),
    (
        |p| push(&mut p["egress"]["hosts"], json!("weaker.test")),
        "risk.egress_broadened",
    ),
    (
        |p| push(&mut p["egress"]["cidrs"], json!("10.9.0.0/16")),
        "risk.private_egress_allowed",
    ),
    (
        |p| {
            p["roles"]["weaker"] = json!({"permissions": ["admin:policy:write"]});
        },
        "risk.policy_broadened",
    ),
    (
        |p| {
            p["tools"]["weaker"] = json!({"enabled": true});
        },
        "risk.policy_broadened",
    ),
    (
        |p| {
            p["tools"]["t"]["timeout_ms"] = json!(3_600_000);
        },
        "risk.limits_loosened",
    ),
];

fn push(list: &mut Value, item: Value) {
    match list.as_array_mut() {
        Some(items) => items.push(item),
        None => *list = json!([item]),
    }
}

#[test]
fn generated_known_weakenings_are_detected_and_risk_never_falls_as_more_are_applied() {
    let mut seeded = Seeded(0x2545_f491_4f6c_dd1d);
    for _ in 0..300 {
        let base = seeded.policy();
        let mut candidate = base.clone();
        let mut previous = BTreeSet::new();
        let mut previous_severity = None;
        let mut steps = BTreeSet::new();
        for _ in 0..=seeded.below(6) {
            let (weaken, code) = WEAKENINGS[seeded.below(WEAKENINGS.len() as u64) as usize];
            let before = candidate.clone();
            weaken(&mut candidate);
            // A weakening that changed anything is reported by its code.
            let step = policy_diff(&before, &candidate);
            if !step.is_empty() {
                assert!(
                    risks(&step).contains(&code),
                    "{code}\n{before}\n{candidate}"
                );
                steps.insert(code);
            }
            let diff = policy_diff(&base, &candidate);
            let codes: BTreeSet<&'static str> =
                diff.risks().into_iter().map(RiskCode::as_str).collect();
            assert!(
                codes.is_superset(&previous),
                "{previous:?} -> {codes:?}\n{base}\n{candidate}"
            );
            assert!(diff.severity() >= previous_severity);
            previous = codes;
            previous_severity = diff.severity();
        }
        // Against the base, every step's code is still there at the end.
        assert!(previous.is_superset(&steps), "{steps:?} {previous:?}");
    }
}

#[test]
fn the_reference_describes_every_risk_code_with_its_severity() {
    let reference = include_str!("../../../docs/semantic-diff.md");
    for code in RiskCode::ALL {
        let row = format!("| `{}` | {} |", code.as_str(), code.severity().as_str());
        assert!(
            reference.contains(&row),
            "docs/semantic-diff.md lacks {row}"
        );
    }
}

/// The policy members the diff models take the policy loader's defaults,
/// so spelling a default out is no change.
#[test]
fn the_policy_model_takes_the_policy_loaders_defaults() {
    use crate::rbac::policy::{DEFAULT_TOOL_POLICY_MAX_CONCURRENT, DEFAULT_TOOL_POLICY_TIMEOUT_MS};

    assert_eq!(DEFAULT_TOOL_TIMEOUT_MS, DEFAULT_TOOL_POLICY_TIMEOUT_MS);
    assert_eq!(
        DEFAULT_TOOL_MAX_CONCURRENT,
        u64::from(DEFAULT_TOOL_POLICY_MAX_CONCURRENT)
    );
}

// --- Admin role bindings ------------------------------------------------------------

const ADMIN_PATH: &str = "risk.admin_access_path_removed";

fn remove_role(policy: &mut Value, role: &str) {
    policy["roles"]
        .as_object_mut()
        .expect("the policy has roles")
        .remove(role);
}

/// `base_policy`'s `operator` grants an admin permission and `reader` none.
/// Changing or removing a role that grants one changes who holds admin
/// access; a role that only gains one, or is new, takes nobody's.
#[test]
fn changing_or_removing_a_role_that_grants_admin_permissions_raises_the_admin_access_code() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &[&str], Effect)] = &[
        (
            "an admin role removed",
            |p| remove_role(p, "operator"),
            &[ADMIN_PATH],
            Effect::Loosened,
        ),
        (
            "its admin permission removed",
            |p| p["roles"]["operator"]["permissions"] = json!(["mcp:tools"]),
            &[ADMIN_PATH, "risk.policy_broadened"],
            Effect::Loosened,
        ),
        (
            "every permission removed",
            |p| p["roles"]["operator"]["permissions"] = json!([]),
            &[ADMIN_PATH],
            Effect::Loosened,
        ),
        (
            "another admin permission granted",
            |p| {
                p["roles"]["operator"]["permissions"] =
                    json!(["admin:status:read", "admin:policy:write"])
            },
            &[ADMIN_PATH, "risk.policy_broadened"],
            Effect::Loosened,
        ),
        (
            "another issuer",
            |p| p["roles"]["operator"]["issuers"] = json!(["provider:other"]),
            &[ADMIN_PATH, "risk.policy_broadened"],
            Effect::Loosened,
        ),
        (
            "restricted to one authentication method",
            |p| p["roles"]["operator"]["auth_methods"] = json!(["bearer_token"]),
            &[ADMIN_PATH],
            Effect::Loosened,
        ),
        (
            "only its description",
            |p| p["roles"]["operator"]["description"] = json!("Reads gateway status"),
            &[],
            Effect::Neutral,
        ),
        (
            "a role without an admin permission removed",
            |p| remove_role(p, "reader"),
            &[],
            Effect::Tightened,
        ),
        (
            "an admin permission granted to a role that had none",
            |p| p["roles"]["reader"]["permissions"] = json!(["mcp:tools", "admin:policy:write"]),
            &["risk.policy_broadened"],
            Effect::Loosened,
        ),
        (
            "a new role granting everything",
            |p| p["roles"]["root"] = json!({"permissions": ["*"]}),
            &["risk.policy_broadened"],
            Effect::Loosened,
        ),
    ];
    for (case, edit, expected, effect) in cases {
        let diff = policy_diff(&base_policy(), &edited(*edit));
        let change = only(&diff);
        assert_eq!(change.field(), "policy.roles", "{case}");
        assert_eq!(risks(&diff), *expected, "{case}");
        assert_eq!(change.effect(), *effect, "{case}");
        assert_eq!(change.class(), ChangeClass::Live, "{case}");
    }

    // A role granting every permission grants every admin permission.
    let root = edited(|p| p["roles"]["root"] = json!({"permissions": ["*"]}));
    let mut without_root = root.clone();
    remove_role(&mut without_root, "root");
    assert_eq!(risks(&policy_diff(&root, &without_root)), [ADMIN_PATH]);
}

/// `base_policy` in mapped-role mode: `alice` from the issuer holds
/// `operator`, an admin role, and everyone from it holds `reader`.
fn mapped_policy() -> Value {
    edited(|p| {
        p["schema_version"] = json!("1.0.0");
        p["identity_mappings"] = json!([
            {"id": "map-operators", "issuer": "https://issuer.example.test", "subjects": ["alice"], "grant_roles": ["operator"]},
            {"id": "map-readers", "issuer": "https://issuer.example.test", "grant_roles": ["reader"]}
        ]);
    })
}

/// `policy` without its `identity_mappings`, in claimed-role mode.
fn claimed(policy: Value) -> Value {
    let mut policy = policy;
    policy
        .as_object_mut()
        .expect("a policy")
        .remove("identity_mappings");
    policy
}

/// In mapped-role mode the identity mappings bind principals to roles. A
/// mapping that grants an admin role, removed or changed, raises the code.
/// So does switching to mapped roles while a role grants an admin
/// permission, under which claimed roles stop counting and a service token
/// holds no role, and switching back while a mapping grants one.
#[test]
fn changing_how_identities_are_bound_to_admin_roles_raises_the_admin_access_code() {
    let unknown = "risk.unknown_impact";
    // Without `operator`, the one admin role, and the mapping granting it.
    let no_admin_role = |policy: Value| {
        let mut policy = policy;
        remove_role(&mut policy, "operator");
        if let Some(mappings) = policy
            .get_mut("identity_mappings")
            .and_then(Value::as_array_mut)
        {
            mappings.retain(|mapping| mapping["id"] != "map-operators");
        }
        policy
    };
    let cases: [(&str, Value, Value, &[&str]); 9] = [
        (
            "mapped roles switched on",
            base_policy(),
            edited(|p| p["identity_mappings"] = json!([])),
            &[ADMIN_PATH, unknown],
        ),
        (
            "mapped roles switched on where no role grants an admin permission",
            no_admin_role(base_policy()),
            no_admin_role(edited(|p| p["identity_mappings"] = json!([]))),
            &[unknown],
        ),
        (
            "mapped roles switched off",
            mapped_policy(),
            claimed(mapped_policy()),
            &[ADMIN_PATH, unknown],
        ),
        (
            "mapped roles switched off where no mapping grants an admin role",
            no_admin_role(mapped_policy()),
            claimed(no_admin_role(mapped_policy())),
            &[unknown],
        ),
        (
            "an admin mapping removed",
            mapped_policy(),
            {
                let mut policy = mapped_policy();
                policy["identity_mappings"] = json!([policy["identity_mappings"][1].clone()]);
                policy
            },
            &[ADMIN_PATH, unknown],
        ),
        (
            "an admin mapping changed",
            mapped_policy(),
            {
                let mut policy = mapped_policy();
                policy["identity_mappings"][0]["subjects"] = json!(["bob"]);
                policy
            },
            &[ADMIN_PATH, unknown],
        ),
        (
            "a mapping granting no admin role changed",
            mapped_policy(),
            {
                let mut policy = mapped_policy();
                policy["identity_mappings"][1]["auth_methods"] = json!(["bearer_token"]);
                policy
            },
            &[unknown],
        ),
        (
            "another mapping granting an admin role",
            mapped_policy(),
            {
                let mut policy = mapped_policy();
                push(
                    &mut policy["identity_mappings"],
                    json!({"id": "map-oncall", "issuer": "https://issuer.example.test", "subjects": ["carol"], "grant_roles": ["operator"]}),
                );
                policy
            },
            &[unknown],
        ),
        (
            "mappings that cannot be read",
            mapped_policy(),
            edited(|p| p["identity_mappings"] = json!("not a list")),
            &[ADMIN_PATH, unknown],
        ),
    ];
    for (case, before, after, expected) in cases {
        let diff = policy_diff(&before, &after);
        let mappings = diff
            .changes()
            .iter()
            .find(|change| change.field() == "policy.identity_mappings")
            .unwrap_or_else(|| panic!("{case}: {}", report(&diff)));
        let carried: Vec<&str> = mappings.risks().iter().map(|risk| risk.as_str()).collect();
        assert_eq!(carried, expected, "{case}");
    }

    // Their order is no change.
    let mut reordered = mapped_policy();
    if let Some(mappings) = reordered["identity_mappings"].as_array_mut() {
        mappings.reverse();
    }
    assert!(policy_diff(&mapped_policy(), &reordered).is_empty());
}

/// Generated policies: removing a role, or changing who may activate it,
/// raises the code exactly when the role grants an admin permission, and
/// restoring it never does.
#[test]
fn generated_policies_raise_the_admin_access_code_exactly_for_their_admin_roles() {
    let mut seeded = Seeded(0x51_7c_c1_b7_27_22_0a_95);
    for _ in 0..300 {
        let policy = seeded.policy();
        let roles: Vec<String> = policy["roles"]
            .as_object()
            .map(|roles| roles.keys().cloned().collect())
            .unwrap_or_default();
        for role in roles {
            let admin = policy["roles"][&role]["permissions"]
                .as_array()
                .is_some_and(|permissions| {
                    permissions
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|permission| permission == "*" || permission.starts_with("admin:"))
                });
            let mut removed = policy.clone();
            remove_role(&mut removed, &role);
            let mut restricted = policy.clone();
            restricted["roles"][&role]["issuers"] = json!(["provider:elsewhere"]);
            for candidate in [&removed, &restricted] {
                let raised = risks(&policy_diff(&policy, candidate)).contains(&ADMIN_PATH);
                assert_eq!(raised, admin, "{role}\n{policy}\n{candidate}");
            }
            assert!(!risks(&policy_diff(&removed, &policy)).contains(&ADMIN_PATH));
        }
    }
}

#[test]
fn admin_role_names_and_mappings_never_reach_the_report() {
    let base = edited(|p| {
        p["schema_version"] = json!("1.0.0");
        p["roles"]["zqcanary-admin"] = json!({"permissions": ["admin:policy:write"], "issuers": ["https://zqcanary.example.test"]});
        p["identity_mappings"] = json!([
            {"id": "zqcanary-mapping", "issuer": "https://zqcanary.example.test", "subjects": ["zqcanary-subject"], "grant_roles": ["zqcanary-admin"]}
        ]);
    });
    let mut candidate = base.clone();
    remove_role(&mut candidate, "zqcanary-admin");
    candidate["identity_mappings"][0]["subjects"] = json!(["zqcanary-other"]);
    let diff = policy_diff(&base, &candidate);
    assert_eq!(fields(&diff), ["policy.identity_mappings", "policy.roles"]);
    assert!(risks(&diff).contains(&ADMIN_PATH));
    assert!(!report(&diff).to_string().contains("zqcanary"));
    assert!(!format!("{diff:?}").contains("zqcanary"));
}

// --- Bundles: admin sign-in, providers and cluster mode ----------------------------

fn deployment_document(spec: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"apiVersion": API_VERSION_V1ALPHA1, "kind": "GatewayDeployment", "spec": spec}),
    )
    .expect("a deployment document serializes")
}

/// A deployment document whose administrators sign in through `primary`,
/// beside a second provider.
fn signed_in_spec() -> Value {
    json!({
        "profile": "production",
        "authentication": {"providers": [
            {"name": "primary", "type": "jwt", "audience": "greengateway", "issuer": "https://issuer.example.test"},
            {"name": "partner", "type": "jwt", "audience": "greengateway", "issuer": "https://partner.example.test"}
        ]},
        "admin_login": {
            "provider": "primary",
            "client_id": "admin-ui",
            "client_secret": {"secret": "admin-login-client"},
            "redirect_uri": "https://management.example.test/v1/admin/auth/callback"
        }
    })
}

fn spec_edited(edit: impl FnOnce(&mut Value)) -> Value {
    let mut spec = signed_in_spec();
    edit(&mut spec);
    spec
}

fn deployment_diff(base: &Value, candidate: &Value) -> SemanticDiff {
    let (base, candidate) = (
        deployment_document(base.clone()),
        deployment_document(candidate.clone()),
    );
    let view = bundle(ResourceView::Undeclared);
    bundle_diff(
        &BundleView {
            deployment_canonical_json: &base,
            ..view
        },
        &BundleView {
            deployment_canonical_json: &candidate,
            ..view
        },
    )
}

/// A bundle's admin sign-in and providers are compared as the environment's
/// are, under the same names, rather than as the opaque rest of its
/// deployment document.
#[test]
fn a_bundles_admin_sign_in_and_providers_are_admin_authentication_paths() {
    let auth_trust = "risk.auth_trust_changed";
    let cases: [(&str, Value, Value, &str, &[&str], Display); 8] = [
        (
            "the login provider replaced",
            signed_in_spec(),
            spec_edited(|s| s["admin_login"]["provider"] = json!("partner")),
            "ADMIN_LOGIN_PROVIDER",
            &[ADMIN_PATH, auth_trust],
            Display::Withheld,
        ),
        (
            "the login client secret replaced",
            signed_in_spec(),
            spec_edited(|s| {
                s["admin_login"]["client_secret"] = json!({"secret": "rotated-client"})
            }),
            "ADMIN_LOGIN_PROVIDER",
            &[ADMIN_PATH, auth_trust],
            Display::Reference,
        ),
        (
            "admin sign-in removed",
            signed_in_spec(),
            spec_edited(|s| {
                s.as_object_mut().expect("a spec").remove("admin_login");
            }),
            "ADMIN_LOGIN_PROVIDER",
            &[ADMIN_PATH, auth_trust],
            Display::Reference,
        ),
        (
            "admin sign-in where there was none",
            spec_edited(|s| {
                s.as_object_mut().expect("a spec").remove("admin_login");
            }),
            signed_in_spec(),
            "ADMIN_LOGIN_PROVIDER",
            &[auth_trust],
            Display::Reference,
        ),
        (
            "a provider removed",
            signed_in_spec(),
            spec_edited(|s| {
                s["authentication"]["providers"]
                    .as_array_mut()
                    .expect("providers")
                    .pop();
            }),
            "AUTH_PROVIDERS",
            &[ADMIN_PATH],
            Display::Reference,
        ),
        (
            "a provider changed",
            signed_in_spec(),
            spec_edited(|s| {
                s["authentication"]["providers"][1]["audience"] = json!("partner-only")
            }),
            "AUTH_PROVIDERS",
            &[ADMIN_PATH, auth_trust],
            Display::Reference,
        ),
        (
            "a provider added",
            signed_in_spec(),
            spec_edited(|s| {
                push(
                    &mut s["authentication"]["providers"],
                    json!({"name": "contractors", "type": "jwt", "audience": "greengateway", "issuer": "https://contractors.example.test"}),
                )
            }),
            "AUTH_PROVIDERS",
            &[auth_trust],
            Display::Reference,
        ),
        (
            "providers the compiler refuses",
            signed_in_spec(),
            spec_edited(|s| s["authentication"]["providers"][1]["type"] = json!("unknown")),
            "AUTH_PROVIDERS",
            &[ADMIN_PATH, auth_trust],
            Display::Reference,
        ),
    ];
    for (case, before, after, field, expected, display) in cases {
        let diff = deployment_diff(&before, &after);
        let change = diff
            .changes()
            .iter()
            .find(|change| change.field() == field)
            .unwrap_or_else(|| panic!("{case}: {}", report(&diff)));
        let carried: Vec<&str> = change.risks().iter().map(|risk| risk.as_str()).collect();
        assert_eq!(carried, expected, "{case}");
        assert_eq!(change.display(), display, "{case}");
        assert_eq!(change.class(), ChangeClass::Restart, "{case}");
        // Taken out of the opaque rest, which is unchanged.
        assert!(
            !fields(&diff).contains(&"deployment.document"),
            "{case}: {}",
            report(&diff)
        );
        assert_eq!(
            risks(&diff).contains(&ADMIN_PATH),
            expected.contains(&ADMIN_PATH),
            "{case}"
        );
    }

    // Providers are compared as the compiler reads them: a spelled-out
    // default and an issuer's trailing slash are no change.
    let respelled = spec_edited(|s| {
        s["authentication"]["providers"][1]["jwks_timeout_ms"] = json!(2000);
        s["authentication"]["providers"][1]["require_jti"] = json!(false);
        s["authentication"]["providers"][1]["issuer"] = json!("https://partner.example.test/");
    });
    let diff = deployment_diff(&signed_in_spec(), &respelled);
    assert!(diff.is_empty(), "{}", report(&diff));

    // Another member of the document is still only unknown.
    let unrelated = spec_edited(|s| s["discovery"] = json!({"endpoint_limit": 20000}));
    let diff = deployment_diff(&signed_in_spec(), &unrelated);
    assert_eq!(fields(&diff), ["deployment.document"]);
    assert_eq!(risks(&diff), ["risk.unknown_impact"]);
}

#[test]
fn a_bundles_admin_sign_in_values_never_reach_the_report() {
    let before = spec_edited(|s| {
        s["authentication"]["providers"][0]["name"] = json!("zqcanary-login");
        s["authentication"]["providers"][0]["issuer"] = json!("https://zqcanary.example.test");
        s["admin_login"]["provider"] = json!("zqcanary-login");
        s["admin_login"]["client_id"] = json!("zqcanary-client");
        s["admin_login"]["client_secret"] = json!({"secret": "zqcanary"});
    });
    let after = spec_edited(|s| {
        s["admin_login"]["client_id"] = json!("zqcanary-client-2");
        s["admin_login"]["client_secret"] = json!({"secret": "zqcanary-2"});
    });
    for diff in [
        deployment_diff(&before, &after),
        deployment_diff(&after, &before),
    ] {
        assert!(risks(&diff).contains(&ADMIN_PATH));
        assert!(!report(&diff).to_string().contains("zqcanary"));
        assert!(!format!("{diff:?}").contains("zqcanary"));
    }
}

// --- Golden reports ------------------------------------------------------------------

/// Golden: a fixed pair of policies in mapped-role mode. The admin role
/// gains a permission (the code), a mapping granting no admin role changes
/// (only unknown), and an egress host is added (neither). Every member of
/// the report is pinned.
#[test]
fn golden_a_policy_diff_with_an_admin_role_change() {
    let mut candidate = mapped_policy();
    candidate["roles"]["operator"]["permissions"] =
        json!(["admin:status:read", "admin:policy:write"]);
    candidate["identity_mappings"][1]["auth_methods"] = json!(["bearer_token"]);
    candidate["egress"]["hosts"] = json!(["api.example.test", "more.example.test"]);
    assert_eq!(
        report(&policy_diff(&mapped_policy(), &candidate)),
        json!({
            "changed": true,
            "severity": "high",
            "riskCodes": [
                "risk.admin_access_path_removed",
                "risk.egress_broadened",
                "risk.policy_broadened",
                "risk.unknown_impact"
            ],
            "sections": ["egress", "policy"],
            "changes": [
                {
                    "field": "policy.egress.hosts", "section": "egress", "kind": "modified",
                    "class": "restart", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.egress_broadened"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 1, "removed": 0, "changed": 0}
                },
                {
                    "field": "policy.identity_mappings", "section": "policy", "kind": "modified",
                    "class": "live", "effect": "unknown", "severity": "high",
                    "riskCodes": ["risk.unknown_impact"],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "policy.roles", "section": "policy", "kind": "modified",
                    "class": "live", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed", "risk.policy_broadened"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 0, "removed": 0, "changed": 1}
                }
            ]
        })
    );
}

/// Golden: a fixed pair of cluster-mode bundles. Admin sign-in moves to
/// another provider (the code, and a cutover), the rest of the deployment
/// document changes inside and outside the fingerprint (a cutover), and the
/// policy loses its admin role (the code, live).
#[test]
fn golden_a_cluster_bundle_diff_with_admin_access_changes_and_cutovers() {
    let before = deployment_document(cluster_spec());
    let mut spec = cluster_spec();
    spec["admin_login"]["provider"] = json!("partner");
    spec["egress"] = json!({"allowed_hosts": ["api.example.test"]});
    spec["discovery"] = json!({"endpoint_limit": 20000});
    let after = deployment_document(spec);
    let (policy, narrower) = (base_policy(), edited(|p| remove_role(p, "operator")));
    let base = BundleView {
        deployment_canonical_json: &before,
        policy: ResourceView::Bundle {
            sha256: "11",
            document: Some(&policy),
        },
        ..bundle(ResourceView::Undeclared)
    };
    let candidate = BundleView {
        deployment_sha256: "bb",
        deployment_canonical_json: &after,
        policy: ResourceView::Bundle {
            sha256: "22",
            document: Some(&narrower),
        },
        ..base
    };
    assert_eq!(
        report(&bundle_diff(&base, &candidate)),
        json!({
            "changed": true,
            "severity": "high",
            "riskCodes": [
                "risk.admin_access_path_removed",
                "risk.auth_trust_changed",
                "risk.unknown_impact"
            ],
            "sections": ["bundle", "admin", "policy"],
            "changes": [
                {
                    "field": "deployment.document", "section": "bundle", "kind": "modified",
                    "class": "coordinated_cutover", "effect": "unknown", "severity": "high",
                    "riskCodes": ["risk.unknown_impact"],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "deployment.sha256", "section": "bundle", "kind": "modified",
                    "class": "restart", "effect": "neutral", "severity": "none", "riskCodes": [],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "ADMIN_LOGIN_PROVIDER", "section": "admin", "kind": "modified",
                    "class": "coordinated_cutover", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed", "risk.auth_trust_changed"],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "policy.roles", "section": "policy", "kind": "modified",
                    "class": "live", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 0, "removed": 1, "changed": 0}
                },
                {
                    "field": "resources.policy.sha256", "section": "policy", "kind": "modified",
                    "class": "live", "effect": "neutral", "severity": "none", "riskCodes": [],
                    "value": {"display": "withheld"}
                }
            ]
        })
    );
}

/// The strict deployment in cluster mode.
fn cluster_spec() -> Value {
    spec_edited(|s| {
        s["state"] = json!({"backend": "postgres"});
        s["cluster"] = json!({"deployment_id": "deploy-diff"});
    })
}

fn class_of(diff: &SemanticDiff, field: &str) -> ChangeClass {
    diff.changes()
        .iter()
        .find(|change| change.field() == field)
        .unwrap_or_else(|| panic!("no {field} change: {}", report(diff)))
        .class()
}

/// In cluster mode a change the fingerprint covers is a coordinated
/// cutover, whether a detector compares it or it is in the opaque rest of
/// the deployment document; a rest that differs only outside the
/// fingerprint still rolls, and a member the diff does not recognize counts
/// as covered.
#[test]
fn a_bundles_fingerprinted_change_in_cluster_mode_is_a_coordinated_cutover() {
    let cutover = ChangeClass::CoordinatedCutover;
    let restart = ChangeClass::Restart;
    let cases: [(&str, fn(&mut Value), &str, ChangeClass); 8] = [
        (
            "egress hosts",
            |s| s["egress"] = json!({"allowed_hosts": ["api.example.test"]}),
            "deployment.document",
            cutover,
        ),
        (
            "a discovery bound",
            |s| s["discovery"] = json!({"endpoint_limit": 20000}),
            "deployment.document",
            restart,
        ),
        (
            "a listener's TLS",
            |s| s["listeners"] = json!({"public": {"tls": "required"}}),
            "deployment.document",
            restart,
        ),
        (
            "a member the diff does not know",
            |s| s["later"] = json!(1),
            "deployment.document",
            cutover,
        ),
        (
            "authentication",
            |s| s["authentication"]["enabled"] = json!(false),
            "AUTH_ENABLED",
            cutover,
        ),
        (
            "audit durability",
            |s| s["audit"] = json!({"durability": "best_effort"}),
            "AUDIT_DURABILITY",
            restart,
        ),
        (
            "a provider",
            |s| s["authentication"]["providers"][1]["audience"] = json!("partner-only"),
            "AUTH_PROVIDERS",
            cutover,
        ),
        (
            "admin sign-in",
            |s| s["admin_login"]["provider"] = json!("partner"),
            "ADMIN_LOGIN_PROVIDER",
            cutover,
        ),
    ];
    for (case, edit, field, class) in cases {
        let mut candidate = cluster_spec();
        edit(&mut candidate);
        assert_eq!(
            class_of(&deployment_diff(&cluster_spec(), &candidate), field),
            class,
            "{case}"
        );
        assert_eq!(
            class_of(&deployment_diff(&candidate, &cluster_spec()), field),
            class,
            "{case}, reversed"
        );
        // Standalone, every one of them rolls.
        let mut standalone = signed_in_spec();
        edit(&mut standalone);
        assert_eq!(
            class_of(&deployment_diff(&signed_in_spec(), &standalone), field),
            restart,
            "{case}, standalone"
        );
    }

    // Covered and uncovered members together are a cutover.
    let both = |s: &mut Value| {
        s["egress"] = json!({"allowed_hosts": ["api.example.test"]});
        s["discovery"] = json!({"endpoint_limit": 20000});
    };
    let mut candidate = cluster_spec();
    both(&mut candidate);
    assert_eq!(
        class_of(
            &deployment_diff(&cluster_spec(), &candidate),
            "deployment.document"
        ),
        cutover
    );

    // A change of mode is the import, which starts a new fleet: nothing in
    // it is a cutover.
    let mut moved = cluster_spec();
    moved["egress"] = json!({"allowed_hosts": ["api.example.test"]});
    let diff = deployment_diff(&signed_in_spec(), &moved);
    assert!(diff
        .changes()
        .iter()
        .all(|change| change.class() != ChangeClass::CoordinatedCutover));
    // As in an environment diff, the backend and the deployment are cluster
    // operations, never part of the opaque rest.
    assert_eq!(
        class_of(&diff, "STATE_BACKEND"),
        ChangeClass::ClusterOperation
    );
    assert_eq!(class_of(&diff, "deployment.document"), restart);
    let mut redeployed = cluster_spec();
    redeployed["cluster"]["deployment_id"] = json!("deploy-other");
    let diff = deployment_diff(&cluster_spec(), &redeployed);
    assert_eq!(fields(&diff), ["DEPLOYMENT_ID"]);
    assert_eq!(
        class_of(&diff, "DEPLOYMENT_ID"),
        ChangeClass::ClusterOperation
    );
    assert_eq!(risks(&diff), ["risk.storage_changed"]);

    // A policy's content keeps its own class in cluster mode.
    let policy = base_policy();
    let wider = edited(|p| p["default_action"] = json!("allow"));
    let document = deployment_document(cluster_spec());
    let base = BundleView {
        deployment_canonical_json: &document,
        policy: ResourceView::Bundle {
            sha256: "11",
            document: Some(&policy),
        },
        ..bundle(ResourceView::Undeclared)
    };
    let candidate = BundleView {
        policy: ResourceView::Bundle {
            sha256: "22",
            document: Some(&wider),
        },
        ..base
    };
    assert_eq!(
        class_of(&bundle_diff(&base, &candidate), "policy.default_action"),
        ChangeClass::Live
    );
}
