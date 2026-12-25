//! Seeded properties for the documents a caller sends to the simulation,
//! policy test and evidence APIs, and for what a candidate's edits do to a
//! decision (issue #243, checklist item 22).

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseError};
use serde_json::{json, Value};

use super::{
    edits::{apply_edits, parse_edits},
    request, SIMULATION_SCHEMA_VERSION,
};
use crate::{
    policy_eval::{
        condition_properties::edited, CompiledPolicy, HostFact, HttpTarget, PolicyAuthority,
        PolicyEvaluationContext, PrincipalFact, RuleReference, CONTEXT_VERSION,
    },
    policy_evidence,
    policy_testing::suite::{parse_suite, Diagnostics, MAX_DIAGNOSTICS, SUITE_SCHEMA_VERSION},
};

fn property_config() -> Config {
    Config {
        cases: 512,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(243_222),
        max_shrink_iters: 2_048,
        ..Config::default()
    }
}

/// In every string value a refusal could be tempted to quote.
const CANARY: &str = "synthetic-";

fn principal() -> Value {
    json!({
        "subject": "synthetic-subject",
        "issuer": "https://idp.example.test",
        "roles": ["synthetic-role"],
        "auth_method": "bearer_token",
        "organization": "synthetic-organization",
        "scopes": ["synthetic-scope"],
        "claims": { "department": ["synthetic-department"] }
    })
}

/// One case of every kind, with the members each kind can carry.
fn cases() -> Vec<Value> {
    vec![
        json!({
            "id": "http",
            "description": "synthetic-description",
            "kind": "http",
            "request": { "method": "GET", "path": "/synthetic-path", "host": "synthetic-host.example.test" },
            "principal": principal(),
            "facts": {
                "source_ip": "192.0.2.7",
                "headers": { "x-environment": ["synthetic-header"] },
                "query": { "mode": ["synthetic-query"] },
                "now": "2026-01-01T00:00:00Z"
            }
        }),
        json!({
            "id": "tool",
            "kind": "tool",
            "tool": { "name": "synthetic-tool" },
            "principal": principal(),
            "facts": { "arguments": { "region": "synthetic-argument" } }
        }),
        json!({
            "id": "rate",
            "kind": "rate",
            "request": { "method": "GET", "path": "/synthetic-path" },
            "principal": "anonymous"
        }),
    ]
}

fn simulation() -> Value {
    json!({
        "schema_version": SIMULATION_SCHEMA_VERSION,
        "base_etag": "\"sha256:synthetic-base\"",
        "candidate": { "source": "edits", "edits": [
            { "op": "insert", "section": "rules", "position": 0, "value": { "path": "/x", "action": "deny" } },
            { "op": "move", "section": "rules", "from": 1, "to": 0, "expect_id": "synthetic-rule" },
            { "op": "delete", "section": "routes", "position": 0 },
            { "op": "set", "field": "enforcement_mode", "value": "shadow" }
        ] },
        "trace": "full",
        "projections": ["as_authored", "enforce_all_shadow"],
        "cases": cases()
    })
}

fn suite() -> Value {
    let expectations = [
        json!({ "logical": "allow", "effect": "allow", "matched": { "rule": "synthetic-rule" } }),
        json!({ "logical": "deny", "reason": "synthetic" }),
        json!({ "selected": null }),
    ];
    // Only the HTTP expectation is certain to be accepted; the other two are
    // material for the parser, as every edited document is.
    let cases: Vec<Value> = cases()
        .into_iter()
        .zip(expectations)
        .map(|(mut case, expect)| {
            case["expect"] = expect;
            case
        })
        .collect();
    json!({
        "schema_version": SUITE_SCHEMA_VERSION,
        "description": "synthetic-suite",
        "cases": cases
    })
}

fn evidence() -> Value {
    json!({
        "schema_version": policy_evidence::REQUEST_SCHEMA_VERSION,
        "publication": { "version": 12, "etag": format!("\"sha256:{}\"", "1".repeat(64)) },
        "suite": { "schema_version": SUITE_SCHEMA_VERSION, "cases": [{
            "id": "http",
            "kind": "http",
            "request": { "method": "GET", "path": "/synthetic-path" },
            "principal": principal(),
            "expect": { "logical": "allow" }
        }] },
        "simulation": { "trace": "matched", "projections": ["as_authored"], "cases": cases() },
        "replay_job_id": "rpl_0123456789abcdef0123456789abcdef",
        "analysis": true
    })
}

/// A refusal says why, at most [`MAX_DIAGNOSTICS`] times, each at a JSON
/// Pointer and with a stable code, and never quotes a value it was sent.
fn well_reported(diagnostics: &Diagnostics) -> Result<(), TestCaseError> {
    prop_assert!((1..=MAX_DIAGNOSTICS).contains(&diagnostics.diagnostics.len()));
    if diagnostics.truncated {
        prop_assert_eq!(diagnostics.diagnostics.len(), MAX_DIAGNOSTICS);
    }
    for diagnostic in &diagnostics.diagnostics {
        prop_assert!(
            diagnostic
                .code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "code {:?}",
            diagnostic.code
        );
        prop_assert!(
            diagnostic.pointer.is_empty() || diagnostic.pointer.starts_with('/'),
            "pointer {:?}",
            diagnostic.pointer
        );
        prop_assert!(
            !diagnostic.message.contains(CANARY) && !diagnostic.pointer.contains(CANARY),
            "{:?} quotes a value",
            diagnostic
        );
    }
    Ok(())
}

/// The refusal of `value`, or `None` when it is accepted, from each parser.
type Reading = fn(&[u8], &Value) -> Option<Diagnostics>;

const READINGS: [(fn() -> Value, Reading); 3] = [
    (simulation, |bytes, value| {
        request::parse_request(bytes, value).err()
    }),
    (suite, |_, value| parse_suite(value).err()),
    (evidence, |_, value| {
        policy_evidence::request::parse_request(value).err()
    }),
];

#[test]
fn the_unedited_simulation_and_evidence_requests_are_accepted() {
    for (document, parse) in [READINGS[0], READINGS[2]] {
        let value = document();
        let bytes = serde_json::to_vec(&value).expect("the document serializes");
        assert_eq!(parse(&bytes, &value), None);
    }
}

proptest! {
    #![proptest_config(property_config())]

    /// No edited simulation, test-suite or evidence request panics its
    /// parser; each is read the same way twice, and a refusal is well formed.
    #[test]
    fn mutated_requests_never_panic_and_are_refused_without_quoting_a_value(
        document in 0..READINGS.len(),
        edits in prop::collection::vec((0_u8..7, any::<u16>(), any::<u16>()), 1..=4),
    ) {
        let (document, parse) = READINGS[document];
        let bytes = edited(document(), &edits);
        let value: Value = serde_json::from_slice(&bytes).expect("an uncut edit is JSON");
        let first = parse(&bytes, &value);
        prop_assert_eq!(&first, &parse(&bytes, &value));
        if let Some(diagnostics) = &first {
            well_reported(diagnostics)?;
        }
    }

    /// One request, decided before and after an insert, replace, move or
    /// delete: the answer is always what [`expected`] reads from the list
    /// the edit describes, so the same rule elsewhere can decide differently.
    #[test]
    fn an_edit_changes_the_decision_exactly_as_its_position_says(
        rules in prop::collection::vec((any::<bool>(), 0_u8..3), 1..=6),
        value in (any::<bool>(), 0_u8..3),
        kind in 0_u8..4,
        at in any::<prop::sample::Index>(),
        to in any::<prop::sample::Index>(),
    ) {
        let before = document(&rules);
        prop_assert_eq!(first_match(&before)?, expected(&rules));

        let mut after = rules.clone();
        let edit = match kind {
            0 => {
                let position = at.index(rules.len() + 1);
                after.insert(position, value);
                json!({ "op": "insert", "section": "rules", "position": position, "value": rule(value) })
            }
            1 => {
                let position = at.index(rules.len());
                after[position] = value;
                json!({ "op": "replace", "section": "rules", "position": position, "value": rule(value) })
            }
            2 => {
                let (from, to) = (at.index(rules.len()), to.index(rules.len()));
                let moved = after.remove(from);
                after.insert(to, moved);
                json!({ "op": "move", "section": "rules", "from": from, "to": to })
            }
            _ => {
                let position = at.index(rules.len());
                after.remove(position);
                json!({ "op": "delete", "section": "rules", "position": position })
            }
        };
        prop_assert_eq!(first_match(&applied(&before, &edit))?, expected(&after));
    }
}

const ACTIONS: [&str; 3] = ["allow", "deny", "shadow"];

/// A rule that covers the request or one that does not, with its action.
fn rule((covers, action): (bool, u8)) -> Value {
    json!({
        "path": if covers { "/synthetic/item" } else { "/elsewhere" },
        "action": ACTIONS[usize::from(action)],
    })
}

fn document(rules: &[(bool, u8)]) -> Value {
    let rules: Vec<Value> = rules.iter().copied().map(rule).collect();
    json!({ "schema_version": "0.1.0", "default_action": "deny", "rules": rules })
}

/// The first rule that covers the request decides, except that a shadow rule
/// never opens access: the first covering rule that is not a shadow says what
/// happens without it. A deny there decides in the shadow's place; an allow
/// lets the shadow stand; and with neither, the default's denial stands and
/// no rule decided.
fn expected(rules: &[(bool, u8)]) -> Option<(usize, String)> {
    const SHADOW: u8 = 2;
    let named = |index: usize| (index, ACTIONS[usize::from(rules[index].1)].to_owned());
    let first = rules.iter().position(|(covers, _)| *covers)?;
    if rules[first].1 != SHADOW {
        return Some(named(first));
    }
    let enforced = rules
        .iter()
        .position(|(covers, action)| *covers && *action != SHADOW)?;
    Some(if ACTIONS[usize::from(rules[enforced].1)] == "deny" {
        named(enforced)
    } else {
        named(first)
    })
}

fn applied(document: &Value, edit: &Value) -> Value {
    let mut diagnostics = Diagnostics::new();
    let parsed = parse_edits(Some(&json!([edit])), "/candidate/edits", &mut diagnostics);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    apply_edits(document, &parsed, "/candidate/edits").expect("the edit applies")
}

/// The position and action of the rule that decides the one request.
fn first_match(document: &Value) -> Result<Option<(usize, String)>, TestCaseError> {
    let compiled = CompiledPolicy::compile(
        &serde_json::to_vec(document).expect("a policy serializes"),
        PolicyAuthority::Standalone,
    )
    .expect("the policy compiles");
    let result = compiled
        .evaluate(&PolicyEvaluationContext {
            version: CONTEXT_VERSION,
            snapshot: compiled.snapshot(),
            method: Some(http::Method::GET),
            path: Some("/synthetic/item".to_owned()),
            principal: PrincipalFact::Anonymous,
            target: HttpTarget::Contextless,
            request_host: HostFact::Absent,
            dispatch: None,
        })
        .expect("a complete request evaluates");
    prop_assert!(result.is_complete());
    Ok(match result.matched() {
        Some(RuleReference::Direct(index)) => {
            let action = match (result.logical(), result.effect()) {
                (crate::policy_eval::LogicalDecision::Allow, _) => "allow",
                (_, crate::policy_eval::PolicyEffect::Observe) => "shadow",
                _ => "deny",
            };
            Some((index, action.to_owned()))
        }
        _ => None,
    })
}

/// Each kind of edit, once where it flips the answer and once where the same
/// kind changes nothing, because an earlier rule still decides.
#[test]
fn every_edit_kind_can_flip_a_decision_and_can_leave_it() {
    const ALLOW: (bool, u8) = (true, 0);
    const DENY: (bool, u8) = (true, 1);
    let base = document(&[ALLOW, DENY]);
    let action = |document: &Value| {
        first_match(document)
            .expect("the request is complete")
            .map(|(_, action)| action)
    };
    assert_eq!(action(&base).as_deref(), Some("allow"));
    for (edit, after) in [
        (
            json!({ "op": "insert", "section": "rules", "position": 0, "value": rule(DENY) }),
            "deny",
        ),
        (
            json!({ "op": "insert", "section": "rules", "position": 1, "value": rule(DENY) }),
            "allow",
        ),
        (
            json!({ "op": "replace", "section": "rules", "position": 0, "value": rule(DENY) }),
            "deny",
        ),
        (
            json!({ "op": "replace", "section": "rules", "position": 1, "value": rule(ALLOW) }),
            "allow",
        ),
        (
            json!({ "op": "move", "section": "rules", "from": 1, "to": 0 }),
            "deny",
        ),
        (
            json!({ "op": "move", "section": "rules", "from": 1, "to": 1 }),
            "allow",
        ),
        (
            json!({ "op": "delete", "section": "rules", "position": 0 }),
            "deny",
        ),
        (
            json!({ "op": "delete", "section": "rules", "position": 1 }),
            "allow",
        ),
    ] {
        assert_eq!(
            action(&applied(&base, &edit)).as_deref(),
            Some(after),
            "{edit}"
        );
    }
}
