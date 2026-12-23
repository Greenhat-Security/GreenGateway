//! Seeded properties for the bounds of a rule's condition tree and its
//! three-valued evaluation (issue #243, checklist item 22).
//!
//! The depth, node and group-size bounds of the tree, and the value-count,
//! value-size and name-size bounds of a `query` leaf, are pinned on both
//! sides, at the bound and one past it, through the structural parse
//! (`parse_v1`) and the typed validator (`validate_condition`); trees inside
//! the bounds are also evaluated, which checks no bound of its own. The
//! leaf bounds are exercised on a `query` leaf only; a `tool_argument` leaf
//! adds its pointer's own (256 bytes, 8 tokens). The bounds are restated here from
//! the documentation (`docs/configuration.md`: four levels, 32 nodes, 16
//! operands per group; leaves: 32 values of at most 256 bytes, names of at
//! most 128 bytes), not read from the production constants, so a constant
//! moved by one is caught. Each bound property checks the fixed edge sizes in
//! every case as well as the size it draws, so both sides of each bound run
//! whatever the seed draws.

use std::net::{IpAddr, Ipv4Addr};

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseError};
use serde_json::json;

use super::*;
use crate::rbac::{
    conditions::{validate_condition, Condition, ConditionTarget},
    policy_document::{parse_v1, parse_v1_source, IssueCode, PolicyIssue, MAX_REPORTED_ISSUES},
};

const ISSUER: &str = "https://idp.example.test";
/// 2026-01-01T00:00:00Z.
const NOW: i64 = 1_767_225_600;
/// Where the one rule's condition tree sits in every generated policy.
const TREE: &str = "/rules/0/conditions";
const FIELD: &str = "rules[0].conditions";

/// The documented bounds (`docs/configuration.md`, `policy.v1.schema.json`).
const DEPTH: usize = 4;
const NODES: usize = 32;
const OPERANDS: usize = 16;
const VALUES: usize = 32;
const VALUE_BYTES: usize = 256;
const NAME_BYTES: usize = 128;
const POINTER_BYTES: usize = 256;
const POINTER_TOKENS: usize = 8;

fn property_config() -> Config {
    Config {
        cases: 128,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(243_022),
        max_shrink_iters: 2_048,
        ..Config::default()
    }
}

/// Holds at [`NOW`].
fn holds() -> Value {
    json!({ "time_window": { "from": "1970-01-01T00:00:00Z" } })
}

/// Fails at [`NOW`].
fn fails() -> Value {
    json!({ "time_window": { "until": "1970-01-01T00:00:01Z" } })
}

/// Undetermined while the query is uncaptured; holds for `mode=read`.
fn unknown() -> Value {
    json!({ "query": { "name": "mode", "in": ["read"] } })
}

/// Leaf `index` of the vocabulary: 0 holds, 1 fails, 2 reads the query; the
/// rest read a header, the source network and the principal's issuer-bound
/// organization, scopes and claims.
fn leaf(index: usize) -> Value {
    match index % 8 {
        0 => holds(),
        1 => fails(),
        2 => unknown(),
        3 => json!({ "header": { "name": "x-environment", "in": ["prod"] } }),
        4 => json!({ "source_network": { "cidrs": ["10.0.0.0/8"] } }),
        5 => json!({ "organization": { "issuer": ISSUER, "in": ["acme"] } }),
        6 => json!({ "scope": { "issuer": ISSUER, "in": ["orders.read"] } }),
        _ => json!({ "claim": { "issuer": ISSUER, "name": "department", "in": ["eng"] } }),
    }
}

/// `(depth, nodes)` of a well-formed tree; the root is depth 1.
fn shape(tree: &Value) -> (usize, usize) {
    let Some((operator, operand)) = tree.as_object().and_then(|node| node.iter().next()) else {
        return (1, 1);
    };
    let children: Vec<&Value> = match operator.as_str() {
        "all" | "any" => operand
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_default(),
        "not" => vec![operand],
        _ => Vec::new(),
    };
    children
        .into_iter()
        .map(shape)
        .fold((1, 1), |(depth, nodes), (d, n)| {
            (depth.max(d + 1), nodes + n)
        })
}

/// Trees over the first `leaves` leaves of the vocabulary, inside every
/// bound: `all`/`any` of 1 to 4 operands and `not`, at most four levels.
fn trees(leaves: usize) -> impl Strategy<Value = Value> {
    (0..leaves)
        .prop_map(leaf)
        .prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 1..=4).prop_map(|o| json!({ "all": o })),
                prop::collection::vec(inner.clone(), 1..=4).prop_map(|o| json!({ "any": o })),
                inner.prop_map(|o| json!({ "not": o })),
            ]
        })
        .prop_filter("inside the depth and node bounds", |tree| {
            let (depth, nodes) = shape(tree);
            depth <= DEPTH && nodes <= NODES
        })
}

/// The test's own reading of where a tree first passes a bound: nodes are
/// numbered in document order from 1 at the root, which is at depth 1; the
/// first node deeper than the depth bound or numbered past the node bound is
/// where the tree exceeds, unless an `all` or `any` with too many operands is
/// met first, in which case its operand list is. `None` is a tree within
/// every bound.
fn first_past_bound(tree: &Value, pointer: &str) -> Option<String> {
    let mut pending = vec![(tree, pointer.to_owned(), 1_usize)];
    let mut numbered = 0_usize;
    while let Some((node, at, depth)) = pending.pop() {
        numbered += 1;
        if depth > DEPTH || numbered > NODES {
            return Some(at);
        }
        let Some((operator, operand)) = node.as_object().and_then(|n| n.iter().next()) else {
            continue;
        };
        let list = format!("{at}/{operator}");
        match (operator.as_str(), operand) {
            ("all" | "any", Value::Array(operands)) => {
                if operands.len() > OPERANDS {
                    return Some(list);
                }
                // Reversed, so the first operand is numbered next.
                for (index, child) in operands.iter().enumerate().rev() {
                    pending.push((child, format!("{list}/{index}"), depth + 1));
                }
            }
            ("not", child) => pending.push((child, list, depth + 1)),
            _ => {}
        }
    }
    None
}

fn policy(tree: &Value) -> Value {
    json!({
        "schema_version": "1.0.0",
        "default_action": "deny",
        "rules": [{
            "id": "conditional",
            "path": "/synthetic/item",
            "action": "allow",
            "conditions": tree,
        }],
    })
}

fn located(issue: PolicyIssue) -> (IssueCode, String) {
    (issue.code, issue.pointer)
}

/// The structural-and-semantic reading of the whole document.
fn parsed(tree: &Value) -> Result<(), Vec<(IssueCode, String)>> {
    parse_v1(&policy(tree))
        .map(drop)
        .map_err(|issues| issues.into_iter().map(located).collect())
}

/// The typed validator on the typed tree.
fn validated(tree: &Value) -> Result<(), (IssueCode, String)> {
    let condition: Condition = serde_json::from_value(tree.clone())
        .unwrap_or_else(|error| panic!("the generated tree has a typed reading: {error}"));
    validate_condition(&condition, ConditionTarget::HttpPath, TREE, FIELD).map_err(located)
}

fn accepted(tree: &Value) -> Result<(), TestCaseError> {
    prop_assert_eq!(parsed(tree), Ok(()), "{}", tree);
    prop_assert_eq!(validated(tree), Ok(()), "{}", tree);
    Ok(())
}

/// Both readings refuse `tree` with exactly one issue, `code` at `pointer`.
///
/// A tree past a shape bound must be refused by the structural reading
/// itself, which reports a located issue, not by the typed validator that
/// runs after it and words its own detail; otherwise a loosened structural
/// check would hide behind the validator.
fn refused(tree: &Value, code: IssueCode, pointer: &str) -> Result<(), TestCaseError> {
    let expected = (code, pointer.to_owned());
    if code == IssueCode::ConditionTooComplex {
        let structural = parse_v1(&policy(tree)).map(drop);
        let located = PolicyIssue::located(code, pointer.to_owned());
        prop_assert_eq!(structural, Err(vec![located]), "{}", tree);
    }
    prop_assert_eq!(parsed(tree), Err(vec![expected.clone()]), "{}", tree);
    prop_assert_eq!(validated(tree), Err(expected), "{}", tree);
    Ok(())
}

/// Whether a `tool_argument` leaf with `pointer` is refused, by both readings
/// at the pointer and by neither otherwise.
fn pointer_refusal(pointer: &str) -> bool {
    let leaf = json!({ "tool_argument": { "pointer": pointer, "in": ["read"] } });
    let mut document = policy(&leaf);
    let rule = &mut document["rules"][0];
    rule.as_object_mut().expect("a rule").remove("path");
    rule["tool_name"] = json!("synthetic.tool");
    let refusal = (
        IssueCode::ConditionPointerInvalid,
        format!("{TREE}/tool_argument/pointer"),
    );
    let condition: Condition = serde_json::from_value(leaf).expect("the leaf has a typed reading");
    let typed = validate_condition(&condition, ConditionTarget::ToolName, TREE, FIELD);
    match parse_v1(&document) {
        Ok(_) => {
            assert!(typed.is_ok(), "{pointer}");
            false
        }
        Err(issues) => {
            let issues: Vec<_> = issues.into_iter().map(located).collect();
            assert_eq!(issues, std::slice::from_ref(&refusal), "{pointer}");
            assert_eq!(typed.map_err(located), Err(refusal), "{pointer}");
            true
        }
    }
}

/// Refused as too complex where the test's own reading says it first exceeds.
fn too_complex(tree: &Value) -> Result<(), TestCaseError> {
    let pointer = first_past_bound(tree, TREE);
    prop_assert!(
        pointer.is_some(),
        "the oracle finds no bound passed in {}",
        tree
    );
    refused(
        tree,
        IssueCode::ConditionTooComplex,
        &pointer.unwrap_or_default(),
    )
}

fn not_times(tree: Value, times: usize) -> Value {
    (0..times).fold(tree, |tree, _| json!({ "not": tree }))
}

/// A tree of exactly `nodes` nodes: one leaf, or a root `all` whose operands
/// are `any` groups of up to 15 leaves and, for a remainder of one, a bare
/// leaf at `position` among them. Never deeper than three levels, never more
/// than 16 operands in a group for `nodes` up to 257.
fn tree_with_nodes(nodes: usize, leaves: &[usize], position: usize) -> Value {
    let mut next = leaves.iter().cycle().copied().map(leaf);
    let mut take = || next.next().unwrap_or_else(holds);
    if nodes <= 1 {
        return take();
    }
    let mut operands = Vec::new();
    let mut remaining = nodes - 1;
    let mut bare = None;
    while remaining > 0 {
        if remaining == 1 {
            bare = Some(take());
            break;
        }
        let group = remaining.min(OPERANDS);
        let members: Vec<Value> = (1..group).map(|_| take()).collect();
        operands.push(json!({ "any": members }));
        remaining -= group;
    }
    if let Some(bare) = bare {
        operands.insert(position % (operands.len() + 1), bare);
    }
    json!({ "all": operands })
}

/// An `any` (or `all`) of `count` generated leaves, at the root or under one
/// `not`; returns the tree and the pointer of its operand list.
fn group(all: bool, count: usize, leaves: &[usize], negated: bool) -> (Value, String) {
    let operator = if all { "all" } else { "any" };
    let operands: Vec<Value> = leaves
        .iter()
        .cycle()
        .take(count)
        .copied()
        .map(leaf)
        .collect();
    let mut node = serde_json::Map::new();
    node.insert(operator.to_owned(), Value::Array(operands));
    let tree = Value::Object(node);
    if negated {
        (json!({ "not": tree }), format!("{TREE}/not/{operator}"))
    } else {
        (tree, format!("{TREE}/{operator}"))
    }
}

/// `query` placed at the root, under a `not`, or among generated leaves of an
/// `all`; returns the tree and the pointer of the `query` leaf's operand.
fn placed(query: Value, placement: u8, others: &[usize], position: usize) -> (Value, String) {
    match placement % 3 {
        0 => (query, format!("{TREE}/query")),
        1 => (json!({ "not": query }), format!("{TREE}/not/query")),
        _ => {
            let mut operands: Vec<Value> = others.iter().copied().map(leaf).collect();
            let index = position % (operands.len() + 1);
            operands.insert(index, query);
            (
                json!({ "all": operands }),
                format!("{TREE}/all/{index}/query"),
            )
        }
    }
}

fn person() -> Principal {
    Principal {
        user_id: "synthetic-subject".to_owned(),
        issuer: Some(ISSUER.to_owned()),
        email: None,
        org_id: None,
        roles: vec!["reader".to_owned()],
        session_id: String::new(),
        auth_method: AuthMethod::Bearer,
        scopes: None,
        verified_claims: Vec::new(),
    }
}

fn compiled(tree: &Value) -> CompiledPolicy {
    let policy = parse_v1(&policy(tree))
        .unwrap_or_else(|issues| panic!("an in-bound tree should validate: {issues:?}"));
    CompiledPolicy::from_validated_policy(policy, PolicyAuthority::Standalone)
        .expect("a standalone authority is valid")
}

fn request(compiled: &CompiledPolicy, principal: PrincipalFact) -> PolicyEvaluationContext {
    PolicyEvaluationContext {
        version: CONTEXT_VERSION,
        snapshot: compiled.snapshot(),
        method: Some(Method::GET),
        path: Some("/synthetic/item".to_owned()),
        principal,
        target: HttpTarget::Contextless,
        request_host: HostFact::Absent,
        dispatch: None,
    }
}

/// Every fact a leaf can read, captured, each a synthetic value.
fn every_fact() -> PolicyFacts {
    PolicyFacts {
        organization: Fact::Captured(Some("canary-organization".to_owned())),
        scopes: Fact::Captured(vec!["canary-scope-value".to_owned()]),
        claims: Fact::Captured(vec![crate::auth::VerifiedClaim {
            name: "department".to_owned(),
            values: vec![json!("canary-claim-value")],
        }]),
        source_ip: Fact::Captured(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))),
        headers: Fact::Captured(vec![(
            "x-environment".to_owned(),
            "canary-header-value".to_owned(),
        )]),
        query: Fact::Captured(vec![("mode".to_owned(), "canary-query-value".to_owned())]),
        tool_arguments: Fact::Captured(json!({ "region": "canary-argument-value" })),
        now: Fact::Captured(NOW),
    }
}

/// Only the clock captured, or the clock and `query`.
fn clock_and(query: Option<Vec<(String, String)>>) -> PolicyFacts {
    let mut facts = PolicyFacts::uncaptured();
    facts.now = Fact::Captured(NOW);
    if let Some(query) = query {
        facts.query = Fact::Captured(query);
    }
    facts
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kleene {
    True,
    False,
    Unknown,
}

/// The test's own three-valued reading of a tree over the first three leaves,
/// with `query_holds` deciding the query leaf (`None`: undetermined).
fn kleene(tree: &Value, query_holds: Option<bool>) -> Kleene {
    let of = |value: bool| if value { Kleene::True } else { Kleene::False };
    if *tree == holds() {
        return Kleene::True;
    }
    if *tree == fails() {
        return Kleene::False;
    }
    if *tree == unknown() {
        return query_holds.map_or(Kleene::Unknown, of);
    }
    let (operator, operand) = tree
        .as_object()
        .and_then(|node| node.iter().next())
        .expect("a generated node names one operator");
    match operator.as_str() {
        "not" => match kleene(operand, query_holds) {
            Kleene::True => Kleene::False,
            Kleene::False => Kleene::True,
            Kleene::Unknown => Kleene::Unknown,
        },
        "all" | "any" => {
            let values: Vec<Kleene> = operand
                .as_array()
                .expect("a generated group lists its operands")
                .iter()
                .map(|child| kleene(child, query_holds))
                .collect();
            // `all` is false on any false, `any` true on any true; either is
            // otherwise unknown on any unknown.
            let (decisive, otherwise) = if operator == "all" {
                (Kleene::False, Kleene::True)
            } else {
                (Kleene::True, Kleene::False)
            };
            if values.contains(&decisive) {
                decisive
            } else if values.contains(&Kleene::Unknown) {
                Kleene::Unknown
            } else {
                otherwise
            }
        }
        other => panic!("not a generated operator: {other}"),
    }
}

/// One edit to a generated document, `(kind, location, payload)`: kind 0
/// removes a member; 1 to 5 replace a value with null, a number, a string, an
/// array or an object; 6 adds the member `x_unknown`; 7 truncates the
/// serialized bytes.
pub(crate) type Edit = (u8, u16, u16);

#[derive(Clone, Debug)]
enum Step {
    Member(String),
    Element(usize),
}

/// Every location in `value`, in document order, and whether it holds an
/// object.
fn locations(value: &Value, at: &mut Vec<Step>, out: &mut Vec<(Vec<Step>, bool)>) {
    out.push((at.clone(), value.is_object()));
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                at.push(Step::Member(name.clone()));
                locations(member, at, out);
                at.pop();
            }
        }
        Value::Array(elements) => {
            for (index, element) in elements.iter().enumerate() {
                at.push(Step::Element(index));
                locations(element, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

fn reach<'a>(mut value: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    for step in path {
        value = match step {
            Step::Member(name) => value.as_object_mut()?.get_mut(name)?,
            Step::Element(index) => value.as_array_mut()?.get_mut(*index)?,
        };
    }
    Some(value)
}

pub(crate) fn edited(mut document: Value, edits: &[Edit]) -> Vec<u8> {
    let mut cut = None;
    for &(kind, selector, payload) in edits {
        let mut all = Vec::new();
        locations(&document, &mut Vec::new(), &mut all);
        let pick = |candidates: Vec<Vec<Step>>| {
            (!candidates.is_empty())
                .then(|| candidates[usize::from(selector) % candidates.len()].clone())
        };
        match kind {
            0 => {
                let members = all
                    .into_iter()
                    .map(|(path, _)| path)
                    .filter(|path| matches!(path.last(), Some(Step::Member(_))));
                if let Some(mut path) = pick(members.collect()) {
                    if let Some(Step::Member(name)) = path.pop() {
                        if let Some(Value::Object(parent)) = reach(&mut document, &path) {
                            parent.remove(&name);
                        }
                    }
                }
            }
            1..=5 => {
                let replacement = match kind {
                    1 => Value::Null,
                    2 => json!(payload),
                    3 => json!(format!("synthetic-{payload}")),
                    // Up to 159 elements or members, so that some documents
                    // carry more problems than one refusal reports.
                    4 => Value::Array(vec![Value::Null; usize::from(payload) % 160]),
                    _ => Value::Object(
                        (0..usize::from(payload) % 160)
                            .map(|index| (format!("synthetic_{index}"), Value::Null))
                            .collect(),
                    ),
                };
                if let Some(path) = pick(all.into_iter().map(|(path, _)| path).collect()) {
                    if let Some(target) = reach(&mut document, &path) {
                        *target = replacement;
                    }
                }
            }
            6 => {
                let objects = all
                    .into_iter()
                    .filter(|(_, object)| *object)
                    .map(|(path, _)| path);
                if let Some(path) = pick(objects.collect()) {
                    if let Some(Value::Object(object)) = reach(&mut document, &path) {
                        object.insert("x_unknown".to_owned(), json!(payload));
                    }
                }
            }
            _ => cut = Some(cut.map_or(selector, |cut: u16| cut.min(selector))),
        }
    }
    let mut bytes = serde_json::to_vec(&document).expect("a JSON value serializes");
    if let Some(cut) = cut {
        bytes.truncate(usize::from(cut) % bytes.len().max(1));
    }
    bytes
}

fn legacy_document(actions: &[u8]) -> Value {
    let rules: Vec<Value> = actions
        .iter()
        .enumerate()
        .map(|(index, action)| {
            let action = ["allow", "deny", "shadow"][usize::from(*action) % 3];
            json!({ "path": format!("/synthetic/{index}"), "action": action })
        })
        .collect();
    json!({ "schema_version": "0.1.0", "default_action": "deny", "rules": rules })
}

/// Structural shape of one `parse_v1_source` refusal.
fn well_reported(issues: &[PolicyIssue]) -> Result<(), TestCaseError> {
    prop_assert!(
        (1..=MAX_REPORTED_ISSUES + 1).contains(&issues.len()),
        "{} issues",
        issues.len()
    );
    for (index, issue) in issues.iter().enumerate() {
        if issue.code == IssueCode::TooManyProblems {
            prop_assert_eq!(index, issues.len() - 1, "TooManyProblems is not last");
            prop_assert_eq!(issue.pointer.as_str(), "");
        } else {
            prop_assert!(
                issue.pointer.is_empty() || issue.pointer.starts_with('/'),
                "pointer {:?}",
                issue.pointer
            );
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(property_config())]

    /// Statement 1: a tree inside every bound is accepted by both readings and
    /// evaluates, with every fact captured to a complete answer, and with none
    /// captured to a complete one or an indeterminate one that names the
    /// missing fact.
    #[test]
    fn a_condition_tree_inside_every_bound_is_accepted_and_evaluates_without_panic(
        tree in trees(8),
    ) {
        prop_assert_eq!(first_past_bound(&tree, TREE), None);
        accepted(&tree)?;
        let compiled = compiled(&tree);
        let principal = PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&person()));
        let input = request(&compiled, principal);
        let result = compiled.evaluate_with_facts(&input, &every_fact());
        prop_assert!(result.is_ok(), "{:?}", result);
        let result = result.unwrap();
        prop_assert!(result.is_complete(), "{:?}", result);
        let result = compiled.evaluate_with_facts(&input, &PolicyFacts::uncaptured());
        prop_assert!(result.is_ok(), "{:?}", result);
        let result = result.unwrap();
        prop_assert!(
            result.is_complete()
                || (result.limitation() == Some(Limitation::MissingMatcherFact)
                    && result.logical() == LogicalDecision::Indeterminate),
            "{:?}",
            result
        );
    }

    /// Statement 2: wrapped in `not`s to exactly four levels a tree is
    /// accepted; one level more is refused once, where it first exceeds.
    #[test]
    fn a_tree_one_level_too_deep_is_refused_where_it_first_exceeds(tree in trees(8)) {
        let (depth, nodes) = shape(&tree);
        prop_assume!(nodes + (DEPTH + 1 - depth) <= NODES);
        let deepest = not_times(tree.clone(), DEPTH - depth);
        prop_assert_eq!(shape(&deepest).0, DEPTH);
        prop_assert_eq!(first_past_bound(&deepest, TREE), None);
        accepted(&deepest)?;
        let too_deep = not_times(tree, DEPTH + 1 - depth);
        too_complex(&too_deep)?;
    }

    /// Statement 3: a tree of n nodes is accepted exactly when n is at most
    /// 32; nodes 31, 32 and 33 are checked in every case.
    #[test]
    fn a_tree_with_one_node_too_many_is_refused_where_it_first_exceeds(
        drawn in 1_usize..=40,
        leaves in prop::collection::vec(0_usize..8, 1..=8),
        position in any::<usize>(),
    ) {
        for nodes in [NODES - 1, NODES, NODES + 1, drawn] {
            let tree = tree_with_nodes(nodes, &leaves, position);
            prop_assert_eq!(shape(&tree).1, nodes);
            prop_assert!(shape(&tree).0 <= 3);
            if nodes <= NODES {
                prop_assert_eq!(first_past_bound(&tree, TREE), None);
                accepted(&tree)?;
            } else {
                too_complex(&tree)?;
            }
        }
        // A root group with no operand is not a one-node tree.
        refused(&json!({ "all": [] }), IssueCode::ConditionValueInvalid, &format!("{TREE}/all"))?;
    }

    /// Statement 4: a group lists 1 to 16 operands; none is a value error and
    /// more than 16 is too complex, at the group's operand list.
    #[test]
    fn a_group_with_one_operand_too_many_or_none_is_refused(
        drawn in 0_usize..=20,
        all in any::<bool>(),
        negated in any::<bool>(),
        leaves in prop::collection::vec(0_usize..8, 1..=8),
    ) {
        for count in [0, 1, OPERANDS, OPERANDS + 1, drawn] {
            let (tree, pointer) = group(all, count, &leaves, negated);
            if count == 0 {
                refused(&tree, IssueCode::ConditionValueInvalid, &pointer)?;
            } else if count <= OPERANDS {
                accepted(&tree)?;
            } else {
                prop_assert_eq!(first_past_bound(&tree, TREE), Some(pointer.clone()));
                refused(&tree, IssueCode::ConditionTooComplex, &pointer)?;
            }
        }
    }

    /// Statement 5: a leaf lists at most 32 values of at most 256 bytes and
    /// names at most 128 bytes; one past each is a value error at that member.
    #[test]
    fn a_leaf_list_value_or_name_one_past_its_bound_is_refused(
        values in 1_usize..=40,
        value_bytes in 1_usize..=300,
        name_bytes in 1_usize..=140,
        placement in any::<u8>(),
        others in prop::collection::vec(0_usize..8, 1..=3),
        position in any::<usize>(),
    ) {
        for count in [VALUES - 1, VALUES, VALUES + 1, values] {
            let listed: Vec<String> = (0..count).map(|index| format!("v{index}")).collect();
            let (tree, at) =
                placed(json!({ "query": { "name": "mode", "in": listed } }), placement, &others, position);
            if count <= VALUES {
                accepted(&tree)?;
            } else {
                refused(&tree, IssueCode::ConditionValueInvalid, &format!("{at}/in"))?;
            }
        }
        for bytes in [VALUE_BYTES - 1, VALUE_BYTES, VALUE_BYTES + 1, value_bytes] {
            let (tree, at) = placed(
                json!({ "query": { "name": "mode", "in": ["a".repeat(bytes)] } }),
                placement,
                &others,
                position,
            );
            if bytes <= VALUE_BYTES {
                accepted(&tree)?;
            } else {
                refused(&tree, IssueCode::ConditionValueInvalid, &format!("{at}/in/0"))?;
            }
        }
        for bytes in [NAME_BYTES - 1, NAME_BYTES, NAME_BYTES + 1, name_bytes] {
            let (tree, at) = placed(
                json!({ "query": { "name": "m".repeat(bytes), "in": ["read"] } }),
                placement,
                &others,
                position,
            );
            if bytes <= NAME_BYTES {
                accepted(&tree)?;
            } else {
                refused(&tree, IssueCode::ConditionValueInvalid, &format!("{at}/name"))?;
            }
        }
    }

    /// Statement 6: over a holding, a failing and an undetermined leaf the
    /// kernel answers as Kleene's three-valued logic does, and once the query
    /// is captured it answers completely and as the two-valued reading does.
    #[test]
    fn generated_condition_trees_follow_three_valued_logic(tree in trees(3)) {
        let compiled = compiled(&tree);
        let input = request(&compiled, PrincipalFact::Anonymous);
        let result = compiled.evaluate_with_facts(&input, &clock_and(None)).unwrap();
        match kleene(&tree, None) {
            Kleene::True => {
                prop_assert_eq!(result.logical(), LogicalDecision::Allow, "{}", tree);
                prop_assert!(result.is_complete(), "{}", tree);
            }
            Kleene::False => {
                prop_assert_eq!(result.logical(), LogicalDecision::Deny, "{}", tree);
                prop_assert!(result.is_complete(), "{}", tree);
                prop_assert_ne!(result.matched(), Some(RuleReference::Direct(0)), "{}", tree);
            }
            Kleene::Unknown => {
                prop_assert_eq!(result.logical(), LogicalDecision::Indeterminate, "{}", tree);
                prop_assert_eq!(result.effect(), PolicyEffect::Block, "{}", tree);
                prop_assert_eq!(result.limitation(), Some(Limitation::MissingMatcherFact), "{}", tree);
            }
        }
        let captured = clock_and(Some(vec![("mode".to_owned(), "read".to_owned())]));
        let result = compiled.evaluate_with_facts(&input, &captured).unwrap();
        prop_assert!(result.is_complete(), "{}", tree);
        let expected = match kleene(&tree, Some(true)) {
            Kleene::True => LogicalDecision::Allow,
            Kleene::False => LogicalDecision::Deny,
            Kleene::Unknown => LogicalDecision::Indeterminate,
        };
        prop_assert_eq!(result.logical(), expected, "{}", tree);
    }

    /// Statement 5a: a tool argument pointer is `/` and a reference token, at
    /// most 8 times and 256 bytes; a token escapes `~` and `/` and nothing
    /// else, and a pointer that does not start with `/` is none.
    #[test]
    fn a_tool_argument_pointer_past_a_bound_or_badly_escaped_is_refused(
        tokens in prop::collection::vec("([a-z0-9_.é-]|~0|~1){1,6}", 1..=10),
        bytes in 1_usize..=300,
        bad in prop::sample::select(vec!["~", "~2", "a~", "~a"]),
        at in any::<prop::sample::Index>(),
    ) {
        let pointer = |tokens: &[String]| format!("/{}", tokens.join("/"));
        for count in [POINTER_TOKENS - 1, POINTER_TOKENS, POINTER_TOKENS + 1, tokens.len()] {
            let tokens: Vec<String> = tokens.iter().cycle().take(count).cloned().collect();
            prop_assert_eq!(pointer_refusal(&pointer(&tokens)), count > POINTER_TOKENS);
        }
        for bytes in [POINTER_BYTES - 1, POINTER_BYTES, POINTER_BYTES + 1, bytes + 1] {
            let pointer = format!("/{}", "p".repeat(bytes - 1));
            prop_assert_eq!(pointer_refusal(&pointer), bytes > POINTER_BYTES);
        }
        let mut tokens = tokens;
        tokens.truncate(POINTER_TOKENS);
        prop_assert!(pointer_refusal(&tokens.join("/")), "no leading slash");
        let broken = at.index(tokens.len());
        tokens[broken] = bad.to_owned();
        prop_assert!(pointer_refusal(&pointer(&tokens)), "{}", pointer(&tokens));
    }

    /// Statement 7: mutated 0.x and v1 documents never panic either reader,
    /// are judged the same way twice, and are refused with a well-formed
    /// issue list.
    #[test]
    fn mutated_policy_documents_never_panic_and_are_judged_deterministically(
        legacy in any::<bool>(),
        actions in prop::collection::vec(0_u8..3, 1..=3),
        tree in trees(8),
        edits in prop::collection::vec((0_u8..8, any::<u16>(), any::<u16>()), 1..=4),
    ) {
        let document = if legacy { legacy_document(&actions) } else { policy(&tree) };
        let bytes = edited(document, &edits);

        let first = CompiledPolicy::compile(&bytes, PolicyAuthority::Standalone);
        let second = CompiledPolicy::compile(&bytes, PolicyAuthority::Standalone);
        prop_assert_eq!(first.is_ok(), second.is_ok());
        if let (Err(first), Err(second)) = (&first, &second) {
            prop_assert_eq!(format!("{first:?}"), format!("{second:?}"));
        }

        if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
            let first = parse_v1_source(&bytes, &value);
            let second = parse_v1_source(&bytes, &value);
            prop_assert_eq!(first.is_ok(), second.is_ok());
            if let (Err(first), Err(second)) = (&first, &second) {
                prop_assert_eq!(first, second);
                well_reported(first)?;
            }
        }
    }
}
