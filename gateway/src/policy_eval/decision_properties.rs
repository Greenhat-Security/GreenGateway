//! Which role, route or default answers a request, against an oracle that
//! shares no code with the evaluator, and a golden table of enforced and
//! shadowed outcomes (issue #243, checklist item 22).

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed};
use serde::Deserialize;
use serde_json::json;

use super::*;
use crate::policy_simulation::Projection;

fn property_config() -> Config {
    Config {
        cases: 256,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(243_122),
        max_shrink_iters: 2_048,
        ..Config::default()
    }
}

fn compile(document: &Value) -> CompiledPolicy {
    CompiledPolicy::compile(
        &serde_json::to_vec(document).expect("a policy serializes"),
        PolicyAuthority::Standalone,
    )
    .expect("the generated policy is valid")
}

fn caller(roles: Vec<String>) -> PrincipalFact {
    PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&Principal {
        user_id: "synthetic-subject".to_owned(),
        issuer: Some("https://idp.example.test".to_owned()),
        roles,
        auth_method: AuthMethod::Bearer,
        email: None,
        org_id: None,
        session_id: String::new(),
        scopes: None,
        verified_claims: Vec::new(),
    }))
}

fn request(
    compiled: &CompiledPolicy,
    method: Method,
    path: &str,
    principal: PrincipalFact,
    request_host: Option<&str>,
    selected_host: Option<&str>,
) -> PolicyEvaluationContext {
    PolicyEvaluationContext {
        version: CONTEXT_VERSION,
        snapshot: compiled.snapshot(),
        method: Some(method),
        path: Some(path.to_owned()),
        principal,
        target: match selected_host {
            Some(_) => HttpTarget::ProxyDispatch,
            None => HttpTarget::Contextless,
        },
        request_host: request_host
            .map_or(HostFact::Absent, |host| HostFact::Present(host.to_owned())),
        dispatch: selected_host.map(|host| DispatchFacts {
            route_id: Some("synthetic-upstream".to_owned()),
            route_host: Some(host.to_owned()),
            route_path_prefix: Some("/".to_owned()),
            upstream_origin: "https://origin.example.test".to_owned(),
        }),
    }
}

const PREFIXES: [&str; 4] = ["/", "/a", "/a/b", "/ab"];
const PATHS: [&str; 6] = ["/", "/a", "/a/b", "/a/b/c", "/ab", "/z"];
const HOSTS: [&str; 2] = ["one.example.test", "two.example.test"];

/// A prefix covers itself and whole segments below it.
fn covers(prefix: &str, path: &str) -> bool {
    let (mut prefix, mut path) = (
        prefix.split('/').filter(|segment| !segment.is_empty()),
        path.split('/').filter(|segment| !segment.is_empty()),
    );
    prefix.all(|segment| path.next() == Some(segment))
}

#[derive(Clone, Debug)]
struct RouteSketch {
    method: Option<bool>,
    prefix: usize,
    /// A bit for each entry of `HOSTS`; none is an unbound route.
    hosts: u8,
    granted: bool,
    mode: Option<bool>,
}

fn routes() -> impl Strategy<Value = Vec<RouteSketch>> {
    let route = (
        any::<Option<bool>>(),
        0..PREFIXES.len(),
        0_u8..4,
        any::<bool>(),
        any::<Option<bool>>(),
    )
        .prop_map(|(method, prefix, hosts, granted, mode)| RouteSketch {
            method,
            prefix,
            hosts,
            granted,
            mode,
        });
    prop::collection::vec(route, 0..=6)
}

fn mode(shadow: bool) -> &'static str {
    if shadow {
        "shadow"
    } else {
        "enforce"
    }
}

fn route_document(route: &RouteSketch) -> Value {
    let mut document = json!({
        "path_prefix": PREFIXES[route.prefix],
        "permission": if route.granted { "synthetic:held" } else { "synthetic:missing" },
    });
    if let Some(post) = route.method {
        document["methods"] = json!([if post { "POST" } else { "GET" }]);
    }
    let hosts: Vec<&str> = (0..HOSTS.len())
        .filter(|index| route.hosts & (1 << index) != 0)
        .map(|index| HOSTS[index])
        .collect();
    if !hosts.is_empty() {
        document["hosts"] = json!(hosts);
    }
    if let Some(shadow) = route.mode {
        document["enforcement_mode"] = json!(mode(shadow));
    }
    document
}

fn denied(shadow: bool) -> PolicyEffect {
    if shadow {
        PolicyEffect::Observe
    } else {
        PolicyEffect::Block
    }
}

proptest! {
    #![proptest_config(property_config())]

    /// A caller is granted a route's permission exactly when one of the
    /// caller's roles holds it: overlapping roles add up, their order and
    /// repetition do not matter, and an undeclared role adds nothing.
    #[test]
    fn overlapping_roles_grant_the_union_of_their_permissions(
        held in prop::collection::vec(0_u8..8, 4),
        carried in prop::collection::vec(0_usize..5, 0..=6),
        permission in 0_usize..3,
    ) {
        let roles: serde_json::Map<String, Value> = held
            .iter()
            .enumerate()
            .map(|(role, bits)| {
                let permissions: Vec<String> = (0..3)
                    .filter(|bit| bits & (1 << bit) != 0)
                    .map(|bit| format!("synthetic:{bit}"))
                    .collect();
                (format!("role-{role}"), json!({ "permissions": permissions }))
            })
            .collect();
        let compiled = compile(&json!({
            "schema_version": "0.1.0",
            "default_action": "allow",
            "roles": roles,
            "routes": [{ "path_prefix": "/", "permission": format!("synthetic:{permission}") }],
        }));
        // Role 4 is carried by callers and declared by no policy.
        let expected = carried
            .iter()
            .any(|role| held.get(*role).is_some_and(|bits| bits & (1 << permission) != 0));
        let decide = |order: Vec<usize>| {
            let roles = order.iter().map(|role| format!("role-{role}")).collect();
            compiled
                .evaluate(&request(&compiled, Method::GET, "/item", caller(roles), None, None))
                .expect("a complete request evaluates")
        };
        let mut reversed = carried.clone();
        reversed.reverse();
        let mut repeated = carried.clone();
        repeated.extend(&carried);
        for order in [carried, reversed, repeated] {
            let result = decide(order);
            prop_assert!(result.is_complete());
            prop_assert_eq!(result.matched(), Some(RuleReference::Route(0)));
            if expected {
                prop_assert_eq!(result.logical(), LogicalDecision::Allow);
                prop_assert_eq!(result.effect(), PolicyEffect::Allow);
                prop_assert_eq!(result.reason(), Reason::MatchedRule);
            } else {
                prop_assert_eq!(result.logical(), LogicalDecision::Deny);
                prop_assert_eq!(result.effect(), PolicyEffect::Block);
                prop_assert_eq!(result.reason(), Reason::MissingPermission);
            }
        }
    }

    /// The first route whose method, prefix and host admit the request
    /// answers it, in its own mode or the policy's; the default answers only
    /// when none does. A route bound to another host is passed over, and once
    /// a virtual upstream is selected neither an unbound route, the default
    /// nor shadow mode can let the request through.
    #[test]
    fn the_first_admissible_route_answers_and_the_default_only_when_none_does(
        routes in routes(),
        post in any::<bool>(),
        path in 0..PATHS.len(),
        host in any::<Option<bool>>(),
        selected in any::<Option<bool>>(),
        anonymous in any::<bool>(),
        default_allow in any::<bool>(),
        policy_shadow in any::<bool>(),
    ) {
        let documents: Vec<Value> = routes.iter().map(route_document).collect();
        let compiled = compile(&json!({
            "schema_version": "0.1.0",
            "default_action": if default_allow { "allow" } else { "deny" },
            "enforcement_mode": mode(policy_shadow),
            "roles": { "member": { "permissions": ["synthetic:held"] } },
            "routes": documents,
        }));
        // Hosts compare without regard to case.
        let request_host = host.map(|second| HOSTS[usize::from(second)].to_ascii_uppercase());
        let selected_host = selected.map(|second| HOSTS[usize::from(second)]);
        let principal = if anonymous {
            PrincipalFact::Anonymous
        } else {
            caller(vec!["member".to_owned()])
        };
        let input = request(
            &compiled,
            if post { Method::POST } else { Method::GET },
            PATHS[path],
            principal,
            request_host.as_deref(),
            selected_host,
        );
        let result = compiled.evaluate(&input).expect("a complete request evaluates");

        let effective = selected.or(host).map(usize::from);
        let first = routes.iter().enumerate().find(|(_, route)| {
            route.method.is_none_or(|only_post| only_post == post)
                && covers(PREFIXES[route.prefix], PATHS[path])
                && if route.hosts == 0 {
                    selected.is_none()
                } else {
                    effective.is_some_and(|host| route.hosts & (1 << host) != 0)
                }
        });
        let (logical, effect, reason, matched) = match first {
            Some((index, route)) => {
                let shadow = route.mode.unwrap_or(policy_shadow);
                let matched = Some(RuleReference::Route(index));
                if anonymous {
                    (LogicalDecision::Deny, denied(shadow), Reason::MissingPrincipal, matched)
                } else if route.granted {
                    (LogicalDecision::Allow, PolicyEffect::Allow, Reason::MatchedRule, matched)
                } else {
                    (LogicalDecision::Deny, denied(shadow), Reason::MissingPermission, matched)
                }
            }
            None if selected.is_some() => {
                (LogicalDecision::Deny, PolicyEffect::Block, Reason::HostPolicyRequired, None)
            }
            None if default_allow => {
                (LogicalDecision::Allow, PolicyEffect::Allow, Reason::DefaultAllow, None)
            }
            None => (LogicalDecision::Deny, denied(policy_shadow), Reason::DefaultDeny, None),
        };
        prop_assert!(result.is_complete());
        prop_assert_eq!(result.logical(), logical);
        prop_assert_eq!(result.effect(), effect);
        prop_assert_eq!(result.reason(), reason);
        prop_assert_eq!(result.matched(), matched);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenCase {
    name: String,
    policy: Value,
    request: GoldenRequest,
    /// The policy as written.
    as_authored: GoldenOutcome,
    /// The same policy with every shadow made enforcing.
    enforced: GoldenOutcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldenRequest {
    path: String,
    /// Absent is an anonymous caller.
    roles: Option<Vec<String>>,
    selected_host: Option<String>,
}

/// What the policy decides, and separately what happens to the request.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct GoldenOutcome {
    logical: String,
    effect: String,
    reason: String,
    matched: Option<String>,
    /// A shadow rule recorded beside the element that decided.
    #[serde(default)]
    observation: Option<String>,
}

fn named(reference: Option<RuleReference>) -> Option<String> {
    reference.map(|reference| match reference {
        RuleReference::Direct(index) => format!("rule {index}"),
        RuleReference::Route(index) => format!("route {index}"),
    })
}

fn outcome(policy: &Policy, request_: &GoldenRequest) -> GoldenOutcome {
    let compiled =
        CompiledPolicy::from_validated_policy(policy.clone(), PolicyAuthority::Standalone)
            .expect("the policy compiles");
    let principal = request_
        .roles
        .clone()
        .map_or(PrincipalFact::Anonymous, caller);
    let result = compiled
        .evaluate(&request(
            &compiled,
            Method::GET,
            &request_.path,
            principal,
            None,
            request_.selected_host.as_deref(),
        ))
        .expect("a golden request evaluates");
    assert!(result.is_complete());
    GoldenOutcome {
        logical: match result.logical() {
            LogicalDecision::Allow => "allow",
            LogicalDecision::Deny => "deny",
            LogicalDecision::Indeterminate => "indeterminate",
        }
        .to_owned(),
        effect: match result.effect() {
            PolicyEffect::Allow => "allow",
            PolicyEffect::Observe => "observe",
            PolicyEffect::Block => "block",
        }
        .to_owned(),
        reason: result.reason().as_str().to_owned(),
        matched: named(result.matched()),
        observation: named(result.observation()),
    }
}

/// `golden/enforcement.json` is written by hand from the documented
/// semantics, never regenerated from the evaluator.
#[test]
fn enforced_and_shadowed_outcomes_match_the_golden_table() {
    let cases: Vec<GoldenCase> =
        serde_json::from_str(include_str!("golden/enforcement.json")).expect("the table parses");
    assert!(cases.len() >= 14, "the table lost cases");
    let mut shadow_only = 0;
    for case in &cases {
        let policy = Policy::validate_json_value(case.policy.clone())
            .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        let authored = outcome(&policy, &case.request);
        assert_eq!(authored, case.as_authored, "{}, as authored", case.name);
        let enforced = outcome(&Projection::EnforceAllShadow.apply(&policy), &case.request);
        assert_eq!(enforced, case.enforced, "{}, enforced", case.name);
        // Shadow changes what happens to a request, never what was decided.
        assert_eq!(authored.logical, enforced.logical, "{}", case.name);
        assert_ne!(enforced.effect, "observe", "{}", case.name);
        shadow_only += usize::from(authored.effect != enforced.effect);
    }
    assert!(
        shadow_only >= 5,
        "the table shows too little of shadow mode"
    );
}
