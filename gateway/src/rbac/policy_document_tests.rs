use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::PathBuf,
};

use gateway_config::rbac::element_metadata::{ElementMetadata, LifecycleStatus};
use jsonschema::Validator;
use serde_json::{json, Value};

use super::*;
use crate::rbac::conditions::{
    ClaimCondition, Condition, HeaderCondition, OrganizationCondition, QueryCondition,
    ScopeCondition, SourceNetworkCondition, TimeWindowCondition, ToolArgumentCondition,
};
use crate::{
    auth::{AuthMethod, Principal},
    canonical_json,
    policy_eval::{
        CompiledPolicy, HostFact, HttpTarget, PolicyAuthority, PolicyEvaluationContext,
        PrincipalFact, PrincipalIdentity, CONTEXT_VERSION,
    },
    rbac::{
        identity_mappings::IdentityMapping,
        policy::{
            EgressPolicy, EnforcementMode, Policy, PolicyFile, RoleEntry, ToolPolicyEntry,
            DEFAULT_TOOL_POLICY_MAX_CONCURRENT, DEFAULT_TOOL_POLICY_TIMEOUT_MS,
            KNOWN_TOP_LEVEL_KEYS, MAX_POLICY_FILE_BYTES, V1_ONLY_TOP_LEVEL_KEYS, V1_TOP_LEVEL_KEYS,
        },
        PrincipalMatcher, RateLimitRule, RouteRule, Rule, RuleAction, RuleDispatchMatcher,
    },
    request_bounds::MAX_TOOL_NAME_BYTES,
};

fn inspect(document: &Value) -> PolicyInspection {
    inspect_source(&serde_json::to_vec(document).expect("fixture should serialize"))
}

fn codes_and_pointers(inspection: &PolicyInspection) -> Vec<(&'static str, String)> {
    inspection
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.pointer.clone()))
        .collect()
}

fn diagnostic(inspection: &PolicyInspection, code: IssueCode) -> &PolicyDiagnostic {
    inspection
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code.as_str())
        .unwrap_or_else(|| {
            panic!(
                "expected a {code} diagnostic: {:?}",
                inspection.diagnostics()
            )
        })
}

/// A v1 document exercising every section.
fn golden_v1() -> Value {
    json!({
        "schema_version": "1.0.0",
        "id": "golden",
        "roles": {
            "reader": { "permissions": ["data:read"], "issuers": ["https://idp.example.test/"] }
        },
        "routes": [
            { "id": "data-read", "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" }
        ],
        "rules": [
            { "id": "deny-admin", "path": "/admin/**", "action": "deny" }
        ],
        "rate_limits": [
            {
                "id": "reader-burst",
                "principal": { "roles": ["reader"] },
                "requests_per_second": 2.5,
                "burst": 5
            }
        ],
        "tools": { "lookup": { "allowed_roles": ["reader"] } }
    })
}

#[test]
fn only_exactly_1_0_0_dispatches_to_v1() {
    assert_eq!(PolicySchema::of_version("1.0.0"), Some(PolicySchema::V1));
    for v0 in ["0.1.0", "0.2", "0.", "0.99.0-rc.1"] {
        assert_eq!(PolicySchema::of_version(v0), Some(PolicySchema::V0), "{v0}");
    }
    for unsupported in [
        "1",
        "1.0",
        "1.0.1",
        "1.1.0",
        "1.0.0 ",
        " 1.0.0",
        "01.0.0",
        "1.0.0-rc.1",
        "v1",
        "2.0.0",
        "",
    ] {
        assert_eq!(
            PolicySchema::of_version(unsupported),
            None,
            "{unsupported:?}"
        );
    }
    assert_eq!(PolicySchema::V0.document_format_major(), 0);
    assert_eq!(PolicySchema::V1.document_format_major(), 1);

    // A near miss is not read as v1, and not as v0 either.
    let inspection = inspect(&json!({ "schema_version": "1.0.1" }));
    assert!(!inspection.is_valid());
    assert_eq!(inspection.schema_version(), None);
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![("schema_version_unsupported", "/schema_version".to_owned())]
    );
    assert!(
        inspection.error_details()[0].contains("schema_version must start with"),
        "{:?}",
        inspection.error_details()
    );
}

#[test]
fn a_minimal_v1_document_is_valid_and_digests_its_normalized_form() {
    let source = br#"{"schema_version":"1.0.0"}"#;
    let inspection = inspect_source(source);

    assert!(inspection.is_valid(), "{:?}", inspection.diagnostics());
    assert_eq!(inspection.schema_version(), Some("1.0.0"));
    assert!(inspection.diagnostics().is_empty());
    // The normalized form is the gateway's own serialization of the parsed
    // policy, written in JCS. Derived by hand from the field defaults.
    let normalized = serde_json::to_value(inspection.policy().expect("policy")).expect("serialize");
    assert_eq!(
        String::from_utf8(canonical_json::canonical_json_bytes(&normalized).expect("canonical"))
            .expect("utf-8"),
        r#"{"default_action":"deny","enforcement_mode":"enforce","roles":{},"routes":[],"rules":[],"schema_version":"1.0.0"}"#
    );
    // Computed independently from the ADR-0004 frame over those bytes.
    assert_eq!(
        inspection.semantic_digest(),
        Some(MINIMAL_V1_SEMANTIC_DIGEST)
    );
    assert_eq!(
        inspection.source_digest(),
        Some(canonical_json::source_digest("application/json", "1.0.0", source).as_str())
    );
}

#[test]
fn the_v1_semantic_digest_is_pinned_by_an_independent_vector() {
    let inspection = inspect(&golden_v1());
    assert!(inspection.is_valid(), "{:?}", inspection.diagnostics());

    // The issuer lost its trailing slash, every defaulted member is written
    // the way the gateway writes it, and the members are in JCS order. Both
    // the text and the digest were derived without this code.
    let normalized = serde_json::to_value(inspection.policy().expect("policy")).expect("serialize");
    assert_eq!(
        String::from_utf8(canonical_json::canonical_json_bytes(&normalized).expect("canonical"))
            .expect("utf-8"),
        GOLDEN_V1_CANONICAL
    );
    assert_eq!(
        inspection.semantic_digest(),
        Some(GOLDEN_V1_SEMANTIC_DIGEST)
    );
}

#[test]
fn the_semantic_digest_ignores_representation_and_binds_meaning() {
    let golden = inspect(&golden_v1());
    // Same policy, spelled differently: other member order and whitespace,
    // explicit defaults, and an issuer the gateway canonicalizes.
    let respelled = br#"{
        "tools": { "lookup": { "timeout_ms": 30000, "allowed_roles": ["reader"], "enabled": true } },
        "rate_limits": [ { "burst": 5, "requests_per_second": 2.50, "methods": [],
                           "principal": { "roles": ["reader"], "issuers": [] }, "id": "reader-burst" } ],
        "rules": [ { "action": "deny", "enabled": true, "path": "/admin/**", "methods": [],
                     "principal": {}, "id": "deny-admin" } ],
        "routes": [ { "permission": "data:read", "path_prefix": "/data", "methods": ["GET"],
                      "hosts": [], "id": "data-read" } ],
        "roles": { "reader": { "issuers": ["https://idp.example.test///"], "permissions": ["data:read"] } },
        "enforcement_mode": "enforce",
        "default_action": "deny",
        "id": "golden",
        "schema_version": "1.0.0"
    }"#;
    let respelled = inspect_source(respelled);
    assert!(respelled.is_valid(), "{:?}", respelled.diagnostics());
    assert_eq!(respelled.semantic_digest(), golden.semantic_digest());
    assert_ne!(respelled.source_digest(), golden.source_digest());

    // A change in meaning is a change in digest: order, ids and values all
    // count, because each changes what the policy names or decides.
    let mut reordered = golden_v1();
    reordered["routes"] = json!([
        { "id": "data-read", "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" },
        { "id": "data-all", "path_prefix": "/data", "permission": "data:all" }
    ]);
    let mut swapped = reordered.clone();
    swapped["routes"] = json!([
        { "id": "data-all", "path_prefix": "/data", "permission": "data:all" },
        { "id": "data-read", "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" }
    ]);
    let mut renamed = golden_v1();
    renamed["rules"][0]["id"] = json!("deny-admin-2");
    let mut faster = golden_v1();
    faster["rate_limits"][0]["requests_per_second"] = json!(2.6);
    let digests: HashSet<String> = [golden_v1(), reordered, swapped, renamed, faster]
        .iter()
        .map(|document| {
            inspect(document)
                .semantic_digest()
                .expect("semantic digest")
                .to_owned()
        })
        .collect();
    assert_eq!(digests.len(), 5, "every variant must have its own digest");
}

/// The gateway writes a v1 policy back out -- to `POLICY_FILE`, into its
/// ETag, and as the semantic payload -- through its own serialization. That
/// serialization must itself be a v1 document that reads back as the same
/// policy with the same digests, or a replace would persist a file the next
/// reload refuses, and normalizing twice would name a second policy.
#[test]
fn the_normalized_form_of_a_v1_policy_reads_back_as_itself() {
    let document = json!({
        "schema_version": "1.0.0",
        "id": "every-member",
        "default_action": "allow",
        "enforcement_mode": "shadow",
        "roles": {
            "reader": {
                "permissions": ["data:read"],
                "issuers": ["https://idp.example.test/"],
                "auth_methods": ["bearer_token"],
                "description": "Reads data"
            }
        },
        "routes": [{
            "id": "data-read",
            "methods": ["GET"],
            "hosts": ["api.example.test"],
            "path_prefix": "/data",
            "permission": "data:read",
            "enforcement_mode": "enforce"
        }],
        "rules": [
            {
                "id": "routed",
                "enabled": false,
                "methods": ["POST"],
                "path": "/orders/{id}",
                "dispatch": { "kind": "route", "route_id": "orders" },
                "principal": {
                    "roles": ["reader"],
                    "issuers": ["https://idp.example.test"],
                    "auth_methods": ["session_cookie"],
                    "principal_ids": ["synthetic-user"]
                },
                "action": "deny"
            },
            {
                "id": "legacy",
                "path": "/legacy/**",
                "dispatch": { "kind": "legacy", "upstream_origin": "https://upstream.example.test" },
                "action": "allow"
            },
            { "id": "local", "path": "/local", "dispatch": { "kind": "contextless" }, "action": "allow" },
            { "id": "tool", "tool_name": "lookup", "action": "deny" }
        ],
        "egress": { "hosts": ["*.example.test"], "cidrs": ["192.0.2.0/24"], "ports": [443] },
        "rate_limits": [{
            "id": "reader-burst",
            "principal": { "roles": ["reader"] },
            "methods": ["GET"],
            "path": "/data/**",
            "requests_per_second": 0.5,
            "burst": 3
        }],
        "tools": {
            "lookup": {
                "enabled": false,
                "allowed_roles": ["reader"],
                "issuers": ["https://idp.example.test"],
                "auth_methods": ["service_token"],
                "timeout_ms": 1500,
                "max_concurrent": 2
            }
        }
    });
    let first = inspect(&document);
    assert!(first.is_valid(), "{:?}", first.diagnostics());

    let written = serde_json::to_vec(first.policy().expect("policy")).expect("serialize");
    let second = inspect_source(&written);
    assert!(second.is_valid(), "{:?}", second.diagnostics());
    assert!(
        second.diagnostics().is_empty(),
        "{:?}",
        second.diagnostics()
    );
    assert_eq!(second.policy(), first.policy());
    assert_eq!(second.semantic_digest(), first.semantic_digest());
    // And the file loader, which a reload uses, reads it the same way.
    let reloaded = Policy::from_source(&written, None).expect("reload");
    assert_eq!(Some(&reloaded), first.policy());
}

#[test]
fn v1_requires_a_unique_stable_id_on_every_rule_route_and_rate_override() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "routes": [
            { "path_prefix": "/data", "permission": "data:read" },
            { "id": "shared", "path_prefix": "/reports", "permission": "reports:read" }
        ],
        "rules": [
            { "id": "bad id", "path": "/x", "action": "deny" },
            { "id": 7, "path": "/y", "action": "deny" },
            { "id": null, "path": "/z", "action": "deny" },
            { "id": "", "path": "/w", "action": "deny" },
            { "id": "x".repeat(65), "path": "/v", "action": "deny" }
        ],
        "rate_limits": [
            { "id": "shared", "requests_per_second": 1, "burst": 1 }
        ]
    }));

    assert!(!inspection.is_valid());
    assert!(inspection.policy().is_none());
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("element_id_missing", "/routes/0/id".to_owned()),
            ("element_id_invalid", "/rules/0/id".to_owned()),
            ("element_id_invalid", "/rules/1/id".to_owned()),
            ("element_id_invalid", "/rules/2/id".to_owned()),
            ("element_id_invalid", "/rules/3/id".to_owned()),
            ("element_id_invalid", "/rules/4/id".to_owned()),
            ("element_id_duplicate", "/rate_limits/0/id".to_owned()),
        ]
    );
    let duplicate = diagnostic(&inspection, IssueCode::ElementIdDuplicate);
    assert_eq!(duplicate.element_id.as_deref(), Some("shared"));
    assert_eq!(duplicate.severity, DiagnosticSeverity::Error);
    assert_eq!(
        duplicate.blocks,
        DiagnosticBlocks {
            simulation: true,
            tests: true,
            publication: true,
            evidence: true
        }
    );
    // An id that is not a valid stable id is never reported as the element's.
    assert_eq!(
        diagnostic(&inspection, IssueCode::ElementIdInvalid).element_id,
        None
    );
    assert_eq!(inspection.error_details().len(), 7);

    // The same document through the loaders that run before serving a
    // policy refuses with every problem named.
    let error = Policy::validate_json_value(json!({
        "schema_version": "1.0.0",
        "routes": [{ "path_prefix": "/data", "permission": "data:read" }]
    }))
    .expect_err("an id-less v1 route must be refused");
    assert!(
        error.to_string().contains("/routes/0/id"),
        "unexpected error: {error}"
    );
}

#[test]
fn ids_need_only_be_unique_ids_not_unique_elements() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "rules": [
            { "id": "a.b_c-1", "path": "/x", "action": "deny" },
            { "id": "A.B_C-1", "path": "/x", "action": "deny" },
            { "id": "x".repeat(64), "tool_name": "lookup", "action": "deny" }
        ]
    }));

    assert!(inspection.is_valid(), "{:?}", inspection.diagnostics());
}

#[test]
fn v1_refuses_members_it_does_not_define_at_every_level() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "future": true,
        "roles": { "reader": { "permissions": [], "grants": [] } },
        "routes": [{ "id": "r", "path_prefix": "/", "permission": "p", "weight": 1 }],
        "rules": [{
            "id": "x",
            "path": "/x",
            "action": "deny",
            "comment": "",
            "principal": { "group": [] },
            "dispatch": { "kind": "contextless", "region": "eu" }
        }],
        "egress": { "hosts": [], "dns": [] },
        "rate_limits": [{ "id": "l", "requests_per_second": 1, "burst": 1, "key": "ip" }],
        "tools": { "lookup": { "enabled": true, "retries": 1 }, "a/b~c": { "x": 1 } }
    }));

    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("unknown_member", "/future".to_owned()),
            ("unknown_member", "/roles/reader/grants".to_owned()),
            ("unknown_member", "/routes/0/weight".to_owned()),
            ("unknown_member", "/rules/0/comment".to_owned()),
            ("unknown_member", "/rules/0/principal/group".to_owned()),
            ("unknown_member", "/rules/0/dispatch/region".to_owned()),
            ("unknown_member", "/rate_limits/0/key".to_owned()),
            ("unknown_member", "/egress/dns".to_owned()),
            ("unknown_member", "/tools/a~1b~0c/x".to_owned()),
            ("unknown_member", "/tools/lookup/retries".to_owned()),
        ]
    );
    let rule_member = &inspection.diagnostics()[3];
    assert_eq!(rule_member.element_id.as_deref(), Some("x"));
    // The message never quotes the document; the pointer locates the member.
    for diagnostic in inspection.diagnostics() {
        assert_eq!(diagnostic.message, IssueCode::UnknownMember.message());
    }
}

#[test]
fn v1_reports_missing_required_members_and_wrong_container_types() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "roles": [],
        "routes": [{ "id": "r", "path_prefix": "/" }, "not an object"],
        "rules": [{ "id": "x", "path": "/x", "dispatch": {} }],
        "rate_limits": { "id": "l" },
        "egress": [],
        "tools": { "lookup": 1 }
    }));

    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("invalid_type", "/roles".to_owned()),
            ("required_member_missing", "/routes/0/permission".to_owned()),
            ("invalid_type", "/routes/1".to_owned()),
            ("required_member_missing", "/rules/0/action".to_owned()),
            (
                "required_member_missing",
                "/rules/0/dispatch/kind".to_owned()
            ),
            ("invalid_type", "/rate_limits".to_owned()),
            ("invalid_type", "/egress".to_owned()),
            ("invalid_type", "/tools/lookup".to_owned()),
        ]
    );
    assert_eq!(
        inspect(&json!([{ "schema_version": "1.0.0" }])).schema_version(),
        None,
        "a document that is not an object declares no schema"
    );
}

#[test]
fn v1_refuses_a_repeated_member_name_and_names_where() {
    let source = br#"{"schema_version":"1.0.0","rules":[{"id":"a","path":"/x","action":"allow","action":"deny"}]}"#;
    let inspection = inspect_source(source);

    assert!(!inspection.is_valid());
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![("duplicate_member", "/rules/0/action".to_owned())]
    );
    assert_eq!(
        diagnostic(&inspection, IssueCode::DuplicateMember)
            .element_id
            .as_deref(),
        Some("a")
    );
    // Escapes are decoded first: these two names are one name.
    let escaped = br#"{"schema_version":"1.0.0","id":"a","id":"b"}"#;
    assert_eq!(
        codes_and_pointers(&inspect_source(escaped)),
        vec![("duplicate_member", "/id".to_owned())]
    );
    // Every byte-level reader refuses it, the file loader included.
    let error = Policy::from_source(source, None).expect_err("a repeated member must be refused");
    assert!(
        error.to_string().contains("/rules/0/action"),
        "unexpected error: {error}"
    );
}

#[test]
fn v0_keeps_reading_a_repeated_member_name_and_warns_that_evidence_cannot_rely_on_it() {
    let source = br#"{"schema_version":"0.1.0","rules":[{"id":"a","path":"/x","action":"allow","action":"deny"}]}"#;
    let inspection = inspect_source(source);

    assert!(inspection.is_valid(), "{:?}", inspection.diagnostics());
    // The 0.x reading is unchanged: the last copy wins.
    assert_eq!(
        inspection.policy().expect("policy").rules[0].action,
        RuleAction::Deny
    );
    let warning = diagnostic(&inspection, IssueCode::DuplicateMember);
    assert_eq!(warning.severity, DiagnosticSeverity::Warning);
    assert_eq!(warning.pointer, "/rules/0/action");
    assert_eq!(
        warning.blocks,
        DiagnosticBlocks {
            simulation: false,
            tests: false,
            publication: false,
            evidence: true
        }
    );
    assert!(inspection.error_details().is_empty());
}

#[test]
fn v1_refuses_numbers_without_a_canonical_form() {
    let source = br#"{
        "schema_version": "1.0.0",
        "rate_limits": [{ "id": "l", "requests_per_second": 1e300, "burst": 1 }],
        "tools": { "lookup": { "timeout_ms": 9007199254740992 } }
    }"#;
    let inspection = inspect_source(source);

    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            (
                "number_out_of_range",
                "/rate_limits/0/requests_per_second".to_owned()
            ),
            ("number_out_of_range", "/tools/lookup/timeout_ms".to_owned()),
        ]
    );
    // The same values are still accepted in a 0.x document, as they were.
    let v0 = br#"{
        "schema_version": "0.1.0",
        "tools": { "lookup": { "timeout_ms": 9007199254740992 } }
    }"#;
    assert!(inspect_source(v0).is_valid());
}

#[test]
fn v1_refuses_a_number_spelled_through_serde_jsons_private_tag() {
    // Read through `Value` this object is the number 0.5; read straight from
    // the bytes it is an object where a number belongs. A document must mean
    // the same to both readings.
    let source = br#"{"schema_version":"1.0.0","rate_limits":[{"id":"l","requests_per_second":{"$serde_json::private::Number":"0.5"},"burst":1}]}"#;
    let inspection = inspect_source(source);

    assert!(!inspection.is_valid());
    assert!(
        inspection
            .diagnostics()
            .iter()
            .all(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error),
        "{:?}",
        inspection.diagnostics()
    );
}

#[test]
fn v1_refuses_a_document_larger_than_a_policy_file_may_be() {
    let padding = " ".repeat(MAX_POLICY_FILE_BYTES as usize);
    let source = format!(r#"{{"schema_version":"1.0.0"}}{padding}"#);
    let inspection = inspect_source(source.as_bytes());

    assert_eq!(
        codes_and_pointers(&inspection),
        vec![("document_too_large", String::new())]
    );
}

#[test]
fn v1_semantic_problems_carry_code_pointer_element_id_and_the_original_detail() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "rules": [
            { "id": "ok", "path": "/fine", "action": "allow" },
            { "id": "relative", "path": "relative", "action": "deny" }
        ]
    }));

    assert_eq!(
        codes_and_pointers(&inspection),
        vec![("path_not_absolute", "/rules/1/path".to_owned())]
    );
    assert_eq!(
        inspection.diagnostics()[0].element_id.as_deref(),
        Some("relative")
    );
    assert_eq!(
        inspection.error_details(),
        ["rules[1].path must start with '/', got 'relative'".to_owned()]
    );
    // The diagnostic itself quotes nothing from the document.
    assert!(!inspection.diagnostics()[0].message.contains("relative"));
}

#[test]
fn semantic_problems_point_into_every_section() {
    for (document, expected) in [
        (
            json!({"schema_version":"1.0.0","routes":[{"id":"r","path_prefix":"/","permission":"p","hosts":["a.test","A.test"]}]}),
            ("route_host_duplicate", "/routes/0/hosts/1"),
        ),
        (
            json!({"schema_version":"1.0.0","rules":[{"id":"t","tool_name":"lookup","methods":["GET"],"action":"deny"}]}),
            ("tool_rule_methods_present", "/rules/0/methods"),
        ),
        (
            json!({"schema_version":"1.0.0","rules":[{"id":"d","path":"/x","action":"deny","dispatch":{"kind":"legacy"}}]}),
            (
                "dispatch_member_missing",
                "/rules/0/dispatch/upstream_origin",
            ),
        ),
        (
            json!({"schema_version":"1.0.0","rules":[{"id":"d","path":"/x","action":"deny","dispatch":{"kind":"legacy","upstream_origin":"https://user@host.test"}}]}),
            (
                "dispatch_origin_invalid",
                "/rules/0/dispatch/upstream_origin",
            ),
        ),
        (
            json!({"schema_version":"1.0.0","rules":[{"id":"p","path":"/x","action":"deny","principal":{"issuers":[" "]}}]}),
            ("issuer_empty", "/rules/0/principal/issuers/0"),
        ),
        (
            json!({"schema_version":"1.0.0","rate_limits":[{"id":"l","requests_per_second":1,"burst":0}]}),
            ("rate_limit_burst_invalid", "/rate_limits/0/burst"),
        ),
        (
            json!({"schema_version":"1.0.0","roles":{"a/b":{"auth_methods":["password"]}}}),
            ("auth_method_unknown", "/roles/a~1b/auth_methods/0"),
        ),
        (
            json!({"schema_version":"1.0.0","roles":{"reader":{"description":" "}}}),
            ("role_description_invalid", "/roles/reader/description"),
        ),
        (
            json!({"schema_version":"1.0.0","tools":{"lookup":{"timeout_ms":0}}}),
            ("tool_timeout_invalid", "/tools/lookup/timeout_ms"),
        ),
        (
            json!({"schema_version":"1.0.0","egress":{"cidrs":["10.0.0.0/8","nope"]}}),
            ("egress_cidr_invalid", "/egress/cidrs/1"),
        ),
        (
            json!({"schema_version":"1.0.0","egress":{"ports":[443,0]}}),
            ("egress_port_invalid", "/egress/ports/1"),
        ),
        (
            json!({"schema_version":"1.0.0","rules":[{"id":"b","path":"/x","tool_name":"y","action":"deny"}]}),
            ("rule_target_invalid", "/rules/0"),
        ),
    ] {
        let inspection = inspect(&document);
        assert_eq!(
            codes_and_pointers(&inspection),
            vec![(expected.0, expected.1.to_owned())],
            "{document}"
        );
    }
}

#[test]
fn an_over_long_tool_name_is_located_without_being_echoed() {
    let long_name = "t".repeat(MAX_TOOL_NAME_BYTES + 1);
    // Whatever the entry holds -- an unknown member, a number without a
    // canonical form, nothing -- the one finding is the name, at the map.
    for entry in [
        json!({ "retries": 1 }),
        json!({ "timeout_ms": 9_007_199_254_740_992_u64 }),
        json!({}),
    ] {
        let inspection = inspect(&json!({
            "schema_version": "1.0.0",
            "tools": { long_name.clone(): entry, "other": {} }
        }));
        assert_eq!(
            codes_and_pointers(&inspection),
            vec![("tool_name_too_long", "/tools".to_owned())],
            "{entry}"
        );
        assert!(inspection
            .error_details()
            .iter()
            .all(|detail| !detail.contains(&long_name)));
    }
    // The 0.x reading refuses the same name the same way, from its semantic
    // validation.
    let v0 = inspect(&json!({
        "schema_version": "0.1.0",
        "tools": { long_name.clone(): {} }
    }));
    assert_eq!(
        codes_and_pointers(&v0),
        vec![("tool_name_too_long", "/tools".to_owned())]
    );
    assert!(v0
        .error_details()
        .iter()
        .all(|detail| !detail.contains(&long_name)));
}

#[test]
fn v1_gives_null_no_reading_where_0x_takes_it_for_absent() {
    // Each of these reads as an omitted member in a 0.x document. v1 defines
    // no member that takes null, so each is refused where it stands.
    let v0 = json!({
        "schema_version": "0.1.0",
        "id": null,
        "roles": { "reader": { "permissions": [], "description": null } },
        "routes": [{ "path_prefix": "/", "permission": "p", "enforcement_mode": null }],
        "rate_limits": [{ "path": null, "requests_per_second": 1, "burst": 1 }]
    });
    assert!(inspect(&v0).is_valid(), "{:?}", inspect(&v0).diagnostics());

    let mut v1 = v0.clone();
    v1["schema_version"] = json!("1.0.0");
    v1["routes"][0]["id"] = json!("root");
    v1["rate_limits"][0]["id"] = json!("everyone");
    let inspection = inspect(&v1);
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("invalid_type", "/id".to_owned()),
            ("invalid_type", "/rate_limits/0/path".to_owned()),
            ("invalid_type", "/roles/reader/description".to_owned()),
            ("invalid_type", "/routes/0/enforcement_mode".to_owned()),
        ]
    );
    assert_eq!(
        inspection.diagnostics()[1].element_id.as_deref(),
        Some("everyone")
    );
    assert!(!v1_schema_validator().is_valid(&v1));

    // A null element id is reported once, as the invalid id it is.
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "routes": [{ "id": null, "path_prefix": "/", "permission": "p" }]
    }));
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![("element_id_invalid", "/routes/0/id".to_owned())]
    );
}

#[test]
fn a_flood_of_problems_is_reported_up_to_the_bound() {
    let routes: Vec<Value> = (0..MAX_REPORTED_ISSUES + 50)
        .map(|_| json!({ "path_prefix": "/", "permission": "p" }))
        .collect();
    let inspection = inspect(&json!({ "schema_version": "1.0.0", "routes": routes }));

    assert_eq!(inspection.diagnostics().len(), MAX_REPORTED_ISSUES + 1);
    assert_eq!(
        inspection
            .diagnostics()
            .last()
            .map(|diagnostic| diagnostic.code),
        Some("too_many_problems")
    );
    assert_eq!(inspection.error_details().len(), MAX_REPORTED_ISSUES + 1);
}

#[test]
fn a_v0_document_reads_as_before_with_a_source_digest_and_stated_limitations() {
    let source = br#"{
        "schema_version": "0.1.0",
        "comment": "ignored by 0.x readers",
        "routes": [{ "path_prefix": "/data", "permission": "data:read" }],
        "rules": [{ "path": "/admin/**", "action": "deny" }]
    }"#;
    let inspection = inspect_source(source);

    assert!(inspection.is_valid(), "{:?}", inspection.diagnostics());
    assert_eq!(inspection.schema_version(), Some("0.1.0"));
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("unknown_top_level_member", "/comment".to_owned()),
            ("stable_ids_unavailable", String::new()),
        ]
    );
    assert!(inspection
        .diagnostics()
        .iter()
        .all(
            |diagnostic| diagnostic.severity == DiagnosticSeverity::Warning
                && !diagnostic.blocks.publication
                && diagnostic.blocks.evidence
        ));
    assert_eq!(
        inspection.source_digest(),
        Some(canonical_json::source_digest("application/json", "0.1.0", source).as_str())
    );
    // 0.x defines no normalization, so no semantic digest is claimed for it.
    assert_eq!(inspection.semantic_digest(), None);

    // A 0.x document whose every element is already named states no
    // identity limitation.
    let named = inspect(&json!({
        "schema_version": "0.1.0",
        "rules": [{ "id": "deny-admin", "path": "/admin/**", "action": "deny" }]
    }));
    assert!(named.diagnostics().is_empty(), "{:?}", named.diagnostics());
}

#[test]
fn a_v0_document_cannot_carry_the_ids_v1_adds() {
    for (document, pointer, detail) in [
        (
            json!({"schema_version":"0.1.0","routes":[{"id":"r","path_prefix":"/","permission":"p"}]}),
            "/routes/0/id",
            "routes[0].id requires schema_version \"1.0.0\"",
        ),
        (
            json!({"schema_version":"0.1.0","rate_limits":[{"id":"l","requests_per_second":1,"burst":1}]}),
            "/rate_limits/0/id",
            "rate_limits[0].id requires schema_version \"1.0.0\"",
        ),
    ] {
        let inspection = inspect(&document);
        assert_eq!(
            codes_and_pointers(&inspection),
            vec![("member_requires_v1", pointer.to_owned())]
        );
        let error = Policy::validate_json_value(document).expect_err("0.x ids must be refused");
        assert!(
            error.to_string().contains(detail),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn v0_errors_keep_the_words_the_policy_api_has_always_returned() {
    let invalid_json = inspect_source(b"{\"schema_version\":");
    assert_eq!(
        codes_and_pointers(&invalid_json),
        vec![("invalid_json", String::new())]
    );
    assert!(invalid_json.error_details()[0].starts_with("invalid JSON: "));

    let bom = inspect_source(b"\xEF\xBB\xBF{\"schema_version\":\"0.1.0\"}");
    assert_eq!(
        codes_and_pointers(&bom),
        vec![("invalid_json", String::new())]
    );

    let wrong_type = inspect(&json!({
        "schema_version": "0.1.0",
        "rules": [{ "path": "/ok", "action": "deny" }, { "path": "/x", "action": "maybe" }]
    }));
    assert_eq!(
        codes_and_pointers(&wrong_type),
        vec![("invalid_value", "/rules/1".to_owned())]
    );
    assert!(
        wrong_type.error_details()[0].starts_with("failed to parse policy JSON: "),
        "{:?}",
        wrong_type.error_details()
    );

    let semantic = inspect(&json!({
        "schema_version": "0.1.0",
        "routes": [{ "path_prefix": "relative", "permission": "p" }]
    }));
    assert_eq!(
        semantic.error_details(),
        ["routes[0].path_prefix must start with '/'".to_owned()]
    );
}

#[test]
fn a_v1_document_authorizes_exactly_as_the_v0_document_with_the_same_members() {
    let v0 = json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "roles": {
            "reader": { "permissions": ["data:read"], "issuers": ["https://idp.example.test"] },
            "admin": { "permissions": ["*"] }
        },
        "routes": [
            { "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" },
            { "path_prefix": "/data", "permission": "data:write", "enforcement_mode": "shadow" },
            { "path_prefix": "/admin", "permission": "admin:all" }
        ],
        "rules": [
            { "id": "deny-secret", "path": "/data/secret/**", "action": "deny" },
            { "id": "shadow-export", "methods": ["POST"], "path": "/data/export", "action": "shadow" },
            { "id": "public", "path": "/public/**", "action": "allow" }
        ],
        "rate_limits": [
            { "principal": { "roles": ["reader"] }, "path": "/data/**", "requests_per_second": 2.5, "burst": 5 },
            { "requests_per_second": 10, "burst": 20 }
        ]
    });
    let mut v1 = v0.clone();
    v1["schema_version"] = json!("1.0.0");
    for (index, id) in ["data-read", "data-write", "admin"].iter().enumerate() {
        v1["routes"][index]["id"] = json!(id);
    }
    for (index, id) in ["reader-data", "everyone"].iter().enumerate() {
        v1["rate_limits"][index]["id"] = json!(id);
    }

    let v0_policy = Policy::validate_json_value(v0).expect("v0 fixture should parse");
    let v1_policy = Policy::validate_json_value(v1).expect("v1 fixture should parse");

    // Structurally, the only differences are the version and the new ids.
    let mut projected = v1_policy.clone();
    projected.schema_version = v0_policy.schema_version.clone();
    for route in &mut projected.routes {
        route.id = None;
    }
    for rule in &mut projected.rate_limits {
        rule.id = None;
    }
    assert_eq!(projected, v0_policy);

    // And through the evaluator the live gateway uses, every decision and
    // every rate-lane selection agrees.
    let v0_compiled = CompiledPolicy::from_validated_policy(v0_policy, PolicyAuthority::Standalone)
        .expect("v0 compiles");
    let v1_compiled = CompiledPolicy::from_validated_policy(v1_policy, PolicyAuthority::Standalone)
        .expect("v1 compiles");
    let reader = principal(&["reader"]);
    let admin = principal(&["admin"]);
    let mut compared = 0;
    for method in [http::Method::GET, http::Method::POST, http::Method::DELETE] {
        for path in [
            "/data",
            "/data/item",
            "/data/secret/key",
            "/data/export",
            "/admin/users",
            "/public/page",
            "/other",
        ] {
            for who in [None, Some(&reader), Some(&admin)] {
                let decide = |compiled: &CompiledPolicy| {
                    let context = PolicyEvaluationContext {
                        version: CONTEXT_VERSION,
                        snapshot: compiled.snapshot(),
                        method: Some(method.clone()),
                        path: Some(path.to_owned()),
                        principal: who.map_or(PrincipalFact::Anonymous, |principal| {
                            PrincipalFact::Authenticated(PrincipalIdentity::from_principal(
                                principal,
                            ))
                        }),
                        target: HttpTarget::Contextless,
                        request_host: HostFact::Absent,
                        dispatch: None,
                    };
                    let evaluation = compiled.evaluate(&context).expect("evaluates");
                    let lane = compiled.select_rate_lane(&context).expect("selects");
                    (
                        evaluation.logical(),
                        evaluation.effect(),
                        evaluation.reason(),
                        evaluation.matched(),
                        evaluation.observation(),
                        format!("{:?}", lane.outcome()),
                    )
                };
                assert_eq!(
                    decide(&v1_compiled),
                    decide(&v0_compiled),
                    "{method} {path} as {:?}",
                    who.map(|principal| &principal.roles)
                );
                compared += 1;
            }
        }
    }
    assert_eq!(compared, 63);
}

/// The policies the development stack and the quick start run are policy
/// v1, so that rule names, reasons and owners work in them from the start.
#[test]
fn the_development_and_quick_start_policies_are_valid_v1_documents() {
    for relative_path in ["dev/policy.json", "dev/quickstart/policy.json"] {
        let path = repo_root().join(relative_path);
        let source = fs::read(&path).unwrap_or_else(|err| panic!("{relative_path}: {err}"));
        let inspection = inspect_source(&source);
        assert!(
            inspection.is_valid(),
            "{relative_path}: {:?}",
            inspection.diagnostics()
        );
        let policy = Policy::from_file(&path)
            .unwrap_or_else(|err| panic!("{relative_path} should parse: {err}"));
        assert_eq!(policy.schema_version, POLICY_V1_SCHEMA_VERSION);
    }
    // The development policy carries a named rule, and lets an MCP client
    // open its event stream as well as post its calls.
    let policy = Policy::from_file(repo_root().join("dev/policy.json")).expect("parses");
    let value = serde_json::to_value(&policy).expect("serialize");
    assert_eq!(
        value["rules"][0]["metadata"]["name"],
        "Keep internal paths private"
    );
    let mcp = value["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|route| route["path_prefix"] == "/mcp")
        .expect("a route for the MCP endpoint");
    assert_eq!(mcp["methods"], serde_json::json!(["GET", "POST"]));
}

#[test]
fn every_repository_v0_document_still_reads_unchanged() {
    for relative_path in [
        "docs/examples/policy.starter.json",
        "gateway/src/rbac/testdata/dev-policy.v0.json",
    ] {
        let path = repo_root().join(relative_path);
        let source = fs::read(&path).unwrap_or_else(|err| panic!("{relative_path}: {err}"));
        let inspection = inspect_source(&source);
        assert!(
            inspection.is_valid(),
            "{relative_path}: {:?}",
            inspection.diagnostics()
        );
        assert!(inspection
            .diagnostics()
            .iter()
            .all(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning));
        // A 0.x policy serializes exactly as before v1: no route or rate
        // override gains an `id` member, so its ETag and every stored copy
        // are unchanged.
        let policy = Policy::from_file(&path).expect("example should parse");
        let serialized = serde_json::to_value(&policy).expect("serialize");
        for section in ["routes", "rate_limits"] {
            for element in serialized
                .get(section)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                assert!(element.get("id").is_none(), "{relative_path} {section}");
            }
        }
        assert_eq!(inspection.policy(), Some(&policy));
    }
}

#[test]
fn a_deployment_refusal_blocks_publication_without_hiding_the_document() {
    let mut inspection = inspect(&golden_v1());
    assert!(inspection.is_valid());

    inspection.refuse(
        IssueCode::DocumentFormatUnsupportedInCluster,
        "/schema_version",
        "a live replica does not read document format 1".to_owned(),
    );

    assert!(!inspection.is_valid());
    assert!(inspection.policy().is_some());
    assert!(inspection.semantic_digest().is_some());
    let refusal = diagnostic(&inspection, IssueCode::DocumentFormatUnsupportedInCluster);
    assert_eq!(
        refusal.blocks,
        DiagnosticBlocks {
            simulation: false,
            tests: false,
            publication: true,
            evidence: false
        }
    );
    assert_eq!(
        inspection.into_policy().expect_err("refused"),
        vec!["a live replica does not read document format 1".to_owned()]
    );
}

#[test]
fn diagnostics_serialize_to_the_documented_shape() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "rules": [{ "id": "x", "path": "relative", "action": "deny" }]
    }));

    assert_eq!(
        serde_json::to_value(inspection.diagnostics()).expect("serialize"),
        json!([{
            "code": "path_not_absolute",
            "severity": "error",
            "pointer": "/rules/0/path",
            "element_id": "x",
            "message": "the path does not start with '/'",
            "remediation": "Write the path as an absolute path beginning with '/'.",
            "blocks": { "simulation": true, "tests": true, "publication": true, "evidence": true }
        }])
    );
}

#[test]
fn the_code_vocabulary_is_closed_unique_and_stable_text() {
    let mut seen = HashSet::new();
    for code in IssueCode::ALL {
        let name = code.as_str();
        assert!(seen.insert(name), "{name} is listed twice");
        assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_' || byte.is_ascii_digit()),
            "{name} is not a snake_case code"
        );
        assert!(!code.message().is_empty() && !code.message().contains('{'));
        assert!(code.remediation().ends_with('.'), "{name}");
        // A string continuation that loses its trailing backslash keeps the next line's
        // indentation inside the text.
        assert!(
            !code.message().contains("  ") && !code.remediation().contains("  "),
            "{name} has a run of spaces in its text"
        );
    }
    assert_eq!(
        IssueCode::IssuerNotConfigured.message(),
        "no authentication provider of this gateway gives principals this issuer, so it matches \
         none of them"
    );
    assert_eq!(
        IssueCode::IssuerNotConfigured.remediation(),
        "Correct the issuer, or configure its provider in AUTH_PROVIDERS and restart; a provider \
         without an issuer is named provider:<name>."
    );
    assert_eq!(
        IssueCode::AdminPermissionUnknown.message(),
        "the permission is in the admin: namespace, but no admin API route checks it and no route \
         in this policy requires it, so it grants nothing"
    );
    assert_eq!(
        IssueCode::AdminPermissionUnknown.remediation(),
        "Correct the spelling; admin permissions compare exactly, case included."
    );
}

#[test]
fn json_pointer_tokens_escape_tilde_before_slash() {
    assert_eq!(pointer_token("a/b~c"), "a~1b~0c");
    assert_eq!(pointer_token("~1"), "~01");
    assert_eq!(pointer_token("plain"), "plain");
}

#[test]
fn the_member_vocabularies_match_the_parser() {
    // Every member the gateway writes for a fully populated element is in its
    // v1 vocabulary, and nothing else is: a field added to a struct without
    // its vocabulary entry fails here rather than being refused in v1.
    let metadata = ElementMetadata {
        name: Some("n".to_owned()),
        description: Some("d".to_owned()),
        owner: Some("o".to_owned()),
        status: Some(LifecycleStatus::Active),
        tags: vec!["t".to_owned()],
    };
    let rule = Rule {
        case_insensitive: true,
        id: Some("x".to_owned()),
        metadata: Some(metadata.clone()),
        enabled: false,
        methods: vec!["GET".to_owned()],
        path: "/x".to_owned(),
        tool_name: Some("t".to_owned()),
        dispatch: Some(RuleDispatchMatcher::legacy("https://a.test".to_owned())),
        principal: full_principal(),
        action: RuleAction::Deny,
        conditions: Some(Condition::Not(Box::new(Condition::TimeWindow(
            TimeWindowCondition {
                from: None,
                until: Some("2027-01-01T00:00:00Z".to_owned()),
            },
        )))),
    };
    let mapping = IdentityMapping {
        id: "m".to_owned(),
        metadata: Some(metadata.clone()),
        issuer: "i".to_owned(),
        auth_methods: vec!["bearer_token".to_owned()],
        subjects: vec!["s".to_owned()],
        organizations: vec!["o".to_owned()],
        claimed_roles: vec!["c".to_owned()],
        grant_roles: vec!["r".to_owned()],
        scopes: vec!["s".to_owned()],
    };
    let organization = OrganizationCondition {
        issuer: "i".to_owned(),
        values: vec!["o".to_owned()],
    };
    let scope = ScopeCondition {
        issuer: "i".to_owned(),
        values: vec!["orders.write".to_owned()],
    };
    let claim = ClaimCondition {
        issuer: "i".to_owned(),
        name: "department".to_owned(),
        values: vec![json!("engineering")],
    };
    let source_network = SourceNetworkCondition {
        cidrs: vec!["10.0.0.0/8".to_owned()],
    };
    let header = HeaderCondition {
        name: "x-environment".to_owned(),
        values: vec!["prod".to_owned()],
    };
    let query = QueryCondition {
        name: "mode".to_owned(),
        values: vec!["read".to_owned()],
    };
    let tool_argument = ToolArgumentCondition {
        pointer: "/region".to_owned(),
        values: vec![json!("eu")],
    };
    let time_window = TimeWindowCondition {
        from: Some("2026-01-01T00:00:00Z".to_owned()),
        until: Some("2027-01-01T00:00:00Z".to_owned()),
    };
    let mut dispatch = RuleDispatchMatcher::legacy("https://a.test".to_owned());
    dispatch.route_id = Some("r".to_owned());
    let route = RouteRule {
        id: Some("r".to_owned()),
        metadata: Some(metadata.clone()),
        methods: vec!["GET".to_owned()],
        hosts: vec!["a.test".to_owned()],
        path_prefix: "/".to_owned(),
        permission: "p".to_owned(),
        enforcement_mode: Some(EnforcementMode::Shadow),
    };
    let rate_limit = RateLimitRule {
        id: Some("l".to_owned()),
        metadata: Some(metadata.clone()),
        principal: full_principal(),
        methods: vec!["GET".to_owned()],
        path: Some("/".to_owned()),
        requests_per_second: 1.0,
        burst: 1,
    };
    let role = RoleEntry {
        permissions: vec!["p".to_owned()],
        issuers: vec!["i".to_owned()],
        auth_methods: vec!["bearer_token".to_owned()],
        description: Some("d".to_owned()),
    };
    let tool = ToolPolicyEntry {
        enabled: true,
        allowed_roles: vec!["r".to_owned()],
        issuers: vec!["i".to_owned()],
        auth_methods: vec!["bearer_token".to_owned()],
        timeout_ms: DEFAULT_TOOL_POLICY_TIMEOUT_MS,
        max_concurrent: DEFAULT_TOOL_POLICY_MAX_CONCURRENT,
    };
    let egress = EgressPolicy {
        hosts: vec!["a.test".to_owned()],
        cidrs: vec!["10.0.0.0/8".to_owned()],
        ports: vec![443],
    };
    for (value, members) in [
        (serde_json::to_value(&metadata), &ELEMENT_METADATA_MEMBERS),
        (serde_json::to_value(&rule), &RULE_MEMBERS),
        (serde_json::to_value(&dispatch), &DISPATCH_MEMBERS),
        (serde_json::to_value(full_principal()), &PRINCIPAL_MEMBERS),
        (serde_json::to_value(&route), &ROUTE_MEMBERS),
        (serde_json::to_value(&rate_limit), &RATE_LIMIT_MEMBERS),
        (serde_json::to_value(&role), &ROLE_MEMBERS),
        (serde_json::to_value(&tool), &TOOL_MEMBERS),
        (serde_json::to_value(&egress), &EGRESS_MEMBERS),
        (serde_json::to_value(&mapping), &IDENTITY_MAPPING_MEMBERS),
        (
            serde_json::to_value(&organization),
            &ORGANIZATION_CONDITION_MEMBERS,
        ),
        (serde_json::to_value(&scope), &SCOPE_CONDITION_MEMBERS),
        (serde_json::to_value(&claim), &CLAIM_CONDITION_MEMBERS),
        (
            serde_json::to_value(&source_network),
            &SOURCE_NETWORK_CONDITION_MEMBERS,
        ),
        (serde_json::to_value(&header), &HEADER_CONDITION_MEMBERS),
        (serde_json::to_value(&query), &QUERY_CONDITION_MEMBERS),
        (
            serde_json::to_value(&tool_argument),
            &TOOL_ARGUMENT_CONDITION_MEMBERS,
        ),
        (
            serde_json::to_value(&time_window),
            &TIME_WINDOW_CONDITION_MEMBERS,
        ),
    ] {
        let value = value.expect("serialize");
        let written: BTreeSet<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let allowed: BTreeSet<&str> = members.allowed.iter().copied().collect();
        assert_eq!(written, allowed);
    }

    // Every operator a condition node may name is one the typed reading
    // writes, and no other.
    let operators: BTreeSet<String> = [
        Condition::All(Vec::new()),
        Condition::Any(Vec::new()),
        Condition::Not(Box::new(Condition::Query(query.clone()))),
        Condition::Organization(organization),
        Condition::Scope(scope),
        Condition::Claim(claim),
        Condition::SourceNetwork(source_network),
        Condition::Header(header),
        Condition::Query(query),
        Condition::ToolArgument(tool_argument),
        Condition::TimeWindow(time_window),
    ]
    .iter()
    .flat_map(|condition| {
        serde_json::to_value(condition)
            .expect("serialize")
            .as_object()
            .expect("one-member object")
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    })
    .collect();
    assert_eq!(
        operators,
        CONDITION_OPERATORS
            .iter()
            .map(|operator| (*operator).to_owned())
            .collect()
    );

    let policy = parse_v1(&json!({
        "schema_version": "1.0.0",
        "id": "p",
        "roles": { "r": {} },
        "identity_mappings": [{ "id": "m", "issuer": "i", "grant_roles": ["r"] }],
        "egress": { "hosts": ["a.test"] },
        "rate_limits": [{ "id": "l", "requests_per_second": 1, "burst": 1 }],
        "tools": { "t": {} }
    }))
    .expect("policy");
    let written: BTreeSet<String> = serde_json::to_value(&policy)
        .expect("serialize")
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let known: BTreeSet<String> = V1_TOP_LEVEL_KEYS
        .iter()
        .map(|key| (*key).to_owned())
        .collect();
    assert_eq!(written, known);
    // v1's top level is the 0.x vocabulary and the members only v1 defines.
    let mut both: BTreeSet<&str> = KNOWN_TOP_LEVEL_KEYS.iter().copied().collect();
    both.extend(V1_ONLY_TOP_LEVEL_KEYS);
    assert_eq!(
        both,
        V1_TOP_LEVEL_KEYS.iter().copied().collect::<BTreeSet<_>>()
    );
}

#[test]
fn the_published_v1_schema_matches_the_member_vocabularies() {
    let schema = published_v1_schema();
    let definitions = &schema["$defs"];
    for (definition, members, required) in [
        ("element_metadata", &ELEMENT_METADATA_MEMBERS, vec![]),
        ("rule", &RULE_MEMBERS, vec!["id", "action"]),
        ("rule_dispatch_matcher", &DISPATCH_MEMBERS, vec!["kind"]),
        ("principal_matcher", &PRINCIPAL_MEMBERS, vec![]),
        (
            "route_rule",
            &ROUTE_MEMBERS,
            vec!["id", "path_prefix", "permission"],
        ),
        (
            "rate_limit_rule",
            &RATE_LIMIT_MEMBERS,
            vec!["id", "requests_per_second", "burst"],
        ),
        ("role_entry", &ROLE_MEMBERS, vec![]),
        ("tool_policy_entry", &TOOL_MEMBERS, vec![]),
        ("egress_policy", &EGRESS_MEMBERS, vec![]),
        (
            "identity_mapping",
            &IDENTITY_MAPPING_MEMBERS,
            vec!["id", "issuer", "grant_roles"],
        ),
        (
            "organization_condition",
            &ORGANIZATION_CONDITION_MEMBERS,
            vec!["issuer", "in"],
        ),
        (
            "scope_condition",
            &SCOPE_CONDITION_MEMBERS,
            vec!["issuer", "in"],
        ),
        (
            "claim_condition",
            &CLAIM_CONDITION_MEMBERS,
            vec!["issuer", "name", "in"],
        ),
        (
            "source_network_condition",
            &SOURCE_NETWORK_CONDITION_MEMBERS,
            vec!["cidrs"],
        ),
        (
            "header_condition",
            &HEADER_CONDITION_MEMBERS,
            vec!["name", "in"],
        ),
        (
            "query_condition",
            &QUERY_CONDITION_MEMBERS,
            vec!["name", "in"],
        ),
        (
            "tool_argument_condition",
            &TOOL_ARGUMENT_CONDITION_MEMBERS,
            vec!["pointer", "in"],
        ),
        (
            "time_window_condition",
            &TIME_WINDOW_CONDITION_MEMBERS,
            vec![],
        ),
    ] {
        let schema_members: BTreeSet<&str> = definitions[definition]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{definition} has properties"))
            .keys()
            .map(String::as_str)
            .collect();
        let allowed: BTreeSet<&str> = members.allowed.iter().copied().collect();
        assert_eq!(schema_members, allowed, "{definition}");
        assert_eq!(
            definitions[definition]["additionalProperties"],
            json!(false),
            "{definition}"
        );
        let schema_required: BTreeSet<&str> = definitions[definition]["required"]
            .as_array()
            .map(|required| required.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert_eq!(
            schema_required,
            required.into_iter().collect::<BTreeSet<_>>(),
            "{definition}"
        );
    }
    let top_level: BTreeSet<&str> = schema["properties"]
        .as_object()
        .expect("top-level properties")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_level,
        V1_TOP_LEVEL_KEYS.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(schema["additionalProperties"], json!(false));
    // A condition node names exactly one operator, from the same vocabulary.
    let condition = &definitions["condition"];
    let schema_operators: BTreeSet<&str> = condition["properties"]
        .as_object()
        .expect("condition operators")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        schema_operators,
        CONDITION_OPERATORS.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(condition["additionalProperties"], json!(false));
    assert_eq!(
        (&condition["minProperties"], &condition["maxProperties"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(
        schema["properties"]["schema_version"]["const"],
        json!(POLICY_V1_SCHEMA_VERSION)
    );
    // The schema's id syntax is the gateway's.
    let id_pattern = definitions["element_id"]["pattern"]
        .as_str()
        .expect("element_id pattern");
    assert_eq!(id_pattern, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
}

#[test]
fn the_published_v1_schema_accepts_and_refuses_what_the_gateway_does() {
    let validator = v1_schema_validator();
    assert_schema_accepts(&validator, &golden_v1());
    assert_schema_accepts(&validator, &json!({ "schema_version": "1.0.0" }));

    let mut missing_id = golden_v1();
    missing_id["routes"][0]
        .as_object_mut()
        .expect("route")
        .remove("id");
    let mut bad_id = golden_v1();
    bad_id["rules"][0]["id"] = json!("bad id");
    let mut unknown_top = golden_v1();
    unknown_top["future"] = json!(true);
    let mut unknown_nested = golden_v1();
    unknown_nested["rate_limits"][0]["key"] = json!("ip");
    let mut too_fast = golden_v1();
    too_fast["rate_limits"][0]["requests_per_second"] = json!(9_007_199_254_740_992_u64);
    // A 0.x document is not a v1 document: the v1 schema refuses it, and the
    // gateway reads it under the 0.x rules instead.
    let v0 = json!({ "schema_version": "0.1.0" });
    assert!(!validator.is_valid(&v0));
    let v0_inspection = inspect(&v0);
    assert!(v0_inspection.is_valid());
    assert_eq!(v0_inspection.schema_version(), Some("0.1.0"));
    assert_eq!(v0_inspection.semantic_digest(), None);

    for (name, document) in [
        ("near-miss version", json!({ "schema_version": "1.0.1" })),
        ("route without id", missing_id),
        ("invalid id", bad_id),
        ("unknown top-level member", unknown_top),
        ("unknown element member", unknown_nested),
        ("number past the safe range", too_fast),
    ] {
        assert!(
            !validator.is_valid(&document),
            "the published schema should refuse a {name}"
        );
        assert!(
            !inspect(&document).is_valid(),
            "the gateway should refuse a {name}"
        );
    }
}

fn full_principal() -> PrincipalMatcher {
    PrincipalMatcher {
        roles: vec!["r".to_owned()],
        issuers: vec!["i".to_owned()],
        auth_methods: vec!["bearer_token".to_owned()],
        principal_ids: vec!["u".to_owned()],
    }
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("gateway crate should live directly under the repo root")
        .to_owned()
}

fn published_v1_schema() -> Value {
    let path = repo_root().join("docs/schemas/policy.v1.schema.json");
    let schema = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&schema)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

fn v1_schema_validator() -> Validator {
    jsonschema::validator_for(&published_v1_schema())
        .unwrap_or_else(|err| panic!("failed to compile the v1 schema: {err}"))
}

fn assert_schema_accepts(validator: &Validator, document: &Value) {
    if let Err(error) = validator.validate(document) {
        panic!("published v1 schema should accept {document}: {error}");
    }
}

/// `{"schema_version":"1.0.0"}` normalized: the ADR-0004 semantic frame over
/// its JCS bytes, computed outside this code.
const MINIMAL_V1_SEMANTIC_DIGEST: &str =
    "sha256:987420945ae0ff782ebfcfaea81528a8292568ce6b76d61300139a475e786ba7";

/// [`golden_v1`] normalized and canonicalized, written out by hand from the
/// field defaults and RFC 8785's member order.
const GOLDEN_V1_CANONICAL: &str = concat!(
    r#"{"default_action":"deny","enforcement_mode":"enforce","id":"golden","#,
    r#""rate_limits":[{"burst":5,"id":"reader-burst","methods":[],"#,
    r#""principal":{"auth_methods":[],"issuers":[],"principal_ids":[],"roles":["reader"]},"#,
    r#""requests_per_second":2.5}],"#,
    r#""roles":{"reader":{"issuers":["https://idp.example.test"],"permissions":["data:read"]}},"#,
    r#""routes":[{"id":"data-read","methods":["GET"],"path_prefix":"/data","permission":"data:read"}],"#,
    r#""rules":[{"action":"deny","id":"deny-admin","methods":[],"path":"/admin/**","#,
    r#""principal":{"auth_methods":[],"issuers":[],"principal_ids":[],"roles":[]}}],"#,
    r#""schema_version":"1.0.0","#,
    r#""tools":{"lookup":{"allowed_roles":["reader"],"enabled":true,"max_concurrent":8,"timeout_ms":30000}}}"#
);

/// The ADR-0004 semantic frame over [`GOLDEN_V1_CANONICAL`], computed
/// outside this code.
const GOLDEN_V1_SEMANTIC_DIGEST: &str =
    "sha256:ea0ee24587a50ccc33a6b42eed021227fd8a3237b00602665af61745d83d78c4";

/// A v1 document using every identity-mapping member and condition leaf.
fn typed_matcher_v1() -> Value {
    json!({
        "schema_version": "1.0.0",
        "roles": {
            "admin": { "permissions": ["admin:policy:write"] },
            "reader": { "permissions": ["data:read"] }
        },
        "identity_mappings": [{
            "id": "idp-admins",
            "issuer": "https://idp.example.test/",
            "auth_methods": ["bearer_token"],
            "subjects": ["alice"],
            "organizations": ["acme"],
            "claimed_roles": ["Platform-Admins"],
            "grant_roles": ["admin", "reader"]
        }],
        "rules": [
            {
                "id": "staging-reads",
                "path": "/data/**",
                "action": "allow",
                "conditions": { "all": [
                    { "organization": { "issuer": "https://idp.example.test", "in": ["acme"] } },
                    { "any": [
                        { "source_network": { "cidrs": ["10.0.0.0/8", "fd00::/8"] } },
                        { "not": { "header": { "name": "x-environment", "in": ["prod"] } } }
                    ] },
                    { "query": { "name": "mode", "in": ["read", ""] } },
                    { "time_window": { "from": "2026-01-01T00:00:00Z", "until": "2027-01-01T00:00:00Z" } }
                ] }
            },
            {
                "id": "eu-exports",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "tool_argument": { "pointer": "/region", "in": ["eu", 1, true] } }
            }
        ]
    })
}

#[test]
fn this_release_serves_every_typed_matcher() {
    let document = typed_matcher_v1();
    // Identity mappings and every condition leaf, tool_argument included,
    // are a publishable policy: valid, with a semantic digest, through every
    // loader that admits a policy -- startup and reload, replacement, and the
    // in-memory validation drafts and bundles use.
    let inspection = inspect(&document);
    assert_eq!(codes_and_pointers(&inspection), Vec::new());
    assert!(inspection.is_valid());
    assert!(inspection.semantic_digest().is_some());
    let source = serde_json::to_vec(&document).expect("serialize");
    for policy in [
        Policy::from_source(&source, None).expect("startup accepts it"),
        Policy::validate_json_value(document.clone()).expect("validation accepts it"),
    ] {
        let mappings = policy.identity_mappings.as_deref().expect("mappings");
        assert_eq!(mappings[0].id, "idp-admins");
        assert_eq!(mappings[0].issuer, "https://idp.example.test");
        assert_eq!(mappings[0].grant_roles, vec!["admin", "reader"]);
        assert!(policy.rules.iter().all(|rule| rule.conditions.is_some()));
    }
    // An empty mapping list is mapped-role mode too, and accepted the same
    // way: a policy in which no principal holds any role.
    let mut empty_mappings = document.clone();
    empty_mappings["identity_mappings"] = json!([]);
    assert!(inspect(&empty_mappings).is_valid());

    // A tool-argument leaf is accepted wherever it sits in the tree: under
    // `not`, inside `any`, beside the other leaves. Whether its pointer is
    // one the tool's input schema lets a condition read is a question for
    // the tool registry, which cross-resource validation asks before
    // publication; the document alone cannot answer it.
    for nested in [
        json!({ "not": { "tool_argument": { "pointer": "/region", "in": ["eu"] } } }),
        json!({ "any": [
            { "time_window": { "until": "2027-01-01T00:00:00Z" } },
            { "all": [{ "tool_argument": { "pointer": "/scope/kind", "in": ["eu"] } }] }
        ] }),
    ] {
        let mut candidate = document.clone();
        candidate["rules"]
            .as_array_mut()
            .expect("rules")
            .push(json!({
                "id": "nested-export",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": nested
            }));
        assert_eq!(
            codes_and_pointers(&inspect(&candidate)),
            Vec::new(),
            "{nested}"
        );
    }
}

#[test]
fn typed_matcher_structure_is_checked_with_every_problem_located() {
    let inspection = inspect(&json!({
        "schema_version": "1.0.0",
        "roles": { "reader": {} },
        "identity_mappings": [
            { "issuer": "i", "grant_roles": ["reader"], "groups": [] },
            { "id": "shared", "grant_roles": ["reader"] }
        ],
        "rules": [
            {
                "id": "shared",
                "path": "/x",
                "action": "deny",
                "conditions": { "all": [
                    { "header": { "name": "x-environment", "in": ["prod"], "case": "any" } },
                    { "regex": { "pattern": ".*" } },
                    { "any": [], "all": [] },
                    "header",
                    { "any": { "query": {} } },
                    { "query": { "in": ["read"] } }
                ] }
            },
            {
                "id": "deep",
                "path": "/y",
                "action": "deny",
                "conditions": { "not": { "not": { "not": { "not": {
                    "time_window": { "from": "2026-01-01T00:00:00Z" }
                } } } } }
            }
        ]
    }));
    assert_eq!(
        codes_and_pointers(&inspection),
        vec![
            ("unknown_member", "/identity_mappings/0/groups".to_owned()),
            ("element_id_missing", "/identity_mappings/0/id".to_owned()),
            (
                "required_member_missing",
                "/identity_mappings/1/issuer".to_owned()
            ),
            ("element_id_duplicate", "/rules/0/id".to_owned()),
            (
                "unknown_member",
                "/rules/0/conditions/all/0/header/case".to_owned()
            ),
            (
                "unknown_member",
                "/rules/0/conditions/all/1/regex".to_owned()
            ),
            (
                "condition_operator_invalid",
                "/rules/0/conditions/all/2".to_owned()
            ),
            ("invalid_type", "/rules/0/conditions/all/3".to_owned()),
            ("invalid_type", "/rules/0/conditions/all/4/any".to_owned()),
            (
                "required_member_missing",
                "/rules/0/conditions/all/5/query/name".to_owned()
            ),
            (
                "condition_too_complex",
                "/rules/1/conditions/not/not/not/not".to_owned()
            ),
        ]
    );
    let duplicate = diagnostic(&inspection, IssueCode::ElementIdDuplicate);
    assert_eq!(duplicate.element_id.as_deref(), Some("shared"));
    let operator = diagnostic(&inspection, IssueCode::ConditionOperatorInvalid);
    assert_eq!(operator.element_id.as_deref(), Some("shared"));
}

#[test]
fn typed_matcher_semantics_are_refused_at_their_pointer() {
    let mut cases = Vec::new();
    let mut unknown_role = typed_matcher_v1();
    unknown_role["identity_mappings"][0]["grant_roles"] = json!(["reader", "owner"]);
    cases.push((
        unknown_role,
        "identity_mapping_role_unknown",
        "/identity_mappings/0/grant_roles/1",
        Some("idp-admins"),
    ));
    let mut forbidden_header = typed_matcher_v1();
    forbidden_header["rules"][0]["conditions"]["all"][1]["any"][1]["not"]["header"]["name"] =
        json!("x-forwarded-for");
    cases.push((
        forbidden_header,
        "condition_name_forbidden",
        "/rules/0/conditions/all/1/any/1/not/header/name",
        Some("staging-reads"),
    ));
    let mut misplaced = typed_matcher_v1();
    misplaced["rules"][1]["conditions"] =
        json!({ "header": { "name": "x-environment", "in": ["prod"] } });
    cases.push((
        misplaced,
        "condition_not_applicable",
        "/rules/1/conditions/header",
        Some("eu-exports"),
    ));
    let mut unordered = typed_matcher_v1();
    unordered["rules"][0]["conditions"]["all"][3]["time_window"]["until"] =
        json!("2025-01-01T00:00:00Z");
    cases.push((
        unordered,
        "condition_time_invalid",
        "/rules/0/conditions/all/3/time_window/until",
        Some("staging-reads"),
    ));
    let mut host_bits = typed_matcher_v1();
    host_bits["rules"][0]["conditions"]["all"][1]["any"][0]["source_network"]["cidrs"][0] =
        json!("10.1.2.3/8");
    cases.push((
        host_bits,
        "condition_cidr_invalid",
        "/rules/0/conditions/all/1/any/0/source_network/cidrs/0",
        Some("staging-reads"),
    ));
    let mut null_value = typed_matcher_v1();
    null_value["rules"][1]["conditions"]["tool_argument"]["in"] = json!([null]);
    cases.push((
        null_value,
        "invalid_type",
        "/rules/1/conditions/tool_argument/in/0",
        Some("eu-exports"),
    ));
    for (document, code, pointer, element_id) in cases {
        let inspection = inspect(&document);
        assert_eq!(
            codes_and_pointers(&inspection),
            vec![(code, pointer.to_owned())],
            "{code}"
        );
        assert_eq!(
            inspection.diagnostics()[0].element_id.as_deref(),
            element_id,
            "{code}"
        );
        assert!(
            !inspection.diagnostics()[0]
                .message
                .contains("x-forwarded-for"),
            "a diagnostic message never quotes the document"
        );
    }
}

#[test]
fn a_v0_document_cannot_carry_identity_mappings_or_conditions() {
    for (document, pointer) in [
        (
            json!({
                "schema_version": "0.1.0",
                "roles": { "reader": {} },
                "identity_mappings": [{ "id": "m", "issuer": "i", "grant_roles": ["reader"] }]
            }),
            "/identity_mappings",
        ),
        (
            json!({
                "schema_version": "0.1.0",
                "rules": [{
                    "path": "/x",
                    "action": "allow",
                    "conditions": { "time_window": { "from": "2026-01-01T00:00:00Z" } }
                }]
            }),
            "/rules/0/conditions",
        ),
    ] {
        let inspection = inspect(&document);
        assert_eq!(
            codes_and_pointers(&inspection),
            vec![("member_requires_v1", pointer.to_owned())]
        );
        let error = Policy::validate_json_value(document).expect_err("0.x refuses it");
        assert!(
            error
                .to_string()
                .contains("requires schema_version \"1.0.0\""),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn the_published_v1_schema_describes_the_typed_matchers_the_gateway_reads() {
    let validator = v1_schema_validator();
    assert_schema_accepts(&validator, &typed_matcher_v1());
    let mapping_without_id = json!({
        "issuer": "https://idp.example.test",
        "grant_roles": ["reader"]
    });
    for (name, pointer, replacement) in [
        (
            "two operators in one node",
            "/rules/0/conditions",
            json!({ "all": [], "any": [] }),
        ),
        (
            "an unknown operator",
            "/rules/0/conditions",
            json!({ "regex": { "pattern": ".*" } }),
        ),
        ("an empty all", "/rules/0/conditions", json!({ "all": [] })),
        (
            "an uppercase header name",
            "/rules/0/conditions",
            json!({ "header": { "name": "X-Environment", "in": ["prod"] } }),
        ),
        (
            "an offset time",
            "/rules/0/conditions",
            json!({ "time_window": { "from": "2026-01-01T00:00:00+00:00" } }),
        ),
        (
            "an empty time window",
            "/rules/0/conditions",
            json!({ "time_window": {} }),
        ),
        (
            "a relative pointer",
            "/rules/1/conditions",
            json!({ "tool_argument": { "pointer": "region", "in": ["eu"] } }),
        ),
        (
            "a mapping without grants",
            "/identity_mappings/0/grant_roles",
            json!([]),
        ),
        (
            "a mapping without an id",
            "/identity_mappings/0",
            mapping_without_id,
        ),
    ] {
        let mut document = typed_matcher_v1();
        *document.pointer_mut(pointer).expect("fixture pointer") = replacement;
        assert!(
            !validator.is_valid(&document),
            "the published schema should refuse {name}"
        );
        let inspection = inspect(&document);
        assert!(
            !inspection.is_valid() && !inspection.diagnostics().is_empty(),
            "the gateway should refuse {name} for itself: {:?}",
            inspection.diagnostics()
        );
    }
}

/// Every kind of identified element with full metadata.
fn document_with_metadata() -> Value {
    let metadata = json!({
        "name": "Block exports",
        "description": "Keeps bulk exports inside the reporting team.",
        "owner": "platform-security",
        "status": "deprecated",
        "tags": ["soc2:cc6.1", "ticket/OPS-12"]
    });
    json!({
        "schema_version": "1.0.0",
        "roles": { "r": {} },
        "identity_mappings": [
            { "id": "m", "metadata": metadata, "issuer": "i", "grant_roles": ["r"] }
        ],
        "routes": [
            { "id": "route", "metadata": metadata, "path_prefix": "/", "permission": "p" }
        ],
        "rules": [
            { "id": "rule", "metadata": metadata, "path": "/exports", "action": "deny" }
        ],
        "rate_limits": [
            { "id": "limit", "metadata": metadata, "requests_per_second": 1, "burst": 1 }
        ]
    })
}

const METADATA_SECTIONS: [&str; 4] = ["identity_mappings", "routes", "rules", "rate_limits"];

#[test]
fn a_v1_deny_rule_may_be_case_insensitive_and_nothing_else_may() {
    let with_rule = |rule: serde_json::Value| {
        parse_v1(&json!({
            "schema_version": "1.0.0",
            "roles": { "r": {} },
            "rules": [rule]
        }))
    };

    let policy = with_rule(json!({
        "id": "rule", "path": "/exports", "case_insensitive": true, "action": "deny"
    }))
    .expect("a case-insensitive deny rule is valid in policy v1");
    assert!(policy.uses_case_insensitive_rules());
    assert_eq!(
        serde_json::to_value(&policy).expect("serialize")["rules"][0]["case_insensitive"],
        true
    );

    assert!(with_rule(json!({
        "id": "rule", "path": "/exports", "case_insensitive": true, "action": "allow"
    }))
    .is_err());
}

#[test]
fn element_metadata_round_trips_on_every_identified_element() {
    let document = document_with_metadata();
    let policy = parse_v1(&document).expect("policy");
    assert!(policy.uses_element_metadata());
    let written = serde_json::to_value(&policy).expect("serialize");
    for section in METADATA_SECTIONS {
        assert_eq!(
            written[section][0]["metadata"], document[section][0]["metadata"],
            "{section}"
        );
        // Any one of them is enough to make the document need the capability.
        let mut one = document_with_metadata();
        for other in METADATA_SECTIONS.iter().filter(|other| **other != section) {
            one[*other] = json!([]);
        }
        assert!(parse_v1(&one).expect("policy").uses_element_metadata());
    }

    let mut plain = document;
    for section in METADATA_SECTIONS {
        plain[section][0]
            .as_object_mut()
            .expect("element")
            .remove("metadata");
    }
    let plain = parse_v1(&plain).expect("policy");
    assert!(!plain.uses_element_metadata());
    assert!(!serde_json::to_string(&plain)
        .expect("serialize")
        .contains("metadata"));
}

#[test]
fn invalid_element_metadata_is_located_and_the_schema_agrees() {
    let schema = v1_schema_validator();
    assert!(schema.is_valid(&document_with_metadata()));
    let too_many: Vec<String> = (0..17).map(|index| format!("t{index}")).collect();
    for (member, value, pointer) in [
        ("name", json!(" "), "name"),
        ("name", json!("x".repeat(129)), "name"),
        ("name", json!("a\u{1b}[31m"), "name"),
        ("description", json!("x".repeat(513)), "description"),
        ("owner", json!(""), "owner"),
        ("owner", json!("x".repeat(129)), "owner"),
        ("tags", json!(too_many), "tags"),
        ("tags", json!(["ok", "has space"]), "tags/1"),
        ("tags", json!([":leading"]), "tags/0"),
        ("tags", json!(["x".repeat(65)]), "tags/0"),
        ("tags", json!(["a", "b", "a"]), "tags/2"),
    ] {
        for section in METADATA_SECTIONS {
            let mut document = document_with_metadata();
            document[section][0]["metadata"][member] = value.clone();
            assert_eq!(
                codes_and_pointers(&inspect(&document)),
                vec![(
                    "element_metadata_invalid",
                    format!("/{section}/0/metadata/{pointer}")
                )],
                "{section} {member}"
            );
            assert!(!schema.is_valid(&document), "{section} {member} {value}");
        }
    }
    // A bound counts bytes, which JSON Schema cannot.
    let mut bytes = document_with_metadata();
    bytes["rules"][0]["metadata"]["name"] = json!("\u{e9}".repeat(65));
    assert!(parse_v1(&bytes).is_err());
    bytes["rules"][0]["metadata"]["name"] = json!("\u{e9}".repeat(64));
    assert!(parse_v1(&bytes).is_ok());

    for (member, value) in [
        ("status", json!("retired")),
        ("priority", json!(1)),
        ("tags", json!("one")),
    ] {
        let mut document = document_with_metadata();
        document["rules"][0]["metadata"][member] = value;
        assert!(parse_v1(&document).is_err(), "{member}");
        assert!(!schema.is_valid(&document), "{member}");
    }
}

#[test]
fn a_0x_document_cannot_carry_element_metadata() {
    for (section, element) in [
        ("routes", json!({ "path_prefix": "/", "permission": "p" })),
        ("rules", json!({ "path": "/x", "action": "deny" })),
        (
            "rate_limits",
            json!({ "requests_per_second": 1, "burst": 1 }),
        ),
    ] {
        let mut document = json!({ "schema_version": "0.1.0" });
        document[section] = json!([element]);
        assert!(Policy::validate_json_value(document.clone()).is_ok());
        document[section][0]["metadata"] = json!({ "name": "n" });
        assert_eq!(
            codes_and_pointers(&inspect(&document)),
            vec![("member_requires_v1", format!("/{section}/0/metadata"))]
        );
    }
}
