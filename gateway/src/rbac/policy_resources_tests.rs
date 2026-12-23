use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

use serde_json::{json, Value};

use super::*;
use crate::{
    auth::{AuthMethod, Principal},
    config::{AuthProviderConfig, AuthProviderType},
    policy_eval::egress::{CompiledEgressPolicy, EgressControls},
    rbac::policy_document::{DiagnosticBlocks, DiagnosticSeverity},
};

const POLICY_ROUTE: &str = "/v1/admin/policy";

fn policy(document: Value) -> Policy {
    Policy::validate_json_value(document).expect("fixture policy should validate")
}

/// A live policy its `admin` role can replace: write permission, and a
/// route that admits the publisher's `PUT` under a default deny.
fn administered(extra: Value) -> Value {
    let mut document = json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "reader": { "permissions": ["admin:policy:read"] }
        },
        "routes": [
            { "methods": ["PUT"], "path_prefix": POLICY_ROUTE, "permission": "admin:policy:write" }
        ]
    });
    if let (Some(document), Some(extra)) = (document.as_object_mut(), extra.as_object()) {
        for (name, value) in extra {
            document.insert(name.clone(), value.clone());
        }
    }
    document
}

fn principal(roles: &[&str]) -> Principal {
    Principal {
        user_id: "synthetic-publisher".to_owned(),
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

fn egress(hosts: &[&str], ports: &[u16]) -> Arc<CompiledEgressPolicy> {
    Arc::new(CompiledEgressPolicy::new(EgressControls {
        allowed_hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        allowed_host_globs: Vec::new(),
        allowed_ports: ports.iter().copied().collect::<HashSet<u16>>(),
        deny_private_ips: true,
        nat64_prefixes: Vec::new(),
        private_ip_allow_cidrs: Vec::new(),
    }))
}

/// Every resource read, nothing refused by egress, no tool registered.
fn complete_view() -> PolicyResourceView {
    PolicyResourceView {
        configuration: Some(format!("sha256:{}", "c".repeat(64))),
        egress: Some(egress(&["api.example.test"], &[])),
        tools: Some(ToolInventory {
            names: BTreeSet::new(),
            definitions: BTreeMap::new(),
            digest: format!("sha256:{}", "t".repeat(64)),
        }),
        connections: Some(ConnectionInventory {
            etag: "\"connections:sha256:0\"".to_owned(),
            endpoints: vec!["https://api.example.test/v1".to_owned()],
        }),
        admin: Some(AdminSurface {
            policy_route: POLICY_ROUTE.to_owned(),
            policy_route_exempt: false,
        }),
        security_revision: None,
        verified_claims: ClaimAllowlists::default(),
        // The issuers this file's fixtures name, as configured providers
        // would stamp them.
        principal_issuers: Some(PrincipalIssuers::from_issuers([
            ISSUER,
            "https://other.example.test",
            "https://third.example.test",
        ])),
    }
}

fn validate(candidate: &Policy, live: &Policy, view: &PolicyResourceView) -> ResourceValidation {
    validate_resources(candidate, live, view, None)
}

fn validate_as(
    candidate: &Policy,
    live: &Policy,
    view: &PolicyResourceView,
    publisher: &Principal,
    host: Option<&str>,
) -> ResourceValidation {
    validate_resources(
        candidate,
        live,
        view,
        Some(&Publisher {
            principal: publisher,
            request_host: host.map(str::to_owned),
        }),
    )
}

fn codes(validation: &ResourceValidation) -> Vec<(&'static str, String)> {
    validation
        .findings()
        .iter()
        .map(|finding| (finding.diagnostic.code, finding.diagnostic.pointer.clone()))
        .collect()
}

fn finding(validation: &ResourceValidation, code: IssueCode) -> &ResourceFinding {
    validation
        .findings()
        .iter()
        .find(|finding| finding.diagnostic.code == code.as_str())
        .unwrap_or_else(|| panic!("expected {code} in {:?}", codes(validation)))
}

fn has(validation: &ResourceValidation, code: IssueCode) -> bool {
    validation
        .findings()
        .iter()
        .any(|finding| finding.diagnostic.code == code.as_str())
}

const PUBLICATION_ONLY: DiagnosticBlocks = DiagnosticBlocks {
    simulation: false,
    tests: false,
    publication: true,
    evidence: false,
};

const BLOCKS_NOTHING: DiagnosticBlocks = DiagnosticBlocks {
    simulation: false,
    tests: false,
    publication: false,
    evidence: false,
};

#[test]
fn a_policy_that_grants_no_role_policy_write_cannot_be_published() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "roles": { "admin": { "permissions": ["admin:policy:read"] } }
    })));

    let validation = validate(&candidate, &live, &complete_view());

    let refusal = finding(&validation, IssueCode::PolicyWriteUnreachable);
    assert_eq!(refusal.diagnostic.pointer, "/roles");
    assert_eq!(refusal.diagnostic.severity, DiagnosticSeverity::Error);
    assert_eq!(refusal.diagnostic.blocks, PUBLICATION_ONLY);
    assert!(refusal
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains("admin:policy:write")));
    assert!(validation.blocks_publication());
    assert_eq!(
        validation.blocking_codes(),
        vec!["policy_write_unreachable"]
    );

    for grant in [json!(["admin:policy:write"]), json!(["*"])] {
        let candidate = policy(administered(json!({
            "roles": { "operator": { "permissions": grant } }
        })));
        let validation = validate(&candidate, &live, &complete_view());
        assert!(!has(&validation, IssueCode::PolicyWriteUnreachable));
    }

    // A live policy that already grants it to nobody is managed another way,
    // and a successor is not refused for staying that way.
    let unmanaged = policy(administered(json!({
        "roles": { "reader": { "permissions": ["admin:policy:read"] } }
    })));
    let validation = validate(&unmanaged, &unmanaged, &complete_view());
    assert!(!has(&validation, IssueCode::PolicyWriteUnreachable));
    assert!(!validation.blocks_publication());
}

#[test]
fn a_publisher_who_would_lose_policy_write_is_told_what_refuses_it() {
    let live = policy(administered(json!({})));
    let publisher = principal(&["admin"]);
    let view = complete_view();
    let lost = |candidate: Value| {
        let validation = validate_as(&policy(candidate), &live, &view, &publisher, None);
        assert!(validation.blocks_publication(), "{:?}", codes(&validation));
        let finding = finding(&validation, IssueCode::PublisherPolicyWriteLost).clone();
        assert_eq!(finding.diagnostic.blocks, PUBLICATION_ONLY);
        finding
    };

    // Its role no longer grants the permission; another role still does, so
    // this is the publisher's lockout, not everyone's.
    let finding = lost(administered(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:read"] },
            "operator": { "permissions": ["admin:policy:write"] }
        }
    })));
    assert_eq!(finding.diagnostic.pointer, "/roles");

    // A direct rule refuses its PUT, and is named by its stable id.
    let finding = lost(administered(json!({
        "rules": [{ "id": "lock-admin", "path": "/v1/admin/**", "action": "deny" }]
    })));
    assert_eq!(finding.diagnostic.pointer, "/rules/0");
    assert_eq!(finding.diagnostic.element_id.as_deref(), Some("lock-admin"));
    assert!(finding
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains("rules[0]")));

    // The route that admitted it now requires a permission it lacks.
    let finding = lost(administered(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] }
        },
        "routes": [
            { "methods": ["PUT"], "path_prefix": POLICY_ROUTE, "permission": "admin:root" }
        ]
    })));
    assert_eq!(finding.diagnostic.pointer, "/routes/0");

    // No route admits it any more, and the default denies.
    let finding = lost(administered(json!({ "routes": [] })));
    assert_eq!(finding.diagnostic.pointer, "/default_action");
}

#[test]
fn another_administrator_may_withdraw_every_grant_a_principal_holds() {
    // What the remediation recommends: the change is made by a principal
    // who keeps its own grant. The HA suite withdraws permissions this way.
    let roles = |admin: Value| {
        json!({
            "roles": {
                "admin": { "permissions": admin },
                "operator": { "permissions": ["admin:policy:write"] }
            }
        })
    };
    let live = policy(administered(roles(json!(["*"]))));
    let candidate = policy(administered(roles(json!([]))));
    let view = complete_view();

    let validation = validate_as(&candidate, &live, &view, &principal(&["operator"]), None);
    assert!(!validation.blocks_publication(), "{:?}", codes(&validation));

    // The same change made by the principal it strips locks that principal
    // out, and is refused.
    let validation = validate_as(&candidate, &live, &view, &principal(&["admin"]), None);
    assert_eq!(
        validation.blocking_codes(),
        vec!["publisher_policy_write_lost"]
    );
}

const ISSUER: &str = "https://idp.example.test";

/// [`administered`] as a policy v1 document, so a candidate can carry
/// identity mappings.
fn administered_v1(extra: Value) -> Value {
    let mut document = json!({
        "schema_version": "1.0.0",
        "default_action": "deny",
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "reader": { "permissions": ["admin:policy:read"] }
        },
        "routes": [{
            "id": "policy-put",
            "methods": ["PUT"],
            "path_prefix": POLICY_ROUTE,
            "permission": "admin:policy:write"
        }]
    });
    if let (Some(document), Some(extra)) = (document.as_object_mut(), extra.as_object()) {
        for (name, value) in extra {
            document.insert(name.clone(), value.clone());
        }
    }
    document
}

fn mapping(id: &str, extra: Value) -> Value {
    let mut mapping = json!({ "id": id, "issuer": ISSUER });
    if let (Some(mapping), Some(extra)) = (mapping.as_object_mut(), extra.as_object()) {
        for (name, value) in extra {
            mapping.insert(name.clone(), value.clone());
        }
    }
    mapping
}

#[test]
fn mapped_role_mode_that_maps_no_writer_cannot_be_published() {
    let live = policy(administered(json!({})));
    let unreachable = |candidate: Value| {
        let validation = validate(&policy(candidate), &live, &complete_view());
        has(&validation, IssueCode::PolicyWriteUnreachable).then(|| {
            let refusal = finding(&validation, IssueCode::PolicyWriteUnreachable).clone();
            assert_eq!(refusal.diagnostic.pointer, "/identity_mappings");
            assert_eq!(refusal.diagnostic.blocks, PUBLICATION_ONLY);
            refusal
        })
    };

    // The roles still grant the permission, but in mapped-role mode a role
    // is held only as a mapping grants it.
    let refusal = unreachable(administered_v1(json!({ "identity_mappings": [] })))
        .expect("no mapping grants a writer");
    assert!(refusal
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains("service token")));
    assert!(unreachable(administered_v1(json!({
        "identity_mappings": [mapping("readers", json!({ "grant_roles": ["reader"] }))]
    })))
    .is_some());
    assert!(unreachable(administered_v1(json!({
        "identity_mappings": [mapping("admins", json!({ "grant_roles": ["admin"] }))]
    })))
    .is_none());

    // A mapping can grant a writer only to a principal the role admits: one
    // of the role's issuers and one of its authentication methods.
    let scoped = |role: Value, mapping_extra: Value| {
        administered_v1(json!({
            "roles": { "admin": role, "reader": { "permissions": ["admin:policy:read"] } },
            "identity_mappings": [mapping("admins", mapping_extra)]
        }))
    };
    let writer = json!(["admin:policy:write"]);
    for (role, mapped, reachable) in [
        (
            json!({ "permissions": writer, "issuers": ["https://other.example.test"] }),
            json!({ "grant_roles": ["admin"] }),
            false,
        ),
        (
            json!({ "permissions": writer, "issuers": [ISSUER] }),
            json!({ "grant_roles": ["admin"] }),
            true,
        ),
        (
            json!({ "permissions": writer, "auth_methods": ["session_cookie"] }),
            json!({ "grant_roles": ["admin"], "auth_methods": ["bearer_token"] }),
            false,
        ),
        (
            json!({ "permissions": writer, "auth_methods": ["session_cookie"] }),
            json!({ "grant_roles": ["admin"] }),
            true,
        ),
        // A service token carries no issuer, so no mapping applies to one.
        (
            json!({ "permissions": writer }),
            json!({ "grant_roles": ["admin"], "auth_methods": ["service_token"] }),
            false,
        ),
    ] {
        assert_eq!(
            unreachable(scoped(role.clone(), mapped.clone())).is_none(),
            reachable,
            "role {role}, mapping {mapped}"
        );
    }
}

#[test]
fn mapped_role_mode_strips_a_service_token_writer() {
    // Only service tokens can write the live policy: its one writer role
    // admits them alone.
    let roles = json!({
        "service-admin": { "permissions": ["*"], "auth_methods": ["service_token"] },
        "reader": { "permissions": ["admin:policy:read"] }
    });
    let live = policy(administered(json!({ "roles": roles.clone() })));
    let candidate = policy(administered_v1(json!({
        "roles": roles,
        "identity_mappings": [mapping("service-admins", json!({ "grant_roles": ["service-admin"] }))]
    })));
    let validation = validate(&candidate, &live, &complete_view());
    assert_eq!(
        validation.blocking_codes(),
        vec!["policy_write_unreachable"],
        "{:?}",
        codes(&validation)
    );

    // A service-token publisher loses the permission it holds today, even
    // where the candidate maps a writer for somebody else.
    let token = Principal {
        user_id: "service-token:synthetic".to_owned(),
        issuer: None,
        roles: vec!["admin".to_owned()],
        auth_method: AuthMethod::ServiceToken,
        email: None,
        org_id: None,
        session_id: "synthetic".to_owned(),
        scopes: None,
        verified_claims: Vec::new(),
    };
    let live = policy(administered(json!({})));
    let candidate = policy(administered_v1(json!({
        "identity_mappings": [mapping("admins", json!({ "grant_roles": ["admin"] }))]
    })));
    let validation = validate_as(&candidate, &live, &complete_view(), &token, None);
    let lost = finding(&validation, IssueCode::PublisherPolicyWriteLost);
    assert_eq!(lost.diagnostic.pointer, "/identity_mappings");
    assert!(!has(&validation, IssueCode::PolicyWriteUnreachable));
}

#[test]
fn a_publisher_is_judged_by_the_roles_the_candidates_mappings_grant_it() {
    let live = policy(administered(json!({})));
    let view = complete_view();
    let publisher = |organization: Option<&str>| {
        let mut publisher = principal(&["admin"]);
        publisher.org_id = organization.map(str::to_owned);
        publisher
    };

    // Its claimed `admin` is only an attribute now; the mapping that grants
    // the internal `admin` asks for another claim.
    let candidate = policy(administered_v1(json!({
        "identity_mappings": [mapping("platform-admins", json!({
            "claimed_roles": ["Platform-Admins"],
            "grant_roles": ["admin"]
        }))]
    })));
    let validation = validate_as(&candidate, &live, &view, &publisher(Some("acme")), None);
    assert_eq!(
        codes(&validation),
        vec![(
            "publisher_policy_write_lost",
            "/identity_mappings".to_owned()
        )]
    );

    // An organization mapping is answered from the organization the
    // publisher's own issuer verified, in both the permission check and the
    // HTTP lane: never indeterminate, never guessed.
    let candidate = policy(administered_v1(json!({
        "identity_mappings": [mapping("acme-admins", json!({
            "organizations": ["acme"],
            "grant_roles": ["admin"]
        }))]
    })));
    for (organization, keeps) in [(Some("acme"), true), (Some("globex"), false), (None, false)] {
        let validation = validate_as(&candidate, &live, &view, &publisher(organization), None);
        assert_eq!(
            !has(&validation, IssueCode::PublisherPolicyWriteLost),
            keeps,
            "{organization:?}: {:?}",
            codes(&validation)
        );
    }

    // The HTTP lane judges the publisher's own PUT by the mapped roles too: a
    // rule that refuses principals holding the internal role `admin` refuses
    // nobody the mapping grants only `writer`, whatever it claims.
    let candidate = policy(administered_v1(json!({
        "roles": {
            "writer": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "admin": { "permissions": ["admin:policy:read"] }
        },
        "identity_mappings": [mapping("acme-writers", json!({
            "organizations": ["acme"],
            "grant_roles": ["writer"]
        }))],
        "rules": [{
            "id": "no-admin-writes",
            "path": "/v1/admin/**",
            "principal": { "roles": ["admin"] },
            "action": "deny"
        }]
    })));
    let validation = validate_as(&candidate, &live, &view, &publisher(Some("acme")), None);
    assert!(!validation.blocks_publication(), "{:?}", codes(&validation));
    // The same rule over the internal role the mapping does grant refuses it.
    let candidate = policy(administered_v1(json!({
        "roles": {
            "writer": { "permissions": ["admin:policy:read", "admin:policy:write"] }
        },
        "identity_mappings": [mapping("acme-writers", json!({
            "organizations": ["acme"],
            "grant_roles": ["writer"]
        }))],
        "rules": [{
            "id": "no-writer-writes",
            "path": "/v1/admin/**",
            "principal": { "roles": ["writer"] },
            "action": "deny"
        }]
    })));
    let validation = validate_as(&candidate, &live, &view, &publisher(Some("acme")), None);
    let lost = finding(&validation, IssueCode::PublisherPolicyWriteLost);
    assert_eq!(lost.diagnostic.pointer, "/rules/0");
    assert_eq!(
        lost.diagnostic.element_id.as_deref(),
        Some("no-writer-writes")
    );
}

#[test]
fn the_publisher_check_asks_the_http_lane_only_where_rbac_applies() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({ "routes": [] })));
    let publisher = principal(&["admin"]);

    let mut exempt = complete_view();
    if let Some(admin) = exempt.admin.as_mut() {
        admin.policy_route_exempt = true;
    }
    let validation = validate_as(&candidate, &live, &exempt, &publisher, None);
    assert!(!has(&validation, IssueCode::PublisherPolicyWriteLost));

    // Shadow enforcement observes the default deny and forwards the request.
    let shadow = policy(administered(
        json!({ "routes": [], "enforcement_mode": "shadow" }),
    ));
    let validation = validate_as(&shadow, &live, &complete_view(), &publisher, None);
    assert!(!has(&validation, IssueCode::PublisherPolicyWriteLost));
    assert!(has(&validation, IssueCode::EnforcementModeShadow));

    // Without the admin surface only the permission can be judged, and the
    // snapshot says so.
    let mut unknown = complete_view();
    unknown.admin = None;
    let validation = validate_as(&candidate, &live, &unknown, &publisher, None);
    assert!(!has(&validation, IssueCode::PublisherPolicyWriteLost));
    assert!(has(&validation, IssueCode::ResourceUnavailable));
    assert!(!validation.snapshot().is_complete());
}

#[test]
fn only_a_publisher_who_can_replace_the_live_policy_has_anything_to_lose() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({ "routes": [] })));

    let validation = validate_as(
        &candidate,
        &live,
        &complete_view(),
        &principal(&["reader"]),
        None,
    );
    assert!(!has(&validation, IssueCode::PublisherPolicyWriteLost));
    assert!(!validation.blocks_publication());
}

#[test]
fn the_publisher_check_judges_the_host_the_publisher_used() {
    let host_bound = |host: &str| {
        policy(json!({
            "schema_version": "0.1.0",
            "default_action": "deny",
            "roles": { "admin": { "permissions": ["admin:policy:write"] } },
            "routes": [{
                "methods": ["PUT"],
                "hosts": [host],
                "path_prefix": POLICY_ROUTE,
                "permission": "admin:policy:write"
            }]
        }))
    };
    let live = host_bound("admin.example.test");
    let publisher = principal(&["admin"]);
    let view = complete_view();

    let same = validate_as(&live, &live, &view, &publisher, Some("admin.example.test"));
    assert!(!same.blocks_publication(), "{:?}", codes(&same));

    let moved = host_bound("ops.example.test");
    let validation = validate_as(&moved, &live, &view, &publisher, Some("admin.example.test"));
    assert_eq!(
        finding(&validation, IssueCode::PublisherPolicyWriteLost)
            .diagnostic
            .pointer,
        "/default_action"
    );

    // A publisher who reached the gateway by another host could not replace
    // the live policy either, so the move takes nothing from it.
    let elsewhere = validate_as(&moved, &live, &view, &publisher, Some("ops.example.test"));
    assert!(!has(&elsewhere, IssueCode::PublisherPolicyWriteLost));
}

#[test]
fn an_egress_change_is_refused_for_publication_only() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "egress": { "hosts": ["*.example.test"] }
    })));

    let validation = validate(&candidate, &live, &complete_view());

    let refusal = finding(&validation, IssueCode::EgressChangeRequiresRestart);
    assert_eq!(refusal.diagnostic.pointer, "/egress");
    assert_eq!(refusal.diagnostic.blocks, PUBLICATION_ONLY);
    assert!(!has(
        &validate(&live, &live, &complete_view()),
        IssueCode::EgressChangeRequiresRestart
    ));
}

#[test]
fn references_to_undefined_roles_are_located_in_every_section() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "tools": { "search": { "allowed_roles": ["admin", "analyst"] } },
        "rules": [{
            "id": "r1",
            "tool_name": "search",
            "principal": { "roles": ["auditor"] },
            "action": "allow"
        }],
        "rate_limits": [{
            "principal": { "roles": ["batch"] },
            "requests_per_second": 1.0,
            "burst": 1
        }]
    })));

    let validation = validate(&candidate, &live, &complete_view());
    let undefined: Vec<(String, Option<String>)> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "role_not_defined")
        .map(|finding| {
            assert_eq!(finding.diagnostic.severity, DiagnosticSeverity::Warning);
            assert_eq!(finding.diagnostic.blocks, BLOCKS_NOTHING);
            assert!(finding.detail.is_none());
            (
                finding.diagnostic.pointer.clone(),
                finding.diagnostic.element_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        undefined,
        vec![
            ("/tools/search/allowed_roles/1".to_owned(), None),
            (
                "/rules/0/principal/roles/0".to_owned(),
                Some("r1".to_owned())
            ),
            ("/rate_limits/0/principal/roles/0".to_owned(), None),
        ]
    );
    assert!(!validation.blocks_publication());
}

#[test]
fn a_route_whose_permission_no_role_grants_is_reported() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "routes": [
            { "methods": ["PUT"], "path_prefix": POLICY_ROUTE, "permission": "admin:policy:write" },
            { "path_prefix": "/reports", "permission": "reports:raed" }
        ]
    })));

    let validation = validate(&candidate, &live, &complete_view());
    assert_eq!(
        finding(&validation, IssueCode::RoutePermissionUngranted)
            .diagnostic
            .pointer,
        "/routes/1/permission"
    );

    // A wildcard grant grants it.
    let granted = policy(administered(json!({
        "roles": { "admin": { "permissions": ["*"] } },
        "routes": [{ "path_prefix": "/reports", "permission": "reports:raed" }]
    })));
    assert!(!has(
        &validate(&granted, &live, &complete_view()),
        IssueCode::RoutePermissionUngranted
    ));
}

#[test]
fn a_tool_rule_the_tool_lane_never_reaches_is_reported() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "tools": {
            "enabled": {},
            "disabled": { "enabled": false }
        },
        "rules": [
            { "id": "t0", "tool_name": "enabled", "action": "deny" },
            { "id": "t1", "tool_name": "disabled", "action": "allow" },
            { "id": "t2", "tool_name": "absent", "action": "shadow" },
            { "id": "t3", "tool_name": "absent", "action": "allow", "enabled": false }
        ]
    })));

    let validation = validate(&candidate, &live, &complete_view());
    let never: Vec<(String, Option<String>)> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "tool_rule_never_decides")
        .map(|finding| {
            (
                finding.diagnostic.pointer.clone(),
                finding.diagnostic.element_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        never,
        vec![
            ("/rules/1/tool_name".to_owned(), Some("t1".to_owned())),
            ("/rules/2/tool_name".to_owned(), Some("t2".to_owned())),
        ]
    );
}

#[test]
fn tool_names_the_registry_does_not_hold_are_reported_only_when_it_was_read() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "tools": { "search": {}, "a/b~c": {} },
        "rules": [{ "tool_name": "fetch", "action": "deny" }]
    })));
    let mut view = complete_view();
    view.tools = Some(ToolInventory {
        names: ["search".to_owned()].into_iter().collect(),
        definitions: BTreeMap::new(),
        digest: format!("sha256:{}", "1".repeat(64)),
    });

    let validation = validate(&candidate, &live, &view);
    let unregistered: Vec<String> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "tool_not_registered")
        .map(|finding| finding.diagnostic.pointer.clone())
        .collect();
    assert_eq!(unregistered, vec!["/tools/a~1b~0c", "/rules/0/tool_name"]);
    assert!(validation.snapshot().is_complete());

    // An unread registry is not an empty one: nothing is reported against
    // it, and the snapshot says it was not read.
    view.tools = None;
    let validation = validate(&candidate, &live, &view);
    assert!(!has(&validation, IssueCode::ToolNotRegistered));
    let unavailable = finding(&validation, IssueCode::ResourceUnavailable);
    assert_eq!(unavailable.diagnostic.pointer, "");
    assert_eq!(
        unavailable.diagnostic.blocks,
        DiagnosticBlocks {
            simulation: false,
            tests: false,
            publication: false,
            evidence: true
        }
    );
    let snapshot = serde_json::to_value(validation.snapshot()).expect("serialize");
    assert_eq!(snapshot["complete"], json!(false));
    assert_eq!(snapshot["unavailable"], json!(["tools"]));
    assert_eq!(snapshot["components"]["tools"], Value::Null);
}

#[test]
fn connection_endpoints_the_egress_lane_refuses_are_reported_without_naming_them() {
    let live = policy(administered(json!({})));
    let check = |endpoints: &[&str], hosts: &[&str], ports: &[u16]| {
        let mut view = complete_view();
        view.egress = Some(egress(hosts, ports));
        view.connections = Some(ConnectionInventory {
            etag: "\"connections:sha256:0\"".to_owned(),
            endpoints: endpoints.iter().map(|url| (*url).to_owned()).collect(),
        });
        validate(&live, &live, &view)
    };

    let admitted = check(
        &["https://api.example.test/v1", "not a url"],
        &["api.example.test"],
        &[],
    );
    assert!(!has(&admitted, IssueCode::ConnectionEndpointEgressDenied));

    let refused = check(
        &[
            "https://api.example.test/v1",
            "https://other.example.test",
            "https://third.example.test",
        ],
        &["api.example.test"],
        &[],
    );
    let warnings: Vec<&ResourceFinding> = refused
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "connection_endpoint_egress_denied")
        .collect();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].diagnostic.pointer, "/egress");
    assert_eq!(warnings[0].diagnostic.blocks, BLOCKS_NOTHING);
    let serialized = serde_json::to_string(&warnings[0].diagnostic).expect("serialize");
    assert!(!serialized.contains("example.test"));

    let wrong_port = check(
        &["http://api.example.test:8080"],
        &["api.example.test"],
        &[443],
    );
    assert!(has(&wrong_port, IssueCode::ConnectionEndpointEgressDenied));
}

#[test]
fn names_that_differ_only_in_case_are_reported() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:write"] },
            "Admin": { "permissions": [] }
        },
        "tools": { "Search": {}, "search": {} }
    })));

    let validation = validate(&candidate, &live, &complete_view());
    let collisions: Vec<String> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "name_case_collision")
        .map(|finding| finding.diagnostic.pointer.clone())
        .collect();
    assert_eq!(collisions, vec!["/roles/admin", "/tools/search"]);
}

#[test]
fn risks_are_reported_and_block_nothing() {
    let live = policy(administered(json!({})));
    let candidate = policy(administered(json!({
        "default_action": "allow",
        "enforcement_mode": "shadow",
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "*"] },
            "reader": { "permissions": ["admin:policy:read"] }
        }
    })));

    let validation = validate(&candidate, &live, &complete_view());
    let risks: Vec<(&'static str, String)> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.severity == DiagnosticSeverity::Risk)
        .map(|finding| {
            assert_eq!(finding.diagnostic.blocks, BLOCKS_NOTHING);
            assert!(finding.detail.is_none());
            (finding.diagnostic.code, finding.diagnostic.pointer.clone())
        })
        .collect();
    assert_eq!(
        risks,
        vec![
            ("default_action_allow", "/default_action".to_owned()),
            ("enforcement_mode_shadow", "/enforcement_mode".to_owned()),
            (
                "wildcard_permission",
                "/roles/admin/permissions/1".to_owned()
            ),
        ]
    );
    assert_eq!(
        validation.risk_codes(),
        vec![
            "default_action_allow",
            "enforcement_mode_shadow",
            "wildcard_permission"
        ]
    );
    assert!(!validation.blocks_publication());
    assert_eq!(
        serde_json::to_value(&finding(&validation, IssueCode::WildcardPermission).diagnostic)
            .expect("serialize")["severity"],
        json!("risk")
    );
}

#[test]
fn a_sound_publication_finds_nothing_and_binds_a_complete_snapshot() {
    let live = policy(administered(json!({})));

    let validation = validate_as(&live, &live, &complete_view(), &principal(&["admin"]), None);

    assert!(validation.findings().is_empty(), "{:?}", codes(&validation));
    assert!(validation.snapshot().is_complete());
    let snapshot = serde_json::to_value(validation.snapshot()).expect("serialize");
    assert_eq!(snapshot["schema_version"], json!("1.0.0"));
    assert_eq!(
        snapshot["components"]["evaluator"],
        json!({
            "http": "gg-http-alias-v1",
            "http_context": 3,
            "tools": "gg-tool-policy-v2",
            "tool_context": 1,
            "egress": "gg-static-egress-v1",
            "egress_context": 1
        })
    );
    assert_eq!(
        snapshot["components"]["gateway_build"],
        json!(env!("CARGO_PKG_VERSION"))
    );
    assert!(snapshot.get("unavailable").is_none());
    assert!(snapshot["components"].get("security_revision").is_none());
}

#[test]
fn the_snapshot_digest_binds_every_component_and_nothing_else() {
    let live = policy(administered(json!({})));
    let digest = |view: &PolicyResourceView| {
        validate(&live, &live, view)
            .snapshot()
            .digest()
            .expect("a snapshot of strings always has a digest")
            .to_owned()
    };
    let base = digest(&complete_view());
    assert!(base.starts_with("sha256:") && base.len() == 71);

    // The same resources read twice, or validated for another candidate,
    // bind the same snapshot.
    assert_eq!(digest(&complete_view()), base);
    let other_candidate = policy(administered(json!({ "default_action": "allow" })));
    assert_eq!(
        validate(&other_candidate, &live, &complete_view())
            .snapshot()
            .digest()
            .map(str::to_owned),
        Some(base.clone())
    );

    let mut changed = Vec::new();
    let mut view = complete_view();
    view.configuration = Some(format!("sha256:{}", "d".repeat(64)));
    changed.push(digest(&view));
    let mut view = complete_view();
    view.egress = Some(egress(&["api.example.test", "more.example.test"], &[]));
    changed.push(digest(&view));
    let mut view = complete_view();
    if let Some(tools) = view.tools.as_mut() {
        tools.digest = format!("sha256:{}", "u".repeat(64));
    }
    changed.push(digest(&view));
    let mut view = complete_view();
    if let Some(connections) = view.connections.as_mut() {
        connections.etag = "\"connections:sha256:1\"".to_owned();
    }
    changed.push(digest(&view));
    let mut view = complete_view();
    view.security_revision = Some(7);
    changed.push(digest(&view));
    let mut view = complete_view();
    view.tools = None;
    changed.push(digest(&view));

    let distinct: BTreeSet<&String> = changed.iter().chain([&base]).collect();
    assert_eq!(distinct.len(), changed.len() + 1, "{changed:?}");

    // Endpoints are judged, not bound: the collection ETag identifies them.
    let mut view = complete_view();
    if let Some(connections) = view.connections.as_mut() {
        connections
            .endpoints
            .push("https://api.example.test/v2".to_owned());
    }
    assert_eq!(digest(&view), base);
}

#[test]
fn a_cluster_snapshot_records_its_security_revision_in_decimal() {
    let live = policy(administered(json!({})));
    let mut view = complete_view();
    view.security_revision = Some(9_007_199_254_740_993);

    let validation = validate(&live, &live, &view);

    assert!(validation.snapshot().is_complete());
    let snapshot = serde_json::to_value(validation.snapshot()).expect("serialize");
    assert_eq!(
        snapshot["components"]["security_revision"],
        json!("9007199254740993")
    );
}

#[test]
fn freshness_is_current_for_the_same_resources_read_twice() {
    let first = PolicyResourceSnapshot::of(&complete_view());
    let second = PolicyResourceSnapshot::of(&complete_view());

    let freshness = first.freshness_against(&second);

    assert_eq!(freshness.status, FreshnessStatus::Current);
    assert!(freshness.reasons.is_empty());
    assert_eq!(
        serde_json::to_value(&freshness).expect("serialize"),
        json!({ "status": "current", "reasons": [] })
    );
    assert_eq!(first.freshness_against(&first), freshness);
}

#[test]
fn freshness_names_each_changed_component_and_ignores_the_security_revision() {
    let base = PolicyResourceSnapshot::of(&complete_view());
    let reasons = |view: &PolicyResourceView| {
        let freshness = base.freshness_against(&PolicyResourceSnapshot::of(view));
        let expected = if freshness.reasons.is_empty() {
            FreshnessStatus::Current
        } else {
            FreshnessStatus::Stale
        };
        assert_eq!(freshness.status, expected);
        freshness.reasons
    };
    let change_configuration = |view: &mut PolicyResourceView| {
        view.configuration = Some(format!("sha256:{}", "d".repeat(64)));
    };
    let change_egress = |view: &mut PolicyResourceView| {
        view.egress = Some(egress(&["api.example.test", "more.example.test"], &[]));
    };
    let change_tools = |view: &mut PolicyResourceView| {
        if let Some(tools) = view.tools.as_mut() {
            tools.digest = format!("sha256:{}", "u".repeat(64));
        }
    };
    let change_connections = |view: &mut PolicyResourceView| {
        if let Some(connections) = view.connections.as_mut() {
            connections.etag = "\"connections:sha256:1\"".to_owned();
        }
    };

    for (change, reason) in [
        (
            &change_configuration as &dyn Fn(&mut PolicyResourceView),
            "configuration_changed",
        ),
        (&change_egress, "egress_changed"),
        (&change_tools, "tools_changed"),
        (&change_connections, "connections_changed"),
    ] {
        let mut view = complete_view();
        change(&mut view);
        assert_eq!(reasons(&view), vec![reason]);
    }

    let mut view = complete_view();
    change_connections(&mut view);
    change_tools(&mut view);
    change_egress(&mut view);
    change_configuration(&mut view);
    assert_eq!(
        reasons(&view),
        vec![
            "configuration_changed",
            "egress_changed",
            "tools_changed",
            "connections_changed"
        ]
    );
    let compared: Vec<&str> = COMPARED_COMPONENTS
        .iter()
        .map(|(_, reason)| *reason)
        .filter(|reason| reasons(&view).contains(reason))
        .collect();
    assert_eq!(compared, reasons(&view), "reported in the shared order");

    // A security revision alone changes the digest, never the freshness.
    let mut view = complete_view();
    view.security_revision = Some(7);
    let revisioned = PolicyResourceSnapshot::of(&view);
    assert_ne!(revisioned.digest(), base.digest());
    assert!(reasons(&view).is_empty());
    assert_eq!(
        revisioned.freshness_against(&base).status,
        FreshnessStatus::Current
    );
}

#[test]
fn freshness_of_an_incomplete_snapshot_is_stale() {
    let complete = PolicyResourceSnapshot::of(&complete_view());
    let empty = PolicyResourceSnapshot::of(&PolicyResourceView::default());

    for freshness in [
        complete.freshness_against(&empty),
        empty.freshness_against(&complete),
    ] {
        assert_eq!(freshness.status, FreshnessStatus::Stale);
        assert_eq!(
            freshness.reasons.last(),
            Some(&"resource_snapshot_incomplete")
        );
    }

    let freshness = empty.freshness_against(&empty);
    assert_eq!(freshness.status, FreshnessStatus::Stale);
    assert_eq!(freshness.reasons, vec!["resource_snapshot_incomplete"]);
}

#[test]
fn a_draft_pin_is_judged_from_its_stored_document() {
    let view = complete_view();
    let base = PolicyResourceSnapshot::of(&view);
    let recorded = serde_json::to_value(&base).expect("serialize");
    let empty = PolicyResourceSnapshot::of(&PolicyResourceView::default());

    let judged = pinned_resource_freshness(Some(&recorded), &base);
    assert_eq!(judged.freshness.status, FreshnessStatus::Current);
    assert!(!judged.resources_changed);

    let mut changed = view.clone();
    changed.configuration = Some(format!("sha256:{}", "d".repeat(64)));
    changed.security_revision = Some(7);
    let judged = pinned_resource_freshness(Some(&recorded), &PolicyResourceSnapshot::of(&changed));
    assert_eq!(judged.freshness.status, FreshnessStatus::Stale);
    assert_eq!(judged.freshness.reasons, vec!["configuration_changed"]);
    assert!(judged.resources_changed);

    // The security revision alone never makes a draft stale.
    let mut revisioned = view;
    revisioned.security_revision = Some(7);
    let judged =
        pinned_resource_freshness(Some(&recorded), &PolicyResourceSnapshot::of(&revisioned));
    assert_eq!(judged.freshness.status, FreshnessStatus::Current);

    // A component that can no longer be read has changed; one that never
    // could has not, though the draft is not current either.
    assert!(pinned_resource_freshness(Some(&recorded), &empty).resources_changed);
    let never_read = serde_json::to_value(&empty).expect("serialize");
    let judged = pinned_resource_freshness(Some(&never_read), &empty);
    assert_eq!(judged.freshness.status, FreshnessStatus::Stale);
    assert_eq!(
        judged.freshness.reasons,
        vec!["resource_snapshot_incomplete"]
    );
    assert!(!judged.resources_changed);

    // Another snapshot format, or a document with no components, is changed.
    let mut reformatted = recorded;
    reformatted["schema_version"] = json!("0.9.0");
    assert_eq!(
        pinned_resource_freshness(Some(&reformatted), &base)
            .freshness
            .reasons,
        vec!["resource_snapshot_schema_changed"]
    );
    assert!(pinned_resource_freshness(Some(&json!({})), &base).resources_changed);

    let judged = pinned_resource_freshness(None, &base);
    assert_eq!(judged.freshness.status, FreshnessStatus::Unbound);
    assert_eq!(judged.freshness.reasons, vec!["binding_not_recorded"]);
    assert!(!judged.resources_changed);
}

#[test]
fn an_empty_view_reads_nothing_and_says_so() {
    let live = policy(administered(json!({})));

    let validation = validate(&live, &live, &PolicyResourceView::default());

    let snapshot = serde_json::to_value(validation.snapshot()).expect("serialize");
    assert_eq!(
        snapshot["unavailable"],
        json!([
            "configuration",
            "egress",
            "tools",
            "connections",
            "admin_routes"
        ])
    );
    assert!(!validation.snapshot().is_complete());
    assert_eq!(
        codes(&validation),
        vec![("resource_unavailable", String::new())]
    );
}

#[test]
fn the_rbac_state_reports_its_own_exemption_and_no_resources_it_was_not_given() {
    let state = |exempt: &[&str]| {
        crate::middleware::rbac::RbacState::new(
            policy(administered(json!({}))),
            exempt.iter().map(|path| (*path).to_owned()).collect(),
            false,
            crate::audit::AuditLog::new(Arc::new(crate::audit::sink::tests::CaptureSink::new())),
        )
    };

    let admin = state(&["/v1/admin"]);
    assert!(admin.rbac_exempts_path(POLICY_ROUTE));
    // Prefixes match whole segments, as the RBAC stage matches them.
    assert!(!admin.rbac_exempts_path("/v1/administrators"));
    assert!(!state(&["/v1/admin/policy/validate"]).rbac_exempts_path(POLICY_ROUTE));
    // An exact MCP route is judged whatever encloses it.
    let everything = state(&["/"]);
    assert!(everything.rbac_exempts_path(POLICY_ROUTE));
    assert!(!everything.rbac_exempts_path("/mcp"));

    let view = admin.policy_resource_view();
    assert!(view.configuration.is_none() && view.tools.is_none() && view.admin.is_none());
    assert!(view.security_revision.is_none());
}

fn jwt_provider(
    name: &str,
    issuer: Option<&str>,
    provider_type: AuthProviderType,
    verified_claims: &[&str],
) -> AuthProviderConfig {
    AuthProviderConfig {
        name: name.to_owned(),
        provider_type,
        jwks_url: Some("https://keys.example.test/jwks.json".to_owned()),
        issuer: issuer.map(str::to_owned),
        audience: None,
        resource: None,
        jwks_timeout_ms: 2_000,
        jwks_max_key_age_secs: 300,
        require_jti: false,
        roles_claim: "roles".to_owned(),
        roles_claim_delimiter: None,
        org_claim: None,
        verified_claims: verified_claims
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        introspection_url: None,
        introspection_timeout_ms: 2_000,
        cache_ttl_ms: 5_000,
        user_id_claim: None,
        email_claim: None,
        client_id: None,
        client_secret: None,
        redirect_uri: None,
    }
}

/// Each JWT provider's allowlist is keyed by the issuer its validator stamps
/// on principals: the configured issuer as validation normalizes it, or the
/// provider label when none is configured. A cookie-session provider
/// captures no claim.
#[test]
fn claim_allowlists_are_keyed_by_the_issuer_principals_carry() {
    let allowlists = ClaimAllowlists::from_providers(&[
        jwt_provider(
            "corp",
            Some("https://idp.example.test/"),
            AuthProviderType::Jwt,
            &["amr", "department"],
        ),
        jwt_provider("partners", None, AuthProviderType::Jwt, &["tier"]),
        jwt_provider("sessions", None, AuthProviderType::CookieSession, &["tier"]),
    ]);
    assert!(allowlists.captures(ISSUER, "department"));
    assert!(allowlists.captures(ISSUER, "amr"));
    assert!(!allowlists.captures(ISSUER, "tier"));
    assert!(allowlists.captures("provider:partners", "tier"));
    assert!(!allowlists.captures("provider:sessions", "tier"));
    assert!(!allowlists.captures("https://other.example.test", "department"));
    assert_eq!(
        ClaimAllowlists::from_providers(&[]),
        ClaimAllowlists::default()
    );
}

/// A claim condition that reads a claim its issuer's JWT validation never
/// captures blocks publication -- and only publication -- at the leaf's
/// name, whichever issuer did capture it. One that reads a captured claim,
/// and a disabled rule, find nothing.
#[test]
fn a_claim_condition_its_issuer_never_captures_blocks_publication() {
    let live = policy(administered_v1(json!({})));
    let candidate = |enabled: bool, issuer: &str| {
        policy(administered_v1(json!({
            "rules": [{
                "id": "engineering-reports",
                "path": "/reports/**",
                "action": "allow",
                "enabled": enabled,
                "conditions": { "all": [
                    { "scope": { "issuer": issuer, "in": ["reports.read"] } },
                    { "not": { "claim": { "issuer": issuer, "name": "department", "in": ["sales"] } } }
                ] }
            }]
        })))
    };
    let mut view = complete_view();
    view.verified_claims = ClaimAllowlists::from_providers(&[jwt_provider(
        "corp",
        Some(ISSUER),
        AuthProviderType::Jwt,
        &["department"],
    )]);

    assert!(!has(
        &validate(&candidate(true, ISSUER), &live, &view),
        IssueCode::ClaimNotCaptured
    ));
    assert!(!has(
        &validate(
            &candidate(false, "https://other.example.test"),
            &live,
            &view
        ),
        IssueCode::ClaimNotCaptured
    ));
    for (view, issuer) in [
        (view.clone(), "https://other.example.test"),
        (complete_view(), ISSUER),
    ] {
        let validation = validate(&candidate(true, issuer), &live, &view);
        let refusal = finding(&validation, IssueCode::ClaimNotCaptured);
        assert_eq!(
            refusal.diagnostic.pointer,
            "/rules/0/conditions/all/1/not/claim/name"
        );
        assert_eq!(
            refusal.diagnostic.element_id.as_deref(),
            Some("engineering-reports")
        );
        assert_eq!(refusal.diagnostic.severity, DiagnosticSeverity::Error);
        assert_eq!(refusal.diagnostic.blocks, PUBLICATION_ONLY);
        assert!(validation.blocks_publication());
        assert_eq!(validation.blocking_codes(), vec!["claim_not_captured"]);
        // The free-text detail tells the publisher which claim and issuer;
        // the diagnostic itself names neither.
        let detail = refusal.detail.as_deref().expect("an error has a detail");
        assert!(
            detail.contains("department") && detail.contains(issuer),
            "{detail}"
        );
        assert!(!refusal.diagnostic.message.contains("department"));
    }
}

/// A registry holding one tool, `reports.export`, whose input schema has an
/// eligible `region` and a secret-marked `password`.
fn export_inventory() -> ToolInventory {
    let registry = ToolRegistry::from_json_value(json!({
        "schema_version": "0.1.0",
        "tools": [{
            "name": "reports.export",
            "description": "Exports a report.",
            "input_json_schema": {
                "type": "object",
                "properties": {
                    "region": { "type": "string" },
                    "password": { "type": "string", "format": "password" }
                },
                "additionalProperties": false
            },
            "upstream": {
                "method": "POST",
                "path_template": "/v1/exports",
                "body": { "mode": "whole_args_json" }
            }
        }]
    }))
    .expect("the export tool loads");
    tool_inventory(&registry).expect("the registry serializes")
}

#[test]
fn a_tool_argument_pointer_the_tool_schema_does_not_make_eligible_blocks_publication() {
    let live = policy(administered(json!({})));
    let candidate = policy(json!({
        "schema_version": "1.0.0",
        "default_action": "deny",
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] }
        },
        "routes": [{
            "id": "policy-write",
            "methods": ["PUT"],
            "path_prefix": POLICY_ROUTE,
            "permission": "admin:policy:write"
        }],
        "tools": { "reports.export": {} },
        "rules": [
            {
                "id": "eligible",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "tool_argument": { "pointer": "/region", "in": ["eu"] } }
            },
            {
                "id": "secret",
                "tool_name": "reports.export",
                "action": "deny",
                "conditions": { "any": [
                    { "tool_argument": { "pointer": "/password", "in": ["x"] } },
                    { "not": { "tool_argument": { "pointer": "/undeclared", "in": ["x"] } } }
                ] }
            },
            {
                "id": "unregistered",
                "tool_name": "reports.purge",
                "action": "deny",
                "conditions": { "tool_argument": { "pointer": "/anything", "in": ["x"] } }
            }
        ]
    }));
    let mut view = complete_view();
    view.tools = Some(export_inventory());

    let validation = validate(&candidate, &live, &view);
    let ineligible: Vec<&ResourceFinding> = validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == "condition_pointer_ineligible")
        .collect();
    assert_eq!(
        ineligible
            .iter()
            .map(|finding| finding.diagnostic.pointer.as_str())
            .collect::<Vec<_>>(),
        vec![
            "/rules/1/conditions/any/0/tool_argument/pointer",
            "/rules/1/conditions/any/1/not/tool_argument/pointer",
        ]
    );
    for finding in &ineligible {
        assert_eq!(finding.diagnostic.element_id.as_deref(), Some("secret"));
        assert_eq!(finding.diagnostic.severity, DiagnosticSeverity::Error);
        // Publication only: the policy can still be simulated and tested.
        assert_eq!(finding.diagnostic.blocks, PUBLICATION_ONLY);
        assert!(finding
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("reports.export")));
    }
    assert!(validation.blocks_publication());
    assert!(validation
        .blocking_codes()
        .contains(&"condition_pointer_ineligible"));
    // The tool the registry does not hold is a warning about the name, and
    // its pointer is not judged against a schema nobody has.
    assert!(codes(&validation).contains(&("tool_not_registered", "/rules/2/tool_name".to_owned())));

    // An unread registry judges no pointer.
    view.tools = None;
    assert!(!has(
        &validate(&candidate, &live, &view),
        IssueCode::ConditionPointerIneligible
    ));
}

const UNCONFIGURED: &str = "https://unconfigured.example.test";

/// `(pointer, element_id)` of every finding with `code`, each checked to be
/// a warning that blocks nothing.
fn warnings(validation: &ResourceValidation, code: IssueCode) -> Vec<(String, Option<String>)> {
    validation
        .findings()
        .iter()
        .filter(|finding| finding.diagnostic.code == code.as_str())
        .map(|finding| {
            assert_eq!(finding.diagnostic.severity, DiagnosticSeverity::Warning);
            assert_eq!(finding.diagnostic.blocks, BLOCKS_NOTHING);
            assert!(finding.detail.is_none());
            (
                finding.diagnostic.pointer.clone(),
                finding.diagnostic.element_id.clone(),
            )
        })
        .collect()
}

/// An issuer no configured provider stamps is reported wherever a policy
/// names one -- roles, identity mappings, rule principals and condition
/// leaves however deeply nested, rate limits and tools -- once per entry and
/// issuer, and blocks nothing.
#[test]
fn issuers_no_provider_configures_are_reported_in_every_section() {
    let live = policy(administered_v1(json!({})));
    let candidate = policy(administered_v1(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "partner": { "permissions": ["data:read"], "issuers": [UNCONFIGURED] },
            "reader": { "permissions": ["admin:policy:read"] }
        },
        "identity_mappings": [
            mapping("admins", json!({ "grant_roles": ["admin"] })),
            mapping("partners", json!({ "issuer": UNCONFIGURED, "grant_roles": ["partner"] }))
        ],
        "rules": [
            {
                "id": "r0",
                "path": "/reports/**",
                "action": "allow",
                "principal": { "issuers": [ISSUER, UNCONFIGURED] }
            },
            {
                "id": "r1",
                "path": "/reports/**",
                "action": "allow",
                "enabled": false,
                "conditions": { "any": [
                    { "scope": { "issuer": ISSUER, "in": ["reports.read"] } },
                    { "not": { "organization": { "issuer": UNCONFIGURED, "in": ["acme"] } } }
                ] }
            }
        ],
        "rate_limits": [{
            "id": "l0",
            "principal": { "issuers": [UNCONFIGURED] },
            "requests_per_second": 1.0,
            "burst": 1
        }],
        "tools": { "search": { "issuers": [UNCONFIGURED] } }
    })));

    let validation = validate(&candidate, &live, &complete_view());
    assert_eq!(
        warnings(&validation, IssueCode::IssuerNotConfigured),
        vec![
            ("/roles/partner/issuers/0".to_owned(), None),
            (
                "/identity_mappings/1/issuer".to_owned(),
                Some("partners".to_owned())
            ),
            (
                "/rules/0/principal/issuers/1".to_owned(),
                Some("r0".to_owned())
            ),
            (
                "/rules/1/conditions/any/1/not/organization/issuer".to_owned(),
                Some("r1".to_owned())
            ),
            (
                "/rate_limits/0/principal/issuers/0".to_owned(),
                Some("l0".to_owned())
            ),
            ("/tools/search/issuers/0".to_owned(), None),
        ]
    );
    assert!(!validation.blocks_publication());

    // One rule naming one unconfigured issuer in its principal and three
    // leaves is reported once, at the principal; a second unconfigured
    // issuer, once, at its leaf. The claim leaf is also never captured.
    let other = "https://elsewhere.example.test";
    let repeated = policy(administered_v1(json!({
        "rules": [{
            "id": "repeated",
            "path": "/reports/**",
            "action": "allow",
            "principal": { "issuers": [UNCONFIGURED] },
            "conditions": { "all": [
                { "organization": { "issuer": UNCONFIGURED, "in": ["acme"] } },
                { "scope": { "issuer": UNCONFIGURED, "in": ["reports.read"] } },
                { "claim": { "issuer": UNCONFIGURED, "name": "department", "in": ["sales"] } },
                { "scope": { "issuer": other, "in": ["reports.read"] } }
            ] }
        }]
    })));
    let validation = validate(&repeated, &live, &complete_view());
    assert_eq!(
        warnings(&validation, IssueCode::IssuerNotConfigured),
        vec![
            (
                "/rules/0/principal/issuers/0".to_owned(),
                Some("repeated".to_owned())
            ),
            (
                "/rules/0/conditions/all/3/scope/issuer".to_owned(),
                Some("repeated".to_owned())
            ),
        ]
    );
    assert!(has(&validation, IssueCode::ClaimNotCaptured));
}

/// The providers this gateway configures, as policy validation is wired
/// with them.
fn configured_issuers(client_certificate_auth: bool) -> PrincipalIssuers {
    PrincipalIssuers::from_config(
        &[
            jwt_provider(
                "corp",
                Some("https://idp.example.test/"),
                AuthProviderType::Jwt,
                &[],
            ),
            jwt_provider(
                "edge",
                Some("https://edge.example.test"),
                AuthProviderType::Jwt,
                &[],
            ),
            jwt_provider("partners", None, AuthProviderType::Jwt, &[]),
            jwt_provider("sessions", None, AuthProviderType::CookieSession, &[]),
        ],
        client_certificate_auth,
    )
}

/// Every issuer form a configured provider stamps is found: a JWT issuer
/// however the configuration and the policy write its trailing slash (`corp`
/// is configured with one and named without, `edge` the reverse, and the
/// condition names `corp` with one), the label of a JWT provider
/// without an issuer and of a cookie-session provider, and the client
/// certificate label while client certificates are on.
#[test]
fn configured_issuers_and_provider_labels_are_not_reported() {
    let live = policy(administered_v1(json!({})));
    let candidate = policy(administered_v1(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "partner": {
                "permissions": ["data:read"],
                "issuers": [
                    "https://idp.example.test",
                    "https://edge.example.test/",
                    "provider:partners",
                    "provider:sessions",
                    "provider:client-certificate"
                ]
            },
            "reader": { "permissions": ["admin:policy:read"] }
        },
        "rules": [{
            "id": "r0",
            "path": "/reports/**",
            "action": "allow",
            "principal": { "issuers": ["provider:sessions"] },
            "conditions": { "scope": { "issuer": "https://idp.example.test/", "in": ["reports.read"] } }
        }]
    })));
    let mut view = complete_view();
    view.principal_issuers = Some(configured_issuers(true));

    assert_eq!(
        warnings(
            &validate(&candidate, &live, &view),
            IssueCode::IssuerNotConfigured
        ),
        Vec::new()
    );
}

#[test]
fn the_client_certificate_label_is_reported_when_client_certificates_are_off() {
    let live = policy(administered_v1(json!({})));
    let candidate = policy(administered_v1(json!({
        "roles": {
            "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
            "devices": {
                "permissions": ["data:read"],
                "issuers": ["provider:client-certificate", "provider:partners"]
            },
            "reader": { "permissions": ["admin:policy:read"] }
        }
    })));
    let mut view = complete_view();
    view.principal_issuers = Some(configured_issuers(false));

    assert_eq!(
        warnings(
            &validate(&candidate, &live, &view),
            IssueCode::IssuerNotConfigured
        ),
        vec![("/roles/devices/issuers/0".to_owned(), None)]
    );
}

/// A view without sources knows no issuer registry, and judges no issuer.
#[test]
fn issuers_are_not_judged_without_a_registry() {
    let live = policy(administered_v1(json!({})));
    let candidate = policy(administered_v1(json!({
        "rules": [{
            "id": "r0",
            "path": "/reports/**",
            "action": "allow",
            "principal": { "issuers": [UNCONFIGURED] }
        }]
    })));
    let mut view = complete_view();
    assert!(has(
        &validate(&candidate, &live, &view),
        IssueCode::IssuerNotConfigured
    ));
    view.principal_issuers = None;

    assert!(!has(
        &validate(&candidate, &live, &view),
        IssueCode::IssuerNotConfigured
    ));
}

/// An `admin:` grant, in any case, that no admin API route checks and no
/// route of the policy requires is reported; a known admin permission, the
/// wildcard, names outside the namespace and a name a route requires are
/// not.
#[test]
fn admin_permission_spellings_are_reported_only_when_nothing_checks_them() {
    let live = policy(administered(json!({})));
    let candidate = |routed: bool| {
        let mut routes = vec![json!({
            "methods": ["PUT"],
            "path_prefix": POLICY_ROUTE,
            "permission": "admin:policy:write"
        })];
        if routed {
            routes.push(json!({ "path_prefix": "/mcp", "permission": "admin:mcp:use" }));
        }
        policy(administered(json!({
            "roles": {
                "admin": { "permissions": ["admin:policy:read", "admin:policy:write"] },
                "operator": { "permissions": [
                    "admin:polcy:write",
                    "Admin:Policy:Write",
                    "admin:policy:write",
                    "*",
                    "data:read",
                    "admin:mcp:use"
                ] }
            },
            "routes": routes
        })))
    };

    assert_eq!(
        warnings(
            &validate(&candidate(true), &live, &complete_view()),
            IssueCode::AdminPermissionUnknown
        ),
        vec![
            ("/roles/operator/permissions/0".to_owned(), None),
            ("/roles/operator/permissions/1".to_owned(), None),
        ]
    );
    let unrouted = validate(&candidate(false), &live, &complete_view());
    assert_eq!(
        warnings(&unrouted, IssueCode::AdminPermissionUnknown),
        vec![
            ("/roles/operator/permissions/0".to_owned(), None),
            ("/roles/operator/permissions/1".to_owned(), None),
            ("/roles/operator/permissions/5".to_owned(), None),
        ]
    );
    assert!(!unrouted.blocks_publication());
}

/// The `admin:` string literals of every `const` or `static` item in
/// `source`, skipping any item whose attributes include `#[cfg(test)]`
/// (an in-file test module included) and `const fn`. An item runs across
/// the line breaks rustfmt puts in long ones.
fn admin_permission_constants(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    // Whether the run of attribute lines directly above holds `#[cfg(test)]`.
    let mut test_only = false;
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("#[") {
            test_only |= trimmed == "#[cfg(test)]";
            continue;
        }
        if std::mem::take(&mut test_only) {
            // Read the test-only item to its end and drop it.
            item_literals(trimmed, &mut lines);
        } else if declares_constant(trimmed) {
            found.extend(
                item_literals(trimmed, &mut lines)
                    .into_iter()
                    .filter(|literal| literal.starts_with("admin:")),
            );
        }
    }
    found
}

/// Whether `line` begins a `const` or `static` item, as opposed to a
/// `const fn` or anything else.
fn declares_constant(line: &str) -> bool {
    let rest = if let Some(after) = line.strip_prefix("pub(") {
        after.split_once(") ").map_or("", |(_, rest)| rest)
    } else {
        line.strip_prefix("pub ").unwrap_or(line)
    };
    rest.strip_prefix("const ")
        .or_else(|| rest.strip_prefix("static "))
        .is_some_and(|item| {
            !["fn ", "unsafe ", "async ", "extern "]
                .iter()
                .any(|keyword| item.starts_with(keyword))
        })
}

/// The string literals of the item that begins on `first`, read up to its
/// `;` at bracket depth 0 or the `}` that closes its outermost block, across
/// line breaks. Quotes and brackets inside string literals, character
/// literals and `//` comments do not count.
fn item_literals<'a>(first: &'a str, lines: &mut impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut literals = Vec::new();
    let mut depth = 0_usize;
    let mut literal: Option<String> = None;
    let mut line = first;
    loop {
        let chars: Vec<char> = line.chars().collect();
        let mut index = 0;
        while index < chars.len() {
            let character = chars[index];
            if let Some(text) = literal.as_mut() {
                match character {
                    '\\' => {
                        text.push(character);
                        if let Some(&escaped) = chars.get(index + 1) {
                            text.push(escaped);
                            index += 1;
                        }
                    }
                    '"' => literals.extend(literal.take()),
                    _ => text.push(character),
                }
            } else {
                match character {
                    '"' => literal = Some(String::new()),
                    '/' if chars.get(index + 1) == Some(&'/') => break,
                    '\'' if chars.get(index + 1) == Some(&'\\') => {
                        // An escaped character literal: skip to its closing quote.
                        index += 2;
                        while index < chars.len() && chars[index] != '\'' {
                            index += 1;
                        }
                    }
                    // A plain character literal; any other quote opens a lifetime.
                    '\'' if chars.get(index + 2) == Some(&'\'') => index += 2,
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' => depth = depth.saturating_sub(1),
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return literals;
                        }
                    }
                    ';' if depth == 0 => return literals,
                    _ => {}
                }
            }
            index += 1;
        }
        let Some(next) = lines.next() else {
            return literals;
        };
        line = next;
    }
}

fn rust_sources(dir: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry should read").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                rust_sources(&path, files);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            files.push(path);
        }
    }
}

/// The admin permission registry is the set of every `admin:` constant the
/// gateway and its configuration library declare outside tests: a permission
/// declared and left out of it would be reported as a misspelling, and one
/// kept in it after its constant goes would never be.
#[test]
fn admin_permission_registry_holds_every_declared_admin_permission() {
    // The scanner reads wrapped, single-line and array items, constants and
    // statics alike, and skips test-only items (an in-file test module
    // included), `const fn` and anything that is not a constant.
    let sample = r#"
pub(super) const WRAPPED: &str =
    "admin:wrapped:read";
const SINGLE: &str = "admin:single:read";
pub(crate) const LIST: [&str; 2] = [
    "admin:first:read",
    "admin:second:read",
];
static STATIC: &str = "admin:static:read";
#[cfg(test)]
#[allow(dead_code)]
pub(super) const TESTING: &str = "admin:testing:use";
pub const fn helper() -> &'static str {
    "admin:helper:read"
}
fn body() {
    let local = "admin:local:read";
}
#[cfg(test)]
mod tests {
    const BRACE: char = '{';
    const IN_TEST: &str = "admin:in-test:read";
}
const AFTER: &str = "admin:after:read";
"#;
    assert_eq!(
        admin_permission_constants(sample),
        [
            "admin:wrapped:read",
            "admin:single:read",
            "admin:first:read",
            "admin:second:read",
            "admin:static:read",
            "admin:after:read",
        ]
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_sources(&root.join("src"), &mut files);
    rust_sources(&root.join("../gateway-config/src"), &mut files);
    let mut declared = BTreeSet::new();
    for file in &files {
        let source = std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", file.display()));
        for permission in admin_permission_constants(&source) {
            assert!(
                ADMIN_PERMISSIONS.contains(&permission.as_str()),
                "{permission}, declared in {}, is missing from ADMIN_PERMISSIONS",
                file.display()
            );
            declared.insert(permission);
        }
    }
    let registry: BTreeSet<String> = ADMIN_PERMISSIONS
        .iter()
        .map(|permission| (*permission).to_owned())
        .collect();
    assert_eq!(registry.len(), ADMIN_PERMISSIONS.len(), "no duplicates");
    assert_eq!(registry, declared);
    assert!(!registry.contains("admin:mcp:use"));
}
