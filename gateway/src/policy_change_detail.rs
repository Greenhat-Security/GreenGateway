//! What a policy change changed, for the audit record of the change.
//!
//! `policy.changed` and `policy.file_reloaded` used to carry totals and the
//! names of the sections that differ. Two documents with the same totals
//! looked alike, so a log system could not tell an edit that gave a role
//! every permission from one that fixed a description.
//!
//! ADR-0004 keeps policy contents out of audit payloads: no path, role,
//! permission, principal or host. So this module says how much changed and
//! what kind of change it was, and names nothing but what the ADR allows:
//! stable element ids, member names, and stable codes. `access_changes` is
//! the list a log system alerts on: each code is a way the change can let
//! more through, with how many elements it applies to. What the change says
//! is in the History comparison, behind `admin:policy:read`.
//!
//! Every list is capped, and a capped list sets `truncated`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::rbac::{DefaultAction, EnforcementMode, Policy, RouteRule, Rule, RuleAction};

/// Element ids kept per list.
const MAX_IDS: usize = 50;
/// Bytes kept of one id. A valid stable id is shorter; a 0.x rule id is free text.
const MAX_ID_BYTES: usize = 128;
/// The permission that grants everything.
const WILDCARD_PERMISSION: &str = "*";

/// The `changes` member: an empty object when nothing described here differs.
pub(crate) fn policy_change_detail(before: &Policy, after: &Policy) -> Value {
    let mut changes = Map::new();
    let mut access = BTreeMap::<&'static str, usize>::new();
    let mut truncated = false;

    if before.default_action != after.default_action {
        changes.insert(
            "default_action".to_owned(),
            json!({ "before": before.default_action, "after": after.default_action }),
        );
        if after.default_action == DefaultAction::Allow {
            access.insert("default_action_allows", 1);
        }
    }
    if before.enforcement_mode != after.enforcement_mode {
        changes.insert(
            "enforcement_mode".to_owned(),
            json!({ "before": before.enforcement_mode, "after": after.enforcement_mode }),
        );
        if after.enforcement_mode == EnforcementMode::Shadow {
            access.insert("enforcement_only_reports", 1);
        }
    }
    if before.roles != after.roles {
        changes.insert("roles".to_owned(), roles(before, after, &mut access));
    }
    if before.rules != after.rules {
        changes.insert(
            "rules".to_owned(),
            rules(before, after, &mut access, &mut truncated),
        );
    }
    if before.routes != after.routes {
        changes.insert(
            "routes".to_owned(),
            routes(before, after, &mut access, &mut truncated),
        );
    }
    if before.tools != after.tools {
        changes.insert("tools".to_owned(), tools(before, after, &mut access));
    }
    let other: Vec<&str> = [
        (
            "identity_mappings",
            before.identity_mappings != after.identity_mappings,
        ),
        ("egress", before.egress != after.egress),
        ("rate_limits", before.rate_limits != after.rate_limits),
    ]
    .into_iter()
    .filter_map(|(section, differs)| differs.then_some(section))
    .collect();
    if !other.is_empty() {
        changes.insert("sections_without_detail".to_owned(), json!(other));
    }
    // Neither section is compared entry by entry, and either can let more
    // through: a mapping gives callers a role, and egress names where the
    // gateway may connect. So any change to one is flagged.
    if before.identity_mappings != after.identity_mappings {
        access.insert("identity_mappings_changed", 1);
    }
    if before.egress != after.egress {
        access.insert("egress_changed", 1);
    }
    if !changes.is_empty() {
        let access: Vec<Value> = access
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(code, count)| json!({ "code": code, "count": count }))
            .collect();
        changes.insert("access_changes".to_owned(), json!(access));
    }
    if truncated {
        changes.insert("truncated".to_owned(), json!(true));
    }
    Value::Object(changes)
}

fn add(access: &mut BTreeMap<&'static str, usize>, code: &'static str, count: usize) {
    *access.entry(code).or_default() += count;
}

fn roles(before: &Policy, after: &Policy, access: &mut BTreeMap<&'static str, usize>) -> Value {
    let holds_everything =
        |permissions: &[String]| permissions.iter().any(|p| p == WILDCARD_PERMISSION);
    let mut added = 0;
    let mut changed = 0;
    let mut permissions_added = 0;
    let mut permissions_removed = 0;
    let mut granted_everything = 0;
    let mut widened = 0;
    for (name, role) in &after.roles {
        let Some(earlier) = before.roles.get(name) else {
            added += 1;
            permissions_added += role.permissions.len();
            if holds_everything(&role.permissions) {
                granted_everything += 1;
            }
            continue;
        };
        if earlier == role {
            continue;
        }
        changed += 1;
        let was: BTreeSet<&str> = earlier.permissions.iter().map(String::as_str).collect();
        let is: BTreeSet<&str> = role.permissions.iter().map(String::as_str).collect();
        let gained = is.difference(&was).count();
        permissions_added += gained;
        permissions_removed += was.difference(&is).count();
        if gained > 0 {
            widened += 1;
        }
        if holds_everything(&role.permissions) && !holds_everything(&earlier.permissions) {
            granted_everything += 1;
        }
        // Fewer issuers or sign-in methods named means more callers get the role.
        let loosened = |was: &[String], is: &[String]| {
            !was.is_empty() && (is.is_empty() || is.iter().any(|v| !was.contains(v)))
        };
        if loosened(&earlier.issuers, &role.issuers)
            || loosened(&earlier.auth_methods, &role.auth_methods)
        {
            add(access, "role_open_to_more_callers", 1);
        }
    }
    let removed = before
        .roles
        .iter()
        .filter(|(name, _)| !after.roles.contains_key(*name))
        .inspect(|(_, role)| permissions_removed += role.permissions.len())
        .count();
    add(access, "role_added", added);
    add(access, "role_gained_permissions", widened);
    add(access, "role_granted_every_permission", granted_everything);

    json!({
        "added": added,
        "removed": removed,
        "changed": changed,
        "permissions_added": permissions_added,
        "permissions_removed": permissions_removed,
    })
}

fn rules(
    before: &Policy,
    after: &Policy,
    access: &mut BTreeMap<&'static str, usize>,
    truncated: &mut bool,
) -> Value {
    // A rule is the same rule by its id where it has one, and otherwise only
    // when it is equal in every member.
    let by_id = |rules: &[Rule]| -> BTreeMap<String, Rule> {
        rules
            .iter()
            .filter_map(|rule| Some((rule.id.clone()?, rule.clone())))
            .collect()
    };
    let before_ids = by_id(&before.rules);
    let after_ids = by_id(&after.rules);
    let stops = |rule: &Rule| rule.enabled && rule.action == RuleAction::Deny;
    let lets_through = |rule: &Rule| rule.enabled && rule.action != RuleAction::Deny;

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut unidentified_added = 0;
    for rule in &after.rules {
        match rule.id.as_ref().and_then(|id| before_ids.get(id)) {
            Some(earlier) if earlier == rule => {}
            Some(earlier) => {
                changed.push(json!({
                    "id": rule.id.as_deref().map(bounded),
                    "changed_fields": changed_rule_fields(earlier, rule),
                }));
                if stops(earlier) && !stops(rule) {
                    add(access, "deny_rule_no_longer_denies", 1);
                } else if stops(earlier) && stops(rule) && deny_matches_differently(earlier, rule) {
                    add(access, "deny_rule_matches_differently", 1);
                }
                if lets_through(rule)
                    && (!lets_through(earlier) || allow_matches_differently(earlier, rule))
                {
                    add(access, "allow_or_shadow_rule_added_or_widened", 1);
                }
            }
            None if rule.id.is_none() && before.rules.contains(rule) => {}
            None => {
                match rule.id.as_deref() {
                    Some(id) => added.push(bounded(id)),
                    None => unidentified_added += 1,
                }
                if lets_through(rule) {
                    add(access, "allow_or_shadow_rule_added_or_widened", 1);
                }
            }
        }
    }
    let mut removed = Vec::new();
    let mut unidentified_removed = 0;
    for rule in &before.rules {
        let gone = match rule.id.as_ref() {
            Some(id) => !after_ids.contains_key(id),
            None => !after.rules.contains(rule),
        };
        if !gone {
            continue;
        }
        match rule.id.as_deref() {
            Some(id) => removed.push(bounded(id)),
            None => unidentified_removed += 1,
        }
        if stops(rule) {
            add(access, "deny_rule_no_longer_denies", 1);
        }
    }

    let kept = |rules: &[Rule], other: &BTreeMap<String, Rule>| -> Vec<String> {
        rules
            .iter()
            .filter_map(|rule| rule.id.clone())
            .filter(|id| other.contains_key(id))
            .collect()
    };
    let reordered = kept(&before.rules, &after_ids) != kept(&after.rules, &before_ids);

    let mut detail = Map::new();
    detail.insert("added".to_owned(), json!(added.len() + unidentified_added));
    detail.insert(
        "removed".to_owned(),
        json!(removed.len() + unidentified_removed),
    );
    detail.insert("changed".to_owned(), json!(changed.len()));
    detail.insert("added_ids".to_owned(), json!(capped(added, truncated)));
    detail.insert("removed_ids".to_owned(), json!(capped(removed, truncated)));
    detail.insert(
        "changed_rules".to_owned(),
        json!(capped(changed, truncated)),
    );
    if reordered {
        // Rules are read first match first, so the order is part of the policy.
        detail.insert("reordered".to_owned(), json!(true));
        add(access, "rules_reordered", 1);
    }
    Value::Object(detail)
}

/// Whether a deny rule that still denies may now miss requests it stopped.
fn deny_matches_differently(before: &Rule, after: &Rule) -> bool {
    before.methods != after.methods
        || before.path != after.path
        || before.tool_name != after.tool_name
        || before.dispatch != after.dispatch
        || before.principal != after.principal
        || before.conditions != after.conditions
        || (before.case_insensitive && !after.case_insensitive)
}

/// Whether a rule that lets requests through may now let other ones through.
fn allow_matches_differently(before: &Rule, after: &Rule) -> bool {
    before.action != after.action
        || before.methods != after.methods
        || before.path != after.path
        || before.tool_name != after.tool_name
        || before.dispatch != after.dispatch
        || before.principal != after.principal
        || before.conditions != after.conditions
}

fn changed_rule_fields(before: &Rule, after: &Rule) -> Vec<&'static str> {
    [
        ("enabled", before.enabled != after.enabled),
        ("action", before.action != after.action),
        ("methods", before.methods != after.methods),
        ("path", before.path != after.path),
        (
            "case_insensitive",
            before.case_insensitive != after.case_insensitive,
        ),
        ("tool_name", before.tool_name != after.tool_name),
        ("dispatch", before.dispatch != after.dispatch),
        ("principal", before.principal != after.principal),
        ("conditions", before.conditions != after.conditions),
        ("metadata", before.metadata != after.metadata),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect()
}

fn routes(
    before: &Policy,
    after: &Policy,
    access: &mut BTreeMap<&'static str, usize>,
    truncated: &mut bool,
) -> Value {
    // A route is the same route by its id where it has one, else by what it
    // matches: its hosts, methods and path prefix.
    type Key = (Option<String>, Vec<String>, Vec<String>, String);
    let key = |route: &RouteRule| -> Key {
        match route.id.clone() {
            Some(id) => (Some(id), Vec::new(), Vec::new(), String::new()),
            None => (
                None,
                route.hosts.clone(),
                route.methods.clone(),
                route.path_prefix.clone(),
            ),
        }
    };
    let index = |routes: &[RouteRule]| -> BTreeMap<Key, RouteRule> {
        routes
            .iter()
            .map(|route| (key(route), route.clone()))
            .collect()
    };
    let before_routes = index(&before.routes);
    let after_routes = index(&after.routes);

    let mut added = 0;
    let mut changed = 0;
    let mut permission_changed = 0;
    let mut ids = Vec::new();
    for route in &after.routes {
        match before_routes.get(&key(route)) {
            None => {
                added += 1;
                ids.extend(route.id.as_deref().map(bounded));
            }
            Some(earlier) if earlier != route => {
                changed += 1;
                ids.extend(route.id.as_deref().map(bounded));
                if earlier.permission != route.permission {
                    permission_changed += 1;
                }
                // Which requests the route takes: a wider prefix, method list
                // or host list lets in what the route did not cover.
                if earlier.path_prefix != route.path_prefix
                    || earlier.methods != route.methods
                    || earlier.hosts != route.hosts
                {
                    add(access, "route_matches_differently", 1);
                }
                // The mode in force is the route's own, or the policy's. A
                // change of the policy's mode is reported once, above.
                let was = earlier.enforcement_mode.unwrap_or(before.enforcement_mode);
                let is = route.enforcement_mode.unwrap_or(after.enforcement_mode);
                if is == EnforcementMode::Shadow
                    && was != EnforcementMode::Shadow
                    && before.enforcement_mode == after.enforcement_mode
                {
                    add(access, "route_only_reports", 1);
                }
            }
            Some(_) => {}
        }
    }
    let removed = before
        .routes
        .iter()
        .filter(|route| !after_routes.contains_key(&key(route)))
        .inspect(|route| ids.extend(route.id.as_deref().map(bounded)))
        .count();
    // A route is how a caller is let in, and which permission it asks for.
    add(access, "route_added", added);
    add(access, "route_permission_changed", permission_changed);
    let kept = |routes: &[RouteRule], other: &BTreeMap<Key, RouteRule>| -> Vec<Key> {
        routes
            .iter()
            .map(&key)
            .filter(|key| other.contains_key(key))
            .collect()
    };
    let reordered = kept(&before.routes, &after_routes) != kept(&after.routes, &before_routes);

    let mut detail = Map::new();
    detail.insert("added".to_owned(), json!(added));
    detail.insert("removed".to_owned(), json!(removed));
    detail.insert("changed".to_owned(), json!(changed));
    detail.insert("permission_changed".to_owned(), json!(permission_changed));
    if !ids.is_empty() {
        detail.insert("ids".to_owned(), json!(capped(ids, truncated)));
    }
    if reordered {
        detail.insert("reordered".to_owned(), json!(true));
        add(access, "routes_reordered", 1);
    }
    Value::Object(detail)
}

fn tools(before: &Policy, after: &Policy, access: &mut BTreeMap<&'static str, usize>) -> Value {
    let mut added = 0;
    let mut changed = 0;
    let mut roles_added = 0;
    let mut roles_removed = 0;
    for (name, tool) in &after.tools {
        let Some(earlier) = before.tools.get(name) else {
            added += 1;
            if tool.enabled {
                add(access, "tool_made_callable", 1);
                if tool.allowed_roles.is_empty() {
                    add(access, "tool_open_to_any_role", 1);
                }
            }
            continue;
        };
        if earlier == tool {
            continue;
        }
        changed += 1;
        let was: BTreeSet<&str> = earlier.allowed_roles.iter().map(String::as_str).collect();
        let is: BTreeSet<&str> = tool.allowed_roles.iter().map(String::as_str).collect();
        let gained = is.difference(&was).count();
        roles_added += gained;
        roles_removed += was.difference(&is).count();
        if tool.enabled && !earlier.enabled {
            add(access, "tool_made_callable", 1);
        }
        if tool.enabled && gained > 0 {
            add(access, "tool_callable_by_more_roles", 1);
        }
        // An empty list means any role may call the tool.
        if tool.enabled && is.is_empty() && !was.is_empty() {
            add(access, "tool_open_to_any_role", 1);
        }
    }
    let removed = before
        .tools
        .keys()
        .filter(|name| !after.tools.contains_key(*name))
        .count();

    json!({
        "added": added,
        "removed": removed,
        "changed": changed,
        "roles_added": roles_added,
        "roles_removed": roles_removed,
    })
}

fn capped<T>(mut values: Vec<T>, truncated: &mut bool) -> Vec<T> {
    if values.len() > MAX_IDS {
        values.truncate(MAX_IDS);
        *truncated = true;
    }
    values
}

/// At most [`MAX_ID_BYTES`] of `value`, cut at a character boundary.
fn bounded(value: &str) -> String {
    if value.len() <= MAX_ID_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_ID_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(document: Value) -> Policy {
        Policy::validate_json_value(document).expect("a valid policy")
    }

    fn base() -> Value {
        json!({
            "schema_version": "0.1.0",
            "default_action": "deny",
            "roles": {
                "admin": { "permissions": ["*"] },
                "reader": { "permissions": ["data:read"] }
            },
            "routes": [
                { "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" }
            ],
            "rules": [
                { "id": "block-vault", "path": "/vault/**", "action": "deny" }
            ],
            "tools": { "echo": { "allowed_roles": ["admin"] } }
        })
    }

    fn codes(detail: &Value) -> Vec<(String, u64)> {
        detail["access_changes"]
            .as_array()
            .expect("access_changes")
            .iter()
            .map(|entry| {
                (
                    entry["code"].as_str().expect("code").to_owned(),
                    entry["count"].as_u64().expect("count"),
                )
            })
            .collect()
    }

    #[test]
    fn an_unchanged_policy_has_no_changes() {
        assert_eq!(
            policy_change_detail(&policy(base()), &policy(base())),
            json!({})
        );
    }

    /// The case two roles of the usability rounds made: the totals before
    /// and after are equal, and the edit hands a role everything.
    #[test]
    fn a_role_that_gains_every_permission_is_flagged_and_not_named() {
        let mut after = base();
        after["roles"]["reader"]["permissions"] = json!(["data:read", "*"]);
        let detail = policy_change_detail(&policy(base()), &policy(after));

        assert_eq!(
            detail["roles"],
            json!({
                "added": 0, "removed": 0, "changed": 1,
                "permissions_added": 1, "permissions_removed": 0
            })
        );
        assert_eq!(
            codes(&detail),
            [
                ("role_gained_permissions".to_owned(), 1),
                ("role_granted_every_permission".to_owned(), 1)
            ]
        );
        // ADR-0004: no policy contents in an audit payload.
        let text = detail.to_string();
        for content in ["reader", "data:read", "/vault", "/data", "echo"] {
            assert!(!text.contains(content), "{content} in {text}");
        }
        assert!(detail.get("rules").is_none());
    }

    #[test]
    fn rules_are_followed_by_id_and_weakened_denies_are_flagged() {
        let mut after = base();
        after["rules"] = json!([
            { "id": "allow-reports", "methods": ["GET"], "path": "/reports/**", "action": "allow",
              "principal": { "roles": ["reader"] } },
            { "id": "block-vault", "path": "/vault/**", "action": "shadow" }
        ]);
        let detail = policy_change_detail(&policy(base()), &policy(after));
        assert_eq!(detail["rules"]["added"], 1);
        assert_eq!(detail["rules"]["added_ids"], json!(["allow-reports"]));
        assert_eq!(
            detail["rules"]["changed_rules"],
            json!([{ "id": "block-vault", "changed_fields": ["action"] }])
        );
        assert_eq!(
            codes(&detail),
            [
                ("allow_or_shadow_rule_added_or_widened".to_owned(), 2),
                ("deny_rule_no_longer_denies".to_owned(), 1)
            ]
        );

        // Removing the deny, and the same two rules the other way round.
        let mut without = base();
        without["rules"] = json!([]);
        let detail = policy_change_detail(&policy(base()), &policy(without));
        assert_eq!(detail["rules"]["removed_ids"], json!(["block-vault"]));
        assert_eq!(
            codes(&detail),
            [("deny_rule_no_longer_denies".to_owned(), 1)]
        );

        let mut two = base();
        two["rules"] = json!([
            { "id": "a", "path": "/a", "action": "deny" },
            { "id": "b", "path": "/b", "action": "deny" }
        ]);
        let mut swapped = two.clone();
        swapped["rules"] = json!([two["rules"][1].clone(), two["rules"][0].clone()]);
        let detail = policy_change_detail(&policy(two), &policy(swapped));
        assert_eq!(detail["rules"]["reordered"], true);
        assert_eq!(detail["rules"]["changed"], 0);
        assert_eq!(codes(&detail), [("rules_reordered".to_owned(), 1)]);
    }

    #[test]
    fn a_tightening_change_has_no_access_changes() {
        let mut after = base();
        after["roles"]["reader"]["permissions"] = json!([]);
        after["rules"][0]["case_insensitive"] = json!(true);
        after["tools"]["echo"]["enabled"] = json!(false);
        let detail = policy_change_detail(&policy(base()), &policy(after));
        assert_eq!(detail["roles"]["permissions_removed"], 1);
        assert_eq!(detail["access_changes"], json!([]));
    }

    #[test]
    fn routes_tools_and_the_default_are_counted() {
        let mut after = base();
        after["default_action"] = json!("allow");
        after["routes"] = json!([
            { "methods": ["GET"], "path_prefix": "/data", "permission": "data:write" },
            { "methods": ["POST"], "path_prefix": "/orders", "permission": "orders:write" }
        ]);
        after["tools"] =
            json!({ "echo": { "allowed_roles": [] }, "lookup": { "allowed_roles": ["reader"] } });
        let detail = policy_change_detail(&policy(base()), &policy(after));

        assert_eq!(
            detail["default_action"],
            json!({ "before": "deny", "after": "allow" })
        );
        assert_eq!(
            detail["routes"],
            json!({ "added": 1, "removed": 0, "changed": 1, "permission_changed": 1 })
        );
        assert_eq!(
            detail["tools"],
            json!({ "added": 1, "removed": 0, "changed": 1, "roles_added": 0, "roles_removed": 1 })
        );
        assert_eq!(
            codes(&detail),
            [
                ("default_action_allows".to_owned(), 1),
                ("role_added".to_owned(), 0),
                ("route_added".to_owned(), 1),
                ("route_permission_changed".to_owned(), 1),
                ("tool_made_callable".to_owned(), 1),
                ("tool_open_to_any_role".to_owned(), 1),
            ]
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .collect::<Vec<_>>()
        );
    }

    /// The sections without detail that can let more through are flagged, so
    /// an alert on a non-empty `access_changes` does not miss them.
    #[test]
    fn a_change_to_egress_or_identity_mappings_is_an_access_change() {
        let mut after = base();
        after["egress"] = json!({ "hosts": ["api.example.test"] });
        let detail = policy_change_detail(&policy(base()), &policy(after));
        assert_eq!(detail["sections_without_detail"], json!(["egress"]));
        assert_eq!(codes(&detail), [("egress_changed".to_owned(), 1)]);

        let mapped = |grant: &str| {
            policy(json!({
                "schema_version": "1.0.0",
                "id": "mapped",
                "default_action": "deny",
                "roles": {
                    "admin": { "permissions": ["data:write"] },
                    "reader": { "permissions": ["data:read"] }
                },
                "identity_mappings": [{
                    "id": "acme",
                    "issuer": "https://idp.example.test",
                    "organizations": ["acme"],
                    "grant_roles": [grant]
                }]
            }))
        };
        let detail = policy_change_detail(&mapped("reader"), &mapped("admin"));
        assert_eq!(
            detail["sections_without_detail"],
            json!(["identity_mappings"])
        );
        assert_eq!(
            codes(&detail),
            [("identity_mappings_changed".to_owned(), 1)]
        );
        assert!(!detail.to_string().contains("acme"), "{detail}");

        // A rate limit is no grant.
        let mut limited = base();
        limited["rate_limits"] = json!([{ "requests_per_second": 1.0, "burst": 1 }]);
        let detail = policy_change_detail(&policy(base()), &policy(limited));
        assert_eq!(detail["sections_without_detail"], json!(["rate_limits"]));
        assert_eq!(detail["access_changes"], json!([]));
    }

    #[test]
    fn a_route_that_matches_more_or_falls_back_to_reporting_is_an_access_change() {
        let v1 = |prefix: &str, mode: Option<&str>| {
            let mut route = json!({
                "id": "reports",
                "methods": ["GET"],
                "path_prefix": prefix,
                "permission": "data:read"
            });
            if let Some(mode) = mode {
                route["enforcement_mode"] = json!(mode);
            }
            policy(json!({
                "schema_version": "1.0.0",
                "default_action": "deny",
                "enforcement_mode": "shadow",
                "roles": { "reader": { "permissions": ["data:read"] } },
                "routes": [route],
                "rules": []
            }))
        };
        // The same route, the same permission, a wider prefix.
        let detail =
            policy_change_detail(&v1("/public", Some("enforce")), &v1("/", Some("enforce")));
        assert_eq!(
            codes(&detail),
            [("route_matches_differently".to_owned(), 1)]
        );
        // Dropping the route's own "enforce" leaves it to the policy's shadow mode.
        let detail = policy_change_detail(&v1("/public", Some("enforce")), &v1("/public", None));
        assert_eq!(codes(&detail), [("route_only_reports".to_owned(), 1)]);
    }

    #[test]
    fn a_long_list_of_ids_is_capped_and_says_so() {
        let mut after = base();
        let rules: Vec<Value> = (0..60)
            .map(
                |index| json!({ "id": format!("rule-{index:02}"), "path": "/x", "action": "deny" }),
            )
            .collect();
        after["rules"] = json!(rules);
        let detail = policy_change_detail(&policy(base()), &policy(after));
        assert_eq!(detail["rules"]["added"], 60);
        assert_eq!(
            detail["rules"]["added_ids"].as_array().expect("ids").len(),
            MAX_IDS
        );
        assert_eq!(detail["truncated"], true);
        assert_eq!(bounded(&"é".repeat(200)).len(), MAX_ID_BYTES);
    }
}
