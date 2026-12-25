//! Direct firewall rules and the principal constraints a policy states:
//! their model and the authentication method names a policy may use.
//!
//! What a rule matches, and whether a principal satisfies a constraint, is
//! the gateway's to evaluate (`gateway/src/rbac/rule.rs` and `matcher.rs`).

use serde::{Deserialize, Deserializer, Serialize};

use super::conditions::Condition;
use super::element_metadata::ElementMetadata;

pub const AUTH_METHOD_BEARER_TOKEN: &str = "bearer_token";
pub const AUTH_METHOD_SESSION_COOKIE: &str = "session_cookie";
pub const AUTH_METHOD_SERVICE_TOKEN: &str = "service_token";
pub const AUTH_METHOD_CLIENT_CERTIFICATE: &str = "client_certificate";

/// Every auth method name a policy may name, in one place.
///
/// [`valid_auth_method_name`] is defined over this list rather than repeating
/// it, and `docs/schemas/policy.v0.schema.json` is checked against it, because
/// the three used to be three separate copies: adding
/// `client_certificate` to the parser and the admin UI while leaving the
/// published schema at three entries produced a name the gateway accepted, the
/// rule editor offered, and every operator's schema validation rejected.
pub const ALL_AUTH_METHOD_NAMES: &[&str] = &[
    AUTH_METHOD_BEARER_TOKEN,
    AUTH_METHOD_SESSION_COOKIE,
    AUTH_METHOD_SERVICE_TOKEN,
    AUTH_METHOD_CLIENT_CERTIFICATE,
];

/// Action applied by a first-match-wins firewall rule.
///
/// HTTP path rules normally run before, and take precedence over, the
/// routes/permission model. Host-qualified proxy fallback is the exception:
/// direct allow and shadow rules cannot authorize a selected virtual upstream,
/// a matching deny still blocks, and authorization must come from a host-bound
/// route rule. A first-matching shadow still records policy-authoring telemetry.
/// MCP tool-name rules are an additional restriction layered after per-tool
/// `allowed_roles`; an `Allow` or `Shadow` tool rule does not override a failed
/// role check. `Shadow` records a would-deny observation event while still
/// permitting the rule layer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Deny,
    Shadow,
}

/// Principal constraints for a firewall rule.
///
/// Non-empty fields are ANDed together: a principal must satisfy the role
/// constraint, the issuer constraint, the authentication-method constraint, and the principal-id
/// constraint when each is configured. Within one field, any listed value
/// matches. Empty fields are unconstrained, and a completely empty matcher
/// matches any caller, including unauthenticated requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalMatcher {
    /// Role names this rule matches. Empty means any role set.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Exact authenticated issuer or configured provider-boundary values this
    /// rule matches. Empty means any issuer.
    #[serde(default)]
    pub issuers: Vec<String>,
    /// Authentication methods this rule matches: "bearer_token",
    /// "session_cookie", or "service_token". Empty means any authentication
    /// method.
    #[serde(default)]
    pub auth_methods: Vec<String>,
    /// Exact principal user_id values this rule matches. Empty means any
    /// principal id.
    #[serde(default)]
    pub principal_ids: Vec<String>,
}

/// Dispatch class captured when a traffic-derived HTTP rule is authored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDispatchKind {
    Contextless,
    Legacy,
    Route,
}

/// Optional proxy-dispatch provenance for an HTTP firewall rule.
///
/// Presence binds a rule either to classified traffic with no selected proxy
/// dispatch, to the legacy fallback upstream at the configured origin, or to
/// a stable logical proxy route.
/// Omitting `dispatch` preserves the historical globally scoped behavior.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDispatchMatcher {
    pub kind: RuleDispatchKind,
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub upstream_origin: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub route_id: Option<String>,
}

impl RuleDispatchMatcher {
    pub fn contextless() -> Self {
        Self {
            kind: RuleDispatchKind::Contextless,
            upstream_origin: None,
            route_id: None,
        }
    }

    pub fn legacy(upstream_origin: String) -> Self {
        Self {
            kind: RuleDispatchKind::Legacy,
            upstream_origin: Some(upstream_origin),
            route_id: None,
        }
    }

    pub fn route(route_id: String) -> Self {
        Self {
            kind: RuleDispatchKind::Route,
            upstream_origin: None,
            route_id: Some(route_id),
        }
    }
}

impl PrincipalMatcher {
    /// Whether no constraint is set, so the matcher matches any caller.
    pub fn is_unconstrained(&self) -> bool {
        self.roles.is_empty()
            && self.issuers.is_empty()
            && self.auth_methods.is_empty()
            && self.principal_ids.is_empty()
    }
}

/// Direct firewall rule model for HTTP paths or exact MCP tool names.
///
/// Rules are stored in policy order and are intended to be evaluated with
/// first-match-wins semantics.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Optional stable identifier for audit/observation attribution and future
    /// rule-management APIs. When omitted, live evaluation falls back to the
    /// rule's array index.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Name, description, owner, status and tags for the people who maintain
    /// the policy (`super::element_metadata`). Never evaluated. Policy v1
    /// only: a 0.x document that sets it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ElementMetadata>,
    /// Whether this rule participates in live evaluation. Omitted legacy rules
    /// default to enabled.
    #[serde(default = "default_rule_enabled")]
    #[serde(skip_serializing_if = "is_default_rule_enabled")]
    pub enabled: bool,
    /// HTTP methods this rule matches. Empty or ["*"] matches any method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Absolute HTTP path pattern matched against the whole request path and
    /// fully rendered local tool HTTP operations before upstream egress.
    ///
    /// Syntax is segment-based and anchored, never substring-based. Literal
    /// segments match exactly and case-sensitively. `*` matches exactly one
    /// non-empty path segment. `**` matches zero or more complete path
    /// segments. `{name}` matches exactly one non-empty path segment and names
    /// the capture for future rule-preview/discovery UI; capture names use
    /// ASCII letters, digits, and `_`, and must start with a letter or `_`.
    #[serde(default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Whether the literal segments of `path` match without regard to ASCII
    /// letter case, so a deny rule on `/vault/**` also refuses `/Vault/keys`
    /// when the upstream treats the two as one resource. Off unless set.
    ///
    /// Only a deny rule on a path may set it: it can then only refuse more,
    /// never allow more. Only the 26 ASCII letters fold; nothing else is
    /// normalized, and wildcards and captures are unaffected.
    #[serde(default)]
    #[serde(skip_serializing_if = "is_false")]
    pub case_insensitive: bool,
    /// Exact MCP tool name this rule matches. Tool-name rules apply only to
    /// MCP tool calls and never to HTTP requests.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Optional dispatch provenance. `kind: "contextless"` restricts the rule
    /// to classified requests without proxy dispatch; `kind: "legacy"` also
    /// requires the configured fallback origin and excludes routed upstreams;
    /// `kind: "route"` binds to one stable logical proxy route ID.
    /// Omitted means any dispatch context for backward compatibility.
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub dispatch: Option<RuleDispatchMatcher>,
    /// Optional principal constraints. Empty or omitted means any principal,
    /// authenticated or not.
    #[serde(default)]
    pub principal: PrincipalMatcher,
    /// Optional typed conditions over request, principal and tool-call facts
    /// (`super::conditions`). Policy v1 only: a 0.x document that sets them is
    /// refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Condition>,
    pub action: RuleAction,
}

fn deserialize_present_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub fn default_rule_enabled() -> bool {
    true
}

fn is_default_rule_enabled(value: &bool) -> bool {
    *value
}

pub fn valid_auth_method_name(value: &str) -> bool {
    ALL_AUTH_METHOD_NAMES.contains(&value)
}
