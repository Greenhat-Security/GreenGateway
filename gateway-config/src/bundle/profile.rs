//! The invariants a deployment profile enforces (ADR-0008,
//! "Initialization profiles").
//!
//! `production` requires a deny-by-default policy that enforces its
//! decisions, with no role granting the `*` wildcard permission. It also
//! requires enforced authentication, private address blocking, CSRF
//! protection and durable audit delivery. `migration`
//! permits each of those compatibility behaviors only when the deployment
//! document lists its [`Compatibility`] code under
//! `spec.compatibility.acknowledged`; an acknowledged behavior is then
//! reported as a warning instead of an error, so every report still shows
//! it. No other profile may acknowledge one (the deployment reader refuses
//! the list there). Development listeners are checked for loopback binds by
//! the listener compiler.
//!
//! They apply to a policy the bundle supplies, once it has passed its
//! published schema, so every member read here has its schema type. A policy
//! left to the server's store is checked where the store is. Role names are
//! policy values, so a wildcard role is reported at `/roles` and the line of
//! its `*`, never by name.

use super::{
    diagnostic::{BundleDiagnostic, Code, Pointer},
    document::{member, Manifest, Profile, ResourceSource},
    settings::{at_setting, SettingValue, Settings},
    source::FileName,
    syntax::{Node, Value},
};

/// A compatibility behavior a `migration` deployment document may keep by
/// acknowledging it (ADR-0008, "Initialization profiles"). The list is
/// closed: a behavior the reader does not enforce as an invariant has no
/// code to acknowledge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Compatibility {
    PolicyDefaultAllow,
    PolicyShadowMode,
    WildcardRole,
    AuthDisabled,
    AuthObserveOnly,
    PrivateEgressAllowed,
    CsrfDisabled,
    AuditBestEffort,
    AuthExemptionsBroadened,
    RbacExemptionsBroadened,
    CsrfExemptionsBroadened,
}

impl Compatibility {
    /// Every behavior, in canonical order.
    pub(crate) const ALL: &'static [Self] = &[
        Self::PolicyDefaultAllow,
        Self::PolicyShadowMode,
        Self::WildcardRole,
        Self::AuthDisabled,
        Self::AuthObserveOnly,
        Self::PrivateEgressAllowed,
        Self::CsrfDisabled,
        Self::AuditBestEffort,
        Self::AuthExemptionsBroadened,
        Self::RbacExemptionsBroadened,
        Self::CsrfExemptionsBroadened,
    ];

    /// Its code in `spec.compatibility.acknowledged`: the reason segment of
    /// the diagnostic it relaxes.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDefaultAllow => "policy_default_allow",
            Self::PolicyShadowMode => "policy_shadow_mode",
            Self::WildcardRole => "wildcard_role",
            Self::AuthDisabled => "auth_disabled",
            Self::AuthObserveOnly => "auth_observe_only",
            Self::PrivateEgressAllowed => "private_egress_allowed",
            Self::CsrfDisabled => "csrf_disabled",
            Self::AuditBestEffort => "audit_best_effort",
            Self::AuthExemptionsBroadened => "auth_exemptions_broadened",
            Self::RbacExemptionsBroadened => "rbac_exemptions_broadened",
            Self::CsrfExemptionsBroadened => "csrf_exemptions_broadened",
        }
    }

    /// The profile diagnostic an acknowledgment turns into a warning.
    pub(crate) fn code(self) -> Code {
        match self {
            Self::PolicyDefaultAllow => Code::PolicyDefaultAllow,
            Self::PolicyShadowMode => Code::PolicyShadowMode,
            Self::WildcardRole => Code::PolicyWildcardRole,
            Self::AuthDisabled => Code::AuthDisabled,
            Self::AuthObserveOnly => Code::AuthObserveOnly,
            Self::PrivateEgressAllowed => Code::PrivateEgressAllowed,
            Self::CsrfDisabled => Code::CsrfDisabled,
            Self::AuditBestEffort => Code::AuditBestEffort,
            Self::AuthExemptionsBroadened => Code::AuthExemptionsBroadened,
            Self::RbacExemptionsBroadened => Code::RbacExemptionsBroadened,
            Self::CsrfExemptionsBroadened => Code::CsrfExemptionsBroadened,
        }
    }
}

/// A deployment's profile and the compatibility behaviors it acknowledges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProfileRules {
    pub(crate) profile: Profile,
    pub(crate) acknowledged: Vec<Compatibility>,
}

impl ProfileRules {
    /// A migration acknowledgment downgrades only its own profile diagnostic.
    fn diagnostic(&self, diagnostic: BundleDiagnostic) -> BundleDiagnostic {
        if self.profile == Profile::Migration
            && self
                .acknowledged
                .iter()
                .any(|behavior| behavior.code() == diagnostic.code)
        {
            diagnostic.warning()
        } else {
            diagnostic
        }
    }
}

/// Apply the profile to explicit deployment settings. Absent values take the
/// catalog defaults, which enforce these controls. A development profile
/// can relax these controls only on its loopback listeners.
pub(crate) fn deployment(
    rules: &ProfileRules,
    settings: &Settings,
    document: &serde_json::Value,
    node: &Node,
    file: &FileName,
    diagnostics: &mut Vec<BundleDiagnostic>,
) {
    provider_transports(rules.profile, settings, node, file, diagnostics);
    if rules.profile == Profile::Development {
        return;
    }
    use crate::compiler::semantic_diff::{broadened_profile_exemptions, ExemptionList};
    for (list, path) in broadened_profile_exemptions(document) {
        let code = match list {
            ExemptionList::Authentication => Code::AuthExemptionsBroadened,
            ExemptionList::Authorization => Code::RbacExemptionsBroadened,
            ExemptionList::Csrf => Code::CsrfExemptionsBroadened,
        };
        diagnostics.push(rules.diagnostic(at_setting(code, file, node, path.split('/').skip(1))));
    }
    for setting in &settings.values {
        use crate::compiler::{
            AUDIT_DURABILITY, AUTH_ENABLED, AUTH_MODE, CSRF_ENABLED, EGRESS_DENY_PRIVATE_IPS,
        };
        let code = match (setting.field.environment, &setting.value) {
            (AUTH_ENABLED, SettingValue::Boolean(false)) => Code::AuthDisabled,
            (AUTH_MODE, SettingValue::Word("observe")) => Code::AuthObserveOnly,
            (EGRESS_DENY_PRIVATE_IPS, SettingValue::Boolean(false)) => Code::PrivateEgressAllowed,
            (CSRF_ENABLED, SettingValue::Boolean(false)) => Code::CsrfDisabled,
            (AUDIT_DURABILITY, SettingValue::Word("best_effort")) => Code::AuditBestEffort,
            _ => continue,
        };
        let path = setting.field.document_path().unwrap_or("/spec");
        diagnostics.push(rules.diagnostic(at_setting(code, file, node, path.split('/').skip(1))));
    }
}

/// Only a cookie introspector or the selected interactive login provider
/// receives a credential. A JWT issuer used just as a claim can be an opaque ID.
fn provider_transports(
    profile: Profile,
    settings: &Settings,
    document: &Node,
    file: &FileName,
    diagnostics: &mut Vec<BundleDiagnostic>,
) {
    fn field<'n>(node: &'n Node, key: &str) -> Option<&'n Node> {
        member(node.as_object()?, key)
    }
    let providers = ["spec", "authentication", "providers"]
        .into_iter()
        .try_fold(document, field);
    let Some(providers) = providers else { return };
    let login = settings
        .values
        .iter()
        .find_map(|setting| match &setting.value {
            SettingValue::Text(name)
                if setting.field.environment == crate::compiler::ADMIN_LOGIN_PROVIDER =>
            {
                Some(name.trim())
            }
            _ => None,
        });
    let pointer = Pointer::root()
        .member("spec")
        .member("authentication")
        .member("providers");
    for (index, provider) in elements(providers).iter().enumerate() {
        let kind = field(provider, "type").and_then(Node::as_str);
        let name = field(provider, "name")
            .and_then(Node::as_str)
            .map(str::trim);
        let checked: &[_] = match kind {
            Some("cookie_session") => &["introspection_url"],
            Some("jwt") if login.is_some() && name == login => &["issuer", "jwks_url"],
            _ => continue,
        };
        for key in checked {
            let Some(endpoint) = field(provider, key) else {
                continue;
            };
            let Some(value) = endpoint.as_str() else {
                continue;
            };
            if !crate::compiler::identity_endpoint_allowed(value, profile == Profile::Development) {
                diagnostics.push(BundleDiagnostic::at(
                    Code::ProviderTransport,
                    file,
                    pointer.index(index).member(key),
                    Some(endpoint.position),
                ));
            }
        }
    }
}

/// Refuses a manifest whose policy or tools document has no writer, or two. A
/// standalone gateway keeps no store of its own for either, so `source:
/// server` names an authority that does not exist there, and a profile that
/// requires a deny-by-default policy is not met by none. A cluster's
/// PostgreSQL control planes write both, so its bundle may bring neither.
pub(crate) fn resource_authority(
    rules: &ProfileRules,
    cluster: bool,
    manifest: &Manifest,
    diagnostics: &mut Vec<BundleDiagnostic>,
) {
    let resources = Pointer::root().member("spec").member("resources");
    let file = FileName::manifest();
    for (name, source) in [("policy", &manifest.policy), ("tools", &manifest.tools)] {
        let unsupported = match source {
            Some(ResourceSource::Server) => !cluster,
            Some(ResourceSource::Bundle { .. }) => cluster,
            None => false,
        };
        if unsupported {
            diagnostics.push(BundleDiagnostic::at(
                Code::SourceUnsupported,
                &file,
                resources.member(name).member("source"),
                None,
            ));
        }
    }
    if !cluster && manifest.policy.is_none() && rules.profile != Profile::Development {
        diagnostics.push(rules.diagnostic(BundleDiagnostic::at(
            Code::PolicyDefaultAllow,
            &file,
            resources,
            None,
        )));
    }
}

/// Reports every profile invariant the policy document `node` breaks: as an
/// error, or as a warning when the deployment acknowledges the behavior.
pub(crate) fn policy(
    rules: &ProfileRules,
    node: &Node,
    file: &FileName,
    diagnostics: &mut Vec<BundleDiagnostic>,
) {
    if rules.profile == Profile::Development {
        return;
    }
    let report = |diagnostics: &mut Vec<BundleDiagnostic>, code, pointer, node: &Node| {
        let diagnostic = BundleDiagnostic::at(code, file, pointer, Some(node.position));
        diagnostics.push(rules.diagnostic(diagnostic));
    };
    let root = Pointer::root();
    for member in node.as_object().unwrap_or_default() {
        match member.key.as_str() {
            // An absent `default_action` is `deny`, and an absent
            // `enforcement_mode` is `enforce`.
            "default_action" if member.value.as_str() == Some("allow") => report(
                diagnostics,
                Code::PolicyDefaultAllow,
                root.member("default_action"),
                &member.value,
            ),
            "enforcement_mode" if member.value.as_str() == Some("shadow") => report(
                diagnostics,
                Code::PolicyShadowMode,
                root.member("enforcement_mode"),
                &member.value,
            ),
            "routes" => {
                for (index, route) in elements(&member.value).iter().enumerate() {
                    let shadow = route.as_object().unwrap_or_default().iter().find(|field| {
                        field.key == "enforcement_mode" && field.value.as_str() == Some("shadow")
                    });
                    if let Some(field) = shadow {
                        report(
                            diagnostics,
                            Code::PolicyShadowMode,
                            root.member("routes")
                                .index(index)
                                .member("enforcement_mode"),
                            &field.value,
                        );
                    }
                }
            }
            "roles" => {
                for role in member.value.as_object().unwrap_or_default() {
                    let wildcard = role
                        .value
                        .as_object()
                        .unwrap_or_default()
                        .iter()
                        .filter(|field| field.key == "permissions")
                        .flat_map(|field| elements(&field.value))
                        .find(|permission| permission.as_str() == Some("*"));
                    if let Some(permission) = wildcard {
                        report(
                            diagnostics,
                            Code::PolicyWildcardRole,
                            root.member("roles"),
                            permission,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn elements(node: &Node) -> &[Node] {
    match &node.value {
        Value::Array(items) => items,
        _ => &[],
    }
}
