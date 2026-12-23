//! `GET /v1{ADMIN_PREFIX}/setup/status` (issue #242; ADR-0008, "Setup
//! Center"): what is left to do before this gateway is ready for production,
//! and which configuration actions it offers this caller.
//!
//! Every check is decided here from the configuration this process serves,
//! its policy and its ledger, never from anything the caller sends. A check is
//! advice: a gateway that serves already passed its compiler. The answer holds
//! fixed identifiers only, never a setting's value, a name or a path.
use super::*;
use crate::config::bundle::MountDrift;
use gateway_config::capabilities::{
    self, OPERATION_EXPORT, OPERATION_PLAN, OPERATION_ROLLBACK, OPERATION_STAGE, OPERATION_VALIDATE,
};
use gateway_config::revisions::ADMIN_CONFIG_WRITE;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetupStatus {
    source_mode: &'static str,
    /// In a fixed order.
    checks: Vec<SetupCheck>,
    actions: SetupActions,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct SetupCheck {
    id: &'static str,
    /// `pass`, `warning` or `skipped`, which never counts as `pass`.
    status: &'static str,
    /// Why it did not pass; `passed` when it did.
    reason: &'static str,
}

/// Whether this gateway's source mode has the operation and the caller holds
/// the permission it always needs. A recorded change can need more: the
/// permissions of the sections it touches, which its plan names.
#[derive(Serialize)]
struct SetupActions {
    validate: bool,
    export: bool,
    plan: bool,
    stage: bool,
    rollback: bool,
}

/// `admin:config:read`.
pub(super) async fn setup_status_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(SETUP_STATUS_ADMIN_ROUTE);
    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let rbac = match authorize_config(&state, &principal, ADMIN_CONFIG_READ_PERMISSION) {
        Ok(rbac) => rbac,
        Err(response) => return *response,
    };
    let restart_pending = match read_ledger(&state, |ledger| ledger.state()).await {
        Ok(pointer) => pointer.map(|pointer| pointer.restart_pending()),
        Err(response) => return *response,
    };
    let mode = source_mode(&state);
    let offered = capabilities::GatewayCapabilities::serving(env!("CARGO_PKG_VERSION"), mode);
    let may = |operation: &str, permissions: &[&str]| {
        offered.supports_operation(operation)
            && permissions
                .iter()
                .all(|permission| rbac.principal_has_permission(&principal, permission))
    };
    no_store(SetupStatus {
        source_mode: mode.as_str(),
        checks: checks(&state.config, &rbac.current_policy(), restart_pending),
        actions: SetupActions {
            validate: may(OPERATION_VALIDATE, &[ADMIN_CONFIG_VALIDATE_PERMISSION]),
            export: may(
                OPERATION_EXPORT,
                &[
                    ADMIN_CONFIG_EXPORT_PERMISSION,
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_TOOLS_READ_PERMISSION,
                ],
            ),
            plan: may(OPERATION_PLAN, &[ADMIN_CONFIG_VALIDATE_PERMISSION]),
            stage: may(OPERATION_STAGE, &[ADMIN_CONFIG_WRITE]),
            rollback: may(OPERATION_ROLLBACK, &[ADMIN_CONFIG_WRITE]),
        },
    })
}

/// `restart_pending` is `None` outside ledger mode.
fn checks(
    config: &config::Config,
    policy: &rbac::Policy,
    restart_pending: Option<bool>,
) -> Vec<SetupCheck> {
    let https = |url: &str| url.trim().to_ascii_lowercase().starts_with("https://");
    let wildcard = |role: &rbac::policy::RoleEntry| role.permissions.iter().any(|one| one == "*");
    let cluster = config.state_backend == config::StateBackend::Postgres;
    let routed = config.upstream_url.is_some()
        || !config.upstream_routes.is_empty()
        || !config.mcp_upstream_servers.is_empty();
    vec![
        check(
            "authentication",
            config.auth_enabled && config.auth_mode == config::AuthMode::Required,
            "authentication_not_required",
        ),
        check(
            "identity_provider",
            !config.auth_providers.is_empty(),
            "identity_provider_not_configured",
        ),
        check(
            "admin_login",
            config.admin_login_provider.is_some(),
            "admin_login_not_configured",
        ),
        match &config.gateway_public_url {
            None => check("public_url", false, "public_url_not_configured"),
            Some(url) => check("public_url", https(url), "public_url_not_https"),
        },
        check(
            "policy_default_deny",
            policy.default_action == rbac::policy::DefaultAction::Deny,
            "policy_default_allow",
        ),
        check(
            "policy_enforced",
            policy.enforcement_mode == rbac::policy::EnforcementMode::Enforce,
            "policy_shadow_mode",
        ),
        check(
            "policy_roles",
            !policy.roles.values().any(wildcard),
            "policy_wildcard_role",
        ),
        check("csrf", config.csrf_enabled, "csrf_disabled"),
        check(
            "private_egress",
            config.egress_deny_private_ips,
            "private_egress_allowed",
        ),
        check(
            "audit_durability",
            config.audit_durability == config::AuditDurability::Required,
            "audit_best_effort",
        ),
        check(
            "audit_storage",
            cluster || config.audit_sqlite_path.is_some(),
            "audit_not_stored",
        ),
        match routed {
            true => check("upstream", true, ""),
            // Connections bring their own upstreams, which are not counted here.
            false if cluster || config.connections_sqlite_path.is_some() => SetupCheck {
                id: "upstream",
                status: "skipped",
                reason: "connections_not_checked",
            },
            false => check("upstream", false, "upstream_not_configured"),
        },
        configuration_active(
            restart_pending,
            config.bundle.as_ref().and_then(|bundle| bundle.drift()),
        ),
    ]
}

/// Whether a restart would serve anything else: a staged revision in ledger
/// mode, or another mounted bundle in bundle mode.
fn configuration_active(restart_pending: Option<bool>, drift: Option<MountDrift>) -> SetupCheck {
    let id = "configuration_active";
    match (restart_pending, drift) {
        (Some(pending), _) => check(id, !pending, "restart_pending"),
        (None, Some(MountDrift::Unreadable)) => check(id, false, "mounted_bundle_unreadable"),
        (None, Some(drift)) => check(id, drift == MountDrift::None, "mounted_bundle_changed"),
        (None, None) => SetupCheck {
            id,
            status: "skipped",
            reason: "environment_mode",
        },
    }
}

fn check(id: &'static str, passed: bool, otherwise: &'static str) -> SetupCheck {
    let (status, reason) = if passed {
        ("pass", "passed")
    } else {
        ("warning", otherwise)
    };
    SetupCheck { id, status, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(
        config: &config::Config,
        policy: &rbac::Policy,
        pending: Option<bool>,
    ) -> Vec<&'static str> {
        checks(config, policy, pending)
            .into_iter()
            .filter(|check| check.status != "pass")
            .map(|check| check.reason)
            .collect()
    }

    fn policy(text: &str) -> rbac::Policy {
        serde_json::from_str(text).expect("a policy")
    }

    #[test]
    fn a_production_configuration_leaves_nothing_to_do() {
        let settings = [
            (
                "AUTH_PROVIDERS",
                r#"[{"name":"corporate","type":"jwt","issuer":"https://idp.example.test","jwks_url":"https://idp.example.test/jwks","audience":"admin","client_id":"admin","client_secret":"zqcanary","redirect_uri":"https://gateway.example.test/v1/admin/auth/callback"}]"#,
            ),
            ("ADMIN_LOGIN_PROVIDER", "corporate"),
            ("GATEWAY_PUBLIC_URL", "https://gateway.example.test"),
            ("AUDIT_SQLITE_PATH", "/zqcanary/audit.sqlite3"),
            ("UPSTREAM_URL", "https://api.example.test"),
        ];
        let config = config::Config::from_env_vars(|name| {
            settings
                .iter()
                .find(|(set, _)| *set == name)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(std::env::VarError::NotPresent)
        })
        .expect("the environment compiles");
        let strict = policy(
            r#"{"schema_version":"0.1.0","default_action":"deny","roles":{"zqcanary":{"permissions":["admin:config:read"]}}}"#,
        );
        assert_eq!(failing(&config, &strict, Some(false)), [""; 0]);
        assert_eq!(failing(&config, &strict, Some(true)), ["restart_pending"]);
        assert_eq!(failing(&config, &strict, None), ["environment_mode"]);
        let shown = serde_json::to_string(&checks(&config, &strict, None)).expect("JSON");
        assert!(!shown.contains("zqcanary") && !shown.contains("example.test"));
    }

    #[test]
    fn a_configuration_a_restart_would_replace_is_named() {
        for (pending, drift, reason) in [
            (Some(false), None, "passed"),
            (Some(true), None, "restart_pending"),
            (None, Some(MountDrift::None), "passed"),
            (None, Some(MountDrift::Changed), "mounted_bundle_changed"),
            (
                None,
                Some(MountDrift::Unreadable),
                "mounted_bundle_unreadable",
            ),
            (None, None, "environment_mode"),
        ] {
            assert_eq!(configuration_active(pending, drift).reason, reason);
        }
    }

    #[test]
    fn each_weakened_control_is_named() {
        let settings = [
            ("AUTH_ENABLED", "false"),
            ("CSRF_ENABLED", "false"),
            ("EGRESS_DENY_PRIVATE_IPS", "false"),
            ("AUDIT_DURABILITY", "best_effort"),
            ("GATEWAY_PUBLIC_URL", "http://localhost:8080"),
        ];
        let config = config::Config::from_env_vars(|name| {
            settings
                .iter()
                .find(|(set, _)| *set == name)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(std::env::VarError::NotPresent)
        })
        .expect("the environment compiles");
        let loose = policy(
            r#"{"schema_version":"0.1.0","default_action":"allow","enforcement_mode":"shadow","roles":{"all":{"permissions":["*"]}}}"#,
        );
        assert_eq!(
            failing(&config, &loose, None),
            [
                "authentication_not_required",
                "identity_provider_not_configured",
                "admin_login_not_configured",
                "public_url_not_https",
                "policy_default_allow",
                "policy_shadow_mode",
                "policy_wildcard_role",
                "csrf_disabled",
                "private_egress_allowed",
                "audit_best_effort",
                "audit_not_stored",
                "upstream_not_configured",
                "environment_mode",
            ]
        );
    }
}
