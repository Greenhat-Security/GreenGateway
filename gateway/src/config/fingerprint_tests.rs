//! The static-configuration fingerprint of a compiled configuration (issue
//! #433, PR 2).
//!
//! The compiler's stage tests (`gateway_config::compiler`) hold its plans
//! free of printed secrets. The fingerprint is computed from the gateway's
//! `Config`, so the test that it ignores them is the gateway's, and so is
//! the test that the semantic diff's `coordinated_cutover` class (issue
//! #242, PR 9) follows it.

use std::env::VarError;

use gateway_config::{
    catalog::{self, DefaultValue, FieldType, StateBackends},
    compiler::semantic_diff::{plans, SETTINGS},
    semantic_diff::ChangeClass,
};

use super::into_config;

/// The static-configuration fingerprint -- the one digest of the
/// configuration, written to the membership roster and served by the
/// cluster status API -- is the same whatever the secrets are and wherever
/// they are kept, while the plans it is computed from do differ in them.
///
/// A route's upstream TLS material locators are deliberately part of it
/// (`ha::insert_route`: they decide which trust the route carries), so they
/// are held fixed here.
#[test]
fn the_fingerprint_is_the_same_whatever_the_secrets_and_their_locators_are() {
    let configuration = |tag: &str| -> Vec<(&'static str, String)> {
        vec![
            ("STATE_BACKEND", "postgres".to_owned()),
            ("DEPLOYMENT_ID", "deploy-prod-eu".to_owned()),
            ("DATABASE_URL_FILE", format!("/run/{tag}/database-url")),
            ("CONNECTION_SECRETS_ROOT", format!("/run/{tag}")),
            (
                "RATE_LIMIT_KEYRING",
                format!(r#"[{{"id":"rate","file":"{tag}-rate-key","role":"primary"}}]"#),
            ),
            (
                "ADMIN_LOGIN_KEYRING",
                format!(r#"[{{"id":"login","file":"{tag}-login-key","role":"primary"}}]"#),
            ),
            ("TLS_CERT_FILE", "/run/tls/data.crt".to_owned()),
            ("TLS_KEY_FILE", format!("/run/{tag}/data.key")),
            (
                "AUTH_PROVIDERS",
                format!(
                    r#"[{{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"{tag}-client-secret"}}]"#
                ),
            ),
            (
                "UPSTREAM_ROUTES",
                format!(
                    r#"[{{"id":"billing","path_prefix":"/billing","upstream_url":"https://billing.example.test","add_request_headers":{{"x-route-key":"{tag}-header-value"}}}}]"#
                ),
            ),
            (
                "CONNECTION_SECRET_ALIASES",
                format!(
                    r#"[{{"id":"billing","label":"Billing","source":{{"type":"environment","key":"{}_TOKEN"}}}}]"#,
                    tag.to_ascii_uppercase()
                ),
            ),
            (
                "CONNECTION_GCP_PROVIDER",
                format!(
                    r#"{{"profiles":[{{"id":"primary","audience":"//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gateway-pool/providers/gateway-provider","token_root":"/run/{tag}-tokens","token_file":"{tag}-token"}}],"aliases":[{{"id":"gcp-ledger","label":"Ledger","profile":"primary","project":"{tag}-project","secret":"{tag}-secret"}}]}}"#
                ),
            ),
        ]
    };
    let compiled = |tag: &str| {
        let fixture = configuration(tag);
        let fixture: Vec<(&str, &str)> = fixture
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        super::compile(|name| {
            fixture
                .iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(VarError::NotPresent)
        })
        .unwrap_or_else(|error| panic!("{tag}: {error}"))
    };
    let (first, second) = (compiled("zqcanary"), compiled("relocated"));
    assert_ne!(first, second, "the plans differ in their secrets");

    let (first, second) = (into_config(first), into_config(second));
    let fingerprint = crate::ha::static_config_fingerprint(&first);
    assert_eq!(fingerprint, crate::ha::static_config_fingerprint(&second));
    let rendered = format!("{fingerprint} {fingerprint:?}").to_ascii_lowercase();
    assert!(!rendered.contains("zqcanary"), "{rendered}");
}

/// A complete cluster-mode configuration.
const CLUSTER: &[(&str, &str)] = &[
    ("STATE_BACKEND", "postgres"),
    ("DEPLOYMENT_ID", "deploy-cutover"),
    (
        "DATABASE_URL_FILE",
        "/run/secrets/greengateway/database-url",
    ),
    ("CONNECTION_SECRETS_ROOT", "/run/secrets/greengateway"),
    (
        "RATE_LIMIT_KEYRING",
        r#"[{"id":"rl-primary","file":"rate-limit-key","role":"primary"}]"#,
    ),
];

/// A provider administrators can sign in with, and the keyring cluster mode
/// seals pending logins under.
const LOGIN_READY: &[(&str, &str)] = &[
    (
        "AUTH_PROVIDERS",
        r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"}]"#,
    ),
    (
        "ADMIN_LOGIN_KEYRING",
        r#"[{"id":"login","file":"login-key","role":"primary"}]"#,
    ),
];
const LOGIN: &[(&str, &str)] = &[("ADMIN_LOGIN_PROVIDER", "primary")];
const SESSIONS: &[(&str, &str)] = &[("ADMIN_SESSION_MODE", "cluster_postgres")];
/// Inert placeholder paths the compiler accepts for a TLS listener.
const TLS: &[(&str, &str)] = &[("TLS_CERT_FILE", "cert.pem"), ("TLS_KEY_FILE", "key.pem")];
const CLIENT_CERTIFICATES: &[(&str, &str)] = &[
    ("CLIENT_CERT_MODE", "optional"),
    ("CLIENT_CERT_CA_FILE", "/run/tls/client-ca.crt"),
    ("CLIENT_CERT_IDENTITY_SOURCE", "spiffe"),
];
const ADMIN_LISTENER: &[(&str, &str)] = &[
    ("ADMIN_LISTEN_ADDR", "127.0.0.1:9090"),
    ("ADMIN_TLS_CERT_FILE", "admin-cert.pem"),
    ("ADMIN_TLS_KEY_FILE", "admin-key.pem"),
];
const ADMIN_CLIENT_CERTIFICATES: &[(&str, &str)] = &[
    ("ADMIN_CLIENT_CERT_MODE", "optional"),
    ("ADMIN_CLIENT_CERT_CA_FILE", "/run/tls/admin-client-ca.crt"),
    ("CLIENT_CERT_IDENTITY_SOURCE", "spiffe"),
];
const AUTHORITY: &[(&str, &str)] = &[
    ("AUTHORITY_EVENT_SINK", "log"),
    ("AUTHORITY_PSEUDONYM_KEY_ALIAS", "pseudonym-a"),
];
const AUTHORITY_FILE: &[(&str, &str)] = &[
    ("AUTHORITY_EVENT_SINK", "file"),
    (
        "AUTHORITY_EVENT_FILE",
        "/var/log/greengateway/authority.jsonl",
    ),
    ("AUTHORITY_PSEUDONYM_KEY_ALIAS", "pseudonym-a"),
];

/// One change of `setting` against a cluster-mode configuration: the
/// settings both sides add to it, and the value the candidate sets. A
/// setting the table does not name changes as its catalog type allows: a
/// flag flips, a bounded number with a default moves by one, and a word
/// with a default becomes another.
fn sample(setting: &catalog::Field) -> Option<(Vec<(&'static str, &'static str)>, String)> {
    let named = |context: &[&[(&'static str, &'static str)]], value: &str| {
        Some((context.concat(), value.to_owned()))
    };
    match setting.environment {
        "LISTEN_ADDR" => named(&[], "127.0.0.1:8080"),
        "ADMIN_LISTEN_ADDR" => named(&[], "127.0.0.1:9090"),
        "GRPC_LISTEN_ADDR" => named(&[], "127.0.0.1:50051"),
        "TLS_CERT_FILE" => named(&[TLS], "other-cert.pem"),
        "TLS_KEY_FILE" => named(&[TLS], "other-key.pem"),
        "ADMIN_TLS_CERT_FILE" => named(&[ADMIN_LISTENER], "other-admin-cert.pem"),
        "ADMIN_TLS_KEY_FILE" => named(&[ADMIN_LISTENER], "other-admin-key.pem"),
        "CLIENT_CERT_IDENTITY_SOURCE" => named(&[TLS, CLIENT_CERTIFICATES], "uri"),
        "CLIENT_CERT_MODE" => named(&[TLS, CLIENT_CERTIFICATES], "required"),
        "CLIENT_CERT_CA_FILE" => named(&[TLS, CLIENT_CERTIFICATES], "/run/tls/other-ca.crt"),
        "CLIENT_CERT_CRL_FILE" => named(&[TLS, CLIENT_CERTIFICATES], "/run/tls/client.crl"),
        "ADMIN_CLIENT_CERT_MODE" => named(&[ADMIN_LISTENER, ADMIN_CLIENT_CERTIFICATES], "required"),
        "ADMIN_CLIENT_CERT_CA_FILE" => named(
            &[ADMIN_LISTENER, ADMIN_CLIENT_CERTIFICATES],
            "/run/tls/other-admin-ca.crt",
        ),
        "ADMIN_CLIENT_CERT_CRL_FILE" => named(
            &[ADMIN_LISTENER, ADMIN_CLIENT_CERTIFICATES],
            "/run/tls/admin.crl",
        ),
        "ADMIN_PREFIX" => named(&[], "/ops"),
        "ADMIN_LOGIN_PROVIDER" => named(&[LOGIN_READY], "primary"),
        "ADMIN_SESSION_MODE" => named(&[LOGIN_READY, LOGIN], "cluster_postgres"),
        "ADMIN_SESSION_TTL_SECS" => named(&[LOGIN_READY, LOGIN, SESSIONS], "7200"),
        "ADMIN_SESSION_IDLE_TIMEOUT_SECS" => named(&[LOGIN_READY, LOGIN, SESSIONS], "600"),
        "ADMIN_SESSION_MAX_ENTRIES" => named(&[LOGIN_READY, LOGIN, SESSIONS], "2048"),
        "GATEWAY_PUBLIC_URL" => named(&[], "https://gateway.example.test"),
        "AUDIT_LOG_FILE" => named(&[], "/var/log/greengateway/audit.jsonl"),
        "AUDIT_SQLITE_RETENTION_DAYS" | "AUDIT_POSTGRES_RETENTION_DAYS" => named(&[], "30"),
        "CONNECTION_SECRETS_ROOT" => named(&[], "/run/secrets/relocated"),
        "CONNECTION_SECRET_ALIASES" => named(
            &[],
            r#"[{"id":"billing","label":"Billing","source":{"type":"environment","key":"BILLING_TOKEN"}}]"#,
        ),
        "ADMIN_LOGIN_KEYRING" => named(
            &[LOGIN_READY, LOGIN],
            r#"[{"id":"login-next","file":"login-key","role":"primary"}]"#,
        ),
        "RATE_LIMIT_KEYRING" => named(
            &[],
            r#"[{"id":"rl-next","file":"rate-limit-key","role":"primary"}]"#,
        ),
        "CONNECTION_VAULT_PROVIDER" => named(
            &[],
            r#"{"profiles":[{"id":"prod","address":"https://vault.internal:8200","auth":{"type":"workload_jwt","mount":"kubernetes","role":"gateway","token_root":"/var/run/secrets/tokens","token_file":"vault-token"}}],"aliases":[]}"#,
        ),
        "CONNECTION_GCP_PROVIDER" => named(
            &[],
            r#"{"profiles":[{"id":"primary","audience":"//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gateway-pool/providers/gateway-provider","token_root":"/run/tokens","token_file":"gcp-token"}],"aliases":[]}"#,
        ),
        "CONNECTION_AZURE_PROVIDER" => named(
            &[],
            r#"{"profiles":[{"id":"azure-prod","tenant_id":"00000000-0000-0000-0000-000000000000","client_id":"00000000-0000-0000-0000-000000000000","auth":{"type":"workload_jwt","token_root":"/var/run/secrets/azure/tokens","token_file":"azure-token"}}],"aliases":[]}"#,
        ),
        "CONNECTION_AWS_PROVIDER" => named(
            &[],
            r#"{"profiles":[{"id":"prod","sts_endpoint":"https://sts.us-east-1.amazonaws.com","auth":{"type":"web_identity","role_arn":"arn:aws:iam::123456789012:role/greengateway-secrets-read","token_root":"/var/run/secrets/eks.amazonaws.com/serviceaccount","token_file":"token"}}],"aliases":[]}"#,
        ),
        "CONNECTION_KUBERNETES_PROVIDER" => named(
            &[],
            r#"{"profiles":[{"id":"k8s-prod","server":"https://kubernetes.internal:6443","ca_bundle_root":"/var/run/secrets/kubernetes.io/serviceaccount","ca_bundle_file":"ca.crt","auth":{"type":"projected_token","token_root":"/var/run/secrets/tokens","token_file":"k8s-token"}}],"aliases":[]}"#,
        ),
        "PAYLOAD_CAPTURE_SAMPLE_RATE" | "ERROR_RATE_SPIKE_SIGNAL_THRESHOLD" => named(&[], "0.5"),
        "VOLUME_OUTLIER_SIGNAL_THRESHOLD" => named(&[], "4.0"),
        "RATE_LIMIT_READ_RPS" => named(&[], "75.0"),
        "RATE_LIMIT_WRITE_RPS" => named(&[], "20.0"),
        "OPENAPI_SPEC_PATH" => named(&[], "/etc/greengateway/openapi.json"),
        "CORS_ALLOW_ORIGINS" => named(&[], "https://app.example.test"),
        "TRUSTED_PROXY_CIDRS" => named(&[], "10.0.0.0/8"),
        "TRUST_PROXY_HEADERS" => named(&[&[("TRUSTED_PROXY_CIDRS", "10.0.0.0/8")]], "true"),
        "RBAC_EXEMPT_PATHS" | "AUTH_EXEMPT_PATHS" | "CSRF_EXEMPT_PATHS" => named(&[], "/health"),
        "VALIDATION_ALLOWED_CONTENT_TYPES" => named(&[], "application/json,text/plain"),
        "AUTH_COOKIE_NAME" => named(&[], "other_session"),
        "JWT_JWKS_URL" => named(
            &[&[("JWT_AUDIENCE", "greengateway")]],
            "https://issuer.example.test/jwks",
        ),
        "JWT_ISSUER" => named(&[], "https://issuer.example.test"),
        "JWT_AUDIENCE" => named(&[], "greengateway"),
        "ROLES_CLAIM" => named(&[], "groups"),
        "AUTH_PROVIDERS" => named(
            &[],
            r#"[{"name":"partner","type":"jwt","audience":"greengateway","issuer":"https://partner.example.test"}]"#,
        ),
        "CSRF_COOKIE_NAME" => named(&[], "other_csrf"),
        "CSRF_HEADER_NAME" => named(&[], "x-other-csrf"),
        "CSRF_COOKIE_DOMAIN" => named(&[], "example.test"),
        "UPSTREAM_URL" => named(&[], "https://upstream.example.test"),
        "UPSTREAM_ROUTES" => named(
            &[],
            r#"[{"id":"billing","path_prefix":"/billing","upstream_url":"https://billing.example.test"}]"#,
        ),
        "MCP_UPSTREAM_SERVERS" => named(
            &[],
            r#"[{"name":"tools","url":"https://mcp.example.test/mcp"}]"#,
        ),
        "UPSTREAM_TIMEOUT_MS"
        | "UPSTREAM_RESPONSE_IDLE_TIMEOUT_MS"
        | "UPSTREAM_CONNECT_TIMEOUT_MS" => named(&[], "1234"),
        "EGRESS_ALLOWED_HOSTS" => named(&[], "api.example.test"),
        "EGRESS_NAT64_PREFIXES" => named(&[], "64:ff9b:1::/96"),
        "DEPLOYMENT_ID" => named(&[], "deploy-other"),
        "POLICY_EVIDENCE_SIGNING_KEY_ALIAS" => named(&[], "evidence-signer"),
        "DATABASE_URL_FILE" => named(&[], "/run/secrets/greengateway/other-database-url"),
        "DATABASE_TLS_CA_FILE" => named(&[], "/run/tls/database-ca.crt"),
        "AUTHORITY_EVIDENCE_DURABILITY" => named(&[AUTHORITY], "required"),
        // A sink needs a pseudonym key and a file sink its file
        // ([`alongside`]).
        "AUTHORITY_EVENT_SINK" => named(&[AUTHORITY], "file"),
        "AUTHORITY_EVENT_FORMAT" => named(&[AUTHORITY], "qualified_v1"),
        "AUTHORITY_EVENT_FILE" => named(
            &[AUTHORITY_FILE],
            "/var/log/greengateway/other-authority.jsonl",
        ),
        "AUTHORITY_PSEUDONYM_KEY_ALIAS" => named(&[AUTHORITY], "pseudonym-b"),
        "AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS" => named(&[AUTHORITY], "pseudonym-0"),
        _ => {
            let value = match (setting.field_type, setting.default) {
                (FieldType::Boolean, DefaultValue::Literal(default)) => {
                    (default != "true").to_string()
                }
                (FieldType::Integer(range), DefaultValue::Literal(default)) => {
                    let default: u64 = default.parse().ok()?;
                    if default < range.maximum {
                        default + 1
                    } else {
                        default - 1
                    }
                    .to_string()
                }
                (FieldType::Choice(words), DefaultValue::Literal(default)) => {
                    (*words.iter().find(|word| **word != default)?).to_owned()
                }
                _ => return None,
            };
            Some((Vec::new(), value))
        }
    }
}

/// What the candidate of a sample also sets, because the compiler refuses
/// the sampled change without it.
fn alongside(setting: &str) -> &'static [(&'static str, &'static str)] {
    match setting {
        "AUTHORITY_EVENT_SINK" => &[(
            "AUTHORITY_EVENT_FILE",
            "/var/log/greengateway/authority.jsonl",
        )],
        _ => &[],
    }
}

/// The compiled configuration `fixture` describes; a variable listed twice
/// takes its last value.
fn compiled_from(fixture: &[(&str, &str)]) -> Result<super::ConfigPlan, String> {
    super::compile(|name| {
        fixture
            .iter()
            .rev()
            .find(|(variable, _)| *variable == name)
            .map(|(_, value)| (*value).to_owned())
            .ok_or(VarError::NotPresent)
    })
    .map_err(|error| format!("{fixture:?} does not compile: {error}"))
}

/// ADR-0008 classes a fingerprinted change in cluster mode
/// `coordinated_cutover`: a replica whose static-configuration fingerprint
/// differs from a live member's is never admitted (ADR-0007), so the change
/// cannot roll. For every setting cluster mode reads, one change of it
/// against a cluster-mode configuration is classed a cutover exactly when it
/// moves `ha::static_config_fingerprint`. The diff's list of fingerprinted
/// settings is its own, so this is what holds it to the fingerprint: a
/// setting the fingerprint gains without the list, or the list names
/// without the fingerprint, fails here.
#[test]
fn the_diff_classes_a_cluster_change_a_cutover_exactly_when_it_moves_the_fingerprint() {
    let mut problems = Vec::new();
    let mut checked = 0;
    for field in SETTINGS {
        let setting = catalog::field(field.id).expect("every compared setting is in the catalog");
        // Cluster mode refuses the local stores, and the backend has no
        // other value in cluster mode: changing it leaves the mode.
        if setting.state_backends == StateBackends::Standalone || field.id == "STATE_BACKEND" {
            continue;
        }
        let Some((context, value)) = sample(setting) else {
            problems.push(format!("{} needs a sample change", field.id));
            continue;
        };
        let mut before = CLUSTER.to_vec();
        before.extend(context);
        let mut after = before.clone();
        after.push((field.id, value.as_str()));
        after.extend(alongside(field.id));
        let (before, after) = match (compiled_from(&before), compiled_from(&after)) {
            (Ok(before), Ok(after)) => (before, after),
            (Err(error), _) | (_, Err(error)) => {
                problems.push(format!("{}: {error}", field.id));
                continue;
            }
        };
        let diff = plans(&before, &after);
        if diff.is_empty() {
            problems.push(format!("{}: the sample changes nothing", field.id));
            continue;
        }
        let moved = crate::ha::static_config_fingerprint(&into_config(before))
            != crate::ha::static_config_fingerprint(&into_config(after));
        let classes: Vec<(&str, ChangeClass)> = diff
            .changes()
            .iter()
            .map(|change| (change.field(), change.class()))
            .collect();
        let cutover = classes
            .iter()
            .any(|(_, class)| *class == ChangeClass::CoordinatedCutover);
        // A cluster operation keeps its own procedure.
        let expected = moved && field.class != ChangeClass::ClusterOperation;
        if cutover != expected || (field.class == ChangeClass::ClusterOperation && !moved) {
            problems.push(format!(
                "{}: fingerprint moved {moved}, classes {classes:?}",
                field.id
            ));
        }
        checked += 1;
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // Every setting cluster mode reads but the backend itself.
    assert!(checked > 100, "{checked}");
}
