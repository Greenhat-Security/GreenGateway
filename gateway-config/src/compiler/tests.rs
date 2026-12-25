//! Unit tests of the compiler's own helpers and setting types, moved from
//! the gateway's `config_tests` with the code they test (issue #242).

use super::*;

#[test]
fn raw_auth_provider_config_debug_redacts_client_secret() {
    let secret = "raw-auth-provider-secret-value";
    let raw_with_secret: RawAuthProviderConfig = serde_json::from_str(&format!(
        r#"{{
                "name": "primary",
                "type": "jwt",
                "audience": "greengateway",
                "issuer": "https://issuer.example.test/",
                "jwks_url": "https://issuer.example.test/.well-known/jwks.json",
                "client_id": "admin-ui",
                "client_secret": "{secret}",
                "redirect_uri": "https://gateway.example.test/v1/admin/auth/callback"
            }}"#
    ))
    .expect("raw auth provider should parse");

    let output = format!("{:?}", raw_with_secret);

    assert!(!output.contains(secret));
    assert!(output.contains("<redacted>"));
    assert!(output.contains("client_secret"));

    let raw_without_secret: RawAuthProviderConfig = serde_json::from_str(
        r#"{
                "name": "primary",
                "type": "jwt",
                "audience": "greengateway",
                "issuer": "https://issuer.example.test/",
                "jwks_url": "https://issuer.example.test/.well-known/jwks.json",
                "client_id": "admin-ui",
                "redirect_uri": "https://gateway.example.test/v1/admin/auth/callback"
            }"#,
    )
    .expect("raw auth provider without secret should parse");

    let output_without_secret = format!("{:?}", raw_without_secret);

    assert!(output_without_secret.contains("client_secret: None"));
}

#[test]
fn parse_var_records_independent_problems() {
    let mut problems = Vec::new();

    let listen_addr = parse_var(
        "PRIMARY_LISTEN_ADDR",
        Ok("not-a-socket".to_owned()),
        "127.0.0.1:8080"
            .parse::<SocketAddr>()
            .expect("test default address should parse"),
        "socket address",
        &mut problems,
    );
    let enabled = parse_var(
        "FEATURE_ENABLED",
        Ok("maybe".to_owned()),
        false,
        "boolean",
        &mut problems,
    );

    assert_eq!(
        listen_addr,
        "127.0.0.1:8080"
            .parse::<SocketAddr>()
            .expect("test default address should parse")
    );
    assert!(!enabled);
    assert_eq!(problems.len(), 2);
    assert!(problems.iter().any(|problem| problem
            == "PRIMARY_LISTEN_ADDR must be a valid socket address, got 'not-a-socket': invalid socket address syntax"));
    assert!(problems.iter().any(|problem| problem
            == "FEATURE_ENABLED must be a valid boolean, got 'maybe': provided string was not `true` or `false`"));
}

/// What the stages make of `fixture` when a bundle holds a secret reference
/// at each of `slots`: the plan, built even when it is refused, and the
/// report.
fn compiled_with_slots(
    fixture: &[(&str, &str)],
    slots: &[(&'static str, &str)],
) -> (ConfigPlan, diagnostic::Report) {
    let slots = slots_of(slots);
    plan::compile_blocks(|name| fixture_value(fixture, name), false, &slots)
}

fn slots_of(slots: &[(&'static str, &str)]) -> plan::SecretSlots {
    let mut set = plan::SecretSlots::default();
    for (setting, pointer) in slots {
        set.insert(*setting, (*pointer).to_owned());
    }
    set
}

fn fixture_value(fixture: &[(&str, &str)], name: &str) -> Result<String, VarError> {
    fixture
        .iter()
        .find(|(variable, _)| *variable == name)
        .map(|(_, value)| (*value).to_owned())
        .ok_or(VarError::NotPresent)
}

fn refused_with(report: &diagnostic::Report, text: &str) -> bool {
    report
        .problems()
        .iter()
        .any(|problem| problem.contains(text))
}

const EXACTLY_ONE_DESTINATION: &str = "must set exactly one of connection_id, upstream_url";

#[test]
fn a_referenced_upstream_url_is_present_without_a_value() {
    let (mut plan, report) = compiled_with_slots(&[(UPSTREAM_URL, "")], &[(UPSTREAM_URL, "")]);
    assert!(report.is_empty(), "{:?}", report.problems());
    assert_eq!(plan.proxy.upstream_url.as_deref(), Some(""));

    plan.mark_bundle_sources(false, &std::collections::BTreeSet::new());
    let source = plan
        .provenance()
        .into_iter()
        .find(|provenance| provenance.setting == UPSTREAM_URL)
        .map(|provenance| provenance.source);
    assert_eq!(source, Some(stage::Source::Bundle));

    // Presence is enough for the rule that keeps the two routing sources
    // apart.
    let (_, report) = compiled_with_slots(
        &[
            (UPSTREAM_URL, ""),
            (
                UPSTREAM_ROUTES,
                r#"[{"path_prefix":"/billing","upstream_url":"https://billing.example.test"}]"#,
            ),
        ],
        &[(UPSTREAM_URL, "")],
    );
    assert!(report
        .rules()
        .contains(&diagnostic::ConfigRule::UpstreamRoutingSourcesExclusive));
}

#[test]
fn a_referenced_route_url_is_the_routes_one_destination() {
    let slot = [(UPSTREAM_ROUTES, "/0/upstream_url")];
    let (plan, report) = compiled_with_slots(
        &[(
            UPSTREAM_ROUTES,
            r#"[{"path_prefix":"/billing","upstream_url":""}]"#,
        )],
        &slot,
    );
    assert!(report.is_empty(), "{:?}", report.problems());
    assert_eq!(plan.proxy.upstream_routes.len(), 1);

    let (_, report) = compiled_with_slots(
        &[(
            UPSTREAM_ROUTES,
            r#"[{"id":"billing","path_prefix":"/billing","upstream_url":"","connection_id":"billing"}]"#,
        )],
        &slot,
    );
    assert!(
        refused_with(&report, EXACTLY_ONE_DESTINATION),
        "{:?}",
        report.problems()
    );

    // Only the delegation rule's HTTPS clause needs the value.
    let (_, report) = compiled_with_slots(
        &[(
            UPSTREAM_ROUTES,
            r#"[{"path_prefix":"/billing","upstream_url":"","forward_cookie_session":true}]"#,
        )],
        &slot,
    );
    assert!(
        refused_with(
            &report,
            "forward_cookie_session requires an explicit id and a non-root path_prefix"
        ),
        "{:?}",
        report.problems()
    );
    assert!(!refused_with(
        &report,
        "requires a single HTTPS upstream_url"
    ));
    assert!(!refused_with(&report, EXACTLY_ONE_DESTINATION));
}

#[test]
fn encoded_paths_cannot_be_allowed_on_a_route_reviewed_against_exact_paths() {
    const REFUSAL: &str = "allow_encoded_path cannot be combined with";
    let slot: [(&'static str, &str); 0] = [];
    let (_, report) = compiled_with_slots(
        &[(
            UPSTREAM_ROUTES,
            r#"[{"id":"files","path_prefix":"/files","upstream_url":"https://files.example","allow_encoded_path":true}]"#,
        )],
        &slot,
    );
    assert!(!refused_with(&report, REFUSAL), "{:?}", report.problems());

    let (_, report) = compiled_with_slots(
        &[(
            UPSTREAM_ROUTES,
            r#"[{"id":"pm","path_prefix":"/api/pm","upstream_url":"https://pm.example","forward_cookie_session":true,"allow_encoded_path":true}]"#,
        )],
        &slot,
    );
    assert!(refused_with(&report, REFUSAL), "{:?}", report.problems());
}

#[test]
fn a_referenced_route_url_skips_only_the_body_limit_destination() {
    const BODY_LIMIT: &str = "body_limit_profile requires the greenpm-owned cookie-session route";
    let route = |id: &str, url: &str| {
        format!(
            r#"[{{"id":"{id}","path_prefix":"/api/greenpm-owned","upstream_url":"{url}","forward_cookie_session":true,"body_limit_profile":"greenpm_research_v1"}}]"#
        )
    };
    let slot = [(UPSTREAM_ROUTES, "/0/upstream_url")];

    // The destination is unknown, so only its comparison is skipped.
    let referenced = route("greenpm-owned", "");
    let (_, report) = compiled_with_slots(&[(UPSTREAM_ROUTES, referenced.as_str())], &slot);
    assert!(
        !refused_with(&report, BODY_LIMIT),
        "{:?}",
        report.problems()
    );

    // The route's other conditions still apply to a referenced URL.
    let renamed = route("unrelated", "");
    let (_, report) = compiled_with_slots(&[(UPSTREAM_ROUTES, renamed.as_str())], &slot);
    assert!(refused_with(&report, BODY_LIMIT), "{:?}", report.problems());

    // A literal URL is still compared.
    let literal = route("greenpm-owned", "https://other.example.test");
    let (_, report) = compiled_with_slots(&[(UPSTREAM_ROUTES, literal.as_str())], &[]);
    assert!(refused_with(&report, BODY_LIMIT), "{:?}", report.problems());
}

#[test]
fn referenced_pool_and_mcp_urls_skip_only_their_url_rules() {
    let (plan, report) = compiled_with_slots(
        &[
            (
                UPSTREAM_ROUTES,
                r#"[{"id":"billing","path_prefix":"/billing","upstreams":[{"id":"primary","url":""}]}]"#,
            ),
            (MCP_UPSTREAM_SERVERS, r#"[{"name":"docs","url":""}]"#),
        ],
        &[
            (UPSTREAM_ROUTES, "/0/upstreams/0/url"),
            (MCP_UPSTREAM_SERVERS, "/0/url"),
        ],
    );
    assert!(report.is_empty(), "{:?}", report.problems());
    assert_eq!(plan.proxy.upstream_routes[0].upstreams.len(), 1);
    assert_eq!(plan.proxy.mcp_upstream_servers.len(), 1);

    // A client identity needs an https endpoint: a referenced endpoint's
    // scheme is unknown, so the clause is skipped for it alone.
    const CLIENT_IDENTITY: &str = "client_identity_pem_path requires an https endpoint URL";
    let with_identity = |url: &str| {
        format!(
            r#"[{{"id":"billing","path_prefix":"/billing","upstreams":[{{"id":"primary","url":"{url}","client_identity_pem_path":"/run/secrets/client.pem"}}]}}]"#
        )
    };
    let referenced = with_identity("");
    let (_, report) = compiled_with_slots(
        &[(UPSTREAM_ROUTES, referenced.as_str())],
        &[(UPSTREAM_ROUTES, "/0/upstreams/0/url")],
    );
    assert!(report.is_empty(), "{:?}", report.problems());
    let literal = with_identity("http://billing.example.test");
    let (_, report) = compiled_with_slots(&[(UPSTREAM_ROUTES, literal.as_str())], &[]);
    assert!(
        refused_with(&report, CLIENT_IDENTITY),
        "{:?}",
        report.problems()
    );

    let (_, report) = compiled_with_slots(
        &[(
            MCP_UPSTREAM_SERVERS,
            r#"[{"name":"docs","url":""},{"name":"docs","url":"","timeout_ms":0}]"#,
        )],
        &[
            (MCP_UPSTREAM_SERVERS, "/0/url"),
            (MCP_UPSTREAM_SERVERS, "/1/url"),
        ],
    );
    assert_eq!(
        report.problems(),
        [
            format!("{MCP_UPSTREAM_SERVERS}[1].name duplicates {MCP_UPSTREAM_SERVERS}[0].name"),
            format!("{MCP_UPSTREAM_SERVERS}[1].timeout_ms must be greater than 0"),
        ]
    );
}

/// An admin login provider whose every client member is set, with an empty
/// client secret where a bundle's reference stands.
const LOGIN_PROVIDER: &str = r#"{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"","redirect_uri":"https://management.example.test/v1/admin/auth/callback"}"#;

fn admin_login_refused(report: &diagnostic::Report) -> bool {
    report
        .rules()
        .contains(&diagnostic::ConfigRule::AdminLoginProviderUnusable)
}

#[test]
fn a_referenced_login_client_secret_satisfies_the_admin_login_rule() {
    let providers = format!("[{LOGIN_PROVIDER}]");
    let fixture = [
        (AUTH_PROVIDERS, providers.as_str()),
        (ADMIN_LOGIN_PROVIDER, "primary"),
    ];

    let (_, report) = compiled_with_slots(&fixture, &[]);
    assert!(refused_with(&report, "must set client_secret"));

    let (_, report) = compiled_with_slots(&fixture, &[(AUTH_PROVIDERS, "/0/client_secret")]);
    assert!(!admin_login_refused(&report), "{:?}", report.problems());
}

#[test]
fn the_login_client_secret_slot_follows_the_provider_name() {
    let other = LOGIN_PROVIDER
        .replace(r#""name":"primary""#, r#""name":"other""#)
        .replace("issuer.example.test", "other.example.test");
    let padded = LOGIN_PROVIDER.replace(r#""name":"primary""#, r#""name":"  primary ""#);
    let providers = format!("[{other},{padded}]");
    let fixture = [
        (AUTH_PROVIDERS, providers.as_str()),
        (ADMIN_LOGIN_PROVIDER, "primary"),
    ];

    // A reference on another provider is not the login provider's secret.
    let (_, report) = compiled_with_slots(&fixture, &[(AUTH_PROVIDERS, "/0/client_secret")]);
    assert!(
        refused_with(&report, "must set client_secret"),
        "{:?}",
        report.problems()
    );

    // The padded entry is the login provider by its trimmed name.
    let (_, report) = compiled_with_slots(&fixture, &[(AUTH_PROVIDERS, "/1/client_secret")]);
    assert!(!admin_login_refused(&report), "{:?}", report.problems());
}

#[test]
fn a_slot_never_receives_a_value() {
    // Every input that is not a slot carries the canary; every slot is empty.
    let providers = LOGIN_PROVIDER
        .replace("issuer.example.test", "issuer.example.test/zqcanary")
        .replace(r#""admin-ui""#, r#""zqcanary-admin""#)
        .replace("management.example.test", "zqcanary.example.test");
    let providers = format!("[{providers}]");
    let fixture = [
        (UPSTREAM_URL, ""),
        (
            UPSTREAM_ROUTES,
            r#"[{"id":"billing","path_prefix":"/billing","upstream_url":""},{"id":"zqcanary-orders","path_prefix":"/zqcanary","upstream_url":"https://zqcanary.example.test"}]"#,
        ),
        (AUTH_PROVIDERS, providers.as_str()),
        (ADMIN_LOGIN_PROVIDER, "primary"),
        (
            MCP_UPSTREAM_SERVERS,
            r#"[{"name":"docs","url":""},{"name":"zqcanary-search","url":"https://zqcanary.example.test/mcp?label=zqcanary"}]"#,
        ),
        // A refusal elsewhere, so that problems and diagnostics are made.
        (TRUST_PROXY_HEADERS, "true"),
    ];
    let slots = [
        (UPSTREAM_URL, ""),
        (UPSTREAM_ROUTES, "/0/upstream_url"),
        (AUTH_PROVIDERS, "/0/client_secret"),
        (MCP_UPSTREAM_SERVERS, "/0/url"),
    ];

    let (plan, report) = compiled_with_slots(&fixture, &slots);
    assert!(!report.is_empty());
    // The non-slot inputs were read...
    assert!(plan.proxy.upstream_routes[1]
        .upstream_url
        .contains("zqcanary"));
    assert!(plan.proxy.mcp_upstream_servers[1].url.contains("zqcanary"));
    assert!(plan.identity.auth_providers[0]
        .client_id
        .as_deref()
        .is_some_and(|id| id.contains("zqcanary")));
    // ...and no slot received a value from any of them.
    assert_eq!(plan.proxy.upstream_url.as_deref(), Some(""));
    assert_eq!(plan.proxy.upstream_routes[0].upstream_url, "");
    assert_eq!(plan.proxy.mcp_upstream_servers[0].url, "");
    assert_eq!(plan.identity.auth_providers[0].client_secret, None);

    let slots = slots_of(&slots);
    let error = plan::compile_source(|name| fixture_value(&fixture, name), false, &slots)
        .expect_err("trusted proxy headers without networks are refused");
    assert!(!error.diagnostics().is_empty());
    for problem in error.problems() {
        assert!(!problem.contains("zqcanary"), "{problem}");
    }
    assert!(!format!("{:?}", error.diagnostics()).contains("zqcanary"));
    assert!(!format!("{slots:?}").contains("zqcanary"));
}

/// Configuration problems go to the log, and these settings hold a client
/// secret, header values and URLs an operator may have put a password in.
#[test]
fn a_refused_setting_is_not_quoted_where_it_may_hold_a_secret() {
    for (setting, value) in [
        (UPSTREAM_URL, "https://svc:zqsecret/x@api.example.test"),
        (UPSTREAM_URL, "https://svc:zqsecret#1@api.example.test"),
        (GATEWAY_PUBLIC_URL, "https://svc:zqsecret/x@gw.example.test"),
        (
            UPSTREAM_ROUTES,
            r#"[{"path_prefix":"/a","upstream_url":"https://svc:zqsecret/x@api.example.test"}]"#,
        ),
        (
            MCP_UPSTREAM_SERVERS,
            r#"[{"name":"docs","url":"https://svc:zqsecret/x@api.example.test"}]"#,
        ),
        (AUTH_PROVIDERS, r#"["zqsecret"]"#),
        (
            UPSTREAM_ROUTES,
            r#"[{"path_prefix":"/a","add_request_headers":"zqsecret"}]"#,
        ),
        (MCP_UPSTREAM_SERVERS, r#"["zqsecret"]"#),
    ] {
        let error = compile(|name| {
            if name == setting {
                Ok(value.to_owned())
            } else {
                Err(VarError::NotPresent)
            }
        })
        .expect_err("the setting should be refused");
        let shown = error.to_string();
        assert!(shown.contains(setting), "{shown}");
        assert!(!shown.contains("zqsecret"), "{shown}");
    }
}

#[test]
fn a_refused_url_or_json_setting_still_says_what_is_wrong() {
    let mut problems = Vec::new();
    assert!(validate_upstream_url("URL", "https://", &mut problems).is_none());
    assert!(problems[0].contains("got 'https://'"), "{problems:?}");

    problems.clear();
    parse_upstream_routes(
        "ROUTES",
        Ok(r#"[{"path_prefix":"/a","upstream":"x"}]"#.to_owned()),
        &plan::SecretSlots::default(),
        &mut problems,
    );
    assert!(
        problems[0].contains("unknown field `upstream`"),
        "{problems:?}"
    );
}
