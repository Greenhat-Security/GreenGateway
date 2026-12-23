use std::{
    collections::{BTreeMap, BTreeSet},
    env::VarError,
};

use super::{plans, FINGERPRINTED, SETTINGS};
use crate::{
    compiler::{inventory::CONFIG_INPUTS, plan, plan::ConfigPlan},
    semantic_diff::{
        Change, ChangeClass, Display, Effect, RiskCode, SemanticDiff, Severity, Shown,
    },
};

const CANARY: &str = "zqcanary";

type Fixture = BTreeMap<&'static str, &'static str>;

/// A strict starting point: loopback only, TLS 1.3 floor, one egress host,
/// a policy, an audit file, a discovery store, and required authority
/// evidence with the sink it needs (audit durability is `required` by
/// default).
fn base() -> Fixture {
    BTreeMap::from([
        ("LISTEN_ADDR", "127.0.0.1:8080"),
        ("AUTHORITY_EVIDENCE_DURABILITY", "required"),
        ("AUTHORITY_EVENT_SINK", "log"),
        ("AUTHORITY_PSEUDONYM_KEY_ALIAS", "pseudonym-a"),
        ("TLS_MIN_VERSION", "1.3"),
        ("EGRESS_ALLOWED_HOSTS", "api.example.test"),
        ("POLICY_FILE", "/etc/greengateway/policy.json"),
        ("AUDIT_LOG_FILE", "/var/log/greengateway/audit.jsonl"),
        (
            "DISCOVERY_SQLITE_PATH",
            "/var/lib/greengateway/discovery.db",
        ),
    ])
}

/// The fixture with `overrides` applied; `None` unsets the variable.
fn with(mut fixture: Fixture, overrides: &[(&'static str, Option<&'static str>)]) -> Fixture {
    for &(name, value) in overrides {
        match value {
            Some(value) => fixture.insert(name, value),
            None => fixture.remove(name),
        };
    }
    fixture
}

fn compiled(fixture: &Fixture) -> ConfigPlan {
    plan::compile(|name| {
        fixture
            .get(name)
            .map(|value| (*value).to_owned())
            .ok_or(VarError::NotPresent)
    })
    .unwrap_or_else(|error| panic!("{fixture:?} should compile: {error:?}"))
}

fn diff(base: &Fixture, candidate: &Fixture) -> SemanticDiff {
    plans(&compiled(base), &compiled(candidate))
}

fn codes(diff: &SemanticDiff) -> BTreeSet<&'static str> {
    diff.risks().into_iter().map(RiskCode::as_str).collect()
}

#[test]
fn exemption_risk_measures_coverage_of_the_served_paths() {
    for (field, before, after, effect) in [
        (
            "AUTH_EXEMPT_PATHS",
            "/admin",
            "/admin/assets",
            Effect::Tightened,
        ),
        (
            "RBAC_EXEMPT_PATHS",
            "/admin",
            "/admin,/admin/assets",
            Effect::Neutral,
        ),
        ("AUTH_EXEMPT_PATHS", "/admin/", "/admin", Effect::Loosened),
        ("RBAC_EXEMPT_PATHS", "/admin", "/adminx", Effect::Loosened),
        (
            "AUTH_EXEMPT_PATHS",
            "/health",
            "/health/x",
            Effect::Loosened,
        ),
        ("RBAC_EXEMPT_PATHS", "/health", "/health/", Effect::Loosened),
        (
            "CSRF_EXEMPT_PATHS",
            "/admin",
            "/admin/assets",
            Effect::Loosened,
        ),
    ] {
        let strict = base();
        let diff = diff(
            &with(strict.clone(), &[(field, Some(before))]),
            &with(strict, &[(field, Some(after))]),
        );
        let [change] = diff.changes() else {
            panic!("expected one change for {field}")
        };
        assert_eq!(change.effect(), effect, "{field} {before} -> {after}");
        assert_eq!(
            change.risks().contains(&RiskCode::ExemptionsBroadened),
            effect == Effect::Loosened
        );
        assert_eq!(change.display(), Display::Withheld);
    }
}

#[test]
fn profile_exemptions_follow_the_configured_admin_surface() {
    let document = |prefix, auth, rbac, csrf| {
        serde_json::json!({
            "spec": {
                "listeners": {"admin": {"prefix": prefix}},
                "authentication": {"exempt_paths": auth},
                "authorization": {"exempt_paths": rbac},
                "csrf": {"exempt_paths": csrf}
            }
        })
    };
    let safe = document(
        "/ops",
        vec!["/ops/assets", "/readyz", "/ops/assets"],
        vec![],
        vec!["/metrics", "/health"],
    );
    assert_eq!(super::broadened_profile_exemptions(&safe).count(), 0);
    // A probe used as the admin prefix still matches exactly in the middleware.
    let probe_prefix = document("/health", vec!["/health/ui"], vec![], vec![]);
    assert_eq!(
        super::broadened_profile_exemptions(&probe_prefix).count(),
        1
    );
    let mut changed = document(
        "/ops",
        vec!["/v1/ops/auth/login/child"],
        vec!["/v1/ops/auth/config"],
        vec!["/ops"],
    );
    let broadened = |doc: &serde_json::Value| {
        super::broadened_profile_exemptions(doc)
            .map(|(_, path)| path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        broadened(&changed),
        [
            "/spec/authentication/exempt_paths",
            "/spec/authorization/exempt_paths",
            "/spec/csrf/exempt_paths"
        ]
    );
    changed["spec"]["admin_login"] = serde_json::json!({"provider":"test"});
    assert_eq!(
        broadened(&changed),
        [
            "/spec/authorization/exempt_paths",
            "/spec/csrf/exempt_paths"
        ]
    );
    changed["spec"]["admin_sessions"] = serde_json::json!({"mode":"standalone_memory"});
    assert_eq!(broadened(&changed), ["/spec/csrf/exempt_paths"]);
    changed["spec"]["authentication"]["exempt_paths"] =
        serde_json::json!(["/admin/assets", "/opsx", "/health/private"]);
    assert_eq!(
        broadened(&changed),
        [
            "/spec/authentication/exempt_paths",
            "/spec/csrf/exempt_paths"
        ]
    );
}

fn fields(diff: &SemanticDiff) -> Vec<&'static str> {
    diff.changes().iter().map(|change| change.field()).collect()
}

#[test]
fn every_compiler_input_is_compared_exactly_once() {
    let ids: Vec<&str> = SETTINGS.iter().map(|field| field.id).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "a setting is listed twice");
    let inputs: BTreeSet<&str> = CONFIG_INPUTS.iter().copied().collect();
    assert_eq!(unique, inputs);
    // Only a change of state backend or deployment is a cluster operation.
    for field in SETTINGS {
        let expected = if matches!(field.id, "STATE_BACKEND" | "DEPLOYMENT_ID") {
            ChangeClass::ClusterOperation
        } else {
            ChangeClass::Restart
        };
        assert_eq!(field.class, expected, "{}", field.id);
    }
}

#[test]
fn a_configuration_has_no_change_against_itself_or_a_respelling() {
    assert!(diff(&Fixture::new(), &Fixture::new()).is_empty());
    assert!(diff(&base(), &base()).is_empty());
    let hosts = |hosts| with(base(), &[("EGRESS_ALLOWED_HOSTS", Some(hosts))]);
    let reordered = diff(
        &hosts("api.example.test,b.example.test"),
        &hosts("B.Example.test,api.example.test"),
    );
    assert!(reordered.is_empty(), "{:?}", fields(&reordered));
    // An unset upstream timeout inherits the egress one.
    let explicit = diff(
        &base(),
        &with(
            base(),
            &[
                ("EGRESS_TIMEOUT_MS", Some("30000")),
                ("UPSTREAM_TIMEOUT_MS", Some("30000")),
            ],
        ),
    );
    assert!(explicit.is_empty(), "{:?}", fields(&explicit));
    // Each durability mode spelled out as its default.
    let defaults = diff(
        &with(base(), &[("AUTHORITY_EVIDENCE_DURABILITY", None)]),
        &with(
            base(),
            &[
                ("AUTHORITY_EVIDENCE_DURABILITY", Some("best_effort")),
                ("AUTHORITY_EVENT_FORMAT", Some("delivery_v1")),
                ("AUDIT_DURABILITY", Some("required")),
            ],
        ),
    );
    assert!(defaults.is_empty(), "{:?}", fields(&defaults));
}

#[test]
fn authority_event_format_diff_shows_the_consumer_contract_change() {
    let negotiated = with(base(), &[("AUTHORITY_EVENT_FORMAT", Some("qualified_v1"))]);
    let change = diff(&base(), &negotiated);
    assert_eq!(fields(&change), ["AUTHORITY_EVENT_FORMAT"]);
    assert_eq!(change.changes()[0].effect(), Effect::Neutral);
    assert_eq!(
        change.changes()[0].display(),
        Display::Shown {
            before: Shown::Word("delivery_v1"),
            after: Shown::Word("qualified_v1"),
        }
    );
}

/// Settings to set (`Some`) or unset (`None`).
type Overrides = &'static [(&'static str, Option<&'static str>)];

/// A known weakening of the base: its overrides, the codes it must carry,
/// and whether undoing it is a pure tightening.
type Weakening = (Overrides, &'static [&'static str], bool);

/// Each weakening touches its own settings.
const WEAKENINGS: &[Weakening] = &[
    (
        &[("AUTH_ENABLED", Some("false"))],
        &["risk.auth_disabled"],
        true,
    ),
    (
        &[("AUTH_MODE", Some("observe"))],
        &["risk.auth_observe_only"],
        true,
    ),
    (
        &[(
            "EGRESS_ALLOWED_HOSTS",
            Some("api.example.test,more.example.test"),
        )],
        &["risk.egress_broadened"],
        true,
    ),
    (
        &[("EGRESS_DENY_PRIVATE_IPS", Some("false"))],
        &["risk.private_egress_allowed"],
        true,
    ),
    (
        &[("LISTEN_ADDR", Some("0.0.0.0:8080"))],
        &["risk.listener_exposed"],
        true,
    ),
    (
        &[("TLS_MIN_VERSION", Some("1.2"))],
        &["risk.tls_weakened"],
        true,
    ),
    (
        &[("CSRF_ENABLED", Some("false"))],
        &["risk.cookie_or_csrf_weakened"],
        true,
    ),
    (
        &[("CORS_ALLOW_ORIGINS", Some("https://app.example.test"))],
        &["risk.cors_broadened"],
        true,
    ),
    (
        &[(
            "AUTH_EXEMPT_PATHS",
            Some("/health,/livez,/startupz,/readyz,/version,/metrics,/open"),
        )],
        &["risk.exemptions_broadened"],
        false,
    ),
    (
        &[
            ("TRUST_PROXY_HEADERS", Some("true")),
            ("TRUSTED_PROXY_CIDRS", Some("10.0.0.0/8")),
        ],
        &["risk.trusted_proxies_changed"],
        true,
    ),
    (
        &[("AUDIT_DURABILITY", Some("best_effort"))],
        &["risk.evidence_not_required"],
        true,
    ),
    (
        &[("AUTHORITY_EVIDENCE_DURABILITY", Some("best_effort"))],
        &["risk.evidence_not_required"],
        true,
    ),
    (
        &[("AUDIT_LOG_FILE", None)],
        &["risk.audit_durability_reduced"],
        true,
    ),
    (
        &[("PAYLOAD_CAPTURE_ENABLED", Some("true"))],
        &["risk.data_exposure_increased"],
        true,
    ),
    (
        &[("MAX_BODY_SIZE", Some("10485760"))],
        &["risk.limits_loosened"],
        true,
    ),
    (
        &[("RATE_LIMIT_READ_RPS", Some("500.0"))],
        &["risk.limits_loosened"],
        true,
    ),
    // No policy is enforced, and no admin API is served without one.
    (
        &[("POLICY_FILE", None)],
        &[
            "risk.admin_access_path_removed",
            "risk.policy_default_allow",
        ],
        true,
    ),
    (
        &[("GATEWAY_PUBLIC_URL", Some("https://gateway.example.test"))],
        &["risk.public_origin_changed"],
        false,
    ),
];

#[test]
fn each_known_weakening_carries_its_code_and_undoing_it_carries_none() {
    for (overrides, expected, reversible) in WEAKENINGS {
        let weakened = with(base(), overrides);
        let forward = diff(&base(), &weakened);
        assert_eq!(
            codes(&forward),
            expected.iter().copied().collect::<BTreeSet<_>>(),
            "{overrides:?}: {:?}",
            fields(&forward)
        );
        for change in forward.changes() {
            assert_eq!(change.effect(), Effect::Loosened, "{}", change.field());
        }
        if *reversible {
            let back = diff(&weakened, &base());
            assert!(back.risks().is_empty(), "{overrides:?}: {:?}", codes(&back));
            for change in back.changes() {
                assert_eq!(change.effect(), Effect::Tightened, "{}", change.field());
            }
        }
    }
}

/// A small deterministic generator, so the property below needs no
/// dependency and fails the same way every time.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

#[test]
fn combined_weakenings_carry_every_code_and_risk_never_falls_as_more_are_applied() {
    let mut seeded = Seeded(0x9e37_79b9_7f4a_7c15);
    for _ in 0..40 {
        let mut order: Vec<usize> = (0..WEAKENINGS.len()).collect();
        for index in (1..order.len()).rev() {
            order.swap(index, (seeded.next() % (index as u64 + 1)) as usize);
        }
        let mut candidate = base();
        let mut expected = BTreeSet::new();
        let mut previous_severity = None;
        for &index in order.iter().take((seeded.next() % 6 + 1) as usize) {
            let (overrides, codes_of_step, _) = WEAKENINGS[index];
            candidate = with(candidate, overrides);
            expected.extend(codes_of_step.iter().copied());
            let combined = diff(&base(), &candidate);
            assert_eq!(codes(&combined), expected, "{:?}", fields(&combined));
            assert!(combined.severity() >= previous_severity);
            previous_severity = combined.severity();
        }
    }
}

#[test]
fn authentication_egress_and_policy_weakenings_are_high() {
    for (name, value) in [
        ("AUTH_ENABLED", Some("false")),
        ("AUTH_MODE", Some("observe")),
        ("EGRESS_DENY_PRIVATE_IPS", Some("false")),
        ("POLICY_FILE", None),
    ] {
        let weakened = diff(&base(), &with(base(), &[(name, value)]));
        assert_eq!(weakened.severity(), Some(Severity::High), "{name}");
    }
}

/// Leaving `required` lets a request be served, or an authority change be
/// made, without a durable record of it: that is high, whichever way the
/// weaker mode is reached. Returning to `required` carries no risk.
#[test]
fn weakening_audit_or_authority_evidence_durability_is_high_and_strengthening_carries_no_risk() {
    let strict = base();
    for (name, weaker) in [
        ("AUDIT_DURABILITY", Some("best_effort")),
        ("AUTHORITY_EVIDENCE_DURABILITY", Some("best_effort")),
        // Unset is `best_effort` here.
        ("AUTHORITY_EVIDENCE_DURABILITY", None),
    ] {
        let relaxed = with(base(), &[(name, weaker)]);
        let forward = diff(&strict, &relaxed);
        assert_eq!(fields(&forward), [name], "{name}={weaker:?}");
        let change = &forward.changes()[0];
        assert_eq!(change.effect(), Effect::Loosened, "{name}");
        assert_eq!(
            change.risks().iter().copied().collect::<Vec<_>>(),
            [RiskCode::EvidenceNotRequired],
            "{name}"
        );
        assert_eq!(change.severity(), Some(Severity::High), "{name}");
        assert_eq!(forward.severity(), Some(Severity::High), "{name}");
        assert_eq!(
            change.display(),
            Display::Shown {
                before: Shown::Word("required"),
                after: Shown::Word("best_effort"),
            },
            "{name}"
        );

        let back = diff(&relaxed, &strict);
        assert_eq!(fields(&back), [name], "{name}={weaker:?}");
        let change = &back.changes()[0];
        assert_eq!(change.effect(), Effect::Tightened, "{name}");
        assert!(change.risks().is_empty(), "{name}: {:?}", codes(&back));
        assert_eq!(back.severity(), None, "{name}");
    }

    // Relaxing both is still one code at the same severity, and adding any
    // other weakening on top never lowers it.
    let both = with(
        base(),
        &[
            ("AUDIT_DURABILITY", Some("best_effort")),
            ("AUTHORITY_EVIDENCE_DURABILITY", Some("best_effort")),
        ],
    );
    let relaxed = diff(&strict, &both);
    assert_eq!(
        codes(&relaxed),
        BTreeSet::from(["risk.evidence_not_required"])
    );
    assert_eq!(relaxed.severity(), Some(Severity::High));
    for (overrides, _, _) in WEAKENINGS {
        let more = diff(&strict, &with(both.clone(), overrides));
        assert!(more.severity() >= relaxed.severity(), "{overrides:?}");
        assert!(more.risks().contains(&RiskCode::EvidenceNotRequired));
    }
}

#[test]
fn no_value_secret_or_locator_reaches_the_report() {
    let candidate = with(
        base(),
        &[
            ("TLS_CERT_FILE", Some("/run/zqcanary/cert.pem")),
            ("TLS_KEY_FILE", Some("/run/zqcanary/key.pem")),
            ("EGRESS_ALLOWED_HOSTS", Some("zqcanary.example.test")),
            ("AUDIT_LOG_FILE", Some("/var/zqcanary/audit.jsonl")),
            ("GATEWAY_PUBLIC_URL", Some("https://zqcanary.example.test")),
        ],
    );
    let diff = diff(&base(), &candidate);
    assert_eq!(
        fields(&diff),
        [
            "TLS_CERT_FILE",
            "TLS_KEY_FILE",
            "GATEWAY_PUBLIC_URL",
            "EGRESS_ALLOWED_HOSTS",
            "AUDIT_LOG_FILE",
        ]
    );
    let report = serde_json::to_string(&diff).expect("a diff serializes");
    assert!(!report.contains(CANARY), "{report}");
    assert!(!format!("{diff:?}").contains(CANARY));
    let key = diff
        .changes()
        .iter()
        .find(|change| change.field() == "TLS_KEY_FILE")
        .expect("the key changed");
    assert_eq!(key.display(), Display::Reference);
    assert_eq!(
        codes(&diff),
        BTreeSet::from([
            "risk.credential_binding_changed",
            "risk.egress_broadened",
            "risk.public_origin_changed",
        ])
    );
}

// --- Admin authentication paths ------------------------------------------------

const ADMIN_PATH: &str = "risk.admin_access_path_removed";

/// Two providers, each able to sign administrators in.
const PROVIDERS: &str = r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"},{"name":"partner","type":"jwt","audience":"greengateway","issuer":"https://partner.example.test","client_id":"partner-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"}]"#;
/// `PROVIDERS` without `partner`.
const PRIMARY_ONLY: &str = r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"}]"#;
/// `PROVIDERS` with `partner` checking another audience.
const PARTNER_AUDIENCE: &str = r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"},{"name":"partner","type":"jwt","issuer":"https://partner.example.test","audience":"partner-only","client_id":"partner-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"}]"#;
/// `PROVIDERS` and a third provider.
const THREE_PROVIDERS: &str = r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"},{"name":"partner","type":"jwt","audience":"greengateway","issuer":"https://partner.example.test","client_id":"partner-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/admin/auth/callback"},{"name":"contractors","type":"jwt","audience":"greengateway","issuer":"https://contractors.example.test"}]"#;

/// The strict base, with administrators signing in through `primary`.
fn signed_in() -> Fixture {
    with(
        base(),
        &[
            ("AUTH_PROVIDERS", Some(PROVIDERS)),
            ("ADMIN_LOGIN_PROVIDER", Some("primary")),
        ],
    )
}

fn change<'a>(diff: &'a SemanticDiff, field: &str) -> &'a Change {
    diff.changes()
        .iter()
        .find(|change| change.field() == field)
        .unwrap_or_else(|| panic!("no {field} change in {:?}", fields(diff)))
}

fn carried(change: &Change) -> Vec<&'static str> {
    change.risks().iter().map(|risk| risk.as_str()).collect()
}

/// The approved definition: a change to an admin login provider, an auth
/// provider or an admin role binding raises the code. A change to one the
/// base has, or its removal, raises it; one where there was none creates a
/// path and changes none.
#[test]
fn changing_or_removing_an_admin_authentication_path_raises_its_code_and_adding_one_does_not() {
    let no_login = with(signed_in(), &[("ADMIN_LOGIN_PROVIDER", None)]);
    let no_policy = with(base(), &[("POLICY_FILE", None)]);
    let cases: [(&str, Fixture, Fixture, &str, &[&str]); 9] = [
        (
            "the login provider removed",
            signed_in(),
            no_login.clone(),
            "ADMIN_LOGIN_PROVIDER",
            &[ADMIN_PATH, "risk.auth_trust_changed"],
        ),
        (
            "the login provider replaced",
            signed_in(),
            with(signed_in(), &[("ADMIN_LOGIN_PROVIDER", Some("partner"))]),
            "ADMIN_LOGIN_PROVIDER",
            &[ADMIN_PATH, "risk.auth_trust_changed"],
        ),
        (
            "a login provider named where none was",
            no_login,
            signed_in(),
            "ADMIN_LOGIN_PROVIDER",
            &["risk.auth_trust_changed"],
        ),
        (
            "a provider removed",
            signed_in(),
            with(signed_in(), &[("AUTH_PROVIDERS", Some(PRIMARY_ONLY))]),
            "AUTH_PROVIDERS",
            &[ADMIN_PATH],
        ),
        (
            "a provider changed",
            signed_in(),
            with(signed_in(), &[("AUTH_PROVIDERS", Some(PARTNER_AUDIENCE))]),
            "AUTH_PROVIDERS",
            &[ADMIN_PATH, "risk.auth_trust_changed"],
        ),
        (
            "a provider added",
            signed_in(),
            with(signed_in(), &[("AUTH_PROVIDERS", Some(THREE_PROVIDERS))]),
            "AUTH_PROVIDERS",
            &["risk.auth_trust_changed"],
        ),
        (
            "the policy file removed",
            base(),
            no_policy.clone(),
            "POLICY_FILE",
            &[ADMIN_PATH, "risk.policy_default_allow"],
        ),
        (
            "another policy file",
            base(),
            with(
                base(),
                &[("POLICY_FILE", Some("/etc/greengateway/other-policy.json"))],
            ),
            "POLICY_FILE",
            &[ADMIN_PATH, "risk.unknown_impact"],
        ),
        (
            "a policy file where there was none",
            no_policy,
            base(),
            "POLICY_FILE",
            &[],
        ),
    ];
    for (case, before, after, field, expected) in cases {
        let diff = diff(&before, &after);
        let changed = change(&diff, field);
        assert_eq!(carried(changed), expected, "{case}");
        // No other change of the diff carries the code.
        assert_eq!(
            codes(&diff).contains(ADMIN_PATH),
            expected.contains(&ADMIN_PATH),
            "{case}: {:?}",
            codes(&diff)
        );
        if expected.contains(&ADMIN_PATH) {
            // A published code rides only a loosened or unknown change, and
            // this one can take an administrator's access.
            assert_eq!(changed.effect(), Effect::Loosened, "{case}");
            assert_eq!(changed.severity(), Some(Severity::High), "{case}");
        }
    }
}

/// While `AUTH_PROVIDERS` is unset, the `JWT_*` settings describe the one
/// provider the gateway trusts, so changing them changes an auth provider.
/// Once it is set they reach no provider, and raise only a trust change.
#[test]
fn the_legacy_jwt_settings_are_an_auth_provider_only_while_auth_providers_is_unset() {
    let legacy = with(
        base(),
        &[
            ("JWT_JWKS_URL", Some("https://issuer.example.test/jwks")),
            ("JWT_ISSUER", Some("https://issuer.example.test")),
            ("JWT_AUDIENCE", Some("greengateway")),
        ],
    );
    let reissued = with(
        legacy.clone(),
        &[("JWT_ISSUER", Some("https://other.example.test"))],
    );
    let forward = diff(&legacy, &reissued);
    assert_eq!(fields(&forward), ["AUTH_PROVIDERS", "JWT_ISSUER"]);
    assert_eq!(
        carried(change(&forward, "AUTH_PROVIDERS")),
        [ADMIN_PATH, "risk.auth_trust_changed"]
    );
    assert_eq!(
        carried(change(&forward, "JWT_ISSUER")),
        ["risk.auth_trust_changed"]
    );

    let explicit = with(legacy, &[("AUTH_PROVIDERS", Some(PROVIDERS))]);
    let reissued = with(
        explicit.clone(),
        &[("JWT_ISSUER", Some("https://other.example.test"))],
    );
    let unused = diff(&explicit, &reissued);
    assert_eq!(fields(&unused), ["JWT_ISSUER"]);
    assert!(!codes(&unused).contains(ADMIN_PATH));
}

/// Every known weakening that touches no admin authentication path raises
/// the code nowhere, alone or combined, and a standalone deployment has no
/// coordinated cutover.
#[test]
fn changes_to_nothing_administrators_sign_in_with_raise_no_admin_access_code() {
    let mut combined = base();
    for (overrides, expected, _) in WEAKENINGS {
        let touches_a_path = overrides.iter().any(|(name, _)| *name == "POLICY_FILE");
        assert_eq!(
            expected.contains(&ADMIN_PATH),
            touches_a_path,
            "{overrides:?}"
        );
        if touches_a_path {
            continue;
        }
        combined = with(combined, overrides);
        for (before, after) in [
            (base(), with(base(), overrides)),
            (base(), combined.clone()),
        ] {
            for diff in [diff(&before, &after), diff(&after, &before)] {
                assert!(!codes(&diff).contains(ADMIN_PATH), "{overrides:?}");
                for change in diff.changes() {
                    assert_eq!(change.class(), ChangeClass::Restart, "{}", change.field());
                }
            }
        }
    }
}

#[test]
fn no_admin_path_value_reaches_the_report() {
    const NAMED: &str = r#"[{"name":"zqcanary-login","type":"jwt","audience":"greengateway","issuer":"https://zqcanary.example.test","client_id":"zqcanary-client","client_secret":"zqcanary","redirect_uri":"https://zqcanary.example.test/v1/admin/auth/callback"}]"#;
    const RENAMED: &str = r#"[{"name":"zqcanary-other","type":"jwt","audience":"greengateway","issuer":"https://zqcanary-other.example.test","client_id":"zqcanary-client-2","client_secret":"zqcanary-2","redirect_uri":"https://zqcanary.example.test/v1/admin/auth/callback"}]"#;
    let before = with(
        base(),
        &[
            ("AUTH_PROVIDERS", Some(NAMED)),
            ("ADMIN_LOGIN_PROVIDER", Some("zqcanary-login")),
            ("POLICY_FILE", Some("/etc/zqcanary/policy.json")),
        ],
    );
    let after = with(
        base(),
        &[
            ("AUTH_PROVIDERS", Some(RENAMED)),
            ("ADMIN_LOGIN_PROVIDER", Some("zqcanary-other")),
            ("POLICY_FILE", Some("/etc/zqcanary/other.json")),
        ],
    );
    for diff in [diff(&before, &after), diff(&after, &before)] {
        for field in ["ADMIN_LOGIN_PROVIDER", "AUTH_PROVIDERS", "POLICY_FILE"] {
            assert!(
                carried(change(&diff, field)).contains(&ADMIN_PATH),
                "{field}"
            );
        }
        assert_eq!(
            change(&diff, "AUTH_PROVIDERS").display(),
            Display::Reference
        );
        assert_eq!(
            change(&diff, "ADMIN_LOGIN_PROVIDER").display(),
            Display::Withheld
        );
        let report = serde_json::to_string(&diff).expect("a diff serializes");
        assert!(!report.contains(CANARY), "{report}");
        assert!(!format!("{diff:?}").contains(CANARY));
    }
}

// --- Coordinated cutovers ----------------------------------------------------------

/// The strict base in cluster mode, without the local stores cluster mode
/// refuses.
fn cluster() -> Fixture {
    with(
        base(),
        &[
            ("STATE_BACKEND", Some("postgres")),
            ("DEPLOYMENT_ID", Some("deploy-diff")),
            (
                "DATABASE_URL_FILE",
                Some("/run/secrets/greengateway/database-url"),
            ),
            ("CONNECTION_SECRETS_ROOT", Some("/run/secrets/greengateway")),
            (
                "RATE_LIMIT_KEYRING",
                Some(r#"[{"id":"rl-primary","file":"rate-limit-key","role":"primary"}]"#),
            ),
            ("POLICY_FILE", None),
            ("DISCOVERY_SQLITE_PATH", None),
        ],
    )
}

fn class_of(diff: &SemanticDiff, field: &str) -> ChangeClass {
    change(diff, field).class()
}

#[test]
fn a_fingerprinted_change_in_cluster_mode_is_a_coordinated_cutover() {
    let cluster = cluster();
    let changed = with(
        cluster.clone(),
        &[
            (
                "EGRESS_ALLOWED_HOSTS",
                Some("api.example.test,more.example.test"),
            ),
            ("CORS_ALLOW_ORIGINS", Some("https://app.example.test")),
            ("RATE_LIMIT_READ_BURST", Some("200")),
            ("DISCOVERY_ENDPOINT_LIMIT", Some("20000")),
            ("LISTEN_ADDR", Some("127.0.0.1:9080")),
            ("DATABASE_POOL_MAX", Some("20")),
            ("DEPLOYMENT_ID", Some("deploy-other")),
        ],
    );
    let (forward, back) = (diff(&cluster, &changed), diff(&changed, &cluster));
    for diff in [&forward, &back] {
        for field in [
            "EGRESS_ALLOWED_HOSTS",
            "CORS_ALLOW_ORIGINS",
            "RATE_LIMIT_READ_BURST",
        ] {
            assert_eq!(
                class_of(diff, field),
                ChangeClass::CoordinatedCutover,
                "{field}"
            );
        }
        for field in [
            "DISCOVERY_ENDPOINT_LIMIT",
            "LISTEN_ADDR",
            "DATABASE_POOL_MAX",
        ] {
            assert_eq!(class_of(diff, field), ChangeClass::Restart, "{field}");
        }
        // A cluster operation keeps its own procedure.
        assert_eq!(
            class_of(diff, "DEPLOYMENT_ID"),
            ChangeClass::ClusterOperation
        );
    }
    // The class changes nothing about what a change risks.
    let egress = |diff: &SemanticDiff| {
        let changed = change(diff, "EGRESS_ALLOWED_HOSTS");
        (changed.effect(), carried(changed))
    };
    assert_eq!(
        egress(&forward),
        (Effect::Loosened, vec!["risk.egress_broadened"])
    );
    assert_eq!(egress(&back), (Effect::Tightened, vec![]));

    // Standalone, the same changes roll; a change of mode is the import,
    // which starts a new fleet, and only its backend is a cluster operation.
    let standalone = with(
        base(),
        &[("POLICY_FILE", None), ("DISCOVERY_SQLITE_PATH", None)],
    );
    let egress = [(
        "EGRESS_ALLOWED_HOSTS",
        Some("api.example.test,more.example.test"),
    )];
    let standalone_change = diff(&standalone, &with(standalone.clone(), &egress));
    assert_eq!(
        class_of(&standalone_change, "EGRESS_ALLOWED_HOSTS"),
        ChangeClass::Restart
    );
    let import = diff(&standalone, &with(cluster.clone(), &egress));
    assert_eq!(
        class_of(&import, "STATE_BACKEND"),
        ChangeClass::ClusterOperation
    );
    assert_eq!(
        class_of(&import, "EGRESS_ALLOWED_HOSTS"),
        ChangeClass::Restart
    );
    assert!(import
        .changes()
        .iter()
        .all(|change| change.class() != ChangeClass::CoordinatedCutover));
}

/// The cutover class follows from the fingerprint, not from a change's risk:
/// a neutral or tightening change to a fingerprinted setting needs the same
/// procedure.
#[test]
fn a_cutover_is_classed_whatever_the_change_does_to_security() {
    let cluster = cluster();
    let renamed = with(
        cluster.clone(),
        &[("AUTH_COOKIE_NAME", Some("gateway_session"))],
    );
    let tightened = with(cluster.clone(), &[("RATE_LIMIT_READ_BURST", Some("50"))]);
    for (candidate, field, effect) in [
        (renamed, "AUTH_COOKIE_NAME", Effect::Neutral),
        (tightened, "RATE_LIMIT_READ_BURST", Effect::Tightened),
    ] {
        let diff = diff(&cluster, &candidate);
        let changed = change(&diff, field);
        assert_eq!(changed.effect(), effect, "{field}");
        assert!(changed.risks().is_empty(), "{field}");
        assert_eq!(changed.class(), ChangeClass::CoordinatedCutover, "{field}");
        assert_eq!(
            serde_json::to_value(&diff).expect("a diff serializes")["changes"][0]["class"],
            "coordinated_cutover"
        );
    }
}

// --- Golden reports ------------------------------------------------------------------

fn report(diff: &SemanticDiff) -> serde_json::Value {
    serde_json::to_value(diff).expect("a diff serializes")
}

/// Golden: a fixed standalone pair whose administrators lose their sign-in
/// provider and a second identity provider, whose policy file is replaced,
/// beside an egress broadening and a cookie rename that touch no admin
/// path. Every member of the report is pinned.
#[test]
fn golden_an_environment_diff_with_admin_access_changes() {
    let before = signed_in();
    let after = with(
        signed_in(),
        &[
            ("ADMIN_LOGIN_PROVIDER", None),
            ("AUTH_PROVIDERS", Some(PRIMARY_ONLY)),
            ("POLICY_FILE", Some("/etc/greengateway/other-policy.json")),
            (
                "EGRESS_ALLOWED_HOSTS",
                Some("api.example.test,more.example.test"),
            ),
            ("AUTH_COOKIE_NAME", Some("gateway_session")),
        ],
    );
    assert_eq!(
        report(&diff(&before, &after)),
        serde_json::json!({
            "changed": true,
            "severity": "high",
            "riskCodes": [
                "risk.admin_access_path_removed",
                "risk.auth_trust_changed",
                "risk.egress_broadened",
                "risk.unknown_impact"
            ],
            "sections": ["authentication", "admin", "browser_security", "egress", "policy"],
            "changes": [
                {
                    "field": "AUTH_EXEMPT_PATHS", "section": "authentication", "kind": "modified",
                    "class": "restart", "effect": "tightened", "severity": "none", "riskCodes": [],
                    "value": {"display": "withheld"},
                    "entries": {"added": 0, "removed": 2, "changed": 0}
                },
                {
                    "field": "AUTH_PROVIDERS", "section": "authentication", "kind": "modified",
                    "class": "restart", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed"],
                    "value": {"display": "reference"},
                    "entries": {"added": 0, "removed": 1, "changed": 0}
                },
                {
                    "field": "RBAC_EXEMPT_PATHS", "section": "authentication", "kind": "modified",
                    "class": "restart", "effect": "tightened", "severity": "none", "riskCodes": [],
                    "value": {"display": "withheld"},
                    "entries": {"added": 0, "removed": 2, "changed": 0}
                },
                {
                    "field": "ADMIN_LOGIN_PROVIDER", "section": "admin", "kind": "removed",
                    "class": "restart", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed", "risk.auth_trust_changed"],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "AUTH_COOKIE_NAME", "section": "browser_security", "kind": "modified",
                    "class": "restart", "effect": "neutral", "severity": "none", "riskCodes": [],
                    "value": {"display": "withheld"}
                },
                {
                    "field": "EGRESS_ALLOWED_HOSTS", "section": "egress", "kind": "modified",
                    "class": "restart", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.egress_broadened"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 1, "removed": 0, "changed": 0}
                },
                {
                    "field": "POLICY_FILE", "section": "policy", "kind": "modified",
                    "class": "restart", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.admin_access_path_removed", "risk.unknown_impact"],
                    "value": {"display": "withheld"}
                }
            ]
        })
    );
}

/// Golden: a fixed cluster-mode pair. The fingerprinted egress change is a
/// coordinated cutover, the discovery bound outside the fingerprint still
/// rolls, and the deployment change keeps its cluster operation.
#[test]
fn golden_a_cluster_environment_diff_with_a_coordinated_cutover() {
    let after = with(
        cluster(),
        &[
            (
                "EGRESS_ALLOWED_HOSTS",
                Some("api.example.test,more.example.test"),
            ),
            ("DISCOVERY_ENDPOINT_LIMIT", Some("20000")),
            ("DEPLOYMENT_ID", Some("deploy-other")),
        ],
    );
    assert_eq!(
        report(&diff(&cluster(), &after)),
        serde_json::json!({
            "changed": true,
            "severity": "high",
            "riskCodes": [
                "risk.egress_broadened",
                "risk.limits_loosened",
                "risk.storage_changed"
            ],
            "sections": ["egress", "storage", "cluster"],
            "changes": [
                {
                    "field": "EGRESS_ALLOWED_HOSTS", "section": "egress", "kind": "modified",
                    "class": "coordinated_cutover", "effect": "loosened", "severity": "high",
                    "riskCodes": ["risk.egress_broadened"],
                    "value": {"display": "withheld"},
                    "entries": {"added": 1, "removed": 0, "changed": 0}
                },
                {
                    "field": "DISCOVERY_ENDPOINT_LIMIT", "section": "storage", "kind": "modified",
                    "class": "restart", "effect": "loosened", "severity": "low",
                    "riskCodes": ["risk.limits_loosened"],
                    "value": {"display": "shown", "before": 10000, "after": 20000}
                },
                {
                    "field": "DEPLOYMENT_ID", "section": "cluster", "kind": "modified",
                    "class": "cluster_operation", "effect": "loosened", "severity": "medium",
                    "riskCodes": ["risk.storage_changed"],
                    "value": {"display": "withheld"}
                }
            ]
        })
    );
}

#[test]
fn every_fingerprinted_setting_is_a_compared_setting_named_once() {
    let compared: BTreeSet<&str> = SETTINGS.iter().map(|field| field.id).collect();
    let fingerprinted: Vec<&str> = FINGERPRINTED.iter().map(|field| field.id).collect();
    let unique: BTreeSet<&str> = fingerprinted.iter().copied().collect();
    assert_eq!(
        unique.len(),
        fingerprinted.len(),
        "a setting is listed twice"
    );
    assert!(
        unique.is_subset(&compared),
        "{:?}",
        unique.difference(&compared)
    );
    // The cluster operations stay cluster operations in cluster mode.
    for field in FINGERPRINTED {
        assert!(super::fingerprinted(field));
        assert!(matches!(
            field.class,
            ChangeClass::Restart | ChangeClass::ClusterOperation
        ));
    }
}
