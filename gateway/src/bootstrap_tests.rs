//! Serving startup's stages (issue #433, PR 3), run against a recording
//! double.
//!
//! `start_serving` is the sequence `run()` executes: the configuration
//! compiler, then preflight, activation and serving. The double stands in
//! for every stage that does I/O and records each call, interleaved with
//! every variable the compiler asks the environment for. That shows the
//! compiler runs first and alone, that every stage receives its one result,
//! that a refused configuration reaches no stage at all, and that a stage
//! that fails stops the ones after it -- with a failure before the gateway
//! served withdrawing what preflight had published. Under required
//! authority evidence no stage runs at all (issue #425).

use std::{cell::RefCell, env::VarError, rc::Rc};

use super::*;

/// One thing startup did, in the order it did it.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Call {
    /// The compiler asked the environment for a variable.
    Read(String),
    Preflight,
    Activate,
    Withdraw,
    Serve,
}

/// Where the double fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// Preflight, before it publishes anything.
    Preflight,
    /// Preflight, after it published this boot's membership row.
    PreflightAfterPublishing,
    Activation,
    /// Serving, before any listener served: a bind failure.
    Serving,
    /// Serving, after the gateway became ready.
    ServingAfterReady,
}

/// What the double's preflight hands activation and what it publishes, so
/// the tests can see each reach the stage it is meant for.
const SEEDS: u64 = 433;
const PUBLISHED: &str = "this boot's membership row";

/// A stand-in for the stages that do I/O. It records every call and the
/// configuration each stage was given, and fails at `fail_at`. Its
/// preflight also runs `at_preflight`, which sees the world as the compiler
/// left it.
struct RecordingStages {
    calls: Rc<RefCell<Vec<Call>>>,
    fail_at: Option<Stage>,
    at_preflight: Box<dyn Fn()>,
    preflighted: Option<config::Config>,
    activated: Option<config::Config>,
    withdrawn: Option<&'static str>,
}

impl StartupStages for RecordingStages {
    type Seeds = u64;
    type Published = &'static str;
    type Activated = u64;

    async fn preflight(
        &mut self,
        config: &config::Config,
        published: &mut Option<&'static str>,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        self.calls.borrow_mut().push(Call::Preflight);
        (self.at_preflight)();
        self.preflighted = Some(config.clone());
        if self.fail_at == Some(Stage::Preflight) {
            return Err("the database did not answer".into());
        }
        *published = Some(PUBLISHED);
        if self.fail_at == Some(Stage::PreflightAfterPublishing) {
            return Err("the authority event journal capacity could not be applied".into());
        }
        Ok(SEEDS)
    }

    async fn activate(
        &mut self,
        config: config::Config,
        seeds: u64,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        self.calls.borrow_mut().push(Call::Activate);
        assert_eq!(seeds, SEEDS, "activation builds from preflight's seeds");
        self.activated = Some(config);
        if self.fail_at == Some(Stage::Activation) {
            return Err("the TLS private key could not be read".into());
        }
        Ok(seeds + 1)
    }

    async fn withdraw(&mut self, published: &'static str) {
        self.calls.borrow_mut().push(Call::Withdraw);
        self.withdrawn = Some(published);
    }

    async fn serve(&mut self, activated: u64) -> Result<(), ServingFailure> {
        self.calls.borrow_mut().push(Call::Serve);
        assert_eq!(activated, SEEDS + 1, "serving gets what activation built");
        match self.fail_at {
            Some(Stage::Serving) => Err(ServingFailure::NeverServed(
                "the data listener address is in use".into(),
            )),
            Some(Stage::ServingAfterReady) => Err(ServingFailure::AfterServing(
                "the data listener stopped accepting connections".into(),
            )),
            _ => Ok(()),
        }
    }
}

fn fixture_value(fixture: &[(&str, &str)], name: &str) -> Result<String, VarError> {
    fixture
        .iter()
        .find(|(variable, _)| *variable == name)
        .map(|(_, value)| (*value).to_owned())
        .ok_or(VarError::NotPresent)
}

/// Serving startup over `fixture`, with the double failing at `fail_at`.
fn start(
    fixture: &[(&str, &str)],
    fail_at: Option<Stage>,
    at_preflight: Box<dyn Fn()>,
) -> (Result<(), StartupFailure>, RecordingStages) {
    let calls = Rc::new(RefCell::new(Vec::new()));
    let mut stages = RecordingStages {
        calls: Rc::clone(&calls),
        fail_at,
        at_preflight,
        preflighted: None,
        activated: None,
        withdrawn: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime should build");
    let result = runtime.block_on(start_serving(&mut stages, |name| {
        calls.borrow_mut().push(Call::Read(name.to_owned()));
        fixture_value(fixture, name)
    }));
    (result, stages)
}

/// The variables `Config::from_env_vars` asks for, in order.
fn legacy_reads(fixture: &[(&str, &str)]) -> Vec<Call> {
    let mut reads = Vec::new();
    let _ = config::Config::from_env_vars(|name| {
        reads.push(Call::Read(name.to_owned()));
        fixture_value(fixture, name)
    });
    reads
}

/// What the stages were called for, after the compiler's reads.
fn stage_calls(stages: &RecordingStages) -> Vec<Call> {
    stages
        .calls
        .borrow()
        .iter()
        .filter(|call| !matches!(call, Call::Read(_)))
        .cloned()
        .collect()
}

fn stage_error(result: Result<(), StartupFailure>) -> String {
    match result {
        Err(StartupFailure::Stage(error)) => error.to_string(),
        other => panic!("expected a stage failure, got {other:?}"),
    }
}

fn nothing_to_check() -> Box<dyn Fn()> {
    Box::new(|| {})
}

/// A standalone configuration that names upstreams, an identity provider
/// and an MCP server by host, TLS material, and stores and documents by
/// path.
const STANDALONE: &[(&str, &str)] = &[
    ("ADMIN_LISTEN_ADDR", "127.0.0.1:9091"),
    ("TLS_CERT_FILE", "tls/data.crt"),
    ("TLS_KEY_FILE", "tls/data.key"),
    ("UPSTREAM_URL", "https://upstream.invalid"),
    (
        "AUTH_PROVIDERS",
        r#"[{"name":"corp","type":"jwt","audience":"greengateway","issuer":"https://issuer.invalid"}]"#,
    ),
    (
        "MCP_UPSTREAM_SERVERS",
        r#"[{"name":"docs","url":"https://mcp.invalid/mcp"}]"#,
    ),
    ("AUDIT_SQLITE_PATH", "stores/audit.sqlite"),
    ("POLICY_FILE", "documents/policy.json"),
];

#[test]
fn the_compiler_runs_first_and_alone_and_every_stage_gets_its_one_result() {
    let (result, stages) = start(STANDALONE, None, nothing_to_check());
    assert!(result.is_ok(), "{result:?}");

    // Every read comes first, and they are exactly the reads the legacy
    // parser makes: no stage asks the environment for anything.
    let calls = stages.calls.borrow().clone();
    let reads = legacy_reads(STANDALONE);
    assert!(!reads.is_empty());
    assert_eq!(calls[..reads.len()], reads[..]);
    assert_eq!(
        calls[reads.len()..],
        [Call::Preflight, Call::Activate, Call::Serve]
    );

    // Preflight and activation are given the one compiled result, which
    // is the configuration `Config::from_env_vars` builds.
    let expected = config::Config::from_env_vars(|name| fixture_value(STANDALONE, name))
        .expect("the fixture is valid");
    assert_eq!(stages.preflighted.as_ref(), Some(&expected));
    assert_eq!(stages.activated.as_ref(), Some(&expected));
    assert_eq!(stages.withdrawn, None);
}

#[test]
fn a_refused_configuration_stops_startup_before_any_stage() {
    let refused = [
        ("LISTEN_ADDR", "not an address"),
        ("STATE_BACKEND", "postgres"),
        ("UPSTREAM_URL", "https://upstream.invalid"),
    ];
    let (result, stages) = start(&refused, None, nothing_to_check());
    let Err(StartupFailure::Configuration(error)) = result else {
        panic!("expected the compiler to refuse the configuration, got {result:?}");
    };
    // The refusal is the one `Config::from_env_vars` reports, problem for
    // problem and diagnostic for diagnostic ...
    let legacy = config::Config::from_env_vars(|name| fixture_value(&refused, name))
        .expect_err("the fixture is refused");
    assert_eq!(error, legacy);
    // ... and nothing but the environment was consulted to find it.
    assert_eq!(*stages.calls.borrow(), legacy_reads(&refused));
    assert!(stage_calls(&stages).is_empty());
    assert_eq!(stages.preflighted, None);
}

#[test]
fn source_conflicts_stop_startup_before_preflight_or_activation() {
    let (result, stages) = start(
        &[
            ("GATEWAY_CONFIG_SOURCE", "bundle"),
            ("GATEWAY_CONFIG_BUNDLE", "source-canary"),
            ("AUTH_ENABLED", ""),
        ],
        None,
        nothing_to_check(),
    );
    let Err(StartupFailure::Configuration(error)) = result else {
        panic!("serving must refuse the competing configuration");
    };
    assert!(error
        .to_string()
        .contains("AUTH_ENABLED: source.conflicting_environment"));
    assert!(!error.to_string().contains("source-canary"));
    assert!(stage_calls(&stages).is_empty());
}

#[test]
fn mounted_bundles_are_checked_before_any_startup_stage() {
    use gateway_config::bundle::{init, sha256_pin, FileRole, Profile};

    let root = std::env::temp_dir().join(format!("gg-bundle-boot-{}", uuid::Uuid::new_v4()));
    let unused_state = root.with_extension("state-canary");
    std::fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let files = init::scaffold(Profile::Development, &init::Answers::default());
    for file in &files {
        std::fs::write(root.join(file.name.as_str()), &file.bytes).unwrap();
    }
    let started = std::cell::Cell::new(0);
    let start_with = |with_state, host_inputs: &[(&str, &str)], at_preflight| {
        let mut settings = vec![
            ("GATEWAY_CONFIG_SOURCE", "bundle"),
            ("GATEWAY_CONFIG_BUNDLE", root.to_str().unwrap()),
        ];
        if with_state {
            settings.push(("GATEWAY_STATE_DIR", unused_state.to_str().unwrap()));
        }
        settings.extend_from_slice(host_inputs);
        start(&settings, None, at_preflight)
    };
    // A bundle that starts: every stage runs, on the bundle's configuration.
    let serves = |with_state, host_inputs: &[(&str, &str)], at_preflight| {
        let (result, stages) = start_with(with_state, host_inputs, at_preflight);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            stage_calls(&stages),
            [Call::Preflight, Call::Activate, Call::Serve]
        );
        let config = stages.activated.expect("activation gets the configuration");
        let bundle = config.bundle.clone().expect("the bundle supplied it");
        assert_eq!(bundle.state_directory().is_some(), with_state);
        let served = bundle.served();
        assert!(served.policy.is_some() && served.tools.is_some());
        started.set(started.get() + 1);
        config
    };
    let boot_with = |with_state, host_inputs: &[(&str, &str)]| {
        let (result, stages) = start_with(with_state, host_inputs, nothing_to_check());
        assert!(stage_calls(&stages).is_empty());
        let error = result.unwrap_err();
        assert!(!format!("{error:?}").contains("state-canary"));
        assert!(!format!("{error:?}").contains("tls-path-canary"));
        error
    };
    let boot = |with_state| boot_with(with_state, &[]);
    let source_reason = |with_state, expected: &str| {
        let StartupFailure::Configuration(error) = boot(with_state) else {
            panic!("expected the source selector to be refused");
        };
        assert!(error.to_string().contains(expected), "{error}");
    };
    let deployment = files
        .iter()
        .find(|file| file.role == FileRole::Deployment)
        .unwrap();
    let manifest = files
        .iter()
        .find(|file| file.role == FileRole::Manifest)
        .unwrap();
    let write = |extra: &str, update_pin: bool| {
        let mut document = b"apiVersion: greengateway.dev/v1alpha1\nkind: GatewayDeployment\nspec:\n  profile: development\n".to_vec();
        document.extend_from_slice(extra.as_bytes());
        std::fs::write(root.join(deployment.name.as_str()), &document).unwrap();
        if update_pin {
            let manifest_text = std::str::from_utf8(&manifest.bytes)
                .unwrap()
                .replace(&sha256_pin(&deployment.bytes), &sha256_pin(&document));
            std::fs::write(root.join(manifest.name.as_str()), manifest_text).unwrap();
        }
    };
    write("", true);
    let config = serves(false, &[], nothing_to_check());
    assert_eq!(config.policy_file, None);
    source_reason(true, "GATEWAY_STATE_DIR: source.selector_without_mode");
    assert!(!unused_state.exists());

    let certificate = root.with_extension("tls-path-canary.crt");
    let private_key = root.with_extension("tls-path-canary.key");
    let tls_paths = [
        ("TLS_CERT_FILE", certificate.to_str().unwrap()),
        ("TLS_KEY_FILE", private_key.to_str().unwrap()),
    ];
    let refused_tls = |paths: &[(&str, &str)]| {
        let StartupFailure::Bundle(issues) = boot_with(false, paths) else {
            panic!("the unexpected or incomplete host binding must be refused");
        };
        assert!(issues
            .iter()
            .any(|issue| issue.pointer.to_string() == "/spec/listeners/public/tls"));
    };
    write("  listeners:\n    public:\n      tls: \"off\"\n", true);
    refused_tls(&tls_paths);
    write("  listeners:\n    public:\n      tls: required\n", true);
    refused_tls(&[]);
    refused_tls(&tls_paths[..1]);
    assert!(!certificate.exists() && !private_key.exists());
    write(
        "  listeners:\n    public:\n      tls: required\n  limits:\n    max_body_bytes: 1048575\n",
        true,
    );
    // The declared TLS paths reach activation without the files being opened.
    let config = serves(false, &tls_paths, nothing_to_check());
    // `GET /config` names what supplied each setting.
    let supplied = |source| {
        config
            .sources
            .iter()
            .filter(|provenance| provenance.source == source)
            .map(|provenance| provenance.setting)
            .collect::<Vec<_>>()
    };
    use gateway_config::compiler::stage::Source;
    let host = supplied(Source::Bootstrap);
    assert!(
        tls_paths.iter().all(|(name, _)| host.contains(name)),
        "{host:?}"
    );
    assert_eq!(supplied(Source::Bundle), ["MAX_BODY_SIZE"]);
    assert!(supplied(Source::Environment).is_empty());

    write("  state:\n    stores: [\"audit\"]\n", true);
    source_reason(false, "GATEWAY_STATE_DIR: source.missing_selector");
    assert!(matches!(
        boot(true),
        StartupFailure::StateDirectory(gateway_config::state_dir::StateDirError::Missing)
    ));
    std::fs::create_dir(&unused_state).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&unused_state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let holder = gateway_config::state_dir::StateDirectory::acquire(&unused_state).unwrap();
    assert!(matches!(
        boot(true),
        StartupFailure::StateDirectory(gateway_config::state_dir::StateDirError::Locked)
    ));
    drop(holder);
    // Serving holds the lock until it ends, then gives it up.
    let locked = unused_state.clone();
    let still_locked = move || {
        assert!(matches!(
            gateway_config::state_dir::StateDirectory::acquire(&locked),
            Err(gateway_config::state_dir::StateDirError::Locked)
        ));
    };
    drop(serves(true, &[], Box::new(still_locked)));
    drop(gateway_config::state_dir::StateDirectory::acquire(&unused_state).unwrap());
    assert_eq!(std::fs::read_dir(&unused_state).unwrap().count(), 1);

    write("  state:\n    backend: postgres\n", true);
    // PostgreSQL is the only writer of a cluster's policy and tools, so the
    // pinned documents of a standalone bundle cannot come with it.
    let StartupFailure::Bundle(issues) = boot(false) else {
        panic!("a cluster bundle that brings its own policy must be refused");
    };
    assert!(issues
        .iter()
        .all(|issue| issue.code.as_str() == "reference.source_unsupported"));
    assert_eq!(issues.len(), 2);
    write(
        "  state:\n    backend: postgres\n    stores: [\"audit\"]\n",
        true,
    );
    let StartupFailure::Bundle(issues) = boot(false) else {
        panic!("a cluster deployment cannot select a standalone store");
    };
    assert!(issues
        .iter()
        .any(|issue| issue.pointer.to_string() == "/spec/state/stores"));

    write("  profile: document-canary\n", false);
    let StartupFailure::Bundle(issues) = boot(false) else {
        panic!("tampering must be refused before the document is parsed");
    };
    assert!(issues
        .iter()
        .any(|issue| issue.code.as_str() == "bundle.digest_mismatch"));
    assert!(!format!("{issues:?}").contains("document-canary"));
    assert_eq!(started.get(), 3);
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::remove_dir_all(&unused_state).unwrap();
}

#[test]
fn a_preflight_failure_activates_nothing() {
    let (result, stages) = start(STANDALONE, Some(Stage::Preflight), nothing_to_check());
    assert_eq!(stage_error(result), "the database did not answer");
    assert_eq!(stage_calls(&stages), [Call::Preflight]);
    assert_eq!(stages.activated, None);
    assert_eq!(stages.withdrawn, None, "nothing was published to withdraw");
}

#[test]
fn a_preflight_failure_after_publishing_withdraws_what_it_published() {
    // Cluster preflight writes this boot's membership row and then still
    // has the first agreement check to run, and with it the admission
    // writes (the authority-event journal capacity); a boot refused there
    // never serves, so its row must not be left looking like one that
    // might.
    let (result, stages) = start(
        STANDALONE,
        Some(Stage::PreflightAfterPublishing),
        nothing_to_check(),
    );
    assert_eq!(
        stage_error(result),
        "the authority event journal capacity could not be applied"
    );
    assert_eq!(stage_calls(&stages), [Call::Preflight, Call::Withdraw]);
    assert_eq!(stages.activated, None);
    assert_eq!(stages.withdrawn, Some(PUBLISHED));
}

#[test]
fn an_activation_failure_withdraws_what_preflight_published_and_never_serves() {
    let (result, stages) = start(STANDALONE, Some(Stage::Activation), nothing_to_check());
    assert_eq!(stage_error(result), "the TLS private key could not be read");
    assert_eq!(
        stage_calls(&stages),
        [Call::Preflight, Call::Activate, Call::Withdraw]
    );
    assert_eq!(stages.withdrawn, Some(PUBLISHED));
}

#[test]
fn a_listener_that_cannot_be_bound_withdraws_what_preflight_published() {
    // No listener served, so this is a startup failure like activation's:
    // a replica crash-looping on an address in use must not keep a row
    // that holds every newcomer at the fingerprint door.
    let (result, stages) = start(STANDALONE, Some(Stage::Serving), nothing_to_check());
    assert_eq!(stage_error(result), "the data listener address is in use");
    assert_eq!(
        stage_calls(&stages),
        [Call::Preflight, Call::Activate, Call::Serve, Call::Withdraw]
    );
    assert_eq!(stages.withdrawn, Some(PUBLISHED));
}

#[test]
fn a_failure_after_serving_is_returned_as_it_is() {
    // Serving owns its own shutdown once a listener has served, so nothing
    // is withdrawn on its behalf.
    let (result, stages) = start(
        STANDALONE,
        Some(Stage::ServingAfterReady),
        nothing_to_check(),
    );
    assert_eq!(
        stage_error(result),
        "the data listener stopped accepting connections"
    );
    assert_eq!(
        stage_calls(&stages),
        [Call::Preflight, Call::Activate, Call::Serve]
    );
    assert_eq!(stages.withdrawn, None);
}

/// The gateway's serving stage tells the two apart by the lifecycle phase
/// `serve_gateway` left: it marks the gateway ready only once every
/// listener is bound and readiness is announced, so an error while it is
/// still starting means nothing served.
#[test]
fn a_serving_error_is_classified_by_whether_the_gateway_became_ready() {
    let classify = |lifecycle: &GatewayLifecycle| {
        ServingFailure::from_lifecycle("the listener failed".into(), lifecycle)
    };

    let lifecycle = GatewayLifecycle::new();
    assert!(matches!(
        classify(&lifecycle),
        ServingFailure::NeverServed(error) if error.to_string() == "the listener failed"
    ));

    lifecycle.mark_ready();
    assert!(matches!(
        classify(&lifecycle),
        ServingFailure::AfterServing(_)
    ));

    lifecycle.begin_draining();
    assert!(matches!(
        classify(&lifecycle),
        ServingFailure::AfterServing(_)
    ));
}

/// Compiling a configuration opens, creates, resolves, connects to and
/// migrates nothing it names.
///
/// Every file, store, secret root and keyring below lives under a directory
/// that does not exist, the database URL file included, and every host is
/// under `.invalid`, which never resolves (RFC 6761). Both configurations
/// are accepted, which they could not be if the compiler had read the URL
/// file to connect -- let alone migrate, as `DATABASE_AUTO_MIGRATE` allows
/// -- or had resolved an issuer, an upstream, an MCP server or a provider's
/// endpoint. The double's preflight is the first call after the compiler
/// returns, and it finds the directory still absent: nothing was created
/// on the way there, no SQLite store, audit file or keyring. The compiler is
/// handed no resolver, client, store or provider to call, and the source
/// scan in `gateway-config/src/compiler/stage_tests.rs` holds that it
/// reaches for none.
#[test]
fn compiling_touches_nothing_the_configuration_names() {
    let root =
        std::env::temp_dir().join(format!("greengateway-433-startup-{}", uuid::Uuid::new_v4()));
    assert!(!root.exists(), "{} should not exist", root.display());
    let path = |file: &str| root.join(file).to_string_lossy().into_owned();
    let (secrets, database_url) = (path("secrets"), path("secrets/database-url"));
    let gcp_provider = format!(
        r#"{{"profiles":[{{"id":"primary","audience":"//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gateway-pool/providers/gateway-provider","token_root":"{}","token_file":"gcp-token"}}],"aliases":[{{"id":"billing","label":"Billing","profile":"primary","project":"billing-project","secret":"billing-credential"}}]}}"#,
        path("tokens").replace('\\', "\\\\"),
    );
    let keyring = r#"[{"id":"primary","file":"local-key","role":"primary"}]"#;
    let (certificate, key) = (path("tls/data.crt"), path("tls/data.key"));
    let (audit_log, audit, discovery, connections, tokens) = (
        path("audit.jsonl"),
        path("stores/audit.sqlite"),
        path("stores/discovery.sqlite"),
        path("stores/connections.sqlite"),
        path("stores/tokens.sqlite"),
    );
    let (policy, tools) = (path("documents/policy.json"), path("documents/tools.json"));
    let names_every_dependency: [(&str, &str); 5] = [
        ("UPSTREAM_URL", "https://upstream.invalid"),
        (
            "AUTH_PROVIDERS",
            r#"[{"name":"corp","type":"jwt","audience":"greengateway","issuer":"https://issuer.invalid"}]"#,
        ),
        (
            "MCP_UPSTREAM_SERVERS",
            r#"[{"name":"docs","url":"https://mcp.invalid/mcp"}]"#,
        ),
        ("EGRESS_ALLOWED_HOSTS", "egress.invalid"),
        ("CONNECTION_GCP_PROVIDER", &gcp_provider),
    ];
    let standalone = [
        ("TLS_CERT_FILE", certificate.as_str()),
        ("TLS_KEY_FILE", &key),
        ("AUDIT_LOG_FILE", &audit_log),
        ("AUDIT_SQLITE_PATH", &audit),
        ("DISCOVERY_SQLITE_PATH", &discovery),
        ("CONNECTIONS_SQLITE_PATH", &connections),
        ("SERVICE_TOKEN_SQLITE_PATH", &tokens),
        ("POLICY_FILE", &policy),
        ("TOOLS_FILE", &tools),
        ("CONNECTION_SECRETS_ROOT", &secrets),
        ("CONNECTION_LOCAL_SECRET_KEYRING", keyring),
    ];
    let cluster = [
        ("STATE_BACKEND", "postgres"),
        ("DEPLOYMENT_ID", "deploy-prod-eu"),
        ("DATABASE_URL_FILE", database_url.as_str()),
        ("DATABASE_AUTO_MIGRATE", "true"),
        ("CONNECTION_SECRETS_ROOT", &secrets),
        ("RATE_LIMIT_KEYRING", keyring),
    ];

    for mode in [&standalone[..], &cluster[..]] {
        let fixture = [mode, &names_every_dependency[..]].concat();
        let absent = root.clone();
        let (result, stages) = start(
            &fixture,
            None,
            Box::new(move || {
                assert!(
                    !absent.exists(),
                    "compiling the configuration created {}",
                    absent.display()
                );
            }),
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            stage_calls(&stages),
            [Call::Preflight, Call::Activate, Call::Serve]
        );
        let preflighted = stages.preflighted.expect("preflight ran");
        assert_eq!(
            preflighted.upstream_url.as_deref(),
            Some("https://upstream.invalid")
        );
    }
    assert!(!root.exists());
}

/// A cluster configuration the compiler accepts. Like every fixture here it
/// names a database it never reaches: the double stands in for preflight.
const CLUSTER: &[(&str, &str)] = &[
    ("STATE_BACKEND", "postgres"),
    ("DEPLOYMENT_ID", "deploy-prod-eu"),
    (
        "DATABASE_URL_FILE",
        "/run/secrets/greengateway/database-url",
    ),
    ("CONNECTION_SECRETS_ROOT", "/run/secrets/greengateway"),
    (
        "RATE_LIMIT_KEYRING",
        r#"[{"id":"rl-primary","file":"rate-limit-key","role":"primary"}]"#,
    ),
    ("UPSTREAM_URL", "https://upstream.invalid"),
];

/// What `AUTHORITY_EVIDENCE_DURABILITY=required` needs to pass the
/// compiler: a sink to deliver the evidence and a key to pseudonymize it.
const REQUIRED_EVIDENCE: &[(&str, &str)] = &[
    ("AUTHORITY_EVIDENCE_DURABILITY", "required"),
    ("AUTHORITY_EVENT_SINK", "log"),
    ("AUTHORITY_PSEUDONYM_KEY_ALIAS", "pseudonym-2026-11"),
];

/// Each deployment mode's fixture, under its mode name in refusals.
fn deployment_modes() -> [(&'static str, &'static [(&'static str, &'static str)]); 2] {
    [("standalone", STANDALONE), ("cluster", CLUSTER)]
}

/// Owner decision 2 of issue #425 (2026-11-19): under required authority
/// evidence the gateway refuses to start, because nothing records the
/// activation of its configuration. The refusal comes after the compiler
/// accepted the environment and before preflight, so no stage runs: no
/// database connection, migration, membership row, tools seed or listener.
#[test]
fn required_authority_evidence_refuses_to_start_before_any_stage_runs() {
    for (mode, fixture) in deployment_modes() {
        let fixture = [fixture, REQUIRED_EVIDENCE].concat();
        let (result, stages) = start(&fixture, None, nothing_to_check());
        let Err(StartupFailure::AuthorityEvidence(refusal)) = result else {
            panic!("{mode}: expected the activation refusal, got {result:?}");
        };
        assert_eq!(refusal.code(), "authority_evidence_activation_unevidenced");
        assert!(refusal.message().contains(mode), "{mode}: {refusal}");
        // The compiler accepted the environment, and nothing else read it.
        let accepted = config::Config::from_env_vars(|name| fixture_value(&fixture, name))
            .unwrap_or_else(|error| panic!("{mode}: the fixture compiles: {error}"));
        assert_eq!(
            accepted.authority_events.durability,
            config::AuthorityEvidenceDurability::Required
        );
        assert_eq!(*stages.calls.borrow(), legacy_reads(&fixture), "{mode}");
        assert!(stage_calls(&stages).is_empty(), "{mode}");
        assert_eq!(stages.preflighted, None, "{mode}");
        assert_eq!(stages.activated, None, "{mode}");
        assert_eq!(stages.withdrawn, None, "{mode}");
    }
}

#[test]
fn best_effort_runs_every_stage_as_before() {
    for (mode, fixture) in deployment_modes() {
        let explicit = [fixture, &[("AUTHORITY_EVIDENCE_DURABILITY", "best_effort")]].concat();
        for fixture in [fixture, &explicit[..]] {
            let (result, stages) = start(fixture, None, nothing_to_check());
            assert!(result.is_ok(), "{mode}: {result:?}");
            assert_eq!(
                stage_calls(&stages),
                [Call::Preflight, Call::Activate, Call::Serve],
                "{mode}"
            );
            let expected = config::Config::from_env_vars(|name| fixture_value(fixture, name))
                .expect("the fixture is valid");
            assert_eq!(
                expected.authority_events.durability,
                config::AuthorityEvidenceDurability::BestEffort
            );
            assert_eq!(stages.preflighted.as_ref(), Some(&expected), "{mode}");
            assert_eq!(stages.activated.as_ref(), Some(&expected), "{mode}");
            assert_eq!(stages.withdrawn, None, "{mode}");
        }
    }
}

#[test]
fn a_compiler_refusal_is_reported_before_the_activation_refusal() {
    for (mode, fixture) in deployment_modes() {
        let fixture = [fixture, &[("AUTHORITY_EVIDENCE_DURABILITY", "required")]].concat();
        let (result, stages) = start(&fixture, None, nothing_to_check());
        let Err(StartupFailure::Configuration(error)) = result else {
            panic!("{mode}: expected the compiler's refusal, got {result:?}");
        };
        let rules: Vec<_> = error
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.rule)
            .collect();
        assert_eq!(
            rules,
            [config::diagnostic::ConfigRule::AuthorityEvidenceDeliveryRequired],
            "{mode}"
        );
        assert!(stage_calls(&stages).is_empty(), "{mode}");
    }
}

#[test]
fn the_activation_refusal_names_the_setting_and_no_configured_value() {
    let markers = [
        ("UPSTREAM_URL", "https://refusal-marker-upstream.invalid"),
        ("AUTHORITY_PSEUDONYM_KEY_ALIAS", "refusal-marker-alias"),
        ("AUDIT_SQLITE_PATH", "refusal-marker-store/audit.sqlite"),
    ];
    for (mode, fixture) in deployment_modes() {
        let mut fixture = [&markers[..], REQUIRED_EVIDENCE, fixture].concat();
        if mode == "cluster" {
            // A cluster gateway keeps its audit in the shared database.
            fixture.retain(|(name, _)| *name != "AUDIT_SQLITE_PATH");
            fixture.insert(0, ("DEPLOYMENT_ID", "refusal-marker-deployment"));
        }
        let (result, _) = start(&fixture, None, nothing_to_check());
        let Err(StartupFailure::AuthorityEvidence(refusal)) = result else {
            panic!("{mode}: expected the activation refusal, got {result:?}");
        };
        let message = refusal.to_string();
        assert_eq!(message, refusal.message());
        for expected in [
            "authority_evidence_activation_unevidenced",
            "AUTHORITY_EVIDENCE_DURABILITY=required",
            "configuration.activate",
            mode,
        ] {
            assert!(message.contains(expected), "{mode}: {message}");
        }
        // Every value the environment holds is withheld, the markers and
        // the fixture's own alike.
        let debug = format!("{refusal:?}");
        for shown in [&message, &debug] {
            for (_, value) in &fixture {
                if !matches!(*value, "required" | "log" | "postgres") {
                    assert!(!shown.contains(value), "{mode}: {shown} shows {value}");
                }
            }
            assert!(!shown.contains("refusal-marker"), "{mode}: {shown}");
        }
    }
}
