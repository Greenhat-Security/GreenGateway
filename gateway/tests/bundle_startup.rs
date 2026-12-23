//! The gateway binary started from a mounted configuration bundle (issue
//! #242; ADR-0008, "Source modes"): the files `ggctl init` writes, served by
//! a real process, with the audit store of the state directory as witness.
#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use gateway_config::{
    bundle::{init, read_bundle, sha256_pin, FileRole, ProductionValidators, Profile, ReadOptions},
    ledger::{LedgerActor, RevisionLedger, RevisionSummary, LEDGER_FILE_NAME},
    state_dir::StateDirectory,
};

const DEADLINE: Duration = Duration::from_secs(20);

/// The administrative locator of the test server, the contract every
/// PostgreSQL-backed suite here skips on.
#[cfg(feature = "postgres")]
fn postgres_locator() -> Option<String> {
    let file = std::env::var("GATEWAY_TEST_POSTGRES_URL_FILE").ok()?;
    let contents = fs::read_to_string(file.trim()).ok()?;
    let locator = contents.trim();
    (!locator.is_empty()).then(|| locator.to_owned())
}

/// Runs one administrative statement on the test server.
#[cfg(feature = "postgres")]
fn administer(locator: &str, statement: &str) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            let (client, connection) = tokio_postgres::connect(locator, tokio_postgres::NoTls)
                .await
                .expect("the test server should accept a connection");
            let connection = tokio::spawn(connection);
            client
                .batch_execute(statement)
                .await
                .expect("the statement should run");
            drop(client);
            let _ = connection.await;
        });
}

/// A database of this test's own, dropped with it.
#[cfg(feature = "postgres")]
struct Database {
    locator: String,
    name: String,
}

#[cfg(feature = "postgres")]
impl Database {
    fn create(locator: String) -> Self {
        let name = format!("ggw_bundle_{}", uuid::Uuid::new_v4().simple());
        administer(&locator, &format!("CREATE DATABASE {name}"));
        Self { locator, name }
    }

    fn url(&self) -> String {
        let (server, _) = self.locator.rsplit_once('/').expect("a database name");
        format!("{server}/{}", self.name)
    }
}

#[cfg(feature = "postgres")]
impl Drop for Database {
    fn drop(&mut self) {
        administer(
            &self.locator,
            &format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name),
        );
    }
}

/// Kills a gateway a failed assertion left running.
struct Gateway(Child);

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("gg-bundle-start-{}", uuid::Uuid::new_v4()));
        let fixture = Self(root);
        for directory in [fixture.0.clone(), fixture.bundle(), fixture.state()] {
            fs::create_dir(&directory).expect("the directory should be created");
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .expect("the directory should be private");
        }
        fixture
    }

    fn bundle(&self) -> PathBuf {
        self.0.join("bundle")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    /// The development scaffold, listening on `address`, with `extra` at the
    /// end of its deployment's `spec`.
    fn write_bundle(&self, address: &str, extra: &str) {
        self.write_scaffold(&init::Answers::default(), address, extra);
    }

    fn write_scaffold(&self, answers: &init::Answers, address: &str, extra: &str) {
        let files = init::scaffold(Profile::Development, answers);
        let written = &files
            .iter()
            .find(|file| file.role == FileRole::Deployment)
            .expect("a scaffold has a deployment")
            .bytes;
        let text = std::str::from_utf8(written).expect("UTF-8");
        let moved = text.replace("127.0.0.1:8080", address) + extra;
        assert_ne!(moved, text, "the scaffold names its listener");
        for file in &files {
            let bytes = match file.role {
                FileRole::Deployment => moved.clone().into_bytes(),
                FileRole::Manifest => std::str::from_utf8(&file.bytes)
                    .expect("UTF-8")
                    .replace(&sha256_pin(written), &sha256_pin(moved.as_bytes()))
                    .into_bytes(),
                _ => file.bytes.clone(),
            };
            fs::write(self.bundle().join(file.name.as_str()), bytes)
                .expect("the bundle file should be written");
        }
    }

    /// The gateway with the bundle selected and nothing else in its
    /// environment.
    fn command(&self, host_inputs: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateway"));
        command
            .env_clear()
            .env("GATEWAY_CONFIG_SOURCE", "bundle")
            .env("GATEWAY_CONFIG_BUNDLE", self.bundle())
            .envs(host_inputs.iter().copied());
        command
    }

    fn start(&self, host_inputs: &[(&str, &str)]) -> Gateway {
        self.spawn(
            self.command(host_inputs)
                .env("GATEWAY_STATE_DIR", self.state()),
        )
    }

    /// A ledger whose first revision is the bundle as it is now.
    fn seed_ledger(&self) -> RevisionSummary {
        let bundle = read_bundle(
            &self.bundle(),
            ReadOptions { strict: true },
            &ProductionValidators,
        )
        .bundle
        .expect("the scaffold is valid");
        let held = StateDirectory::acquire(&self.state()).expect("the directory is free");
        let actor = LedgerActor::system("test-seed").expect("a system actor");
        let (_, seed) = RevisionLedger::seed(&held, &bundle, actor, std::time::SystemTime::now())
            .expect("a seed");
        seed
    }

    /// The gateway on the state directory's ledger, and nothing else.
    fn start_from_ledger(&self) -> Gateway {
        self.spawn(
            self.command(&[("GATEWAY_CONFIG_SOURCE", "ledger")])
                .env_remove("GATEWAY_CONFIG_BUNDLE")
                .env("GATEWAY_STATE_DIR", self.state()),
        )
    }

    fn spawn(&self, command: &mut Command) -> Gateway {
        Gateway(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("the gateway should start"),
        )
    }
}

fn stderr(gateway: &mut Gateway) -> String {
    let mut text = String::new();
    if let Some(mut stream) = gateway.0.stderr.take() {
        let _ = stream.read_to_string(&mut text);
    }
    text
}

fn status_line(address: &str, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(address).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).ok()?;
    Some(
        String::from_utf8_lossy(&response)
            .lines()
            .next()?
            .to_owned(),
    )
}

fn wait_for_exit(gateway: &mut Gateway) -> std::process::ExitStatus {
    let deadline = Instant::now() + DEADLINE;
    loop {
        if let Some(status) = gateway.0.try_wait().expect("the status should read") {
            return status;
        }
        assert!(Instant::now() < deadline, "the gateway did not exit");
        thread::sleep(Duration::from_millis(20));
    }
}

fn event_types(state: &Path) -> Vec<String> {
    let store = rusqlite::Connection::open(state.join("audit.sqlite3"))
        .expect("the audit store should open");
    let mut statement = store
        .prepare("SELECT event_type FROM audit_events ORDER BY id")
        .expect("the query should prepare");
    let rows = statement
        .query_map([], |row| row.get(0))
        .expect("the query should run");
    rows.collect::<Result<_, _>>()
        .expect("the rows should read")
}

fn free_address() -> String {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .to_string()
}

fn wait_until_live(gateway: &mut Gateway, address: &str) {
    let deadline = Instant::now() + DEADLINE;
    while !status_line(address, "/livez").is_some_and(|line| line.contains(" 200")) {
        if let Some(status) = gateway.0.try_wait().expect("the status should read") {
            panic!("the gateway exited ({status}): {}", stderr(gateway));
        }
        assert!(Instant::now() < deadline, "the gateway did not serve");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_binary_reads_a_referenced_secret_and_refuses_one_it_cannot() {
    let fixture = Fixture::new();
    let address = free_address();
    fixture.write_bundle(&address, "  upstream:\n    url: { secret: alias-canary }\n");
    let secrets = fixture.0.join("secrets-canary");
    fs::create_dir(&secrets).expect("the secrets root should be created");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700))
        .expect("the secrets root should be private");
    let aliases = r#"[{"id":"alias-canary","label":"Upstream","source":{"type":"file","key":"file-canary"}}]"#;
    let root = secrets.to_str().expect("UTF-8");
    let declared = [
        ("CONNECTION_SECRET_ALIASES", aliases),
        ("CONNECTION_SECRETS_ROOT", root),
    ];
    let refused = |host_inputs: &[(&str, &str)], code: &str| {
        let mut gateway = fixture.start(host_inputs);
        assert!(!wait_for_exit(&mut gateway).success());
        let text = stderr(&mut gateway);
        assert!(text.contains(code), "{code}: {text}");
        assert!(!text.contains("canary"), "{text}");
        assert!(
            !fixture.state().join("audit.sqlite3").exists(),
            "nothing is opened"
        );
    };
    let write = |value: &str| {
        let file = secrets.join("file-canary");
        fs::write(&file, value).expect("the secret should be written");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))
            .expect("the secret should be private");
    };
    refused(&[], "secret.alias_unknown");
    refused(&declared, "secret.unavailable");
    write("");
    refused(&declared, "secret.invalid_material");
    write("value-canary is not a url");
    refused(&declared, "bundle.invalid_deployment_setting");

    write("https://upstream.example.test");
    let mut gateway = fixture.start(&declared);
    wait_until_live(&mut gateway, &address);
}

#[test]
fn the_binary_serves_a_scaffolded_bundle_and_records_what_it_activated() {
    let fixture = Fixture::new();
    let address = free_address();
    fixture.write_bundle(&address, "");
    let mut gateway = fixture.start(&[]);
    wait_until_live(&mut gateway, &address);
    // The state directory is locked while the gateway serves, and the
    // scaffold's default-deny policy is enforced.
    assert!(StateDirectory::acquire(&fixture.state()).is_err());
    let refused = status_line(&address, "/anything").expect("an answer");
    assert!(
        refused.contains(" 401") || refused.contains(" 403"),
        "{refused}"
    );

    stop(&mut gateway);

    StateDirectory::acquire(&fixture.state()).expect("the lock is released");
    let events = event_types(&fixture.state());
    let position = |name| events.iter().position(|event| event == name);
    assert!(position("config.activated").is_some(), "{events:?}");
    assert!(
        position("config.activated") < position("gateway.ready"),
        "{events:?}"
    );

    // The same directory with one changed byte is refused before anything
    // starts, and the refusal quotes nothing from the bundle.
    fs::write(
        fixture.bundle().join("policy.json"),
        r#"{"schema_version": "0.1.0", "id": "tamper-canary"}"#,
    )
    .expect("the policy should be replaced");
    let mut gateway = fixture.start(&[]);
    assert!(!wait_for_exit(&mut gateway).success());
    let text = stderr(&mut gateway);
    assert!(text.contains("bundle.digest_mismatch"), "{text}");
    assert!(!text.contains("tamper-canary"), "{text}");
}

fn stop(gateway: &mut Gateway) {
    let signalled = Command::new("kill")
        .args(["-TERM", &gateway.0.id().to_string()])
        .status()
        .expect("kill should run");
    assert!(signalled.success());
    let status = wait_for_exit(gateway);
    assert!(status.success(), "{status}: {}", stderr(gateway));
}

/// Ledger mode: the desired revision is served and recorded active, and a
/// state directory without a sound ledger starts nothing.
#[test]
fn the_binary_serves_a_ledgers_desired_revision_and_refuses_a_damaged_ledger() {
    let fixture = Fixture::new();
    let address = free_address();
    fixture.write_bundle(&address, "");
    let mut gateway = fixture.start_from_ledger();
    assert!(!wait_for_exit(&mut gateway).success());
    let text = stderr(&mut gateway);
    assert!(text.contains("ledger.missing"), "{text}");

    let seed = fixture.seed_ledger();
    // The ledger holds the configuration; the bundle it came from is gone.
    fs::remove_dir_all(fixture.bundle()).expect("the bundle should be removed");

    let mut gateway = fixture.start_from_ledger();
    wait_until_live(&mut gateway, &address);
    assert!(StateDirectory::acquire(&fixture.state()).is_err());
    let refused = status_line(&address, "/anything").expect("an answer");
    assert!(
        refused.contains(" 401") || refused.contains(" 403"),
        "{refused}"
    );
    stop(&mut gateway);
    let held = StateDirectory::acquire(&fixture.state()).expect("the lock is released");
    let state = RevisionLedger::inspect(&held).expect("a sound ledger");
    assert_eq!(state.active.as_ref(), Some(&seed.revision));
    drop(held);
    let store = rusqlite::Connection::open(fixture.state().join("audit.sqlite3"))
        .expect("the audit store should open");
    let payload: String = store
        .query_row(
            "SELECT payload_json FROM audit_events WHERE event_type = 'config.activated'",
            [],
            |row| row.get(0),
        )
        .expect("one activation");
    assert!(payload.contains(r#""source_mode":"ledger""#), "{payload}");
    assert!(payload.contains(seed.revision.as_str()), "{payload}");
    drop(store);

    let ledger = fixture.state().join(LEDGER_FILE_NAME);
    let mut bytes = fs::read(&ledger).expect("the ledger should read");
    let middle = bytes.len() / 2;
    bytes.truncate(middle);
    fs::write(&ledger, bytes).expect("the ledger should be damaged");
    let mut gateway = fixture.start_from_ledger();
    assert!(!wait_for_exit(&mut gateway).success());
    let text = stderr(&mut gateway);
    assert!(text.contains("ledger."), "{text}");
}

/// PostgreSQL is a cluster's authority, so a ledger never starts one.
#[cfg(feature = "postgres")]
#[test]
fn the_binary_refuses_a_ledger_whose_revision_is_a_clusters() {
    let answers = init::read_answers(
        b"apiVersion: greengateway.dev/v1alpha1\nkind: GatewayInitAnswers\nspec:\n  topology: cluster\n",
        init::AnswersSyntax::Yaml,
    )
    .expect("the answers are valid");
    let fixture = Fixture::new();
    fixture.write_scaffold(
        &answers,
        &free_address(),
        "    postgres:\n      tls_mode: loopback-dev\n  cluster:\n    deployment_id: ledger-test\n",
    );
    fixture.seed_ledger();
    let mut gateway = fixture.start_from_ledger();
    assert!(!wait_for_exit(&mut gateway).success());
    let text = stderr(&mut gateway);
    assert!(text.contains("source.mode_unavailable"), "{text}");
    let held = StateDirectory::acquire(&fixture.state()).expect("the lock is released");
    let state = RevisionLedger::inspect(&held).expect("a sound ledger");
    assert_eq!(state.active, None);
}

/// A cluster bundle on a real database: the migration command runs with none
/// of the deployment's secrets, and the gateway and the other one-shot
/// commands refuse to run without them.
#[cfg(feature = "postgres")]
#[test]
fn the_binary_migrates_and_serves_a_cluster_bundle() {
    let Some(locator) = postgres_locator() else {
        eprintln!("skipping: GATEWAY_TEST_POSTGRES_URL_FILE names no test database");
        return;
    };
    let answers = init::read_answers(
        b"apiVersion: greengateway.dev/v1alpha1\nkind: GatewayInitAnswers\nspec:\n  topology: cluster\n",
        init::AnswersSyntax::Yaml,
    )
    .expect("the answers are valid");
    let database = Database::create(locator);
    let fixture = Fixture::new();
    let address = free_address();
    // `state` is the scaffold's last section.
    fixture.write_scaffold(
        &answers,
        &address,
        "    postgres:\n      tls_mode: loopback-dev\n  cluster:\n    deployment_id: bundle-test\n  upstream:\n    url: { secret: alias-canary }\n",
    );
    let secrets = fixture.0.join("secrets");
    fs::create_dir(&secrets).expect("the secrets root should be created");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700))
        .expect("the secrets root should be private");
    for (name, material) in [
        ("database-url", database.url()),
        // A key file holds exactly 32 bytes.
        ("rate-limit-key", uuid::Uuid::new_v4().simple().to_string()),
        ("upstream", "https://upstream.example.test".to_owned()),
    ] {
        let file = secrets.join(name);
        fs::write(&file, material).expect("the secret should be written");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))
            .expect("the secret should be private");
    }
    let database_url = secrets.join("database-url");
    let bootstrap = [
        ("DATABASE_URL_FILE", database_url.to_str().expect("UTF-8")),
        (
            "RATE_LIMIT_KEYRING",
            r#"[{"id":"bundle-test","file":"rate-limit-key","role":"primary"}]"#,
        ),
        ("CONNECTION_SECRETS_ROOT", secrets.to_str().expect("UTF-8")),
    ];
    let run = |host_inputs: &[(&str, &str)], arguments: &[&str]| {
        let output = fixture
            .command(host_inputs)
            .args(arguments)
            .output()
            .expect("the command should run");
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        assert!(!text.contains("canary"), "{text}");
        (output.status.success(), text)
    };

    let (ok, text) = run(&[], &["migrate", "check"]);
    assert!(!ok && text.contains("DATABASE_URL_FILE"), "{text}");
    let (ok, text) = run(&bootstrap, &["migrate", "check"]);
    assert!(!ok, "an empty database is not current: {text}");
    let (ok, text) = run(&bootstrap, &["migrate", "up"]);
    assert!(ok, "{text}");
    let (ok, text) = run(&bootstrap, &["migrate", "check"]);
    assert!(ok, "{text}");
    for command in [&[][..], &["cluster-members"]] {
        let (ok, text) = run(&bootstrap, command);
        assert!(!ok && text.contains("secret.alias_unknown"), "{text}");
    }

    let aliases =
        r#"[{"id":"alias-canary","label":"Upstream","source":{"type":"file","key":"upstream"}}]"#;
    let mut inputs = bootstrap.to_vec();
    inputs.push(("CONNECTION_SECRET_ALIASES", aliases));
    // The first policy of a cluster comes from a standalone deployment.
    let policy = fixture.0.join("policy.json");
    fs::write(
        &policy,
        r#"{"schema_version": "0.1.0", "id": "imported", "default_action": "deny"}"#,
    )
    .expect("the policy should be written");
    let source = fixture.0.join("standalone.env");
    fs::write(&source, format!("POLICY_FILE={}\n", policy.display()))
        .expect("the source environment should be written");
    let from = source.to_str().expect("UTF-8");
    let (ok, text) = run(&inputs, &["import-standalone", "--from", from, "--apply"]);
    assert!(ok, "{text}");
    let mut gateway = fixture.spawn(&mut fixture.command(&inputs));
    wait_until_live(&mut gateway, &address);
    let (ok, text) = run(&inputs, &["cluster-members"]);
    assert!(ok && text.contains("members=1 live=1"), "{text}");
}
