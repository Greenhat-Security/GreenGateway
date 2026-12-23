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
    bundle::{init, sha256_pin, FileRole, Profile},
    state_dir::StateDirectory,
};

const DEADLINE: Duration = Duration::from_secs(20);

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
        let files = init::scaffold(Profile::Development, &init::Answers::default());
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

    fn start(&self, host_inputs: &[(&str, &str)]) -> Gateway {
        Gateway(
            Command::new(env!("CARGO_BIN_EXE_gateway"))
                .env_clear()
                .env("GATEWAY_CONFIG_SOURCE", "bundle")
                .env("GATEWAY_CONFIG_BUNDLE", self.bundle())
                .env("GATEWAY_STATE_DIR", self.state())
                .envs(host_inputs.iter().copied())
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

    let signalled = Command::new("kill")
        .args(["-TERM", &gateway.0.id().to_string()])
        .status()
        .expect("kill should run");
    assert!(signalled.success());
    let status = wait_for_exit(&mut gateway);
    assert!(status.success(), "{status}: {}", stderr(&mut gateway));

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
