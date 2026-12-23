//! `GATEWAY_SECRET_FILES` against the real binary (ADR-0010): the files are
//! written, the process that serves has neither variable in its environment,
//! and a setting that names a handed-over file accepts it.
#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const FILES: &str = "GATEWAY_SECRET_FILES";
const DIRECTORY: &str = "GATEWAY_SECRET_FILES_DIR";
/// `[b'K'; 32]`, a keyring key.
const KEY_BASE64: &str = "S0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0s=";

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "greengateway-secret-files-process-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).expect("fixture root should create");
        Self { root }
    }

    fn secrets(&self) -> PathBuf {
        self.root.join("secrets")
    }

    /// A gateway whose local-secret keyring names a handed-over key.
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateway"));
        command
            .env_clear()
            .env(FILES, format!(r#"{{"key":{{"base64":"{KEY_BASE64}"}}}}"#))
            .env(DIRECTORY, self.secrets())
            .env("CONNECTION_SECRETS_ROOT", self.secrets())
            .env(
                "CONNECTION_LOCAL_SECRET_KEYRING",
                r#"[{"id":"k1","file":"key","role":"primary"}]"#,
            )
            .env(
                "CONNECTIONS_SQLITE_PATH",
                self.root.join("connections.sqlite"),
            )
            .env("AUTH_ENABLED", "false")
            .env("CSRF_ENABLED", "false")
            .env("AUDIT_DURABILITY", "best_effort")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether a gateway answers at `address`. An accepted connection alone does not
/// say who accepted it, and the port was free for anyone until the gateway
/// took it.
fn answers_livez(address: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect(address) else {
        return false;
    };
    let mut status = [0; 12];
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .and_then(|()| {
            stream.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        })
        .and_then(|()| stream.read_exact(&mut status))
        .is_ok_and(|()| &status == b"HTTP/1.1 200")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn the_serving_process_has_the_files_and_not_the_variables() {
    let fixture = Fixture::new();
    let address: SocketAddr = TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a loopback port should be free");
    let mut gateway = Running(
        fixture
            .command()
            .env("LISTEN_ADDR", address.to_string())
            .spawn()
            .expect("the gateway should start"),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while !answers_livez(address) {
        assert!(
            gateway.0.try_wait().expect("status is readable").is_none(),
            "the gateway stopped before it answered"
        );
        assert!(Instant::now() < deadline, "the gateway never answered");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        fs::read(fixture.secrets().join("key")).expect("the key should be written"),
        [b'K'; 32]
    );
    // The process listening is the one the test spawned, and its own
    // environment no longer has the secret.
    #[cfg(target_os = "linux")]
    {
        let environment = fs::read(format!("/proc/{}/environ", gateway.0.id()))
            .expect("the environment should be readable");
        let environment = String::from_utf8_lossy(&environment);
        assert!(environment.contains("CONNECTION_SECRETS_ROOT="));
        assert!(!environment.contains("GATEWAY_SECRET_FILES"));
        assert!(!environment.contains(KEY_BASE64));
    }
}

#[test]
fn a_one_shot_command_keeps_its_arguments_and_exit_status() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .args(["connection-secrets", "reencrypt", "--batch-size", "1"])
        .output()
        .expect("the command should run");
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("reencrypted=0 remaining=0"));

    let refused = fixture
        .command()
        .args(["connection-secrets", "no-such-command"])
        .output()
        .expect("the command should run");
    assert!(!refused.status.success());
}

#[test]
fn a_container_probe_writes_nothing() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .args(["healthcheck", "http://127.0.0.1:1/livez"])
        .output()
        .expect("the probe should run");
    assert!(!output.status.success(), "nothing listens on the port");
    assert!(!fixture.secrets().exists());
}

#[test]
fn half_a_handoff_or_a_malformed_one_stops_startup() {
    let fixture = Fixture::new();
    let mut without_directory = fixture.command();
    without_directory.env_remove(DIRECTORY);
    let mut without_files = fixture.command();
    without_files.env_remove(FILES);
    let mut malformed = fixture.command();
    malformed.env(FILES, r#"{"key":"secret-canary"}"#);
    for (mut command, setting) in [
        (without_directory, DIRECTORY),
        (without_files, FILES),
        (malformed, FILES),
    ] {
        let output = command.output().expect("the gateway should run");
        assert!(!output.status.success());
        let text = text(&output);
        assert!(text.contains(&format!("Error: {setting}: ")), "{text}");
        assert!(!text.contains("secret-canary"), "{text}");
        assert!(!text.contains(KEY_BASE64), "{text}");
    }
    assert!(!fixture.secrets().exists());
}
