use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use gateway_config::{
    bundle::{read_bundle, sha256_pin, ProductionBundle, PublishedSchemasOnly, ReadOptions},
    ledger::{LedgerActor, RevisionLedger},
    state_dir::{filesystem_kind, FilesystemKind, StateDirectory, StateFile},
};
use serde_json::Value;

use super::*;
use crate::{
    diagnostic::Exit,
    doctor::{Stage, OTHER_CHECKS},
    report::tests::Captured,
    validate::tests::{assert_no_canary, codes, report, run, Fixture, CANARY, DENY_POLICY},
};

/// A state directory whose name carries the canary, so a path that reaches
/// any output is caught.
struct State(PathBuf);

impl Drop for State {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl State {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "ggctl-doctor-{CANARY}-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("the directory should create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("permissions should set");
        }
        Self(path)
    }

    /// A state directory with a seeded ledger and, as the audit store, a
    /// copy of the ledger's database with the application ID the gateway's
    /// stores carry: any SQLite database is a store to these checks.
    fn seeded(label: &str) -> Self {
        let state = Self::new(label);
        let bundle = Fixture::valid();
        let read = read_bundle(&bundle.root, ReadOptions::default(), &PublishedSchemasOnly);
        let bundle = read.bundle.expect("the fixture bundle reads");
        let held = StateDirectory::acquire(&state.0).expect("the state directory locks");
        let actor = LedgerActor::system("ggctl-ledger-seed").expect("recordable");
        let (ledger, _) = RevisionLedger::seed(
            &held,
            &bundle,
            actor,
            UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )
        .expect("seed");
        drop(ledger);
        drop(held);
        let mut database = fs::read(state.store(StateFile::ConfigLedger)).expect("the ledger");
        // The header's application ID, at offset 68.
        database[68..72].copy_from_slice(&[0; 4]);
        fs::write(state.store(StateFile::Audit), database).expect("the audit store");
        // Key material beside the stores is never read.
        fs::write(state.0.join("connection-master.key"), CANARY).expect("a key file");
        state
    }

    fn text(&self) -> &str {
        self.0.to_str().expect("UTF-8")
    }

    fn store(&self, store: StateFile) -> PathBuf {
        self.0.join(store.file_name())
    }

    fn beside(&self, store: StateFile, suffix: &str) -> PathBuf {
        self.0.join(format!("{}{suffix}", store.file_name()))
    }

    /// Every entry and its bytes, except the ones a reader may create: the
    /// lock file and SQLite's empty `-wal` and `-shm` files.
    fn contents(&self) -> Vec<(String, Vec<u8>)> {
        let mut contents: Vec<_> = fs::read_dir(&self.0)
            .expect("lists")
            .map(|entry| {
                let entry = entry.expect("entry");
                let name = entry.file_name().into_string().expect("UTF-8");
                let bytes = fs::read(entry.path()).expect("reads");
                (name, bytes)
            })
            .filter(|(name, bytes)| {
                name != "state.lock"
                    && !name.ends_with("-shm")
                    && !(name.ends_with("-wal") && bytes.is_empty())
            })
            .collect();
        contents.sort();
        contents
    }
}

/// Every entry of `directory` and its bytes.
fn snapshot(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut contents: Vec<_> = fs::read_dir(directory)
        .expect("lists")
        .map(|entry| {
            let entry = entry.expect("entry");
            let name = entry.file_name().into_string().expect("UTF-8");
            (name, fs::read(entry.path()).expect("reads"))
        })
        .collect();
    contents.sort();
    contents
}

/// How many checks a bundle gives, all reported before the directory's.
fn bundle_checks() -> usize {
    Stage::ALL.len() + OTHER_CHECKS.len()
}

/// The bundle rows of `Fixture::valid()`: every check passes, and its
/// deployment holds no secret reference.
fn assert_valid_bundle(checks: &[(String, String, String)]) {
    let (last, others) = checks[..bundle_checks()]
        .split_last()
        .expect("bundle checks");
    assert!(others.iter().all(|(_, status, _)| status == "pass"));
    assert_eq!(
        (last.0.as_str(), last.1.as_str(), last.2.as_str()),
        ("bundle.secret_references", "skipped", "doctor.not_declared")
    );
}

/// What `state_dir.free_space` reports on a directory whose stores fit:
/// measured on Linux and macOS, and unchecked elsewhere.
fn free_space_row() -> (&'static str, &'static str) {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        ("pass", "doctor.passed")
    } else {
        ("skipped", "doctor.free_space_unchecked")
    }
}

/// `(id, status, reason)` for every check of a doctor report.
fn statuses(report: &Value) -> Vec<(String, String, String)> {
    report["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| {
            let field = |name: &str| check[name].as_str().expect(name).to_owned();
            (field("id"), field("status"), field("reason"))
        })
        .collect()
}

/// The statuses `stores` gives the store checks, with every other store
/// `skipped` because the directory does not hold it.
fn expected(state: &Path, stores: &[(StateFile, &str, &str)]) -> Vec<(String, String, String)> {
    let filesystem = match filesystem_kind(state) {
        FilesystemKind::Local => ("pass", "doctor.passed"),
        FilesystemKind::Network => ("warning", "state_dir.network_filesystem"),
        FilesystemKind::Unchecked => ("skipped", "doctor.filesystem_unchecked"),
    };
    let mut rows = vec![
        ("state_dir.lock".to_owned(), "pass", "doctor.passed"),
        (
            "state_dir.filesystem".to_owned(),
            filesystem.0,
            filesystem.1,
        ),
        ("state_dir.stores".to_owned(), "pass", "doctor.passed"),
    ];
    for store in StateFile::ALL {
        let (status, reason) = stores
            .iter()
            .find(|(found, _, _)| *found == store)
            .map_or(("skipped", "doctor.not_present"), |(_, status, reason)| {
                (*status, *reason)
            });
        rows.push((format!("store.{}", store.id()), status, reason));
    }
    let free_space = free_space_row();
    rows.push((
        "state_dir.free_space".to_owned(),
        free_space.0,
        free_space.1,
    ));
    rows.push((
        "state_dir.ledger_drift".to_owned(),
        "skipped",
        "doctor.bundle_not_supplied",
    ));
    rows.into_iter()
        .map(|(id, status, reason)| (id, status.to_owned(), reason.to_owned()))
        .collect()
}

fn doctor(state: &State) -> (Exit, Value, Captured) {
    let (exit, captured) = run(&["doctor", "--state-dir", state.text(), "--format", "json"]);
    let found = report(&captured);
    assert_no_canary(&captured);
    assert_eq!(found["command"], "doctor");
    (exit, found, captured)
}

/// `doctor BUNDLE --state-dir DIR --format json`.
fn doctor_beside(bundle: &Fixture, state: &State) -> (Exit, Value, Captured) {
    let (exit, captured) = run(&[
        "doctor",
        bundle.path(),
        "--state-dir",
        state.text(),
        "--format",
        "json",
    ]);
    let found = report(&captured);
    assert_no_canary(&captured);
    assert_eq!(found["command"], "doctor");
    (exit, found, captured)
}

/// `(status, reason)` of the check `id`.
fn row(found: &Value, id: &str) -> (String, String) {
    statuses(found)
        .into_iter()
        .find(|(found, _, _)| found == id)
        .map(|(_, status, reason)| (status, reason))
        .unwrap_or_else(|| panic!("no check {id}"))
}

/// Whether `id` is advice, reported with `warning` severity.
fn advice(id: &str) -> bool {
    matches!(
        id,
        "state_dir.filesystem" | "state_dir.free_space" | "state_dir.ledger_drift"
    )
}

fn pair(status: &str, reason: &str) -> (String, String) {
    (status.to_owned(), reason.to_owned())
}

#[test]
fn free_space_is_judged_against_the_stores_size() {
    assert_eq!(free_space(Some(100), 100), (Status::Pass, Reason::Passed));
    assert_eq!(
        free_space(Some(u64::MAX), 0),
        (Status::Pass, Reason::Passed)
    );
    assert_eq!(
        free_space(Some(99), 100),
        (Status::Warning, Reason::FreeSpaceLow)
    );
    assert_eq!(
        free_space(Some(0), u64::MAX),
        (Status::Warning, Reason::FreeSpaceLow)
    );
    for required in [0, 100] {
        assert_eq!(
            free_space(None, required),
            (Status::Skipped, Reason::FreeSpaceUnchecked)
        );
    }

    // The wiring: a size that could not be read, or a directory with no
    // store, is incomplete whatever the platform reports, never a pass.
    for available in [None, Some(0), Some(u64::MAX)] {
        assert_eq!(
            free_space_check(true, None, available),
            (Status::Skipped, Reason::Incomplete)
        );
        assert_eq!(
            free_space_check(false, Some(0), available),
            (Status::Skipped, Reason::Incomplete)
        );
    }
    assert_eq!(
        free_space_check(true, Some(100), Some(100)),
        (Status::Pass, Reason::Passed)
    );
    assert_eq!(
        free_space_check(true, Some(100), Some(99)),
        (Status::Warning, Reason::FreeSpaceLow)
    );
    assert_eq!(
        free_space_check(true, Some(100), None),
        (Status::Skipped, Reason::FreeSpaceUnchecked)
    );
}

#[test]
fn the_ledger_matches_the_bundle_it_was_seeded_from() {
    let state = State::seeded("matches");
    let bundle = Fixture::valid();
    let before = (state.contents(), snapshot(&bundle.root));
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Success, "{found}");
    // The bundle's checks first, then the directory's.
    let checks = statuses(&found);
    assert_eq!(checks.len(), bundle_checks() + CHECKS.len());
    assert_eq!(checks[0].0, "bundle.files");
    assert_valid_bundle(&checks);
    let mut wanted = expected(
        &state.0,
        &[
            (StateFile::Audit, "pass", "doctor.passed"),
            (StateFile::ConfigLedger, "pass", "doctor.passed"),
        ],
    );
    *wanted.last_mut().expect("the drift check") = (
        "state_dir.ledger_drift".to_owned(),
        "pass".to_owned(),
        "doctor.passed".to_owned(),
    );
    assert_eq!(checks[bundle_checks()..], wanted);
    assert_eq!(found["result"]["bundle"]["name"], "payments-production");
    assert!(found["result"].get("environment").is_none());
    assert!(codes(&found).is_empty(), "{found}");
    assert_eq!((state.contents(), snapshot(&bundle.root)), before);

    let (exit, captured) = run(&["doctor", bundle.path(), "--state-dir", state.text()]);
    assert_eq!(exit, Exit::Success);
    assert!(
        captured.stdout().starts_with(
            "bundle payments-production (greengateway.dev/v1alpha1) and state directory: offline checks\n"
        ),
        "{}",
        captured.stdout()
    );
    assert!(
        captured
            .stdout()
            .contains("  pass     state_dir.ledger_drift           doctor.passed\n"),
        "{}",
        captured.stdout()
    );
    assert!(captured.stdout().ends_with("no required check failed\n"));
    assert_no_canary(&captured);
    assert_eq!((state.contents(), snapshot(&bundle.root)), before);
}

#[test]
fn a_different_bundle_is_ledger_drift_and_only_a_warning() {
    let state = State::seeded("drift");
    // Another profile, and the seeded bundle with one byte added to its
    // policy file: either is another source bundle.
    for bundle in [
        Fixture::with("migration", DENY_POLICY),
        Fixture::with("production", &format!("{DENY_POLICY}\n")),
    ] {
        let (exit, found, _) = doctor_beside(&bundle, &state);
        assert_eq!(exit, Exit::Success, "{found}");
        assert_eq!(
            row(&found, "state_dir.ledger_drift"),
            pair("warning", "doctor.ledger_drift")
        );
        assert_eq!(
            row(&found, "store.config_ledger"),
            pair("pass", "doctor.passed")
        );
        let checks = found["result"]["checks"].as_array().expect("checks");
        let drift = checks.last().expect("the drift check");
        assert_eq!(drift["id"], "state_dir.ledger_drift");
        assert_eq!(drift["severity"], "warning");
        assert_eq!(drift["remediation"], "docs/ggctl.md#doctor-checks");
        assert!(codes(&found).is_empty(), "{found}");
    }
}

#[test]
fn drift_is_skipped_without_a_ledger_or_an_accepted_bundle() {
    let bundle = Fixture::valid();

    // A directory that holds a store but no ledger.
    let state = State::seeded("no-ledger");
    fs::remove_file(state.store(StateFile::ConfigLedger)).expect("the ledger removes");
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Success, "{found}");
    assert_eq!(
        row(&found, "store.config_ledger"),
        pair("skipped", "doctor.not_present")
    );
    assert_eq!(
        row(&found, "state_dir.ledger_drift"),
        pair("skipped", "doctor.not_present")
    );

    // A ledger that does not verify: nothing to compare with.
    let state = State::seeded("bad-ledger");
    let ledger = state.store(StateFile::ConfigLedger);
    let mut database = fs::read(&ledger).expect("the ledger");
    database[60..64].copy_from_slice(&99_u32.to_be_bytes());
    fs::write(&ledger, database).expect("the ledger writes");
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Invalid, "{found}");
    assert_eq!(row(&found, "store.config_ledger").0, "fail");
    assert_eq!(
        row(&found, "state_dir.ledger_drift"),
        pair("skipped", "doctor.incomplete")
    );

    // A bundle the reader does not accept: its checks fail the doctor, and
    // the directory is still checked.
    let state = State::seeded("bad-bundle");
    bundle.write("bundle.yaml", &format!("{CANARY}: [\n"));
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_ne!(exit, Exit::Success, "{found}");
    assert!(codes(&found).contains(&"doctor.required_check_failed".to_owned()));
    assert_eq!(
        row(&found, "store.config_ledger"),
        pair("pass", "doctor.passed")
    );
    assert_eq!(
        row(&found, "state_dir.ledger_drift"),
        pair("skipped", "doctor.incomplete")
    );
}

#[test]
fn a_healthy_state_directory_passes_and_nothing_in_it_is_written() {
    let state = State::seeded("healthy");
    let before = state.contents();
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Success, "{found}");
    assert_eq!(
        statuses(&found),
        expected(
            &state.0,
            &[
                (StateFile::Audit, "pass", "doctor.passed"),
                (StateFile::ConfigLedger, "pass", "doctor.passed"),
            ]
        )
    );
    assert!(found["result"].get("bundle").is_none());
    assert!(found["result"].get("environment").is_none());
    let checks = found["result"]["checks"].as_array().expect("checks");
    assert!(checks.iter().all(|check| check["severity"]
        == if advice(check["id"].as_str().expect("id")) {
            "warning"
        } else {
            "error"
        }));
    assert_eq!(state.contents(), before);

    // The human form lists every check on standard output.
    let (exit, captured) = run(&["doctor", "--state-dir", state.text()]);
    assert_eq!(exit, Exit::Success);
    assert!(captured
        .stdout()
        .starts_with("state directory: offline checks\n"));
    assert!(captured
        .stdout()
        .contains("  pass     store.config_ledger     doctor.passed\n"));
    assert!(captured
        .stdout()
        .contains("  skipped  store.discovery         doctor.not_present\n"));
    assert!(captured.stdout().ends_with("no required check failed\n"));
    assert_no_canary(&captured);
    assert_eq!(state.contents(), before);
}

#[test]
fn a_locked_or_unusable_state_directory_fails_the_lock_check_and_skips_the_rest() {
    let state = State::seeded("locked");
    let held = StateDirectory::acquire(&state.0).expect("a gateway holds the lock");
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Conflict);
    assert_eq!(
        codes(&found),
        ["state_dir.locked", "doctor.required_check_failed"]
    );
    assert_eq!(found["diagnostics"][0]["location"]["argument"], 2);
    let checks = statuses(&found);
    assert_eq!(
        checks[0],
        (
            "state_dir.lock".to_owned(),
            "fail".to_owned(),
            "state_dir.locked".to_owned()
        )
    );
    assert_eq!(
        found["result"]["checks"][0]["remediation"],
        "docs/ggctl.md#state_dir-diagnostics"
    );
    assert_eq!(checks.len(), CHECKS.len());
    assert!(checks[1..]
        .iter()
        .all(|(_, status, reason)| status == "skipped" && reason == "doctor.incomplete"));
    let records = found["result"]["checks"].as_array().expect("checks");
    for check in &records[1..] {
        let id = check["id"].as_str().expect("id");
        assert_eq!(
            check["severity"],
            if advice(id) { "warning" } else { "error" },
            "{id}"
        );
    }

    // A bundle beside a locked directory is still read and checked.
    let bundle = Fixture::valid();
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Conflict);
    let checks = statuses(&found);
    assert_valid_bundle(&checks);
    assert_eq!(checks[bundle_checks()].1, "fail");
    assert!(checks[bundle_checks() + 1..]
        .iter()
        .all(|(_, status, reason)| status == "skipped" && reason == "doctor.incomplete"));
    drop(held);

    let missing = State::new("missing");
    let path = missing.0.join("absent");
    let (exit, captured) = run(&[
        "doctor",
        "--state-dir",
        path.to_str().expect("UTF-8"),
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Invalid);
    let found = report(&captured);
    assert_eq!(
        codes(&found),
        ["state_dir.missing", "doctor.required_check_failed"]
    );
    assert_no_canary(&captured);
}

#[test]
fn a_corrupt_or_misnamed_store_fails_its_check_and_the_doctor() {
    let state = State::seeded("corrupt");
    fs::write(state.store(StateFile::Principals), CANARY.repeat(256)).expect("not a database");
    // The ledger's database under the Connections store's name.
    fs::copy(
        state.store(StateFile::ConfigLedger),
        state.store(StateFile::Connections),
    )
    .expect("a misnamed store");
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Invalid);
    assert_eq!(
        statuses(&found),
        expected(
            &state.0,
            &[
                (StateFile::Audit, "pass", "doctor.passed"),
                (StateFile::Principals, "fail", "backup.store_corrupt"),
                (
                    StateFile::Connections,
                    "fail",
                    "doctor.store_identity_mismatch"
                ),
                (StateFile::ConfigLedger, "pass", "doctor.passed"),
            ]
        )
    );
    assert_eq!(
        codes(&found),
        ["backup.store_corrupt", "doctor.required_check_failed"]
    );
    assert_eq!(found["diagnostics"][0]["location"]["argument"], 2);
    assert_eq!(
        found["result"]["checks"][5]["remediation"],
        "docs/ggctl.md#backup-diagnostics"
    );
    assert_eq!(
        found["result"]["checks"][6]["remediation"],
        "docs/ggctl.md#doctor-checks"
    );
}

#[test]
fn a_ledger_that_does_not_verify_fails_with_the_ledger_code() {
    let state = State::seeded("ledger");
    let ledger = state.store(StateFile::ConfigLedger);
    let mut database = fs::read(&ledger).expect("the ledger");
    // The header's user version, at offset 60: a ledger format this build
    // does not read. SQLite's integrity check does not cover the header.
    database[60..64].copy_from_slice(&99_u32.to_be_bytes());
    fs::write(&ledger, database).expect("the ledger writes");
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Invalid);
    let checks = statuses(&found);
    let (id, status, reason) = &checks[9];
    assert_eq!(id, "store.config_ledger");
    assert_eq!(status, "fail");
    assert!(reason.starts_with("ledger."), "{reason}");
    assert_eq!(
        found["result"]["checks"][9]["remediation"],
        "docs/ggctl.md#ledger-diagnostics"
    );
    assert_eq!(codes(&found)[1], "doctor.required_check_failed");
    assert_eq!(found["diagnostics"][0]["location"]["argument"], 2);
}

#[test]
fn journals_are_reported_and_never_replayed_or_removed() {
    let state = State::seeded("journals");
    // A pending rollback journal: the store is not opened.
    let journal = state.beside(StateFile::Audit, "-journal");
    fs::write(&journal, CANARY).expect("journal");
    // A write-ahead log beside the ledger: whatever it holds, it is not
    // checkpointed into the ledger, and the ledger still verifies.
    let wal = state.beside(StateFile::ConfigLedger, "-wal");
    fs::write(&wal, CANARY).expect("log");
    let before = state.contents();
    // A store that could not be checked fails: never a silent pass.
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Invalid, "{found}");
    assert_eq!(
        statuses(&found),
        expected(
            &state.0,
            &[
                (StateFile::Audit, "fail", "doctor.journal_pending"),
                (StateFile::ConfigLedger, "warning", "doctor.wal_pending"),
            ]
        )
    );
    assert_eq!(codes(&found), ["doctor.required_check_failed"]);
    assert_eq!(state.contents(), before);
    assert_eq!(fs::read(&journal).expect("journal"), CANARY.as_bytes());

    // A journal whose header a commit in PERSIST mode zeroed holds no
    // interrupted transaction: the store is opened and checked.
    fs::write(&journal, [0_u8; 512]).expect("journal");
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Success, "{found}");
    assert_eq!(
        statuses(&found),
        expected(
            &state.0,
            &[
                (StateFile::Audit, "pass", "doctor.passed"),
                (StateFile::ConfigLedger, "warning", "doctor.wal_pending"),
            ]
        )
    );
}

#[test]
fn a_directory_that_holds_no_store_fails() {
    // An admissible directory with no store in it, as a mistyped path or an
    // unmounted volume gives: nothing was checked, so it does not pass.
    let state = State::new("empty");
    fs::write(state.0.join("unrelated.txt"), CANARY).expect("an unrelated file");
    let (exit, found, _) = doctor(&state);
    assert_eq!(exit, Exit::Invalid, "{found}");
    let mut wanted = expected(&state.0, &[]);
    wanted[2] = (
        "state_dir.stores".to_owned(),
        "fail".to_owned(),
        "doctor.no_store".to_owned(),
    );
    // With no store, there is no size to judge the free space against.
    wanted[10] = (
        "state_dir.free_space".to_owned(),
        "skipped".to_owned(),
        "doctor.incomplete".to_owned(),
    );
    assert_eq!(statuses(&found), wanted);
    assert_eq!(found["result"]["checks"][2]["severity"], "error");
    assert_eq!(codes(&found), ["doctor.required_check_failed"]);

    let (exit, captured) = run(&["doctor", "--state-dir", state.text()]);
    assert_eq!(exit, Exit::Invalid);
    assert!(captured
        .stdout()
        .contains("  fail     state_dir.stores        doctor.no_store\n"));
    assert_no_canary(&captured);
}

#[test]
fn a_state_directory_is_one_source_among_three() {
    let state = State::seeded("conflict");
    let bundle = Fixture::valid();
    // A bundle beside the directory is compared with its ledger.
    let (exit, captured) = run(&["doctor", bundle.path(), "--state-dir", state.text()]);
    assert_eq!(exit, Exit::Success, "{}", captured.stdout());
    for words in [
        vec![
            "doctor",
            "--env",
            bundle.path(),
            "--state-dir",
            state.text(),
        ],
        vec![
            "doctor",
            bundle.path(),
            "--env",
            bundle.path(),
            "--state-dir",
            state.text(),
        ],
    ] {
        let (exit, captured) = run(&words);
        assert_eq!(exit, Exit::Usage, "{words:?}");
        assert!(captured.stderr().contains("usage.conflicting_options"));
        assert!(captured.stderr().contains("--state-dir"));
        assert!(captured.stdout().is_empty());
    }
    // Every source error of the doctor names all three sources, the missing
    // one and a bundle beside --env included.
    for words in [
        vec!["doctor"],
        vec!["doctor", bundle.path(), "--env", bundle.path()],
    ] {
        let (exit, captured) = run(&words);
        assert_eq!(exit, Exit::Usage, "{words:?}");
        assert!(
            captured.stderr().contains("--state-dir"),
            "{words:?}: {}",
            captured.stderr()
        );
    }
}

#[test]
fn every_store_has_a_check_named_after_it() {
    let ids: Vec<_> = StateFile::ALL
        .iter()
        .map(|store| format!("store.{}", store.id()))
        .collect();
    // The directory's three checks come first, and its advice last.
    assert_eq!(CHECKS[3..10], ids);
    assert_eq!(
        CHECKS[10..],
        ["state_dir.free_space", "state_dir.ledger_drift"]
    );
    for store in StateFile::ALL {
        assert_eq!(store_check_id(store), format!("store.{}", store.id()));
    }
    assert_eq!(
        Code::StateDirNetworkFilesystem.as_str(),
        gateway_config::state_dir::NETWORK_FILESYSTEM_CODE
    );
}

/// `ggctl init --profile production`'s bundle, run in-process: the
/// standalone topology, whose deployment declares `backend: sqlite` and
/// `stores: [audit]`, so the reader cannot compile its plan without a state
/// directory. The second fixture is its parent, removed on drop.
fn init_production() -> (Fixture, Fixture) {
    let parent = Fixture::empty();
    let root = parent.root.join("bundle");
    let output = root.to_str().expect("UTF-8").to_owned();
    let (exit, captured) = run(&["init", "--profile", "production", "--output", &output]);
    assert_eq!(exit, Exit::Success, "{}", captured.stderr());
    (Fixture { root }, parent)
}

/// Appends `extra` to the deployment of `bundle` and pins it again in the
/// manifest, so the reader accepts the changed deployment.
fn extend_deployment(bundle: &Fixture, extra: &str) {
    let path = bundle.root.join("deployment.yaml");
    let mut deployment = fs::read_to_string(&path).expect("the deployment");
    let old = sha256_pin(deployment.as_bytes());
    deployment.push_str(extra);
    bundle.write("deployment.yaml", &deployment);
    let manifest = fs::read_to_string(bundle.root.join("bundle.yaml")).expect("the manifest");
    assert!(manifest.contains(&old), "{manifest}");
    bundle.write(
        "bundle.yaml",
        &manifest.replace(&old, &sha256_pin(deployment.as_bytes())),
    );
}

/// The accepted bundle at `bundle`.
fn production(bundle: &Fixture) -> ProductionBundle {
    crate::validate::read_path(bundle.root.as_os_str(), false)
        .bundle
        .expect("the bundle reads")
}

/// `doctor BUNDLE --format json`, which never binds a state directory.
fn plain_doctor(bundle: &Fixture) -> (Exit, Value) {
    let (exit, captured) = run(&["doctor", bundle.path(), "--format", "json"]);
    assert_no_canary(&captured);
    (exit, report(&captured))
}

fn offline_compiler(found: &Value) -> &Value {
    &found["result"]["bundle"]["deployment"]["offlineCompiler"]
}

/// The bundle rows and summary `beside` (`doctor BUNDLE --state-dir DIR`)
/// reports are those of `plain` (`doctor BUNDLE`), except that its
/// `offlineCompiler` is `offline_compiler`.
fn assert_bundle_as_plain(beside: &Value, plain: &Value, offline_compiler: &str) {
    assert_eq!(statuses(beside)[..bundle_checks()], statuses(plain)[..]);
    let mut bundle = plain["result"]["bundle"].clone();
    bundle["deployment"]["offlineCompiler"] = Value::from(offline_compiler);
    assert_eq!(beside["result"]["bundle"], bundle);
}

/// The state rows of `State::seeded` beside a bundle other than the one
/// its ledger was seeded from.
fn seeded_rows_with_drift(state: &State) -> Vec<(String, String, String)> {
    let mut wanted = expected(
        &state.0,
        &[
            (StateFile::Audit, "pass", "doctor.passed"),
            (StateFile::ConfigLedger, "pass", "doctor.passed"),
        ],
    );
    *wanted.last_mut().expect("the drift check") = (
        "state_dir.ledger_drift".to_owned(),
        "warning".to_owned(),
        "doctor.ledger_drift".to_owned(),
    );
    wanted
}

#[test]
fn the_doctor_compiles_a_standalone_bundle_against_the_locked_directory() {
    let (bundle, _parent) = init_production();
    // The init output is complete once its stores are bound: nothing but
    // the state directory was missing.
    let accepted = production(&bundle);
    assert!(accepted.deployment.offline_plan().is_none());
    assert!(!accepted.deployment.standalone_stores.is_empty());
    let scratch = State::new("bindable");
    let bound =
        accepted.bind_standalone_stores(StateDirectory::acquire(&scratch.0).expect("locks"));
    assert!(matches!(bound, Ok(Some(_))), "{bound:?}");
    drop(bound);

    let (exit, captured) = run(&["validate", bundle.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success, "{}", captured.stdout());
    assert_eq!(offline_compiler(&report(&captured)), "not_checked");
    let (exit, plain) = plain_doctor(&bundle);
    assert_eq!(exit, Exit::Success, "{plain}");
    assert_eq!(offline_compiler(&plain), "not_checked");

    let state = State::seeded("bound");
    let before = (state.contents(), snapshot(&bundle.root));
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Success, "{found}");
    assert_eq!(offline_compiler(&found), "compiled", "{found}");
    assert_bundle_as_plain(&found, &plain, "compiled");
    assert_eq!(
        statuses(&found)[bundle_checks()..],
        seeded_rows_with_drift(&state)
    );
    // A drift warning adds no diagnostic.
    assert!(codes(&found).is_empty(), "{found}");
    // Binding opens no store, and its plan released the lock.
    assert_eq!((state.contents(), snapshot(&bundle.root)), before);
    drop(StateDirectory::acquire(&state.0).expect("the doctor released the lock"));
}

#[test]
fn binding_never_changes_a_check_or_the_exit_code() {
    let (bundle, _parent) = init_production();
    let (_, plain) = plain_doctor(&bundle);

    // A directory that holds no store fails as it does alone; binding opens
    // no store, so the deployment still compiles.
    let state = State::new("bound-empty");
    let before = state.contents();
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Invalid, "{found}");
    assert_eq!(offline_compiler(&found), "compiled", "{found}");
    // Binding created no store: the only directory where a created store
    // would show up as a new file.
    assert!(before.is_empty());
    assert_eq!(state.contents(), before);
    assert_bundle_as_plain(&found, &plain, "compiled");
    let mut wanted = expected(&state.0, &[]);
    wanted[2] = (
        "state_dir.stores".to_owned(),
        "fail".to_owned(),
        "doctor.no_store".to_owned(),
    );
    // With no store, there is no size to judge the free space against.
    wanted[10] = (
        "state_dir.free_space".to_owned(),
        "skipped".to_owned(),
        "doctor.incomplete".to_owned(),
    );
    *wanted.last_mut().expect("the drift check") = (
        "state_dir.ledger_drift".to_owned(),
        "skipped".to_owned(),
        "doctor.not_present".to_owned(),
    );
    assert_eq!(statuses(&found)[bundle_checks()..], wanted);
    let (alone_exit, alone, _) = doctor(&state);
    assert_eq!(alone_exit, Exit::Invalid);
    // Every state row but drift is the directory's alone; alone, drift has
    // no bundle to compare.
    let alone_rows = statuses(&alone);
    assert_eq!(
        statuses(&found)[bundle_checks()..][..CHECKS.len() - 1],
        alone_rows[..CHECKS.len() - 1]
    );
    assert_eq!(alone_rows.len(), CHECKS.len());
    assert_eq!(codes(&found), codes(&alone));
    assert_eq!(codes(&found), ["doctor.required_check_failed"]);

    // A directory another process holds is never bound.
    let state = State::seeded("bound-locked");
    let held = StateDirectory::acquire(&state.0).expect("a gateway holds the lock");
    let (exit, found, _) = doctor_beside(&bundle, &state);
    assert_eq!(exit, Exit::Conflict, "{found}");
    assert_eq!(offline_compiler(&found), "not_checked", "{found}");
    assert_bundle_as_plain(&found, &plain, "not_checked");
    let rows = statuses(&found);
    let (lock, others) = rows[bundle_checks()..].split_first().expect("state rows");
    assert_eq!(
        lock,
        &(
            "state_dir.lock".to_owned(),
            "fail".to_owned(),
            "state_dir.locked".to_owned()
        )
    );
    assert_eq!(others.len(), CHECKS.len() - 1);
    assert!(others
        .iter()
        .all(|(_, status, reason)| status == "skipped" && reason == "doctor.incomplete"));
    let (alone_exit, alone, _) = doctor(&state);
    assert_eq!(alone_exit, Exit::Conflict);
    assert_eq!(statuses(&found)[bundle_checks()..], statuses(&alone)[..]);
    assert_eq!(codes(&found), codes(&alone));
    drop(held);
}

#[test]
fn bound_secret_references_and_refused_deployments_stay_not_checked() {
    // A secret reference: binding completes no plan.
    let (secret, _secret_parent) = init_production();
    extend_deployment(&secret, "  upstream:\n    url: {\"secret\":\"pending\"}\n");
    // Trusted headers with no CIDRs: the reader accepts the deployment and
    // the bound compile refuses it, which the doctor does not report.
    let (refused, _refused_parent) = init_production();
    extend_deployment(&refused, "  trusted_proxies:\n    trust_headers: true\n");
    let scratch = State::new("unbindable");
    let bind = |bundle: &Fixture| {
        production(bundle)
            .bind_standalone_stores(StateDirectory::acquire(&scratch.0).expect("locks"))
    };
    let bound = bind(&secret);
    assert!(matches!(bound, Ok(None)), "{bound:?}");
    drop(bound);
    let bound = bind(&refused);
    assert!(bound.is_err(), "{bound:?}");
    drop(bound);

    for (bundle, label) in [(&secret, "bound-secret"), (&refused, "bound-refused")] {
        let (exit, captured) = run(&["validate", bundle.path(), "--format", "json"]);
        assert_eq!(exit, Exit::Success, "{label}: {}", captured.stdout());
        let (exit, plain) = plain_doctor(bundle);
        assert_eq!(exit, Exit::Success, "{label}: {plain}");
        assert_eq!(offline_compiler(&plain), "not_checked");

        let state = State::seeded(label);
        let (exit, found, _) = doctor_beside(bundle, &state);
        assert_eq!(exit, Exit::Success, "{label}: {found}");
        assert_eq!(offline_compiler(&found), "not_checked", "{label}: {found}");
        assert_bundle_as_plain(&found, &plain, "not_checked");
        assert_eq!(
            statuses(&found)[bundle_checks()..],
            seeded_rows_with_drift(&state)
        );
        assert_eq!(codes(&found), codes(&plain), "{label}");
        if label == "bound-secret" {
            assert_eq!(
                row(&found, "bundle.secret_references"),
                pair("skipped", "doctor.secret_presence_unchecked")
            );
        } else {
            assert!(codes(&found).is_empty(), "{found}");
        }
        drop(StateDirectory::acquire(&state.0).expect("the doctor released the lock"));
    }
}
