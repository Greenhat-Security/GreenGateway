//! `ggctl doctor [BUNDLE] --state-dir DIR`: the offline checks on a
//! standalone state directory (ADR-0008, "Doctor").
//!
//! The doctor takes the directory's exclusive lock without waiting, as the
//! `ledger` and `backup` commands do, so it never runs beside another
//! `ggctl` command or a native bundle preflight, and keeps it until every
//! check ran. A serving gateway does not hold the lock, so the lock alone
//! does not show that the gateway is stopped:
//!
//! - `state_dir.lock`: the directory was admitted and locked. Otherwise its
//!   reason is the `state_dir` code, and every other check is `skipped`.
//! - `state_dir.filesystem`: advice, `warning` with
//!   `state_dir.network_filesystem` on a filesystem the best-effort check
//!   recognises as a network one, and `skipped` where it cannot tell.
//! - `state_dir.stores`: the directory holds at least one store of the
//!   layout. A directory that holds none, such as a mistyped path or an
//!   unmounted volume, fails with `doctor.no_store` instead of passing with
//!   nothing checked.
//! - `store.<id>` for each store of the layout ([`StateFile`]): the checks
//!   `backup create` and `backup verify` apply to a store, run on the store
//!   where it is (`gateway_config::backup::check_store`): admission, a
//!   read-only open, SQLite's integrity check, the description a backup
//!   records and the application ID its file name calls for; for the ledger,
//!   then the full verification `ledger verify` runs. A store the directory
//!   does not hold is `skipped`. A store beside a rollback journal that
//!   holds an interrupted transaction, which a read-only connection cannot
//!   roll back, cannot be checked, so it fails; one whose write-ahead log
//!   holds transactions not yet checkpointed passes with a `warning`.
//! - `state_dir.free_space`: advice, `warning` with `doctor.free_space_low`
//!   when the directory's filesystem has fewer bytes available than the
//!   stores present and their `-wal` files take, the space a restore stages
//!   beside the directory. The sizes come from the files' metadata, nothing
//!   is opened, and the check is `skipped` where the platform cannot tell
//!   the available space (Windows).
//! - `state_dir.ledger_drift`: advice, `warning` with `doctor.ledger_drift`
//!   when a `BUNDLE` given beside `--state-dir` is not the one the ledger's
//!   desired revision recorded (their source digests differ). The ledger
//!   state comes from the read `store.config_ledger` already made, so the
//!   ledger is not read twice. Drift never fails the doctor, and the active
//!   revision is not compared.
//!
//! Last, still under the lock, a `BUNDLE` whose deployment declares
//! standalone stores, and whose plan the reader therefore could not
//! compile, is compiled with those stores bound to the directory
//! ([`ProductionBundle::bind_standalone_stores`]). That is no check: it
//! decides only whether the bundle summary reports its plan `compiled`, and
//! a compile that refuses the deployment is not reported.
//!
//! Nothing in a store is written and nothing is copied; the lock file is
//! created if it is missing, and SQLite may create a write-ahead store's
//! `-wal` and `-shm` files to read it, as any reader does. No check makes a
//! network request or reads an environment variable, and no path, byte
//! count, digest or revision is echoed.

use std::{
    fs, io,
    path::Path,
    time::{Duration, Instant},
};

use gateway_config::{
    backup::{self, StoreCheck},
    bundle::ProductionBundle,
    ledger::RevisionLedger,
    state_dir::{FilesystemKind, StateDirectory, StateFile},
};

use super::{CheckRecord, Reason, Status};
use crate::{
    diagnostic::{Code, Diagnostic},
    ledger::{ledger_code, state_dir_code},
    report::ReportDiagnostic,
};

/// The checks of a state directory, in the order they are reported: the
/// directory's three, one per store in [`StateFile::ALL`] order, then the
/// directory's two pieces of advice, which depend on the stores.
pub(crate) const CHECKS: &[&str] = &[
    "state_dir.lock",
    "state_dir.filesystem",
    "state_dir.stores",
    "store.audit",
    "store.discovery",
    "store.principals",
    "store.connections",
    "store.service_tokens",
    "store.policy_history",
    "store.config_ledger",
    "state_dir.free_space",
    "state_dir.ledger_drift",
];

/// Whether the check `id` is required (`error` severity) rather than advice
/// (`warning`).
fn is_required(id: &str) -> bool {
    ![CHECKS[1], CHECKS[10], CHECKS[11]].contains(&id)
}

/// The bundle a state directory's ledger is compared with.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Compared<'a> {
    /// No `BUNDLE` was given.
    NotSupplied,
    /// A `BUNDLE` the reader did not accept.
    NotAccepted,
    /// The `BUNDLE` the reader accepted.
    Accepted(&'a ProductionBundle),
}

/// What the store checks found that the directory's advice depends on.
struct Found {
    /// The directory holds at least one store.
    present: bool,
    /// The combined size of the stores present and their write-ahead logs,
    /// or `None` once a size could not be read.
    required: Option<u64>,
    /// The ledger, as its check found it.
    ledger: Ledger,
}

/// The ledger, as `store.config_ledger` found it.
enum Ledger {
    /// The directory does not hold one.
    Absent,
    /// It failed its check.
    Failed,
    /// It verified: the source digest of its desired revision's bundle.
    Desired(String),
}

/// The check of `store`: `store.` and the store's stable identifier.
fn store_check_id(store: StateFile) -> &'static str {
    match store {
        StateFile::Audit => "store.audit",
        StateFile::Discovery => "store.discovery",
        StateFile::Principals => "store.principals",
        StateFile::Connections => "store.connections",
        StateFile::ServiceTokens => "store.service_tokens",
        StateFile::PolicyHistory => "store.policy_history",
        StateFile::ConfigLedger => "store.config_ledger",
    }
}

/// Every check of the state directory at `path`, in [`CHECKS`] order, the
/// diagnostics they found, and whether the accepted bundle's plan compiled
/// with its standalone stores bound to the directory (`binds`).
/// `argument` is the position of `--state-dir`, which locates a diagnostic
/// about the directory or one of its stores; `compared` is the bundle the
/// ledger is compared with.
pub(crate) fn checks(
    path: &Path,
    argument: usize,
    compared: Compared<'_>,
) -> (Vec<CheckRecord>, Vec<ReportDiagnostic>, bool) {
    let started = Instant::now();
    let held = match StateDirectory::acquire(path) {
        Ok(held) => held,
        Err(error) => {
            let refused: ReportDiagnostic = Diagnostic::at(state_dir_code(&error), argument).into();
            let mut checks = vec![CheckRecord::from_diagnostic(
                CHECKS[0],
                true,
                Status::Fail,
                &refused,
                started.elapsed(),
            )];
            checks.extend(CHECKS[1..].iter().map(|&id| {
                CheckRecord::new(
                    id,
                    is_required(id),
                    Status::Skipped,
                    Reason::Incomplete,
                    Duration::ZERO,
                )
            }));
            return (checks, vec![refused], false);
        }
    };
    let mut diagnostics = Vec::new();
    let mut checks = Vec::with_capacity(CHECKS.len());
    checks.push(CheckRecord::new(
        CHECKS[0],
        true,
        Status::Pass,
        Reason::Passed,
        started.elapsed(),
    ));

    let started = Instant::now();
    let filesystem = held.filesystem();
    checks.push(match filesystem {
        FilesystemKind::Local => CheckRecord::new(
            CHECKS[1],
            false,
            Status::Pass,
            Reason::Passed,
            started.elapsed(),
        ),
        FilesystemKind::Network => {
            let warned: ReportDiagnostic =
                Diagnostic::at(Code::StateDirNetworkFilesystem, argument).into();
            let check = CheckRecord::from_diagnostic(
                CHECKS[1],
                false,
                Status::Warning,
                &warned,
                started.elapsed(),
            );
            diagnostics.push(warned);
            check
        }
        FilesystemKind::Unchecked => CheckRecord::new(
            CHECKS[1],
            false,
            Status::Skipped,
            Reason::FilesystemUnchecked,
            started.elapsed(),
        ),
    });

    let started = Instant::now();
    let mut found = Found {
        present: false,
        required: Some(0),
        ledger: Ledger::Absent,
    };
    let stores: Vec<_> = StateFile::ALL
        .into_iter()
        .map(|store| store_check(&held, store, argument, &mut found, &mut diagnostics))
        .collect();
    // An admissible directory that holds no store at all is most likely the
    // wrong one: nothing was checked, which never counts as a pass.
    checks.push(if found.present {
        CheckRecord::new(
            CHECKS[2],
            true,
            Status::Pass,
            Reason::Passed,
            started.elapsed(),
        )
    } else {
        CheckRecord::new(
            CHECKS[2],
            true,
            Status::Fail,
            Reason::NoStore,
            started.elapsed(),
        )
    });
    checks.extend(stores);

    let started = Instant::now();
    let (status, reason) = free_space_check(found.present, found.required, held.available_space());
    checks.push(CheckRecord::new(
        CHECKS[10],
        false,
        status,
        reason,
        started.elapsed(),
    ));

    let started = Instant::now();
    let (status, reason) = ledger_drift(compared, &found.ledger);
    checks.push(CheckRecord::new(
        CHECKS[11],
        false,
        status,
        reason,
        started.elapsed(),
    ));

    // Every check above ran under the lock; binding takes it last, and its
    // plan releases it before this returns.
    let compiled = match compared {
        Compared::Accepted(bundle) => binds(bundle, held),
        Compared::NotSupplied | Compared::NotAccepted => false,
    };
    (checks, diagnostics, compiled)
}

/// Whether `bundle`, whose deployment declares standalone stores and so had
/// no offline plan, compiles once they are bound to the locked directory
/// `held`. Only a complete plan counts: a plan that still waits on another
/// host requirement (a secret value, TLS files, admin login, PostgreSQL)
/// does not, and neither does a compile that refuses the deployment, whose
/// diagnostics are dropped so that no check or exit code depends on them.
/// A deployment that declares no store, or that already compiled, is not
/// bound. The plan owns the lock and is dropped here.
fn binds(bundle: &ProductionBundle, held: StateDirectory) -> bool {
    let deployment = &bundle.deployment;
    if deployment.offline_plan().is_some() || deployment.standalone_stores.is_empty() {
        return false;
    }
    matches!(bundle.bind_standalone_stores(held), Ok(Some(_)))
}

/// `state_dir.free_space` for a directory that holds a store (`present`)
/// whose stores take `required` bytes, `None` when a size could not be read.
/// With no store, or a size that could not be read, there is nothing to judge
/// the free space against, so the check is incomplete and never passes.
fn free_space_check(
    present: bool,
    required: Option<u64>,
    available: Option<u64>,
) -> (Status, Reason) {
    match required {
        Some(required) if present => free_space(available, required),
        _ => (Status::Skipped, Reason::Incomplete),
    }
}

/// `state_dir.free_space`: whether `available` bytes, if the platform could
/// tell, hold `required`, the combined size of the stores and their
/// write-ahead logs -- what a restore stages beside the directory.
fn free_space(available: Option<u64>, required: u64) -> (Status, Reason) {
    match available {
        None => (Status::Skipped, Reason::FreeSpaceUnchecked),
        Some(available) if available >= required => (Status::Pass, Reason::Passed),
        Some(_) => (Status::Warning, Reason::FreeSpaceLow),
    }
}

/// `state_dir.ledger_drift`: whether the ledger's desired revision recorded
/// the bundle `compared` names. Drift is advice, never a failure.
fn ledger_drift(compared: Compared<'_>, ledger: &Ledger) -> (Status, Reason) {
    let digest = match compared {
        Compared::NotSupplied => return (Status::Skipped, Reason::BundleNotSupplied),
        Compared::NotAccepted => return (Status::Skipped, Reason::Incomplete),
        Compared::Accepted(bundle) => &bundle.source_digest,
    };
    match ledger {
        Ledger::Absent => (Status::Skipped, Reason::NotPresent),
        Ledger::Failed => (Status::Skipped, Reason::Incomplete),
        Ledger::Desired(desired) if desired == digest => (Status::Pass, Reason::Passed),
        Ledger::Desired(_) => (Status::Warning, Reason::LedgerDrift),
    }
}

/// The size of `store` and of the `-wal` beside it, read without following
/// a link and without opening either; `None` when a size could not be read.
fn store_size(held: &StateDirectory, store: StateFile) -> Option<u64> {
    let main = fs::symlink_metadata(held.file(store)).ok()?.len();
    let wal = match fs::symlink_metadata(held.path().join(format!("{}-wal", store.file_name()))) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(_) => return None,
    };
    main.checked_add(wal)
}

/// The check of one store, adding the diagnostic of a failure and recording
/// in `seen` what the directory's advice needs: whether the directory holds
/// the store, its size, and for the ledger what it found.
fn store_check(
    held: &StateDirectory,
    store: StateFile,
    argument: usize,
    seen: &mut Found,
    diagnostics: &mut Vec<ReportDiagnostic>,
) -> CheckRecord {
    let started = Instant::now();
    let id = store_check_id(store);
    let found = |status, reason| CheckRecord::new(id, true, status, reason, started.elapsed());
    let mut failed = |diagnostic: ReportDiagnostic| {
        let check =
            CheckRecord::from_diagnostic(id, true, Status::Fail, &diagnostic, started.elapsed());
        diagnostics.push(diagnostic);
        check
    };
    let checked = backup::check_store(held, store);
    if !matches!(checked, Ok(StoreCheck::Absent)) {
        seen.present = true;
        seen.required = seen
            .required
            .zip(store_size(held, store))
            .and_then(|(sum, size)| sum.checked_add(size));
        if store == StateFile::ConfigLedger {
            // Until it verifies below.
            seen.ledger = Ledger::Failed;
        }
    }
    let wal_pending = match checked {
        Ok(StoreCheck::Absent) => return found(Status::Skipped, Reason::NotPresent),
        // A required check in scope that cannot run fails (ADR-0008,
        // "Doctor"): the store was never opened, so nothing vouches for it.
        Ok(StoreCheck::JournalPending) => return found(Status::Fail, Reason::JournalPending),
        Ok(StoreCheck::ForeignIdentity) => {
            return found(Status::Fail, Reason::StoreIdentityMismatch)
        }
        Ok(StoreCheck::Passed { wal_pending }) => wal_pending,
        Err(error) => return failed(crate::backup::diagnostic(&error, Some(argument))),
    };
    if store == StateFile::ConfigLedger {
        match RevisionLedger::inspect(held) {
            Ok(state) => {
                seen.ledger = Ledger::Desired(state.desired.bundle.source_digest);
            }
            Err(error) => return failed(Diagnostic::at(ledger_code(&error), argument).into()),
        }
    }
    if wal_pending {
        found(Status::Warning, Reason::WalPending)
    } else {
        found(Status::Pass, Reason::Passed)
    }
}

#[cfg(test)]
mod tests;
