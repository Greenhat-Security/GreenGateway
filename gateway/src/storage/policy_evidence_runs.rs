//! Stored policy evidence runs (issue #243, item 20): the repository
//! contract and its standalone SQLite adapter.
//!
//! An evidence run is one frozen evidence package, stored for its owner so it
//! can be fetched again by id for a short retention window. The store keeps
//! the exact bytes served and the facts a later fetch needs without parsing
//! them: the candidate it describes, the digests, completeness and which
//! permission-gated sections it holds.
//!
//! Both adapters satisfy one contract (`policy_evidence_runs_tests`):
//!
//! - Every read and write is scoped to its owner, the issuer and subject of
//!   the principal that stored the run, except the expiry sweep and the
//!   deployment-wide count and eviction. Another owner's run is
//!   indistinguishable from a missing one.
//! - Expiry is judged on the authority's own clock: the process clock for
//!   SQLite and database time for PostgreSQL. An expired run is never
//!   listed, counted or found by its idempotency key; reading it by id
//!   reports it expired until a prune or the sweep removes it.
//! - An insert is bounded per owner and per deployment, counted over
//!   unexpired runs inside the inserting transaction after a bounded prune
//!   of expired rows. At a cap the caller chooses to refuse the run or to
//!   evict the oldest unexpired run, and every eviction is reported.
//! - The store computes the package digest itself and re-checks it on every
//!   read. Bytes that do not reproduce it are `InvalidData` and never served.
//! - Nothing that identifies a request is stored: no actor envelope, request
//!   id, source address, user agent, token or candidate document.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::metrics::LOCK_POISON_RECOVERIES_TOTAL;

use super::{
    classify_rusqlite, log_classified, policy_drafts::count_reaches, run_blocking, RepositoryError,
    RepositoryErrorKind,
};

/// How long a stored run can be fetched again (owner ruling, 2026-11-20).
pub const POLICY_EVIDENCE_RUN_TTL_SECS: i64 = 60 * 60;
/// Unexpired runs one owner may hold.
pub const MAX_POLICY_EVIDENCE_RUNS_PER_OWNER: usize = 8;
/// Unexpired runs one deployment may hold across every owner.
pub const MAX_POLICY_EVIDENCE_RUNS: usize = 32;
/// Expired rows removed per insert, oldest expiry first, so cleanup work is
/// bounded by the insert rate.
pub(crate) const POLICY_EVIDENCE_RUN_PRUNE_BATCH: i64 = 64;

/// The prefix of every run identifier. The rest is 32 lowercase hexadecimal
/// characters of operating-system randomness.
pub const POLICY_EVIDENCE_RUN_ID_PREFIX: &str = "evr_";
const POLICY_EVIDENCE_RUN_ID_HEX_LEN: usize = 32;
/// The largest package a run stores: the bound the package builder enforces.
pub const MAX_POLICY_EVIDENCE_RUN_PACKAGE_BYTES: usize = crate::policy_evidence::MAX_PACKAGE_BYTES;
/// The longest idempotency key, in bytes.
pub const MAX_POLICY_EVIDENCE_RUN_KEY_BYTES: usize = 128;
/// The longest owner issuer or subject, in bytes (migration 38's bound).
const MAX_OWNER_BYTES: usize = 4096;
/// The longest package schema version, in bytes.
const MAX_PACKAGE_SCHEMA_VERSION_BYTES: usize = 64;

pub(crate) const CANDIDATE_KIND_PUBLICATION: &str = "publication";
pub(crate) const CANDIDATE_KIND_DRAFT: &str = "draft";

const OPERATION_OPEN: &str = "policy_evidence_run_open";
pub(crate) const OPERATION_INSERT: &str = "policy_evidence_run_insert";
pub(crate) const OPERATION_GET: &str = "policy_evidence_run_get";
// Unused outside the #876 store contract tests: no retry key is offered or
// planned (spec B15). Kept as part of the store contract (an owner question:
// keep or remove).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const OPERATION_FIND: &str = "policy_evidence_run_find";
pub(crate) const OPERATION_LIST: &str = "policy_evidence_run_list";
pub(crate) const OPERATION_COUNTS: &str = "policy_evidence_run_counts";
// Unused outside the #876 store contract tests, and no planned change uses it:
// kept as part of the store contract (an owner question: keep or remove).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const OPERATION_OLDEST: &str = "policy_evidence_run_oldest";
// Unused outside tests: no delete route; the owner was offered one with the
// list route (2026-12-01) and did not ask for it.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const OPERATION_DELETE: &str = "policy_evidence_run_delete";
pub(crate) const OPERATION_DELETE_EXPIRED: &str = "policy_evidence_run_delete_expired";

/// The bounds an evidence run store enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyEvidenceRunLimits {
    pub ttl_secs: i64,
    pub max_per_owner: usize,
    pub max_total: usize,
}

impl Default for PolicyEvidenceRunLimits {
    fn default() -> Self {
        Self {
            ttl_secs: POLICY_EVIDENCE_RUN_TTL_SECS,
            max_per_owner: MAX_POLICY_EVIDENCE_RUNS_PER_OWNER,
            max_total: MAX_POLICY_EVIDENCE_RUNS,
        }
    }
}

/// Who a run belongs to: the canonical issuer (empty when the principal has
/// none) and the subject. Both are compared exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvidenceRunOwner {
    pub issuer: String,
    pub subject: String,
}

/// The candidate a run's package describes. Packages for an inline
/// candidate are not stored (owner ruling 4), so there is no such variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceRunCandidate<'a> {
    Publication { version: i64 },
    Draft { draft_id: &'a str, revision: i64 },
}

/// Which permission-gated sections the stored package holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvidenceRunSections {
    pub tests: bool,
    pub simulation: bool,
    pub analysis: bool,
    pub replay: bool,
}

/// A run to insert. The store derives the package digest and the times
/// itself, so a caller cannot record ones that do not describe the row.
#[derive(Clone, Copy, Debug)]
pub struct NewPolicyEvidenceRun<'a> {
    pub run_id: &'a str,
    pub owner: &'a PolicyEvidenceRunOwner,
    pub idempotency_key: Option<&'a str>,
    pub candidate: EvidenceRunCandidate<'a>,
    pub policy_etag: &'a str,
    pub request_digest: &'a str,
    pub report_digest: &'a str,
    pub complete: bool,
    pub sections: EvidenceRunSections,
    pub package_schema_version: &'a str,
    /// The digest of the resource snapshot the package's
    /// `validation.resource_snapshot` carries, or `None` when it has none.
    pub resource_snapshot_digest: Option<&'a str>,
    /// That snapshot's completeness, or `None` when the package carries no
    /// snapshot. A digest needs a completeness; `Some(true)` needs a digest.
    pub resource_snapshot_complete: Option<bool>,
    pub package: &'a [u8],
}

/// A run's metadata: every column except the owner and the package, plus
/// the package's size. Times are Unix seconds on the store's clock;
/// `expired` was judged on that clock when the row was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvidenceRunSummary {
    pub run_id: String,
    pub idempotency_key: Option<String>,
    pub candidate_kind: String,
    pub publication_version: Option<i64>,
    pub draft_id: Option<String>,
    pub draft_revision: Option<i64>,
    pub policy_etag: String,
    pub request_digest: String,
    pub report_digest: String,
    pub complete: bool,
    pub sections: EvidenceRunSections,
    pub package_schema_version: String,
    pub package_digest: String,
    pub resource_snapshot_digest: Option<String>,
    pub resource_snapshot_complete: Option<bool>,
    pub package_bytes: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub expired: bool,
}

/// A run with its package, whose digest was re-checked when it was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvidenceRunRecord {
    pub summary: PolicyEvidenceRunSummary,
    pub package: Vec<u8>,
}

/// Unexpired runs held by one owner and by the whole deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyEvidenceRunCounts {
    pub owner: u64,
    pub deployment: u64,
}

/// What an insert does when a cap is already reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceRunAtCap {
    /// Insert nothing and report the cap.
    Refuse,
    /// Delete the oldest unexpired run (the owner's at the owner cap, the
    /// deployment's, whoever owns it, at the deployment cap) and insert.
    // Unused outside tests: a new run is refused at a cap (plan D3).
    #[cfg_attr(not(test), allow(dead_code))]
    EvictOldest,
}

/// A run an insert deleted to make room, for the caller to audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictedEvidenceRun {
    pub run_id: String,
    pub owner: PolicyEvidenceRunOwner,
    pub report_digest: String,
}

/// The outcome of an insert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyEvidenceRunInserted {
    /// The run was stored; `evicted` lists the runs deleted to make room, in
    /// deletion order.
    Inserted {
        summary: PolicyEvidenceRunSummary,
        evicted: Vec<EvictedEvidenceRun>,
    },
    /// The owner already holds an unexpired run under this idempotency key.
    /// Nothing was inserted; the caller compares `request_digest`.
    KeyExists { existing: PolicyEvidenceRunSummary },
    /// The owner holds the per-owner maximum. Nothing was inserted.
    OwnerCapReached,
    /// The deployment holds the deployment-wide maximum. Nothing was
    /// inserted.
    DeploymentCapReached,
}

/// Contract for the stored policy evidence runs.
#[async_trait]
pub trait PolicyEvidenceRunStore: Send + Sync {
    /// The bounds this store enforces.
    fn limits(&self) -> PolicyEvidenceRunLimits;

    /// Store a run within the caps, refusing or evicting at a cap as
    /// `at_cap` says. A duplicate `run_id` is `Conflict` and changes
    /// nothing.
    async fn insert(
        &self,
        run: NewPolicyEvidenceRun<'_>,
        at_cap: EvidenceRunAtCap,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError>;

    /// The owner's run with its package, expired or not, or `None`.
    async fn get(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<Option<PolicyEvidenceRunRecord>, RepositoryError>;

    /// The owner's unexpired run stored under `key`, or `None`.
    // Unused outside the #876 store contract tests: no retry key is offered or
    // planned (spec B15). Kept as part of the store contract (an owner question:
    // keep or remove).
    #[cfg_attr(not(test), allow(dead_code))]
    async fn find_by_idempotency_key(
        &self,
        owner: &PolicyEvidenceRunOwner,
        key: &str,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError>;

    /// The owner's unexpired runs, newest first.
    async fn list(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Vec<PolicyEvidenceRunSummary>, RepositoryError>;

    /// Unexpired runs held by the owner and by the deployment.
    async fn counts(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<PolicyEvidenceRunCounts, RepositoryError>;

    /// The owner's oldest unexpired run, or `None`.
    // Unused outside the #876 store contract tests, and no planned change uses
    // it: kept as part of the store contract (an owner question: keep or remove).
    #[cfg_attr(not(test), allow(dead_code))]
    async fn oldest(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError>;

    /// Delete the owner's run, expired or not. `false` means nothing was
    /// deleted.
    // Unused outside tests: no delete route; the owner was offered one with the
    // list route (2026-12-01) and did not ask for it.
    #[cfg_attr(not(test), allow(dead_code))]
    async fn delete(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<bool, RepositoryError>;

    /// Delete at most `limit` expired runs, oldest expiry first, and return
    /// how many were deleted.
    async fn delete_expired(&self, limit: u32) -> Result<u64, RepositoryError>;
}

/// A fresh run identifier from operating-system randomness, or `None` when
/// the operating system cannot supply it. Never a fallback generator.
pub fn new_policy_evidence_run_id() -> Option<String> {
    let mut random = [0_u8; POLICY_EVIDENCE_RUN_ID_HEX_LEN / 2];
    getrandom::fill(&mut random).ok()?;
    Some(format!(
        "{POLICY_EVIDENCE_RUN_ID_PREFIX}{}",
        hex::encode(random)
    ))
}

/// Whether `value` has the shape of a run identifier. Anything else names no
/// run, so it never reaches a store.
pub fn is_policy_evidence_run_id(value: &str) -> bool {
    value
        .strip_prefix(POLICY_EVIDENCE_RUN_ID_PREFIX)
        .is_some_and(is_lower_hex_of_len::<POLICY_EVIDENCE_RUN_ID_HEX_LEN>)
}

fn is_lower_hex_of_len<const LEN: usize>(value: &str) -> bool {
    value.len() == LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(is_lower_hex_of_len::<64>)
}

fn is_policy_etag(value: &str) -> bool {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(is_sha256_digest)
}

/// Whether `key` is an idempotency key a run can be stored under.
pub(crate) fn is_idempotency_key(key: &str) -> bool {
    (1..=MAX_POLICY_EVIDENCE_RUN_KEY_BYTES).contains(&key.len()) && !key.contains('\0')
}

/// Whether `owner` is one a run can be stored under (migration 38's
/// bounds), so a caller can refuse before doing any work for it.
pub(crate) fn is_policy_evidence_run_owner(owner: &PolicyEvidenceRunOwner) -> bool {
    owner.issuer.len() <= MAX_OWNER_BYTES
        && (1..=MAX_OWNER_BYTES).contains(&owner.subject.len())
        && !owner.issuer.contains('\0')
        && !owner.subject.contains('\0')
}

/// Refuse, before any write, a run that migration 38's checks would refuse,
/// naming the offending parameter.
pub(crate) fn validate_new_run(
    run: &NewPolicyEvidenceRun<'_>,
    operation: &'static str,
) -> Result<(), RepositoryError> {
    let refuse = |parameter| Err(RepositoryError::invalid_parameter(operation, parameter));
    if !is_policy_evidence_run_id(run.run_id) {
        return refuse("run_id");
    }
    if !is_policy_evidence_run_owner(run.owner) {
        return refuse("owner");
    }
    if run
        .idempotency_key
        .is_some_and(|key| !is_idempotency_key(key))
    {
        return refuse("idempotency_key");
    }
    match run.candidate {
        EvidenceRunCandidate::Publication { version } if version < 1 => {
            return refuse("publication_version")
        }
        EvidenceRunCandidate::Draft { draft_id, .. }
            if !super::policy_drafts::is_policy_draft_id(draft_id) =>
        {
            return refuse("draft_id")
        }
        EvidenceRunCandidate::Draft { revision, .. } if revision < 1 => {
            return refuse("draft_revision")
        }
        _ => {}
    }
    if !is_policy_etag(run.policy_etag) {
        return refuse("policy_etag");
    }
    if !is_sha256_digest(run.request_digest) {
        return refuse("request_digest");
    }
    if !is_sha256_digest(run.report_digest) {
        return refuse("report_digest");
    }
    if !(1..=MAX_PACKAGE_SCHEMA_VERSION_BYTES).contains(&run.package_schema_version.len())
        || run.package_schema_version.contains('\0')
    {
        return refuse("package_schema_version");
    }
    if run
        .resource_snapshot_digest
        .is_some_and(|digest| !is_sha256_digest(digest))
    {
        return refuse("resource_snapshot_digest");
    }
    // The coupling policy_evidence_runs_resource_snapshot_check enforces:
    // (NULL, NULL), (NULL, false), (digest, false) or (digest, true).
    match (run.resource_snapshot_digest, run.resource_snapshot_complete) {
        (None, Some(true)) | (Some(_), None) => return refuse("resource_snapshot_complete"),
        _ => {}
    }
    if !(1..=MAX_POLICY_EVIDENCE_RUN_PACKAGE_BYTES).contains(&run.package.len()) {
        return refuse("package");
    }
    Ok(())
}

/// The candidate's columns: kind, publication version, draft id, draft
/// revision.
pub(crate) fn candidate_columns<'a>(
    candidate: &EvidenceRunCandidate<'a>,
) -> (&'static str, Option<i64>, Option<&'a str>, Option<i64>) {
    match *candidate {
        EvidenceRunCandidate::Publication { version } => {
            (CANDIDATE_KIND_PUBLICATION, Some(version), None, None)
        }
        EvidenceRunCandidate::Draft { draft_id, revision } => {
            (CANDIDATE_KIND_DRAFT, None, Some(draft_id), Some(revision))
        }
    }
}

/// The digest the store records for a package.
pub(crate) fn package_digest(package: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(package)))
}

/// Confirm stored bytes reproduce their recorded digest. A row edited out of
/// band fails closed here rather than being served.
pub(crate) fn check_package_digest(
    package: &[u8],
    recorded: &str,
    operation: &'static str,
) -> Result<(), RepositoryError> {
    if package_digest(package) != recorded {
        tracing::error!(
            operation,
            "a stored policy evidence run does not reproduce its recorded digest; refusing it"
        );
        return Err(RepositoryError::new(
            RepositoryErrorKind::InvalidData,
            operation,
        ));
    }
    Ok(())
}

/// The summary an insert returns, built from what it wrote.
fn inserted_summary(
    run: &NewPolicyEvidenceRun<'_>,
    package_digest: String,
    created_at: i64,
    expires_at: i64,
) -> PolicyEvidenceRunSummary {
    let (kind, publication_version, draft_id, draft_revision) = candidate_columns(&run.candidate);
    PolicyEvidenceRunSummary {
        run_id: run.run_id.to_owned(),
        idempotency_key: run.idempotency_key.map(str::to_owned),
        candidate_kind: kind.to_owned(),
        publication_version,
        draft_id: draft_id.map(str::to_owned),
        draft_revision,
        policy_etag: run.policy_etag.to_owned(),
        request_digest: run.request_digest.to_owned(),
        report_digest: run.report_digest.to_owned(),
        complete: run.complete,
        sections: run.sections,
        package_schema_version: run.package_schema_version.to_owned(),
        package_digest,
        resource_snapshot_digest: run.resource_snapshot_digest.map(str::to_owned),
        resource_snapshot_complete: run.resource_snapshot_complete,
        // The package is at most 4 MiB, far inside i64.
        package_bytes: i64::try_from(run.package.len()).unwrap_or(i64::MAX),
        created_at,
        expires_at,
        expired: false,
    }
}

const CREATE_POLICY_EVIDENCE_RUNS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS policy_evidence_runs (
    run_id TEXT PRIMARY KEY NOT NULL,
    owner_issuer TEXT NOT NULL,
    owner_subject TEXT NOT NULL,
    idempotency_key TEXT CHECK (
        idempotency_key IS NULL
        OR length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 128
    ),
    candidate_kind TEXT NOT NULL CHECK (candidate_kind IN ('publication', 'draft')),
    publication_version INTEGER CHECK (
        publication_version IS NULL OR publication_version >= 1
    ),
    draft_id TEXT,
    draft_revision INTEGER CHECK (draft_revision IS NULL OR draft_revision >= 1),
    policy_etag TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    report_digest TEXT NOT NULL,
    complete INTEGER NOT NULL CHECK (complete IN (0, 1)),
    tests_included INTEGER NOT NULL CHECK (tests_included IN (0, 1)),
    simulation_included INTEGER NOT NULL CHECK (simulation_included IN (0, 1)),
    analysis_included INTEGER NOT NULL CHECK (analysis_included IN (0, 1)),
    replay_included INTEGER NOT NULL CHECK (replay_included IN (0, 1)),
    package_schema_version TEXT NOT NULL,
    package_digest TEXT NOT NULL,
    -- The resource-snapshot digest and completeness of the packaged
    -- candidate (issue #243 item 20's stale marker), the same shape as
    -- migration 38's columns. Every insert writes validation's raw pair from
    -- the package's validation.resource_snapshot, (NULL, NULL) when it has
    -- none and (digest, 0) when it is incomplete. Nothing reads them to
    -- decide anything; a later reader must check completeness, as
    -- suppressions do, before it relies on the digest. The table
    -- CHECK policy_evidence_runs_resource_snapshot_check couples them as
    -- migration 38 does: (NULL, NULL), (NULL, 0), (digest, 0) or
    -- (digest, 1). It is written with IS and IS NOT, which never yield
    -- NULL, because SQLite passes a CHECK whose expression is NULL.
    resource_snapshot_digest TEXT CHECK (
        resource_snapshot_digest IS NULL
        OR (
            length(resource_snapshot_digest) = 71
            AND substr(resource_snapshot_digest, 1, 7) = 'sha256:'
            AND substr(resource_snapshot_digest, 8) NOT GLOB '*[^0-9a-f]*'
        )
    ),
    resource_snapshot_complete INTEGER CHECK (
        resource_snapshot_complete IS NULL OR resource_snapshot_complete IN (0, 1)
    ),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    package BLOB NOT NULL CHECK (length(package) BETWEEN 1 AND 4194304),
    CHECK ((candidate_kind = 'publication') = (publication_version IS NOT NULL)),
    CHECK ((candidate_kind = 'draft') = (draft_id IS NOT NULL)),
    CHECK ((draft_id IS NULL) = (draft_revision IS NULL)),
    CHECK (expires_at > created_at),
    CONSTRAINT policy_evidence_runs_resource_snapshot_check CHECK (
        (resource_snapshot_complete IS NOT 1 OR resource_snapshot_digest IS NOT NULL)
        AND (resource_snapshot_digest IS NULL OR resource_snapshot_complete IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_policy_evidence_runs_expires_at
ON policy_evidence_runs(expires_at);

CREATE INDEX IF NOT EXISTS idx_policy_evidence_runs_created_at
ON policy_evidence_runs(created_at);
"#;

/// The summary columns in the order [`summary_from_row`] reads them. The
/// package itself is never selected here: `length()` of a BLOB reads the
/// stored size, and `package` is the last column, so no summary walks its
/// overflow pages.
const SELECT_SUMMARY_COLUMNS: &str = "run_id, idempotency_key, candidate_kind, \
     publication_version, draft_id, draft_revision, policy_etag, request_digest, \
     report_digest, complete, tests_included, simulation_included, analysis_included, \
     replay_included, package_schema_version, package_digest, \
     resource_snapshot_digest, resource_snapshot_complete, length(package), \
     created_at, expires_at";

/// The standalone evidence run store. It opens the policy history database
/// (`POLICY_HISTORY_SQLITE_PATH`, or the `<POLICY_FILE>.history.sqlite`
/// default) and keeps its own `policy_evidence_runs` table there, beside
/// `policy_versions` and `policy_drafts`. The file has no schema version: an
/// older build never names the table and ignores it.
#[derive(Clone)]
pub struct SqlitePolicyEvidenceRunStore {
    path: PathBuf,
    connection: Arc<Mutex<Connection>>,
    limits: PolicyEvidenceRunLimits,
}

/// Why the standalone evidence run store could not open. Startup reports
/// it, so unlike a [`RepositoryError`] it names the path.
#[derive(Debug)]
pub struct PolicyEvidenceRunStoreOpenError {
    path: PathBuf,
    source: rusqlite::Error,
}

impl fmt::Display for PolicyEvidenceRunStoreOpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "failed to open the policy evidence run store at {}: {}",
            self.path.display(),
            self.source
        )
    }
}

impl std::error::Error for PolicyEvidenceRunStoreOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl SqlitePolicyEvidenceRunStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PolicyEvidenceRunStoreOpenError> {
        let path = path.as_ref().to_path_buf();
        let opened = Connection::open(&path)
            .and_then(|connection| {
                connection
                    .execute_batch(CREATE_POLICY_EVIDENCE_RUNS_SCHEMA_SQL)
                    .map(|()| connection)
            })
            .map_err(|source| {
                tracing::error!(operation = OPERATION_OPEN, error = %source, "policy evidence run store failed to open");
                PolicyEvidenceRunStoreOpenError {
                    path: path.clone(),
                    source,
                }
            })?;
        Ok(Self {
            path,
            connection: Arc::new(Mutex::new(opened)),
            limits: PolicyEvidenceRunLimits::default(),
        })
    }

    /// The same store under smaller bounds, so the cap and TTL contracts are
    /// testable without filling a deployment.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: PolicyEvidenceRunLimits) -> Self {
        self.limits = limits;
        self
    }

    fn connection_guard(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "policy_evidence_runs",
                    "lock" => "connection"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "SQLite policy evidence run connection lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }

    fn insert_blocking(
        &self,
        run: &NewPolicyEvidenceRun<'_>,
        at_cap: EvidenceRunAtCap,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError> {
        let fail = |error: rusqlite::Error| sqlite_failure(OPERATION_INSERT, &error);
        let digest = package_digest(run.package);
        let mut connection = self.connection_guard();
        // IMMEDIATE takes the write lock before anything is read, so the
        // prune, the key check, the counts, any eviction and the insert are
        // one unit: a second connection to this file waits instead of
        // counting the same slot.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(fail)?;
        // The clock is read only once the write lock is held, as the
        // PostgreSQL adapter does, so a wait for the lock can neither order
        // this run before one stored ahead of it nor shorten its TTL.
        let now = now_unix();
        let expires_at = now.saturating_add(self.limits.ttl_secs);
        transaction
            .execute(
                "DELETE FROM policy_evidence_runs WHERE run_id IN (
                     SELECT run_id FROM policy_evidence_runs
                     WHERE expires_at <= ?1
                     ORDER BY expires_at, rowid
                     LIMIT ?2
                 )",
                params![now, POLICY_EVIDENCE_RUN_PRUNE_BATCH],
            )
            .map_err(fail)?;
        if let Some(key) = run.idempotency_key {
            if let Some(existing) =
                read_by_key(&transaction, run.owner, key, now, OPERATION_INSERT)?
            {
                // The prune is kept: cleanup progress never depends on a slot.
                transaction.commit().map_err(fail)?;
                return Ok(PolicyEvidenceRunInserted::KeyExists { existing });
            }
        }
        let mut evicted = Vec::new();
        let owned = read_counts(&transaction, run.owner, now, OPERATION_INSERT)?.owner;
        if count_reaches(owned, self.limits.max_per_owner) {
            if at_cap == EvidenceRunAtCap::Refuse {
                transaction.commit().map_err(fail)?;
                return Ok(PolicyEvidenceRunInserted::OwnerCapReached);
            }
            let excess = excess_over(owned, self.limits.max_per_owner);
            evicted.extend(evict_oldest(&transaction, Some(run.owner), now, excess)?);
        }
        let total = read_counts(&transaction, run.owner, now, OPERATION_INSERT)?.deployment;
        if count_reaches(total, self.limits.max_total) {
            if at_cap == EvidenceRunAtCap::Refuse {
                transaction.commit().map_err(fail)?;
                return Ok(PolicyEvidenceRunInserted::DeploymentCapReached);
            }
            let excess = excess_over(total, self.limits.max_total);
            evicted.extend(evict_oldest(&transaction, None, now, excess)?);
        }
        let (kind, publication_version, draft_id, draft_revision) =
            candidate_columns(&run.candidate);
        transaction
            .execute(
                "INSERT INTO policy_evidence_runs (
                     run_id, owner_issuer, owner_subject, idempotency_key, candidate_kind,
                     publication_version, draft_id, draft_revision, policy_etag,
                     request_digest, report_digest, complete, tests_included,
                     simulation_included, analysis_included, replay_included,
                     package_schema_version, package_digest, created_at, expires_at,
                     resource_snapshot_digest, resource_snapshot_complete, package
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                           ?15, ?16, ?17, ?18, ?19, ?20, ?22, ?23, ?21)",
                params![
                    run.run_id,
                    run.owner.issuer,
                    run.owner.subject,
                    run.idempotency_key,
                    kind,
                    publication_version,
                    draft_id,
                    draft_revision,
                    run.policy_etag,
                    run.request_digest,
                    run.report_digest,
                    run.complete,
                    run.sections.tests,
                    run.sections.simulation,
                    run.sections.analysis,
                    run.sections.replay,
                    run.package_schema_version,
                    digest,
                    now,
                    expires_at,
                    run.package,
                    run.resource_snapshot_digest,
                    run.resource_snapshot_complete
                ],
            )
            .map_err(fail)?;
        transaction.commit().map_err(fail)?;
        Ok(PolicyEvidenceRunInserted::Inserted {
            summary: inserted_summary(run, digest, now, expires_at),
            evicted,
        })
    }

    fn get_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<Option<PolicyEvidenceRunRecord>, RepositoryError> {
        let now = now_unix();
        let connection = self.connection_guard();
        let row = connection
            .query_row(
                &format!(
                    "SELECT {SELECT_SUMMARY_COLUMNS}, package FROM policy_evidence_runs
                     WHERE run_id = ?1 AND owner_issuer = ?2 AND owner_subject = ?3"
                ),
                params![run_id, owner.issuer, owner.subject],
                |row| Ok((summary_from_row(row, now)?, row.get::<_, Vec<u8>>(21)?)),
            )
            .optional()
            .map_err(|error| sqlite_failure(OPERATION_GET, &error))?;
        let Some((summary, package)) = row else {
            return Ok(None);
        };
        check_package_digest(&package, &summary.package_digest, OPERATION_GET)?;
        Ok(Some(PolicyEvidenceRunRecord { summary, package }))
    }

    // Unused outside the #876 store contract tests: no retry key is offered or
    // planned (spec B15). Kept as part of the store contract (an owner question:
    // keep or remove).
    #[cfg_attr(not(test), allow(dead_code))]
    fn find_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
        key: &str,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        let connection = self.connection_guard();
        read_by_key(&connection, owner, key, now_unix(), OPERATION_FIND)
    }

    fn list_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Vec<PolicyEvidenceRunSummary>, RepositoryError> {
        let fail = |error: rusqlite::Error| sqlite_failure(OPERATION_LIST, &error);
        let now = now_unix();
        let limit = i64::try_from(self.limits.max_total).unwrap_or(i64::MAX);
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {SELECT_SUMMARY_COLUMNS} FROM policy_evidence_runs
                 WHERE owner_issuer = ?1 AND owner_subject = ?2 AND expires_at > ?3
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?4"
            ))
            .map_err(fail)?;
        let rows = statement
            .query_map(params![owner.issuer, owner.subject, now, limit], |row| {
                summary_from_row(row, now)
            })
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        Ok(rows)
    }

    fn counts_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<PolicyEvidenceRunCounts, RepositoryError> {
        let connection = self.connection_guard();
        let counts = read_counts(&connection, owner, now_unix(), OPERATION_COUNTS)?;
        Ok(PolicyEvidenceRunCounts {
            owner: u64::try_from(counts.owner).unwrap_or(0),
            deployment: u64::try_from(counts.deployment).unwrap_or(0),
        })
    }

    // Unused outside the #876 store contract tests, and no planned change uses
    // it: kept as part of the store contract (an owner question: keep or remove).
    #[cfg_attr(not(test), allow(dead_code))]
    fn oldest_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        let now = now_unix();
        let connection = self.connection_guard();
        connection
            .query_row(
                &format!(
                    "SELECT {SELECT_SUMMARY_COLUMNS} FROM policy_evidence_runs
                     WHERE owner_issuer = ?1 AND owner_subject = ?2 AND expires_at > ?3
                     ORDER BY created_at, rowid
                     LIMIT 1"
                ),
                params![owner.issuer, owner.subject, now],
                |row| summary_from_row(row, now),
            )
            .optional()
            .map_err(|error| sqlite_failure(OPERATION_OLDEST, &error))
    }

    // Unused outside tests: no delete route; the owner was offered one with the
    // list route (2026-12-01) and did not ask for it.
    #[cfg_attr(not(test), allow(dead_code))]
    fn delete_blocking(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<bool, RepositoryError> {
        let connection = self.connection_guard();
        let deleted = connection
            .execute(
                "DELETE FROM policy_evidence_runs
                 WHERE run_id = ?1 AND owner_issuer = ?2 AND owner_subject = ?3",
                params![run_id, owner.issuer, owner.subject],
            )
            .map_err(|error| sqlite_failure(OPERATION_DELETE, &error))?;
        Ok(deleted == 1)
    }

    fn delete_expired_blocking(&self, limit: u32) -> Result<u64, RepositoryError> {
        let connection = self.connection_guard();
        let deleted = connection
            .execute(
                "DELETE FROM policy_evidence_runs WHERE run_id IN (
                     SELECT run_id FROM policy_evidence_runs
                     WHERE expires_at <= ?1
                     ORDER BY expires_at, rowid
                     LIMIT ?2
                 )",
                params![now_unix(), i64::from(limit)],
            )
            .map_err(|error| sqlite_failure(OPERATION_DELETE_EXPIRED, &error))?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }
}

#[async_trait]
impl PolicyEvidenceRunStore for SqlitePolicyEvidenceRunStore {
    fn limits(&self) -> PolicyEvidenceRunLimits {
        self.limits
    }

    async fn insert(
        &self,
        run: NewPolicyEvidenceRun<'_>,
        at_cap: EvidenceRunAtCap,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError> {
        validate_new_run(&run, OPERATION_INSERT)?;
        let store = self.clone();
        let owned = OwnedRun::from(&run);
        run_blocking(move || store.insert_blocking(&owned.borrowed(), at_cap)).await
    }

    async fn get(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<Option<PolicyEvidenceRunRecord>, RepositoryError> {
        if !is_policy_evidence_run_id(run_id) {
            return Ok(None);
        }
        let store = self.clone();
        let owner = owner.clone();
        let run_id = run_id.to_owned();
        run_blocking(move || store.get_blocking(&owner, &run_id)).await
    }

    async fn find_by_idempotency_key(
        &self,
        owner: &PolicyEvidenceRunOwner,
        key: &str,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        if !is_idempotency_key(key) {
            return Ok(None);
        }
        let store = self.clone();
        let owner = owner.clone();
        let key = key.to_owned();
        run_blocking(move || store.find_blocking(&owner, &key)).await
    }

    async fn list(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Vec<PolicyEvidenceRunSummary>, RepositoryError> {
        let store = self.clone();
        let owner = owner.clone();
        run_blocking(move || store.list_blocking(&owner)).await
    }

    async fn counts(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<PolicyEvidenceRunCounts, RepositoryError> {
        let store = self.clone();
        let owner = owner.clone();
        run_blocking(move || store.counts_blocking(&owner)).await
    }

    async fn oldest(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        let store = self.clone();
        let owner = owner.clone();
        run_blocking(move || store.oldest_blocking(&owner)).await
    }

    async fn delete(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<bool, RepositoryError> {
        if !is_policy_evidence_run_id(run_id) {
            return Ok(false);
        }
        let store = self.clone();
        let owner = owner.clone();
        let run_id = run_id.to_owned();
        run_blocking(move || store.delete_blocking(&owner, &run_id)).await
    }

    async fn delete_expired(&self, limit: u32) -> Result<u64, RepositoryError> {
        let store = self.clone();
        run_blocking(move || store.delete_expired_blocking(limit)).await
    }
}

/// A run with owned fields, so the blocking closure owns everything it
/// writes.
struct OwnedRun {
    run_id: String,
    owner: PolicyEvidenceRunOwner,
    idempotency_key: Option<String>,
    publication_version: Option<i64>,
    draft: Option<(String, i64)>,
    policy_etag: String,
    request_digest: String,
    report_digest: String,
    complete: bool,
    sections: EvidenceRunSections,
    package_schema_version: String,
    resource_snapshot_digest: Option<String>,
    resource_snapshot_complete: Option<bool>,
    package: Vec<u8>,
}

impl OwnedRun {
    fn from(run: &NewPolicyEvidenceRun<'_>) -> Self {
        let (publication_version, draft) = match run.candidate {
            EvidenceRunCandidate::Publication { version } => (Some(version), None),
            EvidenceRunCandidate::Draft { draft_id, revision } => {
                (None, Some((draft_id.to_owned(), revision)))
            }
        };
        Self {
            run_id: run.run_id.to_owned(),
            owner: run.owner.clone(),
            idempotency_key: run.idempotency_key.map(str::to_owned),
            publication_version,
            draft,
            policy_etag: run.policy_etag.to_owned(),
            request_digest: run.request_digest.to_owned(),
            report_digest: run.report_digest.to_owned(),
            complete: run.complete,
            sections: run.sections,
            package_schema_version: run.package_schema_version.to_owned(),
            resource_snapshot_digest: run.resource_snapshot_digest.map(str::to_owned),
            resource_snapshot_complete: run.resource_snapshot_complete,
            package: run.package.to_vec(),
        }
    }

    fn borrowed(&self) -> NewPolicyEvidenceRun<'_> {
        let candidate = match (&self.draft, self.publication_version) {
            (Some((draft_id, revision)), _) => EvidenceRunCandidate::Draft {
                draft_id,
                revision: *revision,
            },
            (None, version) => EvidenceRunCandidate::Publication {
                version: version.unwrap_or(0),
            },
        };
        NewPolicyEvidenceRun {
            run_id: &self.run_id,
            owner: &self.owner,
            idempotency_key: self.idempotency_key.as_deref(),
            candidate,
            policy_etag: &self.policy_etag,
            request_digest: &self.request_digest,
            report_digest: &self.report_digest,
            complete: self.complete,
            sections: self.sections,
            package_schema_version: &self.package_schema_version,
            resource_snapshot_digest: self.resource_snapshot_digest.as_deref(),
            resource_snapshot_complete: self.resource_snapshot_complete,
            package: &self.package,
        }
    }
}

/// How many rows must go so that `count` falls below `limit`: one when the
/// bound is exactly reached, more only if the bound was lowered.
pub(crate) fn excess_over(count: i64, limit: usize) -> i64 {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    count.saturating_sub(limit).saturating_add(1).max(1)
}

/// Unexpired rows for one owner and for the deployment, as stored integers.
struct RawCounts {
    owner: i64,
    deployment: i64,
}

fn read_counts(
    connection: &Connection,
    owner: &PolicyEvidenceRunOwner,
    now: i64,
    operation: &'static str,
) -> Result<RawCounts, RepositoryError> {
    connection
        .query_row(
            "SELECT
                 COALESCE(SUM(CASE WHEN owner_issuer = ?1 AND owner_subject = ?2
                                   THEN 1 ELSE 0 END), 0),
                 COUNT(*)
             FROM policy_evidence_runs
             WHERE expires_at > ?3",
            params![owner.issuer, owner.subject, now],
            |row| {
                Ok(RawCounts {
                    owner: row.get(0)?,
                    deployment: row.get(1)?,
                })
            },
        )
        .map_err(|error| sqlite_failure(operation, &error))
}

fn read_by_key(
    connection: &Connection,
    owner: &PolicyEvidenceRunOwner,
    key: &str,
    now: i64,
    operation: &'static str,
) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
    connection
        .query_row(
            &format!(
                "SELECT {SELECT_SUMMARY_COLUMNS} FROM policy_evidence_runs
                 WHERE owner_issuer = ?1 AND owner_subject = ?2
                   AND idempotency_key = ?3 AND expires_at > ?4
                 ORDER BY created_at, rowid
                 LIMIT 1"
            ),
            params![owner.issuer, owner.subject, key, now],
            |row| summary_from_row(row, now),
        )
        .optional()
        .map_err(|error| sqlite_failure(operation, &error))
}

/// Delete the `count` oldest unexpired runs, the owner's when `owner` is
/// given and the deployment's otherwise, and report them in deletion order.
fn evict_oldest(
    transaction: &Transaction<'_>,
    owner: Option<&PolicyEvidenceRunOwner>,
    now: i64,
    count: i64,
) -> Result<Vec<EvictedEvidenceRun>, RepositoryError> {
    let fail = |error: rusqlite::Error| sqlite_failure(OPERATION_INSERT, &error);
    let map = |row: &rusqlite::Row<'_>| {
        Ok(EvictedEvidenceRun {
            run_id: row.get(0)?,
            owner: PolicyEvidenceRunOwner {
                issuer: row.get(1)?,
                subject: row.get(2)?,
            },
            report_digest: row.get(3)?,
        })
    };
    let victims = match owner {
        Some(owner) => transaction
            .prepare(
                "SELECT run_id, owner_issuer, owner_subject, report_digest
                 FROM policy_evidence_runs
                 WHERE owner_issuer = ?1 AND owner_subject = ?2 AND expires_at > ?3
                 ORDER BY created_at, rowid
                 LIMIT ?4",
            )
            .map_err(fail)?
            .query_map(params![owner.issuer, owner.subject, now, count], map)
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?,
        None => transaction
            .prepare(
                "SELECT run_id, owner_issuer, owner_subject, report_digest
                 FROM policy_evidence_runs
                 WHERE expires_at > ?1
                 ORDER BY created_at, rowid
                 LIMIT ?2",
            )
            .map_err(fail)?
            .query_map(params![now, count], map)
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?,
    };
    for victim in &victims {
        transaction
            .execute(
                "DELETE FROM policy_evidence_runs WHERE run_id = ?1",
                params![victim.run_id],
            )
            .map_err(fail)?;
    }
    Ok(victims)
}

fn summary_from_row(
    row: &rusqlite::Row<'_>,
    now: i64,
) -> rusqlite::Result<PolicyEvidenceRunSummary> {
    let expires_at: i64 = row.get(20)?;
    Ok(PolicyEvidenceRunSummary {
        run_id: row.get(0)?,
        idempotency_key: row.get(1)?,
        candidate_kind: row.get(2)?,
        publication_version: row.get(3)?,
        draft_id: row.get(4)?,
        draft_revision: row.get(5)?,
        policy_etag: row.get(6)?,
        request_digest: row.get(7)?,
        report_digest: row.get(8)?,
        complete: row.get(9)?,
        sections: EvidenceRunSections {
            tests: row.get(10)?,
            simulation: row.get(11)?,
            analysis: row.get(12)?,
            replay: row.get(13)?,
        },
        package_schema_version: row.get(14)?,
        package_digest: row.get(15)?,
        resource_snapshot_digest: row.get(16)?,
        resource_snapshot_complete: row.get(17)?,
        package_bytes: row.get(18)?,
        created_at: row.get(19)?,
        expires_at,
        expired: expires_at <= now,
    })
}

fn sqlite_failure(operation: &'static str, error: &rusqlite::Error) -> RepositoryError {
    log_classified(operation, error, classify_rusqlite(operation, error))
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
#[path = "policy_evidence_runs_tests.rs"]
mod tests;
