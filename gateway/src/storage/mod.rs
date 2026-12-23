//! Async repository contracts for shared state (issue #241, PR 2).
//!
//! These traits are the storage boundary the HA sequence builds on. The
//! standalone SQLite adapters here satisfy them today; the PostgreSQL
//! implementations in later PRs must satisfy the same behavioral contracts
//! (see `docs/adr/0007-shared-state-and-ha-modes.md` and
//! `docs/architecture/ha-state-model.md`).
//!
//! Two rules govern every adapter in this module:
//!
//! - Synchronous `rusqlite` work runs on Tokio's dedicated blocking threads
//!   (`tokio::task::spawn_blocking`), never on the request executors.
//! - Errors crossing these traits are classified
//!   ([`RepositoryErrorKind`]) and carry a stable operation label only: no
//!   paths, no SQL text, no query values, no secrets. Operator-grade detail
//!   is logged where the failure first occurs, never propagated through the
//!   contract.

/// Policy analysis suppressions (issue #243, slice 15): bound, expiring
/// review decisions about analyzer findings, and their standalone SQLite
/// adapter.
pub mod analysis_suppressions;
mod audit;
/// What a policy or tools document commit's durable evidence records about
/// it (issue #425, PR 2c): the closed action vocabulary and the actor.
mod change_evidence;
/// Member capability advertisements and per-operation requirements
/// (issue #426, PR 1): the closed vocabulary every build can recognize, and
/// in cluster mode the gate a write of a registered operation passes first,
/// with the durable contract fence and backfill states it checks (PR 3).
pub(crate) mod compatibility;
/// The migrator's side of the durable contract fence (issue #426): a
/// migration that removes anything first raises the fence past every build
/// that still needs it, in the migration's own transaction.
#[cfg(feature = "postgres")]
pub(crate) mod contraction;
/// Versioned migrations and the schema lifecycle (issue #241, PR 4), on the
/// same `postgres` feature as the pool it runs on. A feature-off build
/// refuses the `migrate` subcommand in `main` with a clear message rather
/// than treating it as an unknown word.
#[cfg(feature = "postgres")]
pub mod migrations;
/// Server-side policy drafts (issue #243, slice 9): the owner-scoped,
/// expiring candidate workspace and its standalone SQLite adapter.
pub mod policy_drafts;
pub mod policy_evidence_runs;
mod policy_history;
/// The stored policy test suite (issue #243): the versioned
/// `policy-tests.v1` resource beside the policy, and its standalone SQLite
/// adapter.
pub(crate) mod policy_tests;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "postgres")]
pub mod postgres_admin_sessions;
#[cfg(feature = "postgres")]
pub mod postgres_analysis_suppressions;
#[cfg(feature = "postgres")]
pub mod postgres_audit;
/// The cluster audit stream as a historical policy replay source (issue
/// #243): the PostgreSQL reader behind the replay job engine's source trait.
#[cfg(feature = "postgres")]
pub(crate) mod postgres_audit_replay;
/// The authority-event journal and the dispatcher's durable cursor
/// (issue #425, PR 3).
#[cfg(feature = "postgres")]
pub mod postgres_authority_events;
#[cfg(feature = "postgres")]
pub mod postgres_delegated_token_purges;
#[cfg(feature = "postgres")]
pub mod postgres_discovery;
#[cfg(feature = "postgres")]
pub mod postgres_discovery_lifecycle;
#[cfg(feature = "postgres")]
pub mod postgres_discovery_read;
#[cfg(feature = "postgres")]
pub(crate) mod postgres_documents;
#[cfg(feature = "postgres")]
pub mod postgres_execution_leases;
#[cfg(feature = "postgres")]
pub mod postgres_jwt_revocations;
#[cfg(feature = "postgres")]
pub mod postgres_membership;
#[cfg(feature = "postgres")]
pub(crate) mod postgres_outage;
#[cfg(feature = "postgres")]
pub mod postgres_pending_logins;
#[cfg(feature = "postgres")]
pub mod postgres_policy;
#[cfg(feature = "postgres")]
pub mod postgres_policy_drafts;
#[cfg(feature = "postgres")]
pub mod postgres_policy_evidence_runs;
#[cfg(feature = "postgres")]
pub(crate) mod postgres_policy_replays;
#[cfg(feature = "postgres")]
pub(crate) mod postgres_policy_tests;
#[cfg(feature = "postgres")]
pub mod postgres_rate_limits;
#[cfg(feature = "postgres")]
pub mod postgres_service_tokens;
#[cfg(feature = "postgres")]
pub mod postgres_session;
#[cfg(feature = "postgres")]
pub(crate) mod postgres_tool_names;
#[cfg(feature = "postgres")]
pub mod postgres_tools;
mod principal;
mod service_token;
/// The standalone stores' authority-event delivery state: the persisted
/// authority ID and a cursor per evidence table (issue #425).
pub(crate) mod standalone_authority_events;

// `pub(crate)`: the PostgreSQL sink's tests (`audit::postgres_sink`) reuse
// its per-test database helpers rather than carrying a second copy.
#[cfg(test)]
pub(crate) mod contract_tests;

pub use analysis_suppressions::{AnalysisSuppressionStore, SqliteAnalysisSuppressionStore};
pub use audit::{AuditEventStore, SqliteAuditEventStore};
pub use change_evidence::DocumentAction;
#[cfg(feature = "postgres")]
pub use change_evidence::DocumentChange;
pub use policy_drafts::{PolicyDraftStore, SqlitePolicyDraftStore};
pub use policy_evidence_runs::{PolicyEvidenceRunStore, SqlitePolicyEvidenceRunStore};
#[cfg(feature = "postgres")]
pub(crate) use policy_history::unkeyed_commit;
pub use policy_history::PolicyHistory;
#[cfg(feature = "postgres")]
pub use policy_history::{
    ActivePolicy, PolicyCommitError, PolicyCommitPrecondition, PolicyCommitRequest,
    PolicyControlPlane,
};
pub(crate) use policy_tests::{PolicyTestSuiteStore, SqlitePolicyTestSuiteStore};
#[cfg(feature = "postgres")]
pub use postgres_delegated_token_purges::PostgresDelegatedTokenPurgeStore;
#[cfg(feature = "postgres")]
pub use postgres_execution_leases::PostgresExecutionLeaseStore;
#[cfg(feature = "postgres")]
pub use postgres_jwt_revocations::{JwtRevocationOutcome, PostgresJwtRevocationStore};
#[cfg(feature = "postgres")]
pub use postgres_membership::JobOutcome;
#[cfg(feature = "postgres")]
pub(crate) use postgres_membership::{read_contract_fence, FenceDecision, FenceRaise};
#[cfg(feature = "postgres")]
pub use postgres_membership::{
    ClusterMember, HeartbeatOutcome, MaintenanceJobRecord, MemberRegistration, MemberRevisions,
    PostgresMembershipStore,
};
#[cfg(feature = "postgres")]
pub use postgres_pending_logins::PostgresPendingLoginStore;
#[cfg(feature = "postgres")]
pub use postgres_policy::{PostgresPolicyStore, SecurityRevisionSource};
#[cfg(feature = "postgres")]
pub use postgres_rate_limits::{PostgresRateLimitStore, SharedDecision, SharedLane, SharedLimit};
#[cfg(feature = "postgres")]
pub use postgres_service_tokens::PostgresServiceTokenStore;
#[cfg(feature = "postgres")]
pub use postgres_session::DedicatedSession;
#[cfg(feature = "postgres")]
pub use postgres_tools::{ActiveToolDocument, PostgresToolStore, ToolControlPlane};
pub use principal::PrincipalDirectoryStore;
pub use service_token::ServiceTokenStore;

use std::fmt;

/// Classification of a repository failure. These are the only failure
/// classes the repository contracts expose; anything an adapter cannot place
/// in one of them is [`RepositoryErrorKind::Internal`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RepositoryErrorKind {
    /// The backing store could not be reached or used at all.
    Unavailable,
    /// The operation could not complete within its contention budget.
    Timeout,
    /// The operation lost a race against a concurrent writer or violated a
    /// uniqueness expectation the caller can retry or surface as a conflict.
    Conflict,
    /// The request data, or data read back from the store, was not valid.
    InvalidData,
    /// The store's schema is not one this binary can use.
    #[allow(dead_code)] // Constructed by the PostgreSQL adapters' schema validation (PRs 3-4);
    // no standalone SQLite path produces it today.
    IncompatibleSchema,
    /// An unexpected failure with no more specific classification.
    Internal,
}

impl RepositoryErrorKind {
    /// Every kind, so a surface that has to decide whether a string is one
    /// of them can ask rather than guess. The cluster status API redacts
    /// against this list: an error code on a member or job row that is not
    /// a kind here was not written by a gateway classifier, and is
    /// reported as `unknown` instead of echoed
    /// (`cluster_status::safe_error_code`).
    pub const KNOWN: [Self; 6] = [
        Self::Unavailable,
        Self::Timeout,
        Self::Conflict,
        Self::InvalidData,
        Self::IncompatibleSchema,
        Self::Internal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Conflict => "conflict",
            Self::InvalidData => "invalid data",
            Self::IncompatibleSchema => "incompatible schema",
            Self::Internal => "internal",
        }
    }

    /// The same classification as a metric label value (issue #241,
    /// PR 14).
    ///
    /// A second rendering rather than a reuse of [`Self::as_str`], for the
    /// same reason the lease scopes have their own label constants:
    /// `as_str` is a *stored* value -- it is what a member row's
    /// `last_error_code` and a job row's `last_failure_code` carry, and
    /// what the cluster status view recognises them by -- so it cannot be
    /// respelled without rewriting rows other replicas wrote. A label is a
    /// published interface with its own convention (bare lowercase words
    /// joined by underscores, like every other label in this registry),
    /// and `"invalid data"` with a space in it is not that.
    /// `every_error_kind_has_a_bare_label_and_a_stored_name` keeps the two
    /// in step.
    // The only emitters are the cluster-mode store and pool-acquisition
    // histograms; a `--no-default-features` build has no store to time.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub fn metric_label(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Conflict => "conflict",
            Self::InvalidData => "invalid_data",
            Self::IncompatibleSchema => "incompatible_schema",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for RepositoryErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A classified repository failure.
///
/// The error deliberately carries only the classification, a stable
/// operation label, and — for invalid request parameters — the parameter
/// name: no paths, no SQL text, no query values, no secrets. That keeps the
/// contract safe to surface and to carry across store boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryError {
    kind: RepositoryErrorKind,
    operation: &'static str,
    parameter: Option<&'static str>,
}

impl RepositoryError {
    pub fn new(kind: RepositoryErrorKind, operation: &'static str) -> Self {
        Self {
            kind,
            operation,
            parameter: None,
        }
    }

    /// Build an `InvalidData` failure caused by a specific request parameter,
    /// so callers can keep answering "invalid query parameter" with `400`
    /// instead of a store failure with `500`.
    pub fn invalid_parameter(operation: &'static str, parameter: &'static str) -> Self {
        Self {
            kind: RepositoryErrorKind::InvalidData,
            operation,
            parameter: Some(parameter),
        }
    }

    pub fn kind(&self) -> RepositoryErrorKind {
        self.kind
    }

    #[allow(dead_code)] // Read by the admin error responses of the PostgreSQL PRs; the
                        // classified Display already carries the operation for today's callers.
    pub fn operation(&self) -> &'static str {
        self.operation
    }

    /// The request parameter responsible for an `InvalidData` failure, when
    /// the invalid data came from the caller rather than from the store.
    pub fn invalid_parameter_name(&self) -> Option<&'static str> {
        self.parameter
    }
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.parameter {
            Some(parameter) => write!(
                formatter,
                "{} rejected invalid request parameter {parameter}: {}",
                self.operation, self.kind
            ),
            None => write!(formatter, "{} failed: {}", self.operation, self.kind),
        }
    }
}

impl std::error::Error for RepositoryError {}

/// Run a blocking repository call on Tokio's dedicated blocking pool.
///
/// The closure maps its own detailed error into a [`RepositoryError`] before
/// returning; the detailed source is logged by the mapping helper, never
/// propagated. A panic or cancellation in the blocking task is classified as
/// [`RepositoryErrorKind::Internal`].
pub(crate) async fn run_blocking<T, F>(call: F) -> Result<T, RepositoryError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RepositoryError> + Send + 'static,
{
    match tokio::task::spawn_blocking(call).await {
        Ok(result) => result,
        Err(join_error) => Err(RepositoryError::new(
            RepositoryErrorKind::Internal,
            join_error_operation(&join_error),
        )),
    }
}

fn join_error_operation(join_error: &tokio::task::JoinError) -> &'static str {
    // `JoinError` does not carry the closure's identity, so the operation
    // label of a failed task is logged here and reported generically below.
    tracing::error!(error = %join_error, "repository blocking task failed");
    "repository_blocking_task"
}

/// The standalone SQLite store that owns an authority's evidence: the one
/// whose evidence insert refused a change, or whose evidence is delivered.
/// Each variant is also the fixed `store` label of
/// `greengateway_standalone_evidence_failures_total` and of the standalone
/// authority-event delivery metrics, spelled as
/// `greengateway_sqlite_storage_checks_total` spells that file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StandaloneEvidenceStore {
    /// `SERVICE_TOKEN_SQLITE_PATH`: service-token issue, rotate and revoke.
    ServiceTokens,
    /// `CONNECTIONS_SQLITE_PATH`: Connection, local-secret and catalog
    /// changes.
    Connections,
}

/// The whole vocabulary of `greengateway_standalone_evidence_failures_total`'s
/// `store` label: every value the recorder seeds at `0` on install.
pub(crate) const STANDALONE_EVIDENCE_STORES: [&str; 2] = [
    StandaloneEvidenceStore::ServiceTokens.as_str(),
    StandaloneEvidenceStore::Connections.as_str(),
];

impl StandaloneEvidenceStore {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceTokens => "service_tokens",
            Self::Connections => "connections",
        }
    }
}

/// Count one standalone authority change refused because its evidence row
/// could not be inserted. Called once per refused change, where the insert
/// failed, before the caller rolls the change back. The store is the only
/// label, and it is one of two constants.
pub(crate) fn record_standalone_evidence_failure(store: StandaloneEvidenceStore) {
    ::metrics::counter!(
        crate::metrics::STANDALONE_EVIDENCE_FAILURES_TOTAL,
        "store" => store.as_str()
    )
    .increment(1);
}

/// Classify a `rusqlite` failure without propagating its message: SQLite
/// error text can embed database paths, table names, and SQL fragments.
pub(crate) fn classify_rusqlite(
    operation: &'static str,
    error: &rusqlite::Error,
) -> RepositoryError {
    let kind = sqlite_error_kind(error);
    RepositoryError::new(kind, operation)
}

fn sqlite_error_kind(error: &rusqlite::Error) -> RepositoryErrorKind {
    use rusqlite::Error as SqliteError;

    match error {
        SqliteError::SqliteFailure(ffi_error, _) => {
            // Primary SQLite result codes: 5 BUSY, 6 LOCKED, 7 NOMEM,
            // 8 READONLY, 10 IOERR, 11 CORRUPT, 13 FULL, 14 CANTOPEN,
            // 19 CONSTRAINT, 26 NOTADB. Extended codes share the low byte.
            match ffi_error.extended_code.get() & 0xff {
                5 | 6 => RepositoryErrorKind::Timeout,
                19 => RepositoryErrorKind::Conflict,
                7 | 8 | 10 | 11 | 13 | 14 | 26 => RepositoryErrorKind::Unavailable,
                _ => RepositoryErrorKind::Internal,
            }
        }
        SqliteError::InvalidParameterName(_)
        | SqliteError::InvalidColumnType(_, _, _)
        | SqliteError::FromSqlConversionFailure(_, _, _)
        | SqliteError::ToSqlConversionFailure(_) => RepositoryErrorKind::InvalidData,
        _ => RepositoryErrorKind::Internal,
    }
}

/// Log the detailed source of a classified failure and return the classified
/// form. Failures caused by an invalid request parameter are expected client
/// input and are not logged as gateway errors.
pub(crate) fn log_classified(
    operation: &'static str,
    detail: &dyn std::error::Error,
    classified: RepositoryError,
) -> RepositoryError {
    if classified.invalid_parameter_name().is_none() {
        tracing::error!(operation, error = %detail, "repository operation failed");
    }
    classified
}

#[cfg(test)]
mod error_kind_tests {
    use super::RepositoryErrorKind;

    /// The stored name and the metric label are two renderings of one
    /// classification, and both have to stay usable as what they are
    /// (issue #241, PR 14).
    ///
    /// The label must be bare lowercase words joined by underscores --
    /// the convention every other label in the registry follows -- and
    /// each kind must still be distinguishable under both renderings. The
    /// pair is checked together because the temptation, next time a kind
    /// is added, is to give it one and let the other fall back.
    #[test]
    fn every_error_kind_has_a_bare_label_and_a_stored_name() {
        let mut labels = std::collections::BTreeSet::new();
        for kind in RepositoryErrorKind::KNOWN {
            let label = kind.metric_label();
            assert!(
                labels.insert(label),
                "two kinds share the metric label {label}, which merges their series"
            );
            assert!(
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "a metric label must be bare lowercase text: {label:?}"
            );
            // The stored name is free to have spaces (it is prose in a
            // column and in a Display), but it must name the same thing.
            assert_eq!(
                kind.as_str().replace(' ', "_"),
                label,
                "the metric label must be the stored name with spaces closed up"
            );
        }
        assert_eq!(labels.len(), RepositoryErrorKind::KNOWN.len());
    }

    /// `KNOWN` is a redaction vocabulary: a kind missing from it would be
    /// reported as `unknown` wherever a classified code is echoed back.
    #[test]
    fn every_error_kind_is_listed_exactly_once_with_a_distinct_name() {
        let names: std::collections::BTreeSet<&str> = RepositoryErrorKind::KNOWN
            .iter()
            .map(|kind| kind.as_str())
            .collect();
        assert_eq!(names.len(), RepositoryErrorKind::KNOWN.len());
        // A new variant added without extending KNOWN fails to compile
        // here rather than silently redacting itself away.
        for kind in RepositoryErrorKind::KNOWN {
            let covered = match kind {
                RepositoryErrorKind::Unavailable
                | RepositoryErrorKind::Timeout
                | RepositoryErrorKind::Conflict
                | RepositoryErrorKind::InvalidData
                | RepositoryErrorKind::IncompatibleSchema
                | RepositoryErrorKind::Internal => true,
            };
            assert!(covered);
        }
    }
}

#[cfg(test)]
mod standalone_evidence_tests {
    use super::{record_standalone_evidence_failure, StandaloneEvidenceStore};

    /// The `store` label vocabulary is the two SQLite files that hold
    /// standalone authority evidence, spelled as the storage checks spell
    /// them, and a refusal moves only its own store's series, by exactly one.
    #[test]
    fn a_refusal_counts_once_under_its_own_store() {
        assert_eq!(
            super::STANDALONE_EVIDENCE_STORES,
            ["service_tokens", "connections"]
        );
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        let _recording = ::metrics::set_default_local_recorder(&recorder);
        let count = |store: &str| {
            recorder.count(
                crate::metrics::STANDALONE_EVIDENCE_FAILURES_TOTAL,
                &[("store", store)],
            )
        };
        record_standalone_evidence_failure(StandaloneEvidenceStore::Connections);
        assert_eq!((count("service_tokens"), count("connections")), (0, 1));
        record_standalone_evidence_failure(StandaloneEvidenceStore::ServiceTokens);
        assert_eq!((count("service_tokens"), count("connections")), (1, 1));
    }
}
