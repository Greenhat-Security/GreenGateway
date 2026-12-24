//! A second person's approval of a policy change (`POLICY_APPROVAL_REQUIRED`):
//! the repository contract and its standalone SQLite adapter.
//!
//! A request names one exact replacement: the live policy's ETag and the
//! document that would replace it. It becomes enforcement only when the policy
//! commit path (`admin_policy_approvals`) claims an approved request for
//! exactly that pair.
//!
//! Both adapters satisfy one contract:
//!
//! - The person who asked can never approve, in the statement that would
//!   record it and in the table's own CHECK.
//! - A claim moves one approved, unexpired request to `published` in one
//!   conditional write, so one approval admits at most one commit. A claim
//!   whose commit wrote nothing is released.
//! - Asking again for a change that already has an open request by the same
//!   person answers that request.
//! - Expiry is judged on the authority's own clock: the process clock for
//!   SQLite, which is the standalone authority, and database time for
//!   PostgreSQL.
//! - A stored candidate is re-validated on every read and must reproduce the
//!   ETag recorded beside it, or it is `InvalidData` and never served.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use time::OffsetDateTime;

use crate::metrics::LOCK_POISON_RECOVERIES_TOTAL;
use crate::rbac::Policy;

use super::{
    classify_rusqlite, log_classified,
    policy_drafts::{candidate_from_stored, count_reaches, stored_candidate, StoredCandidate},
    run_blocking, RepositoryError, RepositoryErrorKind,
};

/// How long a request lives after it was made, whatever its state. Deciding
/// it does not extend it.
pub const POLICY_APPROVAL_TTL_SECS: i64 = 72 * 60 * 60;
/// Open (pending or approved) requests one person may hold.
pub const MAX_POLICY_APPROVALS_PER_PERSON: usize = 16;
/// Open requests one deployment may hold.
pub const MAX_POLICY_APPROVALS: usize = 128;
/// Closed requests kept until they lapse, newest first. The lasting record of
/// a decision is its audit event.
pub(crate) const POLICY_APPROVAL_CLOSED_KEPT: i64 = 64;
/// The longest action label, in bytes (migration 39's bound).
pub(crate) const MAX_POLICY_APPROVAL_ACTION_BYTES: usize = 64;

pub const POLICY_APPROVAL_ID_PREFIX: &str = "pa_";
const POLICY_APPROVAL_ID_HEX_LEN: usize = 32;

const OPERATION_OPEN: &str = "policy_approval_open";
const OPERATION_REQUEST: &str = "policy_approval_request";
const OPERATION_GET: &str = "policy_approval_get";
const OPERATION_LIST: &str = "policy_approval_list";
const OPERATION_DECIDE: &str = "policy_approval_decide";
const OPERATION_CLAIM: &str = "policy_approval_claim";
const OPERATION_RELEASE: &str = "policy_approval_release";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyApprovalLimits {
    pub ttl_secs: i64,
    pub max_per_person: usize,
    pub max_total: usize,
}

impl Default for PolicyApprovalLimits {
    fn default() -> Self {
        Self {
            ttl_secs: POLICY_APPROVAL_TTL_SECS,
            max_per_person: MAX_POLICY_APPROVALS_PER_PERSON,
            max_total: MAX_POLICY_APPROVALS,
        }
    }
}

/// A signed-in person: the canonical issuer and the subject, both compared
/// exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyApprovalPerson {
    pub issuer: String,
    pub subject: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyApprovalState {
    Pending,
    Approved,
    Rejected,
    Withdrawn,
    Published,
}

impl PolicyApprovalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Published => "published",
        }
    }

    pub(crate) fn from_stored(value: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Approved,
            Self::Rejected,
            Self::Withdrawn,
            Self::Published,
        ]
        .into_iter()
        .find(|state| state.as_str() == value)
    }
}

/// What a person may do to an open request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyApprovalDecision {
    /// Of a pending request, by anyone but the person who asked.
    Approve,
    /// Of a pending or approved request, by anyone but the person who asked.
    Reject,
    /// Of a pending or approved request, by the person who asked.
    Withdraw,
}

impl PolicyApprovalDecision {
    pub(crate) fn state(self) -> PolicyApprovalState {
        match self {
            Self::Approve => PolicyApprovalState::Approved,
            Self::Reject => PolicyApprovalState::Rejected,
            Self::Withdraw => PolicyApprovalState::Withdrawn,
        }
    }
}

/// A request to insert. The store derives the candidate's ETag itself.
pub struct NewPolicyApproval<'a> {
    pub approval_id: &'a str,
    pub requested_by: &'a PolicyApprovalPerson,
    pub action: &'a str,
    pub base_etag: &'a str,
    pub candidate: &'a Policy,
}

/// A request's metadata. Times are Unix seconds on the store's clock;
/// `expired` was judged on that clock when the row was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyApprovalSummary {
    pub approval_id: String,
    pub state: PolicyApprovalState,
    pub requested_by: PolicyApprovalPerson,
    pub action: String,
    pub base_etag: String,
    pub candidate_etag: String,
    pub decided_by: Option<PolicyApprovalPerson>,
    pub decided_at: Option<i64>,
    pub published_at: Option<i64>,
    pub created_at: i64,
    pub expires_at: i64,
    pub expired: bool,
}

#[derive(Clone, Debug)]
pub struct PolicyApprovalRecord {
    pub summary: PolicyApprovalSummary,
    pub candidate: Policy,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyApprovalRequested {
    Created(PolicyApprovalSummary),
    /// The person already has this change open. Nothing was inserted.
    Existing(PolicyApprovalSummary),
    PersonQuotaExceeded,
    DeploymentQuotaExceeded,
}

#[async_trait]
pub trait PolicyApprovalStore: Send + Sync {
    fn limits(&self) -> PolicyApprovalLimits;

    async fn request(
        &self,
        approval: NewPolicyApproval<'_>,
    ) -> Result<PolicyApprovalRequested, RepositoryError>;

    /// The request, lapsed or not, with its candidate.
    async fn get(&self, approval_id: &str)
        -> Result<Option<PolicyApprovalRecord>, RepositoryError>;

    /// The requests that have not lapsed, newest first.
    async fn list(&self) -> Result<Vec<PolicyApprovalSummary>, RepositoryError>;

    /// Record `decision` if the request is open, has not lapsed, and
    /// `person` may make it. `None` means nothing was written.
    async fn decide(
        &self,
        approval_id: &str,
        person: &PolicyApprovalPerson,
        decision: PolicyApprovalDecision,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError>;

    /// Take one approved, unexpired request for exactly this replacement and
    /// mark it published: the one `approval_id` names, or else the oldest.
    /// `None` means there is none.
    async fn claim(
        &self,
        base_etag: &str,
        candidate_etag: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError>;

    /// Put a claimed request back to approved, for a commit that wrote
    /// nothing.
    async fn release(&self, approval_id: &str) -> Result<(), RepositoryError>;
}

/// Whether `value` has the shape of an approval identifier. Anything else
/// names no request, so it never reaches a store.
pub fn is_policy_approval_id(value: &str) -> bool {
    value
        .strip_prefix(POLICY_APPROVAL_ID_PREFIX)
        .is_some_and(|hex| {
            hex.len() == POLICY_APPROVAL_ID_HEX_LEN
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// Refuse a request the tables' checks would refuse, before any write.
pub(crate) fn validate_new_approval(
    approval: &NewPolicyApproval<'_>,
    operation: &'static str,
) -> Result<StoredCandidate, RepositoryError> {
    let person = approval.requested_by;
    if person.issuer.is_empty() || person.subject.is_empty() {
        return Err(RepositoryError::invalid_parameter(
            operation,
            "requested_by",
        ));
    }
    if approval.action.is_empty() || approval.action.len() > MAX_POLICY_APPROVAL_ACTION_BYTES {
        return Err(RepositoryError::invalid_parameter(operation, "action"));
    }
    stored_candidate(approval.candidate, operation)
}

const CREATE_POLICY_APPROVALS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS policy_approvals (
    approval_id TEXT PRIMARY KEY NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('pending', 'approved', 'rejected', 'withdrawn', 'published')
    ),
    requested_by_issuer TEXT NOT NULL CHECK (requested_by_issuer <> ''),
    requested_by_subject TEXT NOT NULL CHECK (requested_by_subject <> ''),
    action TEXT NOT NULL,
    base_etag TEXT NOT NULL,
    candidate_etag TEXT NOT NULL,
    decided_by_issuer TEXT,
    decided_by_subject TEXT,
    decided_at INTEGER,
    published_at INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    candidate_json TEXT NOT NULL,
    CHECK (
        (state = 'pending') = (decided_by_subject IS NULL)
        AND (decided_by_issuer IS NULL) = (decided_by_subject IS NULL)
        AND (decided_at IS NULL) = (decided_by_subject IS NULL)
    ),
    CHECK ((state = 'published') = (published_at IS NOT NULL)),
    CHECK (
        state NOT IN ('approved', 'published')
        OR decided_by_issuer <> requested_by_issuer
        OR decided_by_subject <> requested_by_subject
    )
);

CREATE INDEX IF NOT EXISTS idx_policy_approvals_expires_at
ON policy_approvals(expires_at);
"#;

const SUMMARY_COLUMNS: &str = "approval_id, state, requested_by_issuer, requested_by_subject, \
     action, base_etag, candidate_etag, decided_by_issuer, decided_by_subject, decided_at, \
     published_at, created_at, expires_at";

/// The standalone store: a `policy_approvals` table in the policy history
/// database, beside `policy_versions` and `policy_drafts`.
#[derive(Clone)]
pub struct SqlitePolicyApprovalStore {
    path: PathBuf,
    connection: Arc<Mutex<Connection>>,
    limits: PolicyApprovalLimits,
}

/// Why the standalone store could not open. Startup reports it, so unlike a
/// [`RepositoryError`] it names the path.
#[derive(Debug)]
pub struct PolicyApprovalStoreOpenError {
    path: PathBuf,
    source: rusqlite::Error,
}

impl fmt::Display for PolicyApprovalStoreOpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "failed to open the policy approval store at {}: {}",
            self.path.display(),
            self.source
        )
    }
}

impl std::error::Error for PolicyApprovalStoreOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl SqlitePolicyApprovalStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PolicyApprovalStoreOpenError> {
        let path = path.as_ref().to_path_buf();
        let connection = Connection::open(&path)
            .and_then(|connection| {
                connection.execute_batch(CREATE_POLICY_APPROVALS_SCHEMA_SQL)?;
                Ok(connection)
            })
            .map_err(|source| {
                tracing::error!(operation = OPERATION_OPEN, error = %source, "policy approval store failed to open");
                PolicyApprovalStoreOpenError {
                    path: path.clone(),
                    source,
                }
            })?;
        Ok(Self {
            path,
            connection: Arc::new(Mutex::new(connection)),
            limits: PolicyApprovalLimits::default(),
        })
    }

    /// The same store under other bounds, so the quota and expiry contracts
    /// are testable.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: PolicyApprovalLimits) -> Self {
        self.limits = limits;
        self
    }

    fn connection_guard(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "policy_approvals",
                    "lock" => "connection"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "SQLite policy approval connection lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }

    fn request_blocking(
        &self,
        approval_id: &str,
        person: &PolicyApprovalPerson,
        action: &str,
        base_etag: &str,
        stored: &StoredCandidate,
    ) -> Result<PolicyApprovalRequested, RepositoryError> {
        let fail = |error: rusqlite::Error| sqlite_failure(OPERATION_REQUEST, &error);
        let now = now_unix();
        let mut connection = self.connection_guard();
        // IMMEDIATE takes the write lock before anything is read, so the
        // duplicate check, the prune, the counts and the insert are one unit.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(fail)?;
        transaction
            .execute(
                "DELETE FROM policy_approvals
                 WHERE expires_at <= ?1 OR approval_id IN (
                     SELECT approval_id FROM policy_approvals
                     WHERE state NOT IN ('pending', 'approved')
                     ORDER BY created_at DESC, approval_id
                     LIMIT -1 OFFSET ?2
                 )",
                params![now, POLICY_APPROVAL_CLOSED_KEPT],
            )
            .map_err(fail)?;
        let existing = transaction
            .query_row(
                &format!(
                    "SELECT {SUMMARY_COLUMNS} FROM policy_approvals
                     WHERE state IN ('pending', 'approved')
                       AND requested_by_issuer = ?1 AND requested_by_subject = ?2
                       AND base_etag = ?3 AND candidate_etag = ?4
                     ORDER BY created_at, approval_id LIMIT 1"
                ),
                params![person.issuer, person.subject, base_etag, stored.etag],
                StoredSummary::from_row,
            )
            .optional()
            .map_err(fail)?;
        if let Some(existing) = existing {
            let existing = existing.into_summary(now, OPERATION_REQUEST)?;
            transaction.commit().map_err(fail)?;
            return Ok(PolicyApprovalRequested::Existing(existing));
        }
        let (own, total): (i64, i64) = transaction
            .query_row(
                "SELECT
                     COALESCE(SUM(CASE WHEN requested_by_issuer = ?1 AND requested_by_subject = ?2
                                       THEN 1 ELSE 0 END), 0),
                     COUNT(*)
                 FROM policy_approvals
                 WHERE state IN ('pending', 'approved')",
                params![person.issuer, person.subject],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(fail)?;
        let refused = if count_reaches(own, self.limits.max_per_person) {
            Some(PolicyApprovalRequested::PersonQuotaExceeded)
        } else if count_reaches(total, self.limits.max_total) {
            Some(PolicyApprovalRequested::DeploymentQuotaExceeded)
        } else {
            None
        };
        if let Some(refused) = refused {
            // The prune is kept: cleanup progress never depends on a slot.
            transaction.commit().map_err(fail)?;
            return Ok(refused);
        }
        let created = transaction
            .query_row(
                &format!(
                    "INSERT INTO policy_approvals (
                         approval_id, state, requested_by_issuer, requested_by_subject, action,
                         base_etag, candidate_etag, created_at, expires_at, candidate_json
                     ) VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     RETURNING {SUMMARY_COLUMNS}"
                ),
                params![
                    approval_id,
                    person.issuer,
                    person.subject,
                    action,
                    base_etag,
                    stored.etag,
                    now,
                    now.saturating_add(self.limits.ttl_secs),
                    stored.json
                ],
                StoredSummary::from_row,
            )
            .map_err(fail)?
            .into_summary(now, OPERATION_REQUEST)?;
        transaction.commit().map_err(fail)?;
        Ok(PolicyApprovalRequested::Created(created))
    }

    fn get_blocking(
        &self,
        approval_id: &str,
    ) -> Result<Option<PolicyApprovalRecord>, RepositoryError> {
        let row = self
            .connection_guard()
            .query_row(
                &format!(
                    "SELECT {SUMMARY_COLUMNS}, candidate_json FROM policy_approvals
                     WHERE approval_id = ?1"
                ),
                params![approval_id],
                |row| Ok((StoredSummary::from_row(row)?, row.get::<_, String>(13)?)),
            )
            .optional()
            .map_err(|error| sqlite_failure(OPERATION_GET, &error))?;
        row.map(|(summary, json)| {
            let summary = summary.into_summary(now_unix(), OPERATION_GET)?;
            let candidate = candidate_from_stored(&json, &summary.candidate_etag, OPERATION_GET)?;
            Ok(PolicyApprovalRecord { summary, candidate })
        })
        .transpose()
    }

    fn list_blocking(&self) -> Result<Vec<PolicyApprovalSummary>, RepositoryError> {
        let fail = |error: rusqlite::Error| sqlite_failure(OPERATION_LIST, &error);
        let now = now_unix();
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {SUMMARY_COLUMNS} FROM policy_approvals WHERE expires_at > ?1
                 ORDER BY created_at DESC, approval_id"
            ))
            .map_err(fail)?;
        let rows = statement
            .query_map(params![now], StoredSummary::from_row)
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        rows.into_iter()
            .map(|row| row.into_summary(now, OPERATION_LIST))
            .collect()
    }

    fn decide_blocking(
        &self,
        approval_id: &str,
        person: &PolicyApprovalPerson,
        decision: PolicyApprovalDecision,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let now = now_unix();
        self.connection_guard()
            .query_row(
                &format!(
                    "UPDATE policy_approvals
                     SET state = ?2, decided_by_issuer = ?3, decided_by_subject = ?4,
                         decided_at = ?5
                     WHERE approval_id = ?1 AND expires_at > ?5 AND {}
                     RETURNING {SUMMARY_COLUMNS}",
                    decision_guard(decision, "?3", "?4")
                ),
                params![
                    approval_id,
                    decision.state().as_str(),
                    person.issuer,
                    person.subject,
                    now
                ],
                StoredSummary::from_row,
            )
            .optional()
            .map_err(|error| sqlite_failure(OPERATION_DECIDE, &error))?
            .map(|row| row.into_summary(now, OPERATION_DECIDE))
            .transpose()
    }

    fn claim_blocking(
        &self,
        base_etag: &str,
        candidate_etag: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let now = now_unix();
        self.connection_guard()
            .query_row(
                &format!(
                    "UPDATE policy_approvals SET state = 'published', published_at = ?1
                     WHERE state = 'approved' AND approval_id = (
                         SELECT approval_id FROM policy_approvals
                         WHERE state = 'approved' AND expires_at > ?1
                           AND base_etag = ?2 AND candidate_etag = ?3
                           AND (?4 IS NULL OR approval_id = ?4)
                         ORDER BY created_at, approval_id LIMIT 1
                     )
                     RETURNING {SUMMARY_COLUMNS}"
                ),
                params![now, base_etag, candidate_etag, approval_id],
                StoredSummary::from_row,
            )
            .optional()
            .map_err(|error| sqlite_failure(OPERATION_CLAIM, &error))?
            .map(|row| row.into_summary(now, OPERATION_CLAIM))
            .transpose()
    }

    fn release_blocking(&self, approval_id: &str) -> Result<(), RepositoryError> {
        self.connection_guard()
            .execute(
                "UPDATE policy_approvals SET state = 'approved', published_at = NULL
                 WHERE approval_id = ?1 AND state = 'published'",
                params![approval_id],
            )
            .map(|_| ())
            .map_err(|error| sqlite_failure(OPERATION_RELEASE, &error))
    }
}

/// The condition under which `decision` may be recorded by the person bound
/// to `issuer` and `subject`: the open states it applies to, and who the
/// person has to be. Shared by both adapters, so they cannot disagree.
pub(crate) fn decision_guard(
    decision: PolicyApprovalDecision,
    issuer: &str,
    subject: &str,
) -> String {
    let asked = format!("(requested_by_issuer = {issuer} AND requested_by_subject = {subject})");
    match decision {
        PolicyApprovalDecision::Approve => format!("state = 'pending' AND NOT {asked}"),
        PolicyApprovalDecision::Reject => {
            format!("state IN ('pending', 'approved') AND NOT {asked}")
        }
        PolicyApprovalDecision::Withdraw => {
            format!("state IN ('pending', 'approved') AND {asked}")
        }
    }
}

#[async_trait]
impl PolicyApprovalStore for SqlitePolicyApprovalStore {
    fn limits(&self) -> PolicyApprovalLimits {
        self.limits
    }

    async fn request(
        &self,
        approval: NewPolicyApproval<'_>,
    ) -> Result<PolicyApprovalRequested, RepositoryError> {
        let stored = validate_new_approval(&approval, OPERATION_REQUEST)?;
        let store = self.clone();
        let (id, person, action, base) = (
            approval.approval_id.to_owned(),
            approval.requested_by.clone(),
            approval.action.to_owned(),
            approval.base_etag.to_owned(),
        );
        run_blocking(move || store.request_blocking(&id, &person, &action, &base, &stored)).await
    }

    async fn get(
        &self,
        approval_id: &str,
    ) -> Result<Option<PolicyApprovalRecord>, RepositoryError> {
        let (store, id) = (self.clone(), approval_id.to_owned());
        run_blocking(move || store.get_blocking(&id)).await
    }

    async fn list(&self) -> Result<Vec<PolicyApprovalSummary>, RepositoryError> {
        let store = self.clone();
        run_blocking(move || store.list_blocking()).await
    }

    async fn decide(
        &self,
        approval_id: &str,
        person: &PolicyApprovalPerson,
        decision: PolicyApprovalDecision,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let (store, id, person) = (self.clone(), approval_id.to_owned(), person.clone());
        run_blocking(move || store.decide_blocking(&id, &person, decision)).await
    }

    async fn claim(
        &self,
        base_etag: &str,
        candidate_etag: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let (store, base, candidate, id) = (
            self.clone(),
            base_etag.to_owned(),
            candidate_etag.to_owned(),
            approval_id.map(str::to_owned),
        );
        run_blocking(move || store.claim_blocking(&base, &candidate, id.as_deref())).await
    }

    async fn release(&self, approval_id: &str) -> Result<(), RepositoryError> {
        let (store, id) = (self.clone(), approval_id.to_owned());
        run_blocking(move || store.release_blocking(&id)).await
    }
}

/// One row's columns before they are judged.
pub(crate) struct StoredSummary {
    pub(crate) approval_id: String,
    pub(crate) state: String,
    pub(crate) requested_by: PolicyApprovalPerson,
    pub(crate) action: String,
    pub(crate) base_etag: String,
    pub(crate) candidate_etag: String,
    pub(crate) decided_by_issuer: Option<String>,
    pub(crate) decided_by_subject: Option<String>,
    pub(crate) decided_at: Option<i64>,
    pub(crate) published_at: Option<i64>,
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
}

impl StoredSummary {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            approval_id: row.get(0)?,
            state: row.get(1)?,
            requested_by: PolicyApprovalPerson {
                issuer: row.get(2)?,
                subject: row.get(3)?,
            },
            action: row.get(4)?,
            base_etag: row.get(5)?,
            candidate_etag: row.get(6)?,
            decided_by_issuer: row.get(7)?,
            decided_by_subject: row.get(8)?,
            decided_at: row.get(9)?,
            published_at: row.get(10)?,
            created_at: row.get(11)?,
            expires_at: row.get(12)?,
        })
    }

    pub(crate) fn into_summary(
        self,
        now: i64,
        operation: &'static str,
    ) -> Result<PolicyApprovalSummary, RepositoryError> {
        let invalid = || RepositoryError::new(RepositoryErrorKind::InvalidData, operation);
        let state = PolicyApprovalState::from_stored(&self.state).ok_or_else(invalid)?;
        let decided_by = match (self.decided_by_issuer, self.decided_by_subject) {
            (Some(issuer), Some(subject)) => Some(PolicyApprovalPerson { issuer, subject }),
            (None, None) => None,
            _ => return Err(invalid()),
        };
        Ok(PolicyApprovalSummary {
            approval_id: self.approval_id,
            state,
            requested_by: self.requested_by,
            action: self.action,
            base_etag: self.base_etag,
            candidate_etag: self.candidate_etag,
            decided_by,
            decided_at: self.decided_at,
            published_at: self.published_at,
            created_at: self.created_at,
            expires_at: self.expires_at,
            expired: self.expires_at <= now,
        })
    }
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn sqlite_failure(operation: &'static str, error: &rusqlite::Error) -> RepositoryError {
    log_classified(operation, error, classify_rusqlite(operation, error))
}
