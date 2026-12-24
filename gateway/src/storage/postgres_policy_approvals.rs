//! PostgreSQL policy approval store.
//!
//! Implements [`PolicyApprovalStore`] against migration 39's
//! `greengateway.policy_approvals`, so every replica of a cluster sees the
//! same requests. The contract is the one the standalone SQLite store
//! satisfies (`storage::policy_approvals`); here every time is database time,
//! and a request is admitted under a transaction-scoped advisory lock.
//!
//! Nothing here touches the policy control plane: a request advances no
//! revision and writes no outbox row. Errors carry a stable operation label
//! only, never SQL text or values.

use std::sync::LazyLock;

use async_trait::async_trait;

use super::{
    log_classified,
    policy_approvals::{
        decision_guard, validate_new_approval, NewPolicyApproval, PolicyApprovalDecision,
        PolicyApprovalLimits, PolicyApprovalPerson, PolicyApprovalRecord, PolicyApprovalRequested,
        PolicyApprovalStore, PolicyApprovalSummary, StoredSummary, POLICY_APPROVAL_CLOSED_KEPT,
    },
    policy_drafts::{candidate_from_stored, count_reaches},
    postgres::{checkout, timed_operation, CheckoutClass},
    RepositoryError, RepositoryErrorKind,
};

const OPERATION_REQUEST: &str = "policy_approval_request";
const OPERATION_GET: &str = "policy_approval_get";
const OPERATION_LIST: &str = "policy_approval_list";
const OPERATION_DECIDE: &str = "policy_approval_decide";
const OPERATION_CLAIM: &str = "policy_approval_claim";
const OPERATION_RELEASE: &str = "policy_approval_release";

/// Serializes requests across every replica of one deployment, so two of them
/// cannot both take the last slot.
static POLICY_APPROVAL_REQUEST_LOCK_KEY: LazyLock<i64> =
    LazyLock::new(|| super::postgres_session::advisory_lock_key("greengateway.policy-approvals"));

/// The summary columns in the order [`summary_from_row`] reads them, ending
/// with the statement's own reading of the database clock.
const SUMMARY_COLUMNS: &str = "approval_id, state, requested_by_issuer, requested_by_subject, \
     action, base_etag, candidate_etag, decided_by_issuer, decided_by_subject, \
     floor(extract(epoch FROM decided_at))::bigint, \
     floor(extract(epoch FROM published_at))::bigint, \
     floor(extract(epoch FROM created_at))::bigint, \
     floor(extract(epoch FROM expires_at))::bigint, \
     floor(extract(epoch FROM clock_timestamp()))::bigint";

pub struct PostgresPolicyApprovalStore {
    pool: deadpool_postgres::Pool,
    limits: PolicyApprovalLimits,
}

impl PostgresPolicyApprovalStore {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self {
            pool,
            limits: PolicyApprovalLimits::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: PolicyApprovalLimits) -> Self {
        self.limits = limits;
        self
    }
}

#[async_trait]
impl PolicyApprovalStore for PostgresPolicyApprovalStore {
    fn limits(&self) -> PolicyApprovalLimits {
        self.limits
    }

    async fn request(
        &self,
        approval: NewPolicyApproval<'_>,
    ) -> Result<PolicyApprovalRequested, RepositoryError> {
        let stored = validate_new_approval(&approval, OPERATION_REQUEST)?;
        let person = approval.requested_by;
        let fail = |error| classify_query(error, OPERATION_REQUEST);
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_REQUEST, async {
            client.batch_execute("BEGIN").await.map_err(fail)?;
            let outcome: Result<PolicyApprovalRequested, RepositoryError> = async {
                client
                    .execute(
                        "SELECT pg_advisory_xact_lock($1)",
                        &[&*POLICY_APPROVAL_REQUEST_LOCK_KEY],
                    )
                    .await
                    .map_err(fail)?;
                client
                    .execute(
                        r#"
                        DELETE FROM greengateway.policy_approvals
                        WHERE expires_at <= clock_timestamp() OR approval_id IN (
                            SELECT approval_id FROM greengateway.policy_approvals
                            WHERE state NOT IN ('pending', 'approved')
                            ORDER BY created_at DESC, approval_id
                            OFFSET $1
                        )
                        "#,
                        &[&POLICY_APPROVAL_CLOSED_KEPT],
                    )
                    .await
                    .map_err(fail)?;
                let existing = client
                    .query_opt(
                        &format!(
                            r#"
                            SELECT {SUMMARY_COLUMNS} FROM greengateway.policy_approvals
                            WHERE state IN ('pending', 'approved')
                              AND requested_by_issuer = $1 AND requested_by_subject = $2
                              AND base_etag = $3 AND candidate_etag = $4
                            ORDER BY created_at, approval_id LIMIT 1
                            "#
                        ),
                        &[
                            &person.issuer,
                            &person.subject,
                            &approval.base_etag,
                            &stored.etag,
                        ],
                    )
                    .await
                    .map_err(fail)?;
                if let Some(row) = existing {
                    return Ok(PolicyApprovalRequested::Existing(summary_from_row(
                        &row,
                        OPERATION_REQUEST,
                    )?));
                }
                let counts = client
                    .query_one(
                        r#"
                        SELECT
                            count(*) FILTER (
                                WHERE requested_by_issuer = $1 AND requested_by_subject = $2
                            ),
                            count(*)
                        FROM greengateway.policy_approvals
                        WHERE state IN ('pending', 'approved')
                        "#,
                        &[&person.issuer, &person.subject],
                    )
                    .await
                    .map_err(fail)?;
                let own: i64 = column(&counts, 0, OPERATION_REQUEST)?;
                let total: i64 = column(&counts, 1, OPERATION_REQUEST)?;
                if count_reaches(own, self.limits.max_per_person) {
                    return Ok(PolicyApprovalRequested::PersonQuotaExceeded);
                }
                if count_reaches(total, self.limits.max_total) {
                    return Ok(PolicyApprovalRequested::DeploymentQuotaExceeded);
                }
                // TTLs are whole seconds far inside f64's exact integer range.
                let ttl_secs = self.limits.ttl_secs as f64;
                let row = client
                    .query_one(
                        &format!(
                            r#"
                            INSERT INTO greengateway.policy_approvals (
                                approval_id, state, requested_by_issuer, requested_by_subject,
                                action, base_etag, candidate_etag, created_at, expires_at,
                                candidate_json
                            )
                            SELECT $1::text, 'pending', $2::text, $3::text, $4::text, $5::text,
                                   $6::text, c.now, c.now + make_interval(secs => $7::float8),
                                   $8::text
                            FROM (SELECT clock_timestamp() AS now) c
                            RETURNING {SUMMARY_COLUMNS}
                            "#
                        ),
                        &[
                            &approval.approval_id,
                            &person.issuer,
                            &person.subject,
                            &approval.action,
                            &approval.base_etag,
                            &stored.etag,
                            &ttl_secs,
                            &stored.json,
                        ],
                    )
                    .await
                    .map_err(fail)?;
                Ok(PolicyApprovalRequested::Created(summary_from_row(
                    &row,
                    OPERATION_REQUEST,
                )?))
            }
            .await;
            match outcome {
                Ok(requested) => {
                    // A refused request still commits: the prune is cleanup
                    // progress and never depends on winning a slot.
                    client.batch_execute("COMMIT").await.map_err(fail)?;
                    Ok(requested)
                }
                Err(error) => {
                    let _ = client.batch_execute("ROLLBACK").await;
                    Err(error)
                }
            }
        })
        .await
    }

    async fn get(
        &self,
        approval_id: &str,
    ) -> Result<Option<PolicyApprovalRecord>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_GET, async {
            let row = client
                .query_opt(
                    &format!(
                        "SELECT {SUMMARY_COLUMNS}, candidate_json \
                         FROM greengateway.policy_approvals WHERE approval_id = $1"
                    ),
                    &[&approval_id],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_GET))?;
            row.map(|row| {
                let summary = summary_from_row(&row, OPERATION_GET)?;
                let json: String = column(&row, 14, OPERATION_GET)?;
                let candidate =
                    candidate_from_stored(&json, &summary.candidate_etag, OPERATION_GET)?;
                Ok(PolicyApprovalRecord { summary, candidate })
            })
            .transpose()
        })
        .await
    }

    async fn list(&self) -> Result<Vec<PolicyApprovalSummary>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_LIST, async {
            client
                .query(
                    &format!(
                        "SELECT {SUMMARY_COLUMNS} FROM greengateway.policy_approvals \
                         WHERE expires_at > clock_timestamp() \
                         ORDER BY created_at DESC, approval_id"
                    ),
                    &[],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_LIST))?
                .iter()
                .map(|row| summary_from_row(row, OPERATION_LIST))
                .collect()
        })
        .await
    }

    async fn decide(
        &self,
        approval_id: &str,
        person: &PolicyApprovalPerson,
        decision: PolicyApprovalDecision,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_DECIDE, async {
            client
                .query_opt(
                    &format!(
                        r#"
                        UPDATE greengateway.policy_approvals
                        SET state = $2, decided_by_issuer = $3, decided_by_subject = $4,
                            decided_at = clock_timestamp()
                        WHERE approval_id = $1 AND expires_at > clock_timestamp() AND {}
                        RETURNING {SUMMARY_COLUMNS}
                        "#,
                        decision_guard(decision, "$3", "$4")
                    ),
                    &[
                        &approval_id,
                        &decision.state().as_str(),
                        &person.issuer,
                        &person.subject,
                    ],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_DECIDE))?
                .map(|row| summary_from_row(&row, OPERATION_DECIDE))
                .transpose()
        })
        .await
    }

    async fn claim(
        &self,
        base_etag: &str,
        candidate_etag: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<PolicyApprovalSummary>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_CLAIM, async {
            // The row lock makes a second claimant re-read the state, so two
            // replicas never both take one approval.
            client
                .query_opt(
                    &format!(
                        r#"
                        UPDATE greengateway.policy_approvals
                        SET state = 'published', published_at = clock_timestamp()
                        WHERE state = 'approved' AND approval_id = (
                            SELECT approval_id FROM greengateway.policy_approvals
                            WHERE state = 'approved' AND expires_at > clock_timestamp()
                              AND base_etag = $1 AND candidate_etag = $2
                              AND ($3::text IS NULL OR approval_id = $3)
                            ORDER BY created_at, approval_id LIMIT 1
                            FOR UPDATE
                        )
                        RETURNING {SUMMARY_COLUMNS}
                        "#
                    ),
                    &[&base_etag, &candidate_etag, &approval_id],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_CLAIM))?
                .map(|row| summary_from_row(&row, OPERATION_CLAIM))
                .transpose()
        })
        .await
    }

    async fn release(&self, approval_id: &str) -> Result<(), RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_RELEASE, async {
            client
                .execute(
                    "UPDATE greengateway.policy_approvals \
                     SET state = 'approved', published_at = NULL \
                     WHERE approval_id = $1 AND state = 'published'",
                    &[&approval_id],
                )
                .await
                .map(|_| ())
                .map_err(|error| classify_query(error, OPERATION_RELEASE))
        })
        .await
    }
}

fn summary_from_row(
    row: &tokio_postgres::Row,
    operation: &'static str,
) -> Result<PolicyApprovalSummary, RepositoryError> {
    let stored = StoredSummary {
        approval_id: column(row, 0, operation)?,
        state: column(row, 1, operation)?,
        requested_by: PolicyApprovalPerson {
            issuer: column(row, 2, operation)?,
            subject: column(row, 3, operation)?,
        },
        action: column(row, 4, operation)?,
        base_etag: column(row, 5, operation)?,
        candidate_etag: column(row, 6, operation)?,
        decided_by_issuer: column(row, 7, operation)?,
        decided_by_subject: column(row, 8, operation)?,
        decided_at: column(row, 9, operation)?,
        published_at: column(row, 10, operation)?,
        created_at: column(row, 11, operation)?,
        expires_at: column(row, 12, operation)?,
    };
    stored.into_summary(column(row, 13, operation)?, operation)
}

fn column<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a tokio_postgres::Row,
    index: usize,
    operation: &'static str,
) -> Result<T, RepositoryError> {
    row.try_get(index)
        .map_err(|_| RepositoryError::new(RepositoryErrorKind::InvalidData, operation))
}

fn classify_query(error: tokio_postgres::Error, operation: &'static str) -> RepositoryError {
    let kind = super::postgres::classify_postgres_error(&error);
    log_classified(operation, &error, RepositoryError::new(kind, operation))
}
