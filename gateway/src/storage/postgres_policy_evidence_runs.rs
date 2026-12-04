//! PostgreSQL policy evidence run store (issue #243, item 20).
//!
//! Implements [`PolicyEvidenceRunStore`] against migration 38's
//! `greengateway.policy_evidence_runs`, so every replica of a cluster serves
//! the same stored runs. The contract is the one the standalone SQLite store
//! satisfies (`storage::policy_evidence_runs`); what differs is where the
//! clock and the serialization come from:
//!
//! - Every time is database time, read from `clock_timestamp()`
//!   (`docs/architecture/ha-state-model.md`, section 2 rule 5). A replica's
//!   wall clock never decides whether a run expired.
//! - An insert takes a transaction-scoped advisory lock, prunes a bounded
//!   batch of expired rows, checks the idempotency key, counts, evicts if
//!   asked to, and inserts, so two replicas cannot both admit the run that
//!   fills the last slot.
//!
//! Nothing here touches the policy control plane: runs are not security
//! state, advance no revision and write no outbox row. Errors carry a stable
//! operation label only, never SQL text, values or DSN-derived material.

use std::sync::LazyLock;

use async_trait::async_trait;

use super::{
    log_classified,
    policy_drafts::count_reaches,
    policy_evidence_runs::{
        candidate_columns, check_package_digest, excess_over, is_idempotency_key,
        is_policy_evidence_run_id, package_digest, validate_new_run, EvictedEvidenceRun,
        EvidenceRunAtCap, EvidenceRunSections, NewPolicyEvidenceRun, PolicyEvidenceRunCounts,
        PolicyEvidenceRunInserted, PolicyEvidenceRunLimits, PolicyEvidenceRunOwner,
        PolicyEvidenceRunRecord, PolicyEvidenceRunStore, PolicyEvidenceRunSummary,
        OPERATION_COUNTS, OPERATION_DELETE, OPERATION_DELETE_EXPIRED, OPERATION_FIND,
        OPERATION_GET, OPERATION_INSERT, OPERATION_LIST, OPERATION_OLDEST,
        POLICY_EVIDENCE_RUN_PRUNE_BATCH,
    },
    postgres::{checkout, timed_operation, CheckoutClass},
    RepositoryError, RepositoryErrorKind,
};

/// Serializes evidence run inserts across every replica of one deployment
/// (one database is one deployment). Transaction-scoped, so a rollback or a
/// dropped connection releases it.
pub(super) static POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY: LazyLock<i64> = LazyLock::new(|| {
    super::postgres_session::advisory_lock_key("greengateway.policy-evidence-runs")
});

/// The summary columns in the order [`summary_from_row`] reads them, with
/// `expired` judged against `c.now`, the statement's single clock read. The
/// package itself is never selected here: `octet_length` of a bytea reads
/// its stored size without detoasting it.
pub(super) const SUMMARY_COLUMNS: &str = "r.run_id, r.idempotency_key, r.candidate_kind, \
     r.publication_version, r.draft_id, r.draft_revision, r.policy_etag, r.request_digest, \
     r.report_digest, r.complete, r.tests_included, r.simulation_included, \
     r.analysis_included, r.replay_included, r.package_schema_version, r.package_digest, \
     r.resource_snapshot_digest, r.resource_snapshot_complete, \
     octet_length(r.package)::bigint, \
     floor(extract(epoch FROM r.created_at))::bigint, \
     floor(extract(epoch FROM r.expires_at))::bigint, \
     r.expires_at <= c.now";

/// The cluster evidence run store. Cheap to construct: it borrows the
/// foundation's pool and holds no per-instance state.
pub struct PostgresPolicyEvidenceRunStore {
    pool: deadpool_postgres::Pool,
    limits: PolicyEvidenceRunLimits,
}

impl PostgresPolicyEvidenceRunStore {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self {
            pool,
            limits: PolicyEvidenceRunLimits::default(),
        }
    }

    /// The same store under smaller bounds, for the cap contract tests.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: PolicyEvidenceRunLimits) -> Self {
        self.limits = limits;
        self
    }

    fn ttl_secs(&self) -> f64 {
        // TTLs are whole seconds far inside f64's exact integer range.
        self.limits.ttl_secs as f64
    }

    /// The prune, key check, caps, evictions and insert, run inside the
    /// caller's transaction after the advisory lock was granted.
    async fn insert_locked(
        &self,
        client: &deadpool_postgres::Object,
        run: &NewPolicyEvidenceRun<'_>,
        at_cap: EvidenceRunAtCap,
        digest: &str,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError> {
        let query = |error| classify_query(error, OPERATION_INSERT);
        // Every clock below is read after the lock was granted, so a wait
        // behind another inserter cannot shorten the TTL or let a count see
        // rows as unexpired that have since lapsed.
        client
            .execute(
                r#"
                DELETE FROM greengateway.policy_evidence_runs
                WHERE run_id IN (
                    SELECT run_id FROM greengateway.policy_evidence_runs
                    WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at, run_id
                    LIMIT $1
                )
                "#,
                &[&POLICY_EVIDENCE_RUN_PRUNE_BATCH],
            )
            .await
            .map_err(query)?;
        if let Some(key) = run.idempotency_key {
            if let Some(existing) = read_by_key(client, run.owner, key, OPERATION_INSERT).await? {
                return Ok(PolicyEvidenceRunInserted::KeyExists { existing });
            }
        }
        let mut evicted = Vec::new();
        let (owned, _) = read_counts(client, run.owner, OPERATION_INSERT).await?;
        if count_reaches(owned, self.limits.max_per_owner) {
            if at_cap == EvidenceRunAtCap::Refuse {
                return Ok(PolicyEvidenceRunInserted::OwnerCapReached);
            }
            let excess = excess_over(owned, self.limits.max_per_owner);
            evicted.extend(evict_oldest(client, Some(run.owner), excess).await?);
        }
        let (_, total) = read_counts(client, run.owner, OPERATION_INSERT).await?;
        if count_reaches(total, self.limits.max_total) {
            if at_cap == EvidenceRunAtCap::Refuse {
                return Ok(PolicyEvidenceRunInserted::DeploymentCapReached);
            }
            let excess = excess_over(total, self.limits.max_total);
            evicted.extend(evict_oldest(client, None, excess).await?);
        }
        let (kind, publication_version, draft_id, draft_revision) =
            candidate_columns(&run.candidate);
        let row = client
            .query_one(
                &format!(
                    r#"
                    WITH c AS (SELECT clock_timestamp() AS now),
                    r AS (
                        INSERT INTO greengateway.policy_evidence_runs (
                            run_id, owner_issuer, owner_subject, idempotency_key,
                            candidate_kind, publication_version, draft_id, draft_revision,
                            policy_etag, request_digest, report_digest, complete,
                            tests_included, simulation_included, analysis_included,
                            replay_included, package_schema_version, package_digest,
                            created_at, expires_at, resource_snapshot_digest,
                            resource_snapshot_complete, package
                        )
                        SELECT $1::text, $2::text, $3::text, $4::text, $5::text,
                               $6::bigint, $7::text, $8::bigint, $9::text, $10::text,
                               $11::text, $12::boolean, $13::boolean, $14::boolean,
                               $15::boolean, $16::boolean, $17::text, $18::text,
                               c.now, c.now + make_interval(secs => $19::float8),
                               $21::text, $22::boolean, $20::bytea
                        FROM c
                        RETURNING *
                    )
                    SELECT {SUMMARY_COLUMNS} FROM r, c
                    "#
                ),
                &[
                    &run.run_id,
                    &run.owner.issuer,
                    &run.owner.subject,
                    &run.idempotency_key,
                    &kind,
                    &publication_version,
                    &draft_id,
                    &draft_revision,
                    &run.policy_etag,
                    &run.request_digest,
                    &run.report_digest,
                    &run.complete,
                    &run.sections.tests,
                    &run.sections.simulation,
                    &run.sections.analysis,
                    &run.sections.replay,
                    &run.package_schema_version,
                    &digest,
                    &self.ttl_secs(),
                    &run.package,
                    &run.resource_snapshot_digest,
                    &run.resource_snapshot_complete,
                ],
            )
            .await
            .map_err(query)?;
        Ok(PolicyEvidenceRunInserted::Inserted {
            summary: summary_from_row(&row, OPERATION_INSERT)?,
            evicted,
        })
    }
}

#[async_trait]
impl PolicyEvidenceRunStore for PostgresPolicyEvidenceRunStore {
    fn limits(&self) -> PolicyEvidenceRunLimits {
        self.limits
    }

    async fn insert(
        &self,
        run: NewPolicyEvidenceRun<'_>,
        at_cap: EvidenceRunAtCap,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError> {
        validate_new_run(&run, OPERATION_INSERT)?;
        let digest = package_digest(run.package);
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_INSERT, async {
            client
                .batch_execute("BEGIN")
                .await
                .map_err(|error| classify_query(error, OPERATION_INSERT))?;
            let outcome: Result<PolicyEvidenceRunInserted, RepositoryError> = async {
                client
                    .execute(
                        "SELECT pg_advisory_xact_lock($1)",
                        &[&*POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY],
                    )
                    .await
                    .map_err(|error| classify_query(error, OPERATION_INSERT))?;
                self.insert_locked(&client, &run, at_cap, &digest).await
            }
            .await;
            match outcome {
                Ok(inserted) => {
                    // A refusal still commits: the prune is cleanup progress
                    // and never depends on winning a slot.
                    client
                        .batch_execute("COMMIT")
                        .await
                        .map_err(|error| classify_query(error, OPERATION_INSERT))?;
                    Ok(inserted)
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
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<Option<PolicyEvidenceRunRecord>, RepositoryError> {
        if !is_policy_evidence_run_id(run_id) {
            return Ok(None);
        }
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_GET, async {
            let row = client
                .query_opt(
                    &format!(
                        r#"
                        SELECT {SUMMARY_COLUMNS}, r.package
                        FROM greengateway.policy_evidence_runs r,
                             (SELECT clock_timestamp() AS now) c
                        WHERE r.run_id = $1 AND r.owner_issuer = $2 AND r.owner_subject = $3
                        "#
                    ),
                    &[&run_id, &owner.issuer, &owner.subject],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_GET))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let summary = summary_from_row(&row, OPERATION_GET)?;
            let package: Vec<u8> = row.try_get(22).map_err(|_| invalid_data(OPERATION_GET))?;
            check_package_digest(&package, &summary.package_digest, OPERATION_GET)?;
            Ok(Some(PolicyEvidenceRunRecord { summary, package }))
        })
        .await
    }

    async fn find_by_idempotency_key(
        &self,
        owner: &PolicyEvidenceRunOwner,
        key: &str,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        if !is_idempotency_key(key) {
            return Ok(None);
        }
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_FIND, async {
            read_by_key(&client, owner, key, OPERATION_FIND).await
        })
        .await
    }

    async fn list(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Vec<PolicyEvidenceRunSummary>, RepositoryError> {
        let limit = i64::try_from(self.limits.max_total).unwrap_or(i64::MAX);
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_LIST, async {
            let rows = client
                .query(
                    &format!(
                        r#"
                        SELECT {SUMMARY_COLUMNS}
                        FROM greengateway.policy_evidence_runs r,
                             (SELECT clock_timestamp() AS now) c
                        WHERE r.owner_issuer = $1 AND r.owner_subject = $2
                          AND r.expires_at > c.now
                        ORDER BY r.created_at DESC, r.run_id DESC
                        LIMIT $3
                        "#
                    ),
                    &[&owner.issuer, &owner.subject, &limit],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_LIST))?;
            rows.iter()
                .map(|row| summary_from_row(row, OPERATION_LIST))
                .collect()
        })
        .await
    }

    async fn counts(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<PolicyEvidenceRunCounts, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_COUNTS, async {
            let (owned, total) = read_counts(&client, owner, OPERATION_COUNTS).await?;
            Ok(PolicyEvidenceRunCounts {
                owner: u64::try_from(owned).unwrap_or(0),
                deployment: u64::try_from(total).unwrap_or(0),
            })
        })
        .await
    }

    async fn oldest(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_OLDEST, async {
            let row = client
                .query_opt(
                    &format!(
                        r#"
                        SELECT {SUMMARY_COLUMNS}
                        FROM greengateway.policy_evidence_runs r,
                             (SELECT clock_timestamp() AS now) c
                        WHERE r.owner_issuer = $1 AND r.owner_subject = $2
                          AND r.expires_at > c.now
                        ORDER BY r.created_at, r.run_id
                        LIMIT 1
                        "#
                    ),
                    &[&owner.issuer, &owner.subject],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_OLDEST))?;
            row.map(|row| summary_from_row(&row, OPERATION_OLDEST))
                .transpose()
        })
        .await
    }

    async fn delete(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<bool, RepositoryError> {
        if !is_policy_evidence_run_id(run_id) {
            return Ok(false);
        }
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_DELETE, async {
            let deleted = client
                .execute(
                    r#"
                    DELETE FROM greengateway.policy_evidence_runs
                    WHERE run_id = $1 AND owner_issuer = $2 AND owner_subject = $3
                    "#,
                    &[&run_id, &owner.issuer, &owner.subject],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_DELETE))?;
            Ok(deleted == 1)
        })
        .await
    }

    async fn delete_expired(&self, limit: u32) -> Result<u64, RepositoryError> {
        let limit = i64::from(limit);
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        timed_operation(OPERATION_DELETE_EXPIRED, async {
            client
                .execute(
                    r#"
                    DELETE FROM greengateway.policy_evidence_runs
                    WHERE run_id IN (
                        SELECT run_id FROM greengateway.policy_evidence_runs
                        WHERE expires_at <= clock_timestamp()
                        ORDER BY expires_at, run_id
                        LIMIT $1
                    )
                    "#,
                    &[&limit],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_DELETE_EXPIRED))
        })
        .await
    }
}

/// Unexpired runs for one owner and for the deployment.
async fn read_counts(
    client: &deadpool_postgres::Object,
    owner: &PolicyEvidenceRunOwner,
    operation: &'static str,
) -> Result<(i64, i64), RepositoryError> {
    let row = client
        .query_one(
            r#"
            SELECT
                count(*) FILTER (WHERE owner_issuer = $1 AND owner_subject = $2),
                count(*)
            FROM greengateway.policy_evidence_runs
            WHERE expires_at > clock_timestamp()
            "#,
            &[&owner.issuer, &owner.subject],
        )
        .await
        .map_err(|error| classify_query(error, operation))?;
    let owned: i64 = row.try_get(0).map_err(|_| invalid_data(operation))?;
    let total: i64 = row.try_get(1).map_err(|_| invalid_data(operation))?;
    Ok((owned, total))
}

async fn read_by_key(
    client: &deadpool_postgres::Object,
    owner: &PolicyEvidenceRunOwner,
    key: &str,
    operation: &'static str,
) -> Result<Option<PolicyEvidenceRunSummary>, RepositoryError> {
    let row = client
        .query_opt(
            &format!(
                r#"
                SELECT {SUMMARY_COLUMNS}
                FROM greengateway.policy_evidence_runs r,
                     (SELECT clock_timestamp() AS now) c
                WHERE r.owner_issuer = $1 AND r.owner_subject = $2
                  AND r.idempotency_key = $3 AND r.expires_at > c.now
                ORDER BY r.created_at, r.run_id
                LIMIT 1
                "#
            ),
            &[&owner.issuer, &owner.subject, &key],
        )
        .await
        .map_err(|error| classify_query(error, operation))?;
    row.map(|row| summary_from_row(&row, operation)).transpose()
}

/// Delete the `count` oldest unexpired runs, the owner's when `owner` is
/// given and the deployment's otherwise, and report them in deletion order.
async fn evict_oldest(
    client: &deadpool_postgres::Object,
    owner: Option<&PolicyEvidenceRunOwner>,
    count: i64,
) -> Result<Vec<EvictedEvidenceRun>, RepositoryError> {
    let query = |error| classify_query(error, OPERATION_INSERT);
    let rows = match owner {
        Some(owner) => client
            .query(
                r#"
                SELECT run_id, owner_issuer, owner_subject, report_digest
                FROM greengateway.policy_evidence_runs
                WHERE owner_issuer = $1 AND owner_subject = $2
                  AND expires_at > clock_timestamp()
                ORDER BY created_at, run_id
                LIMIT $3
                "#,
                &[&owner.issuer, &owner.subject, &count],
            )
            .await
            .map_err(query)?,
        None => client
            .query(
                r#"
                SELECT run_id, owner_issuer, owner_subject, report_digest
                FROM greengateway.policy_evidence_runs
                WHERE expires_at > clock_timestamp()
                ORDER BY created_at, run_id
                LIMIT $1
                "#,
                &[&count],
            )
            .await
            .map_err(query)?,
    };
    let invalid = |_| invalid_data(OPERATION_INSERT);
    let mut evicted = Vec::with_capacity(rows.len());
    for row in &rows {
        let victim = EvictedEvidenceRun {
            run_id: row.try_get(0).map_err(invalid)?,
            owner: PolicyEvidenceRunOwner {
                issuer: row.try_get(1).map_err(invalid)?,
                subject: row.try_get(2).map_err(invalid)?,
            },
            report_digest: row.try_get(3).map_err(invalid)?,
        };
        client
            .execute(
                "DELETE FROM greengateway.policy_evidence_runs WHERE run_id = $1",
                &[&victim.run_id],
            )
            .await
            .map_err(query)?;
        evicted.push(victim);
    }
    Ok(evicted)
}

fn summary_from_row(
    row: &tokio_postgres::Row,
    operation: &'static str,
) -> Result<PolicyEvidenceRunSummary, RepositoryError> {
    let invalid = |_| invalid_data(operation);
    Ok(PolicyEvidenceRunSummary {
        run_id: row.try_get(0).map_err(invalid)?,
        idempotency_key: row.try_get(1).map_err(invalid)?,
        candidate_kind: row.try_get(2).map_err(invalid)?,
        publication_version: row.try_get(3).map_err(invalid)?,
        draft_id: row.try_get(4).map_err(invalid)?,
        draft_revision: row.try_get(5).map_err(invalid)?,
        policy_etag: row.try_get(6).map_err(invalid)?,
        request_digest: row.try_get(7).map_err(invalid)?,
        report_digest: row.try_get(8).map_err(invalid)?,
        complete: row.try_get(9).map_err(invalid)?,
        sections: EvidenceRunSections {
            tests: row.try_get(10).map_err(invalid)?,
            simulation: row.try_get(11).map_err(invalid)?,
            analysis: row.try_get(12).map_err(invalid)?,
            replay: row.try_get(13).map_err(invalid)?,
        },
        package_schema_version: row.try_get(14).map_err(invalid)?,
        package_digest: row.try_get(15).map_err(invalid)?,
        resource_snapshot_digest: row.try_get(16).map_err(invalid)?,
        resource_snapshot_complete: row.try_get(17).map_err(invalid)?,
        package_bytes: row.try_get(18).map_err(invalid)?,
        created_at: row.try_get(19).map_err(invalid)?,
        expires_at: row.try_get(20).map_err(invalid)?,
        expired: row.try_get(21).map_err(invalid)?,
    })
}

fn invalid_data(operation: &'static str) -> RepositoryError {
    RepositoryError::new(RepositoryErrorKind::InvalidData, operation)
}

fn classify_query(error: tokio_postgres::Error, operation: &'static str) -> RepositoryError {
    let kind = super::postgres::classify_postgres_error(&error);
    log_classified(operation, &error, RepositoryError::new(kind, operation))
}
