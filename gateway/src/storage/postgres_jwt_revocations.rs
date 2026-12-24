//! PostgreSQL JWT revocation store (issue #241, PR 9).
//!
//! The production `RevocationStore` for cluster mode. Standalone mode has
//! only the no-op store: a `jti` names a JWT, and nothing in the process
//! remembers one as withdrawn. Cluster mode records withdrawn JWTs in the
//! authority so every replica refuses them on the next request.
//!
//! What is stored, and what is not:
//!
//! - **The row is keyed by the normalized issuer and a digest of the
//!   `jti`, never the raw `jti`.** The digest is `SHA-256(deployment_id ||
//!   0x00 || issuer || 0x00 || jti)`: the deployment ID is the domain
//!   separator the HA state model requires ("every authoritative key
//!   derives from the deployment ID"), and the issuer is inside the digest
//!   as well as beside it so an equal `jti` from two issuers can never
//!   collide -- a `jti` is unique per issuer, not globally.
//! - **A `jti` is not consume-once.** This is a denylist: a row means "this
//!   JWT was withdrawn", and its absence means nothing. Bearer reuse stays
//!   valid; a separate explicit consume-once token type is out of scope
//!   (the issue says so in as many words).
//! - **Expiry is judged by the database clock**, and a row stays effective
//!   for the validator's `exp` leeway past its `expires_at` -- the token is
//!   accepted until then -- before it is a no-op on the read path and
//!   reclaimable by cleanup.
//!   `expires_at` is the JWT's own `exp` when the caller knows it: a
//!   revocation need not outlive the token it revokes. `NULL` means
//!   "until cleaned up by an operator".
//! - **A revoke is a committed control-plane mutation**: one transaction
//!   that reserves the shared security revision, inserts the row with it,
//!   and appends a `security_outbox` row (`resource_type =
//!   'jwt_revocation'`, `resource_id` = the digest). A repeat revoke of a
//!   `jti` whose row is still effective for at least as long spends
//!   nothing; one whose earlier finite row has lapsed, or that carries a
//!   later or unbounded expiry, replaces the row -- a lapsed row must never
//!   turn a break-glass revoke into a silent no-op.
//! - **Every revoke that changes the denylist leaves evidence that outlives
//!   the row.** Replacing a row overwrites its actor, and cleanup deletes
//!   it, so the same transaction also appends one `jwt_revocation_evidence`
//!   row (migration 18): the actor (its subject, and since migration 24 its
//!   kind, auth mode and, for a principal, its own issuer), the action,
//!   generated event and operation IDs, the key (issuer and digest, never
//!   the raw `jti`), the expiry the row now carries, its shared revision and
//!   the database clock's commit time. An extension or reactivation is a
//!   second row, not an overwrite, and cleanup never touches the table. The
//!   same transaction journals the row for delivery (migration 21). If the
//!   evidence or its journal row cannot be written, or the journal is full,
//!   the revoke rolls back; a repeat that changes nothing writes none.
//!
//! Failure classification on the read path: a store that cannot be
//! consulted is `AuthError::Upstream`, which the middleware answers with
//! `503`. It is never `InvalidSession` -- an unreachable denylist must not
//! look like an invalid credential -- and never a silent `false`.

use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::auth::{change_actor::ChangeActor, AuthError, RevocationStore};

use super::{
    log_classified,
    postgres::{checkout, CheckoutClass},
    postgres_answered::autocommit_operation,
    postgres_outage::{DatabaseOutage, OutageRetry},
    RepositoryError, RepositoryErrorKind,
};

const LOOKUP_SQL: &str = r#"
SELECT EXISTS (
    SELECT 1 FROM greengateway.jwt_revocations
    WHERE issuer = $1 AND jti_hash = $2
      AND (expires_at IS NULL OR expires_at > now() - make_interval(secs => $3))
)
"#;

const OPERATION_LOOKUP: &str = "jwt_revocation_lookup";
const OPERATION_REVOKE: &str = "jwt_revocation_revoke";
const OPERATION_CLEANUP: &str = "jwt_revocation_cleanup";
const OPERATION_EVIDENCE: &str = "jwt_revocation_evidence_append";
/// The closed action vocabulary of `jwt_revocation_evidence` (migration
/// 18), the proposed authority-event operation code.
const EVIDENCE_ACTION_REVOKE: &str = "jwt.revoke";
const RESOURCE_TYPE: &str = "jwt_revocation";
/// Retained past the validator's `exp` leeway as well: the validator
/// samples a whole-second clock and accepts while `exp < now - leeway` is
/// false, so a row that lapsed exactly at `exp + leeway` on the database
/// clock could still meet an accepting validator for up to a second --
/// longer with skew between the two clocks. Two seconds covers the
/// rounding and ordinary NTP skew; the decisions are still two clocks, so
/// this is a margin, not an equivalence.
pub const REVOCATION_RETENTION_MARGIN_SECS: u64 = 2;

/// What a revoke did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtRevocationOutcome {
    /// The row was inserted and the shared security revision advanced.
    Revoked { security_revision: i64 },
    /// The `jti` was already revoked for this issuer; nothing changed.
    AlreadyRevoked,
}

/// One issuer's view of the shared denylist. Constructed per JWT provider
/// with that provider's principal issuer baked in, so the store key and
/// the principal's identity boundary derive from the same value and can
/// never disagree.
pub struct PostgresJwtRevocationStore {
    pool: deadpool_postgres::Pool,
    deployment_id: Arc<str>,
    issuer: Arc<str>,
    /// How long past `expires_at` a row stays effective: the validator's
    /// `exp` leeway plus [`REVOCATION_RETENTION_MARGIN_SECS`], so a
    /// revocation keyed on the token's own `exp` covers the whole window in
    /// which some validator may still accept the token.
    retention_leeway_secs: f64,
    outage: Option<Arc<DatabaseOutage>>,
    /// Test seam: a pause after the revision lock is taken and before the
    /// cutoff is judged again, standing in for a wait behind another
    /// commit.
    #[cfg(test)]
    after_lock_delay: Option<std::time::Duration>,
}

impl PostgresJwtRevocationStore {
    pub fn new(pool: deadpool_postgres::Pool, deployment_id: &str, issuer: &str) -> Self {
        Self {
            pool,
            deployment_id: Arc::from(deployment_id),
            issuer: Arc::from(issuer),
            retention_leeway_secs: (crate::auth::jwt::JWT_EXP_LEEWAY_SECS
                + REVOCATION_RETENTION_MARGIN_SECS) as f64,
            outage: None,
            #[cfg(test)]
            after_lock_delay: None,
        }
    }

    /// Wait out a short outage of the database instead of failing at once.
    pub(crate) fn with_outage(mut self, outage: Arc<DatabaseOutage>) -> Self {
        self.outage = Some(outage);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_after_lock_delay_for_test(mut self, delay: std::time::Duration) -> Self {
        self.after_lock_delay = Some(delay);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_retention_leeway_for_test(mut self, seconds: f64) -> Self {
        self.retention_leeway_secs = seconds;
        self
    }

    /// The stored key for a `jti`: a digest under the deployment and
    /// issuer, so the raw identifier never reaches the database.
    pub fn jti_digest(&self, jti: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.deployment_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(self.issuer.as_bytes());
        hasher.update([0u8]);
        hasher.update(jti.trim().as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Record a JWT as withdrawn. `expires_at` is RFC 3339 (the token's
    /// own `exp` when known); `None` keeps the row until cleanup.
    /// `actor`'s subject is recorded on the row and, for a revoke that
    /// changes the denylist, the whole actor is its append-only evidence; the
    /// `revoke-jwt` command passes a [`ChangeActor::system`] actor under its
    /// fixed label, which names no authenticated human.
    pub async fn revoke(
        &self,
        jti: &str,
        expires_at: Option<&str>,
        actor: &ChangeActor,
    ) -> Result<JwtRevocationOutcome, RepositoryError> {
        // An empty `jti` names no token: the validator never consults the
        // store for one, so a row for it would be a false assurance.
        if jti.trim().is_empty() {
            return Err(RepositoryError::invalid_parameter(OPERATION_REVOKE, "jti"));
        }
        // An unattributable revocation has no evidence to record, so it is
        // refused before anything is written; the column checks are the
        // backstop. No caller input can produce it.
        if !crate::auth::tokens::is_valid_change_actor(actor) {
            return Err(invalid_data(OPERATION_REVOKE));
        }
        let actor_user_id = actor.subject();
        // One logical operation, minted once per call and never
        // regenerated: its evidence row carries it.
        let operation_id = uuid::Uuid::new_v4().to_string();
        // The expiry is RFC 3339 by contract: parsed here, so a value only
        // PostgreSQL would accept (`tomorrow`, a zone-less date,
        // `infinity`) is the caller's error rather than a server-dependent
        // or unbounded lifetime.
        let expires_at = expires_at
            .map(|value| canonical_rfc3339(value, OPERATION_REVOKE, "expires_at"))
            .transpose()?;
        let digest = self.jti_digest(jti);
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        if let Some(expires_at) = expires_at.as_deref() {
            // An expiry the validator can no longer accept a token at (by
            // the database clock, past the retention window) could only
            // produce a row nothing is refused by, reported as "revoked":
            // the caller's input, refused before anything is written or
            // any revision spent. An expiry inside the window -- a token's
            // own `exp` a few seconds ago -- is still a live revocation.
            let still_effective: bool = client
                .query_one(
                    "SELECT $1::text::timestamptz > now() - make_interval(secs => $2)",
                    &[&expires_at, &self.retention_leeway_secs],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?
                .try_get(0)
                .map_err(|_| invalid_data(OPERATION_REVOKE))?;
            if !still_effective {
                return Err(RepositoryError::invalid_parameter(
                    OPERATION_REVOKE,
                    "expires_at",
                ));
            }
        }
        client
            .batch_execute("BEGIN")
            .await
            .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
        let outcome: Result<JwtRevocationOutcome, RepositoryError> = async {
            // The reservation is rollback-safe: an already-revoked jti rolls
            // the transaction back and returns the revision with it.
            let revision_row = client
                .query_one(
                    r#"
                    UPDATE greengateway.security_revision_state
                    SET last_revision = last_revision + 1
                    WHERE singleton
                    RETURNING last_revision
                    "#,
                    &[],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
            let security_revision: i64 = revision_row
                .try_get(0)
                .map_err(|_| invalid_data(OPERATION_REVOKE))?;
            #[cfg(test)]
            if let Some(delay) = self.after_lock_delay {
                tokio::time::sleep(delay).await;
            }
            // The precheck ran before this transaction waited for the
            // revision lock, and `now()` is fixed at transaction start:
            // an expiry within one lock-wait of the cutoff could pass the
            // precheck and still be ineffective by the time the row is
            // written. Judge it again here, under the lock, on the
            // statement clock; a refusal rolls the reservation back.
            if let Some(expires_at) = expires_at.as_deref() {
                let still_effective: bool = client
                    .query_one(
                        "SELECT $1::text::timestamptz > clock_timestamp() - make_interval(secs => $2)",
                        &[&expires_at, &self.retention_leeway_secs],
                    )
                    .await
                    .map_err(|error| classify_query(error, OPERATION_REVOKE))?
                    .try_get(0)
                    .map_err(|_| invalid_data(OPERATION_REVOKE))?;
                if !still_effective {
                    return Err(RepositoryError::invalid_parameter(
                        OPERATION_REVOKE,
                        "expires_at",
                    ));
                }
            }
            let inserted = client
                .execute(
                    r#"
                    INSERT INTO greengateway.jwt_revocations (
                        issuer, jti_hash, expires_at, actor_user_id, security_revision
                    ) VALUES ($1, $2, $3::text::timestamptz, $4, $5)
                    ON CONFLICT (issuer, jti_hash) DO UPDATE SET
                        expires_at = CASE
                            WHEN EXCLUDED.expires_at IS NULL
                              OR greengateway.jwt_revocations.expires_at IS NULL THEN NULL
                            ELSE GREATEST(greengateway.jwt_revocations.expires_at, EXCLUDED.expires_at)
                        END,
                        revoked_at = now(),
                        actor_user_id = EXCLUDED.actor_user_id,
                        security_revision = EXCLUDED.security_revision
                    WHERE greengateway.jwt_revocations.expires_at IS NOT NULL
                      AND (
                          greengateway.jwt_revocations.expires_at <= now() - make_interval(secs => $6)
                          OR EXCLUDED.expires_at IS NULL
                          OR EXCLUDED.expires_at > greengateway.jwt_revocations.expires_at
                      )
                    "#,
                    &[
                        &self.issuer.as_ref(),
                        &digest,
                        &expires_at.as_deref(),
                        &actor_user_id,
                        &security_revision,
                        &self.retention_leeway_secs,
                    ],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
            if inserted == 0 {
                return Ok(JwtRevocationOutcome::AlreadyRevoked);
            }
            client
                .execute(
                    r#"
                    INSERT INTO greengateway.security_outbox (
                        revision, resource_type, from_version, to_version, resource_id
                    ) VALUES ($1, $2, NULL, 1, $3)
                    "#,
                    &[&security_revision, &RESOURCE_TYPE, &digest],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
            // The evidence copies the key, expiry and revision from the row
            // this transaction just wrote, so it records exactly what the
            // denylist now holds -- for an extension, the extended expiry.
            let event_id = uuid::Uuid::new_v4().to_string();
            let recorded = client
                .execute(
                    r#"
                    INSERT INTO greengateway.jwt_revocation_evidence (
                        event_id, operation_id, actor_user_id, action,
                        issuer, jti_hash, expires_at, security_revision,
                        actor_issuer, actor_kind, actor_auth_mode
                    )
                    SELECT $1::text::uuid, $2::text::uuid, $3, $4,
                           issuer, jti_hash, expires_at, security_revision,
                           $8, $9, $10
                    FROM greengateway.jwt_revocations
                    WHERE issuer = $5 AND jti_hash = $6 AND security_revision = $7
                    "#,
                    &[
                        &event_id,
                        &operation_id,
                        &actor_user_id,
                        &EVIDENCE_ACTION_REVOKE,
                        &self.issuer.as_ref(),
                        &digest,
                        &security_revision,
                        &actor.issuer(),
                        &actor.kind().as_str(),
                        &actor.auth_mode(),
                    ],
                )
                .await
                .map_err(|error| {
                    super::postgres_authority_events::record_evidence_failure();
                    evidence_failure(error, OPERATION_EVIDENCE)
                })?;
            // Exactly the one row written above. Anything else means the
            // evidence does not describe this revoke, and nothing commits.
            if recorded != 1 {
                super::postgres_authority_events::record_evidence_failure();
                return Err(RepositoryError::new(
                    RepositoryErrorKind::Internal,
                    OPERATION_EVIDENCE,
                ));
            }
            // Journaled for delivery under the same event ID (migration
            // 21). A full journal refuses the revoke rather than evict an
            // accepted event; the reserved revision rolls back with it.
            super::postgres_authority_events::append_to_journal(
                &client,
                super::postgres_authority_events::JournalSource::JwtRevocation,
                &event_id,
            )
            .await
            .map_err(journal_failure)?;
            Ok(JwtRevocationOutcome::Revoked { security_revision })
        }
        .await;
        match outcome {
            Ok(JwtRevocationOutcome::Revoked { security_revision }) => {
                client
                    .batch_execute("COMMIT")
                    .await
                    .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
                Ok(JwtRevocationOutcome::Revoked { security_revision })
            }
            Ok(JwtRevocationOutcome::AlreadyRevoked) => {
                // Nothing to keep: give the reserved revision back.
                let _ = client.batch_execute("ROLLBACK").await;
                Ok(JwtRevocationOutcome::AlreadyRevoked)
            }
            Err(error) => {
                let _ = client.batch_execute("ROLLBACK").await;
                Err(error)
            }
        }
    }

    /// Delete up to `limit` rows whose `expires_at` has passed. Idempotent
    /// and bounded; the singleton scheduling of this work arrives with the
    /// membership PR. Returns how many rows were deleted. Only denylist rows
    /// are deleted: their `jwt_revocation_evidence` is kept, so who revoked
    /// a JWT, and until when, survives the row's removal.
    pub async fn cleanup_expired(&self, limit: usize) -> Result<u64, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::Maintenance).await?;
        self.cleanup_expired_with(&client, limit).await
    }

    /// [`Self::cleanup_expired`] over a connection the caller holds: the
    /// maintenance singleton (issue #241, PR 13) runs its step on the
    /// dedicated session that holds the maintenance advisory lock, so the
    /// lock covers the statement itself.
    pub(crate) async fn cleanup_expired_with(
        &self,
        client: &tokio_postgres::Client,
        limit: usize,
    ) -> Result<u64, RepositoryError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        client
            .execute(
                r#"
                DELETE FROM greengateway.jwt_revocations
                WHERE ctid IN (
                    SELECT ctid FROM greengateway.jwt_revocations
                    WHERE expires_at IS NOT NULL
                      AND expires_at <= now() - make_interval(secs => $2)
                    LIMIT $1
                )
                "#,
                &[&limit, &self.retention_leeway_secs],
            )
            .await
            .map_err(|error| classify_query(error, OPERATION_CLEANUP))
    }
}

#[async_trait]
impl RevocationStore for PostgresJwtRevocationStore {
    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthError> {
        let digest = self.jti_digest(jti);
        let mut retry = OutageRetry::new(self.outage.as_ref());
        loop {
            let revoked = self.look_up(&digest).await;
            if !retry.again(&revoked).await {
                return revoked.map_err(dependency_failure);
            }
        }
    }
}

impl PostgresJwtRevocationStore {
    async fn look_up(&self, digest: &str) -> Result<bool, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::CredentialCheck).await?;
        autocommit_operation(OPERATION_LOOKUP, &client, async {
            let lookup = client
                .prepare_cached(LOOKUP_SQL)
                .await
                .map_err(|error| classify_query(error, OPERATION_LOOKUP))?;
            let row = client
                .query_one(
                    &lookup,
                    &[&self.issuer.as_ref(), &digest, &self.retention_leeway_secs],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_LOOKUP))?;
            row.try_get::<_, bool>(0)
                .map_err(|_| invalid_data(OPERATION_LOOKUP))
        })
        .await
    }
}

/// A denylist that cannot be consulted is a dependency failure, answered
/// `503`; it is never an invalid credential and never "not revoked".
fn dependency_failure(error: RepositoryError) -> AuthError {
    AuthError::Upstream(format!("JWT revocation store error: {error}"))
}

/// Parse an RFC 3339 instant and return it re-serialized in RFC 3339, so
/// only that grammar reaches the database.
fn canonical_rfc3339(
    value: &str,
    operation: &'static str,
    parameter: &'static str,
) -> Result<String, RepositoryError> {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .and_then(|instant| instant.format(&Rfc3339).ok())
        .ok_or_else(|| RepositoryError::invalid_parameter(operation, parameter))
}

fn classify_query(error: tokio_postgres::Error, operation: &'static str) -> RepositoryError {
    let kind = super::postgres::classify_postgres_error(&error);
    log_classified(operation, &error, RepositoryError::new(kind, operation))
}

/// An evidence insert that fails rolls the revoke back. Keep an
/// availability classification, but report a constraint failure on the
/// evidence row as the internal defect it is rather than as `Conflict`.
fn evidence_failure(error: tokio_postgres::Error, operation: &'static str) -> RepositoryError {
    let classified = classify_query(error, operation);
    if classified.kind() == RepositoryErrorKind::Conflict {
        RepositoryError::new(RepositoryErrorKind::Internal, operation)
    } else {
        classified
    }
}

/// A full journal is `Unavailable`; a failed append is classified like the
/// evidence insert, never `Conflict`.
fn journal_failure(error: super::postgres_authority_events::JournalAppendError) -> RepositoryError {
    use super::postgres_authority_events::{JournalAppendError, OPERATION_JOURNAL_APPEND};
    match error {
        JournalAppendError::CapacityExhausted => {
            RepositoryError::new(RepositoryErrorKind::Unavailable, OPERATION_JOURNAL_APPEND)
        }
        JournalAppendError::Store(error) => evidence_failure(error, OPERATION_JOURNAL_APPEND),
    }
}

fn invalid_data(operation: &'static str) -> RepositoryError {
    RepositoryError::new(RepositoryErrorKind::InvalidData, operation)
}

#[cfg(test)]
mod tests {
    use super::{PostgresJwtRevocationStore, REVOCATION_RETENTION_MARGIN_SECS};
    use crate::auth::jwt::JWT_EXP_LEEWAY_SECS;

    /// A revocation keyed on a token's own `exp` must stay effective for as
    /// long as any validator may still accept that token: the validator's
    /// `exp` leeway, plus at least a second for its whole-second clock. The
    /// store is built the way production builds it, so a leeway changed
    /// without the retention, or a retention no longer derived from it,
    /// fails here.
    #[test]
    fn retention_is_the_validator_exp_leeway_plus_at_least_a_second() {
        // Building a pool opens no connection, and this one is never
        // checked out.
        let mut config = tokio_postgres::Config::new();
        config
            .host("127.0.0.1")
            .port(1)
            .user("gateway_retention_test")
            .dbname("gateway_retention_test");
        let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .build()
        .expect("an unconnected pool should build");
        let store =
            PostgresJwtRevocationStore::new(pool, "deployment-test", "https://issuer.example.test");

        assert_eq!(
            store.retention_leeway_secs,
            (JWT_EXP_LEEWAY_SECS + REVOCATION_RETENTION_MARGIN_SECS) as f64
        );
        assert!(store.retention_leeway_secs - JWT_EXP_LEEWAY_SECS as f64 >= 1.0);
    }
}
