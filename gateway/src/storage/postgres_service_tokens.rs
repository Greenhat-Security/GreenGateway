//! PostgreSQL service-token store (issue #241, PR 9).
//!
//! The cluster-mode authority for service tokens, satisfying the same
//! [`ServiceTokenStore`] contract the standalone SQLite adapter satisfies,
//! with the SQLite store's exact semantics (plaintext once, idempotent
//! monotonic revoke, rotate-after-revoke is a conflict, keyset listing
//! newest-first) plus what cluster mode adds:
//!
//! - **Every token mutation is a committed control-plane mutation.** Create,
//!   revoke, and rotate each run one transaction that advances the shared
//!   `security_revision_state` counter, SETS this resource's high-water mark
//!   to that revision, and appends a `security_outbox` row naming the token.
//!   The strict gate therefore observes a revoke on its next
//!   `current_revision` read, on every replica, which is what makes
//!   "the next request after commit refuses the token" true cluster-wide.
//! - **Database time is authoritative.** Expiry is compared against
//!   `now()` inside the statement; no replica clock participates.
//! - **A revoke cannot be undone by a racing verify.** `verify` writes
//!   `last_used_at` with the revoked/expired guard in the same statement's
//!   `WHERE`, so it either finds a live row and touches it, or finds
//!   nothing and reports why -- there is no window in which it touches a
//!   row a revoke has closed.
//! - **Every committed issue, rotate and revoke names who made it.** Beside
//!   its outbox row, each writes one `service_token_change_evidence` row
//!   (migration 18; the issue since migration 27): the actor (its subject,
//!   and since migration 24 its kind, auth mode and canonical issuer),
//!   action, an event ID and operation ID, the token's row revision
//!   before and after (none before an issue, and 1 after it), the shared
//!   revision the change took and the database clock's commit time. It has
//!   no foreign key, so it outlives the token row, and it holds no token
//!   material: never the plaintext a create or rotate returns, nor its hash.
//!   The same transaction journals it for delivery (migration 21,
//!   `postgres_authority_events`), reserving journal capacity. If either
//!   cannot be written, or the journal is full, the change rolls back; a
//!   repeat revoke or a refused rotate writes none. A token created before
//!   migration 27 has no issue row: its `created_by` is its only record.
//!
//! Lock order, identical in every mutating path so no two paths can
//! deadlock: (1) `service_token_state_revision` `FOR UPDATE`, which
//! serializes token mutations against each other; (2) the token row
//! `FOR UPDATE`; (3) `security_revision_state`, always last. No transaction
//! in the tree takes another store's singleton after this one, so the
//! order composes with the connection store's. The evidence insert comes
//! after all three and locks no shared row; the journal append after it
//! takes the authority-event state row, which is every producer's last lock.
//!
//! Errors carry a classification and a static operation label only -- no
//! SQL, no values, no token material. The plaintext token exists in one
//! `CreatedToken`; it is never logged, never formatted, never stored.

use std::sync::Arc;

use async_trait::async_trait;
use tokio_postgres::types::{FromSql, ToSql};

use crate::auth::change_actor::ChangeActor;
use crate::auth::tokens::{
    decode_cursor, display_prefix, encode_cursor, generate_plaintext_token, hash_token,
    new_token_id, query_limit, validate_optional_timestamp, CreateTokenRequest, CreatedToken,
    TokenCursor, TokenListFilters, TokenPage, TokenRecord, TokenStoreError, TokenVerification,
    TokenVerificationFailure, VerifiedToken,
};
use crate::authority_events::caller_operation::{
    CallerKeyReservation, CallerKeyState, CallerOperation, CallerOutcome, OperationReceipt,
};

use super::{
    log_classified,
    postgres::{checkout, timed_operation, CheckoutClass},
    postgres_answered::autocommit_operation,
    postgres_outage::{DatabaseOutage, OutageRetry},
    postgres_policy::SecurityRevisionSource,
    RepositoryError, RepositoryErrorKind, ServiceTokenStore,
};

/// The shared revision counter is the validator's per-request authority
/// check in cluster mode.
#[async_trait]
impl crate::auth::service_token_validator::AuthRevisionSource for SecurityRevisionSource {
    async fn current(&self) -> Result<i64, RepositoryError> {
        SecurityRevisionSource::current(self).await
    }
}

const OPERATION_CREATE: &str = "service_token_create";
const OPERATION_LIST: &str = "service_token_list";
const OPERATION_GET: &str = "service_token_get";
const OPERATION_REVOKE: &str = "service_token_revoke";
const OPERATION_ROTATE: &str = "service_token_rotate";
const OPERATION_VERIFY: &str = "service_token_verify";
#[cfg(test)]
const OPERATION_TOUCH: &str = "service_token_touch_last_used";
const OPERATION_STATE_REVISION: &str = "service_token_state_revision_read";
const OPERATION_CHANGE_EVIDENCE: &str = "service_token_change_evidence_append";

/// The outbox label. `from_version`/`to_version` carry the token row's
/// `revision` (a create is `NULL -> 1`), and `resource_id` the token id.
const RESOURCE_TYPE: &str = "service_token";

/// RFC 3339 in UTC with microseconds, the precision `timestamptz` holds, so
/// a listing cursor round-trips through the database to the same instant.
const TIMESTAMP_FORMAT: &str = r#"'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'"#;

/// The columns every read returns, in the order [`RawRow::from_row`]
/// decodes them. `revision` is the per-row change counter the race tests
/// observe; it is not part of the public record.
fn select_columns() -> String {
    format!(
        "id, token_prefix, scopes_json, created_by, \
         to_char(created_at AT TIME ZONE 'UTC', {f}), \
         to_char(expires_at AT TIME ZONE 'UTC', {f}), \
         to_char(last_used_at AT TIME ZONE 'UTC', {f}), \
         to_char(revoked_at AT TIME ZONE 'UTC', {f}), \
         revision, name",
        f = TIMESTAMP_FORMAT
    )
}

pub struct PostgresServiceTokenStore {
    pool: deadpool_postgres::Pool,
    outage: Option<Arc<DatabaseOutage>>,
}

impl PostgresServiceTokenStore {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self { pool, outage: None }
    }

    /// Wait out a short outage of the database instead of failing at once.
    pub(crate) fn with_outage(mut self, outage: Arc<DatabaseOutage>) -> Self {
        self.outage = Some(outage);
        self
    }

    /// The shared revision-counter view over this store's pool: the
    /// validator's per-request authority check.
    pub fn revision_source(&self) -> SecurityRevisionSource {
        let source = SecurityRevisionSource::new(self.pool.clone());
        match &self.outage {
            Some(outage) => source.with_outage(Arc::clone(outage)),
            None => source,
        }
    }

    /// The security revision at which a service token last changed: this
    /// resource's activation revision for the cluster gate. Always a value
    /// of the shared counter (set on every mutation), never a private
    /// count, so it compares directly against the gate's watermark.
    pub async fn state_revision(&self) -> Result<i64, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        timed_operation(OPERATION_STATE_REVISION, async {
            let read = client
                .prepare_cached(
                    "SELECT last_revision FROM greengateway.service_token_state_revision WHERE singleton",
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_STATE_REVISION))?;
            let row = client
                .query_opt(&read, &[])
                .await
                .map_err(|error| classify_query(error, OPERATION_STATE_REVISION))?;
            // Seeded by migration 7 and never deleted; absence means the
            // schema is not the one this build expects.
            let row = row.ok_or_else(|| invalid_data(OPERATION_STATE_REVISION))?;
            column(&row, 0, OPERATION_STATE_REVISION)
        })
        .await
    }

    async fn load_by_id(
        client: &deadpool_postgres::Object,
        id: &str,
        operation: &'static str,
        for_update: bool,
    ) -> Result<Option<RawRow>, RepositoryError> {
        let sql = format!(
            "SELECT {} FROM greengateway.service_tokens WHERE id = $1{}",
            select_columns(),
            if for_update { " FOR UPDATE" } else { "" }
        );
        let row = client
            .query_opt(sql.as_str(), &[&id])
            .await
            .map_err(|error| classify_query(error, operation))?;
        row.map(|row| RawRow::from_row(&row, operation)).transpose()
    }

    async fn verify_hash(&self, token_hash: &str) -> Result<TokenVerification, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::CredentialCheck).await?;
        autocommit_operation(OPERATION_VERIFY, &client, async {
            // One statement decides validity and records use. The guard is
            // in the WHERE, so a revoke that committed first leaves nothing
            // for this to touch: the revoked row can never be "resurrected"
            // by a trailing last_used_at write, and expiry is judged by the
            // database clock.
            let sql = format!(
                r#"
                UPDATE greengateway.service_tokens
                SET last_used_at = now()
                WHERE token_hash = $1
                  AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > now())
                RETURNING {},
                  CASE WHEN expires_at IS NULL THEN NULL
                       ELSE GREATEST(EXTRACT(EPOCH FROM (expires_at - now())), 0)::double precision
                  END
                "#,
                select_columns()
            );
            let verify = client
                .prepare_cached(&sql)
                .await
                .map_err(|error| classify_query(error, OPERATION_VERIFY))?;
            let touched = client
                .query_opt(&verify, &[&token_hash])
                .await
                .map_err(|error| classify_query(error, OPERATION_VERIFY))?;
            if let Some(row) = touched {
                let raw = RawRow::from_row(&row, OPERATION_VERIFY)?;
                return Ok(TokenVerification::Valid(VerifiedToken {
                    id: raw.record.id,
                    token_prefix: raw.record.token_prefix,
                    scopes: raw.record.scopes,
                    expires_at: raw.record.expires_at,
                    last_used_at: raw.record.last_used_at,
                    remaining_lifetime: remaining_lifetime_from_row(&row)?,
                }));
            }
            // Not live: say why, without touching anything.
            let sql = format!(
                "SELECT {} FROM greengateway.service_tokens WHERE token_hash = $1",
                select_columns()
            );
            let row = client
                .query_opt(sql.as_str(), &[&token_hash])
                .await
                .map_err(|error| classify_query(error, OPERATION_VERIFY))?;
            let failure = match row {
                None => TokenVerificationFailure::NotFound,
                Some(row) => {
                    let raw = RawRow::from_row(&row, OPERATION_VERIFY)?;
                    if raw.record.revoked_at.is_some() {
                        TokenVerificationFailure::Revoked
                    } else {
                        TokenVerificationFailure::Expired
                    }
                }
            };
            Ok(TokenVerification::Invalid(failure))
        })
        .await
    }
}

#[async_trait]
impl ServiceTokenStore for PostgresServiceTokenStore {
    async fn create_with_operation(
        &self,
        request: CreateTokenRequest,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
    ) -> Result<CallerOutcome<CreatedToken>, RepositoryError> {
        // A malformed expiry is the caller's input, answered 400 by the
        // admin API through the parameter-carrying classification; it is
        // rejected before any connection is taken.
        validate_optional_timestamp(request.expires_at.as_deref(), "expires_at")
            .map_err(|error| map_helper_error(OPERATION_CREATE, error))?;
        // The column bounds the creator; judge it here so an oversized
        // principal ID is the caller's error, not a check-constraint 500.
        if request.created_by.len() > crate::auth::tokens::MAX_SERVICE_TOKEN_CREATED_BY_BYTES {
            return Err(RepositoryError::invalid_parameter(
                OPERATION_CREATE,
                "created_by",
            ));
        }
        validate_change_actor(OPERATION_CREATE, actor)?;
        validate_caller_action(
            OPERATION_CREATE,
            caller,
            crate::auth::tokens::TOKEN_CHANGE_ACTION_ISSUE,
        )?;
        let operation_id = caller.map_or_else(uuid::Uuid::new_v4, CallerOperation::id);
        let plaintext_token = generate_plaintext_token()
            .map_err(|error| map_helper_error(OPERATION_CREATE, error))?;
        let token_hash = hash_token(&plaintext_token);
        let token_prefix = display_prefix(&plaintext_token);
        let id = new_token_id();
        let scopes_json =
            serde_json::to_string(&request.scopes).map_err(|_| invalid_data(OPERATION_CREATE))?;

        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        begin_mutation(&client, OPERATION_CREATE).await?;
        let outcome: Result<CallerOutcome<TokenRecord>, RepositoryError> = async {
            // Under the token mutation lock: an exact retry is answered from
            // what committed, with no second token and no plaintext; then the
            // key is reserved before the shared revision (issue #425).
            if let Some(receipt) = keyed_receipt(&client, caller, OPERATION_CREATE).await? {
                return Ok(CallerOutcome::Replayed(receipt));
            }
            if let Some(receipt) = reserve_caller_key(&client, caller, OPERATION_CREATE).await? {
                return Ok(CallerOutcome::Replayed(receipt));
            }
            let security_revision = reserve_shared_revision(&client, OPERATION_CREATE).await?;
            let sql = format!(
                r#"
                INSERT INTO greengateway.service_tokens (
                    id, token_hash, token_prefix, scopes_json, created_by,
                    expires_at, revision, security_revision, name
                ) VALUES ($1, $2, $3, $4, $5, $6::text::timestamptz, 1, $7, $8)
                RETURNING {}
                "#,
                select_columns()
            );
            let row = client
                .query_one(
                    sql.as_str(),
                    &[
                        &id,
                        &token_hash,
                        &token_prefix,
                        &scopes_json,
                        &request.created_by,
                        &request.expires_at,
                        &security_revision,
                        &request.name,
                    ],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_CREATE))?;
            let raw = RawRow::from_row(&row, OPERATION_CREATE)?;
            record_revision(
                &client,
                OPERATION_CREATE,
                security_revision,
                &id,
                None,
                raw.revision,
            )
            .await?;
            // The issue's evidence: no prior revision, the row's first one,
            // and the outbox row's shared revision. The plaintext and its
            // hash stay out of it.
            record_change_evidence(
                &client,
                &ChangeEvidence {
                    operation_id,
                    action: crate::auth::tokens::TOKEN_CHANGE_ACTION_ISSUE,
                    token_id: &id,
                    prior_version: None,
                    new_version: raw.revision,
                    security_revision,
                    actor,
                },
            )
            .await?;
            Ok(CallerOutcome::Committed(raw.record))
        }
        .await;
        Ok(
            match finish_keyed(&client, OPERATION_CREATE, outcome).await? {
                CallerOutcome::Committed(record) => CallerOutcome::Committed(CreatedToken {
                    record,
                    plaintext_token,
                }),
                CallerOutcome::Replayed(receipt) => CallerOutcome::Replayed(receipt),
            },
        )
    }

    async fn caller_operation_state(
        &self,
        caller: &CallerOperation,
    ) -> Result<CallerKeyState, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        super::postgres_authority_events::read_caller_operation(&client, caller).await
    }

    async fn caller_operation_receipt(
        &self,
        caller: &CallerOperation,
    ) -> Result<Option<OperationReceipt>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        token_operation_receipt(&client, caller).await
    }

    async fn list(&self, filters: &TokenListFilters) -> Result<TokenPage, RepositoryError> {
        let cursor = filters
            .cursor
            .as_deref()
            .map(|value| decode_cursor::<TokenCursor>("cursor", value))
            .transpose()
            .map_err(|error| map_helper_error(OPERATION_LIST, error))?;
        // The cursor's instant is cast in the query; a cursor that decodes
        // but carries a malformed timestamp is the caller's error, judged
        // here rather than surfacing as a cast failure.
        if let Some(cursor) = cursor.as_ref() {
            validate_optional_timestamp(Some(&cursor.created_at), "cursor")
                .map_err(|error| map_helper_error(OPERATION_LIST, error))?;
        }
        let limit = query_limit(filters.limit);
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        // The keyset predicate mirrors the SQLite store's
        // `build_token_list_query`: strictly older, or the same instant and
        // a greater id. The cursor's `created_at` is the text this store
        // rendered, so the cast recovers the exact instant.
        let rows = match cursor.as_ref() {
            Some(cursor) => {
                let sql = format!(
                    r#"
                    SELECT {} FROM greengateway.service_tokens
                    WHERE created_at < $1::text::timestamptz
                       OR (created_at = $1::text::timestamptz AND id > $2)
                    ORDER BY created_at DESC, id ASC
                    LIMIT $3
                    "#,
                    select_columns()
                );
                client
                    .query(sql.as_str(), &[&cursor.created_at, &cursor.id, &limit])
                    .await
            }
            None => {
                let sql = format!(
                    "SELECT {} FROM greengateway.service_tokens \
                     ORDER BY created_at DESC, id ASC LIMIT $1",
                    select_columns()
                );
                client.query(sql.as_str(), &[&limit]).await
            }
        }
        .map_err(|error| classify_query(error, OPERATION_LIST))?;

        let mut rows = rows
            .iter()
            .map(|row| RawRow::from_row(row, OPERATION_LIST))
            .collect::<Result<Vec<_>, _>>()?;
        let has_more = rows.len() > filters.limit;
        if has_more {
            rows.truncate(filters.limit);
        }
        let next_cursor = if has_more {
            rows.last()
                .map(|row| {
                    encode_cursor(&TokenCursor {
                        created_at: row.record.created_at.clone(),
                        id: row.record.id.clone(),
                    })
                })
                .transpose()
                .map_err(|error| map_helper_error(OPERATION_LIST, error))?
        } else {
            None
        };
        Ok(TokenPage {
            tokens: rows.into_iter().map(|row| row.record).collect(),
            next_cursor,
        })
    }

    async fn get_by_id(&self, id: &str) -> Result<Option<TokenRecord>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::SecurityStateRead).await?;
        Ok(Self::load_by_id(&client, id, OPERATION_GET, false)
            .await?
            .map(|row| row.record))
    }

    async fn revoke_with_operation(
        &self,
        id: &str,
        actor: &ChangeActor,
        operation_id: Option<uuid::Uuid>,
    ) -> Result<Option<TokenRecord>, RepositoryError> {
        if operation_id.is_some_and(|key| !crate::auth::tokens::valid_caller_operation_id(key)) {
            return Err(RepositoryError::invalid_parameter(
                OPERATION_REVOKE,
                "operation_id",
            ));
        }
        validate_change_actor(OPERATION_REVOKE, actor)?;
        if operation_id.is_some() && !actor.can_bind_operation() {
            return Err(invalid_data(OPERATION_REVOKE));
        }
        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        begin_mutation(&client, OPERATION_REVOKE).await?;
        let outcome: Result<Option<TokenRecord>, RepositoryError> = async {
            let replay = match operation_id {
                Some(key) => is_revoke_replay(&client, key, id, actor).await?,
                None => false,
            };
            let current = Self::load_by_id(&client, id, OPERATION_REVOKE, true).await?;
            if replay {
                let revoked = current
                    .filter(|row| row.record.revoked_at.is_some())
                    .ok_or_else(|| invalid_data(OPERATION_REVOKE))?;
                return Ok(Some(revoked.record));
            }
            let Some(current) = current else {
                return Ok(None);
            };
            if current.record.revoked_at.is_some() {
                // A new key cannot claim another operation's committed change.
                if operation_id.is_some() {
                    return Err(RepositoryError::new(
                        RepositoryErrorKind::Conflict,
                        crate::auth::tokens::REVOKE_OPERATION_BINDING,
                    ));
                }
                return Ok(Some(current.record));
            }
            if let Some(key) = operation_id {
                let reserved = super::postgres_authority_events::reserve_caller_operation(
                    &client,
                    key,
                    crate::auth::tokens::TOKEN_CHANGE_ACTION_REVOKE,
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
                if !reserved {
                    return Err(RepositoryError::new(
                        RepositoryErrorKind::Conflict,
                        crate::auth::tokens::REVOKE_OPERATION_BINDING,
                    ));
                }
            }
            let security_revision = reserve_shared_revision(&client, OPERATION_REVOKE).await?;
            let sql = format!(
                r#"
                UPDATE greengateway.service_tokens
                SET revoked_at = now(), revision = revision + 1, security_revision = $2
                WHERE id = $1 AND revoked_at IS NULL
                RETURNING {}
                "#,
                select_columns()
            );
            let row = client
                .query_one(sql.as_str(), &[&id, &security_revision])
                .await
                .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
            let revoked = RawRow::from_row(&row, OPERATION_REVOKE)?;
            record_revision(
                &client,
                OPERATION_REVOKE,
                security_revision,
                id,
                Some(current.revision),
                revoked.revision,
            )
            .await?;
            record_change_evidence(
                &client,
                &ChangeEvidence {
                    operation_id: operation_id.unwrap_or_else(uuid::Uuid::new_v4),
                    action: crate::auth::tokens::TOKEN_CHANGE_ACTION_REVOKE,
                    token_id: id,
                    prior_version: Some(current.revision),
                    new_version: revoked.revision,
                    security_revision,
                    actor,
                },
            )
            .await?;
            Ok(Some(revoked.record))
        }
        .await;
        finish(&client, OPERATION_REVOKE, outcome).await
    }

    async fn rotate_with_operation(
        &self,
        id: &str,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
    ) -> Result<Option<CallerOutcome<CreatedToken>>, RepositoryError> {
        validate_change_actor(OPERATION_ROTATE, actor)?;
        validate_caller_action(
            OPERATION_ROTATE,
            caller,
            crate::auth::tokens::TOKEN_CHANGE_ACTION_ROTATE,
        )?;
        let operation_id = caller.map_or_else(uuid::Uuid::new_v4, CallerOperation::id);
        let plaintext_token = generate_plaintext_token()
            .map_err(|error| map_helper_error(OPERATION_ROTATE, error))?;
        let token_hash = hash_token(&plaintext_token);
        let token_prefix = display_prefix(&plaintext_token);

        let client = checkout(&self.pool, CheckoutClass::ControlPlaneWrite).await?;
        begin_mutation(&client, OPERATION_ROTATE).await?;
        let outcome: Result<Option<CallerOutcome<TokenRecord>>, RepositoryError> = async {
            // The key first, under the token mutation lock: an exact retry
            // is answered from the committed rotation whatever happened to
            // the token since, never with a plaintext (issue #425).
            if let Some(receipt) = keyed_receipt(&client, caller, OPERATION_ROTATE).await? {
                return Ok(Some(CallerOutcome::Replayed(receipt)));
            }
            let Some(current) = Self::load_by_id(&client, id, OPERATION_ROTATE, true).await? else {
                return Ok(None);
            };
            // A revoked token stays revoked: rotating it would mint a live
            // plaintext for a token an operator has already withdrawn.
            if current.record.revoked_at.is_some() {
                return Err(RepositoryError::new(
                    RepositoryErrorKind::Conflict,
                    OPERATION_ROTATE,
                ));
            }
            // After the token row's lock and before the shared revision.
            if let Some(receipt) = reserve_caller_key(&client, caller, OPERATION_ROTATE).await? {
                return Ok(Some(CallerOutcome::Replayed(receipt)));
            }
            let security_revision = reserve_shared_revision(&client, OPERATION_ROTATE).await?;
            let sql = format!(
                r#"
                UPDATE greengateway.service_tokens
                SET token_hash = $2, token_prefix = $3,
                    revision = revision + 1, security_revision = $4
                WHERE id = $1 AND revoked_at IS NULL
                RETURNING {}
                "#,
                select_columns()
            );
            let row = client
                .query_one(
                    sql.as_str(),
                    &[&id, &token_hash, &token_prefix, &security_revision],
                )
                .await
                .map_err(|error| classify_query(error, OPERATION_ROTATE))?;
            let rotated = RawRow::from_row(&row, OPERATION_ROTATE)?;
            record_revision(
                &client,
                OPERATION_ROTATE,
                security_revision,
                id,
                Some(current.revision),
                rotated.revision,
            )
            .await?;
            record_change_evidence(
                &client,
                &ChangeEvidence {
                    operation_id,
                    action: crate::auth::tokens::TOKEN_CHANGE_ACTION_ROTATE,
                    token_id: id,
                    prior_version: Some(current.revision),
                    new_version: rotated.revision,
                    security_revision,
                    actor,
                },
            )
            .await?;
            Ok(Some(CallerOutcome::Committed(rotated.record)))
        }
        .await;
        let outcome = match outcome {
            Ok(None) => finish(&client, OPERATION_ROTATE, Ok(None)).await?,
            Ok(Some(outcome)) => Some(finish_keyed(&client, OPERATION_ROTATE, Ok(outcome)).await?),
            Err(error) => finish(&client, OPERATION_ROTATE, Err(error)).await?,
        };
        Ok(outcome.map(|outcome| match outcome {
            CallerOutcome::Committed(record) => CallerOutcome::Committed(CreatedToken {
                record,
                plaintext_token,
            }),
            CallerOutcome::Replayed(receipt) => CallerOutcome::Replayed(receipt),
        }))
    }

    async fn verify(&self, plaintext_token: &str) -> Result<TokenVerification, RepositoryError> {
        let token_hash = hash_token(plaintext_token);
        let mut retry = OutageRetry::new(self.outage.as_ref());
        loop {
            let verification = self.verify_hash(&token_hash).await;
            if !retry.again(&verification).await {
                return verification;
            }
        }
    }

    #[cfg(test)]
    async fn touch_last_used(&self, id: &str) -> Result<Option<TokenRecord>, RepositoryError> {
        let client = checkout(&self.pool, CheckoutClass::CredentialCheck).await?;
        let sql = format!(
            r#"
            UPDATE greengateway.service_tokens
            SET last_used_at = now()
            WHERE id = $1
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > now())
            RETURNING {}
            "#,
            select_columns()
        );
        let touched = client
            .query_opt(sql.as_str(), &[&id])
            .await
            .map_err(|error| classify_query(error, OPERATION_TOUCH))?;
        match touched {
            Some(row) => Ok(Some(RawRow::from_row(&row, OPERATION_TOUCH)?.record)),
            // A revoked or expired token is returned as it stands, untouched;
            // an unknown id is None. Same contract as the SQLite store.
            None => Ok(Self::load_by_id(&client, id, OPERATION_TOUCH, false)
                .await?
                .map(|row| row.record)),
        }
    }
}

/// Called under the singleton token-mutation lock. An operation can have
/// evidence for more than one action; every row with this ID must agree.
async fn is_revoke_replay(
    client: &deadpool_postgres::Object,
    key: uuid::Uuid,
    id: &str,
    actor: &ChangeActor,
) -> Result<bool, RepositoryError> {
    let row = client
        .query_one(
            r#"
            SELECT CASE WHEN EXISTS (
                SELECT 1 FROM greengateway.authority_caller_operation_ids
                WHERE operation_id = $1::text::uuid AND action <> $2
            ) THEN false ELSE bool_and(
                action = $2 AND token_id = $3 AND actor_user_id = $4
                AND actor_issuer IS NOT DISTINCT FROM $5
                AND actor_kind IS NOT DISTINCT FROM $6
                AND actor_auth_mode IS NOT DISTINCT FROM $7
            ) END
            FROM greengateway.service_token_change_evidence
            WHERE operation_id = $1::text::uuid
            "#,
            &[
                &key.to_string(),
                &crate::auth::tokens::TOKEN_CHANGE_ACTION_REVOKE,
                &id,
                &actor.subject(),
                &actor.issuer(),
                &actor.kind().as_str(),
                &actor.auth_mode(),
            ],
        )
        .await
        .map_err(|error| classify_query(error, OPERATION_REVOKE))?;
    match column::<Option<bool>>(&row, 0, OPERATION_REVOKE)? {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => Err(RepositoryError::new(
            RepositoryErrorKind::Conflict,
            crate::auth::tokens::REVOKE_OPERATION_BINDING,
        )),
    }
}

struct RawRow {
    record: TokenRecord,
    revision: i64,
}

impl RawRow {
    fn from_row(
        row: &tokio_postgres::Row,
        operation: &'static str,
    ) -> Result<Self, RepositoryError> {
        let scopes_json: String = column(row, 2, operation)?;
        let scopes = serde_json::from_str::<Vec<String>>(&scopes_json)
            .map_err(|_| invalid_data(operation))?;
        Ok(Self {
            record: TokenRecord {
                id: column(row, 0, operation)?,
                token_prefix: column(row, 1, operation)?,
                scopes,
                created_by: column(row, 3, operation)?,
                created_at: column(row, 4, operation)?,
                expires_at: column(row, 5, operation)?,
                last_used_at: column(row, 6, operation)?,
                revoked_at: column(row, 7, operation)?,
                name: column(row, 9, operation)?,
            },
            revision: column(row, 8, operation)?,
        })
    }
}

/// Open a mutating transaction and take the first lock of the documented
/// order: the resource's high-water-mark row. Rolls back if the lock step
/// itself fails, so no open transaction returns to the pool.
async fn begin_mutation(
    client: &deadpool_postgres::Object,
    operation: &'static str,
) -> Result<(), RepositoryError> {
    client
        .batch_execute("BEGIN")
        .await
        .map_err(|error| classify_query(error, operation))?;
    let locked = client
        .query_opt(
            "SELECT last_revision FROM greengateway.service_token_state_revision \
             WHERE singleton FOR UPDATE",
            &[],
        )
        .await;
    match locked {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Err(invalid_data(operation))
        }
        Err(error) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Err(classify_query(error, operation))
        }
    }
}

/// Reserve the next shared security revision. Last in the lock order; a
/// rollback returns the reservation with everything else.
async fn reserve_shared_revision(
    client: &deadpool_postgres::Object,
    operation: &'static str,
) -> Result<i64, RepositoryError> {
    let row = client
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
        .map_err(|error| classify_query(error, operation))?;
    column(&row, 0, operation)
}

/// SET the high-water mark to the reserved revision and append the outbox
/// row. Set, never incremented: see the migration header.
async fn record_revision(
    client: &deadpool_postgres::Object,
    operation: &'static str,
    security_revision: i64,
    token_id: &str,
    from_version: Option<i64>,
    to_version: i64,
) -> Result<(), RepositoryError> {
    client
        .execute(
            "UPDATE greengateway.service_token_state_revision SET last_revision = $1 WHERE singleton",
            &[&security_revision],
        )
        .await
        .map_err(|error| classify_query(error, operation))?;
    client
        .execute(
            r#"
            INSERT INTO greengateway.security_outbox (
                revision, resource_type, from_version, to_version, resource_id
            ) VALUES ($1, $2, $3, $4, $5)
            "#,
            &[
                &security_revision,
                &RESOURCE_TYPE,
                &from_version,
                &to_version,
                &token_id,
            ],
        )
        .await
        .map_err(|error| classify_query(error, operation))?;
    Ok(())
}

/// Refuse an unattributable change before any connection is taken: there
/// is no evidence to record for it. An authenticated principal always
/// passes; the CHECKs of migrations 18 and 24 are the backstop. Plain
/// `InvalidData`, not a parameter error: no caller input can produce it.
fn validate_change_actor(
    operation: &'static str,
    actor: &ChangeActor,
) -> Result<(), RepositoryError> {
    if crate::auth::tokens::is_valid_change_actor(actor) {
        Ok(())
    } else {
        Err(invalid_data(operation))
    }
}

/// One committed change's evidence: identifiers, revisions and the actor,
/// never the plaintext, hash, prefix or scopes of the token it describes.
/// `prior_version` is `None` exactly for an issue, whose `new_version` is the
/// row's first revision; migration 27's CHECK holds the same rule.
struct ChangeEvidence<'a> {
    operation_id: uuid::Uuid,
    action: &'static str,
    token_id: &'a str,
    prior_version: Option<i64>,
    new_version: i64,
    security_revision: i64,
    actor: &'a ChangeActor,
}

/// Append one evidence row inside the caller's transaction, after its
/// outbox row, and journal it for delivery (migration 21). The row's
/// `event_id` is minted here, once, and the journal carries the same one;
/// `committed_at` is the database clock's. Any failure is returned for the
/// caller to roll back, so the change never commits without both -- and is
/// never reported as `Conflict`, which on rotate means exactly "the token
/// is revoked". A full journal is `Unavailable`: the change is refused
/// rather than an accepted event evicted. A failed evidence insert is
/// counted here, a failed or refused append by the journal.
async fn record_change_evidence(
    client: &deadpool_postgres::Object,
    evidence: &ChangeEvidence<'_>,
) -> Result<(), RepositoryError> {
    let event_id = uuid::Uuid::new_v4().to_string();
    let operation_id = evidence.operation_id.to_string();
    client
        .execute(
            r#"
            INSERT INTO greengateway.service_token_change_evidence (
                event_id, operation_id, actor_user_id, actor_issuer, actor_kind,
                actor_auth_mode, action, token_id, prior_version, new_version,
                security_revision
            ) VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            "#,
            &[
                &event_id,
                &operation_id,
                &evidence.actor.subject(),
                &evidence.actor.issuer(),
                &evidence.actor.kind().as_str(),
                &evidence.actor.auth_mode(),
                &evidence.action,
                &evidence.token_id,
                &evidence.prior_version,
                &evidence.new_version,
                &evidence.security_revision,
            ],
        )
        .await
        .map_err(|error| {
            super::postgres_authority_events::record_evidence_failure();
            let classified = classify_query(error, OPERATION_CHANGE_EVIDENCE);
            if classified.kind() == RepositoryErrorKind::Conflict {
                RepositoryError::new(RepositoryErrorKind::Internal, OPERATION_CHANGE_EVIDENCE)
            } else {
                classified
            }
        })?;
    super::postgres_authority_events::append_to_journal(
        client,
        super::postgres_authority_events::JournalSource::ServiceTokenChange,
        &event_id,
    )
    .await
    .map_err(journal_failure)
}

/// Classify a refused or failed journal append the way the evidence insert
/// is classified: never `Conflict`.
fn journal_failure(error: super::postgres_authority_events::JournalAppendError) -> RepositoryError {
    use super::postgres_authority_events::{JournalAppendError, OPERATION_JOURNAL_APPEND};
    match error {
        JournalAppendError::CapacityExhausted => {
            RepositoryError::new(RepositoryErrorKind::Unavailable, OPERATION_JOURNAL_APPEND)
        }
        JournalAppendError::Store(error) => {
            let classified = classify_query(error, OPERATION_JOURNAL_APPEND);
            if classified.kind() == RepositoryErrorKind::Conflict {
                RepositoryError::new(RepositoryErrorKind::Internal, OPERATION_JOURNAL_APPEND)
            } else {
                classified
            }
        }
    }
}

const OPERATION_CALLER_OPERATION: &str = "service_token_caller_operation";

/// A caller key handed to an issue or rotation must be bound to exactly that
/// action; anything else is the gateway's defect, refused before checkout.
fn validate_caller_action(
    operation: &'static str,
    caller: Option<&CallerOperation>,
    action: &'static str,
) -> Result<(), RepositoryError> {
    match caller {
        Some(caller) if caller.action() != action => Err(RepositoryError::new(
            RepositoryErrorKind::Internal,
            operation,
        )),
        _ => Ok(()),
    }
}

/// A keyed issue or rotation refused because its key is bound to another
/// request: the one conflict the admin API answers `409
/// caller_operation_conflict`.
fn caller_operation_conflict() -> RepositoryError {
    RepositoryError::new(
        RepositoryErrorKind::Conflict,
        crate::auth::tokens::CALLER_OPERATION_BINDING,
    )
}

/// A reservation's store error as this store reports it: never `Conflict`,
/// which on rotate means exactly "the token is revoked". A fence below
/// `caller_operation_keys` stays `Unavailable` (`503`).
fn reservation_failure(operation: &'static str, error: &RepositoryError) -> RepositoryError {
    tracing::warn!(
        operation,
        kind = ?error.kind(),
        "a service-token change's caller key could not be read or reserved; nothing was changed"
    );
    match error.kind() {
        RepositoryErrorKind::Conflict => {
            RepositoryError::new(RepositoryErrorKind::Internal, OPERATION_CALLER_OPERATION)
        }
        kind => RepositoryError::new(kind, OPERATION_CALLER_OPERATION),
    }
}

/// Step 1 of a keyed issue or rotation, after the token mutation lock (issue
/// #425): `None` for no key or an unused one; the receipt for an exact retry
/// of a committed change; a conflict for a key reserved for anything else. A
/// reservation without its evidence row is refused.
async fn keyed_receipt(
    client: &deadpool_postgres::Object,
    caller: Option<&CallerOperation>,
    operation: &'static str,
) -> Result<Option<OperationReceipt>, RepositoryError> {
    let Some(caller) = caller else {
        return Ok(None);
    };
    let state = super::postgres_authority_events::read_caller_operation(client, caller)
        .await
        .map_err(|error| reservation_failure(operation, &error))?;
    match state {
        CallerKeyState::Unused => Ok(None),
        CallerKeyState::OtherBinding => Err(caller_operation_conflict()),
        CallerKeyState::SameBinding => committed_receipt(client, caller).await.map(Some),
    }
}

/// Step 3 of a keyed issue or rotation: reserve the key with its binding
/// digest in the change's transaction, after the token locks and before the
/// shared revision, once the contract fence is confirmed to carry
/// `caller_operation_keys`. A reservation that cannot be written rolls the
/// change back like a failed evidence insert and is counted with them (I2);
/// a writer that committed the same key meanwhile is answered as step 1
/// answers it.
async fn reserve_caller_key(
    client: &deadpool_postgres::Object,
    caller: Option<&CallerOperation>,
    operation: &'static str,
) -> Result<Option<OperationReceipt>, RepositoryError> {
    let Some(caller) = caller else {
        return Ok(None);
    };
    let reservation = super::postgres_authority_events::reserve_bound_operation(client, caller)
        .await
        .map_err(|error| {
            super::postgres_authority_events::record_evidence_failure();
            reservation_failure(operation, &error)
        })?;
    match reservation {
        CallerKeyReservation::Reserved => Ok(None),
        CallerKeyReservation::OtherBinding => Err(caller_operation_conflict()),
        CallerKeyReservation::SameBinding => committed_receipt(client, caller).await.map(Some),
    }
}

/// The committed receipt of an exact retry, or a refusal when the
/// reservation has no evidence row.
async fn committed_receipt(
    client: &deadpool_postgres::Object,
    caller: &CallerOperation,
) -> Result<OperationReceipt, RepositoryError> {
    token_operation_receipt(client, caller)
        .await?
        .ok_or_else(|| {
            tracing::error!(
                "a caller operation is reserved without its service-token evidence row; the change is refused"
            );
            RepositoryError::new(RepositoryErrorKind::Unavailable, OPERATION_CALLER_OPERATION)
        })
}

/// The receipt of the issue or rotation `caller`'s key committed: its
/// evidence row for the key's action, never anything from the request and
/// never token material.
async fn token_operation_receipt(
    client: &tokio_postgres::Client,
    caller: &CallerOperation,
) -> Result<Option<OperationReceipt>, RepositoryError> {
    let row = client
        .query_opt(
            &format!(
                "SELECT token_id, new_version, \
                 to_char(committed_at AT TIME ZONE 'UTC', {TIMESTAMP_FORMAT}) \
                 FROM greengateway.service_token_change_evidence \
                 WHERE operation_id = $1::text::uuid AND action = $2"
            ),
            &[&caller.id().to_string(), &caller.action()],
        )
        .await
        .map_err(|error| classify_query(error, OPERATION_CALLER_OPERATION))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let revision: i64 = column(&row, 1, OPERATION_CALLER_OPERATION)?;
    Ok(Some(OperationReceipt {
        operation_id: caller.id().to_string(),
        operation: caller.action().to_owned(),
        resource_id: column(&row, 0, OPERATION_CALLER_OPERATION)?,
        revision: Some(revision),
        committed_at: column(&row, 2, OPERATION_CALLER_OPERATION)?,
    }))
}

/// Commit a keyed change's transaction, or roll it back: an exact retry
/// answered from its receipt wrote nothing and rolls back explicitly, as
/// every failure does.
async fn finish_keyed<T>(
    client: &deadpool_postgres::Object,
    operation: &'static str,
    outcome: Result<CallerOutcome<T>, RepositoryError>,
) -> Result<CallerOutcome<T>, RepositoryError> {
    match outcome {
        Ok(CallerOutcome::Committed(value)) => {
            finish(client, operation, Ok(CallerOutcome::Committed(value))).await
        }
        Ok(CallerOutcome::Replayed(receipt)) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Ok(CallerOutcome::Replayed(receipt))
        }
        Err(error) => finish(client, operation, Err(error)).await,
    }
}

/// COMMIT on success, ROLLBACK on failure. A future dropped between BEGIN
/// and here is covered by the pool's ROLLBACK-on-recycle (PR 8).
async fn finish<T>(
    client: &deadpool_postgres::Object,
    operation: &'static str,
    outcome: Result<T, RepositoryError>,
) -> Result<T, RepositoryError> {
    match outcome {
        Ok(value) => {
            client
                .batch_execute("COMMIT")
                .await
                .map_err(|error| classify_query(error, operation))?;
            Ok(value)
        }
        Err(error) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Err(error)
        }
    }
}

fn column<'a, T: FromSql<'a>>(
    row: &'a tokio_postgres::Row,
    index: usize,
    operation: &'static str,
) -> Result<T, RepositoryError> {
    row.try_get(index).map_err(|error| {
        tracing::error!(operation, error = %error, "service-token row did not decode");
        invalid_data(operation)
    })
}

fn classify_query(error: tokio_postgres::Error, operation: &'static str) -> RepositoryError {
    let kind = super::postgres::classify_postgres_error(&error);
    log_classified(operation, &error, RepositoryError::new(kind, operation))
}

fn invalid_data(operation: &'static str) -> RepositoryError {
    RepositoryError::new(RepositoryErrorKind::InvalidData, operation)
}

/// The shared token-format helpers report through the SQLite store's error
/// type; classify them the way the SQLite adapter does so both backends
/// answer the same client input the same way.
/// The trailing `RETURNING` column of `verify`: seconds the database clock
/// says remain before `expires_at`, or NULL without an expiry.
fn remaining_lifetime_from_row(
    row: &tokio_postgres::Row,
) -> Result<Option<std::time::Duration>, RepositoryError> {
    let seconds: Option<f64> = row.try_get(row.len() - 1).map_err(|_| {
        RepositoryError::new(
            crate::storage::RepositoryErrorKind::InvalidData,
            OPERATION_VERIFY,
        )
    })?;
    Ok(seconds.map(|seconds| std::time::Duration::from_secs_f64(seconds.max(0.0))))
}

fn map_helper_error(operation: &'static str, error: TokenStoreError) -> RepositoryError {
    let classified = match &error {
        // On create and list the only timestamps parsed are the caller's
        // (`expires_at`, the cursor's instant), so a parse failure names
        // the caller's parameter.
        TokenStoreError::TimeParse { context, .. }
            if operation == OPERATION_CREATE || operation == OPERATION_LIST =>
        {
            RepositoryError::invalid_parameter(operation, context)
        }
        TokenStoreError::InvalidCursor { parameter } => {
            RepositoryError::invalid_parameter(operation, parameter)
        }
        TokenStoreError::Random(_) => {
            RepositoryError::new(RepositoryErrorKind::Internal, operation)
        }
        _ => RepositoryError::new(RepositoryErrorKind::InvalidData, operation),
    };
    log_classified(operation, &error, classified)
}

// Silence the unused-import lint on the one trait object we only name in
// signatures.
fn _assert_to_sql(_: &dyn ToSql) {}

/// The operation label the import's writes and read-backs classify under.
const OPERATION_IMPORT: &str = "service_token_import";

/// Write the standalone deployment's service tokens into the caller's open
/// transaction (issue #241, PR 15, step 7).
///
/// This lives beside the store that owns the table for the reason
/// `insert_imported_policy_versions_in` and `import_connections_in` do: an
/// import writes the same rows a replica writes, and a second copy of that
/// knowledge somewhere else would drift from this one.
///
/// What makes it different from `create`:
///
/// - It NAMES the id, the hash, the prefix and every timestamp. `create`
///   mints all of them; an import must preserve them, because the hash is
///   what makes an already-issued token still verify after the cutover and
///   the id is what an operator's automation revokes by. The PLAINTEXT is
///   not involved: it never existed on disk, and nothing here could
///   reconstruct it.
/// - `revision` is SET to 1 explicitly rather than left to the column
///   default. The standalone table has no revision column at all, so there
///   is no source value to carry: 1 is the decision that an imported token
///   has been through no cluster-mode lifecycle write, which is exactly
///   what a `create` would leave and what an `If-Match: 1` must match.
/// - Every insert is `ON CONFLICT (id) DO NOTHING`, so a resumed import
///   writes nothing twice. A row whose id is present but whose HASH
///   differs is not repaired -- the caller's section-conflict check owns
///   that decision.
/// - It takes ONE shared security revision for the whole step and SETS the
///   resource's high-water mark to it, writing NO outbox rows: the import
///   runs before any replica serves this deployment, so there is nobody to
///   notify, and an outbox stream describing an import would replay as a
///   grant history the standalone deployment never had. Leaving the mark
///   at zero while the shared counter moved would instead leave this
///   resource permanently behind its authority.
pub(crate) async fn import_service_tokens_in(
    client: &deadpool_postgres::Object,
    tokens: &[crate::auth::tokens::ExportedServiceToken],
) -> Result<(i64, i64), RepositoryError> {
    if tokens.is_empty() {
        return Ok((0, 0));
    }
    let mut inserted = 0_i64;
    let security_revision = reserve_shared_revision(client, OPERATION_IMPORT).await?;
    for token in tokens {
        let affected = client
            .execute(
                r#"
                INSERT INTO greengateway.service_tokens (
                    id, token_hash, token_prefix, scopes_json, created_by, created_at,
                    expires_at, last_used_at, revoked_at, revision, security_revision, name
                ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6::text::timestamptz, $7::text::timestamptz,
                    $8::text::timestamptz, $9::text::timestamptz, 1, $10, $11
                )
                ON CONFLICT (id) DO NOTHING
                "#,
                &[
                    &token.id,
                    &token.token_hash,
                    &token.token_prefix,
                    &token.scopes_json,
                    &token.created_by,
                    &token.created_at,
                    &token.expires_at,
                    &token.last_used_at,
                    &token.revoked_at,
                    &security_revision,
                    &token.name,
                ],
            )
            .await
            .map_err(|error| classify_query(error, OPERATION_IMPORT))?;
        inserted += i64::try_from(affected).unwrap_or(i64::MAX);
    }
    client
        .execute(
            "UPDATE greengateway.service_token_state_revision SET last_revision = $1 \
             WHERE singleton",
            &[&security_revision],
        )
        .await
        .map_err(|error| classify_query(error, OPERATION_IMPORT))?;
    Ok((inserted, security_revision))
}

/// Every stored token as the import's validation pass compares it: the
/// same shape [`crate::auth::tokens::SqliteTokenStore::exported_tokens`]
/// returns, so the two sides of "token hashes equal" are one export shape
/// rather than two readings that could disagree.
///
/// Timestamps render exactly as [`select_columns`] renders them for the
/// admin surfaces, which is the rendering a standalone RFC 3339 timestamp
/// round-trips to; the validation compares INSTANTS through this rendering
/// rather than the source's text, because `timestamptz` does not keep the
/// source's offset spelling.
pub(crate) async fn exported_tokens(
    pool: &deadpool_postgres::Pool,
) -> Result<Vec<crate::auth::tokens::ExportedServiceToken>, RepositoryError> {
    let client = checkout(pool, CheckoutClass::Maintenance).await?;
    let sql = format!(
        "SELECT id, token_hash, token_prefix, scopes_json, created_by, \
         to_char(created_at AT TIME ZONE 'UTC', {f}), \
         to_char(expires_at AT TIME ZONE 'UTC', {f}), \
         to_char(last_used_at AT TIME ZONE 'UTC', {f}), \
         to_char(revoked_at AT TIME ZONE 'UTC', {f}), \
         name \
         FROM greengateway.service_tokens ORDER BY id",
        f = TIMESTAMP_FORMAT
    );
    Ok(client
        .query(sql.as_str(), &[])
        .await
        .map_err(|error| classify_query(error, OPERATION_IMPORT))?
        .iter()
        .map(|row| crate::auth::tokens::ExportedServiceToken {
            id: row.get(0),
            token_hash: row.get(1),
            token_prefix: row.get(2),
            scopes_json: row.get(3),
            created_by: row.get(4),
            created_at: row.get(5),
            expires_at: row.get(6),
            last_used_at: row.get(7),
            revoked_at: row.get(8),
            name: row.get(9),
        })
        .collect())
}
