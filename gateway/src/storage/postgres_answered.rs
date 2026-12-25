//! Which pooled connections need no check before their next use.
//!
//! A connection may come back to the pool with a transaction still open,
//! because a dropped request future runs neither `COMMIT` nor `ROLLBACK`, or
//! with a server behind it that no longer answers. So the pool runs
//! [`RECYCLE_STATEMENT`](super::postgres::RECYCLE_STATEMENT) before it hands a
//! connection out again. That is a round trip, and the reads a request is
//! decided by are single statements: checking cost as much as asking.
//!
//! A store call made through [`autocommit_operation`] leaves neither problem
//! behind. Each of its statements commits by itself, and the server has just
//! answered the last one. The connection is noted as answered, and a checkout
//! within [`ANSWER_STAYS_FRESH`] skips the statement. Everything else is
//! checked as before: a note is made only when the call succeeds, and the next
//! checkout removes it, so a call that failed, was dropped or did not go
//! through here never leaves one. The audit append, which does open a
//! transaction, makes the note with [`note_committed`] once its `COMMIT` has
//! been answered.
//!
//! Skipping the check also skips its time limit, which is what noticed a
//! server that had gone silent. [`autocommit_operation`] therefore puts a limit
//! on the call itself.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, LazyLock, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};

use deadpool_postgres::{ClientWrapper, Pool, StatementCache};

use super::{postgres::timed_operation, RepositoryError, RepositoryErrorKind};

/// How long an answer vouches for the server behind a connection. Busy pools
/// hand connections out far more often than this, and idle ones do not miss
/// the round trip.
const ANSWER_STAYS_FRESH: Duration = Duration::from_secs(1);

struct Connection {
    /// The connection's own statement cache, which is unique to it. Holding
    /// it weakly keeps its address from being used again while this entry
    /// exists.
    identity: Weak<StatementCache>,
    call_limit: Duration,
    answered: Option<Instant>,
}

static CONNECTIONS: LazyLock<Mutex<HashMap<usize, Connection>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn connections() -> MutexGuard<'static, HashMap<usize, Connection>> {
    CONNECTIONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn key(client: &ClientWrapper) -> usize {
    Arc::as_ptr(&client.statement_cache) as usize
}

/// Remember a new connection of a pool whose calls may take `call_limit`.
pub(super) fn register(client: &ClientWrapper, call_limit: Duration) {
    let mut connections = connections();
    connections.retain(|_, connection| connection.identity.strong_count() > 0);
    connections.insert(
        key(client),
        Connection {
            identity: Arc::downgrade(&client.statement_cache),
            call_limit,
            answered: None,
        },
    );
}

/// Whether `client` answered an autocommit call a moment ago and nothing has
/// used it since. Asking uses the note up.
pub(crate) fn take_answer(client: &ClientWrapper) -> bool {
    connections()
        .get_mut(&key(client))
        .and_then(|connection| connection.answered.take())
        .is_some_and(|answered| answered.elapsed() < ANSWER_STAYS_FRESH)
}

/// Check every idle connection of `pool` before its next use. A database that
/// just dropped one connection has probably dropped the others, whatever they
/// answered before.
pub(super) fn forget_answers(pool: &Pool) {
    pool.retain(|client, _| {
        take_answer(client);
        true
    });
}

/// [`timed_operation`] for a call whose every statement commits by itself.
///
/// `call` must not open a transaction on `client`, and neither may the caller
/// afterwards: the next checkout may trust that none is open. It must not
/// change a session setting either, which no checkout undoes.
///
/// The call is ended as a [`RepositoryErrorKind::Timeout`] when the server
/// answers later than its own statement timeout and a connect timeout allow.
pub(crate) async fn autocommit_operation<T, F>(
    operation: &'static str,
    client: &ClientWrapper,
    call: F,
) -> Result<T, RepositoryError>
where
    F: Future<Output = Result<T, RepositoryError>>,
{
    let limit = connections().get_mut(&key(client)).map(|connection| {
        connection.answered = None;
        connection.call_limit
    });
    let result = timed_operation(operation, async {
        match limit {
            Some(limit) => tokio::time::timeout(limit, call).await.unwrap_or_else(|_| {
                Err(RepositoryError::new(
                    RepositoryErrorKind::Timeout,
                    operation,
                ))
            }),
            None => call.await,
        }
    })
    .await;
    if result.is_ok() {
        note_answered(client);
    }
    result
}

fn note_answered(client: &ClientWrapper) {
    if let Some(connection) = connections().get_mut(&key(client)) {
        connection.answered = Some(Instant::now());
    }
}

/// Spare the next checkout its check because `client`'s transaction has just
/// ended: the server answered its `COMMIT` without an error. As with an
/// autocommit call, the caller opens no other transaction on `client`
/// afterwards and has changed no session setting.
pub(crate) fn note_committed(client: &ClientWrapper) {
    note_answered(client);
}

#[cfg(test)]
#[path = "postgres_answered_tests.rs"]
mod tests;
