//! Waiting out a short outage of the database.
//!
//! Cluster mode decides every request against PostgreSQL, so a request that
//! finds it gone can only be refused. A restart of the database takes a few
//! seconds, and refusing at once turned each of those seconds into a `503`
//! for every caller. Here the caller waits for the database instead, and is
//! then decided by it as if it had arrived a moment later.
//!
//! What keeps that safe and bounded:
//!
//! - **Nothing is decided while waiting.** A wait ends in the same store call
//!   being made again, or in the refusal the caller would have had anyway.
//!   There is no cached answer and no allow.
//! - **The time counts from the start of the outage**, not from each caller.
//!   Once `DATABASE_OUTAGE_WAIT_MS` has passed every caller is refused at
//!   once, so a database that is really gone never builds a queue.
//! - **The number of waiting requests is bounded** ([`MAX_WAITING`]).
//! - **One waiter asks.** The others wait for its answer, so a restarting
//!   server is not met by a connection attempt per held request.
//!
//! Only [`RepositoryErrorKind::Unavailable`] is an outage: a refused or
//! dropped connection, or a server that is starting or stopping. A timeout is
//! not. It may be a full pool or a slow statement, where waiting longer would
//! add to the load that caused it.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};

use deadpool_postgres::{Pool, Timeouts};
use tokio::time::Instant;

use super::{postgres_answered::forget_answers, RepositoryError, RepositoryErrorKind};

/// The most requests one replica holds at a time. Each one keeps its
/// connection and its headers in memory; past this, a request is refused.
const MAX_WAITING: usize = 2_048;

/// The pause between two attempts to reach the database.
const PROBE_INTERVAL: Duration = Duration::from_millis(50);

/// The bound on one attempt, so an attempt that hangs on an address nobody
/// answers does not outlast the outage.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// How often one call is made again. A call can lose its connection a second
/// time while the server is still stopping; one that keeps failing against a
/// database that answers is not suffering an outage.
const MAX_WAITS_PER_CALL: u8 = 4;

/// The `outcome` labels of [`crate::metrics::DATABASE_OUTAGE_WAITS_TOTAL`].
pub(crate) const OUTAGE_WAIT_OUTCOMES: [&str; 2] = [ANSWERED, REFUSED];

pub(crate) fn record_wait_outcome(outcome: &'static str) {
    ::metrics::counter!(crate::metrics::DATABASE_OUTAGE_WAITS_TOTAL, "outcome" => outcome)
        .increment(1);
}
const ANSWERED: &str = "answered";
const REFUSED: &str = "refused";

/// One process's view of whether its database answers, shared by every store
/// on the pool that waits.
pub(crate) struct DatabaseOutage {
    pool: Pool,
    window: Duration,
    /// When the current outage was first noticed; `None` while the database
    /// answers.
    since: Mutex<Option<Instant>>,
    /// `since.is_some()`, readable by every request without the lock.
    out: AtomicBool,
    /// Whether the current outage has been logged. A single lost connection
    /// is over before the first attempt fails and is not.
    announced: AtomicBool,
    /// Held by the waiter that asks.
    asking: tokio::sync::Mutex<()>,
    waiting: AtomicUsize,
}

impl DatabaseOutage {
    pub(crate) fn new(pool: Pool, window: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            window,
            since: Mutex::new(None),
            out: AtomicBool::new(false),
            announced: AtomicBool::new(false),
            asking: tokio::sync::Mutex::new(()),
            waiting: AtomicUsize::new(0),
        })
    }

    /// Whether the database came back while the caller waited. `false` is the
    /// caller's cue to refuse: the outage outlasted its window, too many
    /// requests already wait, or waiting is turned off.
    pub(crate) async fn wait_for_request(&self) -> bool {
        let answered = match WaitingRequest::enter(&self.waiting) {
            Some(_place) => self.wait().await,
            None => false,
        };
        record_wait_outcome(if answered { ANSWERED } else { REFUSED });
        answered
    }

    /// [`Self::wait_for_request`] for a caller there is one of, which takes
    /// no place among the requests and is not counted with them.
    pub(crate) async fn wait(&self) -> bool {
        if self.window.is_zero() {
            return false;
        }
        let deadline = self.begin() + self.window;
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::timeout_at(deadline, async {
            let _asking = self.asking.lock().await;
            while self.is_out() {
                if self.database_answers().await {
                    self.answered();
                    break;
                }
                if !self.announced.swap(true, Ordering::AcqRel) {
                    tracing::warn!(
                        wait_ms = self.window.as_millis() as u64,
                        "the database stopped answering; holding requests while it may be restarting"
                    );
                }
                tokio::time::sleep(PROBE_INTERVAL).await;
            }
        })
        .await
        .is_ok()
    }

    /// Whether the database is known not to answer.
    pub(crate) fn is_out(&self) -> bool {
        self.out.load(Ordering::Acquire)
    }

    /// The database answered a call: any outage is over, and the next failure
    /// starts a window of its own.
    pub(crate) fn answered(&self) {
        if !self.is_out() {
            return;
        }
        let since = {
            let mut since = self.since();
            self.out.store(false, Ordering::Release);
            since.take()
        };
        if let Some(since) = since {
            if self.announced.swap(false, Ordering::AcqRel) {
                tracing::info!(
                    outage_ms = since.elapsed().as_millis() as u64,
                    "the database answers again"
                );
            }
        }
    }

    /// When the current outage began: now, if this is the first sign of it.
    ///
    /// The first sign also ends the pool's trust in recent answers. Otherwise
    /// a dead connection could be handed out unchecked, to a probe that would
    /// take it for an answer or to the call that is made again.
    fn begin(&self) -> Instant {
        let mut since = self.since();
        let began = *since.get_or_insert_with(|| {
            forget_answers(&self.pool);
            Instant::now()
        });
        self.out.store(true, Ordering::Release);
        began
    }

    /// A checkout is the question: the pool opens a connection, or runs its
    /// recycle statement on one it has.
    async fn database_answers(&self) -> bool {
        let configured = self.pool.timeouts();
        let bound = |limit: Option<Duration>| {
            Some(limit.map_or(PROBE_TIMEOUT, |limit| limit.min(PROBE_TIMEOUT)))
        };
        self.pool
            .timeout_get(&Timeouts {
                wait: bound(configured.wait),
                create: bound(configured.create),
                recycle: bound(configured.recycle),
            })
            .await
            .is_ok()
    }

    fn since(&self) -> MutexGuard<'_, Option<Instant>> {
        // One assignment happens under this lock, so there is no broken state
        // a panic could have left behind.
        self.since
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A request's place among those waiting, given up on drop, which is also how
/// a request whose client hung up leaves.
struct WaitingRequest<'a>(&'a AtomicUsize);

impl<'a> WaitingRequest<'a> {
    fn enter(waiting: &'a AtomicUsize) -> Option<Self> {
        waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_WAITING).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(waiting))
    }
}

impl Drop for WaitingRequest<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One store call that is made again when an outage it met has ended.
///
/// Only for calls that are safe to repeat after a connection was lost with
/// the answer: reads, and writes that repeating can only make stricter.
pub(crate) struct OutageRetry<'a> {
    outage: Option<&'a DatabaseOutage>,
    waits: u8,
}

impl<'a> OutageRetry<'a> {
    /// `None` never repeats: the store was built without an outage to wait
    /// for, as the operator commands and most tests build it.
    pub(crate) fn new(outage: Option<&'a Arc<DatabaseOutage>>) -> Self {
        Self {
            outage: outage.map(Arc::as_ref),
            waits: 0,
        }
    }

    /// Whether to make the call again, after waiting for the database if
    /// `result` says it was unavailable.
    pub(crate) async fn again<T>(&mut self, result: &Result<T, RepositoryError>) -> bool {
        let Some(outage) = self.outage else {
            return false;
        };
        match result {
            Ok(_) => {
                outage.answered();
                false
            }
            Err(error)
                if error.kind() == RepositoryErrorKind::Unavailable
                    && self.waits < MAX_WAITS_PER_CALL =>
            {
                self.waits += 1;
                outage.wait_for_request().await
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
#[path = "postgres_outage_tests.rs"]
mod tests;
