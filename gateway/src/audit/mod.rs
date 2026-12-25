//! Audit event primitives and asynchronous emission.

use std::{
    fmt, io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc, Mutex, MutexGuard,
    },
    thread,
    time::{Duration, Instant},
};

use crate::config::{AuditDurability, Config};

pub(crate) mod chain;
pub mod durable;
pub mod event;
/// The cluster-mode audit of record (issue #11, PR 3), on the same
/// `postgres` feature as the store it writes through.
#[cfg(feature = "postgres")]
pub mod postgres_sink;
pub mod query;
pub mod redact;
pub mod sink;
pub mod sqlite_sink;

pub use durable::{AuditReceipt, AuditUnavailable, DurableAck};
pub use event::{Actor, AuditEvent};
pub use sink::AuditSink;

pub type AuditEventSender = tokio::sync::broadcast::Sender<AuditEvent>;

pub const AUDIT_EVENTS_DROPPED_TOTAL: &str = "audit_events_dropped_total";
pub const AUDIT_SQLITE_FLUSH_ERRORS_TOTAL: &str = "audit_sqlite_flush_errors_total";

/// The `reason` values of [`AUDIT_EVENTS_DROPPED_TOTAL`] this module and the
/// local sinks emit; the PostgreSQL sink adds its own
/// `POSTGRES_DROP_REASON`. Every emitter names one of these
/// constants, so the list is the label's whole vocabulary, and the recorder
/// seeds each at `0` on install: `GreenGatewayAuditLoss` pages on
/// `increase(...) > 0`, which cannot see the first drop of a series that did
/// not exist before it.
pub(crate) const DROP_REASON_CLOSED: &str = "closed";
pub(crate) const DROP_REASON_FULL: &str = "full";
pub(crate) const DROP_REASON_CONTROL_FULL: &str = "control_full";
pub(crate) const DROP_REASON_DISCONNECTED: &str = "disconnected";
pub(crate) const DROP_REASON_SINK_ERROR: &str = "sink_error";
pub(crate) const DROP_REASON_SQLITE: &str = "sqlite";
pub(crate) const LOCAL_DROP_REASONS: [&str; 6] = [
    DROP_REASON_CLOSED,
    DROP_REASON_FULL,
    DROP_REASON_CONTROL_FULL,
    DROP_REASON_DISCONNECTED,
    DROP_REASON_SINK_ERROR,
    DROP_REASON_SQLITE,
];

/// The writer channel's bound; also the PostgreSQL sink's buffer bound, so
/// the sink can hold at most what the queue feeding it can hold.
pub(crate) const AUDIT_CHANNEL_CAPACITY: usize = 8192;
const AUDIT_CONTROL_RESERVE: usize = 8;

/// How long the writer keeps gathering queued records before it commits the
/// required ones it holds. It gathers only what is already queued, so this
/// matters only when the queue never runs dry.
pub(crate) const MAX_COMMIT_HOLD: Duration = Duration::from_millis(2);
const AUDIT_NORMAL_CAPACITY: usize = AUDIT_CHANNEL_CAPACITY - AUDIT_CONTROL_RESERVE;

/// The two outcomes [`record_flush_outcome`] reports, and the whole
/// vocabulary of `greengateway_audit_flush_total`'s `outcome` label.
///
/// Declared as a list because the registry label audit
/// (`the_ha_metric_registry_never_labels_by_a_caller_influenced_value`)
/// checks the rendered label against it; the emitter itself picks between
/// the two constants directly, so nothing but the audit reads the array.
#[cfg_attr(not(test), allow(dead_code))]
pub const AUDIT_FLUSH_OUTCOMES: [&str; 2] = [FLUSH_SUCCESS, FLUSH_FAILURE];
pub(crate) const FLUSH_SUCCESS: &str = "success";
pub(crate) const FLUSH_FAILURE: &str = "failure";

/// Count one durable flush of a sink's buffer (issue #241, PR 14).
///
/// A flush is the moment accepted events become recoverable, so the
/// failure count is the number of times a batch the gateway had already
/// told a caller it recorded was in fact lost. Only the outcome is a
/// label: the error's text goes to the log and its operation to
/// `audit_sqlite_flush_errors_total`.
/// The queue gauges, split from the [`AuditLog`] that owns the values so
/// the registry label audit (`metrics.rs`) can drive the real emitter
/// without starting a writer thread. None of the three carries a label:
/// there is one audit writer per process, and the process is what a
/// scrape target already identifies.
pub(crate) fn record_queue_gauges(depth: usize, capacity: usize, oldest_age: Duration) {
    ::metrics::gauge!(crate::metrics::AUDIT_QUEUE_DEPTH).set(depth as f64);
    ::metrics::gauge!(crate::metrics::AUDIT_QUEUE_CAPACITY).set(capacity as f64);
    ::metrics::gauge!(crate::metrics::AUDIT_QUEUE_OLDEST_AGE_SECONDS).set(oldest_age.as_secs_f64());
}

pub(crate) fn record_flush_outcome(succeeded: bool) {
    let outcome = if succeeded {
        FLUSH_SUCCESS
    } else {
        FLUSH_FAILURE
    };
    ::metrics::counter!(crate::metrics::AUDIT_FLUSH_TOTAL, "outcome" => outcome).increment(1);
}

#[derive(Clone)]
pub struct AuditLog {
    inner: Arc<AuditLogInner>,
}

struct AuditLogInner {
    sink: Arc<dyn AuditSink>,
    tx: Mutex<Option<SyncSender<QueuedEvent>>>,
    writer: Mutex<Option<thread::JoinHandle<Result<(), String>>>>,
    closed: AtomicBool,
    queued: Arc<AtomicUsize>,
    /// Events refused admission since boot, for the same reasons
    /// `audit_events_dropped_total` counts. The metric is a counter in the
    /// Prometheus registry and cannot be read back in-process; the admin
    /// status view needs the number, so it is kept here too and both are
    /// incremented in one place ([`AuditLog::note_dropped`]).
    dropped: Arc<AtomicU64>,
    /// When the event the writer is currently delivering was enqueued, or
    /// `None` while the writer is idle. It is the oldest event in the
    /// system: the channel is FIFO and the writer takes one at a time, so
    /// its age is how far behind a stalled sink has fallen -- the number
    /// `queued` alone cannot tell you, because a sink stuck on a single
    /// event has an empty queue behind it.
    in_flight_since: Arc<Mutex<Option<Instant>>>,
    /// The deadline of the drain that closed admission, stamped by
    /// `close_and_drain` before it closes the channel so the writer finds
    /// it when the channel runs dry and hands it to the sink's terminal
    /// flush. `None` when the channel closed for any other reason (the log
    /// was dropped), in which case the sink flushes under its own bound.
    drain_deadline: Arc<Mutex<Option<Instant>>>,
    /// `AUDIT_DURABILITY` (issue #425): whether [`AuditLog::record`] waits
    /// for the audit store of record or only queues.
    durability: AuditDurability,
    /// How long a required record may take to commit before its receipt
    /// fails (`AUDIT_DURABILITY_TIMEOUT_MS`).
    durable_timeout: Duration,
    /// Whether the last confirmed receipt failed, so the start and the end
    /// of a refusal episode are logged once each rather than once per
    /// refused request.
    refusing: AtomicBool,
}

/// One event on its way to the writer, stamped when it was admitted. A
/// required record carries the acknowledgement its durable sink reports on.
struct QueuedEvent {
    enqueued_at: Instant,
    event: AuditEvent,
    ack: Option<DurableAck>,
}

/// Record (or clear) the enqueue instant of the event the writer holds.
/// Written only by the writer thread; a poisoned lock is recovered rather
/// than propagated, because losing the age of one event must never stop
/// audit delivery.
fn set_in_flight(slot: &Mutex<Option<Instant>>, since: Option<Instant>) {
    *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = since;
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AuditDrainError {
    Timeout,
    WriterPanicked,
    Sink(String),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AuditControlError {
    Closed,
    Full,
    Disconnected,
}

impl fmt::Display for AuditDrainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(formatter, "audit drain exceeded its configured timeout"),
            Self::WriterPanicked => write!(formatter, "audit writer thread panicked"),
            Self::Sink(error) => write!(formatter, "audit sink flush failed: {error}"),
        }
    }
}

impl std::error::Error for AuditDrainError {}

impl fmt::Display for AuditControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(formatter, "audit admission is closed"),
            Self::Full => write!(formatter, "reserved audit control capacity is exhausted"),
            Self::Disconnected => write!(formatter, "audit writer is unavailable"),
        }
    }
}

impl std::error::Error for AuditControlError {}

impl AuditLogInner {
    fn tx_guard(&self) -> MutexGuard<'_, Option<SyncSender<QueuedEvent>>> {
        self.tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn writer_guard(&self) -> MutexGuard<'_, Option<thread::JoinHandle<Result<(), String>>>> {
        self.writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl AuditLog {
    /// A best-effort log, as most tests want it: [`Self::record`] queues and
    /// never waits.
    #[cfg(test)]
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self::try_new_with_durability(
            sink,
            AuditDurability::BestEffort,
            Duration::from_millis(crate::config::DEFAULT_AUDIT_DURABILITY_TIMEOUT_MS),
        )
        .expect("audit writer thread should start")
    }

    /// A log whose request-path records wait for `sink`'s durable member
    /// (`AUDIT_DURABILITY=required`), bounded by `timeout`.
    #[cfg(test)]
    pub fn new_required(sink: Arc<dyn AuditSink>, timeout: Duration) -> Self {
        Self::try_new_with_durability(sink, AuditDurability::Required, timeout)
            .expect("a required audit log over a durable sink should start")
    }

    /// A log in the given durability mode. Required durability over a sink
    /// with no durable member is refused here as well as by the builder: a
    /// receipt nothing could ever settle would refuse every request, and a
    /// configuration that does that is a startup error, not an outage.
    pub fn try_new_with_durability(
        sink: Arc<dyn AuditSink>,
        durability: AuditDurability,
        durable_timeout: Duration,
    ) -> io::Result<Self> {
        if durability == AuditDurability::Required && !sink.is_durable() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AUDIT_DURABILITY=required needs a durable audit store, and the configured \
                 audit sinks include none",
            ));
        }
        let (tx, rx) = mpsc::sync_channel::<QueuedEvent>(AUDIT_CHANNEL_CAPACITY);
        let queued = Arc::new(AtomicUsize::new(0));
        let in_flight_since = Arc::new(Mutex::new(None));
        let drain_deadline = Arc::new(Mutex::new(None));
        let writer_queued = Arc::clone(&queued);
        let writer_in_flight = Arc::clone(&in_flight_since);
        let writer_drain_deadline = Arc::clone(&drain_deadline);
        let backlog_sink = Arc::clone(&sink);
        let writer = thread::Builder::new()
            .name("audit-log-writer".to_owned())
            .spawn(move || {
                // When the oldest required record not yet committed reached
                // the sink. Records already queued behind it join its commit
                // instead of each taking one of their own.
                let mut holding_since: Option<Instant> = None;
                loop {
                    let next = match rx.try_recv() {
                        Ok(next) => next,
                        Err(_) => {
                            if holding_since.take().is_some() {
                                sink.commit_waiting();
                                set_in_flight(&writer_in_flight, None);
                            }
                            let Ok(next) = rx.recv() else { break };
                            next
                        }
                    };
                    let QueuedEvent {
                        enqueued_at,
                        event,
                        ack,
                    } = next;
                    writer_queued.fetch_sub(1, Ordering::AcqRel);
                    if holding_since.is_none() {
                        set_in_flight(&writer_in_flight, Some(enqueued_at));
                    }
                    match ack {
                        Some(ack) => {
                            sink.emit_durable(&event, ack);
                            holding_since.get_or_insert_with(Instant::now);
                        }
                        None => sink.emit(&event),
                    }
                    if holding_since.is_some_and(|since| since.elapsed() >= MAX_COMMIT_HOLD) {
                        sink.commit_waiting();
                        holding_since = None;
                    }
                    if holding_since.is_none() {
                        set_in_flight(&writer_in_flight, None);
                    }
                }
                // The terminal flush at shutdown, counted like every other
                // one: a gateway whose last flush failed lost the tail of
                // its audit record, and that is the run where knowing it
                // matters most. It runs under the drain's own deadline when
                // a drain closed the channel (`close_and_drain` stamps it
                // before closing), so a sink that bounds its flush gives up
                // when the drain does rather than after it.
                let deadline = *writer_drain_deadline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let flushed = match deadline {
                    Some(deadline) => sink.flush_by(deadline),
                    None => sink.flush(),
                };
                record_flush_outcome(flushed.is_ok());
                flushed
            })
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("failed to spawn audit writer thread: {error}"),
                )
            })?;

        Ok(Self {
            inner: Arc::new(AuditLogInner {
                sink: backlog_sink,
                tx: Mutex::new(Some(tx)),
                writer: Mutex::new(Some(writer)),
                closed: AtomicBool::new(false),
                queued,
                dropped: Arc::new(AtomicU64::new(0)),
                in_flight_since,
                drain_deadline,
                durability,
                durable_timeout,
                refusing: AtomicBool::new(false),
            }),
        })
    }

    /// Whether request-path decision records wait for the audit store of
    /// record (`AUDIT_DURABILITY=required`).
    #[cfg(test)]
    pub fn requires_durability(&self) -> bool {
        self.inner.durability == AuditDurability::Required
    }

    /// Events waiting in the writer's channel.
    pub fn queue_depth(&self) -> usize {
        self.inner
            .queued
            .load(Ordering::Acquire)
            .saturating_add(self.inner.sink.backlog().depth)
    }

    /// Total capacity across the input channel and asynchronous sink buffers.
    /// The input channel still reserves [`AUDIT_CONTROL_RESERVE`] slots for
    /// lifecycle events; sink deliveries are counted separately.
    pub fn queue_capacity(&self) -> usize {
        AUDIT_CHANNEL_CAPACITY.saturating_add(self.inner.sink.backlog().capacity)
    }

    /// How long the oldest event the writer has not finished delivering
    /// has been waiting, or zero when the writer is idle.
    pub fn oldest_queued_age(&self) -> Duration {
        self.inner
            .in_flight_since
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map(|since| Instant::now().saturating_duration_since(since))
            .unwrap_or_default()
            .max(self.inner.sink.backlog().oldest_age)
    }

    /// Admission failures plus asynchronous sink delivery losses since boot.
    pub fn dropped_total(&self) -> u64 {
        self.inner
            .dropped
            .load(Ordering::Acquire)
            .saturating_add(self.inner.sink.backlog().dropped)
    }

    /// Publish the writer queue's shape as gauges (issue #241, PR 14).
    ///
    /// Called when `/metrics` is scraped rather than from the writer
    /// thread: the writer is a blocking consumer, so publishing from it
    /// would sample only the instants it happens to be awake -- exactly
    /// the instants a backlog is being drained rather than accumulating.
    pub(crate) fn publish_queue_gauges(&self) {
        record_queue_gauges(
            self.queue_depth(),
            self.queue_capacity(),
            self.oldest_queued_age(),
        );
    }

    /// Count one refused event, in the metric and in the in-process
    /// counter, so the two can never disagree about a drop.
    fn note_dropped(&self, reason: &'static str) {
        self.inner.dropped.fetch_add(1, Ordering::AcqRel);
        ::metrics::counter!(AUDIT_EVENTS_DROPPED_TOTAL, "reason" => reason).increment(1);
    }

    // A `postgres` build's `main` goes through `from_config_with_durable_store`;
    // this is the feature-off entry point, and what the tests build with.
    #[cfg_attr(all(feature = "postgres", not(test)), allow(dead_code))]
    pub fn from_config(
        config: &Config,
    ) -> Result<(Self, AuditEventSender), Box<dyn std::error::Error>> {
        let (sink, broadcast_sender) = sink::build_sink_from_config(config)?;
        Ok((Self::from_configured_sink(config, sink)?, broadcast_sender))
    }

    fn from_configured_sink(config: &Config, sink: Arc<dyn AuditSink>) -> io::Result<Self> {
        Self::try_new_with_durability(
            sink,
            config.audit_durability,
            Duration::from_millis(config.audit_durability_timeout_ms),
        )
    }

    /// [`Self::from_config`] with cluster mode's durable audit sink
    /// (issue #11, PR 3): `Some` registers a [`postgres_sink::PostgresSink`]
    /// over the given store beside the configured sinks, `None` builds
    /// exactly what `from_config` builds. Production passes the store the
    /// replica already built for its SSE and discovery readers.
    #[cfg(feature = "postgres")]
    pub fn from_config_with_durable_store(
        config: &Config,
        durable: Option<postgres_sink::PostgresSinkConfig>,
    ) -> Result<(Self, AuditEventSender), Box<dyn std::error::Error>> {
        let (sink, broadcast_sender) =
            sink::build_sink_from_config_with_durable_store(config, durable)?;
        Ok((Self::from_configured_sink(config, sink)?, broadcast_sender))
    }

    /// Queue an audit event for best-effort background emission.
    ///
    /// This method never blocks the caller. Under extreme load, if the bounded
    /// audit channel is full or the writer thread is unavailable, the event is
    /// dropped and `audit_events_dropped_total` is incremented. Dropping audit
    /// events is preferable to stalling request handling on blocking stdout or
    /// file I/O.
    pub fn emit(&self, event: AuditEvent) {
        if let Err(reason) = self.admit(event, None) {
            self.note_dropped(reason);
        }
    }

    /// Record a request-path decision and hand back the receipt to confirm
    /// before acting on it (issue #425).
    ///
    /// Best effort, this is [`Self::emit`] and the receipt is already
    /// settled. Required, the event travels with an acknowledgement that the
    /// durable sink reports once its transaction commits or fails, and the
    /// receipt waits for that report until `AUDIT_DURABILITY_TIMEOUT_MS`
    /// from now. An event the writer does not admit is counted on
    /// `audit_events_dropped_total` exactly as `emit` counts it, and its
    /// receipt fails at once. Either way this never blocks: the waiting
    /// happens in [`Self::confirm`].
    pub fn record(&self, event: AuditEvent) -> AuditReceipt {
        if self.inner.durability == AuditDurability::BestEffort {
            self.emit(event);
            return AuditReceipt::settled();
        }
        let (ack, outcome) = DurableAck::channel();
        match self.admit(event, Some(ack)) {
            Ok(()) => AuditReceipt::pending(outcome, self.inner.durable_timeout),
            Err(reason) => {
                self.note_dropped(reason);
                AuditReceipt::refused(AuditUnavailable::Admission)
            }
        }
    }

    /// Wait for a receipt from [`Self::record`]. `Err` means the decision
    /// it records is not durable and must not be acted on: the caller
    /// refuses the request instead. Each failure is counted on
    /// `greengateway_audit_durability_refusals_total`; the first of a run of
    /// failures, and the first success after one, are logged.
    pub async fn confirm(&self, receipt: AuditReceipt) -> Result<(), AuditUnavailable> {
        if receipt.is_settled() {
            return Ok(());
        }
        let outcome = receipt.outcome().await;
        match outcome {
            Ok(()) => {
                if self.inner.refusing.swap(false, Ordering::AcqRel) {
                    tracing::info!(
                        "audit records are being durably recorded again; requests are served"
                    );
                }
            }
            Err(reason) => {
                durable::record_durability_refusal(reason);
                if !self.inner.refusing.swap(true, Ordering::AcqRel) {
                    tracing::error!(
                        reason = reason.as_str(),
                        error = %reason,
                        "audit records cannot be durably recorded; refusing requests until they can"
                    );
                }
            }
        }
        outcome
    }

    /// Admit one event to the writer's channel, keeping the reserve for
    /// lifecycle events. `Err` is the `audit_events_dropped_total` reason
    /// the caller counts.
    fn admit(&self, event: AuditEvent, ack: Option<DurableAck>) -> Result<(), &'static str> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(DROP_REASON_CLOSED);
        }
        let tx = self.inner.tx_guard();
        let Some(tx) = tx.as_ref() else {
            return Err(DROP_REASON_CLOSED);
        };
        if self.inner.queued.load(Ordering::Acquire) >= AUDIT_NORMAL_CAPACITY {
            return Err(DROP_REASON_FULL);
        }
        self.inner.queued.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(QueuedEvent {
            enqueued_at: Instant::now(),
            event,
            ack,
        }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.inner.queued.fetch_sub(1, Ordering::AcqRel);
                Err(DROP_REASON_FULL)
            }
            Err(TrySendError::Disconnected(_)) => {
                self.inner.queued.fetch_sub(1, Ordering::AcqRel);
                Err(DROP_REASON_DISCONNECTED)
            }
        }
    }

    /// Queue a lifecycle/control event using capacity reserved from ordinary
    /// request traffic. Success acknowledges ordered admission to the same
    /// writer queue used by normal events; `close_and_drain` provides the
    /// durable completion acknowledgement.
    pub fn emit_control(&self, event: AuditEvent) -> Result<(), AuditControlError> {
        if self.inner.closed.load(Ordering::Acquire) {
            self.note_dropped(DROP_REASON_CLOSED);
            return Err(AuditControlError::Closed);
        }
        let tx = self.inner.tx_guard();
        let Some(tx) = tx.as_ref() else {
            self.note_dropped(DROP_REASON_CLOSED);
            return Err(AuditControlError::Closed);
        };
        self.inner.queued.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(QueuedEvent {
            enqueued_at: Instant::now(),
            event,
            ack: None,
        }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.inner.queued.fetch_sub(1, Ordering::AcqRel);
                self.note_dropped(DROP_REASON_CONTROL_FULL);
                Err(AuditControlError::Full)
            }
            Err(TrySendError::Disconnected(_)) => {
                self.inner.queued.fetch_sub(1, Ordering::AcqRel);
                self.note_dropped(DROP_REASON_DISCONNECTED);
                Err(AuditControlError::Disconnected)
            }
        }
    }

    /// Close audit admission and wait for the writer to deliver every queued
    /// event in order. The timeout bounds slow or stuck sinks during process
    /// shutdown.
    pub async fn close_and_drain(&self, timeout: Duration) -> Result<(), AuditDrainError> {
        // The deadline is stamped BEFORE the channel closes: the writer
        // reads it only once `recv` fails, which cannot happen until the
        // sender below is dropped, so it always sees the drain's deadline
        // rather than a flush of its own. The first drain's deadline is the
        // one that counts; a second call finds no writer and returns.
        let deadline = Instant::now() + timeout;
        {
            let mut stamped = self
                .inner
                .drain_deadline
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if stamped.is_none() {
                *stamped = Some(deadline);
            }
        }
        self.inner.closed.store(true, Ordering::Release);
        drop(self.inner.tx_guard().take());
        let writer = self.inner.writer_guard().take();
        let Some(writer) = writer else {
            return Ok(());
        };

        tokio::task::spawn_blocking(move || {
            while !writer.is_finished() {
                if Instant::now() >= deadline {
                    return Err(AuditDrainError::Timeout);
                }
                thread::sleep(Duration::from_millis(5));
            }
            match writer.join() {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(AuditDrainError::Sink(error)),
                Err(_) => Err(AuditDrainError::WriterPanicked),
            }
        })
        .await
        .map_err(|_| AuditDrainError::WriterPanicked)?
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{mpsc, Arc, Mutex},
        time::{Duration, Instant},
    };

    use serde_json::json;

    use super::*;
    use crate::audit::sink::tests::{CaptureSink, DurableBehaviour, DurableCaptureSink};

    #[test]
    fn audit_log_emits_to_sink_asynchronously() {
        let capture = CaptureSink::new();
        let audit_log = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);

        audit_log.emit(test_event("audit.async"));

        assert_eventually(Duration::from_secs(1), || capture.len() == 1);
        assert_eq!(capture.events()[0].event_type, "audit.async");
    }

    #[test]
    fn emit_does_not_block_or_panic_when_channel_is_full() {
        let (release_tx, release_rx) = mpsc::channel();
        let audit_log = AuditLog::new(Arc::new(BlockingSink {
            release_rx: Mutex::new(release_rx),
        }) as Arc<dyn AuditSink>);
        let event = test_event("audit.burst");

        audit_log.emit(event.clone());
        std::thread::sleep(Duration::from_millis(20));

        let started = Instant::now();
        for _ in 0..(AUDIT_CHANNEL_CAPACITY * 2) {
            audit_log.emit(event.clone());
        }

        assert!(
            started.elapsed() < Duration::from_secs(1),
            "non-blocking audit emits took {:?}",
            started.elapsed()
        );

        drop(audit_log);
        let _ = release_tx.send(());
        drop(release_tx);
    }

    /// The queue facts the cluster status API reports (issue #241,
    /// PR 14): a stalled sink shows a non-empty queue, an in-flight event
    /// whose age grows, and every refused event counted.
    #[test]
    fn queue_facts_report_depth_capacity_age_and_drops() {
        let (release_tx, release_rx) = mpsc::channel();
        let audit_log = AuditLog::new(Arc::new(BlockingSink {
            release_rx: Mutex::new(release_rx),
        }) as Arc<dyn AuditSink>);
        let event = test_event("audit.queue_facts");

        assert!(audit_log.queue_capacity() >= AUDIT_NORMAL_CAPACITY);
        assert_eq!(audit_log.dropped_total(), 0);

        // The first event is taken by the writer, which then blocks in the
        // sink: from here it is the oldest event in the system and its age
        // is the queue's lag.
        audit_log.emit(event.clone());
        assert_eventually(Duration::from_secs(1), || {
            audit_log.oldest_queued_age() > Duration::ZERO
        });

        // Fill past the ordinary capacity: the reserve keeps the channel
        // from ever being fully consumed by request traffic, so the drops
        // are counted rather than blocking anybody.
        for _ in 0..(AUDIT_CHANNEL_CAPACITY * 2) {
            audit_log.emit(event.clone());
        }
        assert!(
            audit_log.queue_depth() >= AUDIT_NORMAL_CAPACITY - 1,
            "a stalled writer leaves the queue full, not empty: {}",
            audit_log.queue_depth()
        );
        assert!(
            audit_log.dropped_total() > 0,
            "events refused by a full queue must be counted"
        );

        drop(audit_log);
        let _ = release_tx.send(());
        drop(release_tx);
    }

    #[tokio::test]
    async fn close_and_drain_delivers_queued_events_in_order_and_closes_admission() {
        let capture = CaptureSink::new();
        let audit_log = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);

        audit_log.emit(test_event("audit.first"));
        audit_log.emit(test_event("audit.second"));
        audit_log.emit(test_event("audit.third"));
        audit_log
            .close_and_drain(Duration::from_secs(1))
            .await
            .expect("queued audit events should drain");
        audit_log.emit(test_event("audit.after_close"));

        assert_eq!(
            capture
                .events()
                .iter()
                .map(|event| event.event_type.as_str())
                .collect::<Vec<_>>(),
            vec!["audit.first", "audit.second", "audit.third"]
        );
        audit_log
            .close_and_drain(Duration::from_millis(10))
            .await
            .expect("closing an already-drained log should be idempotent");
    }

    #[tokio::test]
    async fn close_and_drain_times_out_when_sink_is_stuck() {
        let (release_tx, release_rx) = mpsc::channel();
        let audit_log = AuditLog::new(Arc::new(BlockingSink {
            release_rx: Mutex::new(release_rx),
        }) as Arc<dyn AuditSink>);
        audit_log.emit(test_event("audit.blocked"));
        std::thread::sleep(Duration::from_millis(20));

        let started = Instant::now();
        let result = audit_log.close_and_drain(Duration::from_millis(25)).await;

        assert_eq!(result, Err(AuditDrainError::Timeout));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "audit drain timeout must remain bounded"
        );
        release_tx
            .send(())
            .expect("blocked writer should still be waiting for release");
    }

    #[tokio::test]
    async fn reserved_control_event_is_admitted_when_normal_queue_is_saturated() {
        let (release_tx, release_rx) = mpsc::channel();
        let sink = Arc::new(BlockFirstCaptureSink {
            release_rx: Mutex::new(Some(release_rx)),
            event_types: Mutex::new(Vec::new()),
        });
        let audit_log = AuditLog::new(Arc::clone(&sink) as Arc<dyn AuditSink>);
        audit_log.emit(test_event("audit.block-writer"));
        std::thread::sleep(Duration::from_millis(20));

        for _ in 0..(AUDIT_NORMAL_CAPACITY * 2) {
            audit_log.emit(test_event("audit.normal"));
        }
        audit_log
            .emit_control(test_event("gateway.shutdown_completed"))
            .expect("control capacity must remain reserved from normal traffic");

        release_tx
            .send(())
            .expect("blocked writer should still be waiting for release");
        audit_log
            .close_and_drain(Duration::from_secs(5))
            .await
            .expect("saturated audit queue should drain after the sink is released");
        assert!(
            sink.event_types
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|event_type| event_type == "gateway.shutdown_completed"),
            "admitted control event must reach the sink"
        );
    }

    #[tokio::test]
    async fn close_and_drain_propagates_sink_flush_failure() {
        let audit_log = AuditLog::new(Arc::new(FailingFlushSink) as Arc<dyn AuditSink>);
        audit_log.emit(test_event("audit.before-failed-flush"));

        let result = audit_log.close_and_drain(Duration::from_secs(1)).await;

        assert_eq!(
            result,
            Err(AuditDrainError::Sink(
                "injected durable flush failure".to_owned()
            ))
        );
    }

    struct BlockingSink {
        release_rx: Mutex<mpsc::Receiver<()>>,
    }

    struct BlockFirstCaptureSink {
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
        event_types: Mutex<Vec<String>>,
    }

    impl AuditSink for BlockFirstCaptureSink {
        fn emit(&self, event: &AuditEvent) {
            let receiver = self
                .release_rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(receiver) = receiver {
                let _ = receiver.recv();
            }
            self.event_types
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event.event_type.clone());
        }
    }

    struct FailingFlushSink;

    impl AuditSink for FailingFlushSink {
        fn emit(&self, _event: &AuditEvent) {}

        fn flush(&self) -> Result<(), String> {
            Err("injected durable flush failure".to_owned())
        }
    }

    /// Records the deadline the writer's terminal flush was given, and
    /// whether it was given one at all.
    #[derive(Default)]
    struct DeadlineCaptureSink {
        flushed_by: Mutex<Option<Instant>>,
        flushed_bare: Mutex<bool>,
    }

    impl AuditSink for DeadlineCaptureSink {
        fn emit(&self, _event: &AuditEvent) {}

        fn flush(&self) -> Result<(), String> {
            *self
                .flushed_bare
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
            Ok(())
        }

        fn flush_by(&self, deadline: Instant) -> Result<(), String> {
            *self
                .flushed_by
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(deadline);
            Ok(())
        }
    }

    /// The drain's deadline reaches the sink: the terminal flush runs
    /// under the clock `close_and_drain` is itself waiting on, not one of
    /// the sink's own that starts later. A sink with a bounded flush that
    /// outlived the drain would be torn down mid-batch by the runtime the
    /// drain's caller drops next.
    #[tokio::test]
    async fn close_and_drain_hands_the_terminal_flush_the_drains_own_deadline() {
        let sink = Arc::new(DeadlineCaptureSink::default());
        let audit_log = AuditLog::new(Arc::clone(&sink) as Arc<dyn AuditSink>);
        audit_log.emit(test_event("audit.before-drain"));

        let budget = Duration::from_secs(3);
        let before = Instant::now();
        audit_log
            .close_and_drain(budget)
            .await
            .expect("the drain should complete");

        let flushed_by = sink
            .flushed_by
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .expect("the terminal flush must be given the drain's deadline");
        assert!(
            flushed_by >= before + budget,
            "the deadline handed to the sink is earlier than the drain's own"
        );
        assert!(
            flushed_by < before + budget + Duration::from_secs(1),
            "the deadline handed to the sink is later than the drain's own"
        );
        assert!(
            !*sink
                .flushed_bare
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            "a drain must flush by its deadline, not bare"
        );
    }

    /// Without a drain the channel closes when the log is dropped, and the
    /// sink flushes under its own bound: there is no deadline to hand it.
    #[test]
    fn a_dropped_log_flushes_bare() {
        let sink = Arc::new(DeadlineCaptureSink::default());
        let audit_log = AuditLog::new(Arc::clone(&sink) as Arc<dyn AuditSink>);
        audit_log.emit(test_event("audit.before-drop"));
        drop(audit_log);

        assert_eventually(Duration::from_secs(5), || {
            *sink
                .flushed_bare
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        });
        assert!(
            sink.flushed_by
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_none(),
            "a drop is not a drain and carries no deadline"
        );
    }

    impl AuditSink for BlockingSink {
        fn emit(&self, _event: &AuditEvent) {
            let guard = match self.release_rx.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let _ = guard.recv();
        }
    }

    fn assert_eventually(timeout: Duration, condition: impl Fn() -> bool) {
        let started = Instant::now();

        while started.elapsed() < timeout {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(
            condition(),
            "condition did not become true within {timeout:?}"
        );
    }

    /// Run `body` on a current-thread runtime inside `recorder`'s scope, so
    /// the counters `confirm` increments land in it.
    fn with_recorder<T>(
        recorder: &crate::audit::sink::tests::CountingRecorder,
        body: impl std::future::Future<Output = T>,
    ) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime should build");
        ::metrics::with_local_recorder(recorder, || runtime.block_on(body))
    }

    fn refusals(recorder: &crate::audit::sink::tests::CountingRecorder, reason: &str) -> u64 {
        recorder.count(
            crate::metrics::AUDIT_DURABILITY_REFUSALS_TOTAL,
            &[("reason", reason)],
        )
    }

    /// Holds every required record until the writer commits, and counts the
    /// commits. Each emit takes the next instruction from `gate`, when there
    /// is one.
    struct GroupingSink {
        gate: Mutex<Option<mpsc::Receiver<()>>>,
        emit_takes: Duration,
        held: Mutex<Vec<DurableAck>>,
        commits: Arc<Mutex<Vec<usize>>>,
    }

    impl AuditSink for GroupingSink {
        fn is_durable(&self) -> bool {
            true
        }

        fn emit(&self, _event: &AuditEvent) {
            std::thread::sleep(self.emit_takes);
        }

        fn emit_durable(&self, event: &AuditEvent, ack: DurableAck) {
            if let Some(gate) = self.gate.lock().unwrap().take() {
                gate.recv().unwrap();
            }
            self.emit(event);
            self.held.lock().unwrap().push(ack);
        }

        fn commit_waiting(&self) {
            let held = std::mem::take(&mut *self.held.lock().unwrap());
            self.commits.lock().unwrap().push(held.len());
            for ack in held {
                ack.stored();
            }
        }
    }

    #[tokio::test]
    async fn required_records_already_queued_share_one_commit() {
        let (open, gate) = mpsc::channel();
        let commits = Arc::new(Mutex::new(Vec::new()));
        let audit_log = AuditLog::new_required(
            Arc::new(GroupingSink {
                gate: Mutex::new(Some(gate)),
                emit_takes: Duration::ZERO,
                held: Mutex::new(Vec::new()),
                commits: Arc::clone(&commits),
            }),
            Duration::from_secs(5),
        );

        // The first record holds the writer until the rest are queued.
        let receipts: Vec<_> = (0..5)
            .map(|_| audit_log.record(test_event("audit.decision")))
            .collect();
        open.send(()).unwrap();
        for receipt in receipts {
            audit_log.confirm(receipt).await.unwrap();
        }
        let shared = commits.lock().unwrap().clone();
        assert_eq!(shared.iter().sum::<usize>(), 5);
        assert!(
            shared.len() < 5,
            "queued records must share commits: {shared:?}"
        );

        // With nothing queued behind it, a record commits by itself at once.
        let receipt = audit_log.record(test_event("audit.lone"));
        audit_log.confirm(receipt).await.unwrap();
        assert_eq!(commits.lock().unwrap().last(), Some(&1));
        // The writer confirms a record just before it marks itself idle.
        assert_eventually(Duration::from_secs(5), || {
            audit_log.oldest_queued_age() == Duration::ZERO
        });
    }

    #[tokio::test]
    async fn a_queue_that_never_runs_dry_does_not_hold_a_required_record() {
        let commits = Arc::new(Mutex::new(Vec::new()));
        let audit_log = AuditLog::new_required(
            Arc::new(GroupingSink {
                gate: Mutex::new(None),
                emit_takes: Duration::from_millis(5),
                held: Mutex::new(Vec::new()),
                commits: Arc::clone(&commits),
            }),
            Duration::from_secs(5),
        );

        let receipt = audit_log.record(test_event("audit.decision"));
        for _ in 0..200 {
            audit_log.emit(test_event("audit.ordinary"));
        }
        audit_log.confirm(receipt).await.unwrap();
        assert!(
            audit_log.queue_depth() > 100,
            "the record must commit while others are still queued"
        );
    }

    /// Required durability (issue #425): a record is confirmed only once the
    /// store of record reports it stored, and it travels through the same
    /// writer, in the same order, as every other event.
    #[test]
    fn a_required_record_is_confirmed_once_the_store_of_record_stores_it() {
        let durable = DurableCaptureSink::new();
        let audit_log = AuditLog::new_required(
            Arc::new(durable.clone()) as Arc<dyn AuditSink>,
            Duration::from_secs(5),
        );
        assert!(audit_log.requires_durability());
        let recorder = crate::audit::sink::tests::CountingRecorder::default();

        let confirmed = with_recorder(&recorder, async {
            audit_log.emit(test_event("audit.ordinary"));
            let receipt = audit_log.record(test_event("audit.decision"));
            audit_log.confirm(receipt).await
        });

        assert_eq!(confirmed, Ok(()));
        assert_eq!(
            durable
                .events()
                .iter()
                .map(|event| event.event_type.as_str())
                .collect::<Vec<_>>(),
            ["audit.ordinary", "audit.decision"]
        );
        for reason in durable::AUDIT_DURABILITY_REFUSAL_REASONS {
            assert_eq!(refusals(&recorder, reason), 0);
        }
    }

    /// A record the store refuses is not confirmed and is counted once; the
    /// next one the store takes is confirmed again, with nothing to reset.
    #[test]
    fn a_refused_record_fails_its_receipt_and_the_next_stored_one_recovers() {
        let durable = DurableCaptureSink::new();
        durable.set(DurableBehaviour::Refuse);
        let audit_log = AuditLog::new_required(
            Arc::new(durable.clone()) as Arc<dyn AuditSink>,
            Duration::from_secs(5),
        );
        let recorder = crate::audit::sink::tests::CountingRecorder::default();

        let (refused, recovered) = with_recorder(&recorder, async {
            let refused = audit_log
                .confirm(audit_log.record(test_event("audit.refused")))
                .await;
            durable.set(DurableBehaviour::Store);
            let recovered = audit_log
                .confirm(audit_log.record(test_event("audit.recovered")))
                .await;
            (refused, recovered)
        });

        assert_eq!(refused, Err(AuditUnavailable::Store));
        assert_eq!(recovered, Ok(()));
        assert_eq!(refusals(&recorder, "store"), 1);
        assert_eq!(
            durable.events().len(),
            1,
            "only the recovered record is stored"
        );
    }

    /// A store that never answers costs a request its bound and no more.
    #[test]
    fn a_record_the_store_never_answers_times_out_at_its_bound() {
        let durable = DurableCaptureSink::new();
        durable.set(DurableBehaviour::Hold);
        let audit_log = AuditLog::new_required(
            Arc::new(durable.clone()) as Arc<dyn AuditSink>,
            Duration::from_millis(50),
        );
        let recorder = crate::audit::sink::tests::CountingRecorder::default();

        let started = Instant::now();
        let outcome = with_recorder(&recorder, async {
            audit_log
                .confirm(audit_log.record(test_event("audit.stuck")))
                .await
        });

        assert_eq!(outcome, Err(AuditUnavailable::Timeout));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the wait must end at the bound, took {:?}",
            started.elapsed()
        );
        assert_eq!(refusals(&recorder, "timeout"), 1);
        assert_eventually(Duration::from_secs(1), || durable.held() == 1);
        // The late report reaches nobody and breaks nothing.
        durable.release();
    }

    /// Once admission is closed for shutdown a record cannot reach the
    /// writer, so its receipt fails at once rather than waiting its bound.
    #[test]
    fn a_record_after_admission_closes_is_refused_at_once() {
        let durable = DurableCaptureSink::new();
        let audit_log = AuditLog::new_required(
            Arc::new(durable.clone()) as Arc<dyn AuditSink>,
            Duration::from_secs(30),
        );
        let recorder = crate::audit::sink::tests::CountingRecorder::default();

        let started = Instant::now();
        let outcome = with_recorder(&recorder, async {
            audit_log
                .close_and_drain(Duration::from_secs(1))
                .await
                .expect("an idle log drains");
            audit_log
                .confirm(audit_log.record(test_event("audit.after_close")))
                .await
        });

        assert_eq!(outcome, Err(AuditUnavailable::Admission));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(refusals(&recorder, "admission"), 1);
        assert_eq!(
            recorder.count(AUDIT_EVENTS_DROPPED_TOTAL, &[("reason", "closed")]),
            1,
            "a refused record is also counted where every refused event is"
        );
        assert_eq!(audit_log.dropped_total(), 1);
    }

    /// Best effort is the opt-out: `record` is `emit`, the receipt is
    /// settled, and a store that never answers costs the request nothing.
    #[test]
    fn a_best_effort_record_never_waits_for_the_store() {
        let durable = DurableCaptureSink::new();
        durable.set(DurableBehaviour::Hold);
        let audit_log = AuditLog::new(Arc::new(durable.clone()) as Arc<dyn AuditSink>);
        assert!(!audit_log.requires_durability());
        let recorder = crate::audit::sink::tests::CountingRecorder::default();

        let started = Instant::now();
        let outcome = with_recorder(&recorder, async {
            audit_log
                .confirm(audit_log.record(test_event("audit.best_effort")))
                .await
        });

        assert_eq!(outcome, Ok(()));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eventually(Duration::from_secs(1), || durable.events().len() == 1);
        assert_eq!(
            durable.held(),
            0,
            "a best-effort event is emitted, not handed an acknowledgement"
        );
    }

    #[test]
    fn status_includes_asynchronous_sink_backlog_and_loss() {
        struct PendingSink;
        impl AuditSink for PendingSink {
            fn emit(&self, _: &AuditEvent) {}
            fn backlog(&self) -> sink::SinkBacklog {
                sink::SinkBacklog {
                    depth: 7,
                    capacity: 20,
                    oldest_age: Duration::from_secs(9),
                    dropped: 3,
                }
            }
        }
        let log = AuditLog::new(Arc::new(PendingSink));
        assert_eq!(log.queue_depth(), 7);
        assert!(log.queue_capacity() >= 20);
        assert!(log.oldest_queued_age() >= Duration::from_secs(9));
        assert_eq!(log.dropped_total(), 3);
    }

    fn test_event(event_type: &str) -> AuditEvent {
        AuditEvent::new(
            event_type,
            "request-123",
            "203.0.113.10",
            None,
            json!({ "test": true }),
        )
    }
}
