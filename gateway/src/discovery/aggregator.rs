//! SQLite-backed endpoint discovery aggregation.
//!
//! The aggregator is an `AuditSink`, so request handlers only enqueue audit
//! events on the existing bounded audit channel. This sink runs on the audit
//! writer thread, keeps an in-memory working set, and periodically flushes
//! endpoint inventory to SQLite.
//!
//! The in-memory working set (`AggregatorState` and the types it holds) is
//! backend-neutral: it is rebuilt from `LoadedRows`, hands the next flush out
//! as a `PendingFlush`, and is told what was committed with `mark_flushed`.
//! The SQLite sink in this file is one consumer of that model; the cluster
//! discovery projector is another and persists the same state to PostgreSQL,
//! including the rolling detector windows and path-template learner groups
//! that SQLite rebuilds empty after a restart.
//!
//! Endpoint aggregates are keyed by `(method, endpoint_template)`. Proxy routing
//! variants are retained separately by configured route host/path and upstream
//! origin, avoiding attacker-controlled Host cardinality while preserving every
//! policy-relevant dispatch dimension. Status counts are exact per status code.
//! Distinct principal counts are exact by storing one principal row per observed
//! `(actor.user_id, actor.issuer, actor.auth_mode)`; unauthenticated requests
//! increase call counts but not distinct principal counts. Latency percentiles
//! are computed from a bounded deterministic reservoir sample, which keeps
//! memory bounded while making percentiles approximate once an endpoint has more than
//! `LATENCY_SAMPLE_LIMIT` observations. The number of distinct endpoint aggregates
//! is also bounded by configuration, evicting the least recently seen endpoints
//! (by the persisted `last_seen`, ties by key), so a process rebuilt from the
//! rows evicts exactly what the uninterrupted process would have.
//!
//! Known limitation: exact distinct-principal tracking is unbounded. Each
//! distinct identity tuple observed for a `(method, endpoint_template)` is kept
//! in memory for the lifetime of the process and stored in
//! `discovery_endpoint_principals` for the lifetime of the database.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    error::Error,
    fmt, io,
    path::PathBuf,
    sync::{
        mpsc::{self, RecvTimeoutError, Sender},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::Duration as StdDuration,
};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    audit::{event, redact::hash_args, AuditEvent, AuditEventSender, AuditSink},
    auth::principal::canonical_issuer,
    discovery::{
        path_template::{template_stateless, PathTemplateConfig, PathTemplateLearner},
        signals::{
            self, EndpointSignalObservation, ErrorRateSpikeSignalObservation, NewSignal,
            PrincipalNewToEndpointSignalObservation, SchemaMismatchSignalObservation,
            SignalDetectorConfig, SignalEvaluator, VolumeOutlierSignalObservation,
            ENDPOINT_TARGET_KIND, PRINCIPAL_ENDPOINT_TARGET_KIND,
        },
        suggestions,
    },
    metrics::LOCK_POISON_RECOVERIES_TOTAL,
};

const HTTP_REQUEST_OBSERVED: &str = "http.request_observed";
/// Observations the SQLite sink applies between flushes; the cluster
/// projector flushes on the same cadence within a batch.
pub(crate) const AGGREGATOR_BATCH_SIZE: usize = 200;
const AGGREGATOR_FLUSH_INTERVAL: StdDuration = StdDuration::from_millis(250);
const LATENCY_SAMPLE_LIMIT: usize = 1024;
/// Evict a fraction of the least-recently-observed endpoint aggregates at a
/// time so admitting attacker-controlled novel paths does not rescan the map
/// on every observation.
const ENDPOINT_EVICTION_BATCH_DIVISOR: usize = 16;
const PAYLOAD_SHAPE_SAMPLE_LIMIT: usize = 128;
/// `PAYLOAD_SHAPE_SAMPLE_LIMIT` bounds how many shapes are retained per
/// endpoint, not how large each retained shape is, and every dirty flush
/// rewrites all of them. The capture middleware caps the field count it emits,
/// so this is the aggregator refusing to store what it did not shape itself:
/// audit events reach this sink over a channel, and a shape past this size is
/// counted but never admitted to the reservoir.
const MAX_PAYLOAD_SHAPE_SAMPLE_BYTES: usize = 16 * 1024;
const ID_PLACEHOLDER: &str = "{id}";
const PARAM_PLACEHOLDER: &str = "{param}";

const CREATE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS discovery_endpoint_aggregates (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    call_count INTEGER NOT NULL,
    schema_mismatch_count INTEGER NOT NULL DEFAULT 0,
    latency_count INTEGER NOT NULL,
    latency_p50_ms INTEGER NOT NULL,
    latency_p95_ms INTEGER NOT NULL,
    latency_p99_ms INTEGER NOT NULL,
    latency_samples_json TEXT NOT NULL,
    distinct_principal_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (method, endpoint_template)
);

CREATE TABLE IF NOT EXISTS discovery_endpoint_status_counts (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    status INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (method, endpoint_template, status)
);

CREATE TABLE IF NOT EXISTS discovery_endpoint_principals (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    user_id TEXT NOT NULL,
    issuer TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (method, endpoint_template, user_id, issuer, auth_method)
);

CREATE INDEX IF NOT EXISTS idx_discovery_endpoint_last_seen
ON discovery_endpoint_aggregates(last_seen);

CREATE INDEX IF NOT EXISTS idx_discovery_endpoint_template
ON discovery_endpoint_aggregates(endpoint_template);

CREATE TABLE IF NOT EXISTS discovery_endpoint_routing_contexts (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    route_host TEXT NOT NULL,
    route_path_prefix TEXT NOT NULL,
    upstream_origin TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    call_count INTEGER NOT NULL,
    distinct_principal_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (
        method,
        endpoint_template,
        route_host,
        route_path_prefix,
        upstream_origin
    )
);

CREATE TABLE IF NOT EXISTS discovery_endpoint_routing_principals (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    route_host TEXT NOT NULL,
    route_path_prefix TEXT NOT NULL,
    upstream_origin TEXT NOT NULL,
    user_id TEXT NOT NULL,
    issuer TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (
        method,
        endpoint_template,
        route_host,
        route_path_prefix,
        upstream_origin,
        user_id,
        issuer,
        auth_method
    )
);

CREATE INDEX IF NOT EXISTS idx_discovery_endpoint_routing_origin
ON discovery_endpoint_routing_contexts(upstream_origin);

CREATE TABLE IF NOT EXISTS discovery_endpoint_routing_classifications (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    first_classified_at TEXT NOT NULL,
    PRIMARY KEY (method, endpoint_template)
);

CREATE TABLE IF NOT EXISTS discovery_endpoint_classified_signal_stats (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    call_count INTEGER NOT NULL,
    schema_mismatch_count INTEGER NOT NULL,
    error_count INTEGER NOT NULL,
    PRIMARY KEY (method, endpoint_template)
);

CREATE TABLE IF NOT EXISTS discovery_endpoint_classified_signal_principals (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    user_id TEXT NOT NULL,
    issuer TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (method, endpoint_template, user_id, issuer, auth_method)
);
"#;

const CREATE_PAYLOAD_CAPTURE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS discovery_payload_shape_stats (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    shape_observation_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (method, endpoint_template)
);

CREATE TABLE IF NOT EXISTS discovery_payload_shape_samples (
    method TEXT NOT NULL,
    endpoint_template TEXT NOT NULL,
    sample_slot INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    shape_hash TEXT NOT NULL,
    shape_json TEXT NOT NULL,
    PRIMARY KEY (method, endpoint_template, sample_slot)
);

CREATE INDEX IF NOT EXISTS idx_discovery_payload_shape_template
ON discovery_payload_shape_samples(endpoint_template);
"#;

const UPSERT_AGGREGATE_SQL: &str = r#"
INSERT INTO discovery_endpoint_aggregates (
    method,
    endpoint_template,
    first_seen,
    last_seen,
    call_count,
    schema_mismatch_count,
    latency_count,
    latency_p50_ms,
    latency_p95_ms,
    latency_p99_ms,
    latency_samples_json,
    distinct_principal_count,
    updated_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
ON CONFLICT(method, endpoint_template) DO UPDATE SET
    first_seen = excluded.first_seen,
    last_seen = excluded.last_seen,
    call_count = excluded.call_count,
    schema_mismatch_count = excluded.schema_mismatch_count,
    latency_count = excluded.latency_count,
    latency_p50_ms = excluded.latency_p50_ms,
    latency_p95_ms = excluded.latency_p95_ms,
    latency_p99_ms = excluded.latency_p99_ms,
    latency_samples_json = excluded.latency_samples_json,
    distinct_principal_count = excluded.distinct_principal_count,
    updated_at = excluded.updated_at
"#;

#[derive(Debug, Clone)]
pub struct EndpointAggregatorSinkConfig {
    pub path: PathBuf,
    pub payload_capture_enabled: bool,
    pub endpoint_limit: usize,
    pub signal_event_sender: Option<AuditEventSender>,
    pub signal_detector_config: SignalDetectorConfig,
}

pub struct EndpointAggregatorSink {
    shared: Arc<EndpointAggregatorShared>,
    shutdown_tx: Mutex<Option<Sender<()>>>,
    flusher: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Debug)]
pub enum EndpointAggregatorSinkError {
    Open {
        path: PathBuf,
        source: rusqlite::Error,
    },
    Setup {
        path: PathBuf,
        source: rusqlite::Error,
    },
    Load {
        path: PathBuf,
        source: EndpointAggregatorLoadError,
    },
    ThreadSpawn {
        source: io::Error,
    },
}

#[derive(Debug)]
pub enum EndpointAggregatorLoadError {
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
}

#[derive(Debug)]
enum EndpointAggregatorFlushError {
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    Signal(signals::SignalStorageError),
}

impl fmt::Display for EndpointAggregatorSinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { path, source } => write!(
                formatter,
                "failed to open SQLite discovery aggregator at {}: {source}",
                path.display()
            ),
            Self::Setup { path, source } => write!(
                formatter,
                "failed to initialize SQLite discovery aggregator at {}: {source}",
                path.display()
            ),
            Self::Load { path, source } => write!(
                formatter,
                "failed to load SQLite discovery aggregates at {}: {source}",
                path.display()
            ),
            Self::ThreadSpawn { source } => write!(
                formatter,
                "failed to spawn SQLite discovery aggregator flusher: {source}"
            ),
        }
    }
}

impl Error for EndpointAggregatorSinkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Open { source, .. } | Self::Setup { source, .. } => Some(source),
            Self::Load { source, .. } => Some(source),
            Self::ThreadSpawn { source } => Some(source),
        }
    }
}

impl fmt::Display for EndpointAggregatorLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(formatter, "SQLite error: {err}"),
            Self::Json(err) => write!(formatter, "JSON deserialization error: {err}"),
        }
    }
}

impl Error for EndpointAggregatorLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::Json(err) => Some(err),
        }
    }
}

impl From<rusqlite::Error> for EndpointAggregatorLoadError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<serde_json::Error> for EndpointAggregatorLoadError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl fmt::Display for EndpointAggregatorFlushError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(formatter, "SQLite error: {err}"),
            Self::Json(err) => write!(formatter, "JSON serialization error: {err}"),
            Self::Signal(err) => write!(formatter, "signal storage error: {err}"),
        }
    }
}

impl Error for EndpointAggregatorFlushError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Signal(err) => Some(err),
        }
    }
}

impl From<rusqlite::Error> for EndpointAggregatorFlushError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<serde_json::Error> for EndpointAggregatorFlushError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<signals::SignalStorageError> for EndpointAggregatorFlushError {
    fn from(err: signals::SignalStorageError) -> Self {
        Self::Signal(err)
    }
}

impl EndpointAggregatorSink {
    pub fn new(config: EndpointAggregatorSinkConfig) -> Result<Self, EndpointAggregatorSinkError> {
        Self::new_with_flush_interval(config, AGGREGATOR_FLUSH_INTERVAL)
    }

    fn new_with_flush_interval(
        config: EndpointAggregatorSinkConfig,
        flush_interval: StdDuration,
    ) -> Result<Self, EndpointAggregatorSinkError> {
        let connection =
            Connection::open(&config.path).map_err(|source| EndpointAggregatorSinkError::Open {
                path: config.path.clone(),
                source,
            })?;
        configure_connection(&connection).map_err(|source| EndpointAggregatorSinkError::Setup {
            path: config.path.clone(),
            source,
        })?;
        if config.payload_capture_enabled {
            configure_payload_capture_connection(&connection).map_err(|source| {
                EndpointAggregatorSinkError::Setup {
                    path: config.path.clone(),
                    source,
                }
            })?;
        }
        let state = AggregatorState::load(
            &connection,
            config.payload_capture_enabled,
            config.endpoint_limit,
            config.signal_detector_config,
        )
        .map_err(|source| EndpointAggregatorSinkError::Load {
            path: config.path.clone(),
            source,
        })?;

        let shared = Arc::new(EndpointAggregatorShared {
            path: config.path,
            signal_event_sender: config.signal_event_sender,
            connection: Mutex::new(connection),
            state: Mutex::new(state),
        });
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let flusher_shared = Arc::clone(&shared);
        let flusher = thread::Builder::new()
            .name("discovery-aggregator-flusher".to_owned())
            .spawn(move || flusher_loop(flusher_shared, shutdown_rx, flush_interval))
            .map_err(|source| EndpointAggregatorSinkError::ThreadSpawn { source })?;

        Ok(Self {
            shared,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            flusher: Mutex::new(Some(flusher)),
        })
    }

    #[cfg(test)]
    fn flush_for_test(&self) {
        self.shared.flush_state();
    }

    fn shutdown_and_flush(&self) -> Result<(), String> {
        if let Some(shutdown_tx) = take_mutex_value(&self.shutdown_tx, "shutdown_tx", &self.shared)
        {
            let _ = shutdown_tx.send(());
        }

        if let Some(flusher) = take_mutex_value(&self.flusher, "flusher", &self.shared) {
            if flusher.join().is_err() {
                return Err(
                    "SQLite discovery aggregator flusher thread panicked during shutdown"
                        .to_owned(),
                );
            }
        }

        self.shared
            .try_flush_state()
            .map_err(|error| format!("SQLite discovery aggregator flush failed: {error}"))
    }
}

impl AuditSink for EndpointAggregatorSink {
    fn name(&self) -> &'static str {
        "discovery_aggregator"
    }

    fn emit(&self, event: &AuditEvent) {
        let Some(observation) = ObservedRequest::from_event(event) else {
            return;
        };

        if self.shared.observe(observation) {
            self.shared.flush_state();
        }
    }

    fn flush(&self) -> Result<(), String> {
        self.shutdown_and_flush()
    }
}

impl Drop for EndpointAggregatorSink {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown_and_flush() {
            tracing::error!(
                path = %self.shared.path.display(),
                %error,
                "SQLite discovery aggregator failed during shutdown"
            );
        }
    }
}

struct EndpointAggregatorShared {
    path: PathBuf,
    signal_event_sender: Option<AuditEventSender>,
    connection: Mutex<Connection>,
    state: Mutex<AggregatorState>,
}

impl EndpointAggregatorShared {
    fn observe(&self, observation: ObservedRequest) -> bool {
        let mut state = self.state_guard();
        state.observe(observation)
    }

    fn flush_state(&self) {
        if let Err(err) = self.try_flush_state() {
            tracing::error!(
                path = %self.path.display(),
                error = %err,
                "failed to flush SQLite discovery aggregates; keeping dirty state for retry"
            );
        }
    }

    fn try_flush_state(&self) -> Result<(), EndpointAggregatorFlushError> {
        let mut state = self.state_guard();
        if !state.has_pending_flush() {
            return Ok(());
        }

        let batch = state.pending_flush();
        let payload_capture_enabled = state.payload_capture_enabled;

        let result = {
            let mut connection = self.connection_guard();
            write_flush(&mut connection, &batch, payload_capture_enabled)
        };

        match result {
            Ok(opened_signals) => {
                state.mark_flushed(&batch);
                self.emit_signal_opened_events(&opened_signals);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn emit_signal_opened_events(&self, signals: &[signals::Signal]) {
        emit_signal_opened_events(self.signal_event_sender.as_ref(), signals);
    }

    fn state_guard(&self) -> MutexGuard<'_, AggregatorState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "discovery",
                    "lock" => "endpoint_aggregator_state"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "discovery aggregator state lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }

    fn connection_guard(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "discovery",
                    "lock" => "endpoint_aggregator_connection"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "discovery aggregator SQLite connection lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }
}

/// Publish one `signal.opened` audit event per signal a flush inserted, on
/// the live event stream only (a `None` sender means no stream is
/// configured). Shared by the SQLite sink and the cluster projector so both
/// backends announce a newly opened signal identically.
pub(crate) fn emit_signal_opened_events(
    sender: Option<&AuditEventSender>,
    signals: &[signals::Signal],
) {
    let Some(sender) = sender else {
        return;
    };

    for signal in signals {
        let payload = json!({
            "id": &signal.id,
            "signal_type": &signal.signal_type,
            "target": &signal.target,
            "explanation": &signal.explanation,
            "evidence": &signal.evidence,
            "state": signal.state.as_str(),
            "created_at": &signal.created_at,
            "updated_at": &signal.updated_at,
            "transitioned_at": &signal.transitioned_at,
            "transitioned_by": &signal.transitioned_by,
        });
        let event = AuditEvent::new(
            event::SIGNAL_OPENED,
            "discovery-signal",
            "127.0.0.1",
            None,
            payload,
        );

        if sender.send(event).is_err() {
            tracing::trace!("no active audit event stream subscribers for signal.opened");
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct EndpointKey {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
}

impl EndpointKey {
    pub(crate) fn new(method: impl Into<String>, endpoint_template: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            endpoint_template: endpoint_template.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EndpointAggregate {
    pub(crate) key: EndpointKey,
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
    pub(crate) call_count: u64,
    pub(crate) schema_mismatch_count: u64,
    pub(crate) error_count: u64,
    pub(crate) status_counts: BTreeMap<u16, u64>,
    pub(crate) latency_count: u64,
    pub(crate) latency_samples: Vec<u64>,
    pub(crate) payload_shape_observation_count: u64,
    pub(crate) payload_shape_samples: Vec<PayloadShapeSample>,
    /// Known limitation: exact principal entries are never capped or evicted.
    /// This map grows one entry per distinct identity tuple seen for this
    /// endpoint for the lifetime of the process, and the matching
    /// `discovery_endpoint_principals` rows grow for the lifetime of the
    /// database. Future work should add TTL pruning or a configured
    /// cardinality cap if exactness becomes too costly.
    pub(crate) principals: HashMap<PrincipalIdentity, PrincipalSeen>,
    pub(crate) routing_contexts: HashMap<RoutingContextKey, RoutingContextAggregate>,
    pub(crate) routing_context_known_since: Option<String>,
    pub(crate) classified_signal_state: ClassifiedSignalState,
}

impl EndpointAggregate {
    fn new(key: EndpointKey, timestamp: &str) -> Self {
        Self {
            key,
            first_seen: timestamp.to_owned(),
            last_seen: timestamp.to_owned(),
            call_count: 0,
            schema_mismatch_count: 0,
            error_count: 0,
            status_counts: BTreeMap::new(),
            latency_count: 0,
            latency_samples: Vec::new(),
            payload_shape_observation_count: 0,
            payload_shape_samples: Vec::new(),
            principals: HashMap::new(),
            routing_contexts: HashMap::new(),
            routing_context_known_since: None,
            classified_signal_state: ClassifiedSignalState::default(),
        }
    }

    fn observe(&mut self, observation: &ObservedRequest) -> EndpointAggregateObservation {
        if timestamp_before(&observation.timestamp, &self.first_seen) {
            self.first_seen = observation.timestamp.clone();
        }
        if timestamp_after(&observation.timestamp, &self.last_seen) {
            self.last_seen = observation.timestamp.clone();
        }

        self.call_count = self.call_count.saturating_add(1);
        if observation.schema_mismatch {
            self.schema_mismatch_count = self.schema_mismatch_count.saturating_add(1);
        }
        let error_status = is_error_status(observation.status);
        if error_status {
            self.error_count = self.error_count.saturating_add(1);
        }
        *self.status_counts.entry(observation.status).or_insert(0) += 1;
        self.record_latency(observation.latency_ms);
        if let Some(payload_shape) = observation.payload_shape.as_ref() {
            self.record_payload_shape(&observation.timestamp, payload_shape.clone());
        }
        if let Some(principal) = observation.principal.as_ref() {
            self.principals
                .entry(principal.clone())
                .and_modify(|seen| {
                    if timestamp_before(&observation.timestamp, &seen.first_seen) {
                        seen.first_seen = observation.timestamp.clone();
                    }
                    if timestamp_after(&observation.timestamp, &seen.last_seen) {
                        seen.last_seen = observation.timestamp.clone();
                    }
                })
                .or_insert_with(|| PrincipalSeen {
                    first_seen: observation.timestamp.clone(),
                    last_seen: observation.timestamp.clone(),
                });
        }

        if observation.routing_context_known {
            if let Some(key) = observation.routing_context_key() {
                self.routing_contexts
                    .entry(key.clone())
                    .or_insert_with(|| RoutingContextAggregate::new(key, &observation.timestamp))
                    .observe(&observation.timestamp, observation.principal.as_ref());
            }
            update_earliest_timestamp(
                &mut self.routing_context_known_since,
                &observation.timestamp,
            );
        }

        EndpointAggregateObservation {
            classified_signal: observation
                .routing_context_known
                .then(|| self.classified_signal_state.observe(observation)),
        }
    }

    fn merge_from(&mut self, other: EndpointAggregate) {
        if timestamp_before(&other.first_seen, &self.first_seen) {
            self.first_seen = other.first_seen;
        }
        if timestamp_after(&other.last_seen, &self.last_seen) {
            self.last_seen = other.last_seen;
        }

        self.call_count = self.call_count.saturating_add(other.call_count);
        self.schema_mismatch_count = self
            .schema_mismatch_count
            .saturating_add(other.schema_mismatch_count);
        self.error_count = self.error_count.saturating_add(other.error_count);
        for (status, count) in other.status_counts {
            *self.status_counts.entry(status).or_insert(0) += count;
        }
        self.merge_latency(other.latency_count, other.latency_samples);
        self.merge_payload_shapes(
            other.payload_shape_observation_count,
            other.payload_shape_samples,
        );

        for (principal, other_seen) in other.principals {
            self.principals
                .entry(principal)
                .and_modify(|seen| seen.merge(other_seen.clone()))
                .or_insert(other_seen);
        }

        for (key, other_context) in other.routing_contexts {
            self.routing_contexts
                .entry(key.clone())
                .and_modify(|context| context.merge(other_context.clone()))
                .or_insert(other_context);
        }
        if let Some(known_since) = other.routing_context_known_since {
            update_earliest_timestamp(&mut self.routing_context_known_since, &known_since);
        }
        self.classified_signal_state
            .merge(other.classified_signal_state);

        self.reset_transient_signal_windows();
    }

    fn record_latency(&mut self, latency_ms: u64) {
        self.latency_count = self.latency_count.saturating_add(1);
        offer_latency_sample(
            self.latency_count,
            latency_ms,
            &mut self.latency_samples,
            LATENCY_SAMPLE_LIMIT,
        );
    }

    fn merge_latency(&mut self, other_count: u64, other_samples: Vec<u64>) {
        let original_count = self.latency_count;
        self.latency_count = self.latency_count.saturating_add(other_count);

        if self.latency_samples.len() + other_samples.len() <= LATENCY_SAMPLE_LIMIT {
            self.latency_samples.extend(other_samples);
            return;
        }

        for (index, latency_ms) in other_samples.into_iter().enumerate() {
            let synthetic_count = original_count
                .saturating_add(u64::try_from(index).unwrap_or(u64::MAX))
                .saturating_add(1);
            offer_latency_sample(
                synthetic_count,
                latency_ms,
                &mut self.latency_samples,
                LATENCY_SAMPLE_LIMIT,
            );
        }
    }

    fn record_payload_shape(&mut self, observed_at: &str, shape: Value) {
        self.payload_shape_observation_count =
            self.payload_shape_observation_count.saturating_add(1);
        if !payload_shape_fits_sample_budget(&shape) {
            tracing::debug!(
                method = %self.key.method,
                endpoint_template = %self.key.endpoint_template,
                maximum_bytes = MAX_PAYLOAD_SHAPE_SAMPLE_BYTES,
                "discarding an oversized discovery payload shape sample"
            );
            return;
        }
        offer_payload_shape_sample(
            self.payload_shape_observation_count,
            PayloadShapeSample::new(observed_at, shape),
            &mut self.payload_shape_samples,
            PAYLOAD_SHAPE_SAMPLE_LIMIT,
        );
    }

    fn merge_payload_shapes(&mut self, other_count: u64, other_samples: Vec<PayloadShapeSample>) {
        let original_count = self.payload_shape_observation_count;
        self.payload_shape_observation_count = self
            .payload_shape_observation_count
            .saturating_add(other_count);

        if self.payload_shape_samples.len() + other_samples.len() <= PAYLOAD_SHAPE_SAMPLE_LIMIT {
            self.payload_shape_samples.extend(other_samples);
            return;
        }

        for (index, sample) in other_samples.into_iter().enumerate() {
            let synthetic_count = original_count
                .saturating_add(u64::try_from(index).unwrap_or(u64::MAX))
                .saturating_add(1);
            offer_payload_shape_sample(
                synthetic_count,
                sample,
                &mut self.payload_shape_samples,
                PAYLOAD_SHAPE_SAMPLE_LIMIT,
            );
        }
    }

    pub(crate) fn latency_percentiles(&self) -> LatencyPercentiles {
        LatencyPercentiles::from_samples(&self.latency_samples)
    }

    /// The rolling detector state as JSON, so a backend that persists it can
    /// hand a successor the same error and volume windows this process had.
    /// The SQLite sink never stores this; it rebuilds the counters from its
    /// stat tables and starts the windows empty.
    pub(crate) fn detector_state_json(&self) -> String {
        serde_json::to_string(&self.classified_signal_state)
            .expect("classified signal state is plain data and always serializes")
    }

    fn reset_transient_signal_windows(&mut self) {
        self.classified_signal_state.reset_transient_windows();
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct RoutingContextKey {
    pub(crate) route_host: String,
    pub(crate) route_path_prefix: String,
    pub(crate) upstream_origin: String,
}

impl RoutingContextKey {
    pub(crate) fn new(
        route_host: Option<String>,
        route_path_prefix: Option<String>,
        upstream_origin: String,
    ) -> Self {
        Self {
            route_host: route_host.unwrap_or_default(),
            route_path_prefix: route_path_prefix.unwrap_or_default(),
            upstream_origin,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RoutingContextAggregate {
    pub(crate) key: RoutingContextKey,
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
    pub(crate) call_count: u64,
    pub(crate) principals: HashSet<PrincipalIdentity>,
}

impl RoutingContextAggregate {
    fn new(key: RoutingContextKey, timestamp: &str) -> Self {
        Self {
            key,
            first_seen: timestamp.to_owned(),
            last_seen: timestamp.to_owned(),
            call_count: 0,
            principals: HashSet::new(),
        }
    }

    fn observe(&mut self, timestamp: &str, principal: Option<&PrincipalIdentity>) {
        if timestamp_before(timestamp, &self.first_seen) {
            self.first_seen = timestamp.to_owned();
        }
        if timestamp_after(timestamp, &self.last_seen) {
            self.last_seen = timestamp.to_owned();
        }
        self.call_count = self.call_count.saturating_add(1);
        if let Some(principal) = principal {
            self.principals.insert(principal.clone());
        }
    }

    fn merge(&mut self, other: Self) {
        if timestamp_before(&other.first_seen, &self.first_seen) {
            self.first_seen = other.first_seen;
        }
        if timestamp_after(&other.last_seen, &self.last_seen) {
            self.last_seen = other.last_seen;
        }
        self.call_count = self.call_count.saturating_add(other.call_count);
        self.principals.extend(other.principals);
    }
}

#[derive(Clone, Debug)]
struct EndpointAggregateObservation {
    classified_signal: Option<ClassifiedSignalObservation>,
}

/// Counters and rolling windows the signal detectors evaluate against. The
/// counters and the principal set are persisted by every backend in their
/// own tables; the windows are transient for the SQLite sink (rebuilt empty
/// after a restart) and serialized by the cluster projector so a successor
/// continues from the same history.
///
/// The serialized form carries the counters and the windows only. The
/// principal set is deliberately skipped: it is unbounded (one entry per
/// distinct identity ever seen on the endpoint) and already persisted row
/// by row, so serializing it would grow the detector row without bound and
/// past its schema limit on exactly the busiest endpoints -- the ones whose
/// windows matter most. Without it the form is a few hundred bytes whatever
/// the endpoint's traffic.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct ClassifiedSignalState {
    pub(crate) call_count: u64,
    pub(crate) schema_mismatch_count: u64,
    pub(crate) error_count: u64,
    #[serde(skip)]
    pub(crate) principals: HashSet<PrincipalIdentity>,
    pub(crate) recent_error_window: RecentErrorWindow,
    pub(crate) volume_window: VolumeWindow,
}

impl ClassifiedSignalState {
    fn observe(&mut self, observation: &ObservedRequest) -> ClassifiedSignalObservation {
        let previous_schema_mismatch_count = self.schema_mismatch_count;
        let previous_distinct_principal_count = self.principals.len() as u64;
        let principal_seen_before = observation
            .principal
            .as_ref()
            .is_some_and(|principal| self.principals.contains(principal));

        self.call_count = self.call_count.saturating_add(1);
        if observation.schema_mismatch {
            self.schema_mismatch_count = self.schema_mismatch_count.saturating_add(1);
        }
        let error_status = is_error_status(observation.status);
        if error_status {
            self.error_count = self.error_count.saturating_add(1);
        }
        let recent_error_window = self.recent_error_window.observe(error_status);
        let completed_volume_window = self.volume_window.observe(&observation.timestamp);
        if let Some(principal) = observation.principal.as_ref() {
            self.principals.insert(principal.clone());
        }

        ClassifiedSignalObservation {
            previous_schema_mismatch_count,
            previous_distinct_principal_count,
            principal_seen_before,
            call_count: self.call_count,
            schema_mismatch_count: self.schema_mismatch_count,
            error_count: self.error_count,
            recent_error_window,
            completed_volume_window,
        }
    }

    fn merge(&mut self, other: Self) {
        self.call_count = self.call_count.saturating_add(other.call_count);
        self.schema_mismatch_count = self
            .schema_mismatch_count
            .saturating_add(other.schema_mismatch_count);
        self.error_count = self.error_count.saturating_add(other.error_count);
        self.principals.extend(other.principals);
    }

    fn reset_transient_windows(&mut self) {
        self.recent_error_window = RecentErrorWindow::default();
        self.volume_window = VolumeWindow::default();
    }
}

#[derive(Clone, Debug)]
struct ClassifiedSignalObservation {
    previous_schema_mismatch_count: u64,
    previous_distinct_principal_count: u64,
    principal_seen_before: bool,
    call_count: u64,
    schema_mismatch_count: u64,
    error_count: u64,
    recent_error_window: ErrorRateWindowSnapshot,
    completed_volume_window: Option<CompletedVolumeWindow>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct RecentErrorWindow {
    pub(crate) samples: VecDeque<bool>,
    pub(crate) error_count: u64,
}

impl RecentErrorWindow {
    fn observe(&mut self, error_status: bool) -> ErrorRateWindowSnapshot {
        let limit = signals::ERROR_RATE_SPIKE_MIN_SAMPLE_COUNT as usize;
        if self.samples.len() == limit && self.samples.pop_front().unwrap_or(false) {
            self.error_count = self.error_count.saturating_sub(1);
        }

        self.samples.push_back(error_status);
        if error_status {
            self.error_count = self.error_count.saturating_add(1);
        }

        ErrorRateWindowSnapshot {
            sample_count: self.samples.len() as u64,
            error_count: self.error_count,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ErrorRateWindowSnapshot {
    sample_count: u64,
    error_count: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct VolumeWindow {
    pub(crate) current: Option<OpenVolumeWindow>,
    pub(crate) baseline_window_count: u64,
    pub(crate) baseline_rate_per_second: f64,
}

impl VolumeWindow {
    fn observe(&mut self, timestamp: &str) -> Option<CompletedVolumeWindow> {
        let timestamp_seconds = timestamp_seconds(timestamp)?;
        let current = self.current.get_or_insert(OpenVolumeWindow {
            first_timestamp_seconds: timestamp_seconds,
            last_timestamp_seconds: timestamp_seconds,
            call_count: 0,
        });

        if timestamp_seconds < current.last_timestamp_seconds {
            self.current = Some(OpenVolumeWindow {
                first_timestamp_seconds: timestamp_seconds,
                last_timestamp_seconds: timestamp_seconds,
                call_count: 1,
            });
            return None;
        }

        current.call_count = current.call_count.saturating_add(1);
        current.last_timestamp_seconds = timestamp_seconds;

        if current.call_count < signals::VOLUME_OUTLIER_WINDOW_SAMPLE_COUNT {
            return None;
        }

        let duration_secs = current.duration_secs();
        let rate_per_second = current.rate_per_second(duration_secs);
        let completed = CompletedVolumeWindow {
            call_count: current.call_count,
            duration_secs,
            rate_per_second,
            baseline_window_count: self.baseline_window_count,
            baseline_rate_per_second: self.baseline_rate_per_second,
        };
        self.observe_baseline_window(rate_per_second);
        self.current = None;

        Some(completed)
    }

    fn observe_baseline_window(&mut self, rate_per_second: f64) {
        if !rate_per_second.is_finite() || rate_per_second <= 0.0 {
            return;
        }

        let total = self.baseline_rate_per_second * self.baseline_window_count as f64;
        self.baseline_window_count = self.baseline_window_count.saturating_add(1);
        self.baseline_rate_per_second =
            (total + rate_per_second) / self.baseline_window_count as f64;
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) struct OpenVolumeWindow {
    pub(crate) first_timestamp_seconds: i64,
    pub(crate) last_timestamp_seconds: i64,
    pub(crate) call_count: u64,
}

impl OpenVolumeWindow {
    fn duration_secs(&self) -> u64 {
        let elapsed = self
            .last_timestamp_seconds
            .saturating_sub(self.first_timestamp_seconds);
        u64::try_from(elapsed).unwrap_or(0).max(1)
    }

    fn rate_per_second(&self, duration_secs: u64) -> f64 {
        self.call_count.saturating_sub(1) as f64 / duration_secs as f64
    }
}

#[derive(Clone, Copy, Debug)]
struct CompletedVolumeWindow {
    call_count: u64,
    duration_secs: u64,
    rate_per_second: f64,
    baseline_window_count: u64,
    baseline_rate_per_second: f64,
}

#[derive(Clone, Debug)]
pub(crate) struct PayloadShapeSample {
    pub(crate) observed_at: String,
    pub(crate) shape_hash: String,
    pub(crate) shape: Value,
}

impl PayloadShapeSample {
    pub(crate) fn new(observed_at: &str, shape: Value) -> Self {
        let shape_hash = hash_args(&shape);
        Self {
            observed_at: observed_at.to_owned(),
            shape_hash,
            shape,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PrincipalSeen {
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub(crate) struct PrincipalIdentity {
    pub(crate) user_id: String,
    pub(crate) issuer: String,
    pub(crate) auth_method: String,
}

impl PrincipalSeen {
    fn merge(&mut self, other: Self) {
        if timestamp_before(&other.first_seen, &self.first_seen) {
            self.first_seen = other.first_seen;
        }
        if timestamp_after(&other.last_seen, &self.last_seen) {
            self.last_seen = other.last_seen;
        }
    }
}

/// Everything a backend has persisted for the aggregator, in the row shapes the
/// tables use, so the in-memory model can be rebuilt without knowing which
/// database it came from. The SQLite sink fills the first ten from its own
/// tables and leaves `detector_states` empty and `template_groups_json` unset;
/// the cluster projector fills all twelve from PostgreSQL.
#[derive(Debug, Default)]
pub(crate) struct LoadedRows {
    pub(crate) aggregates: Vec<AggregateRow>,
    pub(crate) statuses: Vec<StatusRow>,
    pub(crate) principals: Vec<PrincipalRow>,
    pub(crate) routing_contexts: Vec<RoutingContextRow>,
    pub(crate) routing_principals: Vec<RoutingPrincipalRow>,
    pub(crate) classifications: Vec<RoutingClassificationRow>,
    pub(crate) classified_stats: Vec<ClassifiedSignalStatRow>,
    pub(crate) classified_principals: Vec<ClassifiedSignalPrincipalRow>,
    pub(crate) payload_stats: Vec<PayloadShapeStatRow>,
    pub(crate) payload_samples: Vec<PayloadShapeSampleRow>,
    /// Serialized `ClassifiedSignalState` per endpoint. When present it
    /// replaces the state reconstructed from `classified_stats` and
    /// `classified_principals`, windows included.
    pub(crate) detector_states: Vec<DetectorStateRow>,
    /// `PathTemplateLearner::export_groups_json` output, restored when present.
    pub(crate) template_groups_json: Option<String>,
}

/// The work one flush has to persist: keys that left the working set, the
/// current absolute value of every aggregate touched since the last flush, and
/// the signals queued in that window. `mark_flushed` takes the same value back
/// so state observed between snapshot and commit is never cleared by mistake.
#[derive(Clone, Debug, Default)]
pub(crate) struct PendingFlush {
    pub(crate) deleted_keys: Vec<EndpointKey>,
    pub(crate) dirty_aggregates: Vec<EndpointAggregate>,
    pub(crate) pending_signals: Vec<NewSignal>,
}

impl PendingFlush {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.deleted_keys.is_empty()
            && self.dirty_aggregates.is_empty()
            && self.pending_signals.is_empty()
    }

    /// The queued signals minus any whose target endpoint is deleted in this
    /// same flush. A key admitted and evicted inside one flush window has had
    /// its (not yet written) rows deleted before its signals would be inserted,
    /// so writing those signals would leave rows no eviction can ever reach.
    pub(crate) fn signals_surviving_deletions(&self) -> Vec<NewSignal> {
        signals_without_deleted_targets(&self.deleted_keys, &self.pending_signals)
    }
}

/// Filter `pending_signals` down to the ones whose target endpoint is not in
/// `deleted_keys`, for every backend that deletes keys and inserts signals in
/// the same transaction.
pub(crate) fn signals_without_deleted_targets(
    deleted_keys: &[EndpointKey],
    pending_signals: &[NewSignal],
) -> Vec<NewSignal> {
    let deleted_targets = deleted_keys
        .iter()
        .map(|key| {
            let endpoint_target = signals::endpoint_target_key(&key.method, &key.endpoint_template);
            let principal_prefix = format!("{endpoint_target} ");
            (endpoint_target, principal_prefix)
        })
        .collect::<Vec<_>>();
    pending_signals
        .iter()
        .filter(|signal| {
            !deleted_targets
                .iter()
                .any(|(endpoint_target, principal_prefix)| {
                    SignalIdentity::from(*signal)
                        .targets_endpoint(endpoint_target, principal_prefix)
                })
        })
        .cloned()
        .collect()
}

#[derive(Debug, Default)]
pub(crate) struct AggregatorState {
    payload_capture_enabled: bool,
    /// Maximum number of endpoint aggregates retained. Zero is reserved for
    /// internal callers and tests that explicitly need unbounded behavior.
    endpoint_limit: usize,
    signal_evaluator: SignalEvaluator,
    learner: PathTemplateLearner,
    aggregates: HashMap<EndpointKey, EndpointAggregate>,
    dirty_keys: HashSet<EndpointKey>,
    deleted_keys: HashSet<EndpointKey>,
    pending_signals: Vec<NewSignal>,
    queued_signal_identities: HashSet<SignalIdentity>,
    dirty_events: usize,
}

impl AggregatorState {
    fn load(
        connection: &Connection,
        payload_capture_enabled: bool,
        endpoint_limit: usize,
        signal_detector_config: SignalDetectorConfig,
    ) -> Result<Self, EndpointAggregatorLoadError> {
        let rows = load_rows_sqlite(connection, payload_capture_enabled)?;
        Self::from_rows(
            rows,
            payload_capture_enabled,
            endpoint_limit,
            signal_detector_config,
        )
        .map_err(EndpointAggregatorLoadError::from)
    }

    /// Rebuild the working set from persisted rows. This touches no database:
    /// the only failure is JSON that a backend stored and can no longer parse
    /// (latency samples, payload shapes, detector state, learner groups), which
    /// is reported rather than silently dropped so a corrupt store is noticed.
    ///
    /// Rows for endpoints missing from `rows.aggregates` are ignored, a
    /// detector row restores only the rolling windows (counters and
    /// principals come from their own tables), and a store holding more
    /// endpoints than `endpoint_limit` is trimmed with the excess queued for
    /// deletion on the first flush.
    pub(crate) fn from_rows(
        rows: LoadedRows,
        payload_capture_enabled: bool,
        endpoint_limit: usize,
        signal_detector_config: SignalDetectorConfig,
    ) -> Result<Self, serde_json::Error> {
        let mut state = Self {
            payload_capture_enabled,
            endpoint_limit,
            signal_evaluator: SignalEvaluator::new(signal_detector_config),
            learner: PathTemplateLearner::with_config(PathTemplateConfig {
                max_groups: endpoint_limit,
                ..PathTemplateConfig::default()
            }),
            ..Self::default()
        };

        for row in rows.aggregates {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let latency_samples = serde_json::from_str::<Vec<u64>>(&row.latency_samples_json)?;
            state.aggregates.insert(
                key.clone(),
                EndpointAggregate {
                    key,
                    first_seen: row.first_seen,
                    last_seen: row.last_seen,
                    call_count: non_negative_i64_to_u64(row.call_count),
                    schema_mismatch_count: non_negative_i64_to_u64(row.schema_mismatch_count),
                    error_count: 0,
                    status_counts: BTreeMap::new(),
                    latency_count: non_negative_i64_to_u64(row.latency_count),
                    latency_samples,
                    payload_shape_observation_count: 0,
                    payload_shape_samples: Vec::new(),
                    principals: HashMap::new(),
                    routing_contexts: HashMap::new(),
                    routing_context_known_since: None,
                    classified_signal_state: ClassifiedSignalState::default(),
                },
            );
        }

        for row in rows.statuses {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            let Ok(status) = u16::try_from(row.status) else {
                continue;
            };
            let count = non_negative_i64_to_u64(row.count);
            aggregate.status_counts.insert(status, count);
            if is_error_status(status) {
                aggregate.error_count = aggregate.error_count.saturating_add(count);
            }
        }

        for row in rows.principals {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            aggregate.principals.insert(
                PrincipalIdentity {
                    user_id: row.user_id,
                    issuer: row.issuer,
                    auth_method: row.auth_method,
                },
                PrincipalSeen {
                    first_seen: row.first_seen,
                    last_seen: row.last_seen,
                },
            );
        }

        for row in rows.routing_contexts {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            let context_key = RoutingContextKey::new(
                empty_string_as_none(row.route_host),
                empty_string_as_none(row.route_path_prefix),
                row.upstream_origin,
            );
            aggregate.routing_contexts.insert(
                context_key.clone(),
                RoutingContextAggregate {
                    key: context_key,
                    first_seen: row.first_seen,
                    last_seen: row.last_seen,
                    call_count: non_negative_i64_to_u64(row.call_count),
                    principals: HashSet::new(),
                },
            );
        }

        for row in rows.classifications {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            update_earliest_timestamp(
                &mut aggregate.routing_context_known_since,
                &row.first_classified_at,
            );
        }

        for row in rows.routing_principals {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            let context_key = RoutingContextKey::new(
                empty_string_as_none(row.route_host),
                empty_string_as_none(row.route_path_prefix),
                row.upstream_origin,
            );
            if let Some(context) = aggregate.routing_contexts.get_mut(&context_key) {
                context.principals.insert(PrincipalIdentity {
                    user_id: row.user_id,
                    issuer: row.issuer,
                    auth_method: row.auth_method,
                });
            }
        }

        for row in rows.classified_stats {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            aggregate.classified_signal_state.call_count = non_negative_i64_to_u64(row.call_count);
            aggregate.classified_signal_state.schema_mismatch_count =
                non_negative_i64_to_u64(row.schema_mismatch_count);
            aggregate.classified_signal_state.error_count =
                non_negative_i64_to_u64(row.error_count);
        }

        for row in rows.classified_principals {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            aggregate
                .classified_signal_state
                .principals
                .insert(PrincipalIdentity {
                    user_id: row.user_id,
                    issuer: row.issuer,
                    auth_method: row.auth_method,
                });
        }

        if payload_capture_enabled {
            for row in rows.payload_stats {
                let key = EndpointKey::new(row.method, row.endpoint_template);
                let Some(aggregate) = state.aggregates.get_mut(&key) else {
                    continue;
                };
                aggregate.payload_shape_observation_count =
                    non_negative_i64_to_u64(row.shape_observation_count);
            }

            for row in rows.payload_samples {
                let key = EndpointKey::new(row.method, row.endpoint_template);
                let Some(aggregate) = state.aggregates.get_mut(&key) else {
                    continue;
                };
                let shape = serde_json::from_str::<Value>(&row.shape_json)?;
                aggregate.payload_shape_samples.push(PayloadShapeSample {
                    observed_at: row.observed_at,
                    shape_hash: row.shape_hash,
                    shape,
                });
            }
        }

        // The persisted detector row restores the rolling windows only. The
        // counters and the principal set were rebuilt from their own tables
        // above, which are the single source of truth for them (the row's
        // serialized form does not carry the principals at all).
        for row in rows.detector_states {
            let key = EndpointKey::new(row.method, row.endpoint_template);
            let Some(aggregate) = state.aggregates.get_mut(&key) else {
                continue;
            };
            let restored = serde_json::from_str::<ClassifiedSignalState>(&row.state_json)?;
            aggregate.classified_signal_state.recent_error_window = restored.recent_error_window;
            aggregate.classified_signal_state.volume_window = restored.volume_window;
        }

        if let Some(groups_json) = rows.template_groups_json.as_deref() {
            state.learner.import_groups_json(groups_json)?;
        }

        state.evict_over_capacity();

        Ok(state)
    }

    /// Trim a pre-existing database all the way down to the configured cap.
    /// Every removed key is queued for deletion on the first normal flush.
    fn evict_over_capacity(&mut self) {
        if self.endpoint_limit == 0 || self.aggregates.len() <= self.endpoint_limit {
            return;
        }

        let excess = self.aggregates.len() - self.endpoint_limit;
        self.evict_least_recent(excess);
    }

    /// Free a batch before admitting a new endpoint. If state somehow starts
    /// above its cap, remove the complete excess plus the admission slot so the
    /// invariant still holds after insertion.
    fn evict_for_admission(&mut self) {
        if self.endpoint_limit == 0 || self.aggregates.len() < self.endpoint_limit {
            return;
        }

        let batch_size = (self.endpoint_limit / ENDPOINT_EVICTION_BATCH_DIVISOR).max(1);
        let required = self
            .aggregates
            .len()
            .saturating_sub(self.endpoint_limit)
            .saturating_add(1);
        self.evict_least_recent(batch_size.max(required));
    }

    /// Evict the `count` least recently seen endpoints. The order is the
    /// persisted `last_seen` (the event timestamps, not the order the events
    /// arrived in), ties broken by endpoint key, so a process that rebuilds
    /// this state from the rows evicts exactly what the uninterrupted
    /// process would have: event timestamps are not monotone in arrival
    /// order across replicas' clocks or late-committed batches, and an
    /// order keyed on arrival could not be reconstructed by a successor.
    fn evict_least_recent(&mut self, count: usize) {
        let mut by_last_seen = self
            .aggregates
            .values()
            .map(|aggregate| (aggregate.last_seen.as_str(), &aggregate.key))
            .collect::<Vec<_>>();
        by_last_seen.sort_unstable_by(|(left_seen, left_key), (right_seen, right_key)| {
            compare_timestamps(left_seen, right_seen)
                .then_with(|| left_key.method.cmp(&right_key.method))
                .then_with(|| left_key.endpoint_template.cmp(&right_key.endpoint_template))
        });
        let evicted = by_last_seen
            .into_iter()
            .take(count)
            .map(|(_, key)| key.clone())
            .collect::<Vec<_>>();

        for key in evicted {
            self.aggregates.remove(&key);
            self.dirty_keys.remove(&key);
            self.forget_queued_signals(&key);
            self.deleted_keys.insert(key);
        }
    }

    /// Signal dedupe identities are derived state, so they have to share the
    /// lifetime of the aggregate they were derived from. Retaining them past
    /// eviction is what lets a caller-driven key stay resident for the lifetime
    /// of the process even though the aggregate map itself is capped.
    fn forget_queued_signals(&mut self, key: &EndpointKey) {
        let endpoint_target = signals::endpoint_target_key(&key.method, &key.endpoint_template);
        let principal_prefix = format!("{endpoint_target} ");
        self.queued_signal_identities
            .retain(|identity| !identity.targets_endpoint(&endpoint_target, &principal_prefix));
    }

    /// Apply one observation. Returns `true` when enough events have
    /// accumulated since the last flush that the caller should flush now.
    pub(crate) fn observe(&mut self, observation: ObservedRequest) -> bool {
        let endpoint_template = observation
            .endpoint_template
            .clone()
            .unwrap_or_else(|| self.endpoint_template(&observation.method, &observation.path));
        let key = EndpointKey::new(observation.method.clone(), endpoint_template);
        let is_new_endpoint = !self.aggregates.contains_key(&key);
        if is_new_endpoint {
            self.evict_for_admission();
        }
        let principal = observation.principal.as_ref();
        let observation_effects = self
            .aggregates
            .entry(key.clone())
            .or_insert_with(|| EndpointAggregate::new(key.clone(), &observation.timestamp))
            .observe(&observation);

        let mut signals = Vec::new();
        if let Some(classified) = observation_effects.classified_signal {
            if is_new_endpoint {
                signals.extend(self.signal_evaluator.evaluate_new_endpoint(
                    EndpointSignalObservation {
                        method: &key.method,
                        endpoint_template: &key.endpoint_template,
                        first_seen: &observation.timestamp,
                        status: observation.status,
                        latency_ms: observation.latency_ms,
                        user_id: principal.map(|principal| principal.user_id.as_str()),
                    },
                ));
            }
            signals.extend(self.signal_evaluator.evaluate_schema_mismatch(
                SchemaMismatchSignalObservation {
                    method: &key.method,
                    endpoint_template: &key.endpoint_template,
                    observed_at: &observation.timestamp,
                    call_count: classified.call_count,
                    previous_schema_mismatch_count: classified.previous_schema_mismatch_count,
                    schema_mismatch_count: classified.schema_mismatch_count,
                },
            ));

            let recent = classified.recent_error_window;
            signals.extend(self.signal_evaluator.evaluate_error_rate_spike(
                ErrorRateSpikeSignalObservation {
                    method: &key.method,
                    endpoint_template: &key.endpoint_template,
                    observed_at: &observation.timestamp,
                    recent_sample_count: recent.sample_count,
                    recent_error_count: recent.error_count,
                    baseline_sample_count:
                        classified.call_count.saturating_sub(recent.sample_count),
                    baseline_error_count: classified.error_count.saturating_sub(recent.error_count),
                },
            ));

            if let Some(principal) = principal {
                if !is_new_endpoint && !classified.principal_seen_before {
                    signals.extend(self.signal_evaluator.evaluate_principal_new_to_endpoint(
                        PrincipalNewToEndpointSignalObservation {
                            method: &key.method,
                            endpoint_template: &key.endpoint_template,
                            observed_at: &observation.timestamp,
                            principal: &principal.user_id,
                            issuer:
                                (!principal.issuer.is_empty()).then_some(principal.issuer.as_str()),
                            auth_method: &principal.auth_method,
                            prior_distinct_principal_count:
                                classified.previous_distinct_principal_count,
                        },
                    ));
                }
            }

            if let Some(completed) = classified.completed_volume_window {
                signals.extend(self.signal_evaluator.evaluate_volume_outlier(
                    VolumeOutlierSignalObservation {
                        method: &key.method,
                        endpoint_template: &key.endpoint_template,
                        observed_at: &observation.timestamp,
                        window_call_count: completed.call_count,
                        window_duration_secs: completed.duration_secs,
                        current_rate_per_second: completed.rate_per_second,
                        baseline_window_count: completed.baseline_window_count,
                        baseline_rate_per_second: completed.baseline_rate_per_second,
                    },
                ));
            }
        }

        self.queue_signals(signals);
        self.deleted_keys.remove(&key);
        self.dirty_keys.insert(key);
        self.dirty_events += 1;

        self.dirty_events >= AGGREGATOR_BATCH_SIZE
    }

    fn endpoint_template(&mut self, method: &str, path: &str) -> String {
        let learned = self.learner.observe(path);

        if !contains_param_placeholder(&learned) {
            if let Some(existing) = self.best_existing_generalized_template(method, path) {
                return existing;
            }
        }

        if contains_param_placeholder(&learned) {
            self.merge_matching_templates(method, &learned);
        }

        learned
    }

    fn best_existing_generalized_template(&self, method: &str, path: &str) -> Option<String> {
        self.aggregates
            .keys()
            .filter(|key| key.method == method)
            .filter(|key| contains_placeholder(&key.endpoint_template))
            .filter_map(|key| {
                match_template_score(&key.endpoint_template, path)
                    .map(|score| (score, key.endpoint_template.clone()))
            })
            .max_by(|(left, _), (right, _)| left.cmp(right))
            .map(|(_, template)| template)
    }

    fn merge_matching_templates(&mut self, method: &str, target_template: &str) {
        let target_key = EndpointKey::new(method, target_template);
        let source_keys = self
            .aggregates
            .keys()
            .filter(|key| {
                key.method == method
                    && key.endpoint_template != target_template
                    && endpoint_matches_target_template(&key.endpoint_template, target_template)
            })
            .cloned()
            .collect::<Vec<_>>();

        if source_keys.is_empty() {
            return;
        }

        let initial_timestamp = source_keys
            .iter()
            .filter_map(|key| self.aggregates.get(key))
            .map(|aggregate| aggregate.first_seen.as_str())
            .min_by(|left, right| compare_timestamps(left, right))
            .map(str::to_owned)
            .unwrap_or_else(utc_timestamp_rfc3339);

        let mut target = self
            .aggregates
            .remove(&target_key)
            .unwrap_or_else(|| EndpointAggregate::new(target_key.clone(), &initial_timestamp));

        for source_key in source_keys {
            let Some(source) = self.aggregates.remove(&source_key) else {
                continue;
            };
            target.merge_from(source);
            self.forget_queued_signals(&source_key);
            self.deleted_keys.insert(source_key.clone());
            self.dirty_keys.remove(&source_key);
        }

        self.deleted_keys.remove(&target_key);
        self.dirty_keys.insert(target_key.clone());
        self.aggregates.insert(target_key, target);
    }

    /// The working set, for parity tests that compare one backend's
    /// reloaded state against another's.
    #[cfg(test)]
    pub(crate) fn aggregates(&self) -> &HashMap<EndpointKey, EndpointAggregate> {
        &self.aggregates
    }

    pub(crate) fn has_pending_flush(&self) -> bool {
        !self.dirty_keys.is_empty()
            || !self.deleted_keys.is_empty()
            || !self.pending_signals.is_empty()
    }

    /// Snapshot what the next flush has to persist. The state is not changed:
    /// call `mark_flushed` with the same value once the backend has committed
    /// it, or drop it to retry later with a fresh snapshot.
    pub(crate) fn pending_flush(&self) -> PendingFlush {
        let deleted_keys = self.deleted_keys.iter().cloned().collect::<Vec<_>>();
        let dirty_aggregates = self
            .dirty_keys
            .iter()
            .filter_map(|key| self.aggregates.get(key).cloned())
            .collect::<Vec<_>>();
        PendingFlush {
            deleted_keys,
            dirty_aggregates,
            pending_signals: self.pending_signals.clone(),
        }
    }

    /// Every aggregate this state holds, as one batch, ordered by key.
    ///
    /// `pending_flush` snapshots what has changed since the last flush,
    /// which is what a running projector owes its backend. The
    /// standalone-to-cluster import (issue #241, PR 15) owes the opposite:
    /// the target holds nothing, so every endpoint is "changed", and the
    /// batch it writes must be the whole working set exactly as this state
    /// rebuilt it from the source. No key is deleted and no signal is
    /// queued -- an import carries the source's stored signals verbatim,
    /// lifecycle state included, rather than re-raising them.
    ///
    /// The order is deterministic (the map's iteration order is not) so a
    /// rehearsal and the apply that follows it digest to the same value.
    pub(crate) fn full_flush(&self) -> PendingFlush {
        let mut dirty_aggregates = self.aggregates.values().cloned().collect::<Vec<_>>();
        dirty_aggregates.sort_by(|left, right| {
            (&left.key.method, &left.key.endpoint_template)
                .cmp(&(&right.key.method, &right.key.endpoint_template))
        });
        PendingFlush {
            deleted_keys: Vec::new(),
            dirty_aggregates,
            pending_signals: Vec::new(),
        }
    }

    /// Serialized detector state for every aggregate in `batch`, for a backend
    /// that persists the rolling windows alongside the aggregates.
    pub(crate) fn detector_states_for(batch: &PendingFlush) -> Vec<(EndpointKey, String)> {
        batch
            .dirty_aggregates
            .iter()
            .map(|aggregate| (aggregate.key.clone(), aggregate.detector_state_json()))
            .collect()
    }

    /// The learner's groups as JSON within `max_bytes`, for a backend that
    /// persists them under a bound. Groups that do not fit are dropped from
    /// the learner itself (least recently used first), so what is persisted
    /// is always exactly what this state templates with; see
    /// [`PathTemplateLearner::export_groups_json_within`].
    pub(crate) fn template_groups_json_within(&mut self, max_bytes: usize) -> String {
        self.learner.export_groups_json_within(max_bytes)
    }

    /// Clear exactly the work in `batch` now that it is committed. Keys that
    /// were dirtied or deleted again after the snapshot are cleared too, which
    /// matches the previous behaviour: the next observation re-dirties them,
    /// and a deletion re-queued after the snapshot was already applied by the
    /// batch's own delete.
    pub(crate) fn mark_flushed(&mut self, batch: &PendingFlush) {
        for key in &batch.deleted_keys {
            self.deleted_keys.remove(key);
        }
        for aggregate in &batch.dirty_aggregates {
            self.dirty_keys.remove(&aggregate.key);
        }
        let signal_count = batch.pending_signals.len().min(self.pending_signals.len());
        self.pending_signals.drain(..signal_count);
        if self.dirty_keys.is_empty() {
            self.dirty_events = 0;
        }
    }

    fn queue_signals(&mut self, signals: impl IntoIterator<Item = NewSignal>) {
        for signal in signals {
            let identity = SignalIdentity::from(&signal);
            if self.queued_signal_identities.insert(identity) {
                self.pending_signals.push(signal);
            }
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct SignalIdentity {
    pub(crate) signal_type: String,
    pub(crate) target_kind: String,
    pub(crate) target_key: String,
}

impl SignalIdentity {
    /// `endpoint` signals key on `"{method} {template}"` exactly;
    /// `principal_endpoint` signals append the principal to that same prefix.
    pub(crate) fn targets_endpoint(&self, endpoint_target: &str, principal_prefix: &str) -> bool {
        match self.target_kind.as_str() {
            ENDPOINT_TARGET_KIND => self.target_key == endpoint_target,
            PRINCIPAL_ENDPOINT_TARGET_KIND => self.target_key.starts_with(principal_prefix),
            _ => false,
        }
    }
}

impl From<&NewSignal> for SignalIdentity {
    fn from(signal: &NewSignal) -> Self {
        Self {
            signal_type: signal.signal_type.clone(),
            target_kind: signal.target_kind.clone(),
            target_key: signal.target_key.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ObservedRequest {
    /// The audit event this observation came from. The aggregator does not
    /// dedupe on it (the audit store already ingests events idempotently by
    /// id); it is carried so a durable backend can attribute what it applied.
    #[cfg(test)]
    pub(crate) event_id: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) status: u16,
    pub(crate) latency_ms: u64,
    pub(crate) timestamp: String,
    pub(crate) principal: Option<PrincipalIdentity>,
    pub(crate) endpoint_template: Option<String>,
    pub(crate) payload_shape: Option<Value>,
    pub(crate) schema_mismatch: bool,
    pub(crate) route_host: Option<String>,
    pub(crate) route_path_prefix: Option<String>,
    pub(crate) upstream_origin: Option<String>,
    pub(crate) routing_context_known: bool,
}

impl ObservedRequest {
    pub(crate) fn from_event(event: &AuditEvent) -> Option<Self> {
        if event.event_type != HTTP_REQUEST_OBSERVED {
            return None;
        }

        let method = event.payload.get("method")?.as_str()?.trim();
        let path = event.payload.get("path")?.as_str()?.trim();
        let status = parse_u16(event.payload.get("status")?)?;
        let latency_ms = parse_u64(event.payload.get("latency_ms")?)?;

        if method.is_empty() || path.is_empty() {
            return None;
        }

        Some(Self {
            #[cfg(test)]
            event_id: event.event_id.clone(),
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            latency_ms,
            timestamp: event.timestamp.clone(),
            principal: event.actor.as_ref().and_then(|actor| {
                let user_id = actor.user_id.trim();
                if user_id.is_empty() {
                    return None;
                }
                Some(PrincipalIdentity {
                    user_id: user_id.to_owned(),
                    issuer: actor
                        .issuer
                        .as_deref()
                        .and_then(canonical_issuer)
                        .unwrap_or_default(),
                    auth_method: actor.auth_mode.trim().to_owned(),
                })
            }),
            endpoint_template: event
                .payload
                .get("endpoint_template")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|endpoint_template| !endpoint_template.is_empty())
                .map(str::to_owned),
            payload_shape: event.payload.get("payload_shape").cloned(),
            schema_mismatch: event
                .payload
                .get("schema_mismatch")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            route_host: optional_nonempty_payload_string(event, "upstream_route_host"),
            route_path_prefix: optional_nonempty_payload_string(
                event,
                "upstream_route_path_prefix",
            ),
            upstream_origin: optional_nonempty_payload_string(event, "upstream_origin"),
            routing_context_known: event
                .payload
                .get("routing_context_known")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    fn routing_context_key(&self) -> Option<RoutingContextKey> {
        Some(RoutingContextKey::new(
            self.route_host.clone(),
            self.route_path_prefix.clone(),
            self.upstream_origin.clone().unwrap_or_default(),
        ))
    }
}

fn update_earliest_timestamp(target: &mut Option<String>, candidate: &str) {
    if target
        .as_deref()
        .is_none_or(|current| timestamp_before(candidate, current))
    {
        *target = Some(candidate.to_owned());
    }
}

#[derive(Debug)]
pub(crate) struct AggregateRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
    pub(crate) call_count: i64,
    pub(crate) schema_mismatch_count: i64,
    pub(crate) latency_count: i64,
    pub(crate) latency_samples_json: String,
}

#[derive(Debug)]
pub(crate) struct StatusRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) status: i64,
    pub(crate) count: i64,
}

#[derive(Debug)]
pub(crate) struct PrincipalRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) user_id: String,
    pub(crate) issuer: String,
    pub(crate) auth_method: String,
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
}

#[derive(Debug)]
pub(crate) struct RoutingContextRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) route_host: String,
    pub(crate) route_path_prefix: String,
    pub(crate) upstream_origin: String,
    pub(crate) first_seen: String,
    pub(crate) last_seen: String,
    pub(crate) call_count: i64,
}

#[derive(Debug)]
pub(crate) struct RoutingPrincipalRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) route_host: String,
    pub(crate) route_path_prefix: String,
    pub(crate) upstream_origin: String,
    pub(crate) user_id: String,
    pub(crate) issuer: String,
    pub(crate) auth_method: String,
}

#[derive(Debug)]
pub(crate) struct RoutingClassificationRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) first_classified_at: String,
}

#[derive(Debug)]
pub(crate) struct ClassifiedSignalStatRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) call_count: i64,
    pub(crate) schema_mismatch_count: i64,
    pub(crate) error_count: i64,
}

#[derive(Debug)]
pub(crate) struct ClassifiedSignalPrincipalRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) user_id: String,
    pub(crate) issuer: String,
    pub(crate) auth_method: String,
}

#[derive(Debug)]
pub(crate) struct PayloadShapeStatRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) shape_observation_count: i64,
}

#[derive(Debug)]
pub(crate) struct PayloadShapeSampleRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) observed_at: String,
    pub(crate) shape_hash: String,
    pub(crate) shape_json: String,
}

/// One endpoint's serialized `ClassifiedSignalState`, as a backend that
/// persists detector windows stores it.
#[derive(Debug)]
pub(crate) struct DetectorStateRow {
    pub(crate) method: String,
    pub(crate) endpoint_template: String,
    pub(crate) state_json: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TemplateMatchScore {
    exact_literals: usize,
    wildcard_segments: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct LatencyPercentiles {
    pub(crate) p50_ms: u64,
    pub(crate) p95_ms: u64,
    pub(crate) p99_ms: u64,
}

impl LatencyPercentiles {
    fn from_samples(samples: &[u64]) -> Self {
        if samples.is_empty() {
            return Self {
                p50_ms: 0,
                p95_ms: 0,
                p99_ms: 0,
            };
        }

        let mut sorted = samples.to_vec();
        sorted.sort_unstable();

        Self {
            p50_ms: percentile(&sorted, 50),
            p95_ms: percentile(&sorted, 95),
            p99_ms: percentile(&sorted, 99),
        }
    }
}

fn configure_connection(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        r#"
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        "#,
    )?;
    connection.execute_batch(CREATE_SCHEMA_SQL)?;
    ensure_discovery_endpoint_principal_identity_schema(connection)?;
    ensure_discovery_endpoint_routing_principal_identity_schema(connection)?;
    ensure_discovery_endpoint_classified_signal_principal_identity_schema(connection)?;
    ensure_discovery_endpoint_aggregate_column(
        connection,
        "schema_mismatch_count",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    signals::configure_connection(connection)?;
    suggestions::configure_connection(connection)
}

pub(crate) fn ensure_discovery_endpoint_principal_identity_schema(
    connection: &Connection,
) -> rusqlite::Result<()> {
    connection.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS discovery_endpoint_principals (
            method TEXT NOT NULL,
            endpoint_template TEXT NOT NULL,
            user_id TEXT NOT NULL,
            issuer TEXT NOT NULL DEFAULT '',
            auth_method TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (method, endpoint_template, user_id, issuer, auth_method)
        );
        "#,
    )?;
    let columns = {
        let mut statement =
            connection.prepare("PRAGMA table_info(discovery_endpoint_principals)")?;
        let columns = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        columns
    };
    let expected_primary_key = [
        ("method", 1_i64),
        ("endpoint_template", 2),
        ("user_id", 3),
        ("issuer", 4),
        ("auth_method", 5),
    ];
    if expected_primary_key
        .iter()
        .all(|(expected_name, expected_pk)| {
            columns
                .iter()
                .any(|(name, pk)| name == expected_name && pk == expected_pk)
        })
    {
        return Ok(());
    }

    let has_issuer = columns.iter().any(|(name, _)| name == "issuer");
    let has_auth_method = columns.iter().any(|(name, _)| name == "auth_method");
    let issuer_expression = if has_issuer { "issuer" } else { "''" };
    let auth_method_expression = if has_auth_method { "auth_method" } else { "''" };
    let transaction = connection.unchecked_transaction()?;
    transaction.execute_batch(
        r#"
        DROP TABLE IF EXISTS discovery_endpoint_principals_v2;
        CREATE TABLE discovery_endpoint_principals_v2 (
            method TEXT NOT NULL,
            endpoint_template TEXT NOT NULL,
            user_id TEXT NOT NULL,
            issuer TEXT NOT NULL DEFAULT '',
            auth_method TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (method, endpoint_template, user_id, issuer, auth_method)
        );
        "#,
    )?;
    let copy_sql = format!(
        "INSERT OR IGNORE INTO discovery_endpoint_principals_v2 \
         (method, endpoint_template, user_id, issuer, auth_method, first_seen, last_seen) \
         SELECT method, endpoint_template, user_id, {issuer_expression}, \
         {auth_method_expression}, first_seen, last_seen FROM discovery_endpoint_principals"
    );
    transaction.execute(&copy_sql, [])?;
    transaction.execute_batch(
        r#"
        DROP TABLE discovery_endpoint_principals;
        ALTER TABLE discovery_endpoint_principals_v2 RENAME TO discovery_endpoint_principals;
        "#,
    )?;
    transaction.commit()
}

fn ensure_discovery_endpoint_routing_principal_identity_schema(
    connection: &Connection,
) -> rusqlite::Result<()> {
    let columns = {
        let mut statement =
            connection.prepare("PRAGMA table_info(discovery_endpoint_routing_principals)")?;
        let columns = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        columns
    };
    let expected_primary_key = [
        ("method", 1_i64),
        ("endpoint_template", 2),
        ("route_host", 3),
        ("route_path_prefix", 4),
        ("upstream_origin", 5),
        ("user_id", 6),
        ("issuer", 7),
        ("auth_method", 8),
    ];
    if expected_primary_key
        .iter()
        .all(|(expected_name, expected_pk)| {
            columns
                .iter()
                .any(|(name, pk)| name == expected_name && pk == expected_pk)
        })
    {
        return Ok(());
    }

    let issuer_expression = if columns.iter().any(|(name, _)| name == "issuer") {
        "issuer"
    } else {
        "''"
    };
    let auth_method_expression = if columns.iter().any(|(name, _)| name == "auth_method") {
        "auth_method"
    } else {
        "''"
    };
    let transaction = connection.unchecked_transaction()?;
    transaction.execute_batch(
        r#"
        DROP TABLE IF EXISTS discovery_endpoint_routing_principals_v2;
        CREATE TABLE discovery_endpoint_routing_principals_v2 (
            method TEXT NOT NULL,
            endpoint_template TEXT NOT NULL,
            route_host TEXT NOT NULL,
            route_path_prefix TEXT NOT NULL,
            upstream_origin TEXT NOT NULL,
            user_id TEXT NOT NULL,
            issuer TEXT NOT NULL DEFAULT '',
            auth_method TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (
                method,
                endpoint_template,
                route_host,
                route_path_prefix,
                upstream_origin,
                user_id,
                issuer,
                auth_method
            )
        );
        "#,
    )?;
    let copy_sql = format!(
        "INSERT INTO discovery_endpoint_routing_principals_v2 \
         (method, endpoint_template, route_host, route_path_prefix, upstream_origin, \
          user_id, issuer, auth_method) \
         SELECT method, endpoint_template, route_host, route_path_prefix, upstream_origin, \
         user_id, {issuer_expression}, {auth_method_expression} \
         FROM discovery_endpoint_routing_principals"
    );
    transaction.execute(&copy_sql, [])?;
    transaction.execute_batch(
        r#"
        DROP TABLE discovery_endpoint_routing_principals;
        ALTER TABLE discovery_endpoint_routing_principals_v2
            RENAME TO discovery_endpoint_routing_principals;
        "#,
    )?;
    transaction.commit()
}

fn ensure_discovery_endpoint_classified_signal_principal_identity_schema(
    connection: &Connection,
) -> rusqlite::Result<()> {
    let columns = {
        let mut statement = connection
            .prepare("PRAGMA table_info(discovery_endpoint_classified_signal_principals)")?;
        let columns = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        columns
    };
    let expected_primary_key = [
        ("method", 1_i64),
        ("endpoint_template", 2),
        ("user_id", 3),
        ("issuer", 4),
        ("auth_method", 5),
    ];
    if expected_primary_key
        .iter()
        .all(|(expected_name, expected_pk)| {
            columns
                .iter()
                .any(|(name, pk)| name == expected_name && pk == expected_pk)
        })
    {
        return Ok(());
    }

    let issuer_expression = if columns.iter().any(|(name, _)| name == "issuer") {
        "issuer"
    } else {
        "''"
    };
    let auth_method_expression = if columns.iter().any(|(name, _)| name == "auth_method") {
        "auth_method"
    } else {
        "''"
    };
    let transaction = connection.unchecked_transaction()?;
    transaction.execute_batch(
        r#"
        DROP TABLE IF EXISTS discovery_endpoint_classified_signal_principals_v2;
        CREATE TABLE discovery_endpoint_classified_signal_principals_v2 (
            method TEXT NOT NULL,
            endpoint_template TEXT NOT NULL,
            user_id TEXT NOT NULL,
            issuer TEXT NOT NULL DEFAULT '',
            auth_method TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (method, endpoint_template, user_id, issuer, auth_method)
        );
        "#,
    )?;
    let copy_sql = format!(
        "INSERT INTO discovery_endpoint_classified_signal_principals_v2 \
         (method, endpoint_template, user_id, issuer, auth_method) \
         SELECT method, endpoint_template, user_id, {issuer_expression}, \
         {auth_method_expression} FROM discovery_endpoint_classified_signal_principals"
    );
    transaction.execute(&copy_sql, [])?;
    transaction.execute_batch(
        r#"
        DROP TABLE discovery_endpoint_classified_signal_principals;
        ALTER TABLE discovery_endpoint_classified_signal_principals_v2
            RENAME TO discovery_endpoint_classified_signal_principals;
        "#,
    )?;
    transaction.commit()
}

fn ensure_discovery_endpoint_aggregate_column(
    connection: &Connection,
    column_name: &str,
    column_type: &str,
) -> rusqlite::Result<()> {
    if discovery_endpoint_aggregates_has_column(connection, column_name)? {
        return Ok(());
    }

    let sql =
        format!("ALTER TABLE discovery_endpoint_aggregates ADD COLUMN {column_name} {column_type}");
    connection.execute(&sql, [])?;
    Ok(())
}

fn discovery_endpoint_aggregates_has_column(
    connection: &Connection,
    column_name: &str,
) -> rusqlite::Result<bool> {
    let mut statement = connection.prepare("PRAGMA table_info(discovery_endpoint_aggregates)")?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;

    for column in columns {
        if column? == column_name {
            return Ok(true);
        }
    }

    Ok(false)
}

fn configure_payload_capture_connection(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE_PAYLOAD_CAPTURE_SCHEMA_SQL)
}

/// Read every persisted row from the SQLite tables. Payload tables are only
/// read when capture is enabled because they only exist then. Detector
/// windows and learner groups are never stored in SQLite.
///
/// Visible to the crate because the standalone-to-cluster import (issue
/// #241, PR 15) reads the source through the reader the sink itself loads
/// with, rather than a second set of statements that could drift from it.
pub(crate) fn load_rows_sqlite(
    connection: &Connection,
    payload_capture_enabled: bool,
) -> Result<LoadedRows, EndpointAggregatorLoadError> {
    let (payload_stats, payload_samples) = if payload_capture_enabled {
        (
            load_payload_shape_stat_rows(connection)?,
            load_payload_shape_sample_rows(connection)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(LoadedRows {
        aggregates: load_aggregate_rows(connection)?,
        statuses: load_status_rows(connection)?,
        principals: load_principal_rows(connection)?,
        routing_contexts: load_routing_context_rows(connection)?,
        routing_principals: load_routing_principal_rows(connection)?,
        classifications: load_routing_classification_rows(connection)?,
        classified_stats: load_classified_signal_stat_rows(connection)?,
        classified_principals: load_classified_signal_principal_rows(connection)?,
        payload_stats,
        payload_samples,
        detector_states: Vec::new(),
        template_groups_json: None,
    })
}

fn load_aggregate_rows(
    connection: &Connection,
) -> Result<Vec<AggregateRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT
            method,
            endpoint_template,
            first_seen,
            last_seen,
            call_count,
            schema_mismatch_count,
            latency_count,
            latency_samples_json
        FROM discovery_endpoint_aggregates
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(AggregateRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                first_seen: row.get(2)?,
                last_seen: row.get(3)?,
                call_count: row.get(4)?,
                schema_mismatch_count: row.get(5)?,
                latency_count: row.get(6)?,
                latency_samples_json: row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_status_rows(
    connection: &Connection,
) -> Result<Vec<StatusRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, status, count
        FROM discovery_endpoint_status_counts
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(StatusRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                status: row.get(2)?,
                count: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_principal_rows(
    connection: &Connection,
) -> Result<Vec<PrincipalRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, user_id, issuer, auth_method, first_seen, last_seen
        FROM discovery_endpoint_principals
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(PrincipalRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                user_id: row.get(2)?,
                issuer: row.get(3)?,
                auth_method: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_routing_context_rows(
    connection: &Connection,
) -> Result<Vec<RoutingContextRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT
            method,
            endpoint_template,
            route_host,
            route_path_prefix,
            upstream_origin,
            first_seen,
            last_seen,
            call_count
        FROM discovery_endpoint_routing_contexts
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(RoutingContextRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                route_host: row.get(2)?,
                route_path_prefix: row.get(3)?,
                upstream_origin: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
                call_count: row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_routing_principal_rows(
    connection: &Connection,
) -> Result<Vec<RoutingPrincipalRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT
            method,
            endpoint_template,
            route_host,
            route_path_prefix,
            upstream_origin,
            user_id,
            issuer,
            auth_method
        FROM discovery_endpoint_routing_principals
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(RoutingPrincipalRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                route_host: row.get(2)?,
                route_path_prefix: row.get(3)?,
                upstream_origin: row.get(4)?,
                user_id: row.get(5)?,
                issuer: row.get(6)?,
                auth_method: row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_routing_classification_rows(
    connection: &Connection,
) -> Result<Vec<RoutingClassificationRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, first_classified_at
        FROM discovery_endpoint_routing_classifications
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(RoutingClassificationRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                first_classified_at: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_classified_signal_stat_rows(
    connection: &Connection,
) -> Result<Vec<ClassifiedSignalStatRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, call_count, schema_mismatch_count, error_count
        FROM discovery_endpoint_classified_signal_stats
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(ClassifiedSignalStatRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                call_count: row.get(2)?,
                schema_mismatch_count: row.get(3)?,
                error_count: row.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_classified_signal_principal_rows(
    connection: &Connection,
) -> Result<Vec<ClassifiedSignalPrincipalRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, user_id, issuer, auth_method
        FROM discovery_endpoint_classified_signal_principals
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(ClassifiedSignalPrincipalRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                user_id: row.get(2)?,
                issuer: row.get(3)?,
                auth_method: row.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_payload_shape_stat_rows(
    connection: &Connection,
) -> Result<Vec<PayloadShapeStatRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, shape_observation_count
        FROM discovery_payload_shape_stats
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(PayloadShapeStatRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                shape_observation_count: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn load_payload_shape_sample_rows(
    connection: &Connection,
) -> Result<Vec<PayloadShapeSampleRow>, EndpointAggregatorLoadError> {
    let mut statement = connection.prepare(
        r#"
        SELECT method, endpoint_template, observed_at, shape_hash, shape_json
        FROM discovery_payload_shape_samples
        ORDER BY method, endpoint_template, sample_slot
        "#,
    )?;

    let rows = statement
        .query_map([], |row| {
            Ok(PayloadShapeSampleRow {
                method: row.get(0)?,
                endpoint_template: row.get(1)?,
                observed_at: row.get(2)?,
                shape_hash: row.get(3)?,
                shape_json: row.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EndpointAggregatorLoadError::from)?;
    Ok(rows)
}

fn write_flush(
    connection: &mut Connection,
    batch: &PendingFlush,
    payload_capture_enabled: bool,
) -> Result<Vec<signals::Signal>, EndpointAggregatorFlushError> {
    let transaction = connection.transaction()?;

    for key in &batch.deleted_keys {
        delete_key(&transaction, key, payload_capture_enabled)?;
    }

    for aggregate in &batch.dirty_aggregates {
        upsert_aggregate(&transaction, aggregate, payload_capture_enabled)?;
    }

    // A key admitted and evicted inside the same flush window has already had
    // its (not yet written) rows deleted above, so writing its queued signal
    // now would leave a row no eviction can ever reach again.
    let pending_signals = batch.signals_surviving_deletions();

    let opened_signals = signals::insert_signals(&transaction, &pending_signals)?;

    transaction.commit()?;
    Ok(opened_signals)
}

fn delete_key(
    connection: &Connection,
    key: &EndpointKey,
    payload_capture_enabled: bool,
) -> rusqlite::Result<()> {
    if payload_capture_enabled {
        connection.execute(
            r#"
            DELETE FROM discovery_payload_shape_samples
            WHERE method = ?1 AND endpoint_template = ?2
            "#,
            params![key.method.as_str(), key.endpoint_template.as_str()],
        )?;
        connection.execute(
            r#"
            DELETE FROM discovery_payload_shape_stats
            WHERE method = ?1 AND endpoint_template = ?2
            "#,
            params![key.method.as_str(), key.endpoint_template.as_str()],
        )?;
    }

    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_classified_signal_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_classified_signal_stats
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_routing_classifications
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_routing_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_routing_contexts
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;

    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_status_counts
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_aggregates
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![key.method.as_str(), key.endpoint_template.as_str()],
    )?;

    // Signals derived from this aggregate outlive it otherwise, so an evicted
    // key keeps its row forever and the endpoint cap bounds nothing. `substr`
    // rather than `LIKE` so a template containing `%` or `_` is matched
    // literally.
    let endpoint_target = signals::endpoint_target_key(&key.method, &key.endpoint_template);
    let principal_prefix = format!("{endpoint_target} ");
    connection.execute(
        r#"
        DELETE FROM discovery_signals
        WHERE (target_kind = ?1 AND target_key = ?3)
           OR (target_kind = ?2 AND substr(target_key, 1, ?4) = ?5)
        "#,
        params![
            ENDPOINT_TARGET_KIND,
            PRINCIPAL_ENDPOINT_TARGET_KIND,
            endpoint_target.as_str(),
            i64_from_usize(principal_prefix.chars().count()),
            principal_prefix.as_str(),
        ],
    )?;
    Ok(())
}

fn upsert_aggregate(
    connection: &Connection,
    aggregate: &EndpointAggregate,
    payload_capture_enabled: bool,
) -> Result<(), EndpointAggregatorFlushError> {
    let percentiles = aggregate.latency_percentiles();
    let latency_samples_json = serde_json::to_string(&aggregate.latency_samples)?;
    let distinct_principal_count = i64_from_usize(aggregate.principals.len());

    connection.execute(
        UPSERT_AGGREGATE_SQL,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str(),
            aggregate.first_seen.as_str(),
            aggregate.last_seen.as_str(),
            i64_from_u64(aggregate.call_count),
            i64_from_u64(aggregate.schema_mismatch_count),
            i64_from_u64(aggregate.latency_count),
            i64_from_u64(percentiles.p50_ms),
            i64_from_u64(percentiles.p95_ms),
            i64_from_u64(percentiles.p99_ms),
            latency_samples_json,
            distinct_principal_count,
            utc_timestamp_rfc3339(),
        ],
    )?;

    if let Some(first_classified_at) = aggregate.routing_context_known_since.as_deref() {
        connection.execute(
            r#"
            INSERT INTO discovery_endpoint_routing_classifications (
                method,
                endpoint_template,
                first_classified_at
            ) VALUES (?1, ?2, ?3)
            ON CONFLICT(method, endpoint_template) DO UPDATE SET
                first_classified_at = CASE
                    WHEN julianday(excluded.first_classified_at)
                       < julianday(discovery_endpoint_routing_classifications.first_classified_at)
                    THEN excluded.first_classified_at
                    ELSE discovery_endpoint_routing_classifications.first_classified_at
                END
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                first_classified_at,
            ],
        )?;
    }

    connection.execute(
        r#"
        INSERT INTO discovery_endpoint_classified_signal_stats (
            method,
            endpoint_template,
            call_count,
            schema_mismatch_count,
            error_count
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(method, endpoint_template) DO UPDATE SET
            call_count = excluded.call_count,
            schema_mismatch_count = excluded.schema_mismatch_count,
            error_count = excluded.error_count
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str(),
            i64_from_u64(aggregate.classified_signal_state.call_count),
            i64_from_u64(aggregate.classified_signal_state.schema_mismatch_count),
            i64_from_u64(aggregate.classified_signal_state.error_count),
        ],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_classified_signal_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;
    for principal in &aggregate.classified_signal_state.principals {
        connection.execute(
            r#"
            INSERT INTO discovery_endpoint_classified_signal_principals (
                method, endpoint_template, user_id, issuer, auth_method
            ) VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                principal.user_id.as_str(),
                principal.issuer.as_str(),
                principal.auth_method.as_str(),
            ],
        )?;
    }

    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_routing_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;
    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_routing_contexts
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;
    for context in aggregate.routing_contexts.values() {
        connection.execute(
            r#"
            INSERT INTO discovery_endpoint_routing_contexts (
                method,
                endpoint_template,
                route_host,
                route_path_prefix,
                upstream_origin,
                first_seen,
                last_seen,
                call_count,
                distinct_principal_count,
                updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                context.key.route_host.as_str(),
                context.key.route_path_prefix.as_str(),
                context.key.upstream_origin.as_str(),
                context.first_seen.as_str(),
                context.last_seen.as_str(),
                i64_from_u64(context.call_count),
                i64_from_usize(context.principals.len()),
                utc_timestamp_rfc3339(),
            ],
        )?;
        for principal in &context.principals {
            connection.execute(
                r#"
                INSERT INTO discovery_endpoint_routing_principals (
                    method,
                    endpoint_template,
                    route_host,
                    route_path_prefix,
                    upstream_origin,
                    user_id,
                    issuer,
                    auth_method
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
                params![
                    aggregate.key.method.as_str(),
                    aggregate.key.endpoint_template.as_str(),
                    context.key.route_host.as_str(),
                    context.key.route_path_prefix.as_str(),
                    context.key.upstream_origin.as_str(),
                    principal.user_id.as_str(),
                    principal.issuer.as_str(),
                    principal.auth_method.as_str(),
                ],
            )?;
        }
    }

    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_status_counts
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;
    for (status, count) in &aggregate.status_counts {
        connection.execute(
            r#"
            INSERT INTO discovery_endpoint_status_counts (
                method, endpoint_template, status, count
            ) VALUES (?1, ?2, ?3, ?4)
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                i64::from(*status),
                i64_from_u64(*count),
            ],
        )?;
    }

    connection.execute(
        r#"
        DELETE FROM discovery_endpoint_principals
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;
    for (principal, seen) in &aggregate.principals {
        connection.execute(
            r#"
            INSERT INTO discovery_endpoint_principals (
                method, endpoint_template, user_id, issuer, auth_method, first_seen, last_seen
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                principal.user_id.as_str(),
                principal.issuer.as_str(),
                principal.auth_method.as_str(),
                seen.first_seen.as_str(),
                seen.last_seen.as_str(),
            ],
        )?;
    }

    if payload_capture_enabled {
        upsert_payload_shape_samples(connection, aggregate)?;
    }

    Ok(())
}

fn upsert_payload_shape_samples(
    connection: &Connection,
    aggregate: &EndpointAggregate,
) -> Result<(), EndpointAggregatorFlushError> {
    connection.execute(
        r#"
        DELETE FROM discovery_payload_shape_samples
        WHERE method = ?1 AND endpoint_template = ?2
        "#,
        params![
            aggregate.key.method.as_str(),
            aggregate.key.endpoint_template.as_str()
        ],
    )?;

    for (slot, sample) in aggregate.payload_shape_samples.iter().enumerate() {
        connection.execute(
            r#"
            INSERT INTO discovery_payload_shape_samples (
                method,
                endpoint_template,
                sample_slot,
                observed_at,
                shape_hash,
                shape_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                i64_from_usize(slot),
                sample.observed_at.as_str(),
                sample.shape_hash.as_str(),
                serde_json::to_string(&sample.shape)?,
            ],
        )?;
    }

    if aggregate.payload_shape_observation_count > 0 {
        connection.execute(
            r#"
            INSERT INTO discovery_payload_shape_stats (
                method,
                endpoint_template,
                shape_observation_count,
                updated_at
            ) VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(method, endpoint_template) DO UPDATE SET
                shape_observation_count = excluded.shape_observation_count,
                updated_at = excluded.updated_at
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str(),
                i64_from_u64(aggregate.payload_shape_observation_count),
                utc_timestamp_rfc3339(),
            ],
        )?;
    } else {
        connection.execute(
            r#"
            DELETE FROM discovery_payload_shape_stats
            WHERE method = ?1 AND endpoint_template = ?2
            "#,
            params![
                aggregate.key.method.as_str(),
                aggregate.key.endpoint_template.as_str()
            ],
        )?;
    }

    Ok(())
}

fn flusher_loop(
    shared: Arc<EndpointAggregatorShared>,
    shutdown_rx: mpsc::Receiver<()>,
    flush_interval: StdDuration,
) {
    loop {
        match shutdown_rx.recv_timeout(flush_interval) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                shared.flush_state();
                return;
            }
            Err(RecvTimeoutError::Timeout) => shared.flush_state(),
        }
    }
}

fn take_mutex_value<T>(
    mutex: &Mutex<Option<T>>,
    lock_name: &'static str,
    shared: &EndpointAggregatorShared,
) -> Option<T> {
    match mutex.lock() {
        Ok(mut guard) => guard.take(),
        Err(poisoned) => {
            ::metrics::counter!(
                LOCK_POISON_RECOVERIES_TOTAL,
                "component" => "discovery",
                "lock" => lock_name
            )
            .increment(1);
            tracing::error!(
                path = %shared.path.display(),
                lock = lock_name,
                "discovery aggregator shutdown lock poisoned; recovering"
            );
            let mut guard = poisoned.into_inner();
            guard.take()
        }
    }
}

fn parse_u16(value: &Value) -> Option<u16> {
    parse_u64(value).and_then(|value| u16::try_from(value).ok())
}

fn parse_u64(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|value| u64::try_from(value).ok()))
        .or_else(|| {
            let value = value.as_f64()?;
            if value.is_finite() && value.fract() == 0.0 && value >= 0.0 && value <= u64::MAX as f64
            {
                Some(value as u64)
            } else {
                None
            }
        })
}

fn optional_nonempty_payload_string(event: &AuditEvent, field: &str) -> Option<String> {
    event
        .payload
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn empty_string_as_none(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn is_error_status(status: u16) -> bool {
    (400..=599).contains(&status)
}

fn timestamp_seconds(timestamp: &str) -> Option<i64> {
    OffsetDateTime::parse(timestamp, &Rfc3339)
        .map(|timestamp| timestamp.unix_timestamp())
        .ok()
}

fn contains_placeholder(template: &str) -> bool {
    template.contains(ID_PLACEHOLDER) || template.contains(PARAM_PLACEHOLDER)
}

fn contains_param_placeholder(template: &str) -> bool {
    template.contains(PARAM_PLACEHOLDER)
}

fn match_template_score(template: &str, path: &str) -> Option<TemplateMatchScore> {
    let template_segments = split_path(template);
    let path_segments = split_path(path);

    if template_segments.len() != path_segments.len() {
        return None;
    }

    let mut score = TemplateMatchScore {
        exact_literals: 0,
        wildcard_segments: 0,
    };

    for (template_segment, path_segment) in template_segments.iter().zip(path_segments.iter()) {
        match *template_segment {
            PARAM_PLACEHOLDER => score.wildcard_segments += 1,
            ID_PLACEHOLDER if is_id_segment(path_segment) => score.wildcard_segments += 1,
            value if value == *path_segment => score.exact_literals += 1,
            _ => return None,
        }
    }

    Some(score)
}

fn endpoint_matches_target_template(endpoint_template: &str, target_template: &str) -> bool {
    let endpoint_segments = split_path(endpoint_template);
    let target_segments = split_path(target_template);

    if endpoint_segments.len() != target_segments.len() {
        return false;
    }

    endpoint_segments.iter().zip(target_segments.iter()).all(
        |(endpoint_segment, target_segment)| match *target_segment {
            PARAM_PLACEHOLDER => {
                *endpoint_segment == PARAM_PLACEHOLDER
                    || (*endpoint_segment != ID_PLACEHOLDER
                        && !endpoint_segment.starts_with('{')
                        && !endpoint_segment.ends_with('}'))
            }
            ID_PLACEHOLDER => {
                *endpoint_segment == ID_PLACEHOLDER || is_id_segment(endpoint_segment)
            }
            target => target == *endpoint_segment,
        },
    )
}

fn split_path(path: &str) -> Vec<&str> {
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    let path = path.strip_prefix('/').unwrap_or(path);

    if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    }
}

fn is_id_segment(segment: &str) -> bool {
    let path = format!("/{segment}");
    template_stateless(&path) == "/{id}"
}

fn offer_latency_sample(
    observation_count: u64,
    latency_ms: u64,
    samples: &mut Vec<u64>,
    sample_limit: usize,
) {
    if samples.len() < sample_limit {
        samples.push(latency_ms);
        return;
    }

    let slot = deterministic_sample_slot(observation_count, latency_ms) % observation_count.max(1);
    if slot < sample_limit as u64 {
        samples[slot as usize] = latency_ms;
    }
}

/// Measure the serialized shape without ever materializing it, so an oversized
/// value costs the size of one write buffer rather than its own length.
fn payload_shape_fits_sample_budget(shape: &Value) -> bool {
    struct BudgetedByteCounter {
        remaining: usize,
    }

    impl io::Write for BudgetedByteCounter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.remaining = self.remaining.checked_sub(buffer.len()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WriteZero,
                    "payload shape exceeds the sample byte budget",
                )
            })?;
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut counter = BudgetedByteCounter {
        remaining: MAX_PAYLOAD_SHAPE_SAMPLE_BYTES,
    };
    serde_json::to_writer(&mut counter, shape).is_ok()
}

fn offer_payload_shape_sample(
    observation_count: u64,
    sample: PayloadShapeSample,
    samples: &mut Vec<PayloadShapeSample>,
    sample_limit: usize,
) {
    if samples.len() < sample_limit {
        samples.push(sample);
        return;
    }

    let slot = deterministic_sample_slot(
        observation_count,
        hash_prefix_u64(&sample.shape_hash).rotate_left(17),
    ) % observation_count.max(1);
    if slot < sample_limit as u64 {
        samples[slot as usize] = sample;
    }
}

fn deterministic_sample_slot(observation_count: u64, sample_seed: u64) -> u64 {
    let mut value = observation_count ^ sample_seed.rotate_left(13);
    value = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

fn hash_prefix_u64(hash: &str) -> u64 {
    let hex = hash.strip_prefix("sha256:").unwrap_or(hash);
    let prefix = hex.get(..16).unwrap_or(hex);
    u64::from_str_radix(prefix, 16).unwrap_or(0)
}

fn percentile(sorted_samples: &[u64], percentile: usize) -> u64 {
    debug_assert!(!sorted_samples.is_empty());
    let rank = ((percentile * sorted_samples.len()).div_ceil(100)).saturating_sub(1);
    sorted_samples[rank.min(sorted_samples.len() - 1)]
}

fn timestamp_before(left: &str, right: &str) -> bool {
    compare_timestamps(left, right).is_lt()
}

fn timestamp_after(left: &str, right: &str) -> bool {
    compare_timestamps(left, right).is_gt()
}

fn compare_timestamps(left: &str, right: &str) -> std::cmp::Ordering {
    match (
        OffsetDateTime::parse(left, &Rfc3339),
        OffsetDateTime::parse(right, &Rfc3339),
    ) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ => left.cmp(right),
    }
}

fn utc_timestamp_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("current UTC timestamp should format as RFC 3339")
}

fn non_negative_i64_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn i64_from_u64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_from_usize(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::Arc,
        time::Instant,
    };

    use serde_json::json;

    use super::*;
    use crate::audit::{Actor, AuditLog};
    use crate::discovery::signals::SignalDetectorConfig;

    #[test]
    fn varied_parameter_noise_rolls_up_to_stable_endpoint_rows() {
        let db = TempDb::new("path-noise");
        let sink = aggregator_sink(&db.path);

        for (index, path) in [
            "/v1/widgets/123",
            "/v1/widgets/550e8400-e29b-41d4-a716-446655440000",
            "/v1/widgets/alpha-widget",
            "/v1/widgets/beta_widget",
            "/v1/widgets/gamma.widget",
            "/v1/widgets/delta~widget",
        ]
        .iter()
        .enumerate()
        {
            sink.emit(&observed_event(
                "GET",
                path,
                200,
                10,
                Some("user-1"),
                timestamp(index),
            ));
        }

        sink.flush_for_test();

        assert_eq!(
            aggregate_counts(&db.path),
            vec![
                ("GET".to_owned(), "/v1/widgets/{id}".to_owned(), 2),
                ("GET".to_owned(), "/v1/widgets/{param}".to_owned(), 4),
            ]
        );
    }

    #[test]
    fn endpoint_cardinality_is_capped_with_eviction() {
        let db = TempDb::new("endpoint-cardinality-cap");
        let sink = aggregator_sink_with_endpoint_limit(&db.path, 8);

        for index in 0..100 {
            sink.emit(&observed_event(
                "GET",
                &format!("/rnd-{index}"),
                404,
                1,
                None,
                timestamp_at(index),
            ));

            assert!(sink.shared.state_guard().aggregates.len() <= 8);
        }

        sink.flush_for_test();
        assert!(aggregate_counts(&db.path).len() <= 8);
    }

    #[test]
    fn recently_observed_endpoints_survive_cardinality_eviction() {
        let db = TempDb::new("endpoint-cardinality-lru");
        let sink = aggregator_sink_with_endpoint_limit(&db.path, 8);
        sink.emit(&observed_event(
            "GET",
            "/keep",
            200,
            1,
            None,
            timestamp_at(0),
        ));

        for index in 1..=50 {
            sink.emit(&observed_event(
                "GET",
                &format!("/rnd-{index}"),
                404,
                1,
                None,
                timestamp_at(index),
            ));
            if index % 5 == 0 {
                sink.emit(&observed_event(
                    "GET",
                    "/keep",
                    200,
                    1,
                    None,
                    timestamp_at(index + 100),
                ));
            }
        }

        sink.flush_for_test();
        let aggregates = aggregate_counts(&db.path);
        assert!(aggregates.len() <= 8);
        assert!(aggregates.iter().any(|(method, template, call_count)| {
            method == "GET" && template == "/keep" && *call_count == 11
        }));
    }

    #[test]
    fn load_trims_persisted_aggregates_over_capacity() {
        let db = TempDb::new("endpoint-cardinality-load-trim");
        {
            let sink = aggregator_sink_with_endpoint_limit(&db.path, 0);
            for index in 0..20 {
                sink.emit(&observed_event(
                    "GET",
                    &format!("/persisted-{index}"),
                    200,
                    1,
                    Some("user-1"),
                    timestamp_at(index),
                ));
            }
            sink.flush_for_test();
            assert_eq!(aggregate_counts(&db.path).len(), 20);
        }

        let sink = aggregator_sink_with_endpoint_limit(&db.path, 5);
        {
            let state = sink.shared.state_guard();
            assert_eq!(state.aggregates.len(), 5);
            assert_eq!(state.deleted_keys.len(), 15);
        }
        sink.flush_for_test();

        let aggregates = aggregate_counts(&db.path);
        assert_eq!(aggregates.len(), 5);
        for index in 15..20 {
            assert!(aggregates.iter().any(|(method, template, _)| {
                method == "GET" && template == &format!("/persisted-{index}")
            }));
        }
    }

    #[test]
    fn unlimited_endpoint_limit_zero_disables_cap() {
        let db = TempDb::new("endpoint-cardinality-unlimited");
        let sink = aggregator_sink_with_endpoint_limit(&db.path, 0);

        for index in 0..30 {
            sink.emit(&observed_event(
                "GET",
                &format!("/rnd-{index}"),
                404,
                1,
                None,
                timestamp_at(index),
            ));
        }

        sink.flush_for_test();
        assert_eq!(aggregate_counts(&db.path).len(), 30);
    }

    #[test]
    fn routing_contexts_preserve_host_and_upstream_variants() {
        let db = TempDb::new("routing-contexts");
        let sink = aggregator_sink(&db.path);

        for (host, origin, user_id) in [
            ("api.example.test", "https://api.internal", "user-1"),
            ("admin.example.test", "https://admin.internal", "user-2"),
        ] {
            let mut event = observed_event(
                "GET",
                "/users/123",
                200,
                10,
                Some(user_id),
                "2024-06-01T12:00:00Z",
            );
            event.payload["upstream_route_host"] = json!(host);
            event.payload["upstream_route_path_prefix"] = json!("/users");
            event.payload["upstream_origin"] = json!(origin);
            sink.emit(&event);
        }
        sink.flush_for_test();

        let connection = Connection::open(&db.path).expect("database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT
                    route_host,
                    route_path_prefix,
                    upstream_origin,
                    call_count,
                    distinct_principal_count
                FROM discovery_endpoint_routing_contexts
                WHERE method = 'GET' AND endpoint_template = '/users/{id}'
                ORDER BY route_host
                "#,
            )
            .expect("routing contexts should query");
        let contexts = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .expect("routing contexts should map")
            .collect::<Result<Vec<_>, _>>()
            .expect("routing contexts should collect");

        assert_eq!(
            contexts,
            vec![
                (
                    "admin.example.test".to_owned(),
                    "/users".to_owned(),
                    "https://admin.internal".to_owned(),
                    1,
                    1,
                ),
                (
                    "api.example.test".to_owned(),
                    "/users".to_owned(),
                    "https://api.internal".to_owned(),
                    1,
                    1,
                ),
            ]
        );
    }

    #[test]
    fn routing_contexts_preserve_contextless_and_routed_variants_together() {
        let db = TempDb::new("mixed-routing-contexts");
        let sink = aggregator_sink(&db.path);

        sink.emit(&observed_event(
            "GET",
            "/reports/123",
            200,
            10,
            Some("user-1"),
            "2024-06-01T12:00:00Z",
        ));
        let mut routed = observed_event(
            "GET",
            "/reports/456",
            200,
            12,
            Some("user-2"),
            "2024-06-01T12:01:00Z",
        );
        routed.payload["upstream_route_path_prefix"] = json!("/reports");
        routed.payload["upstream_origin"] = json!("https://reports.internal");
        sink.emit(&routed);
        sink.flush_for_test();

        let store = crate::discovery::query::DiscoveryQueryStore::open(&db.path)
            .expect("discovery query store should open");
        let endpoints = store
            .observed_endpoints()
            .expect("routing variants should query");
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].route_path_prefix, None);
        assert_eq!(endpoints[0].upstream_origin, None);
        assert_eq!(endpoints[1].route_path_prefix.as_deref(), Some("/reports"));
        assert_eq!(
            endpoints[1].upstream_origin.as_deref(),
            Some("https://reports.internal")
        );
        let detail = store
            .get_endpoint("GET", "/reports/{id}", 24)
            .expect("endpoint detail should query")
            .expect("endpoint detail should exist");
        assert_eq!(detail.routing_contexts.len(), 2);
        assert_eq!(detail.routing_contexts[0].upstream_origin, None);
        assert_eq!(
            detail.routing_contexts[1].upstream_origin.as_deref(),
            Some("https://reports.internal")
        );
    }

    #[test]
    fn routing_classification_timestamp_survives_aggregator_restart() {
        let db = TempDb::new("routing-classification-restart");
        {
            let sink = aggregator_sink(&db.path);
            let mut event = observed_event(
                "GET",
                "/local/123",
                200,
                10,
                Some("user-1"),
                "2024-06-01T12:00:00Z",
            );
            event.payload["routing_context_known"] = json!(true);
            sink.emit(&event);
            sink.flush_for_test();
        }

        {
            let sink = aggregator_sink(&db.path);
            let mut event = observed_event(
                "GET",
                "/local/456",
                200,
                10,
                Some("user-2"),
                "2024-06-01T13:00:00Z",
            );
            event.payload["routing_context_known"] = json!(true);
            sink.emit(&event);
            sink.flush_for_test();
        }

        let connection = Connection::open(&db.path).expect("database should open");
        let first_classified_at: String = connection
            .query_row(
                r#"
                SELECT first_classified_at
                FROM discovery_endpoint_routing_classifications
                WHERE method = 'GET' AND endpoint_template = '/local/{id}'
                "#,
                [],
                |row| row.get(0),
            )
            .expect("routing classification should query");
        assert_eq!(first_classified_at, "2024-06-01T12:00:00Z");
        assert_eq!(
            aggregate_snapshot(&db.path, "GET", "/local/{id}").call_count,
            2
        );
    }

    #[test]
    fn status_timestamps_and_latency_percentiles_accumulate() {
        let db = TempDb::new("status-latency");
        let sink = aggregator_sink(&db.path);

        for (path, status, latency, timestamp) in [
            ("/reports/123", 200, 10, "2024-06-01T12:00:01Z"),
            ("/reports/456", 500, 30, "2024-06-01T12:00:03Z"),
            ("/reports/789", 200, 20, "2024-06-01T12:00:02Z"),
        ] {
            sink.emit(&observed_event(
                "GET",
                path,
                status,
                latency,
                Some("user-1"),
                timestamp,
            ));
        }

        sink.flush_for_test();

        let aggregate = aggregate_snapshot(&db.path, "GET", "/reports/{id}");
        assert_eq!(aggregate.first_seen, "2024-06-01T12:00:01Z");
        assert_eq!(aggregate.last_seen, "2024-06-01T12:00:03Z");
        assert_eq!(aggregate.call_count, 3);
        assert_eq!(aggregate.latency_p50_ms, 20);
        assert_eq!(aggregate.latency_p95_ms, 30);
        assert_eq!(aggregate.latency_p99_ms, 30);
        assert_eq!(
            status_counts(&db.path, "GET", "/reports/{id}"),
            BTreeMap::from([(200, 2), (500, 1)])
        );
    }

    #[test]
    fn schema_mismatch_true_events_roll_up_per_endpoint() {
        let db = TempDb::new("schema-mismatch-rollup");
        let sink = aggregator_sink(&db.path);

        sink.emit(&observed_event_with_schema_mismatch(
            "GET",
            "/reports/123",
            200,
            10,
            Some("user-1"),
            "2024-06-01T12:00:00Z",
            true,
        ));
        sink.emit(&observed_event_with_schema_mismatch(
            "GET",
            "/reports/456",
            200,
            12,
            Some("user-1"),
            "2024-06-01T12:00:01Z",
            false,
        ));
        sink.emit(&observed_event(
            "GET",
            "/reports/789",
            200,
            14,
            Some("user-1"),
            "2024-06-01T12:00:02Z",
        ));
        sink.flush_for_test();

        let aggregate = aggregate_snapshot(&db.path, "GET", "/reports/{id}");
        assert_eq!(aggregate.call_count, 3);
        assert_eq!(aggregate.schema_mismatch_count, 1);
    }

    #[test]
    fn distinct_principals_are_tracked_exactly_and_ignore_unauthenticated_requests() {
        let db = TempDb::new("principals");
        let sink = aggregator_sink(&db.path);

        for (index, user_id) in [
            Some("alice"),
            Some("bob"),
            Some("alice"),
            None,
            Some("charlie"),
        ]
        .into_iter()
        .enumerate()
        {
            sink.emit(&observed_event(
                "POST",
                "/sessions/123",
                201,
                5,
                user_id,
                timestamp(index),
            ));
        }

        sink.flush_for_test();

        let aggregate = aggregate_snapshot(&db.path, "POST", "/sessions/{id}");
        assert_eq!(aggregate.call_count, 5);
        assert_eq!(aggregate.distinct_principal_count, 3);
        assert_eq!(
            principal_ids(&db.path, "POST", "/sessions/{id}"),
            vec!["alice".to_owned(), "bob".to_owned(), "charlie".to_owned(),]
        );
    }

    #[test]
    fn persisted_state_loads_after_restart_and_continues_accumulating() {
        let db = TempDb::new("restart");

        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&observed_event(
                "GET",
                "/accounts/123",
                200,
                7,
                Some("alice"),
                "2024-06-01T12:00:00Z",
            ));
            sink.emit(&observed_event(
                "GET",
                "/accounts/456",
                404,
                9,
                Some("bob"),
                "2024-06-01T12:00:01Z",
            ));
        }

        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&observed_event(
                "GET",
                "/accounts/789",
                200,
                11,
                Some("alice"),
                "2024-06-01T12:00:02Z",
            ));
            sink.flush_for_test();
        }

        let aggregate = aggregate_snapshot(&db.path, "GET", "/accounts/{id}");
        assert_eq!(aggregate.call_count, 3);
        assert_eq!(aggregate.distinct_principal_count, 2);
        assert_eq!(
            status_counts(&db.path, "GET", "/accounts/{id}"),
            BTreeMap::from([(200, 2), (404, 1)])
        );
    }

    #[test]
    fn new_endpoint_seen_signal_fires_once_for_genuinely_new_endpoint() {
        let db = TempDb::new("new-endpoint-signal-once");
        let sink = aggregator_sink(&db.path);

        sink.emit(&observed_event(
            "GET",
            "/signals/123",
            200,
            11,
            Some("alice"),
            "2024-06-01T12:00:00Z",
        ));
        sink.emit(&observed_event(
            "GET",
            "/signals/456",
            200,
            9,
            Some("bob"),
            "2024-06-01T12:00:01Z",
        ));
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "new_endpoint_seen");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].signal_type, "new_endpoint_seen");
        assert_eq!(rows[0].target_kind, "endpoint");
        assert_eq!(rows[0].target_key, "GET /signals/{id}");
        assert_eq!(rows[0].state, "open");
        assert!(
            rows[0].explanation.contains("GET /signals/{id}"),
            "signal explanation should name the endpoint: {}",
            rows[0].explanation
        );

        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["first_seen"], json!("2024-06-01T12:00:00Z"));
        assert_eq!(evidence["initial_call_count"], json!(1));
        assert_eq!(evidence["initial_principal"], json!("alice"));
    }

    #[test]
    fn new_endpoint_seen_signal_does_not_backfill_preexisting_discovery_rows() {
        let db = TempDb::new("new-endpoint-signal-preexisting");

        drop(aggregator_sink(&db.path));
        insert_aggregate_without_signal(&db.path, "GET", "/preexisting/{id}");

        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&observed_event(
                "GET",
                "/preexisting/456",
                200,
                9,
                Some("bob"),
                "2024-06-01T12:00:01Z",
            ));
            sink.flush_for_test();
        }

        assert_eq!(
            signal_rows_by_type(&db.path, "new_endpoint_seen"),
            Vec::<SignalRow>::new()
        );
    }

    #[test]
    fn schema_mismatch_signal_fires_once_when_count_crosses_threshold() {
        let db = TempDb::new("schema-mismatch-signal");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                schema_mismatch_threshold: 2,
                ..SignalDetectorConfig::default()
            },
        );

        sink.emit(&observed_event_with_schema_mismatch(
            "GET",
            "/schemas/123",
            200,
            10,
            Some("alice"),
            "2024-06-01T12:00:00Z",
            true,
        ));
        sink.flush_for_test();
        assert!(
            signal_rows_by_type(&db.path, "schema_mismatch").is_empty(),
            "schema mismatch signal should wait until the configured count threshold is crossed"
        );

        sink.emit(&observed_event_with_schema_mismatch(
            "GET",
            "/schemas/456",
            200,
            12,
            Some("alice"),
            "2024-06-01T12:00:01Z",
            true,
        ));
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "schema_mismatch");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_kind, "endpoint");
        assert_eq!(rows[0].target_key, "GET /schemas/{id}");
        assert!(rows[0].explanation.contains("2 schema mismatches"));
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["schema_mismatch_count"], json!(2));
        assert_eq!(evidence["call_count"], json!(2));
        assert_eq!(evidence["threshold"], json!(2));

        sink.emit(&observed_event_with_schema_mismatch(
            "GET",
            "/schemas/789",
            200,
            11,
            Some("alice"),
            "2024-06-01T12:00:02Z",
            true,
        ));
        sink.flush_for_test();
        assert_eq!(
            signal_rows_by_type(&db.path, "schema_mismatch").len(),
            1,
            "schema mismatch signal should be idempotent per endpoint"
        );
    }

    #[test]
    fn legacy_schema_mismatches_do_not_cross_classified_signal_threshold() {
        let db = TempDb::new("legacy-schema-mismatch-signal");
        let signal_config = SignalDetectorConfig {
            schema_mismatch_threshold: 2,
            ..SignalDetectorConfig::default()
        };
        {
            let sink = aggregator_sink_with_signal_config(&db.path, signal_config);
            let mut legacy = legacy_observed_event(
                "GET",
                "/legacy-schemas/123",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:00:00Z",
            );
            legacy.payload["schema_mismatch"] = json!(true);
            legacy.payload["upstream_origin"] = json!("https://legacy.internal");
            sink.emit(&legacy);
            sink.emit(&observed_event_with_schema_mismatch(
                "GET",
                "/legacy-schemas/456",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:00:01Z",
                true,
            ));
            sink.flush_for_test();
        }

        assert!(
            signal_rows_by_type(&db.path, "schema_mismatch").is_empty(),
            "the first classified mismatch must not combine with legacy mismatch history"
        );

        {
            let sink = aggregator_sink_with_signal_config(&db.path, signal_config);
            sink.emit(&observed_event_with_schema_mismatch(
                "GET",
                "/legacy-schemas/789",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:00:02Z",
                true,
            ));
            sink.flush_for_test();
        }

        let rows = signal_rows_by_type(&db.path, "schema_mismatch");
        assert_eq!(rows.len(), 1);
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["call_count"], json!(2));
        assert_eq!(evidence["schema_mismatch_count"], json!(2));
        let connection = Connection::open(&db.path).expect("database should open");
        let first_classified_at: String = connection
            .query_row(
                r#"
                SELECT first_classified_at
                FROM discovery_endpoint_routing_classifications
                WHERE method = 'GET' AND endpoint_template = '/legacy-schemas/{id}'
                "#,
                [],
                |row| row.get(0),
            )
            .expect("routing classification should query");
        assert_eq!(first_classified_at, "2024-06-01T12:00:01Z");
        let context_count: i64 = connection
            .query_row(
                r#"
                SELECT COUNT(*)
                FROM discovery_endpoint_routing_contexts
                WHERE method = 'GET' AND endpoint_template = '/legacy-schemas/{id}'
                "#,
                [],
                |row| row.get(0),
            )
            .expect("routing context count should query");
        assert_eq!(context_count, 1);
        let classified_origin: String = connection
            .query_row(
                r#"
                SELECT upstream_origin
                FROM discovery_endpoint_routing_contexts
                WHERE method = 'GET' AND endpoint_template = '/legacy-schemas/{id}'
                "#,
                [],
                |row| row.get(0),
            )
            .expect("classified context should query");
        assert_eq!(classified_origin, "");
    }

    #[test]
    fn error_rate_spike_signal_waits_for_sample_floor_then_fires_once() {
        let db = TempDb::new("error-rate-spike-signal");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                error_rate_spike_threshold: 0.40,
                ..SignalDetectorConfig::default()
            },
        );

        for index in 0..20 {
            sink.emit(&observed_event(
                "GET",
                "/errors/steady",
                200,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        for index in 20..39 {
            sink.emit(&observed_event(
                "GET",
                "/errors/steady",
                500,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        sink.flush_for_test();
        assert!(
            signal_rows_by_type(&db.path, "error_rate_spike").is_empty(),
            "error rate spike signal should wait for both recent and baseline sample floors"
        );

        sink.emit(&observed_event(
            "GET",
            "/errors/steady",
            500,
            10,
            Some("alice"),
            timestamp_at(39),
        ));
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "error_rate_spike");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_key, "GET /errors/steady");
        assert!(rows[0].explanation.contains("100.0%"));
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["recent_sample_count"], json!(20));
        assert_eq!(evidence["recent_error_count"], json!(20));
        assert_eq!(evidence["baseline_sample_count"], json!(20));
        assert_eq!(evidence["baseline_error_count"], json!(0));
        assert_eq!(evidence["threshold_delta"], json!(0.40));

        for index in 40..45 {
            sink.emit(&observed_event(
                "GET",
                "/errors/steady",
                500,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        sink.flush_for_test();
        assert_eq!(
            signal_rows_by_type(&db.path, "error_rate_spike").len(),
            1,
            "error rate spike signal should be idempotent per endpoint"
        );
    }

    fn in_memory_state(signal_detector_config: SignalDetectorConfig) -> AggregatorState {
        AggregatorState::from_rows(LoadedRows::default(), false, 0, signal_detector_config)
            .expect("empty rows should build a state")
    }

    fn observation(event: &AuditEvent) -> ObservedRequest {
        ObservedRequest::from_event(event).expect("event should be an observation")
    }

    fn aggregate_row(aggregate: &EndpointAggregate) -> AggregateRow {
        AggregateRow {
            method: aggregate.key.method.clone(),
            endpoint_template: aggregate.key.endpoint_template.clone(),
            first_seen: aggregate.first_seen.clone(),
            last_seen: aggregate.last_seen.clone(),
            call_count: i64_from_u64(aggregate.call_count),
            schema_mismatch_count: i64_from_u64(aggregate.schema_mismatch_count),
            latency_count: i64_from_u64(aggregate.latency_count),
            latency_samples_json: serde_json::to_string(&aggregate.latency_samples)
                .expect("latency samples should serialize"),
        }
    }

    fn classified_stat_row(aggregate: &EndpointAggregate) -> ClassifiedSignalStatRow {
        let state = &aggregate.classified_signal_state;
        ClassifiedSignalStatRow {
            method: aggregate.key.method.clone(),
            endpoint_template: aggregate.key.endpoint_template.clone(),
            call_count: i64_from_u64(state.call_count),
            schema_mismatch_count: i64_from_u64(state.schema_mismatch_count),
            error_count: i64_from_u64(state.error_count),
        }
    }

    #[test]
    fn observed_request_carries_the_audit_event_id() {
        let event = observed_event("GET", "/orders/1", 200, 10, Some("alice"), timestamp(0));
        let observation = observation(&event);

        assert_eq!(observation.event_id, event.event_id);
        assert!(!observation.event_id.is_empty());
    }

    #[test]
    fn persisted_detector_state_lets_a_successor_continue_the_error_window() {
        let config = SignalDetectorConfig {
            error_rate_spike_threshold: 0.40,
            ..SignalDetectorConfig::default()
        };
        let mut leader = in_memory_state(config);
        for index in 0..20 {
            leader.observe(observation(&observed_event(
                "GET",
                "/errors/steady",
                200,
                10,
                Some("alice"),
                timestamp_at(index),
            )));
        }
        for index in 20..39 {
            leader.observe(observation(&observed_event(
                "GET",
                "/errors/steady",
                500,
                10,
                Some("alice"),
                timestamp_at(index),
            )));
        }
        let batch = leader.pending_flush();
        assert_eq!(batch.dirty_aggregates.len(), 1);
        assert!(
            !batch
                .pending_signals
                .iter()
                .any(|signal| signal.signal_type == signals::ERROR_RATE_SPIKE_SIGNAL_TYPE),
            "the spike needs one more error sample"
        );
        let aggregate = &batch.dirty_aggregates[0];
        let detector_states = AggregatorState::detector_states_for(&batch);
        assert_eq!(detector_states.len(), 1);
        assert_eq!(detector_states[0].0, aggregate.key);

        let last_error = observation(&observed_event(
            "GET",
            "/errors/steady",
            500,
            10,
            Some("alice"),
            timestamp_at(39),
        ));

        let rows_with_windows = LoadedRows {
            aggregates: vec![aggregate_row(aggregate)],
            classified_stats: vec![classified_stat_row(aggregate)],
            detector_states: vec![DetectorStateRow {
                method: aggregate.key.method.clone(),
                endpoint_template: aggregate.key.endpoint_template.clone(),
                state_json: detector_states[0].1.clone(),
            }],
            ..LoadedRows::default()
        };
        let mut successor = AggregatorState::from_rows(rows_with_windows, false, 0, config)
            .expect("rows with detector state should load");
        successor.observe(last_error.clone());
        let fired = successor
            .pending_flush()
            .pending_signals
            .into_iter()
            .filter(|signal| signal.signal_type == signals::ERROR_RATE_SPIKE_SIGNAL_TYPE)
            .collect::<Vec<_>>();
        assert_eq!(
            fired.len(),
            1,
            "the restored window should complete the spike"
        );
        assert_eq!(fired[0].target_key, "GET /errors/steady");

        let rows_without_windows = LoadedRows {
            aggregates: vec![aggregate_row(aggregate)],
            classified_stats: vec![classified_stat_row(aggregate)],
            ..LoadedRows::default()
        };
        let mut restarted = AggregatorState::from_rows(rows_without_windows, false, 0, config)
            .expect("rows without detector state should load");
        restarted.observe(last_error);
        assert!(
            !restarted
                .pending_flush()
                .pending_signals
                .iter()
                .any(|signal| signal.signal_type == signals::ERROR_RATE_SPIKE_SIGNAL_TYPE),
            "without the persisted window the sample floor starts over"
        );
    }

    /// The serialized detector state carries the counters and the windows
    /// and never the principal set: that set is unbounded and persisted in
    /// its own table, and carrying it would push the busiest endpoints'
    /// rows past the persisted bound, which is exactly where the windows
    /// matter.
    #[test]
    fn detector_state_json_carries_the_windows_and_never_the_principals() {
        let mut state = ClassifiedSignalState::default();
        for index in 0..5 {
            state.observe(&observation(&observed_event(
                "GET",
                "/w",
                if index % 2 == 0 { 500 } else { 200 },
                10,
                Some(if index < 3 { "alice" } else { "bob" }),
                timestamp_at(index),
            )));
        }
        assert_eq!(state.principals.len(), 2);

        let json = serde_json::to_string(&state).expect("state should serialize");
        assert!(
            !json.contains("principals"),
            "the principal set must not be serialized: {json}"
        );
        let restored: ClassifiedSignalState =
            serde_json::from_str(&json).expect("state should deserialize");

        assert_eq!(restored.call_count, 5);
        assert_eq!(restored.error_count, 3);
        assert!(restored.principals.is_empty());
        assert_eq!(
            restored.recent_error_window.samples,
            VecDeque::from(vec![true, false, true, false, true])
        );
        assert_eq!(restored.recent_error_window.error_count, 3);
        let current = restored
            .volume_window
            .current
            .expect("an open volume window should survive");
        assert_eq!(current.call_count, 5);
        assert_eq!(
            current.first_timestamp_seconds,
            timestamp_seconds(&timestamp_at(0)).unwrap()
        );
        assert_eq!(
            current.last_timestamp_seconds,
            timestamp_seconds(&timestamp_at(4)).unwrap()
        );

        // Whatever the endpoint's principal cardinality, the serialized
        // state stays a few hundred bytes, far under the persisted bound
        // (65,536 bytes) the projector's detector row is checked against.
        for index in 0..5_000 {
            state.observe(&observation(&observed_event(
                "GET",
                "/w",
                200,
                10,
                Some(&format!("user-{index:05}-with-a-long-identifier-suffix")),
                timestamp_at(index),
            )));
        }
        assert_eq!(state.principals.len(), 5_002);
        let json = serde_json::to_string(&state).expect("state should serialize");
        assert!(
            json.len() < 1_024,
            "the detector state must stay bounded regardless of principals: {} bytes",
            json.len()
        );
    }

    /// A successor rebuilds the principal set from its own rows and takes
    /// only the windows from the detector row, so a detector state that
    /// no longer carries principals loses none of them.
    #[test]
    fn from_rows_takes_windows_from_the_detector_row_and_principals_from_their_rows() {
        let mut leader = in_memory_state(SignalDetectorConfig::default());
        for (index, user) in ["alice", "bob", "carol"].iter().enumerate() {
            leader.observe(observation(&observed_event(
                "GET",
                "/p",
                if index == 1 { 500 } else { 200 },
                10,
                Some(user),
                timestamp_at(index),
            )));
        }
        let batch = leader.pending_flush();
        let aggregate = &batch.dirty_aggregates[0];
        let detector_states = AggregatorState::detector_states_for(&batch);
        let principal_rows = aggregate
            .classified_signal_state
            .principals
            .iter()
            .map(|principal| ClassifiedSignalPrincipalRow {
                method: aggregate.key.method.clone(),
                endpoint_template: aggregate.key.endpoint_template.clone(),
                user_id: principal.user_id.clone(),
                issuer: principal.issuer.clone(),
                auth_method: principal.auth_method.clone(),
            })
            .collect::<Vec<_>>();

        let successor = AggregatorState::from_rows(
            LoadedRows {
                aggregates: vec![aggregate_row(aggregate)],
                classified_stats: vec![classified_stat_row(aggregate)],
                classified_principals: principal_rows,
                detector_states: vec![DetectorStateRow {
                    method: aggregate.key.method.clone(),
                    endpoint_template: aggregate.key.endpoint_template.clone(),
                    state_json: detector_states[0].1.clone(),
                }],
                ..LoadedRows::default()
            },
            false,
            0,
            SignalDetectorConfig::default(),
        )
        .expect("rows should load");
        let restored = &successor.aggregates()[&aggregate.key].classified_signal_state;
        let expected = &aggregate.classified_signal_state;
        assert_eq!(restored.principals, expected.principals);
        assert_eq!(restored.call_count, expected.call_count);
        assert_eq!(restored.error_count, expected.error_count);
        assert_eq!(
            restored.recent_error_window.samples,
            expected.recent_error_window.samples
        );
        assert_eq!(
            serde_json::to_value(&restored.volume_window).expect("window"),
            serde_json::to_value(&expected.volume_window).expect("window")
        );
    }

    /// Eviction is keyed on `last_seen`, the only order a successor can
    /// rebuild from the rows. Event timestamps are not monotone in arrival
    /// order (replicas' clocks differ, batches commit late), so an order
    /// keyed on arrival would make the leader and its successor evict
    /// different endpoints.
    #[test]
    fn eviction_follows_last_seen_not_arrival_order_so_a_successor_evicts_the_same_endpoint() {
        let config = SignalDetectorConfig::default();
        // /a arrives first but carries the later timestamp; /b arrives
        // second with the earlier one (a slow-clock replica). The names
        // sort the other way round from the timestamps, so neither arrival
        // order nor key order alone would pick the same endpoint.
        let late = observation(&observed_event("GET", "/a", 200, 1, None, timestamp_at(10)));
        let early = observation(&observed_event("GET", "/b", 200, 1, None, timestamp_at(5)));
        let next = observation(&observed_event("GET", "/c", 200, 1, None, timestamp_at(20)));

        let mut leader =
            AggregatorState::from_rows(LoadedRows::default(), false, 2, config).expect("state");
        leader.observe(late.clone());
        leader.observe(early.clone());
        let batch = leader.pending_flush();
        assert_eq!(batch.dirty_aggregates.len(), 2);

        // The uninterrupted leader admits /c and evicts the endpoint least
        // recently SEEN, /b, not the one least recently touched.
        leader.observe(next.clone());
        let evicted_by_leader = leader.pending_flush().deleted_keys;
        assert_eq!(evicted_by_leader, vec![EndpointKey::new("GET", "/b")]);

        // A successor rebuilt from the committed rows makes the same call.
        let mut successor = AggregatorState::from_rows(
            LoadedRows {
                aggregates: batch.dirty_aggregates.iter().map(aggregate_row).collect(),
                ..LoadedRows::default()
            },
            false,
            2,
            config,
        )
        .expect("rows should load");
        successor.observe(next);
        let evicted_by_successor = successor.pending_flush().deleted_keys;
        assert_eq!(evicted_by_successor, evicted_by_leader);
    }

    #[test]
    fn from_rows_restores_learner_groups() {
        let mut leader = in_memory_state(SignalDetectorConfig::default());
        for (index, slug) in ["apple", "banana", "cherry", "date"].iter().enumerate() {
            leader.observe(observation(&observed_event(
                "GET",
                &format!("/products/{slug}"),
                200,
                10,
                None,
                timestamp(index),
            )));
        }
        assert_eq!(
            leader.learner.template("/products/fig"),
            "/products/{param}"
        );

        let successor = AggregatorState::from_rows(
            LoadedRows {
                template_groups_json: Some(leader.template_groups_json_within(usize::MAX)),
                ..LoadedRows::default()
            },
            false,
            0,
            SignalDetectorConfig::default(),
        )
        .expect("rows with learner groups should load");
        assert_eq!(
            successor.learner.template("/products/fig"),
            "/products/{param}"
        );

        let corrupt = AggregatorState::from_rows(
            LoadedRows {
                template_groups_json: Some("{".to_owned()),
                ..LoadedRows::default()
            },
            false,
            0,
            SignalDetectorConfig::default(),
        );
        assert!(
            corrupt.is_err(),
            "corrupt learner groups must not load silently"
        );
    }

    #[test]
    fn mark_flushed_clears_only_the_snapshot_it_was_given() {
        let mut state = in_memory_state(SignalDetectorConfig::default());
        state.observe(observation(&observed_event(
            "GET",
            "/a",
            200,
            10,
            Some("alice"),
            timestamp(0),
        )));
        state.observe(observation(&observed_event(
            "GET",
            "/b",
            200,
            10,
            Some("alice"),
            timestamp(1),
        )));
        assert!(state.has_pending_flush());

        let batch = state.pending_flush();
        assert!(!batch.is_empty());
        assert_eq!(batch.dirty_aggregates.len(), 2);
        assert!(batch.deleted_keys.is_empty());
        assert_eq!(
            batch.pending_signals.len(),
            2,
            "one new_endpoint_seen per endpoint"
        );

        state.observe(observation(&observed_event(
            "GET",
            "/c",
            200,
            10,
            Some("alice"),
            timestamp(2),
        )));
        state.mark_flushed(&batch);

        assert!(state.has_pending_flush());
        let remaining = state.pending_flush();
        assert_eq!(remaining.dirty_aggregates.len(), 1);
        assert_eq!(
            remaining.dirty_aggregates[0].key,
            EndpointKey::new("GET", "/c")
        );
        assert_eq!(remaining.pending_signals.len(), 1);
        assert_eq!(remaining.pending_signals[0].target_key, "GET /c");

        state.mark_flushed(&remaining);
        assert!(!state.has_pending_flush());
        assert!(state.pending_flush().is_empty());
        assert_eq!(state.dirty_events, 0);
    }

    #[test]
    fn signals_targeting_keys_deleted_in_the_same_flush_are_dropped() {
        let mut state = in_memory_state(SignalDetectorConfig::default());
        state.observe(observation(&observed_event(
            "GET",
            "/gone",
            200,
            10,
            Some("alice"),
            timestamp(0),
        )));
        state.observe(observation(&observed_event(
            "GET",
            "/kept",
            200,
            10,
            Some("alice"),
            timestamp(1),
        )));
        let mut batch = state.pending_flush();
        assert_eq!(batch.pending_signals.len(), 2);

        batch.deleted_keys = vec![EndpointKey::new("GET", "/gone")];
        let surviving = batch.signals_surviving_deletions();
        assert_eq!(surviving.len(), 1);
        assert_eq!(surviving[0].target_key, "GET /kept");
        assert_eq!(
            signals_without_deleted_targets(&[], &batch.pending_signals).len(),
            2
        );
    }

    #[test]
    fn legacy_success_baseline_cannot_trigger_classified_error_rate_signal() {
        let db = TempDb::new("legacy-error-rate-signal");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                error_rate_spike_threshold: 0.40,
                ..SignalDetectorConfig::default()
            },
        );

        for index in 0..20 {
            sink.emit(&legacy_observed_event(
                "GET",
                "/legacy-errors/steady",
                200,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        for index in 20..40 {
            sink.emit(&observed_event(
                "GET",
                "/legacy-errors/steady",
                500,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        sink.flush_for_test();

        assert!(
            signal_rows_by_type(&db.path, "error_rate_spike").is_empty(),
            "classified errors must not use legacy successes as their baseline"
        );
    }

    #[test]
    fn principal_new_to_endpoint_signal_uses_existing_principal_history() {
        let db = TempDb::new("principal-new-signal");
        let sink = aggregator_sink(&db.path);

        sink.emit(&observed_event(
            "POST",
            "/principal-pairs/123",
            200,
            10,
            Some("alice"),
            "2024-06-01T12:00:00Z",
        ));
        sink.flush_for_test();
        assert!(
            signal_rows_by_type(&db.path, "principal_new_to_endpoint").is_empty(),
            "principal-new signal should not double-fire with new_endpoint_seen"
        );

        sink.emit(&observed_event(
            "POST",
            "/principal-pairs/456",
            200,
            10,
            Some("bob"),
            "2024-06-01T12:00:01Z",
        ));
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "principal_new_to_endpoint");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_kind, "principal_endpoint");
        assert_eq!(
            rows[0].target_key,
            signals::principal_identity_endpoint_target_key(
                "POST",
                "/principal-pairs/{id}",
                "bob",
                None,
                "bearer_token"
            )
        );
        assert!(rows[0].explanation.contains("principal bob"));
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["principal"], json!("bob"));
        assert_eq!(evidence["prior_distinct_principal_count"], json!(1));
        assert_eq!(evidence["threshold"], json!(1));

        sink.emit(&observed_event(
            "POST",
            "/principal-pairs/789",
            200,
            10,
            Some("bob"),
            "2024-06-01T12:00:02Z",
        ));
        sink.flush_for_test();
        assert_eq!(
            signal_rows_by_type(&db.path, "principal_new_to_endpoint").len(),
            1,
            "same principal/endpoint pair should not create duplicate signals"
        );
    }

    #[test]
    fn distinct_principals_separate_same_subject_by_issuer() {
        let db = TempDb::new("issuer-bound-principals");
        let sink = aggregator_sink(&db.path);

        for issuer in ["https://idp-a.example/", "https://idp-b.example/"] {
            let mut event = observed_event(
                "GET",
                "/shared-subject/123",
                200,
                10,
                Some("shared-subject"),
                "2024-06-01T12:00:00Z",
            );
            event.actor.as_mut().expect("actor should exist").issuer = Some(issuer.to_owned());
            sink.emit(&event);
        }
        sink.flush_for_test();

        let connection = Connection::open(&db.path).expect("database should open");
        let endpoint_count = connection
            .query_row(
                "SELECT COUNT(*) FROM discovery_endpoint_principals WHERE user_id = 'shared-subject'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("principal count should query");
        assert_eq!(endpoint_count, 2);
        let routing_count = connection
            .query_row(
                "SELECT COUNT(*) FROM discovery_endpoint_routing_principals WHERE user_id = 'shared-subject'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("routing principal count should query");
        assert_eq!(routing_count, 2);
        let classified_count = connection
            .query_row(
                "SELECT COUNT(*) FROM discovery_endpoint_classified_signal_principals WHERE user_id = 'shared-subject'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("classified principal count should query");
        assert_eq!(classified_count, 2);
        let routing_distinct_count = connection
            .query_row(
                "SELECT distinct_principal_count FROM discovery_endpoint_routing_contexts",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("routing distinct principal count should query");
        assert_eq!(routing_distinct_count, 2);
    }

    #[test]
    fn classified_principal_identity_survives_restart() {
        let db = TempDb::new("issuer-bound-classified-principal-restart");
        {
            let sink = aggregator_sink(&db.path);
            let mut event = observed_event(
                "POST",
                "/issuer-restart/123",
                200,
                10,
                Some("shared-subject"),
                "2024-06-01T12:00:00Z",
            );
            event.actor.as_mut().expect("actor should exist").issuer =
                Some("https://idp-a.example/".to_owned());
            sink.emit(&event);
            sink.flush_for_test();
        }

        {
            let sink = aggregator_sink(&db.path);
            let mut event = observed_event(
                "POST",
                "/issuer-restart/456",
                200,
                10,
                Some("shared-subject"),
                "2024-06-01T12:00:01Z",
            );
            event.actor.as_mut().expect("actor should exist").issuer =
                Some("https://idp-b.example/".to_owned());
            sink.emit(&event);
            sink.flush_for_test();
        }

        let rows = signal_rows_by_type(&db.path, "principal_new_to_endpoint");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].target_key,
            signals::principal_identity_endpoint_target_key(
                "POST",
                "/issuer-restart/{id}",
                "shared-subject",
                Some("https://idp-b.example"),
                "bearer_token"
            )
        );
    }

    #[test]
    fn legacy_principal_schema_migrates_without_losing_rows() {
        let db = TempDb::new("legacy-principal-schema");
        let connection = Connection::open(&db.path).expect("database should open");
        connection
            .execute_batch(
                r#"
                CREATE TABLE discovery_endpoint_principals (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (method, endpoint_template, user_id)
                );
                INSERT INTO discovery_endpoint_principals (
                    method, endpoint_template, user_id, first_seen, last_seen
                ) VALUES (
                    'GET', '/legacy', 'alice',
                    '2024-06-01T12:00:00Z', '2024-06-01T12:01:00Z'
                );
                "#,
            )
            .expect("legacy schema should seed");

        ensure_discovery_endpoint_principal_identity_schema(&connection)
            .expect("legacy schema should migrate");

        let migrated = connection
            .query_row(
                "SELECT user_id, issuer, auth_method FROM discovery_endpoint_principals",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("migrated row should query");
        assert_eq!(migrated, ("alice".to_owned(), String::new(), String::new()));
    }

    #[test]
    fn legacy_routing_and_classified_principal_schemas_migrate_without_losing_rows() {
        let db = TempDb::new("legacy-context-principal-schemas");
        let connection = Connection::open(&db.path).expect("database should open");
        connection
            .execute_batch(
                r#"
                CREATE TABLE discovery_endpoint_routing_principals (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    route_host TEXT NOT NULL,
                    route_path_prefix TEXT NOT NULL,
                    upstream_origin TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    PRIMARY KEY (
                        method, endpoint_template, route_host, route_path_prefix,
                        upstream_origin, user_id
                    )
                );
                INSERT INTO discovery_endpoint_routing_principals (
                    method, endpoint_template, route_host, route_path_prefix,
                    upstream_origin, user_id
                ) VALUES (
                    'GET', '/legacy', 'api.example.test', '/legacy',
                    'https://legacy.internal', 'alice'
                );

                CREATE TABLE discovery_endpoint_classified_signal_principals (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    PRIMARY KEY (method, endpoint_template, user_id)
                );
                INSERT INTO discovery_endpoint_classified_signal_principals (
                    method, endpoint_template, user_id
                ) VALUES ('GET', '/legacy', 'alice');
                "#,
            )
            .expect("legacy schemas should seed");

        ensure_discovery_endpoint_routing_principal_identity_schema(&connection)
            .expect("legacy routing principal schema should migrate");
        ensure_discovery_endpoint_classified_signal_principal_identity_schema(&connection)
            .expect("legacy classified principal schema should migrate");

        let routing_identity = connection
            .query_row(
                "SELECT user_id, issuer, auth_method FROM discovery_endpoint_routing_principals",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("migrated routing principal should query");
        assert_eq!(
            routing_identity,
            ("alice".to_owned(), String::new(), String::new())
        );
        let classified_identity = connection
            .query_row(
                "SELECT user_id, issuer, auth_method FROM discovery_endpoint_classified_signal_principals",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("migrated classified principal should query");
        assert_eq!(
            classified_identity,
            ("alice".to_owned(), String::new(), String::new())
        );
    }

    #[test]
    fn classified_principal_schema_migration_rolls_back_on_copy_failure() {
        let db = TempDb::new("invalid-classified-principal-schema");
        let connection = Connection::open(&db.path).expect("database should open");
        connection
            .execute_batch(
                r#"
                CREATE TABLE discovery_endpoint_classified_signal_principals (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    PRIMARY KEY (method, endpoint_template, subject_id)
                );
                INSERT INTO discovery_endpoint_classified_signal_principals (
                    method, endpoint_template, subject_id
                ) VALUES ('GET', '/invalid', 'alice');
                "#,
            )
            .expect("invalid schema should seed");

        assert!(
            ensure_discovery_endpoint_classified_signal_principal_identity_schema(&connection)
                .is_err(),
            "migration must fail closed when source identity columns cannot be copied"
        );
        let original_count = connection
            .query_row(
                "SELECT COUNT(*) FROM discovery_endpoint_classified_signal_principals WHERE subject_id = 'alice'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("original classified principal table should remain readable");
        assert_eq!(original_count, 1);
        let temporary_table_count = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'discovery_endpoint_classified_signal_principals_v2'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("temporary table rollback should query");
        assert_eq!(temporary_table_count, 0);
    }

    #[test]
    fn legacy_principals_do_not_count_as_classified_principal_history() {
        let db = TempDb::new("legacy-principal-new-signal");
        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&legacy_observed_event(
                "POST",
                "/legacy-principals/123",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:00:00Z",
            ));
            sink.emit(&observed_event(
                "POST",
                "/legacy-principals/456",
                200,
                10,
                Some("bob"),
                "2024-06-01T12:00:01Z",
            ));
            sink.flush_for_test();
        }

        assert!(
            signal_rows_by_type(&db.path, "principal_new_to_endpoint").is_empty(),
            "the first classified principal must not be compared with legacy principals"
        );

        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&observed_event(
                "POST",
                "/legacy-principals/789",
                200,
                10,
                Some("charlie"),
                "2024-06-01T12:00:02Z",
            ));
            sink.flush_for_test();
        }

        let rows = signal_rows_by_type(&db.path, "principal_new_to_endpoint");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].target_key,
            signals::principal_identity_endpoint_target_key(
                "POST",
                "/legacy-principals/{id}",
                "charlie",
                None,
                "bearer_token"
            )
        );
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["prior_distinct_principal_count"], json!(1));
    }

    #[test]
    fn principal_new_to_endpoint_signal_respects_prior_principal_threshold() {
        let db = TempDb::new("principal-new-threshold");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                principal_new_to_endpoint_threshold: 2,
                ..SignalDetectorConfig::default()
            },
        );

        sink.emit(&observed_event(
            "GET",
            "/threshold-principals/123",
            200,
            10,
            Some("alice"),
            "2024-06-01T12:00:00Z",
        ));
        sink.emit(&observed_event(
            "GET",
            "/threshold-principals/456",
            200,
            10,
            Some("bob"),
            "2024-06-01T12:00:01Z",
        ));
        sink.flush_for_test();
        assert!(
            signal_rows_by_type(&db.path, "principal_new_to_endpoint").is_empty(),
            "one prior principal is below the configured threshold of two"
        );

        sink.emit(&observed_event(
            "GET",
            "/threshold-principals/789",
            200,
            10,
            Some("charlie"),
            "2024-06-01T12:00:02Z",
        ));
        sink.flush_for_test();
        assert_eq!(
            signal_rows_by_type(&db.path, "principal_new_to_endpoint").len(),
            1
        );
    }

    #[test]
    fn volume_outlier_signal_waits_for_baseline_then_fires_once_on_surge() {
        let db = TempDb::new("volume-outlier-surge");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                volume_outlier_threshold: 3.0,
                ..SignalDetectorConfig::default()
            },
        );

        for index in 0..60 {
            sink.emit(&observed_event(
                "GET",
                "/volume/surge",
                200,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        sink.flush_for_test();
        assert!(
            signal_rows_by_type(&db.path, "volume_outlier").is_empty(),
            "volume outlier signal should wait for baseline windows before evaluating"
        );

        for _ in 0..20 {
            sink.emit(&observed_event(
                "GET",
                "/volume/surge",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:01:00Z",
            ));
        }
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "volume_outlier");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_key, "GET /volume/surge");
        assert!(rows[0].explanation.contains("volume increase"));
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["direction"], json!("increase"));
        assert_eq!(evidence["window_call_count"], json!(20));
        assert_eq!(evidence["baseline_window_count"], json!(3));
        assert_eq!(evidence["threshold_multiple"], json!(3.0));

        for _ in 0..20 {
            sink.emit(&observed_event(
                "GET",
                "/volume/surge",
                200,
                10,
                Some("alice"),
                "2024-06-01T12:01:01Z",
            ));
        }
        sink.flush_for_test();
        assert_eq!(
            signal_rows_by_type(&db.path, "volume_outlier").len(),
            1,
            "volume outlier signal should be idempotent per endpoint"
        );
    }

    #[test]
    fn volume_outlier_signal_fires_on_slow_window_decrease() {
        let db = TempDb::new("volume-outlier-decrease");
        let sink = aggregator_sink_with_signal_config(
            &db.path,
            SignalDetectorConfig {
                volume_outlier_threshold: 3.0,
                ..SignalDetectorConfig::default()
            },
        );

        for index in 0..60 {
            sink.emit(&observed_event(
                "GET",
                "/volume/decrease",
                200,
                10,
                Some("alice"),
                timestamp_at(index),
            ));
        }
        for index in 0..20 {
            sink.emit(&observed_event(
                "GET",
                "/volume/decrease",
                200,
                10,
                Some("alice"),
                timestamp_at(120 + index * 10),
            ));
        }
        sink.flush_for_test();

        let rows = signal_rows_by_type(&db.path, "volume_outlier");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].explanation.contains("volume decrease"));
        let evidence: Value =
            serde_json::from_str(&rows[0].evidence_json).expect("evidence should be JSON");
        assert_eq!(evidence["direction"], json!("decrease"));
    }

    #[test]
    fn learned_templates_are_reused_after_restart_without_new_literal_fragments() {
        let db = TempDb::new("restart-template");

        {
            let sink = aggregator_sink(&db.path);
            for (index, slug) in ["alpha", "beta", "gamma", "delta"].into_iter().enumerate() {
                sink.emit(&observed_event(
                    "GET",
                    &format!("/catalog/{slug}"),
                    200,
                    10,
                    Some("user-1"),
                    timestamp(index),
                ));
            }
            sink.flush_for_test();
        }

        {
            let sink = aggregator_sink(&db.path);
            sink.emit(&observed_event(
                "GET",
                "/catalog/epsilon",
                200,
                12,
                Some("user-2"),
                "2024-06-01T12:00:10Z",
            ));
            sink.flush_for_test();
        }

        assert_eq!(
            aggregate_counts(&db.path),
            vec![("GET".to_owned(), "/catalog/{param}".to_owned(), 5)]
        );
    }

    #[test]
    fn payload_capture_disabled_does_not_create_capture_tables() {
        let db = TempDb::new("payload-disabled");
        let sink = aggregator_sink(&db.path);

        sink.emit(&observed_event_with_payload_shape(
            "POST",
            "/widgets/123",
            200,
            10,
            Some("user-1"),
            "2024-06-01T12:00:00Z",
            json!({
                "query_params": [{"name": "debug", "redacted": false, "value_type": "string"}],
                "json_body": {"top_level_keys": [{"name": "name", "redacted": false}]}
            }),
        ));
        sink.flush_for_test();

        assert!(!table_exists(&db.path, "discovery_payload_shape_samples"));
        assert!(!table_exists(&db.path, "discovery_payload_shape_stats"));
    }

    #[test]
    fn payload_capture_enabled_persists_shapes_by_method_and_endpoint_template() {
        let db = TempDb::new("payload-enabled");
        let sink = aggregator_sink_with_payload_capture(&db.path);

        sink.emit(&observed_event_with_payload_shape(
            "POST",
            "/widgets/123?debug=true",
            201,
            15,
            Some("user-1"),
            "2024-06-01T12:00:00Z",
            json!({
                "query_params": [{"name": "debug", "redacted": false, "value_type": "string"}],
                "json_body": {"top_level_keys": [{"name": "name", "redacted": false}]}
            }),
        ));
        sink.flush_for_test();

        let rows = payload_shape_rows(&db.path);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].method, "POST");
        assert_eq!(rows[0].endpoint_template, "/widgets/{id}");
        assert_eq!(rows[0].sample_slot, 0);
        assert_eq!(rows[0].observed_at, "2024-06-01T12:00:00Z");
        assert!(rows[0].shape_hash.starts_with("sha256:"));
        assert_eq!(
            serde_json::from_str::<Value>(&rows[0].shape_json).expect("shape JSON should parse"),
            json!({
                "query_params": [{"name": "debug", "redacted": false, "value_type": "string"}],
                "json_body": {"top_level_keys": [{"name": "name", "redacted": false}]}
            })
        );
    }

    #[test]
    fn payload_capture_persisted_shape_does_not_include_values_or_sensitive_key_names() {
        let db = TempDb::new("payload-shape-only");
        let sink = aggregator_sink_with_payload_capture(&db.path);
        let shape = crate::middleware::observation::captured_payload_shape(
            Some("token=fake-token-value&account=4111111111111111"),
            Some("application/json"),
            Some(br#"{"password":"hunter2","name":"Alice","ssn":"123-45-6789"}"#),
        )
        .expect("shape should be captured");

        sink.emit(&observed_event_with_payload_shape(
            "POST",
            "/payments/123",
            200,
            10,
            Some("user-1"),
            "2024-06-01T12:00:00Z",
            serde_json::to_value(shape).expect("shape should serialize"),
        ));
        sink.flush_for_test();

        let stored = payload_shape_rows(&db.path)
            .into_iter()
            .map(|row| row.shape_json)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(stored.contains(r#""name":"account""#));
        assert!(stored.contains(r#""name":"name""#));
        assert!(stored.contains(r#""redacted":true"#));
        for forbidden in [
            "fake-token-value",
            "4111111111111111",
            "hunter2",
            "Alice",
            "123-45-6789",
            "token",
            "password",
            "ssn",
        ] {
            assert!(
                !stored.contains(forbidden),
                "captured payload shape leaked forbidden text {forbidden}: {stored}"
            );
        }
    }

    #[test]
    fn payload_capture_reservoir_stays_bounded_per_endpoint() {
        let db = TempDb::new("payload-reservoir");
        let sink = aggregator_sink_with_payload_capture(&db.path);
        let total = PAYLOAD_SHAPE_SAMPLE_LIMIT + 75;

        for index in 0..total {
            sink.emit(&observed_event_with_payload_shape(
                "POST",
                &format!("/bounded/{index}"),
                200,
                10,
                Some("user-1"),
                timestamp(index),
                json!({
                    "query_params": [{"name": "sample", "redacted": false, "value_type": "number"}],
                    "json_body": {"top_level_keys": [{"name": format!("field_{index}"), "redacted": false}]}
                }),
            ));
        }
        sink.flush_for_test();

        assert_eq!(
            payload_shape_rows(&db.path).len(),
            PAYLOAD_SHAPE_SAMPLE_LIMIT
        );
        assert_eq!(
            payload_shape_observation_count(&db.path, "POST", "/bounded/{id}"),
            total as i64
        );
    }

    #[test]
    fn oversized_payload_shapes_are_counted_but_never_stored() {
        let db = TempDb::new("payload-reservoir-bytes");
        let sink = aggregator_sink_with_payload_capture(&db.path);
        let wide_keys = (0..2_000)
            .map(|index| json!({ "name": format!("field_{index}"), "redacted": false }))
            .collect::<Vec<_>>();
        let wide_shape = json!({ "json_body": { "top_level_keys": wide_keys } });
        assert!(
            serde_json::to_string(&wide_shape)
                .expect("fixture should serialize")
                .len()
                > MAX_PAYLOAD_SHAPE_SAMPLE_BYTES,
            "fixture must exceed the per-sample byte budget"
        );

        for index in 0..3 {
            sink.emit(&observed_event_with_payload_shape(
                "POST",
                "/wide",
                200,
                10,
                Some("user-1"),
                timestamp(index),
                wide_shape.clone(),
            ));
        }
        sink.flush_for_test();

        let rows = payload_shape_rows(&db.path);
        assert!(
            rows.is_empty(),
            "a shape past the byte budget must never reach the reservoir, got {} rows of up to {} bytes",
            rows.len(),
            rows.iter()
                .map(|row| row.shape_json.len())
                .max()
                .unwrap_or_default()
        );
        assert_eq!(
            payload_shape_observation_count(&db.path, "POST", "/wide"),
            3,
            "the observation itself is still counted"
        );
    }

    #[test]
    fn evicting_an_endpoint_deletes_its_signal_rows() {
        let db = TempDb::new("endpoint-eviction-signals");
        let sink = aggregator_sink_with_endpoint_limit(&db.path, 8);

        for index in 0..8 {
            sink.emit(&observed_event(
                "GET",
                &format!("/settled-{index}"),
                200,
                1,
                None,
                timestamp_at(index),
            ));
        }
        sink.flush_for_test();
        assert!(
            !signal_rows(&db.path).is_empty(),
            "the settled endpoints should have opened signals to evict"
        );

        for index in 0..100 {
            sink.emit(&observed_event(
                "GET",
                &format!("/rnd-{index}"),
                404,
                1,
                None,
                timestamp_at(100 + index),
            ));
        }
        sink.flush_for_test();

        let aggregates = aggregate_counts(&db.path);
        assert!(aggregates.len() <= 8, "aggregates: {aggregates:?}");

        let signals = signal_rows(&db.path);
        for signal in &signals {
            assert!(
                aggregates.iter().any(|(method, endpoint_template, _)| {
                    let endpoint_target = format!("{method} {endpoint_template}");
                    signal.target_key == endpoint_target
                        || signal
                            .target_key
                            .starts_with(&format!("{endpoint_target} "))
                }),
                "signal {} outlived its aggregate: {:?}",
                signal.target_key,
                aggregates
            );
        }

        let queued_identities = sink.shared.state_guard().queued_signal_identities.len();
        assert!(
            queued_identities <= aggregates.len(),
            "queued signal identities ({queued_identities}) outlived their aggregates ({})",
            aggregates.len()
        );
    }

    #[test]
    fn audit_log_emit_latency_gross_regression_guard_for_aggregator_sink() {
        const EVENT_COUNT: usize = 5_000;
        let events = (0..EVENT_COUNT)
            .map(|index| {
                observed_event(
                    "GET",
                    &format!("/latency/{index}"),
                    200,
                    1,
                    Some("user-1"),
                    timestamp(index),
                )
            })
            .collect::<Vec<_>>();

        let baseline = measure_audit_emit_latency(AuditLog::new(Arc::new(NoopSink)), &events);

        let db = TempDb::new("emit-latency");
        let aggregator = Arc::new(aggregator_sink_with_interval(
            &db.path,
            StdDuration::from_secs(60),
        ));
        let with_aggregator =
            measure_audit_emit_latency(AuditLog::new(aggregator as Arc<dyn AuditSink>), &events);

        eprintln!(
            "audit emit latency sanity check: baseline_total={:?}, baseline_p99={:?}, with_aggregator_total={:?}, with_aggregator_p99={:?}, events={EVENT_COUNT}",
            baseline.total,
            baseline.p99,
            with_aggregator.total,
            with_aggregator.p99
        );

        // Hot-path safety comes from `AuditLog::emit` using a non-blocking
        // bounded-channel `try_send`; sink work runs on the audit writer
        // thread. This is only a coarse regression guard that would catch
        // accidentally adding blocking sink work directly to the caller-facing
        // emit path, not a benchmark of aggregator processing speed.
        assert!(
            with_aggregator.total <= baseline.total * 20 + StdDuration::from_millis(50),
            "aggregator changed total AuditLog::emit time enough to trip the coarse non-blocking-path guard: baseline={:?}, with_aggregator={:?}",
            baseline.total,
            with_aggregator.total
        );
        assert!(
            with_aggregator.p99 <= baseline.p99 * 20 + StdDuration::from_millis(10),
            "aggregator changed p99 AuditLog::emit time enough to trip the coarse non-blocking-path guard: baseline={:?}, with_aggregator={:?}",
            baseline.p99,
            with_aggregator.p99
        );
    }

    fn aggregator_sink(path: &Path) -> EndpointAggregatorSink {
        aggregator_sink_with_interval(path, StdDuration::from_secs(60))
    }

    fn aggregator_sink_with_endpoint_limit(
        path: &Path,
        endpoint_limit: usize,
    ) -> EndpointAggregatorSink {
        EndpointAggregatorSink::new_with_flush_interval(
            EndpointAggregatorSinkConfig {
                path: path.to_owned(),
                payload_capture_enabled: false,
                endpoint_limit,
                signal_event_sender: None,
                signal_detector_config: SignalDetectorConfig::default(),
            },
            StdDuration::from_secs(60),
        )
        .expect("aggregator sink should build")
    }

    fn aggregator_sink_with_signal_config(
        path: &Path,
        signal_detector_config: SignalDetectorConfig,
    ) -> EndpointAggregatorSink {
        EndpointAggregatorSink::new_with_flush_interval(
            EndpointAggregatorSinkConfig {
                path: path.to_owned(),
                payload_capture_enabled: false,
                endpoint_limit: crate::config::DEFAULT_DISCOVERY_ENDPOINT_LIMIT,
                signal_event_sender: None,
                signal_detector_config,
            },
            StdDuration::from_secs(60),
        )
        .expect("aggregator sink should build")
    }

    fn aggregator_sink_with_interval(
        path: &Path,
        flush_interval: StdDuration,
    ) -> EndpointAggregatorSink {
        EndpointAggregatorSink::new_with_flush_interval(
            EndpointAggregatorSinkConfig {
                path: path.to_owned(),
                payload_capture_enabled: false,
                endpoint_limit: crate::config::DEFAULT_DISCOVERY_ENDPOINT_LIMIT,
                signal_event_sender: None,
                signal_detector_config: SignalDetectorConfig::default(),
            },
            flush_interval,
        )
        .expect("aggregator sink should build")
    }

    fn aggregator_sink_with_payload_capture(path: &Path) -> EndpointAggregatorSink {
        EndpointAggregatorSink::new_with_flush_interval(
            EndpointAggregatorSinkConfig {
                path: path.to_owned(),
                payload_capture_enabled: true,
                endpoint_limit: crate::config::DEFAULT_DISCOVERY_ENDPOINT_LIMIT,
                signal_event_sender: None,
                signal_detector_config: SignalDetectorConfig::default(),
            },
            StdDuration::from_secs(60),
        )
        .expect("aggregator sink should build")
    }

    fn observed_event(
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
        timestamp: impl Into<String>,
    ) -> AuditEvent {
        let actor = user_id.map(|user_id| Actor {
            user_id: user_id.to_owned(),
            issuer: None,
            email: None,
            roles: Some(vec!["reader".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        });
        let mut event = AuditEvent::new(
            HTTP_REQUEST_OBSERVED,
            "request-123",
            "203.0.113.10",
            actor,
            json!({
                "method": method,
                "path": path,
                "status": status,
                "latency_ms": latency_ms,
                "routing_context_known": true
            }),
        );
        event.timestamp = timestamp.into();
        event
    }

    fn legacy_observed_event(
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
        timestamp: impl Into<String>,
    ) -> AuditEvent {
        let mut event = observed_event(method, path, status, latency_ms, user_id, timestamp);
        event
            .payload
            .as_object_mut()
            .expect("observation payload should be an object")
            .remove("routing_context_known");
        event
    }

    fn observed_event_with_payload_shape(
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
        timestamp: impl Into<String>,
        payload_shape: Value,
    ) -> AuditEvent {
        let mut event = observed_event(method, path, status, latency_ms, user_id, timestamp);
        event.payload["payload_shape"] = payload_shape;
        event
    }

    fn observed_event_with_schema_mismatch(
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
        timestamp: impl Into<String>,
        schema_mismatch: bool,
    ) -> AuditEvent {
        let mut event = observed_event(method, path, status, latency_ms, user_id, timestamp);
        event.payload["schema_mismatch"] = json!(schema_mismatch);
        event
    }

    fn timestamp(index: usize) -> String {
        format!("2024-06-01T12:00:{:02}Z", index % 60)
    }

    fn timestamp_at(second: usize) -> String {
        format!(
            "2024-06-01T12:{:02}:{:02}Z",
            (second / 60) % 60,
            second % 60
        )
    }

    #[derive(Clone, Copy, Debug)]
    struct EmitLatencyMeasurement {
        total: StdDuration,
        p99: StdDuration,
    }

    fn measure_audit_emit_latency(
        audit_log: AuditLog,
        events: &[AuditEvent],
    ) -> EmitLatencyMeasurement {
        let mut samples = Vec::with_capacity(events.len());
        let started = Instant::now();
        for event in events {
            let emit_started = Instant::now();
            audit_log.emit(event.clone());
            samples.push(emit_started.elapsed());
        }
        let elapsed = started.elapsed();
        drop(audit_log);
        samples.sort_unstable();

        EmitLatencyMeasurement {
            total: elapsed,
            p99: duration_percentile(&samples, 99),
        }
    }

    fn duration_percentile(sorted_samples: &[StdDuration], percentile: usize) -> StdDuration {
        let rank = ((percentile * sorted_samples.len()).div_ceil(100)).saturating_sub(1);
        sorted_samples[rank.min(sorted_samples.len() - 1)]
    }

    #[derive(Clone)]
    struct NoopSink;

    impl AuditSink for NoopSink {
        fn emit(&self, _event: &AuditEvent) {}
    }

    #[derive(Debug)]
    struct AggregateSnapshot {
        first_seen: String,
        last_seen: String,
        call_count: i64,
        schema_mismatch_count: i64,
        latency_p50_ms: i64,
        latency_p95_ms: i64,
        latency_p99_ms: i64,
        distinct_principal_count: i64,
    }

    fn aggregate_snapshot(path: &Path, method: &str, endpoint_template: &str) -> AggregateSnapshot {
        let connection = Connection::open(path).expect("test database should open");
        connection
            .query_row(
                r#"
                SELECT
                    first_seen,
                    last_seen,
                    call_count,
                    schema_mismatch_count,
                    latency_p50_ms,
                    latency_p95_ms,
                    latency_p99_ms,
                    distinct_principal_count
                FROM discovery_endpoint_aggregates
                WHERE method = ?1 AND endpoint_template = ?2
                "#,
                params![method, endpoint_template],
                |row| {
                    Ok(AggregateSnapshot {
                        first_seen: row.get(0)?,
                        last_seen: row.get(1)?,
                        call_count: row.get(2)?,
                        schema_mismatch_count: row.get(3)?,
                        latency_p50_ms: row.get(4)?,
                        latency_p95_ms: row.get(5)?,
                        latency_p99_ms: row.get(6)?,
                        distinct_principal_count: row.get(7)?,
                    })
                },
            )
            .expect("aggregate snapshot should query")
    }

    fn aggregate_counts(path: &Path) -> Vec<(String, String, i64)> {
        let connection = Connection::open(path).expect("test database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT method, endpoint_template, call_count
                FROM discovery_endpoint_aggregates
                ORDER BY method, endpoint_template
                "#,
            )
            .expect("aggregate count query should prepare");

        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("aggregate count query should run")
            .collect::<Result<Vec<_>, _>>()
            .expect("aggregate count rows should read")
    }

    fn status_counts(path: &Path, method: &str, endpoint_template: &str) -> BTreeMap<i64, i64> {
        let connection = Connection::open(path).expect("test database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT status, count
                FROM discovery_endpoint_status_counts
                WHERE method = ?1 AND endpoint_template = ?2
                ORDER BY status
                "#,
            )
            .expect("status count query should prepare");

        statement
            .query_map(params![method, endpoint_template], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("status count query should run")
            .collect::<Result<BTreeMap<_, _>, _>>()
            .expect("status count rows should read")
    }

    fn principal_ids(path: &Path, method: &str, endpoint_template: &str) -> Vec<String> {
        let connection = Connection::open(path).expect("test database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT user_id
                FROM discovery_endpoint_principals
                WHERE method = ?1 AND endpoint_template = ?2
                ORDER BY user_id
                "#,
            )
            .expect("principal query should prepare");

        statement
            .query_map(params![method, endpoint_template], |row| row.get(0))
            .expect("principal query should run")
            .collect::<Result<Vec<_>, _>>()
            .expect("principal rows should read")
    }

    fn insert_aggregate_without_signal(path: &Path, method: &str, endpoint_template: &str) {
        let connection = Connection::open(path).expect("test database should open");
        connection
            .execute(
                r#"
                INSERT INTO discovery_endpoint_aggregates (
                    method,
                    endpoint_template,
                    first_seen,
                    last_seen,
                    call_count,
                    latency_count,
                    latency_p50_ms,
                    latency_p95_ms,
                    latency_p99_ms,
                    latency_samples_json,
                    distinct_principal_count,
                    updated_at
                ) VALUES (?1, ?2, '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z', 1, 1, 11, 11, 11, '[11]', 1, '2024-06-01T12:00:00Z')
                "#,
                params![method, endpoint_template],
            )
            .expect("preexisting aggregate should insert");
        connection
            .execute(
                r#"
                INSERT INTO discovery_endpoint_status_counts (
                    method, endpoint_template, status, count
                ) VALUES (?1, ?2, 200, 1)
                "#,
                params![method, endpoint_template],
            )
            .expect("preexisting status count should insert");
        connection
            .execute(
                r#"
                INSERT INTO discovery_endpoint_principals (
                    method, endpoint_template, user_id, first_seen, last_seen
                ) VALUES (?1, ?2, 'alice', '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z')
                "#,
                params![method, endpoint_template],
            )
            .expect("preexisting principal should insert");
    }

    #[derive(Debug, Eq, PartialEq)]
    struct SignalRow {
        signal_type: String,
        target_kind: String,
        target_key: String,
        explanation: String,
        evidence_json: String,
        state: String,
    }

    fn signal_rows(path: &Path) -> Vec<SignalRow> {
        let connection = Connection::open(path).expect("test database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT signal_type, target_kind, target_key, explanation, evidence_json, state
                FROM discovery_signals
                ORDER BY created_at, id
                "#,
            )
            .expect("signal query should prepare");

        statement
            .query_map([], |row| {
                Ok(SignalRow {
                    signal_type: row.get(0)?,
                    target_kind: row.get(1)?,
                    target_key: row.get(2)?,
                    explanation: row.get(3)?,
                    evidence_json: row.get(4)?,
                    state: row.get(5)?,
                })
            })
            .expect("signal query should run")
            .collect::<Result<Vec<_>, _>>()
            .expect("signal rows should read")
    }

    fn signal_rows_by_type(path: &Path, signal_type: &str) -> Vec<SignalRow> {
        signal_rows(path)
            .into_iter()
            .filter(|row| row.signal_type == signal_type)
            .collect()
    }

    #[derive(Debug)]
    struct PayloadShapeRow {
        method: String,
        endpoint_template: String,
        sample_slot: i64,
        observed_at: String,
        shape_json: String,
        shape_hash: String,
    }

    fn payload_shape_rows(path: &Path) -> Vec<PayloadShapeRow> {
        let connection = Connection::open(path).expect("test database should open");
        let mut statement = connection
            .prepare(
                r#"
                SELECT method, endpoint_template, sample_slot, observed_at, shape_json, shape_hash
                FROM discovery_payload_shape_samples
                ORDER BY method, endpoint_template, sample_slot
                "#,
            )
            .expect("payload shape query should prepare");

        statement
            .query_map([], |row| {
                Ok(PayloadShapeRow {
                    method: row.get(0)?,
                    endpoint_template: row.get(1)?,
                    sample_slot: row.get(2)?,
                    observed_at: row.get(3)?,
                    shape_json: row.get(4)?,
                    shape_hash: row.get(5)?,
                })
            })
            .expect("payload shape query should run")
            .collect::<Result<Vec<_>, _>>()
            .expect("payload shape rows should read")
    }

    fn payload_shape_observation_count(path: &Path, method: &str, endpoint_template: &str) -> i64 {
        let connection = Connection::open(path).expect("test database should open");
        connection
            .query_row(
                r#"
                SELECT shape_observation_count
                FROM discovery_payload_shape_stats
                WHERE method = ?1 AND endpoint_template = ?2
                "#,
                params![method, endpoint_template],
                |row| row.get(0),
            )
            .expect("payload shape count should query")
    }

    fn table_exists(path: &Path, table: &str) -> bool {
        let connection = Connection::open(path).expect("test database should open");
        connection
            .query_row(
                r#"
                SELECT EXISTS(
                    SELECT 1
                    FROM sqlite_master
                    WHERE type = 'table' AND name = ?1
                )
                "#,
                params![table],
                |row| row.get::<_, i64>(0),
            )
            .expect("table existence should query")
            == 1
    }

    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new(test_name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "greengateway-discovery-aggregator-{test_name}-{}.sqlite",
                uuid::Uuid::new_v4()
            ));

            Self { path }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let path = PathBuf::from(format!("{}{}", self.path.display(), suffix));
                let _ = fs::remove_file(path);
            }
        }
    }
}
