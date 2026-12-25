use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
    fmt,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

use rusqlite::{params_from_iter, types::Value as SqlValue, Connection};
use serde::Serialize;
use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    audit::{Actor, AuditEvent},
    auth::principal::canonical_issuer,
    discovery::{path_template::template_stateless, query::ObservedEndpoint},
    metrics::LOCK_POISON_RECOVERIES_TOTAL,
    rbac::rule::{AUTH_METHOD_BEARER_TOKEN, AUTH_METHOD_SERVICE_TOKEN, AUTH_METHOD_SESSION_COOKIE},
};

pub const MAX_ENDPOINT_AUDIT_SCAN_ROWS: usize = 100_000;
pub const MAX_RULE_SUGGESTION_AUDIT_SCAN_ROWS: usize = 100_000;
pub const MAX_SHADOW_REVIEW_AUDIT_SCAN_ROWS: usize = 100_000;
pub const MAX_SHADOW_REVIEW_AFFECTED_PRINCIPALS: usize = 20;
pub const MAX_SHADOW_REVIEW_SAMPLE_EVENTS: usize = 10;
pub const ENDPOINT_AUDIT_MATCH_STRATEGY: &str = "stateless_path_template";
pub const ENDPOINT_AUDIT_MATCH_LIMITATIONS: &str =
    "Matches literal paths and immediate well-known identifier templates such as /users/{id}; statefully learned slug templates such as /catalog/{param} are not reverse-mapped from raw audit paths.";

pub struct AuditQueryStore {
    path: PathBuf,
    connection: Mutex<Connection>,
}

#[derive(Clone)]
pub struct AuditQueryFilters {
    pub from: Option<String>,
    pub to: Option<String>,
    pub event_type: Option<String>,
    /// Exact match against either top-level string `reason` or `failure_reason`.
    pub reason: Option<String>,
    /// Exact match against the request ID every event of one request shares.
    pub request_id: Option<String>,
    /// Exact match against the `client_request_id` a request record keeps:
    /// the `X-Request-Id` the caller sent, which the gateway never adopts.
    pub client_request_id: Option<String>,
    /// Exact match against the client address an event records.
    pub source_ip: Option<String>,
    pub actor: Option<String>,
    pub actor_issuer: Option<String>,
    pub actor_auth_mode: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<i64>,
    pub matched_rule_id: Option<String>,
    pub limit: usize,
    pub before_id: Option<i64>,
}

#[derive(Clone)]
pub struct RequestObservationFilters {
    pub from: Option<String>,
    pub to: Option<String>,
    pub methods: Vec<String>,
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub before_id: Option<i64>,
}

pub struct RequestObservation {
    pub id: i64,
    pub event_id: String,
    pub timestamp: String,
    pub request_id: String,
    pub source_ip: String,
    pub user_agent: Option<String>,
    pub actor: Option<Actor>,
    pub method: String,
    pub path: String,
    pub status: Option<i64>,
    pub matched_rule_id: Option<String>,
    pub payload_json: String,
}

pub struct RoleEndpointObservationFilters {
    pub endpoints: Vec<ObservedEndpoint>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub max_scan_rows: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleEndpointObservation {
    pub method: String,
    pub endpoint_template: String,
    pub issuer: Option<String>,
    pub auth_method: String,
    pub route_host: Option<String>,
    pub route_path_prefix: Option<String>,
    pub upstream_origin: Option<String>,
    pub role: String,
    pub observation_count: u64,
    pub error_count: u64,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoleEndpointObservationMatrix {
    pub observations: Vec<RoleEndpointObservation>,
    pub scanned_event_count: u64,
    pub scan_truncated: bool,
    pub skipped_unauthenticated_observations: u64,
    pub skipped_without_roles_observations: u64,
    pub skipped_denied_observations: u64,
    pub skipped_without_issuer_observations: u64,
    pub skipped_unsupported_auth_method_observations: u64,
    pub skipped_unknown_routing_context_observations: u64,
}

/// One observed-endpoint identity: method, template, and the routing
/// context the observation was classified under.
type EndpointRoutingKey = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// One matrix cell's identity: the endpoint routing key plus the principal
/// facet (issuer, auth method, role) the observation is attributed to.
type RoleEndpointKey = (
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

/// Folds `http.request_observed` events, newest first, into a
/// [`RoleEndpointObservationMatrix`]. Backend-neutral (issue #241, PR 12):
/// the SQLite query store feeds it from its visitor scan and the PostgreSQL
/// audit store from a row stream, and both stop at the same scan budget
/// with the same skip counters, so the baseline suggestions generated in
/// standalone and cluster mode come from one derivation.
pub(crate) struct RoleEndpointMatrixAccumulator {
    endpoint_keys: BTreeSet<EndpointRoutingKey>,
    max_scan_rows: u64,
    aggregates: BTreeMap<RoleEndpointKey, RoleEndpointObservation>,
    result: RoleEndpointObservationMatrix,
}

impl RoleEndpointMatrixAccumulator {
    pub(crate) fn new(endpoints: &[ObservedEndpoint], max_scan_rows: usize) -> Self {
        Self {
            endpoint_keys: endpoints
                .iter()
                .map(|endpoint| {
                    (
                        endpoint.method.clone(),
                        endpoint.endpoint_template.clone(),
                        endpoint.route_host.clone(),
                        endpoint.route_path_prefix.clone(),
                        endpoint.upstream_origin.clone(),
                    )
                })
                .collect(),
            max_scan_rows: u64::try_from(max_scan_rows).unwrap_or(u64::MAX),
            aggregates: BTreeMap::new(),
            result: RoleEndpointObservationMatrix::default(),
        }
    }

    /// Fold one observation. Returns `false` once the scan budget is spent:
    /// that observation is NOT counted, the matrix is marked truncated, and
    /// the caller stops scanning.
    pub(crate) fn observe(&mut self, observation: &RequestObservation) -> bool {
        let result = &mut self.result;
        if result.scanned_event_count >= self.max_scan_rows {
            result.scan_truncated = true;
            return false;
        }
        result.scanned_event_count = result.scanned_event_count.saturating_add(1);

        let endpoint_template = template_stateless(&observation.path);
        let (route_host, route_path_prefix, upstream_origin) =
            observation_routing_context(&observation.payload_json);
        let endpoint_key = (
            observation.method.clone(),
            endpoint_template.clone(),
            route_host.clone(),
            route_path_prefix.clone(),
            upstream_origin.clone(),
        );
        if !self.endpoint_keys.contains(&endpoint_key) {
            return true;
        }
        if !observation_routing_context_known(&observation.payload_json) {
            result.skipped_unknown_routing_context_observations = result
                .skipped_unknown_routing_context_observations
                .saturating_add(1);
            return true;
        }

        if baseline_policy_decision(&observation.payload_json).as_deref() == Some("denied") {
            result.skipped_denied_observations =
                result.skipped_denied_observations.saturating_add(1);
            return true;
        }

        let Some(actor) = observation.actor.as_ref() else {
            result.skipped_unauthenticated_observations = result
                .skipped_unauthenticated_observations
                .saturating_add(1);
            return true;
        };
        let auth_method = actor.auth_mode.trim().to_owned();
        if !matches!(
            auth_method.as_str(),
            AUTH_METHOD_BEARER_TOKEN | AUTH_METHOD_SESSION_COOKIE | AUTH_METHOD_SERVICE_TOKEN
        ) {
            result.skipped_unsupported_auth_method_observations = result
                .skipped_unsupported_auth_method_observations
                .saturating_add(1);
            return true;
        }
        let issuer = actor.issuer.as_deref().and_then(canonical_issuer);
        if issuer.is_none() && auth_method != AUTH_METHOD_SERVICE_TOKEN {
            result.skipped_without_issuer_observations =
                result.skipped_without_issuer_observations.saturating_add(1);
            return true;
        }
        let roles = actor
            .roles
            .iter()
            .flatten()
            .filter(|role| !role.is_empty())
            .cloned()
            .collect::<BTreeSet<_>>();
        if roles.is_empty() {
            result.skipped_without_roles_observations =
                result.skipped_without_roles_observations.saturating_add(1);
            return true;
        }

        for role in roles {
            let key = (
                observation.method.clone(),
                endpoint_template.clone(),
                issuer.clone(),
                auth_method.clone(),
                route_host.clone(),
                route_path_prefix.clone(),
                upstream_origin.clone(),
                role.clone(),
            );
            let entry = self
                .aggregates
                .entry(key)
                .or_insert_with(|| RoleEndpointObservation {
                    method: observation.method.clone(),
                    endpoint_template: endpoint_template.clone(),
                    issuer: issuer.clone(),
                    auth_method: auth_method.clone(),
                    route_host: route_host.clone(),
                    route_path_prefix: route_path_prefix.clone(),
                    upstream_origin: upstream_origin.clone(),
                    role,
                    observation_count: 0,
                    error_count: 0,
                    first_seen: observation.timestamp.clone(),
                    last_seen: observation.timestamp.clone(),
                });
            entry.observation_count = entry.observation_count.saturating_add(1);
            if observation.status.is_some_and(is_error_status) {
                entry.error_count = entry.error_count.saturating_add(1);
            }
            if timestamp_before(&observation.timestamp, &entry.first_seen) {
                entry.first_seen = observation.timestamp.clone();
            }
            if timestamp_after(&observation.timestamp, &entry.last_seen) {
                entry.last_seen = observation.timestamp.clone();
            }
        }

        true
    }

    pub(crate) fn finish(mut self) -> RoleEndpointObservationMatrix {
        self.result.observations = self.aggregates.into_values().collect();
        self.result
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ShadowRuleWouldDenySummarySet {
    pub summaries: HashMap<String, ShadowRuleWouldDenySummary>,
    pub scanned_event_count: u64,
    pub scan_truncated: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ShadowRuleWouldDenySummary {
    pub would_deny_count: u64,
    pub affected_principals: Vec<ShadowRuleAffectedPrincipal>,
    pub samples: Vec<ShadowRuleWouldDenySample>,
    /// Recorded timestamp of the newest would-deny event the scan read for
    /// this rule, in audit-log order. `None` only for an empty summary.
    pub newest_timestamp: Option<String>,
    /// Recorded timestamp of the oldest would-deny event the scan read for
    /// this rule. With `newest_timestamp` this is the evidence window a
    /// shadow-review binding names, so it is kept even when the event is
    /// past the sample limit.
    pub oldest_timestamp: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ShadowRuleAffectedPrincipal {
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub auth_mode: String,
    pub roles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ShadowRuleWouldDenySample {
    pub event_id: String,
    pub timestamp: String,
    pub method: String,
    pub path: String,
    pub actor: Option<Actor>,
}

/// The rows of the audit log a historical replay job reads, fixed when the
/// job is created ([`AuditQueryStore::replay_cutoff`]). The cluster audit
/// stream's reader (`storage::postgres_audit_replay`) fills the same fields
/// with stream positions where this log has row ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplayCutoff {
    /// The newest row id stored when the job was created.
    pub(crate) high_water: i64,
    /// Rows inside the window at or below `high_water`.
    pub(crate) selected: u64,
    /// The smallest and the largest of those row ids; `None` when there is
    /// none.
    pub(crate) first_id: Option<i64>,
    pub(crate) last_id: Option<i64>,
}

/// One page of a replay window ([`AuditQueryStore::replay_page`]): the rows
/// with `after_id < id <= through_id` whose timestamps fall inside
/// `[from_epoch_us, to_epoch_us)`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplayPageQuery {
    pub(crate) from_epoch_us: i64,
    pub(crate) to_epoch_us: i64,
    pub(crate) after_id: i64,
    pub(crate) through_id: i64,
    /// Most rows the page holds.
    pub(crate) limit: usize,
    /// Largest actor-plus-payload JSON, in bytes, read for one row.
    pub(crate) max_record_bytes: usize,
    /// Most actor and payload JSON bytes the page holds past its first row.
    pub(crate) max_page_bytes: usize,
}

/// One row of a replay page ([`AuditQueryStore::replay_page`]).
pub(crate) enum ReplayRow {
    /// The stored event, boxed: it is far larger than the other answers.
    Event(Box<AuditEvent>),
    /// The row's actor or payload is not the JSON the audit sink writes.
    Unreadable,
    /// The row's actor and payload exceed the per-record byte bound; neither
    /// was read into memory.
    Oversized,
}

pub struct AuditQueryPage {
    pub events: Vec<AuditEvent>,
    pub next_cursor: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointAuditBucket {
    Hour,
    Day,
}

#[derive(Clone)]
pub struct EndpointAuditFilters {
    pub method: String,
    pub endpoint_template: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub bucket: EndpointAuditBucket,
    pub recent_limit: usize,
    pub recent_before_id: Option<i64>,
}

#[derive(Serialize)]
pub struct EndpointAuditActivity {
    pub time_series: Vec<EndpointTimeSeriesPoint>,
    pub time_series_truncated: bool,
    pub recent_events: Vec<EndpointRecentEvent>,
    pub recent_events_next_cursor: Option<i64>,
    pub recent_events_scan_truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EndpointTimeSeriesPoint {
    pub bucket_start: String,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct EndpointRecentEvent {
    pub id: i64,
    pub event_id: String,
    pub request_id: String,
    pub timestamp: String,
    pub method: String,
    pub path: String,
    pub status: Option<i64>,
    pub actor: Option<String>,
}

#[derive(Debug)]
pub enum AuditQueryError {
    Open {
        path: PathBuf,
        source: rusqlite::Error,
    },
    Sqlite {
        path: PathBuf,
        source: rusqlite::Error,
    },
    ActorJson {
        event_id: String,
        source: serde_json::Error,
    },
    PayloadJson {
        event_id: String,
        source: serde_json::Error,
    },
}

impl fmt::Display for AuditQueryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { path, source } => {
                write!(
                    formatter,
                    "failed to open SQLite audit query store at {}: {source}",
                    path.display()
                )
            }
            Self::Sqlite { path, source } => {
                write!(
                    formatter,
                    "failed to query SQLite audit events at {}: {source}",
                    path.display()
                )
            }
            Self::ActorJson { event_id, source } => {
                write!(
                    formatter,
                    "failed to deserialize audit actor JSON for event {event_id}: {source}"
                )
            }
            Self::PayloadJson { event_id, source } => {
                write!(
                    formatter,
                    "failed to deserialize audit payload JSON for event {event_id}: {source}"
                )
            }
        }
    }
}

impl Error for AuditQueryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Open { source, .. } | Self::Sqlite { source, .. } => Some(source),
            Self::ActorJson { source, .. } | Self::PayloadJson { source, .. } => Some(source),
        }
    }
}

impl AuditQueryStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditQueryError> {
        let path = path.into();
        let connection = Connection::open(&path).map_err(|source| AuditQueryError::Open {
            path: path.clone(),
            source,
        })?;

        Ok(Self {
            path,
            connection: Mutex::new(connection),
        })
    }

    /// The same store over a connection that CANNOT write.
    ///
    /// For the standalone-to-cluster import (issue #241, PR 15), which
    /// reads a live standalone deployment's log and must leave the file
    /// exactly as it found it -- including not checkpointing its
    /// write-ahead log on close, which an ordinary connection does when it
    /// is the last one open. `SQLITE_OPEN_READ_ONLY` also never creates the
    /// file, so a path that does not exist is a refusal rather than a new
    /// empty log. A historical replay job (issue #243, slice 13) reads its
    /// window through one of these too, so a running job neither shares the
    /// admin API's connection nor can write to the log it reads.
    pub fn open_read_only(path: impl Into<PathBuf>) -> Result<Self, AuditQueryError> {
        use rusqlite::OpenFlags;

        let path = path.into();
        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|source| AuditQueryError::Open {
            path: path.clone(),
            source,
        })?;

        Ok(Self {
            path,
            connection: Mutex::new(connection),
        })
    }

    pub fn query(&self, filters: &AuditQueryFilters) -> Result<AuditQueryPage, AuditQueryError> {
        let (sql, params) = build_query(filters);
        let raw_rows = {
            let connection = self.connection_guard();
            let mut statement =
                connection
                    .prepare(&sql)
                    .map_err(|source| AuditQueryError::Sqlite {
                        path: self.path.clone(),
                        source,
                    })?;
            let rows = statement
                .query_map(params_from_iter(params.iter()), raw_event_row)
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?;
            rows
        };

        let mut rows = raw_rows;
        let has_more = rows.len() > filters.limit;
        if has_more {
            rows.truncate(filters.limit);
        }

        let next_cursor = has_more.then(|| {
            rows.last()
                .expect("over-limit query should leave at least one row")
                .id
        });
        let events = rows
            .into_iter()
            .map(RawAuditEventRow::into_event)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(AuditQueryPage {
            events,
            next_cursor,
        })
    }

    /// One forward page of the log: the events with `id` strictly greater
    /// than `after_id`, oldest first, with their row ids.
    ///
    /// [`Self::query`] is the admin API's reader and pages NEWEST-first,
    /// because that is the order an operator reads a log in. The
    /// standalone-to-cluster import (issue #241, PR 15 step 5) needs the
    /// other direction: `id` is the sink's insertion order, the cluster's
    /// durable stream assigns positions in the order it is handed events,
    /// and a stream whose positions run backwards through the imported
    /// history would make every cursor over it meaningless. Paging by the
    /// primary key rather than reading the whole table keeps the import's
    /// memory bounded by the page whatever the log's size.
    ///
    /// Its only caller is the import, which a build without the `postgres`
    /// feature does not compile: there is no cluster for such a build to
    /// import into. The reader itself is standalone-only code and stays
    /// compiled in both, so the two builds cannot drift apart.
    pub fn events_after(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<(i64, AuditEvent)>, AuditQueryError> {
        let raw_rows = {
            let connection = self.connection_guard();
            let mut statement = connection
                .prepare(
                    r#"
                    SELECT
                        id,
                        event_id,
                        event_type,
                        timestamp,
                        schema_version,
                        request_id,
                        source_ip,
                        user_agent,
                        actor_json,
                        payload_json
                    FROM audit_events
                    WHERE id > ?1
                    ORDER BY id ASC
                    LIMIT ?2
                    "#,
                )
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?;
            let rows = statement
                .query_map(
                    params_from_iter([
                        SqlValue::Integer(after_id),
                        SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)),
                    ]),
                    raw_event_row,
                )
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?;
            rows
        };
        raw_rows
            .into_iter()
            .map(|row| {
                let id = row.id;
                row.into_event().map(|event| (id, event))
            })
            .collect()
    }

    /// The database file this store reads, for a caller that opens a
    /// connection of its own to it -- the replay job engine's dedicated
    /// read-only connection.
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Fix the rows a historical replay job (issue #243, slice 13) reads:
    /// the newest row id stored now, and the rows inside the window
    /// `[from_epoch_us, to_epoch_us)` at or below it.
    ///
    /// One statement, so the high-water mark and the count come from one
    /// read snapshot. Row ids are `AUTOINCREMENT`: a row written after this
    /// call has a larger id than `high_water` and can never enter the job,
    /// whatever its timestamp. A row whose timestamp has no epoch value (it
    /// did not parse when it was stored) belongs to no window.
    pub(crate) fn replay_cutoff(
        &self,
        from_epoch_us: i64,
        to_epoch_us: i64,
    ) -> Result<ReplayCutoff, AuditQueryError> {
        let connection = self.connection_guard();
        connection
            .query_row(
                r#"
                SELECT
                    (SELECT COALESCE(MAX(id), 0) FROM audit_events),
                    COUNT(*),
                    MIN(id),
                    MAX(id)
                FROM audit_events
                WHERE timestamp_epoch_us >= ?1
                  AND timestamp_epoch_us < ?2
                  AND id <= (SELECT COALESCE(MAX(id), 0) FROM audit_events)
                "#,
                params_from_iter([
                    SqlValue::Integer(from_epoch_us),
                    SqlValue::Integer(to_epoch_us),
                ]),
                |row| {
                    let selected: i64 = row.get(1)?;
                    Ok(ReplayCutoff {
                        high_water: row.get(0)?,
                        selected: u64::try_from(selected).unwrap_or(0),
                        first_id: row.get(2)?,
                        last_id: row.get(3)?,
                    })
                },
            )
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })
    }

    /// How many rows of a replay cutoff's window are still stored. A job
    /// compares it with [`ReplayCutoff::selected`] when it finishes: fewer
    /// means retention pruned rows it was meant to read.
    pub(crate) fn replay_window_count(
        &self,
        from_epoch_us: i64,
        to_epoch_us: i64,
        through_id: i64,
    ) -> Result<u64, AuditQueryError> {
        let connection = self.connection_guard();
        let count = connection
            .query_row(
                r#"
                SELECT COUNT(*)
                FROM audit_events
                WHERE timestamp_epoch_us >= ?1
                  AND timestamp_epoch_us < ?2
                  AND id <= ?3
                "#,
                params_from_iter([
                    SqlValue::Integer(from_epoch_us),
                    SqlValue::Integer(to_epoch_us),
                    SqlValue::Integer(through_id),
                ]),
                |row| row.get::<_, i64>(0),
            )
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// One page of a replay window, oldest first: the rows [`ReplayPageQuery`]
    /// names, at most `limit` of them and, past the first, no more than
    /// `max_page_bytes` of actor and payload JSON in total.
    ///
    /// A row whose actor and payload together exceed `max_record_bytes` is
    /// [`ReplayRow::Oversized`] and its JSON is never read into memory; one
    /// whose JSON does not parse is [`ReplayRow::Unreadable`]. Neither stops
    /// the page: a replay counts the records it cannot use, it does not fail
    /// on them.
    ///
    /// The page walks the primary key: the window's epoch bounds are applied
    /// with a unary `+`, which keeps SQLite from choosing the timestamp index
    /// and sorting the whole window for every page. Each page is its own
    /// statement and read transaction, so no snapshot is held between pages
    /// and the job never holds back a WAL checkpoint for longer than one page.
    pub(crate) fn replay_page(
        &self,
        page: &ReplayPageQuery,
    ) -> Result<Vec<(i64, ReplayRow)>, AuditQueryError> {
        let sqlite_error = |source| AuditQueryError::Sqlite {
            path: self.path.clone(),
            source,
        };
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(
                r#"
                SELECT
                    id,
                    event_id,
                    event_type,
                    timestamp,
                    schema_version,
                    request_id,
                    source_ip,
                    user_agent,
                    CASE WHEN record_bytes > ?6 THEN NULL ELSE actor_json END,
                    CASE WHEN record_bytes > ?6 THEN '' ELSE payload_json END,
                    record_bytes
                FROM (
                    SELECT
                        id,
                        event_id,
                        event_type,
                        timestamp,
                        schema_version,
                        request_id,
                        source_ip,
                        user_agent,
                        actor_json,
                        payload_json,
                        octet_length(payload_json)
                            + COALESCE(octet_length(actor_json), 0) AS record_bytes
                    FROM audit_events
                    WHERE id > ?1
                      AND id <= ?2
                      AND +timestamp_epoch_us >= ?3
                      AND +timestamp_epoch_us < ?4
                    ORDER BY id ASC
                    LIMIT ?5
                )
                ORDER BY id ASC
                "#,
            )
            .map_err(sqlite_error)?;
        let mut rows = statement
            .query(params_from_iter([
                SqlValue::Integer(page.after_id),
                SqlValue::Integer(page.through_id),
                SqlValue::Integer(page.from_epoch_us),
                SqlValue::Integer(page.to_epoch_us),
                SqlValue::Integer(i64::try_from(page.limit).unwrap_or(i64::MAX)),
                SqlValue::Integer(i64::try_from(page.max_record_bytes).unwrap_or(i64::MAX)),
            ]))
            .map_err(sqlite_error)?;
        let mut read = Vec::new();
        let mut page_bytes = 0_usize;
        while let Some(row) = rows.next().map_err(sqlite_error)? {
            let record_bytes =
                usize::try_from(row.get::<_, i64>(10).map_err(sqlite_error)?).unwrap_or(usize::MAX);
            if record_bytes > page.max_record_bytes {
                read.push((
                    row.get::<_, i64>(0).map_err(sqlite_error)?,
                    ReplayRow::Oversized,
                ));
                continue;
            }
            if !read.is_empty() && page_bytes.saturating_add(record_bytes) > page.max_page_bytes {
                break;
            }
            page_bytes = page_bytes.saturating_add(record_bytes);
            let raw = raw_event_row(row).map_err(sqlite_error)?;
            let id = raw.id;
            let replay_row = match raw.into_event() {
                Ok(event) => ReplayRow::Event(Box::new(event)),
                Err(_) => ReplayRow::Unreadable,
            };
            read.push((id, replay_row));
        }
        Ok(read)
    }

    pub fn query_endpoint_activity(
        &self,
        filters: &EndpointAuditFilters,
    ) -> Result<EndpointAuditActivity, AuditQueryError> {
        self.query_endpoint_activity_with_scan_limit(filters, MAX_ENDPOINT_AUDIT_SCAN_ROWS)
    }

    fn query_endpoint_activity_with_scan_limit(
        &self,
        filters: &EndpointAuditFilters,
        max_scan_rows: usize,
    ) -> Result<EndpointAuditActivity, AuditQueryError> {
        let mut buckets = BTreeMap::<String, u64>::new();
        let mut scanned_rows = 0_usize;
        let mut time_series_truncated = false;
        self.scan_request_observations(
            &endpoint_request_observation_filters(filters, None),
            |observation| {
                if scanned_rows >= max_scan_rows {
                    time_series_truncated = true;
                    return false;
                }
                scanned_rows = scanned_rows.saturating_add(1);
                if endpoint_observation_matches(&observation.method, &observation.path, filters) {
                    if let Some(bucket_start) = bucket_start(&observation.timestamp, filters.bucket)
                    {
                        *buckets.entry(bucket_start).or_insert(0) += 1;
                    }
                }

                true
            },
        )?;
        let time_series = buckets
            .into_iter()
            .map(|(bucket_start, count)| EndpointTimeSeriesPoint {
                bucket_start,
                count,
            })
            .collect();

        let mut recent_events = Vec::with_capacity(filters.recent_limit.saturating_add(1));
        let mut recent_events_scanned_rows = 0_usize;
        let mut recent_events_scan_truncated = false;
        self.scan_request_observations(
            &endpoint_request_observation_filters(filters, filters.recent_before_id),
            |observation| {
                if recent_events_scanned_rows >= max_scan_rows {
                    recent_events_scan_truncated = true;
                    return false;
                }
                recent_events_scanned_rows = recent_events_scanned_rows.saturating_add(1);
                if let Some(event) = endpoint_recent_event_from_observation(observation, filters) {
                    recent_events.push(event);
                    if recent_events.len() > filters.recent_limit {
                        return false;
                    }
                }

                true
            },
        )?;
        let has_more = recent_events.len() > filters.recent_limit;
        let recent_events_next_cursor = if has_more && filters.recent_limit > 0 {
            Some(recent_events[filters.recent_limit - 1].id)
        } else {
            None
        };
        if has_more {
            recent_events.truncate(filters.recent_limit);
        }

        Ok(EndpointAuditActivity {
            time_series,
            time_series_truncated,
            recent_events,
            recent_events_next_cursor,
            recent_events_scan_truncated,
        })
    }

    pub fn scan_request_observations(
        &self,
        filters: &RequestObservationFilters,
        mut visitor: impl FnMut(RequestObservation) -> bool,
    ) -> Result<(), AuditQueryError> {
        let (sql, params) = build_request_observation_query(filters);
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(&sql)
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;
        let mut rows = statement
            .query(params_from_iter(params.iter()))
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;

        while let Some(row) = rows.next().map_err(|source| AuditQueryError::Sqlite {
            path: self.path.clone(),
            source,
        })? {
            let observation = request_observation_row(row)
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?
                .into_observation()?;

            if !visitor(observation) {
                break;
            }
        }

        Ok(())
    }

    /// The role/endpoint matrix the baseline suggestion generator reads:
    /// which (role, issuer, auth method) called which observed endpoint,
    /// how often, and with how many errors. The scan is newest-first and
    /// bounded by `max_scan_rows`; the aggregation itself is
    /// [`RoleEndpointMatrixAccumulator`], shared with the PostgreSQL audit
    /// store so both backends derive the same matrix from the same events.
    pub fn observed_role_endpoint_matrix(
        &self,
        filters: &RoleEndpointObservationFilters,
    ) -> Result<RoleEndpointObservationMatrix, AuditQueryError> {
        if filters.endpoints.is_empty() {
            return Ok(RoleEndpointObservationMatrix::default());
        }
        let mut accumulator =
            RoleEndpointMatrixAccumulator::new(&filters.endpoints, filters.max_scan_rows);
        self.scan_request_observations(
            &RequestObservationFilters {
                from: filters.from.clone(),
                to: filters.to.clone(),
                methods: Vec::new(),
                path_exact: None,
                path_prefix: None,
                before_id: None,
            },
            |observation| accumulator.observe(&observation),
        )?;
        Ok(accumulator.finish())
    }

    pub fn rule_hit_counts(&self) -> Result<HashMap<String, u64>, AuditQueryError> {
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(
                r#"
                SELECT payload_matched_rule_id, COUNT(*)
                FROM audit_events
                WHERE event_type = 'http.request_observed'
                  AND payload_matched_rule_id IS NOT NULL
                GROUP BY payload_matched_rule_id
                "#,
            )
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;
        let rows = statement
            .query_map([], |row| {
                let rule_id: String = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((rule_id, u64::try_from(count).unwrap_or(u64::MAX)))
            })
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?
            .collect::<Result<HashMap<_, _>, _>>()
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;
        Ok(rows)
    }

    pub fn anonymous_request_count(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<u64, AuditQueryError> {
        let mut sql = String::from(
            r#"
            SELECT COUNT(*)
            FROM audit_events
            WHERE event_type = 'http.request_observed'
              AND actor_user_id IS NULL
            "#,
        );
        let mut params = Vec::new();
        if let Some(from) = from {
            sql.push_str(" AND julianday(timestamp) >= julianday(?)");
            params.push(SqlValue::Text(from.to_owned()));
        }
        if let Some(to) = to {
            sql.push_str(" AND julianday(timestamp) <= julianday(?)");
            params.push(SqlValue::Text(to.to_owned()));
        }

        let connection = self.connection_guard();
        let count = connection
            .query_row(&sql, params_from_iter(params.iter()), |row| {
                row.get::<_, i64>(0)
            })
            .map_err(|source| AuditQueryError::Sqlite {
                path: self.path.clone(),
                source,
            })?;

        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn shadow_rule_would_deny_summaries(
        &self,
        rule_ids: &[String],
    ) -> Result<ShadowRuleWouldDenySummarySet, AuditQueryError> {
        self.shadow_rule_would_deny_summaries_with_scan_limit(
            rule_ids,
            MAX_SHADOW_REVIEW_AUDIT_SCAN_ROWS,
        )
    }

    fn shadow_rule_would_deny_summaries_with_scan_limit(
        &self,
        rule_ids: &[String],
        max_scan_rows: usize,
    ) -> Result<ShadowRuleWouldDenySummarySet, AuditQueryError> {
        let rule_ids = rule_ids.iter().cloned().collect::<BTreeSet<_>>();
        if rule_ids.is_empty() {
            return Ok(ShadowRuleWouldDenySummarySet::default());
        }

        let mut sql = String::from(
            r#"
            SELECT
                event_id,
                timestamp,
                actor_json,
                payload_method,
                payload_path,
                payload_matched_rule_id
            FROM audit_events
            WHERE event_type = 'authz.would_deny'
              AND payload_method IS NOT NULL
              AND payload_path IS NOT NULL
              AND payload_matched_rule_id IS NOT NULL
              AND payload_matched_rule_id IN (
            "#,
        );
        sql.push_str(
            &std::iter::repeat_n("?", rule_ids.len())
                .collect::<Vec<_>>()
                .join(", "),
        );
        sql.push_str(") ORDER BY id DESC LIMIT ?");

        let mut params = rule_ids
            .iter()
            .cloned()
            .map(SqlValue::Text)
            .collect::<Vec<_>>();
        params.push(SqlValue::Integer(query_limit(max_scan_rows)));

        let rows = {
            let connection = self.connection_guard();
            let mut statement =
                connection
                    .prepare(&sql)
                    .map_err(|source| AuditQueryError::Sqlite {
                        path: self.path.clone(),
                        source,
                    })?;
            let rows = statement
                .query_map(params_from_iter(params.iter()), shadow_would_deny_row)
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| AuditQueryError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?;
            rows
        };

        let scan_truncated = rows.len() > max_scan_rows;
        let mut result = ShadowRuleWouldDenySummarySet::default();
        let mut accumulators = HashMap::<String, ShadowRuleWouldDenyAccumulator>::new();
        for row in rows.into_iter().take(max_scan_rows) {
            result.scanned_event_count = result.scanned_event_count.saturating_add(1);
            let actor = row.actor()?;
            let entry = accumulators.entry(row.matched_rule_id.clone()).or_default();
            entry.would_deny_count = entry.would_deny_count.saturating_add(1);
            entry.observe_timestamp(&row.timestamp);
            if let Some(actor) = actor.as_ref() {
                entry.add_affected_principal(actor);
            }
            entry.add_sample(row, actor);
        }
        result.scan_truncated = scan_truncated;
        result.summaries = accumulators
            .into_iter()
            .map(|(rule_id, accumulator)| (rule_id, accumulator.into_summary()))
            .collect();

        Ok(result)
    }

    fn connection_guard(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "audit",
                    "lock" => "audit_query_connection"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "SQLite audit query connection lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }
}

fn build_query(filters: &AuditQueryFilters) -> (String, Vec<SqlValue>) {
    let mut sql = String::from(
        r#"
        SELECT
            id,
            event_id,
            event_type,
            timestamp,
            schema_version,
            request_id,
            source_ip,
            user_agent,
            actor_json,
            payload_json
        FROM audit_events
        "#,
    );
    let mut clauses = Vec::new();
    let mut params = Vec::new();

    if let Some(from) = &filters.from {
        clauses.push("julianday(timestamp) >= julianday(?)");
        params.push(SqlValue::Text(from.clone()));
    }
    if let Some(to) = &filters.to {
        clauses.push("julianday(timestamp) <= julianday(?)");
        params.push(SqlValue::Text(to.clone()));
    }
    if let Some(event_type) = &filters.event_type {
        clauses.push("event_type = ?");
        params.push(SqlValue::Text(event_type.clone()));
    }
    if let Some(reason) = &filters.reason {
        clauses.push(
            "((json_type(payload_json, '$.reason') = 'text' AND json_extract(payload_json, '$.reason') = ?) \
             OR (json_type(payload_json, '$.failure_reason') = 'text' AND json_extract(payload_json, '$.failure_reason') = ?) \
             OR (json_type(payload_json, '$.policy_reason') = 'text' AND json_extract(payload_json, '$.policy_reason') = ?) \
             OR (json_type(payload_json, '$.auth_reason') = 'text' AND json_extract(payload_json, '$.auth_reason') = ?))",
        );
        for _ in 0..4 {
            params.push(SqlValue::Text(reason.clone()));
        }
    }
    if let Some(request_id) = &filters.request_id {
        clauses.push("request_id = ?");
        params.push(SqlValue::Text(request_id.clone()));
    }
    if let Some(client_request_id) = &filters.client_request_id {
        clauses.push(
            "(json_type(payload_json, '$.client_request_id') = 'text' AND json_extract(payload_json, '$.client_request_id') = ?)",
        );
        params.push(SqlValue::Text(client_request_id.clone()));
    }
    if let Some(source_ip) = &filters.source_ip {
        clauses.push("source_ip = ?");
        params.push(SqlValue::Text(source_ip.clone()));
    }
    if let Some(actor) = &filters.actor {
        clauses.push("actor_user_id = ?");
        params.push(SqlValue::Text(actor.clone()));
    }
    if let Some(actor_issuer) = &filters.actor_issuer {
        clauses.push("COALESCE(json_extract(actor_json, '$.issuer'), '') = ?");
        params.push(SqlValue::Text(actor_issuer.clone()));
    }
    if let Some(actor_auth_mode) = &filters.actor_auth_mode {
        clauses.push("json_extract(actor_json, '$.auth_mode') = ?");
        params.push(SqlValue::Text(actor_auth_mode.clone()));
    }
    if let Some(method) = &filters.method {
        clauses.push("payload_method = ?");
        params.push(SqlValue::Text(method.clone()));
    }
    match filters.path.as_deref().map(path_filter) {
        Some(PathFilter::Exact(path)) => {
            clauses.push("payload_path = ?");
            params.push(SqlValue::Text(path.to_owned()));
        }
        Some(PathFilter::Prefix { from, below }) => {
            clauses.push("payload_path >= ?");
            params.push(SqlValue::Text(from.to_owned()));
            clauses.push("payload_path < ?");
            params.push(SqlValue::Text(below));
        }
        None => {}
    }
    if let Some(status) = filters.status {
        clauses.push("payload_status = ?");
        params.push(SqlValue::Integer(status));
    }
    if let Some(matched_rule_id) = &filters.matched_rule_id {
        clauses.push("payload_matched_rule_id = ?");
        params.push(SqlValue::Text(matched_rule_id.clone()));
    }
    if let Some(before_id) = filters.before_id {
        clauses.push("id < ?");
        params.push(SqlValue::Integer(before_id));
    }

    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }

    sql.push_str(" ORDER BY id DESC LIMIT ?");
    params.push(SqlValue::Integer(query_limit(filters.limit)));

    (sql, params)
}

fn build_request_observation_query(filters: &RequestObservationFilters) -> (String, Vec<SqlValue>) {
    let mut sql = String::from(
        r#"
        SELECT
            id,
            event_id,
            timestamp,
            request_id,
            source_ip,
            user_agent,
            actor_json,
            payload_method,
            payload_path,
            payload_status,
            payload_matched_rule_id,
            payload_json
        FROM audit_events
        "#,
    );
    let mut clauses = vec![
        "event_type = 'http.request_observed'".to_owned(),
        "payload_method IS NOT NULL".to_owned(),
        "payload_path IS NOT NULL".to_owned(),
    ];
    let mut params = Vec::new();

    if let Some(from) = &filters.from {
        clauses.push("julianday(timestamp) >= julianday(?)".to_owned());
        params.push(SqlValue::Text(from.clone()));
    }
    if let Some(to) = &filters.to {
        clauses.push("julianday(timestamp) <= julianday(?)".to_owned());
        params.push(SqlValue::Text(to.clone()));
    }
    if let Some(before_id) = filters.before_id {
        clauses.push("id < ?".to_owned());
        params.push(SqlValue::Integer(before_id));
    }

    let methods = exact_method_filters(&filters.methods);
    if !methods.is_empty() {
        clauses.push(format!(
            "payload_method IN ({})",
            std::iter::repeat_n("?", methods.len())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        params.extend(methods.into_iter().map(SqlValue::Text));
    }
    if let Some(path_exact) = &filters.path_exact {
        clauses.push("payload_path = ?".to_owned());
        params.push(SqlValue::Text(path_exact.clone()));
    } else if let Some(path_prefix) = filters
        .path_prefix
        .as_deref()
        .filter(|prefix| !prefix.is_empty())
    {
        if let Some(upper_bound) = string_prefix_upper_bound(path_prefix) {
            clauses.push("payload_path >= ?".to_owned());
            params.push(SqlValue::Text(path_prefix.to_owned()));
            clauses.push("payload_path < ?".to_owned());
            params.push(SqlValue::Text(upper_bound));
        }
    }

    sql.push_str(" WHERE ");
    sql.push_str(&clauses.join(" AND "));
    sql.push_str(" ORDER BY id DESC");

    (sql, params)
}

pub(crate) fn exact_method_filters(methods: &[String]) -> Vec<String> {
    if methods.iter().any(|method| method.trim() == "*") {
        return Vec::new();
    }

    let mut exact = methods
        .iter()
        .map(|method| method.trim())
        .filter(|method| !method.is_empty())
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    exact.sort();
    exact.dedup();
    exact
}

/// How the audit query's `path` filter matches.
pub(crate) enum PathFilter<'a> {
    Exact(&'a str),
    /// Every path from `from` up to, not including, `below`.
    Prefix {
        from: &'a str,
        below: String,
    },
}

/// A `path` filter ending in `*` matches every path that starts with what
/// precedes it; any other value matches that path alone.
pub(crate) fn path_filter(path: &str) -> PathFilter<'_> {
    match path
        .strip_suffix('*')
        .filter(|prefix| !prefix.is_empty())
        .and_then(|prefix| Some((prefix, string_prefix_upper_bound(prefix)?)))
    {
        Some((from, below)) => PathFilter::Prefix { from, below },
        None => PathFilter::Exact(path),
    }
}

fn string_prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();
    for index in (0..bytes.len()).rev() {
        if bytes[index] < u8::MAX {
            bytes[index] += 1;
            bytes.truncate(index + 1);
            return String::from_utf8(bytes).ok();
        }
    }

    None
}

fn query_limit(limit: usize) -> i64 {
    i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX)
}

struct RawAuditEventRow {
    id: i64,
    event_id: String,
    event_type: String,
    timestamp: String,
    schema_version: String,
    request_id: String,
    source_ip: String,
    user_agent: Option<String>,
    actor_json: Option<String>,
    payload_json: String,
}

struct RawRequestObservationRow {
    id: i64,
    event_id: String,
    timestamp: String,
    request_id: String,
    source_ip: String,
    user_agent: Option<String>,
    actor_json: Option<String>,
    method: String,
    path: String,
    status: Option<i64>,
    matched_rule_id: Option<String>,
    payload_json: String,
}

struct RawShadowWouldDenyRow {
    event_id: String,
    timestamp: String,
    actor_json: Option<String>,
    method: String,
    path: String,
    matched_rule_id: String,
}

#[derive(Default)]
struct ShadowRuleWouldDenyAccumulator {
    would_deny_count: u64,
    affected_principals: Vec<ShadowRuleAffectedPrincipal>,
    seen_principal_keys: BTreeSet<(String, Option<String>, String, Vec<String>)>,
    samples: Vec<ShadowRuleWouldDenySample>,
    newest_timestamp: Option<String>,
    oldest_timestamp: Option<String>,
}

impl RawAuditEventRow {
    fn into_event(self) -> Result<AuditEvent, AuditQueryError> {
        let actor = self
            .actor_json
            .as_deref()
            .map(|json| {
                serde_json::from_str::<Actor>(json).map_err(|source| AuditQueryError::ActorJson {
                    event_id: self.event_id.clone(),
                    source,
                })
            })
            .transpose()?;
        let payload = serde_json::from_str(&self.payload_json).map_err(|source| {
            AuditQueryError::PayloadJson {
                event_id: self.event_id.clone(),
                source,
            }
        })?;

        Ok(AuditEvent {
            event_id: self.event_id,
            event_type: self.event_type,
            timestamp: self.timestamp,
            schema_version: self.schema_version,
            request_id: self.request_id,
            source_ip: self.source_ip,
            user_agent: self.user_agent,
            actor,
            payload,
        })
    }
}

impl RawRequestObservationRow {
    fn into_observation(self) -> Result<RequestObservation, AuditQueryError> {
        let actor = self
            .actor_json
            .as_deref()
            .map(|json| {
                serde_json::from_str::<Actor>(json).map_err(|source| AuditQueryError::ActorJson {
                    event_id: self.event_id.clone(),
                    source,
                })
            })
            .transpose()?;

        Ok(RequestObservation {
            id: self.id,
            event_id: self.event_id,
            timestamp: self.timestamp,
            request_id: self.request_id,
            source_ip: self.source_ip,
            user_agent: self.user_agent,
            actor,
            method: self.method,
            path: self.path,
            status: self.status,
            matched_rule_id: self.matched_rule_id,
            payload_json: self.payload_json,
        })
    }
}

impl RawShadowWouldDenyRow {
    fn actor(&self) -> Result<Option<Actor>, AuditQueryError> {
        self.actor_json
            .as_deref()
            .map(|json| {
                serde_json::from_str::<Actor>(json).map_err(|source| AuditQueryError::ActorJson {
                    event_id: self.event_id.clone(),
                    source,
                })
            })
            .transpose()
    }
}

impl ShadowRuleWouldDenyAccumulator {
    /// Rows arrive newest first, so the first timestamp seen is the newest
    /// and every later one is the oldest so far.
    fn observe_timestamp(&mut self, timestamp: &str) {
        if self.newest_timestamp.is_none() {
            self.newest_timestamp = Some(timestamp.to_owned());
        }
        self.oldest_timestamp = Some(timestamp.to_owned());
    }

    fn add_affected_principal(&mut self, actor: &Actor) {
        if self.affected_principals.len() >= MAX_SHADOW_REVIEW_AFFECTED_PRINCIPALS {
            return;
        }

        let roles = sorted_actor_roles(actor);
        let key = (
            actor.user_id.clone(),
            actor.issuer.clone(),
            actor.auth_mode.clone(),
            roles.clone(),
        );
        if !self.seen_principal_keys.insert(key) {
            return;
        }

        self.affected_principals.push(ShadowRuleAffectedPrincipal {
            user_id: actor.user_id.clone(),
            issuer: actor.issuer.clone(),
            auth_mode: actor.auth_mode.clone(),
            roles,
        });
    }

    fn add_sample(&mut self, row: RawShadowWouldDenyRow, actor: Option<Actor>) {
        if self.samples.len() >= MAX_SHADOW_REVIEW_SAMPLE_EVENTS {
            return;
        }

        self.samples.push(ShadowRuleWouldDenySample {
            event_id: row.event_id,
            timestamp: row.timestamp,
            method: row.method,
            path: row.path,
            actor,
        });
    }

    fn into_summary(self) -> ShadowRuleWouldDenySummary {
        ShadowRuleWouldDenySummary {
            would_deny_count: self.would_deny_count,
            affected_principals: self.affected_principals,
            samples: self.samples,
            newest_timestamp: self.newest_timestamp,
            oldest_timestamp: self.oldest_timestamp,
        }
    }
}

fn raw_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawAuditEventRow> {
    Ok(RawAuditEventRow {
        id: row.get(0)?,
        event_id: row.get(1)?,
        event_type: row.get(2)?,
        timestamp: row.get(3)?,
        schema_version: row.get(4)?,
        request_id: row.get(5)?,
        source_ip: row.get(6)?,
        user_agent: row.get(7)?,
        actor_json: row.get(8)?,
        payload_json: row.get(9)?,
    })
}

fn endpoint_request_observation_filters(
    filters: &EndpointAuditFilters,
    before_id: Option<i64>,
) -> RequestObservationFilters {
    let path_filter = endpoint_audit_path_filter(&filters.endpoint_template);

    RequestObservationFilters {
        from: filters.from.clone(),
        to: filters.to.clone(),
        methods: vec![filters.method.clone()],
        path_exact: path_filter.exact,
        path_prefix: path_filter.prefix,
        before_id,
    }
}

struct EndpointAuditPathFilter {
    exact: Option<String>,
    prefix: Option<String>,
}

fn endpoint_audit_path_filter(template: &str) -> EndpointAuditPathFilter {
    let Some(tail) = template.strip_prefix('/') else {
        return EndpointAuditPathFilter {
            exact: None,
            prefix: None,
        };
    };
    if tail.is_empty() {
        return EndpointAuditPathFilter {
            exact: Some("/".to_owned()),
            prefix: None,
        };
    }

    let mut literal_segments = Vec::new();
    let mut first_dynamic_segment = None;
    for segment in tail.split('/') {
        if segment == "*" || segment == "**" || segment.contains('{') || segment.contains('}') {
            first_dynamic_segment = Some(segment);
            break;
        }
        literal_segments.push(segment);
    }

    let Some(first_dynamic_segment) = first_dynamic_segment else {
        return EndpointAuditPathFilter {
            exact: Some(template.to_owned()),
            prefix: None,
        };
    };
    if literal_segments.is_empty() {
        return EndpointAuditPathFilter {
            exact: None,
            prefix: None,
        };
    }

    let literal_prefix = format!("/{}", literal_segments.join("/"));
    let prefix = if first_dynamic_segment == "**" {
        literal_prefix
    } else {
        format!("{literal_prefix}/")
    };

    EndpointAuditPathFilter {
        exact: None,
        prefix: Some(prefix),
    }
}

fn endpoint_recent_event_from_observation(
    observation: RequestObservation,
    filters: &EndpointAuditFilters,
) -> Option<EndpointRecentEvent> {
    if !endpoint_observation_matches(&observation.method, &observation.path, filters) {
        return None;
    }

    let status = observation.status.or_else(|| {
        serde_json::from_str::<Value>(&observation.payload_json)
            .ok()
            .and_then(|payload| payload_status(&payload))
    });

    Some(EndpointRecentEvent {
        id: observation.id,
        event_id: observation.event_id,
        request_id: observation.request_id,
        timestamp: observation.timestamp,
        method: observation.method,
        path: observation.path,
        status,
        actor: observation.actor.map(|actor| actor.user_id),
    })
}

fn endpoint_observation_matches(
    method: &str,
    concrete_path: &str,
    filters: &EndpointAuditFilters,
) -> bool {
    method == filters.method && template_stateless(concrete_path) == filters.endpoint_template
}

fn bucket_start(timestamp: &str, bucket: EndpointAuditBucket) -> Option<String> {
    let timestamp = OffsetDateTime::parse(timestamp, &Rfc3339).ok()?;
    let month: u8 = timestamp.month().into();

    Some(match bucket {
        EndpointAuditBucket::Hour => format!(
            "{:04}-{month:02}-{:02}T{:02}:00:00Z",
            timestamp.year(),
            timestamp.day(),
            timestamp.hour()
        ),
        EndpointAuditBucket::Day => format!(
            "{:04}-{month:02}-{:02}T00:00:00Z",
            timestamp.year(),
            timestamp.day()
        ),
    })
}

fn payload_status(payload: &Value) -> Option<i64> {
    payload
        .get("status")
        .and_then(|status| {
            status
                .as_i64()
                .or_else(|| status.as_u64().and_then(|value| i64::try_from(value).ok()))
        })
        .or_else(|| {
            let value = payload.get("status")?.as_f64()?;
            if value.is_finite()
                && value.fract() == 0.0
                && value >= i64::MIN as f64
                && value <= i64::MAX as f64
            {
                Some(value as i64)
            } else {
                None
            }
        })
}

fn baseline_policy_decision(payload_json: &str) -> Option<String> {
    serde_json::from_str::<Value>(payload_json)
        .ok()
        .and_then(|payload| {
            payload
                .get("policy_decision")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
}

fn observation_routing_context(
    payload_json: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(payload) = serde_json::from_str::<Value>(payload_json) else {
        return (None, None, None);
    };
    (
        nonempty_json_string(&payload, "upstream_route_host"),
        nonempty_json_string(&payload, "upstream_route_path_prefix"),
        nonempty_json_string(&payload, "upstream_origin"),
    )
}

fn observation_routing_context_known(payload_json: &str) -> bool {
    let Ok(payload) = serde_json::from_str::<Value>(payload_json) else {
        return false;
    };
    payload
        .get("routing_context_known")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn nonempty_json_string(payload: &Value, field: &str) -> Option<String> {
    payload
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn is_error_status(status: i64) -> bool {
    (400..=599).contains(&status)
}

fn timestamp_before(left: &str, right: &str) -> bool {
    match (
        OffsetDateTime::parse(left, &Rfc3339),
        OffsetDateTime::parse(right, &Rfc3339),
    ) {
        (Ok(left), Ok(right)) => left < right,
        _ => left < right,
    }
}

fn timestamp_after(left: &str, right: &str) -> bool {
    match (
        OffsetDateTime::parse(left, &Rfc3339),
        OffsetDateTime::parse(right, &Rfc3339),
    ) {
        (Ok(left), Ok(right)) => left > right,
        _ => left > right,
    }
}

fn request_observation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRequestObservationRow> {
    Ok(RawRequestObservationRow {
        id: row.get(0)?,
        event_id: row.get(1)?,
        timestamp: row.get(2)?,
        request_id: row.get(3)?,
        source_ip: row.get(4)?,
        user_agent: row.get(5)?,
        actor_json: row.get(6)?,
        method: row.get(7)?,
        path: row.get(8)?,
        status: row.get(9)?,
        matched_rule_id: row.get(10)?,
        payload_json: row.get(11)?,
    })
}

fn shadow_would_deny_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawShadowWouldDenyRow> {
    Ok(RawShadowWouldDenyRow {
        event_id: row.get(0)?,
        timestamp: row.get(1)?,
        actor_json: row.get(2)?,
        method: row.get(3)?,
        path: row.get(4)?,
        matched_rule_id: row.get(5)?,
    })
}

fn sorted_actor_roles(actor: &Actor) -> Vec<String> {
    let mut roles = actor.roles.clone().unwrap_or_default();
    roles.sort();
    roles.dedup();
    roles
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        time::Instant,
    };

    use rusqlite::{params, Connection};
    use serde_json::json;

    use super::*;
    use crate::audit::sqlite_sink::{SqliteSink, SqliteSinkConfig};

    const BENCHMARK_EVENT_COUNT: usize = 1_000_000;

    #[test]
    fn filters_compare_variable_precision_timestamps_chronologically() {
        let db = TempDb::new("query-subsecond");
        create_schema(&db.path);
        insert_event(
            &db.path,
            SeedEvent {
                event_id: "older-event",
                event_type: "audit.test",
                timestamp: "2024-06-01T11:59:59.5Z",
                actor_user_id: "user-1",
                path: "/items/1",
                status: 200,
            },
        );
        insert_event(
            &db.path,
            SeedEvent {
                event_id: "cutoff-event",
                event_type: "audit.test",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "user-1",
                path: "/items/1",
                status: 200,
            },
        );
        insert_event(
            &db.path,
            SeedEvent {
                event_id: "fractionally-newer-event",
                event_type: "audit.test",
                timestamp: "2024-06-01T12:00:00.5Z",
                actor_user_id: "user-1",
                path: "/items/1",
                status: 200,
            },
        );

        let page = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .query(&AuditQueryFilters {
                from: Some("2024-06-01T12:00:00Z".to_owned()),
                to: None,
                event_type: None,
                actor: None,
                actor_issuer: None,
                actor_auth_mode: None,
                method: None,
                path: None,
                status: None,
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 10,
                before_id: None,
            })
            .expect("query should succeed");

        let event_ids = event_ids(&page.events);
        assert_eq!(
            event_ids,
            vec![
                "fractionally-newer-event".to_owned(),
                "cutoff-event".to_owned()
            ]
        );
    }

    #[test]
    fn actor_filters_separate_colliding_subjects_by_issuer_and_auth_mode() {
        let db = TempDb::new("query-actor-identity");
        create_schema(&db.path);
        for (event_id, issuer, auth_mode) in [
            ("provider-a", "https://idp-a.example/", "bearer_token"),
            ("provider-b", "https://idp-b.example/", "bearer_token"),
            (
                "provider-a-cookie",
                "https://idp-a.example/",
                "session_cookie",
            ),
        ] {
            insert_event(
                &db.path,
                SeedEvent {
                    event_id,
                    event_type: "http.request_observed",
                    timestamp: "2024-06-01T12:00:00Z",
                    actor_user_id: "shared-subject",
                    path: "/items/1",
                    status: 200,
                },
            );
            let actor_json = json!({
                "user_id": "shared-subject",
                "issuer": issuer,
                "roles": ["operator"],
                "auth_mode": auth_mode
            })
            .to_string();
            Connection::open(&db.path)
                .expect("test database should open")
                .execute(
                    "UPDATE audit_events SET actor_json = ?1 WHERE event_id = ?2",
                    params![actor_json, event_id],
                )
                .expect("actor identity should update");
        }

        let page = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .query(&AuditQueryFilters {
                from: None,
                to: None,
                event_type: Some("http.request_observed".to_owned()),
                actor: Some("shared-subject".to_owned()),
                actor_issuer: Some("https://idp-a.example/".to_owned()),
                actor_auth_mode: Some("bearer_token".to_owned()),
                method: None,
                path: None,
                status: None,
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 10,
                before_id: None,
            })
            .expect("identity-bound actor query should succeed");

        assert_eq!(event_ids(&page.events), vec!["provider-a".to_owned()]);
    }

    #[test]
    fn shadow_review_separates_colliding_subjects_by_identity_boundary() {
        let mut accumulator = ShadowRuleWouldDenyAccumulator::default();
        for issuer in ["https://idp-a.example", "https://idp-b.example"] {
            accumulator.add_affected_principal(&Actor {
                user_id: "shared-subject".to_owned(),
                issuer: Some(issuer.to_owned()),
                email: None,
                roles: Some(vec!["operator".to_owned()]),
                auth_mode: "bearer_token".to_owned(),
            });
        }

        assert_eq!(accumulator.affected_principals.len(), 2);
        assert_ne!(
            accumulator.affected_principals[0].issuer,
            accumulator.affected_principals[1].issuer
        );
    }

    #[test]
    fn scans_request_observations_with_method_and_time_filters() {
        let db = TempDb::new("request-observation-scan");
        create_schema(&db.path);
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "old-get",
                timestamp: "2024-06-01T11:59:59Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/items/1",
                status: 200,
                matched_rule_id: Some("allow-items"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "matching-get",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/items/2",
                status: 200,
                matched_rule_id: Some("allow-items"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "matching-newer-get",
                timestamp: "2024-06-01T12:00:02Z",
                actor_user_id: "reader-2",
                method: "GET",
                path: "/items/3",
                status: 404,
                matched_rule_id: Some("deny-items"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "post",
                timestamp: "2024-06-01T12:00:03Z",
                actor_user_id: "reader-1",
                method: "POST",
                path: "/items/4",
                status: 201,
                matched_rule_id: None,
            },
        );

        let store = AuditQueryStore::open(&db.path).expect("query store should open");
        let mut observed = Vec::new();
        store
            .scan_request_observations(
                &RequestObservationFilters {
                    from: Some("2024-06-01T12:00:00Z".to_owned()),
                    to: Some("2024-06-01T12:00:02Z".to_owned()),
                    methods: vec!["get".to_owned()],
                    path_exact: None,
                    path_prefix: None,
                    before_id: None,
                },
                |event| {
                    observed.push((event.event_id, event.method, event.status));
                    true
                },
            )
            .expect("request observation scan should succeed");

        assert_eq!(
            observed,
            vec![
                ("matching-newer-get".to_owned(), "GET".to_owned(), Some(404)),
                ("matching-get".to_owned(), "GET".to_owned(), Some(200)),
            ]
        );
    }

    #[test]
    fn query_endpoint_activity_uses_sql_method_and_path_filters_before_scan_cap() {
        let db = TempDb::new("endpoint-activity-pushdown");
        create_schema(&db.path);
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "target",
                timestamp: "2024-06-01T00:05:00Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/users/123",
                status: 200,
                matched_rule_id: Some("allow-users"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "wrong-method",
                timestamp: "2024-06-01T00:06:00Z",
                actor_user_id: "reader-1",
                method: "POST",
                path: "/users/456",
                status: 201,
                matched_rule_id: Some("allow-users"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "wrong-path",
                timestamp: "2024-06-01T00:07:00Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/admin/status",
                status: 200,
                matched_rule_id: Some("allow-admin"),
            },
        );

        let activity = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .query_endpoint_activity_with_scan_limit(
                &EndpointAuditFilters {
                    method: "GET".to_owned(),
                    endpoint_template: "/users/{id}".to_owned(),
                    from: Some("2024-06-01T00:00:00Z".to_owned()),
                    to: Some("2024-06-01T01:00:00Z".to_owned()),
                    bucket: EndpointAuditBucket::Hour,
                    recent_limit: 5,
                    recent_before_id: None,
                },
                1,
            )
            .expect("endpoint activity should query");

        assert_eq!(
            activity.time_series,
            vec![EndpointTimeSeriesPoint {
                bucket_start: "2024-06-01T00:00:00Z".to_owned(),
                count: 1,
            }]
        );
        assert!(!activity.time_series_truncated);
        assert_eq!(activity.recent_events.len(), 1);
        assert_eq!(activity.recent_events[0].event_id, "target");
        assert!(!activity.recent_events_scan_truncated);
    }

    #[test]
    fn query_endpoint_activity_flags_truncated_time_series_at_scan_cap() {
        let db = TempDb::new("endpoint-activity-truncated");
        create_schema(&db.path);
        for index in 0..3 {
            insert_observation_event(
                &db.path,
                SeedObservationEvent {
                    event_id: &format!("target-{index}"),
                    timestamp: &format!("2024-06-01T00:0{index}:00Z"),
                    actor_user_id: "reader-1",
                    method: "GET",
                    path: &format!("/users/{index}"),
                    status: 200,
                    matched_rule_id: Some("allow-users"),
                },
            );
        }

        let activity = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .query_endpoint_activity_with_scan_limit(
                &EndpointAuditFilters {
                    method: "GET".to_owned(),
                    endpoint_template: "/users/{id}".to_owned(),
                    from: Some("2024-06-01T00:00:00Z".to_owned()),
                    to: Some("2024-06-01T01:00:00Z".to_owned()),
                    bucket: EndpointAuditBucket::Hour,
                    recent_limit: 10,
                    recent_before_id: None,
                },
                2,
            )
            .expect("endpoint activity should query");

        assert_eq!(
            activity.time_series,
            vec![EndpointTimeSeriesPoint {
                bucket_start: "2024-06-01T00:00:00Z".to_owned(),
                count: 2,
            }]
        );
        assert!(activity.time_series_truncated);
        assert_eq!(activity.recent_events.len(), 2);
        assert!(activity.recent_events_scan_truncated);
    }

    #[test]
    fn rule_hit_counts_count_observed_requests_by_matched_rule_id() {
        let db = TempDb::new("rule-hit-counts");
        create_schema(&db.path);
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "allow-1",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/items/1",
                status: 200,
                matched_rule_id: Some("allow-items"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "allow-2",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/items/2",
                status: 200,
                matched_rule_id: Some("allow-items"),
            },
        );
        insert_observation_event(
            &db.path,
            SeedObservationEvent {
                event_id: "deny-1",
                timestamp: "2024-06-01T12:00:02Z",
                actor_user_id: "reader-1",
                method: "GET",
                path: "/items/3",
                status: 403,
                matched_rule_id: Some("deny-items"),
            },
        );
        insert_event(
            &db.path,
            SeedEvent {
                event_id: "authz-duplicate",
                event_type: "authz.allowed",
                timestamp: "2024-06-01T12:00:03Z",
                actor_user_id: "reader-1",
                path: "/items/1",
                status: 200,
            },
        );

        let counts = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .rule_hit_counts()
            .expect("rule hit counts should query");

        assert_eq!(counts.get("allow-items"), Some(&2));
        assert_eq!(counts.get("deny-items"), Some(&1));
        assert_eq!(counts.get("authz-duplicate"), None);
    }

    #[test]
    fn shadow_rule_would_deny_summaries_group_counts_principals_and_samples() {
        let db = TempDb::new("shadow-rule-review");
        create_schema(&db.path);
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "rule-a-1",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: Some("user-1"),
                actor_roles: &["reader"],
                method: "GET",
                path: "/reports/1",
                matched_rule_id: Some("shadow-reports"),
            },
        );
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "rule-b-1",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: Some("user-3"),
                actor_roles: &["support"],
                method: "POST",
                path: "/exports",
                matched_rule_id: Some("shadow-exports"),
            },
        );
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "rule-a-2",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:02Z",
                actor_user_id: Some("user-2"),
                actor_roles: &["reader", "admin"],
                method: "DELETE",
                path: "/reports/2",
                matched_rule_id: Some("shadow-reports"),
            },
        );
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "rule-a-3",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:03Z",
                actor_user_id: Some("user-1"),
                actor_roles: &["reader"],
                method: "PATCH",
                path: "/reports/3",
                matched_rule_id: Some("shadow-reports"),
            },
        );

        let review = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .shadow_rule_would_deny_summaries(&[
                "shadow-reports".to_owned(),
                "shadow-exports".to_owned(),
            ])
            .expect("shadow review should query");

        assert_eq!(review.scanned_event_count, 4);
        assert!(!review.scan_truncated);
        let reports = review
            .summaries
            .get("shadow-reports")
            .expect("shadow reports summary should be present");
        assert_eq!(reports.would_deny_count, 3);
        assert_eq!(reports.affected_principals.len(), 2);
        assert_eq!(reports.affected_principals[0].user_id, "user-1");
        assert_eq!(reports.affected_principals[0].roles, vec!["reader"]);
        assert_eq!(reports.affected_principals[1].user_id, "user-2");
        assert_eq!(
            reports.affected_principals[1].roles,
            vec!["admin", "reader"]
        );
        assert_eq!(
            reports
                .samples
                .iter()
                .map(|sample| sample.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["rule-a-3", "rule-a-2", "rule-a-1"]
        );
        assert_eq!(reports.samples[0].method, "PATCH");
        assert_eq!(reports.samples[0].path, "/reports/3");
        assert_eq!(
            reports.samples[0]
                .actor
                .as_ref()
                .map(|actor| actor.user_id.as_str()),
            Some("user-1")
        );

        assert_eq!(
            reports.newest_timestamp.as_deref(),
            Some("2024-06-01T12:00:03Z")
        );
        assert_eq!(
            reports.oldest_timestamp.as_deref(),
            Some("2024-06-01T12:00:00Z")
        );

        let exports = review
            .summaries
            .get("shadow-exports")
            .expect("shadow exports summary should be present");
        assert_eq!(exports.would_deny_count, 1);
        assert_eq!(
            exports.newest_timestamp.as_deref(),
            Some("2024-06-01T12:00:01Z")
        );
        assert_eq!(
            exports.oldest_timestamp.as_deref(),
            Some("2024-06-01T12:00:01Z")
        );
    }

    #[test]
    fn shadow_rule_would_deny_summaries_window_spans_events_past_the_sample_limit() {
        let db = TempDb::new("shadow-rule-review-window");
        create_schema(&db.path);
        let event_count = MAX_SHADOW_REVIEW_SAMPLE_EVENTS + 2;
        for index in 0..event_count {
            let event_id = format!("rule-a-{index}");
            let timestamp = format!("2024-06-01T12:00:{index:02}Z");
            insert_authz_event(
                &db.path,
                SeedAuthzEvent {
                    event_id: &event_id,
                    event_type: "authz.would_deny",
                    timestamp: &timestamp,
                    actor_user_id: Some("user-1"),
                    actor_roles: &["reader"],
                    method: "GET",
                    path: "/reports/1",
                    matched_rule_id: Some("shadow-reports"),
                },
            );
        }

        let review = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .shadow_rule_would_deny_summaries(&["shadow-reports".to_owned()])
            .expect("shadow review should query");

        let reports = review
            .summaries
            .get("shadow-reports")
            .expect("shadow reports summary should be present");
        assert_eq!(reports.samples.len(), MAX_SHADOW_REVIEW_SAMPLE_EVENTS);
        assert_eq!(
            reports.would_deny_count,
            u64::try_from(event_count).expect("count fits")
        );
        // The window is every event counted, not just the sampled ones: the
        // oldest event is past the sample limit but still bounds the window.
        assert_eq!(
            reports.newest_timestamp.as_deref(),
            Some("2024-06-01T12:00:11Z")
        );
        assert_eq!(
            reports.oldest_timestamp.as_deref(),
            Some("2024-06-01T12:00:00Z")
        );
    }

    #[test]
    fn shadow_rule_would_deny_summaries_ignore_other_events_and_route_denials() {
        let db = TempDb::new("shadow-rule-review-exclusions");
        create_schema(&db.path);
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "valid-shadow",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: Some("user-1"),
                actor_roles: &["reader"],
                method: "GET",
                path: "/reports/1",
                matched_rule_id: Some("shadow-reports"),
            },
        );
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "allowed-shadow-rule",
                event_type: "authz.allowed",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: Some("user-1"),
                actor_roles: &["reader"],
                method: "GET",
                path: "/reports/2",
                matched_rule_id: Some("shadow-reports"),
            },
        );
        insert_authz_event(
            &db.path,
            SeedAuthzEvent {
                event_id: "route-would-deny",
                event_type: "authz.would_deny",
                timestamp: "2024-06-01T12:00:02Z",
                actor_user_id: Some("user-2"),
                actor_roles: &["reader"],
                method: "GET",
                path: "/reports/3",
                matched_rule_id: None,
            },
        );

        let review = AuditQueryStore::open(&db.path)
            .expect("query store should open")
            .shadow_rule_would_deny_summaries(&["shadow-reports".to_owned()])
            .expect("shadow review should query");

        assert_eq!(review.scanned_event_count, 1);
        let reports = review
            .summaries
            .get("shadow-reports")
            .expect("shadow reports summary should be present");
        assert_eq!(reports.would_deny_count, 1);
        assert_eq!(reports.samples[0].event_id, "valid-shadow");
    }

    #[test]
    fn a_path_filter_ending_in_a_star_matches_every_path_under_it() {
        match path_filter("/orders/*") {
            PathFilter::Prefix { from, below } => {
                assert_eq!(from, "/orders/");
                assert_eq!(below, "/orders0");
                assert!("/orders/42" >= from && "/orders/42" < below.as_str());
                assert!("/orders".cmp(from).is_lt());
            }
            PathFilter::Exact(_) => panic!("a trailing star asks for a prefix"),
        }
        assert!(matches!(
            path_filter("/orders/42"),
            PathFilter::Exact("/orders/42")
        ));
        // A lone star has nothing before it to match under.
        assert!(matches!(path_filter("*"), PathFilter::Exact("*")));
    }

    /// Run with:
    /// `cargo test --workspace -- --ignored million_row_filtered_queries_complete_under_500ms --nocapture`
    #[test]
    #[ignore]
    fn million_row_filtered_queries_complete_under_500ms() {
        let db = TempDb::new("query-benchmark");
        create_schema(&db.path);
        let setup_started = Instant::now();
        bulk_insert_benchmark_events(&db.path, BENCHMARK_EVENT_COUNT);
        println!(
            "inserted {BENCHMARK_EVENT_COUNT} audit rows in {:?}",
            setup_started.elapsed()
        );

        let store = AuditQueryStore::open(&db.path).expect("query store should open");
        let max_latency = std::time::Duration::from_millis(500);

        let time_and_type = assert_query_under(
            &store,
            AuditQueryFilters {
                from: Some("2026-01-06T18:53:20Z".to_owned()),
                to: Some("2026-01-06T21:40:00Z".to_owned()),
                event_type: Some("audit.benchmark.42".to_owned()),
                actor: None,
                actor_issuer: None,
                actor_auth_mode: None,
                method: None,
                path: None,
                status: None,
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 100,
                before_id: None,
            },
            "time-range + event_type",
            max_latency,
        );
        let actor_and_path = assert_query_under(
            &store,
            AuditQueryFilters {
                from: None,
                to: None,
                event_type: None,
                actor: Some("actor-123".to_owned()),
                actor_issuer: None,
                actor_auth_mode: None,
                method: None,
                path: Some("/benchmark/123".to_owned()),
                status: None,
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 100,
                before_id: None,
            },
            "actor + path",
            max_latency,
        );
        let status_only = assert_query_under(
            &store,
            AuditQueryFilters {
                from: None,
                to: None,
                event_type: None,
                actor: None,
                actor_issuer: None,
                actor_auth_mode: None,
                method: None,
                path: None,
                status: Some(204),
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 100,
                before_id: None,
            },
            "status only",
            max_latency,
        );
        let deep_page = assert_query_under(
            &store,
            AuditQueryFilters {
                from: None,
                to: None,
                event_type: None,
                actor: None,
                actor_issuer: None,
                actor_auth_mode: None,
                method: None,
                path: None,
                status: None,
                matched_rule_id: None,
                reason: None,
                request_id: None,
                client_request_id: None,
                source_ip: None,
                limit: 100,
                before_id: Some(500_000),
            },
            "deep page",
            max_latency,
        );

        println!(
            "benchmark query latencies: time-range + event_type={time_and_type:?}, actor + path={actor_and_path:?}, status only={status_only:?}, deep page={deep_page:?}"
        );
    }

    fn assert_query_under(
        store: &AuditQueryStore,
        filters: AuditQueryFilters,
        label: &str,
        max_latency: std::time::Duration,
    ) -> std::time::Duration {
        let started = Instant::now();
        let page = store.query(&filters).expect("benchmark query should run");
        let elapsed = started.elapsed();
        println!("{label}: {elapsed:?} for {} rows", page.events.len());
        assert!(
            !page.events.is_empty(),
            "{label} should return benchmark rows"
        );
        assert!(
            elapsed < max_latency,
            "{label} took {elapsed:?}, expected under {max_latency:?}"
        );
        elapsed
    }

    fn create_schema(path: &Path) {
        drop(
            SqliteSink::new(SqliteSinkConfig {
                path: path.to_path_buf(),
                retention_days: None,
            })
            .expect("SQLite sink should create schema"),
        );
    }

    struct SeedEvent<'a> {
        event_id: &'a str,
        event_type: &'a str,
        timestamp: &'a str,
        actor_user_id: &'a str,
        path: &'a str,
        status: i64,
    }

    fn insert_event(path: &PathBuf, event: SeedEvent<'_>) {
        let connection = Connection::open(path).expect("test database should open");
        let actor_json = json!({
            "user_id": event.actor_user_id,
            "issuer": "provider:test",
            "roles": ["reader"],
            "auth_mode": "bearer_token"
        })
        .to_string();
        let payload_json = json!({
            "method": "GET",
            "path": event.path,
            "status": event.status,
            "matched_rule_id": "authz-duplicate"
        })
        .to_string();

        connection
            .execute(
                r#"
                INSERT INTO audit_events (
                    event_id,
                    event_type,
                    timestamp,
                    schema_version,
                    request_id,
                    source_ip,
                    actor_user_id,
                    actor_json,
                    payload_method,
                    payload_path,
                    payload_status,
                    payload_matched_rule_id,
                    payload_json
                ) VALUES (?1, ?2, ?3, '0.1.0', 'request-test', '203.0.113.10', ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    event.event_id,
                    event.event_type,
                    event.timestamp,
                    event.actor_user_id,
                    actor_json,
                    "GET",
                    event.path,
                    event.status,
                    "authz-duplicate",
                    payload_json
                ],
            )
            .expect("event should insert");
    }

    struct SeedObservationEvent<'a> {
        event_id: &'a str,
        timestamp: &'a str,
        actor_user_id: &'a str,
        method: &'a str,
        path: &'a str,
        status: i64,
        matched_rule_id: Option<&'a str>,
    }

    fn insert_observation_event(path: &PathBuf, event: SeedObservationEvent<'_>) {
        let connection = Connection::open(path).expect("test database should open");
        let actor_json = json!({
            "user_id": event.actor_user_id,
            "issuer": "provider:test",
            "roles": ["reader"],
            "auth_mode": "bearer_token"
        })
        .to_string();
        let mut payload = json!({
            "method": event.method,
            "path": event.path,
            "status": event.status,
            "policy_decision": "allowed"
        });
        if let Some(matched_rule_id) = event.matched_rule_id {
            payload["matched_rule_id"] = json!(matched_rule_id);
        }
        let payload_json = payload.to_string();

        connection
            .execute(
                r#"
                INSERT INTO audit_events (
                    event_id,
                    event_type,
                    timestamp,
                    schema_version,
                    request_id,
                    source_ip,
                    actor_user_id,
                    actor_json,
                    payload_method,
                    payload_path,
                    payload_status,
                    payload_matched_rule_id,
                    payload_json
                ) VALUES (?1, 'http.request_observed', ?2, '0.1.0', 'request-test', '203.0.113.10', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                "#,
                params![
                    event.event_id,
                    event.timestamp,
                    event.actor_user_id,
                    actor_json,
                    event.method,
                    event.path,
                    event.status,
                    event.matched_rule_id,
                    payload_json
                ],
            )
            .expect("observation event should insert");
    }

    struct SeedAuthzEvent<'a> {
        event_id: &'a str,
        event_type: &'a str,
        timestamp: &'a str,
        actor_user_id: Option<&'a str>,
        actor_roles: &'a [&'a str],
        method: &'a str,
        path: &'a str,
        matched_rule_id: Option<&'a str>,
    }

    fn insert_authz_event(path: &PathBuf, event: SeedAuthzEvent<'_>) {
        let connection = Connection::open(path).expect("test database should open");
        let actor_json = event.actor_user_id.map(|user_id| {
            json!({
                "user_id": user_id,
                "roles": event.actor_roles,
                "auth_mode": "bearer_token"
            })
            .to_string()
        });
        let mut payload = json!({
            "method": event.method,
            "path": event.path,
            "reason": "matched_rule"
        });
        if let Some(matched_rule_id) = event.matched_rule_id {
            payload["matched_rule_id"] = json!(matched_rule_id);
        }
        let payload_json = payload.to_string();

        connection
            .execute(
                r#"
                INSERT INTO audit_events (
                    event_id,
                    event_type,
                    timestamp,
                    schema_version,
                    request_id,
                    source_ip,
                    actor_user_id,
                    actor_json,
                    payload_method,
                    payload_path,
                    payload_status,
                    payload_matched_rule_id,
                    payload_json
                ) VALUES (?1, ?2, ?3, '0.1.0', 'request-test', '203.0.113.10', ?4, ?5, ?6, ?7, NULL, ?8, ?9)
                "#,
                params![
                    event.event_id,
                    event.event_type,
                    event.timestamp,
                    event.actor_user_id,
                    actor_json,
                    event.method,
                    event.path,
                    event.matched_rule_id,
                    payload_json
                ],
            )
            .expect("authz event should insert");
    }

    fn bulk_insert_benchmark_events(path: &PathBuf, event_count: usize) {
        let mut connection = Connection::open(path).expect("benchmark database should open");
        connection
            .execute_batch(
                r#"
                PRAGMA synchronous=OFF;
                PRAGMA temp_store=MEMORY;
                "#,
            )
            .expect("benchmark pragmas should apply");

        let chunk_size = 10_000;
        for chunk_start in (0..event_count).step_by(chunk_size) {
            let chunk_end = (chunk_start + chunk_size).min(event_count);
            let transaction = connection
                .transaction()
                .expect("benchmark transaction should start");

            {
                let mut statement = transaction
                    .prepare_cached(
                        r#"
                        INSERT INTO audit_events (
                            event_id,
                            event_type,
                            timestamp,
                            schema_version,
                            request_id,
                            source_ip,
                            actor_user_id,
                            actor_json,
                            payload_method,
                            payload_path,
                            payload_status,
                            payload_matched_rule_id,
                            payload_json
                        ) VALUES (?1, ?2, ?3, '0.1.0', ?4, '203.0.113.10', ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                        "#,
                    )
                    .expect("benchmark insert should prepare");

                for index in chunk_start..chunk_end {
                    let event_type = format!("audit.benchmark.{}", index % 100);
                    let actor_user_id = format!("actor-{}", index % 1000);
                    let payload_method = if index % 3 == 0 { "POST" } else { "GET" };
                    let payload_path = format!("/benchmark/{}", index % 1000);
                    let status = 200 + i64::try_from(index % 5).expect("status should fit");
                    let actor_json = format!(
                        r#"{{"user_id":"{actor_user_id}","roles":["admin"],"auth_mode":"bearer_token"}}"#
                    );
                    let payload_json = format!(
                        r#"{{"method":"{payload_method}","path":"{payload_path}","status":{status}}}"#
                    );

                    statement
                        .execute(params![
                            format!("benchmark-event-{index:07}"),
                            event_type,
                            benchmark_timestamp(index),
                            format!("benchmark-request-{index:07}"),
                            actor_user_id,
                            actor_json,
                            payload_method,
                            payload_path,
                            status,
                            Option::<String>::None,
                            payload_json
                        ])
                        .expect("benchmark event should insert");
                }
            }

            transaction
                .commit()
                .expect("benchmark transaction should commit");
        }
    }

    fn benchmark_timestamp(index: usize) -> String {
        let second_of_day = index % 86_400;
        let day = 1 + index / 86_400;
        let hour = second_of_day / 3_600;
        let minute = (second_of_day % 3_600) / 60;
        let second = second_of_day % 60;

        format!("2026-01-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }

    fn event_ids(events: &[AuditEvent]) -> Vec<String> {
        events.iter().map(|event| event.event_id.clone()).collect()
    }

    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new(test_name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "greengateway-audit-query-{test_name}-{}.sqlite",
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
