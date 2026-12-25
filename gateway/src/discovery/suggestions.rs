use std::{
    collections::BTreeSet,
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection};
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

#[cfg(feature = "postgres")]
use crate::discovery::cluster_suggestions::ClusterRuleSuggestionEngine;
use crate::{
    audit::query::{
        AuditQueryStore, RoleEndpointObservation, RoleEndpointObservationFilters,
        RoleEndpointObservationMatrix, MAX_RULE_SUGGESTION_AUDIT_SCAN_ROWS,
    },
    auth::{AuthMethod, Principal},
    discovery::{
        lifecycle::{self, TransitionOutcome, TransitionPrecondition, TransitionRefused},
        query::{DiscoveryQueryError, DiscoveryQueryStore, ObservedEndpoint},
        signals::{self, Signal, SignalLifecycleState, SignalListFilters},
        suggestion_binding::{
            StoredGenerationBinding, SuggestionGenerationBinding, SuggestionGenerationContext,
        },
    },
    metrics::LOCK_POISON_RECOVERIES_TOTAL,
    policy_eval::{
        analysis::{recorded_dispatch, DirectRuleOutcome},
        CompiledPolicy, EvaluationError, HostFact, LogicalDecision, PolicyEvaluationContext,
        PrincipalFact, PrincipalIdentity, RuleReference, CONTEXT_VERSION,
    },
    rbac::{Policy, PrincipalMatcher, Rule, RuleAction, RuleDispatchKind, RuleDispatchMatcher},
    storage::{RepositoryError, RepositoryErrorKind},
};

pub const BASELINE_ALLOW_SUGGESTION_TYPE: &str = "baseline_allow";
pub const BASELINE_AUDIT_UNAVAILABLE_REASON: &str =
    "baseline role suggestions require AUDIT_SQLITE_PATH because role claims are only stored in audit history";
// The baseline window the configuration compiler reads, shared with `ggctl`
// (issue #242).
pub(crate) use gateway_config::discovery::RuleSuggestionConfig;
// Its default, which only tests name now that the compiler applies it.
#[cfg(test)]
pub(crate) use gateway_config::discovery::DEFAULT_RULE_SUGGESTION_BASELINE_WINDOW_HOURS;

const MCP_TOOL_OBSERVATION_METHOD: &str = "MCP";
const MCP_TOOL_OBSERVATION_PATH_PREFIX: &str = "/mcp/tools/";
const RULE_SUGGESTION_STATE_OPEN: &str = "open";
const RULE_SUGGESTION_STATE_DISMISSED: &str = "dismissed";
const RULE_SUGGESTION_STATE_ACCEPTED: &str = "accepted";

const CREATE_RULE_SUGGESTION_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS discovery_rule_suggestions (
    id TEXT PRIMARY KEY,
    suggestion_type TEXT NOT NULL,
    method TEXT NOT NULL,
    path_pattern TEXT NOT NULL,
    principal_key TEXT NOT NULL,
    proposed_rule_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    transitioned_at TEXT,
    transitioned_by TEXT,
    source_signal_id TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    generator_version TEXT,
    evidence_schema_version TEXT,
    evidence_cutoff TEXT,
    evidence_digest TEXT,
    binding_policy_etag TEXT,
    binding_policy_semantic_digest TEXT,
    binding_resource_snapshot_digest TEXT,
    binding_resource_snapshot_complete INTEGER,
    binding_resource_components TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_discovery_rule_suggestions_identity
ON discovery_rule_suggestions(suggestion_type, method, path_pattern, principal_key);

CREATE INDEX IF NOT EXISTS idx_discovery_rule_suggestions_state_created
ON discovery_rule_suggestions(state, created_at, id);

CREATE INDEX IF NOT EXISTS idx_discovery_rule_suggestions_source_signal
ON discovery_rule_suggestions(source_signal_id);

CREATE TABLE IF NOT EXISTS discovery_suggestion_acceptance_intents (
    suggestion_id TEXT PRIMARY KEY NOT NULL,
    suggestion_revision INTEGER NOT NULL CHECK (suggestion_revision >= 1),
    candidate_etag TEXT NOT NULL,
    base_etag TEXT NOT NULL,
    history_floor INTEGER CHECK (history_floor IS NULL OR history_floor >= 0),
    actor TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('accept', 'draft_publish')),
    created_at TEXT NOT NULL
);
"#;

/// The most acceptance intents one reconciliation pass reads. Standalone
/// acceptances run one at a time under the suggestion lifecycle lock and
/// every pass clears what it reads, so more than one pending intent means a
/// pass failed; the bound keeps a pass's work fixed regardless.
const MAX_ACCEPTANCE_INTENTS_PER_PASS: i64 = 64;

/// The generation-binding columns (issue #243, item 19), added in place to
/// a file that predates them; nullable, so a row an older binary writes is
/// simply unbound.
const RULE_SUGGESTION_BINDING_COLUMNS: [(&str, &str); 9] = [
    ("generator_version", "TEXT"),
    ("evidence_schema_version", "TEXT"),
    ("evidence_cutoff", "TEXT"),
    ("evidence_digest", "TEXT"),
    ("binding_policy_etag", "TEXT"),
    ("binding_policy_semantic_digest", "TEXT"),
    ("binding_resource_snapshot_digest", "TEXT"),
    ("binding_resource_snapshot_complete", "INTEGER"),
    ("binding_resource_components", "TEXT"),
];

/// Insert a planned suggestion, or rebind the open row that already has its
/// identity (issue #243, item 19). A rebind happens only when the row is
/// open and either has no complete binding or was bound to different
/// freshness inputs (the policy ETag, the generator or evidence schema
/// version, the resource components or their completeness) or proposes a
/// different rule; the evidence, rationale, cutoff and source signal are
/// refreshed with it (so `source_signal_id` always names the signal the
/// evidence names) and never trigger it on their own, so regenerating over
/// moving traffic against an unchanged policy and resources writes nothing.
/// An open row whose binding is present but malformed (it reads as unbound,
/// see `StoredGenerationBinding::decode`) is rebound too: the caller passes
/// that as `?21`.
/// A planned row without a binding never overwrites one. Accepted and
/// dismissed rows are never touched. `RETURNING id` names the planned id for
/// an insert, the existing id for a rebind, and nothing when the statement
/// changed nothing.
const UPSERT_RULE_SUGGESTION_SQL: &str = r#"
INSERT INTO discovery_rule_suggestions (
    id,
    suggestion_type,
    method,
    path_pattern,
    principal_key,
    proposed_rule_json,
    rationale,
    evidence_json,
    state,
    created_at,
    updated_at,
    transitioned_at,
    transitioned_by,
    source_signal_id,
    generator_version,
    evidence_schema_version,
    evidence_cutoff,
    evidence_digest,
    binding_policy_etag,
    binding_policy_semantic_digest,
    binding_resource_snapshot_digest,
    binding_resource_snapshot_complete,
    binding_resource_components
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, NULL, NULL, ?11,
          ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
ON CONFLICT (suggestion_type, method, path_pattern, principal_key) DO UPDATE SET
    proposed_rule_json = excluded.proposed_rule_json,
    rationale = excluded.rationale,
    evidence_json = excluded.evidence_json,
    source_signal_id = excluded.source_signal_id,
    updated_at = excluded.created_at,
    generator_version = excluded.generator_version,
    evidence_schema_version = excluded.evidence_schema_version,
    evidence_cutoff = excluded.evidence_cutoff,
    evidence_digest = excluded.evidence_digest,
    binding_policy_etag = excluded.binding_policy_etag,
    binding_policy_semantic_digest = excluded.binding_policy_semantic_digest,
    binding_resource_snapshot_digest = excluded.binding_resource_snapshot_digest,
    binding_resource_snapshot_complete = excluded.binding_resource_snapshot_complete,
    binding_resource_components = excluded.binding_resource_components,
    revision = discovery_rule_suggestions.revision + 1
WHERE discovery_rule_suggestions.state = 'open'
  AND excluded.generator_version IS NOT NULL
  AND (
    discovery_rule_suggestions.generator_version IS NULL
    OR discovery_rule_suggestions.evidence_schema_version IS NULL
    OR discovery_rule_suggestions.evidence_cutoff IS NULL
    OR discovery_rule_suggestions.evidence_digest IS NULL
    OR discovery_rule_suggestions.binding_policy_etag IS NULL
    OR discovery_rule_suggestions.binding_resource_snapshot_complete IS NULL
    OR discovery_rule_suggestions.binding_resource_components IS NULL
    OR discovery_rule_suggestions.binding_policy_etag IS NOT excluded.binding_policy_etag
    OR discovery_rule_suggestions.generator_version IS NOT excluded.generator_version
    OR discovery_rule_suggestions.evidence_schema_version IS NOT excluded.evidence_schema_version
    OR discovery_rule_suggestions.binding_resource_components IS NOT excluded.binding_resource_components
    OR discovery_rule_suggestions.binding_resource_snapshot_complete
        IS NOT excluded.binding_resource_snapshot_complete
    OR discovery_rule_suggestions.proposed_rule_json IS NOT excluded.proposed_rule_json
    OR ?21
  )
RETURNING id
"#;

/// The stored binding of the open row with one identity, read before that
/// identity is upserted so that a binding which is present but does not
/// decode (a bad cutoff or digest, which no column comparison above sees)
/// is repaired by the rebind (`?21`) instead of staying unbound forever.
const OPEN_ROW_BINDING_SQL: &str = "SELECT generator_version, evidence_schema_version, \
     evidence_cutoff, evidence_digest, binding_policy_etag, binding_policy_semantic_digest, \
     binding_resource_snapshot_digest, binding_resource_snapshot_complete, \
     binding_resource_components FROM discovery_rule_suggestions \
     WHERE suggestion_type = ?1 AND method = ?2 AND path_pattern = ?3 AND principal_key = ?4 \
     AND state = 'open'";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSuggestionLifecycleState {
    Open,
    Dismissed,
    Accepted,
}

impl RuleSuggestionLifecycleState {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            RULE_SUGGESTION_STATE_OPEN => Ok(Self::Open),
            RULE_SUGGESTION_STATE_DISMISSED => Ok(Self::Dismissed),
            RULE_SUGGESTION_STATE_ACCEPTED => Ok(Self::Accepted),
            _ => Err("state"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => RULE_SUGGESTION_STATE_OPEN,
            Self::Dismissed => RULE_SUGGESTION_STATE_DISMISSED,
            Self::Accepted => RULE_SUGGESTION_STATE_ACCEPTED,
        }
    }
}

impl Serialize for RuleSuggestionLifecycleState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RuleSuggestionLifecycleState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RuleSuggestion {
    pub id: String,
    pub suggestion_type: String,
    pub method: String,
    pub path_pattern: String,
    pub principal_key: String,
    pub proposed_rule: Rule,
    pub rationale: String,
    pub evidence: Value,
    pub state: RuleSuggestionLifecycleState,
    pub created_at: String,
    pub updated_at: String,
    pub transitioned_at: Option<String>,
    pub transitioned_by: Option<String>,
    pub source_signal_id: Option<String>,
    /// The row's revision (issue #241, PR 12): 1 when generated,
    /// incremented by every lifecycle transition; the expected value a
    /// conditional transition can require. Also incremented by every
    /// rebind of an open row (issue #243, item 19).
    pub revision: i64,
    /// What the run that wrote or last rebound this row judged it against
    /// (issue #243, item 19); `None` for a row written before bindings were
    /// recorded, or whose stored binding is incomplete or malformed.
    pub generation: Option<SuggestionGenerationBinding>,
}

impl RuleSuggestion {
    pub fn is_identity_bound_for_acceptance(&self) -> bool {
        let auth_methods = &self.proposed_rule.principal.auth_methods;
        let service_token_bound = auth_methods.len() == 1
            && auth_methods[0] == crate::rbac::rule::AUTH_METHOD_SERVICE_TOKEN;
        self.suggestion_type != BASELINE_ALLOW_SUGGESTION_TYPE
            || (!auth_methods.is_empty()
                && (!self.proposed_rule.principal.issuers.is_empty() || service_token_bound))
    }
}

/// Which route a standalone acceptance came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuggestionAcceptanceOrigin {
    /// `POST .../suggestions/{id}/accept`.
    Accept,
    /// `POST .../policy/drafts/{id}/publish` with a suggestion binding.
    DraftPublish,
}

impl SuggestionAcceptanceOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::DraftPublish => "draft_publish",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "accept" => Some(Self::Accept),
            "draft_publish" => Some(Self::DraftPublish),
            _ => None,
        }
    }
}

/// A standalone acceptance that is about to write, or has written, the
/// policy and has not yet moved its suggestion (issue #243).
///
/// Standalone mode cannot commit the policy file and the suggestion row in
/// one transaction, so an acceptance records this row in the suggestion's
/// own database before it writes the policy, and clears it in the same
/// transaction that moves the suggestion to `accepted`. A row that outlives
/// its acceptance (the process died, or the transition failed) is settled
/// by the reconciler from what the policy authority shows: the suggestion
/// is accepted when `candidate_etag` was committed, and the row is dropped
/// otherwise.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuggestionAcceptanceIntent {
    pub suggestion_id: String,
    /// The suggestion revision the acceptance validated; the transition
    /// requires it.
    pub suggestion_revision: i64,
    /// The ETag the policy carries once the acceptance's candidate is
    /// committed.
    pub candidate_etag: String,
    /// The live policy ETag the candidate replaces.
    pub base_etag: String,
    /// The newest policy history version before the commit, or `None` when
    /// no history store is configured. The acceptance's own history row,
    /// if it was appended, is the first one after it.
    pub history_floor: Option<i64>,
    /// Recorded as the suggestion's `transitioned_by`.
    pub actor: String,
    pub origin: SuggestionAcceptanceOrigin,
    pub created_at: String,
}

/// How a pending acceptance intent was settled.
#[derive(Clone, Debug, PartialEq)]
pub enum AcceptanceIntentCompletion {
    /// The suggestion moved to `accepted` and the intent was cleared, in
    /// one transaction.
    Accepted(RuleSuggestion),
    /// The suggestion is no longer open at the intent's revision (or no
    /// longer exists, `None`): the intent was cleared and the suggestion
    /// left as it is.
    Refused(Option<RuleSuggestion>),
    /// No intent for that suggestion and candidate exists.
    Missing,
}

#[derive(Serialize)]
pub struct RuleSuggestionListPage {
    pub suggestions: Vec<RuleSuggestion>,
    pub next_cursor: Option<String>,
}

#[derive(Clone)]
pub struct RuleSuggestionListFilters {
    pub state: Option<RuleSuggestionLifecycleState>,
    pub suggestion_type: Option<String>,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RuleSuggestionRun {
    pub inserted_count: usize,
    /// Open rows this run produced again and rebound to its inputs, each at
    /// a new revision (issue #243, item 19).
    pub rebound_count: usize,
    pub baseline: BaselineSuggestionRun,
    pub anomaly: AnomalySuggestionRun,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BaselineSuggestionRun {
    pub available: bool,
    pub omitted_reason: Option<String>,
    pub observed_role_endpoint_count: usize,
    pub skipped_policy_covered: usize,
    pub skipped_host_routed_observations: usize,
    pub skipped_path_routed_observations: usize,
    pub skipped_ambiguous_routing_observations: usize,
    pub skipped_unauthenticated_observations: u64,
    pub skipped_without_roles_observations: u64,
    pub skipped_denied_observations: u64,
    pub skipped_without_issuer_observations: u64,
    pub skipped_unsupported_auth_method_observations: u64,
    pub skipped_unknown_routing_context_observations: u64,
    /// Candidates proposed although the shared evaluator could not judge
    /// whether the policy already covers them.
    pub coverage_unevaluated: usize,
    pub scanned_event_count: u64,
    pub scan_truncated: bool,
}

impl Default for BaselineSuggestionRun {
    fn default() -> Self {
        Self {
            available: true,
            omitted_reason: None,
            observed_role_endpoint_count: 0,
            skipped_policy_covered: 0,
            skipped_host_routed_observations: 0,
            skipped_path_routed_observations: 0,
            skipped_ambiguous_routing_observations: 0,
            skipped_unauthenticated_observations: 0,
            skipped_without_roles_observations: 0,
            skipped_denied_observations: 0,
            skipped_without_issuer_observations: 0,
            skipped_unsupported_auth_method_observations: 0,
            skipped_unknown_routing_context_observations: 0,
            coverage_unevaluated: 0,
            scanned_event_count: 0,
            scan_truncated: false,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct AnomalySuggestionRun {
    pub open_signal_count: usize,
    pub skipped_policy_covered: usize,
    pub skipped_unusable_target: usize,
    pub skipped_host_routed: usize,
    pub skipped_path_routed: usize,
    pub skipped_ambiguous_routing: usize,
    pub skipped_unknown_routing_context: usize,
    /// Candidates proposed although the shared evaluator could not judge
    /// whether the policy already covers them.
    pub coverage_unevaluated: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectRuleSuggestionSafety {
    Safe(RuleDispatchMatcher),
    HostRouted,
    PathRouted,
    AmbiguousRouting,
    UnknownRoutingContext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConfiguredProxyRoute {
    route_host: Option<String>,
    route_path_prefix: Option<String>,
    upstream_origin: String,
}

impl ConfiguredProxyRoute {
    pub(crate) fn new(
        route_host: Option<String>,
        route_path_prefix: Option<String>,
        upstream_origin: String,
    ) -> Self {
        Self {
            route_host,
            route_path_prefix,
            upstream_origin,
        }
    }
}

pub struct RuleSuggestionEngine {
    discovery_store: DiscoveryQueryStore,
    audit_store: Option<AuditQueryStore>,
    suggestion_store: RuleSuggestionStore,
    config: RuleSuggestionConfig,
    configured_proxy_routes: Vec<ConfiguredProxyRoute>,
}

impl RuleSuggestionEngine {
    pub fn open<P, A>(
        discovery_path: P,
        audit_path: Option<A>,
        config: RuleSuggestionConfig,
    ) -> Result<Self, RuleSuggestionError>
    where
        P: AsRef<Path>,
        A: AsRef<Path>,
    {
        let discovery_path = discovery_path.as_ref().to_path_buf();
        let discovery_store = DiscoveryQueryStore::open(&discovery_path)?;
        let suggestion_store = RuleSuggestionStore::open(&discovery_path)?;
        let audit_store = audit_path
            .map(|path| AuditQueryStore::open(path.as_ref()))
            .transpose()?;

        Ok(Self {
            discovery_store,
            audit_store,
            suggestion_store,
            config,
            configured_proxy_routes: Vec::new(),
        })
    }

    pub(crate) fn with_configured_proxy_routes(
        mut self,
        configured_proxy_routes: Vec<ConfiguredProxyRoute>,
    ) -> Self {
        self.configured_proxy_routes = configured_proxy_routes;
        self
    }

    /// Plan one explicit generation run: gather the two inputs (the observed
    /// endpoints and the audit role/endpoint matrix, plus the open signals),
    /// plan through the backend-neutral [`SuggestionPlanner`], and bind
    /// every candidate to `context` and the run's start. Writes nothing; see
    /// [`Self::persist`].
    pub(crate) fn plan(
        &self,
        policy: &Policy,
        context: &SuggestionGenerationContext,
    ) -> Result<PlannedSuggestionRun, RuleSuggestionError> {
        let created_at = utc_timestamp_rfc3339();
        let mut run = RuleSuggestionRun::default();
        let observed_endpoints = self.discovery_store.observed_endpoints()?;
        let planner = SuggestionPlanner::new(
            policy,
            self.config,
            &self.configured_proxy_routes,
            &observed_endpoints,
        );

        let mut suggestions = match self.audit_store.as_ref() {
            None => {
                run.baseline.available = false;
                run.baseline.omitted_reason = Some(BASELINE_AUDIT_UNAVAILABLE_REASON.to_owned());
                Vec::new()
            }
            Some(_) if observed_endpoints.is_empty() => Vec::new(),
            Some(audit_store) => {
                let from = lookback_cutoff(self.config.baseline_window_hours);
                let matrix = audit_store
                    .observed_role_endpoint_matrix(&planner.matrix_filters(&from, &created_at))?;
                planner.baseline_suggestions(
                    matrix,
                    &from,
                    &created_at,
                    AUDIT_SQLITE_EVIDENCE_SOURCE,
                    &mut run.baseline,
                )?
            }
        };
        suggestions.extend(planner.anomaly_suggestions(
            self.open_signals()?,
            &created_at,
            &mut run.anomaly,
        )?);

        Ok(PlannedSuggestionRun::bound(
            run,
            suggestions,
            context,
            &created_at,
        ))
    }

    /// Persist a planned run: insert new suggestions and rebind the open
    /// rows it produced again whose freshness inputs or proposal changed
    /// (see [`UPSERT_RULE_SUGGESTION_SQL`]).
    pub(crate) fn persist(
        &self,
        planned: PlannedSuggestionRun,
    ) -> Result<RuleSuggestionRun, RuleSuggestionError> {
        let PlannedSuggestionRun {
            mut run,
            suggestions,
        } = planned;
        let persisted = self.suggestion_store.persist_suggestions(&suggestions)?;
        run.inserted_count = persisted.inserted.len();
        run.rebound_count = persisted.rebound;
        Ok(run)
    }

    /// Plan and persist in one call, bound to a fixed test context: for
    /// tests about what generation proposes rather than what it binds.
    #[cfg(test)]
    pub fn generate(&self, policy: &Policy) -> Result<RuleSuggestionRun, RuleSuggestionError> {
        self.generate_bound(policy, &SuggestionGenerationContext::for_tests())
    }

    /// Plan and persist in one call.
    #[cfg(test)]
    pub fn generate_bound(
        &self,
        policy: &Policy,
        context: &SuggestionGenerationContext,
    ) -> Result<RuleSuggestionRun, RuleSuggestionError> {
        let planned = self.plan(policy, context)?;
        self.persist(planned)
    }

    pub fn list_suggestions(&self) -> Result<Vec<RuleSuggestion>, RuleSuggestionError> {
        self.suggestion_store.list_suggestions()
    }

    pub fn list_suggestion_page(
        &self,
        filters: &RuleSuggestionListFilters,
    ) -> Result<RuleSuggestionListPage, RuleSuggestionError> {
        self.suggestion_store.list_suggestion_page(filters)
    }

    pub fn get_suggestion(
        &self,
        suggestion_id: &str,
    ) -> Result<Option<RuleSuggestion>, RuleSuggestionError> {
        self.suggestion_store.get_suggestion(suggestion_id)
    }

    /// Move a suggestion to `state` if it is still in `expected.from_state`
    /// (and at `expected.revision`, when given); see
    /// [`crate::discovery::lifecycle`].
    pub fn transition_suggestion(
        &self,
        suggestion_id: &str,
        state: RuleSuggestionLifecycleState,
        transitioned_by: Option<&str>,
        expected: TransitionPrecondition<RuleSuggestionLifecycleState>,
    ) -> Result<TransitionOutcome<RuleSuggestion>, RuleSuggestionError> {
        self.suggestion_store
            .transition_suggestion(suggestion_id, state, transitioned_by, expected)
    }

    /// Record that an acceptance is about to commit `intent.candidate_etag`.
    /// Refused when the suggestion already has a pending intent: the
    /// reconciler settles every pending intent before an acceptance starts,
    /// so a second one is never silently replaced.
    pub fn record_acceptance_intent(
        &self,
        intent: &SuggestionAcceptanceIntent,
    ) -> Result<(), RuleSuggestionError> {
        self.suggestion_store.record_acceptance_intent(intent)
    }

    /// The pending acceptance intents, oldest first, at most
    /// [`MAX_ACCEPTANCE_INTENTS_PER_PASS`].
    pub fn acceptance_intents(
        &self,
    ) -> Result<Vec<SuggestionAcceptanceIntent>, RuleSuggestionError> {
        self.suggestion_store.acceptance_intents()
    }

    /// Drop the intent for a candidate that was not committed. `false` when
    /// there was none.
    pub fn discard_acceptance_intent(
        &self,
        suggestion_id: &str,
        candidate_etag: &str,
    ) -> Result<bool, RuleSuggestionError> {
        self.suggestion_store
            .discard_acceptance_intent(suggestion_id, candidate_etag)
    }

    /// Move the intent's suggestion to `accepted` and clear the intent, in
    /// one transaction, for a candidate that was committed.
    pub fn complete_acceptance_intent(
        &self,
        suggestion_id: &str,
        candidate_etag: &str,
    ) -> Result<AcceptanceIntentCompletion, RuleSuggestionError> {
        self.suggestion_store
            .complete_acceptance_intent(suggestion_id, candidate_etag)
    }

    /// Re-validate a stored suggestion's routing context against the
    /// inventory as it is NOW, so acceptance binds the rule to trusted
    /// routing state rather than the copy persisted with the suggestion.
    pub fn direct_rule_suggestion_safety(
        &self,
        suggestion: &RuleSuggestion,
    ) -> Result<DirectRuleSuggestionSafety, RuleSuggestionError> {
        self.direct_rule_safety_for_target(
            &suggestion.method,
            &suggestion.path_pattern,
            &suggestion.created_at,
        )
    }

    fn direct_rule_safety_for_target(
        &self,
        method: &str,
        endpoint_template: &str,
        evidence_created_at: &str,
    ) -> Result<DirectRuleSuggestionSafety, RuleSuggestionError> {
        let observed_endpoints = self.discovery_store.observed_endpoints()?;
        Ok(direct_rule_safety_for_target(
            &observed_endpoints,
            &self.configured_proxy_routes,
            method,
            endpoint_template,
            evidence_created_at,
        ))
    }

    fn open_signals(&self) -> Result<Vec<Signal>, RuleSuggestionError> {
        let mut cursor = None;
        let mut signals = Vec::new();

        loop {
            let page = self.discovery_store.list_signals(&SignalListFilters {
                state: Some(SignalLifecycleState::Open),
                signal_type: None,
                target_kind: None,
                target_key: None,
                limit: 500,
                cursor,
            })?;
            signals.extend(page.signals);
            let Some(next_cursor) = page.next_cursor else {
                break;
            };
            cursor = Some(next_cursor);
        }

        Ok(signals)
    }
}

/// The `evidence.source` a baseline suggestion records: which audit store
/// the observations were read from.
pub(crate) const AUDIT_SQLITE_EVIDENCE_SOURCE: &str = "audit_sqlite";
#[cfg(feature = "postgres")]
pub(crate) const AUDIT_POSTGRES_EVIDENCE_SOURCE: &str = "audit_postgres";

/// The backend-neutral heart of generation (issue #241, PR 12): given the
/// policy, the configuration, and a snapshot of the observed endpoints, it
/// turns an audit role/endpoint matrix into baseline-allow candidates and
/// open signals into shadow candidates. The standalone engine feeds it from
/// SQLite, the cluster engine from PostgreSQL; neither backend has planning
/// logic of its own, so the suggestion set for a given fixture is the same
/// on both.
pub(crate) struct SuggestionPlanner<'a> {
    /// The policy for the shared evaluator, compiled once per run, which
    /// judges whether the policy already covers a candidate (#422 PR 4).
    compiled: CompiledPolicy,
    config: RuleSuggestionConfig,
    configured_proxy_routes: &'a [ConfiguredProxyRoute],
    observed_endpoints: &'a [ObservedEndpoint],
}

impl<'a> SuggestionPlanner<'a> {
    pub(crate) fn new(
        policy: &'a Policy,
        config: RuleSuggestionConfig,
        configured_proxy_routes: &'a [ConfiguredProxyRoute],
        observed_endpoints: &'a [ObservedEndpoint],
    ) -> Self {
        Self {
            compiled: CompiledPolicy::for_analysis(policy.clone()),
            config,
            configured_proxy_routes,
            observed_endpoints,
        }
    }

    /// The audit scan the baseline needs: every observed endpoint, over the
    /// lookback window `[from, to]`, under the shared scan budget.
    pub(crate) fn matrix_filters(&self, from: &str, to: &str) -> RoleEndpointObservationFilters {
        RoleEndpointObservationFilters {
            endpoints: self.observed_endpoints.to_vec(),
            from: Some(from.to_owned()),
            to: Some(to.to_owned()),
            max_scan_rows: MAX_RULE_SUGGESTION_AUDIT_SCAN_ROWS,
        }
    }

    /// Baseline-allow candidates from the matrix; `evidence_source` names
    /// the audit store the matrix was read from.
    pub(crate) fn baseline_suggestions(
        &self,
        matrix: RoleEndpointObservationMatrix,
        from: &str,
        created_at: &str,
        evidence_source: &str,
        run: &mut BaselineSuggestionRun,
    ) -> Result<Vec<NewRuleSuggestion>, RuleSuggestionError> {
        run.observed_role_endpoint_count = matrix.observations.len();
        run.scanned_event_count = matrix.scanned_event_count;
        run.scan_truncated = matrix.scan_truncated;
        run.skipped_unauthenticated_observations = matrix.skipped_unauthenticated_observations;
        run.skipped_without_roles_observations = matrix.skipped_without_roles_observations;
        run.skipped_denied_observations = matrix.skipped_denied_observations;
        run.skipped_without_issuer_observations = matrix.skipped_without_issuer_observations;
        run.skipped_unsupported_auth_method_observations =
            matrix.skipped_unsupported_auth_method_observations;
        run.skipped_unknown_routing_context_observations =
            matrix.skipped_unknown_routing_context_observations;

        let mut suggestions = Vec::new();
        for observation in matrix.observations {
            let principal = PrincipalMatcher {
                roles: vec![observation.role.clone()],
                issuers: observation.issuer.clone().into_iter().collect(),
                auth_methods: vec![observation.auth_method.clone()],
                principal_ids: Vec::new(),
            };
            let coverage = policy_coverage(
                &self.compiled,
                &observation.method,
                &observation.endpoint_template,
                &principal,
                &[RuleAction::Allow, RuleAction::Shadow],
                CoverageDispatch {
                    route_id: observation
                        .upstream_origin
                        .as_deref()
                        .and_then(|origin| origin.strip_prefix("pool:")),
                    route_host: observation.route_host.as_deref(),
                    route_path_prefix: observation.route_path_prefix.as_deref(),
                    upstream_origin: observation.upstream_origin.as_deref(),
                },
            );
            if coverage == PolicyCoverage::Covered {
                run.skipped_policy_covered = run.skipped_policy_covered.saturating_add(1);
                continue;
            }
            let dispatch = match self.safety(
                &observation.method,
                &observation.endpoint_template,
                created_at,
            ) {
                DirectRuleSuggestionSafety::Safe(dispatch) => dispatch,
                DirectRuleSuggestionSafety::HostRouted => {
                    run.skipped_host_routed_observations =
                        run.skipped_host_routed_observations.saturating_add(1);
                    continue;
                }
                DirectRuleSuggestionSafety::PathRouted => {
                    run.skipped_path_routed_observations =
                        run.skipped_path_routed_observations.saturating_add(1);
                    continue;
                }
                DirectRuleSuggestionSafety::AmbiguousRouting => {
                    run.skipped_ambiguous_routing_observations =
                        run.skipped_ambiguous_routing_observations.saturating_add(1);
                    continue;
                }
                DirectRuleSuggestionSafety::UnknownRoutingContext => {
                    run.skipped_unknown_routing_context_observations = run
                        .skipped_unknown_routing_context_observations
                        .saturating_add(observation.observation_count);
                    continue;
                }
            };

            if coverage == PolicyCoverage::Unevaluated {
                run.coverage_unevaluated = run.coverage_unevaluated.saturating_add(1);
            }
            let proposed_rule = rule_suggestion_for_endpoint(
                &observation.method,
                &observation.endpoint_template,
                principal,
                RuleAction::Allow,
                dispatch,
            );
            let rationale = baseline_rationale(&observation, self.config.baseline_window_hours);
            let evidence = json!({
                "source": evidence_source,
                "lookback_window_hours": self.config.baseline_window_hours,
                "from": from,
                "to": created_at,
                "method": observation.method,
                "endpoint_template": observation.endpoint_template,
                "upstream_route_host": observation.route_host,
                "upstream_route_path_prefix": observation.route_path_prefix,
                "upstream_origin": observation.upstream_origin,
                "role": observation.role,
                "issuer": observation.issuer,
                "auth_method": observation.auth_method,
                "observation_count": observation.observation_count,
                "error_count": observation.error_count,
                "first_seen": observation.first_seen,
                "last_seen": observation.last_seen,
                "audit_scan_truncated": matrix.scan_truncated,
                "audit_scanned_event_count": matrix.scanned_event_count,
                "match_strategy": crate::audit::query::ENDPOINT_AUDIT_MATCH_STRATEGY,
                "match_limitations": crate::audit::query::ENDPOINT_AUDIT_MATCH_LIMITATIONS,
                "skipped_denied_observations": matrix.skipped_denied_observations,
                "skipped_unauthenticated_observations": matrix.skipped_unauthenticated_observations,
                "skipped_without_roles_observations": matrix.skipped_without_roles_observations,
                "skipped_without_issuer_observations": matrix.skipped_without_issuer_observations,
                "skipped_unsupported_auth_method_observations": matrix.skipped_unsupported_auth_method_observations,
                "skipped_unknown_routing_context_observations": matrix.skipped_unknown_routing_context_observations,
            });
            suggestions.push(NewRuleSuggestion::new(
                BASELINE_ALLOW_SUGGESTION_TYPE,
                proposed_rule,
                rationale,
                evidence,
                created_at,
                None,
            )?);
        }

        Ok(suggestions)
    }

    /// Shadow candidates from the open signals.
    pub(crate) fn anomaly_suggestions(
        &self,
        signals: Vec<Signal>,
        created_at: &str,
        run: &mut AnomalySuggestionRun,
    ) -> Result<Vec<NewRuleSuggestion>, RuleSuggestionError> {
        run.open_signal_count = signals.len();
        let mut suggestions = Vec::new();

        for signal in signals {
            let Some(target) = suggestion_target_from_signal(&signal) else {
                run.skipped_unusable_target = run.skipped_unusable_target.saturating_add(1);
                continue;
            };
            let dispatch =
                match self.safety(&target.method, &target.path_pattern, &signal.created_at) {
                    DirectRuleSuggestionSafety::Safe(dispatch) => dispatch,
                    DirectRuleSuggestionSafety::HostRouted => {
                        run.skipped_host_routed = run.skipped_host_routed.saturating_add(1);
                        continue;
                    }
                    DirectRuleSuggestionSafety::PathRouted => {
                        run.skipped_path_routed = run.skipped_path_routed.saturating_add(1);
                        continue;
                    }
                    DirectRuleSuggestionSafety::AmbiguousRouting => {
                        run.skipped_ambiguous_routing =
                            run.skipped_ambiguous_routing.saturating_add(1);
                        continue;
                    }
                    DirectRuleSuggestionSafety::UnknownRoutingContext => {
                        run.skipped_unknown_routing_context =
                            run.skipped_unknown_routing_context.saturating_add(1);
                        continue;
                    }
                };
            // Judged as traffic dispatched the way the suggestion would be
            // bound. Before the cutover a route binding was judged as
            // contextless traffic, a dispatch it never had.
            let (route_id, upstream_origin) = coverage_dispatch_for_binding(&dispatch);
            match policy_coverage(
                &self.compiled,
                &target.method,
                &target.path_pattern,
                &target.principal,
                &[RuleAction::Deny, RuleAction::Shadow],
                CoverageDispatch {
                    route_id: route_id.as_deref(),
                    upstream_origin: upstream_origin.as_deref(),
                    ..CoverageDispatch::default()
                },
            ) {
                PolicyCoverage::Covered => {
                    run.skipped_policy_covered = run.skipped_policy_covered.saturating_add(1);
                    continue;
                }
                PolicyCoverage::NotCovered => {}
                PolicyCoverage::Unevaluated => {
                    run.coverage_unevaluated = run.coverage_unevaluated.saturating_add(1);
                }
            }

            let proposed_rule = rule_suggestion_for_endpoint(
                &target.method,
                &target.path_pattern,
                target.principal,
                RuleAction::Shadow,
                dispatch,
            );
            let suggestion_type = signal_shadow_suggestion_type(&signal.signal_type);
            let rationale = anomaly_rationale(&signal, &target.method, &target.path_pattern);
            let evidence = json!({
                "source": "discovery_signal",
                "source_signal_id": signal.id,
                "source_signal_type": signal.signal_type,
                "source_signal_target": signal.target,
                "source_signal_explanation": signal.explanation,
                "source_signal_evidence": signal.evidence,
                "mapped_action": "shadow",
                "mapping_reason": "Discovery signals are deterministic advisory signals with false-positive risk; Shadow records would-deny observations without proposing an immediate hard block.",
            });
            suggestions.push(NewRuleSuggestion::new(
                suggestion_type,
                proposed_rule,
                rationale,
                evidence,
                created_at,
                Some(signal.id),
            )?);
        }

        Ok(suggestions)
    }

    fn safety(
        &self,
        method: &str,
        endpoint_template: &str,
        evidence_created_at: &str,
    ) -> DirectRuleSuggestionSafety {
        direct_rule_safety_for_target(
            self.observed_endpoints,
            self.configured_proxy_routes,
            method,
            endpoint_template,
            evidence_created_at,
        )
    }
}

/// Whether a direct rule for `method endpoint_template` can be bound to one
/// trusted routing context, judged against a snapshot of the observed
/// endpoints and the configured proxy routes. Pure, so both engines and
/// the acceptance re-validation share it.
pub(crate) fn direct_rule_safety_for_target(
    observed_endpoints: &[ObservedEndpoint],
    configured_proxy_routes: &[ConfiguredProxyRoute],
    method: &str,
    endpoint_template: &str,
    evidence_created_at: &str,
) -> DirectRuleSuggestionSafety {
    let mcp_tool_target = tool_name_from_mcp_endpoint(method, endpoint_template).is_some();
    let mut matched = false;
    let mut unknown_routing_context = false;
    let mut host_routed = false;
    let mut path_routed = false;
    let mut observed_dispatch_identities = BTreeSet::new();
    for endpoint in observed_endpoints.iter().filter(|endpoint| {
        endpoint.method == method && endpoint.endpoint_template == endpoint_template
    }) {
        matched = true;
        host_routed |= endpoint.route_host.is_some();
        path_routed |= endpoint.route_path_prefix.is_some();
        unknown_routing_context |=
            endpoint
                .routing_context_known_since
                .as_deref()
                .is_none_or(|known_since| {
                    timestamp_before_or_unparseable(evidence_created_at, known_since)
                });
        observed_dispatch_identities.insert((
            endpoint.route_path_prefix.clone(),
            endpoint.upstream_origin.clone(),
        ));
    }

    if !matched {
        return DirectRuleSuggestionSafety::UnknownRoutingContext;
    }
    if unknown_routing_context {
        return DirectRuleSuggestionSafety::UnknownRoutingContext;
    }
    if mcp_tool_target {
        if host_routed {
            return DirectRuleSuggestionSafety::HostRouted;
        }
        if path_routed {
            return DirectRuleSuggestionSafety::PathRouted;
        }
        let contextless = observed_dispatch_identities.len() == 1
            && observed_dispatch_identities.contains(&(None, None));
        return if contextless {
            DirectRuleSuggestionSafety::Safe(RuleDispatchMatcher::contextless())
        } else {
            DirectRuleSuggestionSafety::AmbiguousRouting
        };
    }

    let mut configured_dispatch_identities = BTreeSet::new();
    for route in configured_proxy_routes.iter().filter(|route| {
        route_path_prefix_overlaps_pattern(route.route_path_prefix.as_deref(), endpoint_template)
    }) {
        host_routed |= route.route_host.is_some();
        path_routed |= route.route_path_prefix.is_some();
        configured_dispatch_identities.insert((
            route.route_path_prefix.clone(),
            Some(route.upstream_origin.clone()),
        ));
    }

    if host_routed {
        return DirectRuleSuggestionSafety::HostRouted;
    }
    if path_routed {
        return DirectRuleSuggestionSafety::PathRouted;
    }

    let observed_identity = observed_dispatch_identities.iter().next();
    let configured_identity = configured_dispatch_identities.iter().next();
    let safe_dispatch = if observed_dispatch_identities.len() == 1 {
        match configured_dispatch_identities.len() {
            0 => observed_identity.and_then(|(path_prefix, upstream_origin)| {
                (path_prefix.is_none() && upstream_origin.is_none())
                    .then_some(RuleDispatchMatcher::contextless())
            }),
            1 if observed_identity == configured_identity => {
                observed_identity.and_then(|(_, upstream_origin)| {
                    upstream_origin.clone().map(|origin| {
                        origin.strip_prefix("pool:").map_or_else(
                            || RuleDispatchMatcher::legacy(origin.clone()),
                            |route_id| RuleDispatchMatcher::route(route_id.to_owned()),
                        )
                    })
                })
            }
            _ => None,
        }
    } else {
        None
    };

    safe_dispatch.map_or(
        DirectRuleSuggestionSafety::AmbiguousRouting,
        DirectRuleSuggestionSafety::Safe,
    )
}

/// The suggestion engine the admin handlers hold (issue #241, PR 12):
/// standalone mode's SQLite engine behind the blocking pool, or cluster
/// mode's PostgreSQL engine awaited directly. Every method is `async` and
/// never blocks a request executor; the handlers are written once.
#[derive(Clone)]
pub enum SuggestionEngineHandle {
    Standalone(Arc<RuleSuggestionEngine>),
    #[cfg(feature = "postgres")]
    Cluster(Arc<ClusterRuleSuggestionEngine>),
}

impl SuggestionEngineHandle {
    /// The cluster engine, when this is cluster mode.
    #[cfg(feature = "postgres")]
    pub fn cluster(&self) -> Option<&Arc<ClusterRuleSuggestionEngine>> {
        match self {
            Self::Standalone(_) => None,
            Self::Cluster(engine) => Some(engine),
        }
    }

    /// Plan a generation run bound to `context`; writes nothing. The
    /// caller takes the suggestion lifecycle lock only for
    /// [`Self::persist_generation`], so the scans never hold it.
    pub(crate) async fn plan_generation(
        &self,
        policy: Policy,
        context: SuggestionGenerationContext,
    ) -> Result<PlannedSuggestionRun, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.plan(&policy, &context)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => engine.plan(&policy, &context).await,
        }
    }

    /// Persist a planned run: insert and rebind (issue #243, item 19).
    pub(crate) async fn persist_generation(
        &self,
        planned: PlannedSuggestionRun,
    ) -> Result<RuleSuggestionRun, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.persist(planned)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => engine.persist(planned).await,
        }
    }

    pub async fn list_suggestion_page(
        &self,
        filters: RuleSuggestionListFilters,
    ) -> Result<RuleSuggestionListPage, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.list_suggestion_page(&filters)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => engine.list_suggestion_page(&filters).await,
        }
    }

    pub async fn get_suggestion(
        &self,
        suggestion_id: String,
    ) -> Result<Option<RuleSuggestion>, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.get_suggestion(&suggestion_id)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => engine.get_suggestion(&suggestion_id).await,
        }
    }

    pub async fn transition_suggestion(
        &self,
        suggestion_id: String,
        state: RuleSuggestionLifecycleState,
        transitioned_by: Option<String>,
        expected: TransitionPrecondition<RuleSuggestionLifecycleState>,
    ) -> Result<TransitionOutcome<RuleSuggestion>, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || {
                    engine.transition_suggestion(
                        &suggestion_id,
                        state,
                        transitioned_by.as_deref(),
                        expected,
                    )
                })
                .await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => {
                engine
                    .transition_suggestion(
                        &suggestion_id,
                        state,
                        transitioned_by.as_deref(),
                        expected,
                    )
                    .await
            }
        }
    }

    pub async fn direct_rule_suggestion_safety(
        &self,
        suggestion: RuleSuggestion,
    ) -> Result<DirectRuleSuggestionSafety, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.direct_rule_suggestion_safety(&suggestion)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(engine) => engine.direct_rule_suggestion_safety(&suggestion).await,
        }
    }

    /// See [`RuleSuggestionEngine::record_acceptance_intent`]. Cluster mode
    /// commits an acceptance in one transaction and keeps no intents, so
    /// asking it to record one is refused.
    pub async fn record_acceptance_intent(
        &self,
        intent: SuggestionAcceptanceIntent,
    ) -> Result<(), RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.record_acceptance_intent(&intent)).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(_) => Err(cluster_keeps_no_acceptance_intents()),
        }
    }

    /// See [`RuleSuggestionEngine::acceptance_intents`]. Always empty in
    /// cluster mode.
    pub async fn acceptance_intents(
        &self,
    ) -> Result<Vec<SuggestionAcceptanceIntent>, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.acceptance_intents()).await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(_) => Ok(Vec::new()),
        }
    }

    /// See [`RuleSuggestionEngine::discard_acceptance_intent`].
    pub async fn discard_acceptance_intent(
        &self,
        suggestion_id: String,
        candidate_etag: String,
    ) -> Result<bool, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.discard_acceptance_intent(&suggestion_id, &candidate_etag))
                    .await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(_) => Err(cluster_keeps_no_acceptance_intents()),
        }
    }

    /// See [`RuleSuggestionEngine::complete_acceptance_intent`].
    pub async fn complete_acceptance_intent(
        &self,
        suggestion_id: String,
        candidate_etag: String,
    ) -> Result<AcceptanceIntentCompletion, RuleSuggestionError> {
        match self {
            Self::Standalone(engine) => {
                let engine = Arc::clone(engine);
                blocking(move || engine.complete_acceptance_intent(&suggestion_id, &candidate_etag))
                    .await
            }
            #[cfg(feature = "postgres")]
            Self::Cluster(_) => Err(cluster_keeps_no_acceptance_intents()),
        }
    }
}

#[cfg(feature = "postgres")]
fn cluster_keeps_no_acceptance_intents() -> RuleSuggestionError {
    tracing::error!(
        "a cluster-mode suggestion engine was asked for a standalone acceptance intent; refusing"
    );
    RuleSuggestionError::Repository(RepositoryError::new(
        RepositoryErrorKind::Internal,
        "rule_suggestion_acceptance_intent",
    ))
}

/// Run one synchronous SQLite engine call on the blocking pool. A task that
/// panics or is cancelled is an `Internal` repository failure.
async fn blocking<T, F>(task: F) -> Result<T, RuleSuggestionError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RuleSuggestionError> + Send + 'static,
{
    match tokio::task::spawn_blocking(task).await {
        Ok(result) => result,
        Err(join_error) => {
            tracing::error!(error = %join_error, "rule suggestion blocking task failed");
            Err(RuleSuggestionError::Repository(RepositoryError::new(
                RepositoryErrorKind::Internal,
                "rule_suggestion_blocking_task",
            )))
        }
    }
}

fn timestamp_before_or_unparseable(candidate: &str, threshold: &str) -> bool {
    match (
        OffsetDateTime::parse(candidate, &Rfc3339),
        OffsetDateTime::parse(threshold, &Rfc3339),
    ) {
        (Ok(candidate), Ok(threshold)) => candidate < threshold,
        _ => true,
    }
}

fn route_path_prefix_overlaps_pattern(path_prefix: Option<&str>, pattern: &str) -> bool {
    let Some(path_prefix) = path_prefix else {
        return true;
    };
    let prefix = path_prefix.trim_end_matches('/');
    let prefix_segments = split_path_segments(prefix);
    let pattern_segments = split_path_segments(pattern);

    for (index, prefix_segment) in prefix_segments.iter().enumerate() {
        let Some(pattern_segment) = pattern_segments.get(index) else {
            return false;
        };
        if *pattern_segment == "**" {
            return true;
        }
        if *pattern_segment == "*" || is_capture_segment(pattern_segment) {
            continue;
        }
        if pattern_segment != prefix_segment {
            return false;
        }
    }

    true
}

fn split_path_segments(path: &str) -> Vec<&str> {
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    let path = path.strip_prefix('/').unwrap_or(path);
    if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    }
}

fn is_capture_segment(segment: &str) -> bool {
    segment.len() > 2 && segment.starts_with('{') && segment.ends_with('}')
}

#[derive(Debug)]
pub enum RuleSuggestionError {
    Discovery(DiscoveryQueryError),
    Audit(crate::audit::query::AuditQueryError),
    Sqlite {
        path: PathBuf,
        source: rusqlite::Error,
    },
    Json {
        context: &'static str,
        source: serde_json::Error,
    },
    InvalidState {
        state: String,
    },
    InvalidCursor {
        parameter: &'static str,
    },
    UnsafeBaselineSuggestion {
        id: String,
    },
    /// A classified failure of the backend-neutral repository layer: the
    /// PostgreSQL lifecycle store's driver and pool failures.
    Repository(RepositoryError),
}

impl fmt::Display for RuleSuggestionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(err) => write!(formatter, "{err}"),
            Self::Audit(err) => write!(formatter, "{err}"),
            Self::Repository(source) => {
                write!(formatter, "rule suggestion repository query failed: {source}")
            }
            Self::Sqlite { path, source } => write!(
                formatter,
                "failed to persist rule suggestions at {}: {source}",
                path.display()
            ),
            Self::Json { context, source } => {
                write!(
                    formatter,
                    "failed to encode or decode rule suggestion {context}: {source}"
                )
            }
            Self::InvalidState { state } => {
                write!(
                    formatter,
                    "invalid rule suggestion state in database: {state}"
                )
            }
            Self::InvalidCursor { parameter } => {
                write!(formatter, "invalid rule suggestion cursor: {parameter}")
            }
            Self::UnsafeBaselineSuggestion { id } => write!(
                formatter,
                "baseline rule suggestion {id} is missing issuer or authentication-method constraints"
            ),
        }
    }
}

impl Error for RuleSuggestionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Discovery(err) => Some(err),
            Self::Audit(err) => Some(err),
            Self::Sqlite { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::InvalidState { .. } => None,
            Self::InvalidCursor { .. } => None,
            Self::UnsafeBaselineSuggestion { .. } => None,
            Self::Repository(source) => Some(source),
        }
    }
}

impl From<DiscoveryQueryError> for RuleSuggestionError {
    fn from(err: DiscoveryQueryError) -> Self {
        Self::Discovery(err)
    }
}

impl From<RepositoryError> for RuleSuggestionError {
    fn from(source: RepositoryError) -> Self {
        Self::Repository(source)
    }
}

impl From<crate::audit::query::AuditQueryError> for RuleSuggestionError {
    fn from(err: crate::audit::query::AuditQueryError) -> Self {
        Self::Audit(err)
    }
}

/// A suggestion the planner produced and a store has yet to persist. Shared
/// with the PostgreSQL lifecycle store, which inserts it under the same
/// identity uniqueness the SQLite store does.
#[derive(Clone, Debug)]
pub(crate) struct NewRuleSuggestion {
    pub(crate) id: String,
    pub(crate) suggestion_type: String,
    pub(crate) method: String,
    pub(crate) path_pattern: String,
    pub(crate) principal_key: String,
    pub(crate) proposed_rule: Rule,
    pub(crate) rationale: String,
    pub(crate) evidence: Value,
    pub(crate) state: RuleSuggestionLifecycleState,
    pub(crate) created_at: String,
    pub(crate) source_signal_id: Option<String>,
    /// What the run bound this suggestion to; `None` until
    /// [`PlannedSuggestionRun::bound`] binds it, or when its evidence has
    /// no canonical form.
    pub(crate) generation: Option<SuggestionGenerationBinding>,
}

impl NewRuleSuggestion {
    fn new(
        suggestion_type: impl Into<String>,
        proposed_rule: Rule,
        rationale: impl Into<String>,
        evidence: Value,
        created_at: impl Into<String>,
        source_signal_id: Option<String>,
    ) -> Result<Self, RuleSuggestionError> {
        let principal_key = principal_key(&proposed_rule.principal)?;
        let (method, path_pattern) = suggestion_identity_from_rule(&proposed_rule);

        Ok(Self {
            id: uuid::Uuid::new_v4().to_string(),
            suggestion_type: suggestion_type.into(),
            method,
            path_pattern,
            principal_key,
            proposed_rule,
            rationale: rationale.into(),
            evidence,
            state: RuleSuggestionLifecycleState::Open,
            created_at: created_at.into(),
            source_signal_id,
            generation: None,
        })
    }

    /// The row as a freshly inserted suggestion reads back: revision 1,
    /// `updated_at` equal to `created_at`, no transition yet.
    pub(crate) fn as_suggestion(&self) -> RuleSuggestion {
        RuleSuggestion {
            id: self.id.clone(),
            suggestion_type: self.suggestion_type.clone(),
            method: self.method.clone(),
            path_pattern: self.path_pattern.clone(),
            principal_key: self.principal_key.clone(),
            proposed_rule: self.proposed_rule.clone(),
            rationale: self.rationale.clone(),
            evidence: self.evidence.clone(),
            state: self.state,
            created_at: self.created_at.clone(),
            updated_at: self.created_at.clone(),
            transitioned_at: None,
            transitioned_by: None,
            source_signal_id: self.source_signal_id.clone(),
            revision: 1,
            generation: self.generation.clone(),
        }
    }

    /// The identity a store keeps one row per.
    pub(crate) fn identity(&self) -> (&str, &str, &str, &str) {
        (
            &self.suggestion_type,
            &self.method,
            &self.path_pattern,
            &self.principal_key,
        )
    }
}

/// A planned generation run: its counts so far, and the suggestions to
/// persist, each bound to the run's inputs, one per identity in identity
/// order (the order both stores write in).
pub(crate) struct PlannedSuggestionRun {
    pub(crate) run: RuleSuggestionRun,
    pub(crate) suggestions: Vec<NewRuleSuggestion>,
}

impl PlannedSuggestionRun {
    /// Bind every planned suggestion to `context` and the run's start, keep
    /// the first suggestion of each identity (what a store would keep), and
    /// sort by identity.
    pub(crate) fn bound(
        run: RuleSuggestionRun,
        suggestions: Vec<NewRuleSuggestion>,
        context: &SuggestionGenerationContext,
        evidence_cutoff: &str,
    ) -> Self {
        let mut seen = BTreeSet::new();
        let mut kept = Vec::with_capacity(suggestions.len());
        for mut suggestion in suggestions {
            let identity = suggestion.identity();
            let key = (
                identity.0.to_owned(),
                identity.1.to_owned(),
                identity.2.to_owned(),
                identity.3.to_owned(),
            );
            if !seen.insert(key) {
                continue;
            }
            suggestion.generation = context.binding_for(evidence_cutoff, &suggestion.evidence);
            kept.push(suggestion);
        }
        kept.sort_by(|left, right| left.identity().cmp(&right.identity()));
        Self {
            run,
            suggestions: kept,
        }
    }
}

/// What persisting a planned run wrote: the suggestions inserted, as they
/// read back, and how many open rows were rebound.
pub(crate) struct PersistedSuggestions {
    pub(crate) inserted: Vec<RuleSuggestion>,
    pub(crate) rebound: usize,
}

struct RuleSuggestionStore {
    path: PathBuf,
    connection: Mutex<Connection>,
}

impl RuleSuggestionStore {
    fn open(path: impl AsRef<Path>) -> Result<Self, RuleSuggestionError> {
        let path = path.as_ref().to_path_buf();
        let connection = Connection::open(&path).map_err(|source| RuleSuggestionError::Sqlite {
            path: path.clone(),
            source,
        })?;
        configure_connection(&connection).map_err(|source| RuleSuggestionError::Sqlite {
            path: path.clone(),
            source,
        })?;

        Ok(Self {
            path,
            connection: Mutex::new(connection),
        })
    }

    /// Insert each planned suggestion or rebind its open row, in one
    /// transaction (see [`UPSERT_RULE_SUGGESTION_SQL`]).
    fn persist_suggestions(
        &self,
        suggestions: &[NewRuleSuggestion],
    ) -> Result<PersistedSuggestions, RuleSuggestionError> {
        let mut connection = self.connection_guard();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| self.sqlite_error(source))?;
        let mut persisted = PersistedSuggestions {
            inserted: Vec::new(),
            rebound: 0,
        };
        {
            let mut statement = transaction
                .prepare_cached(UPSERT_RULE_SUGGESTION_SQL)
                .map_err(|source| self.sqlite_error(source))?;
            let mut open_binding = transaction
                .prepare_cached(OPEN_ROW_BINDING_SQL)
                .map_err(|source| self.sqlite_error(source))?;
            for suggestion in suggestions {
                // An open row whose stored binding does not decode is
                // repaired by this run's rebind.
                let malformed_binding = open_binding
                    .query_row(
                        params![
                            suggestion.suggestion_type.as_str(),
                            suggestion.method.as_str(),
                            suggestion.path_pattern.as_str(),
                            suggestion.principal_key.as_str(),
                        ],
                        |row| Ok(stored_binding_at(row, 0)),
                    )
                    .optional()
                    .map_err(|source| self.sqlite_error(source))?
                    .is_some_and(|stored| stored.decode().is_none());
                let proposed_rule_json =
                    serde_json::to_string(&suggestion.proposed_rule).map_err(|source| {
                        RuleSuggestionError::Json {
                            context: "proposed rule",
                            source,
                        }
                    })?;
                let evidence_json =
                    serde_json::to_string(&suggestion.evidence).map_err(|source| {
                        RuleSuggestionError::Json {
                            context: "evidence",
                            source,
                        }
                    })?;
                let binding = StoredGenerationBinding::of(suggestion.generation.as_ref());
                let written = statement
                    .query_row(
                        params![
                            suggestion.id.as_str(),
                            suggestion.suggestion_type.as_str(),
                            suggestion.method.as_str(),
                            suggestion.path_pattern.as_str(),
                            suggestion.principal_key.as_str(),
                            proposed_rule_json.as_str(),
                            suggestion.rationale.as_str(),
                            evidence_json.as_str(),
                            suggestion.state.as_str(),
                            suggestion.created_at.as_str(),
                            suggestion.source_signal_id.as_deref(),
                            binding.generator_version,
                            binding.evidence_schema_version,
                            binding.evidence_cutoff,
                            binding.evidence_digest,
                            binding.policy_etag,
                            binding.policy_semantic_digest,
                            binding.resource_snapshot_digest,
                            binding.resource_snapshot_complete,
                            binding.resource_components,
                            malformed_binding,
                        ],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(|source| self.sqlite_error(source))?;
                match written {
                    Some(id) if id == suggestion.id => {
                        persisted.inserted.push(suggestion.as_suggestion());
                    }
                    Some(_) => persisted.rebound += 1,
                    None => {}
                }
            }
        }
        transaction
            .commit()
            .map_err(|source| self.sqlite_error(source))?;
        Ok(persisted)
    }

    fn list_suggestions(&self) -> Result<Vec<RuleSuggestion>, RuleSuggestionError> {
        Ok(self
            .list_suggestion_page(&RuleSuggestionListFilters {
                state: None,
                suggestion_type: None,
                limit: usize::MAX,
                cursor: None,
            })?
            .suggestions)
    }

    fn list_suggestion_page(
        &self,
        filters: &RuleSuggestionListFilters,
    ) -> Result<RuleSuggestionListPage, RuleSuggestionError> {
        let cursor = filters
            .cursor
            .as_deref()
            .map(|value| decode_cursor::<RuleSuggestionCursor>("cursor", value))
            .transpose()?;
        let (sql, params) = build_rule_suggestion_list_query(filters, cursor.as_ref());
        let connection = self.connection_guard();
        let mut statement =
            connection
                .prepare(&sql)
                .map_err(|source| RuleSuggestionError::Sqlite {
                    path: self.path.clone(),
                    source,
                })?;
        let rows = statement
            .query_map(params_from_iter(params.iter()), RawRuleSuggestion::from_row)
            .map_err(|source| RuleSuggestionError::Sqlite {
                path: self.path.clone(),
                source,
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| RuleSuggestionError::Sqlite {
                path: self.path.clone(),
                source,
            })?;

        let mut rows = rows;
        let has_more = rows.len() > filters.limit;
        if has_more {
            rows.truncate(filters.limit);
        }

        let next_cursor = if has_more {
            rows.last()
                .map(|row| {
                    encode_cursor(&RuleSuggestionCursor {
                        created_at: row.created_at.clone(),
                        id: row.id.clone(),
                    })
                })
                .transpose()?
        } else {
            None
        };

        let suggestions = rows
            .into_iter()
            .map(RawRuleSuggestion::into_suggestion)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(RuleSuggestionListPage {
            suggestions,
            next_cursor,
        })
    }

    fn get_suggestion(
        &self,
        suggestion_id: &str,
    ) -> Result<Option<RuleSuggestion>, RuleSuggestionError> {
        let connection = self.connection_guard();
        load_suggestion_by_id(&connection, &self.path, suggestion_id)
    }

    /// The conditional transition (issue #241, PR 12): one statement whose
    /// predicate is the id, the expected state, and (when given) the
    /// expected revision. Zero rows is a refusal carrying the row as it is
    /// now, or `NotFound` when there is no such row.
    fn transition_suggestion(
        &self,
        suggestion_id: &str,
        state: RuleSuggestionLifecycleState,
        transitioned_by: Option<&str>,
        expected: TransitionPrecondition<RuleSuggestionLifecycleState>,
    ) -> Result<TransitionOutcome<RuleSuggestion>, RuleSuggestionError> {
        let transitioned_at = utc_timestamp_rfc3339();
        let connection = self.connection_guard();
        if state == RuleSuggestionLifecycleState::Accepted {
            let Some(suggestion) = load_suggestion_by_id(&connection, &self.path, suggestion_id)?
            else {
                return Ok(TransitionOutcome::NotFound);
            };
            if !suggestion.is_identity_bound_for_acceptance() {
                return Err(RuleSuggestionError::UnsafeBaselineSuggestion { id: suggestion.id });
            }
        }
        let (from_state, also_from_state) = expected.bound_states();
        let updated = connection
            .execute(
                r#"
                UPDATE discovery_rule_suggestions
                SET state = ?2,
                    updated_at = ?3,
                    transitioned_at = ?3,
                    transitioned_by = ?4,
                    revision = revision + 1
                WHERE id = ?1
                  AND (state = ?5 OR state = ?7)
                  AND (?6 IS NULL OR revision = ?6)
                "#,
                params![
                    suggestion_id,
                    state.as_str(),
                    transitioned_at,
                    transitioned_by,
                    from_state.as_str(),
                    expected.revision,
                    also_from_state.as_str(),
                ],
            )
            .map_err(|source| RuleSuggestionError::Sqlite {
                path: self.path.clone(),
                source,
            })?;

        let current = load_suggestion_by_id(&connection, &self.path, suggestion_id)?;
        Ok(match (updated, current) {
            (0, None) => TransitionOutcome::NotFound,
            (0, Some(current)) => TransitionOutcome::Refused(TransitionRefused { current }),
            (_, Some(transitioned)) => TransitionOutcome::Applied(transitioned),
            (_, None) => TransitionOutcome::NotFound,
        })
    }

    fn sqlite_error(&self, source: rusqlite::Error) -> RuleSuggestionError {
        RuleSuggestionError::Sqlite {
            path: self.path.clone(),
            source,
        }
    }

    fn record_acceptance_intent(
        &self,
        intent: &SuggestionAcceptanceIntent,
    ) -> Result<(), RuleSuggestionError> {
        let connection = self.connection_guard();
        // A plain INSERT: the primary key refuses a second pending intent
        // for one suggestion instead of replacing the first.
        connection
            .execute(
                r#"
                INSERT INTO discovery_suggestion_acceptance_intents (
                    suggestion_id, suggestion_revision, candidate_etag, base_etag,
                    history_floor, actor, origin, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
                params![
                    intent.suggestion_id,
                    intent.suggestion_revision,
                    intent.candidate_etag,
                    intent.base_etag,
                    intent.history_floor,
                    intent.actor,
                    intent.origin.as_str(),
                    intent.created_at,
                ],
            )
            .map_err(|source| self.sqlite_error(source))?;
        Ok(())
    }

    fn acceptance_intents(&self) -> Result<Vec<SuggestionAcceptanceIntent>, RuleSuggestionError> {
        let connection = self.connection_guard();
        let mut statement = connection
            .prepare(
                r#"
                SELECT suggestion_id, suggestion_revision, candidate_etag, base_etag,
                       history_floor, actor, origin, created_at
                FROM discovery_suggestion_acceptance_intents
                ORDER BY created_at, suggestion_id
                LIMIT ?1
                "#,
            )
            .map_err(|source| self.sqlite_error(source))?;
        let rows = statement
            .query_map(params![MAX_ACCEPTANCE_INTENTS_PER_PASS], |row| {
                Ok((
                    SuggestionAcceptanceIntent {
                        suggestion_id: row.get(0)?,
                        suggestion_revision: row.get(1)?,
                        candidate_etag: row.get(2)?,
                        base_etag: row.get(3)?,
                        history_floor: row.get(4)?,
                        actor: row.get(5)?,
                        origin: SuggestionAcceptanceOrigin::Accept,
                        created_at: row.get(7)?,
                    },
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|source| self.sqlite_error(source))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| self.sqlite_error(source))?;
        rows.into_iter()
            .map(|(mut intent, origin)| {
                // The CHECK constraint admits only the two origins; a row
                // that names another was not written by this store.
                intent.origin = SuggestionAcceptanceOrigin::parse(&origin)
                    .ok_or(RuleSuggestionError::InvalidState { state: origin })?;
                Ok(intent)
            })
            .collect()
    }

    fn discard_acceptance_intent(
        &self,
        suggestion_id: &str,
        candidate_etag: &str,
    ) -> Result<bool, RuleSuggestionError> {
        let connection = self.connection_guard();
        let deleted = connection
            .execute(
                "DELETE FROM discovery_suggestion_acceptance_intents
                 WHERE suggestion_id = ?1 AND candidate_etag = ?2",
                params![suggestion_id, candidate_etag],
            )
            .map_err(|source| self.sqlite_error(source))?;
        Ok(deleted == 1)
    }

    /// One IMMEDIATE transaction: read the intent, move its suggestion from
    /// `open` at the intent's revision to `accepted` as the intent's actor,
    /// and delete the intent. The transition and the deletion commit
    /// together, so a crash leaves either both or neither, and a pending
    /// intent always means the suggestion has not moved yet.
    fn complete_acceptance_intent(
        &self,
        suggestion_id: &str,
        candidate_etag: &str,
    ) -> Result<AcceptanceIntentCompletion, RuleSuggestionError> {
        let mut connection = self.connection_guard();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| self.sqlite_error(source))?;
        let intent = transaction
            .query_row(
                "SELECT suggestion_revision, actor FROM discovery_suggestion_acceptance_intents
                 WHERE suggestion_id = ?1 AND candidate_etag = ?2",
                params![suggestion_id, candidate_etag],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(|source| self.sqlite_error(source))?;
        let Some((revision, actor)) = intent else {
            return Ok(AcceptanceIntentCompletion::Missing);
        };

        let completion = match load_suggestion_by_id(&transaction, &self.path, suggestion_id)? {
            None => AcceptanceIntentCompletion::Refused(None),
            // The acceptance validated this row before it wrote anything, so
            // a row that moved or lost its identity binding since is not one
            // this intent may accept.
            Some(current)
                if current.state != RuleSuggestionLifecycleState::Open
                    || current.revision != revision
                    || !current.is_identity_bound_for_acceptance() =>
            {
                AcceptanceIntentCompletion::Refused(Some(current))
            }
            Some(_) => {
                let transitioned_at = utc_timestamp_rfc3339();
                let changed = transaction
                    .execute(
                        r#"
                        UPDATE discovery_rule_suggestions
                        SET state = ?2,
                            updated_at = ?3,
                            transitioned_at = ?3,
                            transitioned_by = ?4,
                            revision = revision + 1
                        WHERE id = ?1 AND state = ?5 AND revision = ?6
                        "#,
                        params![
                            suggestion_id,
                            RuleSuggestionLifecycleState::Accepted.as_str(),
                            transitioned_at,
                            actor,
                            RuleSuggestionLifecycleState::Open.as_str(),
                            revision,
                        ],
                    )
                    .map_err(|source| self.sqlite_error(source))?;
                let current = load_suggestion_by_id(&transaction, &self.path, suggestion_id)?;
                match current {
                    Some(accepted) if changed == 1 => {
                        AcceptanceIntentCompletion::Accepted(accepted)
                    }
                    current => AcceptanceIntentCompletion::Refused(current),
                }
            }
        };
        transaction
            .execute(
                "DELETE FROM discovery_suggestion_acceptance_intents
                 WHERE suggestion_id = ?1 AND candidate_etag = ?2",
                params![suggestion_id, candidate_etag],
            )
            .map_err(|source| self.sqlite_error(source))?;
        transaction
            .commit()
            .map_err(|source| self.sqlite_error(source))?;
        Ok(completion)
    }

    fn connection_guard(&self) -> MutexGuard<'_, Connection> {
        match self.connection.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "discovery",
                    "lock" => "rule_suggestion_connection"
                )
                .increment(1);
                tracing::error!(
                    path = %self.path.display(),
                    "SQLite rule suggestion connection lock poisoned; recovering"
                );
                poisoned.into_inner()
            }
        }
    }
}

/// One `discovery_rule_suggestions` row as stored, shared with the
/// PostgreSQL lifecycle store so both backends decode it into a
/// `RuleSuggestion` identically. The column order is
/// [`RULE_SUGGESTION_COLUMNS`].
pub(crate) struct RawRuleSuggestion {
    pub(crate) id: String,
    pub(crate) suggestion_type: String,
    pub(crate) method: String,
    pub(crate) path_pattern: String,
    pub(crate) principal_key: String,
    pub(crate) proposed_rule_json: String,
    pub(crate) rationale: String,
    pub(crate) evidence_json: String,
    pub(crate) state: String,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    pub(crate) transitioned_at: Option<String>,
    pub(crate) transitioned_by: Option<String>,
    pub(crate) source_signal_id: Option<String>,
    pub(crate) revision: i64,
    pub(crate) generation: StoredGenerationBinding,
}

/// The suggestion columns every read selects, in the order
/// `RawRuleSuggestion` reads them; identical on both backends.
pub(crate) const RULE_SUGGESTION_COLUMNS: &str = "id, suggestion_type, method, path_pattern, \
     principal_key, proposed_rule_json, rationale, evidence_json, state, created_at, updated_at, \
     transitioned_at, transitioned_by, source_signal_id, revision, generator_version, \
     evidence_schema_version, evidence_cutoff, evidence_digest, binding_policy_etag, \
     binding_policy_semantic_digest, binding_resource_snapshot_digest, \
     binding_resource_snapshot_complete, binding_resource_components";

/// The nine binding columns of a SQLite row, starting at column `first`, in
/// the order [`RULE_SUGGESTION_COLUMNS`] lists them. A column that does not
/// read as its type is a malformed binding, which reads as none rather than
/// failing the row.
fn stored_binding_at(row: &rusqlite::Row<'_>, first: usize) -> StoredGenerationBinding {
    StoredGenerationBinding {
        generator_version: row.get(first).ok().flatten(),
        evidence_schema_version: row.get(first + 1).ok().flatten(),
        evidence_cutoff: row.get(first + 2).ok().flatten(),
        evidence_digest: row.get(first + 3).ok().flatten(),
        policy_etag: row.get(first + 4).ok().flatten(),
        policy_semantic_digest: row.get(first + 5).ok().flatten(),
        resource_snapshot_digest: row.get(first + 6).ok().flatten(),
        resource_snapshot_complete: row.get(first + 7).ok().flatten(),
        resource_components: row.get(first + 8).ok().flatten(),
    }
}

impl RawRuleSuggestion {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            suggestion_type: row.get(1)?,
            method: row.get(2)?,
            path_pattern: row.get(3)?,
            principal_key: row.get(4)?,
            proposed_rule_json: row.get(5)?,
            rationale: row.get(6)?,
            evidence_json: row.get(7)?,
            state: row.get(8)?,
            created_at: row.get(9)?,
            updated_at: row.get(10)?,
            transitioned_at: row.get(11)?,
            transitioned_by: row.get(12)?,
            source_signal_id: row.get(13)?,
            revision: row.get(14)?,
            generation: stored_binding_at(row, 15),
        })
    }

    pub(crate) fn into_suggestion(self) -> Result<RuleSuggestion, RuleSuggestionError> {
        let proposed_rule =
            serde_json::from_str::<Rule>(&self.proposed_rule_json).map_err(|source| {
                RuleSuggestionError::Json {
                    context: "proposed rule",
                    source,
                }
            })?;
        let evidence = serde_json::from_str::<Value>(&self.evidence_json).map_err(|source| {
            RuleSuggestionError::Json {
                context: "evidence",
                source,
            }
        })?;
        let state = RuleSuggestionLifecycleState::parse(&self.state).map_err(|_| {
            RuleSuggestionError::InvalidState {
                state: self.state.clone(),
            }
        })?;

        Ok(RuleSuggestion {
            id: self.id,
            suggestion_type: self.suggestion_type,
            method: self.method,
            path_pattern: self.path_pattern,
            principal_key: self.principal_key,
            proposed_rule,
            rationale: self.rationale,
            evidence,
            state,
            created_at: self.created_at,
            updated_at: self.updated_at,
            transitioned_at: self.transitioned_at,
            transitioned_by: self.transitioned_by,
            source_signal_id: self.source_signal_id,
            revision: self.revision,
            generation: self.generation.decode(),
        })
    }
}

struct SignalSuggestionTarget {
    method: String,
    path_pattern: String,
    principal: PrincipalMatcher,
}

/// The keyset cursor of a suggestion page, shared by both backends.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct RuleSuggestionCursor {
    pub(crate) created_at: String,
    pub(crate) id: String,
}

pub fn configure_connection(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE_RULE_SUGGESTION_SCHEMA_SQL)?;
    lifecycle::ensure_sqlite_column(
        connection,
        "discovery_rule_suggestions",
        "revision",
        "INTEGER NOT NULL DEFAULT 1",
    )?;
    for (column, column_type) in RULE_SUGGESTION_BINDING_COLUMNS {
        lifecycle::ensure_sqlite_column(
            connection,
            "discovery_rule_suggestions",
            column,
            column_type,
        )?;
    }

    let transitioned_at = utc_timestamp_rfc3339();
    connection.execute(
        r#"
        UPDATE discovery_rule_suggestions
        SET state = 'dismissed',
            updated_at = ?1,
            transitioned_at = ?1,
            transitioned_by = 'system:issuer-bound-migration'
        WHERE state = 'open'
          AND suggestion_type = 'baseline_allow'
          AND CASE
                WHEN json_valid(proposed_rule_json) = 0 THEN 1
                ELSE COALESCE(json_array_length(proposed_rule_json, '$.principal.auth_methods'), 0) = 0
                  OR (
                    COALESCE(json_array_length(proposed_rule_json, '$.principal.issuers'), 0) = 0
                    AND NOT (
                        COALESCE(json_array_length(proposed_rule_json, '$.principal.auth_methods'), 0) = 1
                        AND json_extract(proposed_rule_json, '$.principal.auth_methods[0]') = 'service_token'
                    )
                  )
              END
        "#,
        params![transitioned_at],
    )?;

    Ok(())
}

fn load_suggestion_by_id(
    connection: &Connection,
    path: &Path,
    suggestion_id: &str,
) -> Result<Option<RuleSuggestion>, RuleSuggestionError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {RULE_SUGGESTION_COLUMNS} FROM discovery_rule_suggestions WHERE id = ?1"
        ))
        .map_err(|source| RuleSuggestionError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;
    let mut rows = statement
        .query_map(params![suggestion_id], RawRuleSuggestion::from_row)
        .map_err(|source| RuleSuggestionError::Sqlite {
            path: path.to_path_buf(),
            source,
        })?;

    let Some(row) = rows.next() else {
        return Ok(None);
    };
    let raw = row.map_err(|source| RuleSuggestionError::Sqlite {
        path: path.to_path_buf(),
        source,
    })?;

    raw.into_suggestion().map(Some)
}

fn build_rule_suggestion_list_query(
    filters: &RuleSuggestionListFilters,
    cursor: Option<&RuleSuggestionCursor>,
) -> (String, Vec<SqlValue>) {
    let mut sql = format!("SELECT {RULE_SUGGESTION_COLUMNS} FROM discovery_rule_suggestions");
    let mut clauses = Vec::new();
    let mut params = Vec::new();

    if let Some(state) = filters.state {
        clauses.push("state = ?");
        params.push(SqlValue::Text(state.as_str().to_owned()));
    }
    if let Some(suggestion_type) = &filters.suggestion_type {
        clauses.push("suggestion_type = ?");
        params.push(SqlValue::Text(suggestion_type.clone()));
    }
    if let Some(cursor) = cursor {
        clauses.push(
            "(julianday(created_at) < julianday(?) OR (julianday(created_at) = julianday(?) AND id > ?))",
        );
        params.push(SqlValue::Text(cursor.created_at.clone()));
        params.push(SqlValue::Text(cursor.created_at.clone()));
        params.push(SqlValue::Text(cursor.id.clone()));
    }

    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }

    sql.push_str(" ORDER BY julianday(created_at) DESC, id ASC LIMIT ?");
    params.push(SqlValue::Integer(query_limit(filters.limit)));

    (sql, params)
}

/// Whether the policy already decides a candidate the way the suggestion
/// would, as the shared evaluator judges it (#422 PR 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyCoverage {
    Covered,
    NotCovered,
    /// The evaluator could not judge the candidate's representative request.
    /// The candidate is still proposed, as an uncovered one is, and counted
    /// in the run's `coverage_unevaluated`; nothing here claims it is not
    /// already covered.
    Unevaluated,
}

/// The routing facts a candidate's evidence recorded, in the shape
/// [`recorded_dispatch`] reads.
#[derive(Clone, Copy, Debug, Default)]
struct CoverageDispatch<'a> {
    route_id: Option<&'a str>,
    route_host: Option<&'a str>,
    route_path_prefix: Option<&'a str>,
    upstream_origin: Option<&'a str>,
}

/// Whether `policy` already decides `method path_pattern` for `principal`
/// with one of `covering_actions`.
///
/// An HTTP candidate is a representative request -- the template with each
/// capture filled in, the recorded dispatch, the matcher's representative
/// principal -- put to the shared evaluator:
///
/// - Off a host-routed dispatch, the first direct rule whose predicates match
///   it covers when its action is a covering one
///   ([`CompiledPolicy::match_direct_rules`]: no route or default decides).
/// - On a host-routed dispatch, which only baseline allow candidates carry,
///   it is covered when [`CompiledPolicy::evaluate`] authorizes it through a
///   host-bound route: the route's permission granted to a role the caller
///   activates, and no direct deny matching first, as live evaluation decides
///   it.
///
/// A tool-name candidate off a host-routed dispatch is judged by the tool
/// rules alone, as before: the first tool-name rule whose predicates accept
/// the representative principal covers when its action is a covering one
/// ([`CompiledPolicy::match_tool_rules`]). That is not the tool lane's
/// admission, which judges the entry, its enablement and its identity
/// constraints before any tool rule; coverage asks only whether a rule
/// already decides the call.
fn policy_coverage(
    compiled: &CompiledPolicy,
    method: &str,
    path_pattern: &str,
    principal: &PrincipalMatcher,
    covering_actions: &[RuleAction],
    dispatch: CoverageDispatch<'_>,
) -> PolicyCoverage {
    let host_routed = dispatch.route_host.is_some();
    // Only a route authorizes a host-routed request, so only an allow or a
    // shadow suggestion can already be covered there.
    if host_routed
        && !covering_actions
            .iter()
            .any(|action| matches!(action, RuleAction::Allow | RuleAction::Shadow))
    {
        return PolicyCoverage::NotCovered;
    }
    let principal = representative_principal_for_matcher(principal)
        .map_or(PrincipalFact::Anonymous, |principal| {
            PrincipalFact::Authenticated(PrincipalIdentity::from_principal(&principal))
        });
    if !host_routed {
        if let Some(tool_name) = tool_name_from_mcp_endpoint(method, path_pattern) {
            return covered_by_matched_rule(
                compiled,
                compiled.match_tool_rules(tool_name, &principal),
                covering_actions,
            );
        }
    }

    let Ok(method) = http::Method::from_bytes(method.as_bytes()) else {
        return PolicyCoverage::Unevaluated;
    };
    let Ok((target, dispatch_facts)) = recorded_dispatch(
        dispatch.route_id,
        dispatch.route_host,
        dispatch.route_path_prefix,
        dispatch.upstream_origin,
    ) else {
        return PolicyCoverage::Unevaluated;
    };
    let context = PolicyEvaluationContext {
        version: CONTEXT_VERSION,
        snapshot: compiled.snapshot(),
        method: Some(method),
        path: Some(representative_path_from_endpoint_template(path_pattern)),
        principal,
        target,
        // A representative request carries no Host; a host-routed dispatch
        // supplies the bound host through its facts.
        request_host: HostFact::Absent,
        dispatch: dispatch_facts,
    };

    if host_routed {
        return match compiled.evaluate(&context) {
            Ok(evaluation) if evaluation.is_complete() => covered_if(
                matches!(evaluation.matched(), Some(RuleReference::Route(_)))
                    && evaluation.logical() == LogicalDecision::Allow,
            ),
            _ => PolicyCoverage::Unevaluated,
        };
    }

    covered_by_matched_rule(
        compiled,
        compiled.match_direct_rules(&context),
        covering_actions,
    )
}

/// A candidate is covered when the first rule whose predicates match it has a
/// covering action. A rule index is resolved on the instance that matched it.
fn covered_by_matched_rule(
    compiled: &CompiledPolicy,
    outcome: Result<DirectRuleOutcome, EvaluationError>,
    covering_actions: &[RuleAction],
) -> PolicyCoverage {
    match outcome {
        Ok(DirectRuleOutcome::Matched { index }) => covered_if(
            compiled
                .direct_rules()
                .get(index)
                .is_some_and(|rule| covering_actions.contains(&rule.action)),
        ),
        Ok(DirectRuleOutcome::NoMatch) => PolicyCoverage::NotCovered,
        Ok(DirectRuleOutcome::Indeterminate(_)) | Err(_) => PolicyCoverage::Unevaluated,
    }
}

fn covered_if(covered: bool) -> PolicyCoverage {
    if covered {
        PolicyCoverage::Covered
    } else {
        PolicyCoverage::NotCovered
    }
}

/// The dispatch a direct-rule suggestion will be bound to, as the routing
/// facts a request dispatched that way records: an origin for a legacy
/// binding, the pooled route's logical origin and its id for a route binding,
/// and neither for a contextless one. A legacy route's id is not kept with
/// the evidence, so it is not supplied.
fn coverage_dispatch_for_binding(
    binding: &RuleDispatchMatcher,
) -> (Option<String>, Option<String>) {
    match binding.kind {
        RuleDispatchKind::Contextless => (None, None),
        RuleDispatchKind::Legacy => (None, binding.upstream_origin.clone()),
        RuleDispatchKind::Route => (
            binding.route_id.clone(),
            binding
                .route_id
                .as_deref()
                .map(crate::proxy::logical_pool_origin),
        ),
    }
}

fn rule_suggestion_for_endpoint(
    method: &str,
    endpoint_template: &str,
    principal: PrincipalMatcher,
    action: RuleAction,
    dispatch: RuleDispatchMatcher,
) -> Rule {
    if let Some(tool_name) = tool_name_from_mcp_endpoint(method, endpoint_template) {
        Rule {
            case_insensitive: false,
            id: None,
            metadata: None,
            enabled: true,
            methods: Vec::new(),
            path: String::new(),
            tool_name: Some(tool_name.to_owned()),
            dispatch: None,
            principal,
            action,
            conditions: None,
        }
    } else {
        Rule {
            case_insensitive: false,
            id: None,
            metadata: None,
            enabled: true,
            methods: vec![method.to_owned()],
            path: endpoint_template.to_owned(),
            tool_name: None,
            dispatch: Some(dispatch),
            principal,
            action,
            conditions: None,
        }
    }
}

fn suggestion_identity_from_rule(rule: &Rule) -> (String, String) {
    if let Some(tool_name) = rule.tool_name.as_deref() {
        (
            MCP_TOOL_OBSERVATION_METHOD.to_owned(),
            tool_observation_path(tool_name),
        )
    } else {
        (
            rule.methods
                .first()
                .cloned()
                .unwrap_or_else(|| "*".to_owned()),
            rule.path.clone(),
        )
    }
}

fn tool_name_from_mcp_endpoint<'a>(method: &str, path_pattern: &'a str) -> Option<&'a str> {
    if !method.eq_ignore_ascii_case(MCP_TOOL_OBSERVATION_METHOD) {
        return None;
    }

    let tool_name = path_pattern.strip_prefix(MCP_TOOL_OBSERVATION_PATH_PREFIX)?;
    if tool_name.is_empty() {
        return None;
    }
    // Tool names are currently slash-free by schema validation and OpenAPI
    // sanitization. Warn here if that upstream invariant ever drifts.
    if tool_name.contains('/') {
        tracing::warn!(
            method,
            path_pattern,
            tool_name_remainder = tool_name,
            "MCP tool observation path contains slash in tool-name position"
        );
        return None;
    }

    Some(tool_name)
}

fn tool_observation_path(tool_name: &str) -> String {
    format!("{MCP_TOOL_OBSERVATION_PATH_PREFIX}{tool_name}")
}

fn representative_path_from_endpoint_template(endpoint_template: &str) -> String {
    let Some(tail) = endpoint_template.strip_prefix('/') else {
        return endpoint_template.to_owned();
    };
    if tail.is_empty() {
        return "/".to_owned();
    }

    let segments = tail
        .split('/')
        .map(representative_path_segment)
        .collect::<Vec<_>>();
    format!("/{}", segments.join("/"))
}

fn representative_path_segment(segment: &str) -> String {
    let Some(capture) = segment
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    else {
        return segment.to_owned();
    };

    if capture.eq_ignore_ascii_case("id") {
        "123".to_owned()
    } else {
        "sample".to_owned()
    }
}

fn representative_principal_for_matcher(matcher: &PrincipalMatcher) -> Option<Principal> {
    if matcher.is_unconstrained() {
        return None;
    }

    let auth_method = if matcher
        .auth_methods
        .iter()
        .any(|method| method == crate::rbac::rule::AUTH_METHOD_SERVICE_TOKEN)
    {
        AuthMethod::ServiceToken
    } else if matcher
        .auth_methods
        .iter()
        .any(|method| method == crate::rbac::rule::AUTH_METHOD_SESSION_COOKIE)
    {
        AuthMethod::Cookie
    } else {
        AuthMethod::Bearer
    };

    Some(Principal {
        user_id: matcher
            .principal_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "rule-suggestion-principal".to_owned()),
        issuer: matcher.issuers.first().cloned(),
        email: None,
        org_id: None,
        roles: matcher.roles.clone(),
        session_id: "rule-suggestion".to_owned(),
        auth_method,
        scopes: None,
        verified_claims: Vec::new(),
    })
}

fn principal_key(principal: &PrincipalMatcher) -> Result<String, RuleSuggestionError> {
    if principal.is_unconstrained() {
        return Ok("principal:any".to_owned());
    }

    let canonical = PrincipalMatcher {
        roles: sorted_unique(&principal.roles),
        issuers: sorted_unique(&principal.issuers),
        auth_methods: sorted_unique(&principal.auth_methods),
        principal_ids: sorted_unique(&principal.principal_ids),
    };
    serde_json::to_string(&canonical).map_err(|source| RuleSuggestionError::Json {
        context: "principal key",
        source,
    })
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    values
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn baseline_rationale(observation: &RoleEndpointObservation, window_hours: u64) -> String {
    let observation_count = observation.observation_count;
    let error_count = observation.error_count;
    let call_word = if observation_count == 1 {
        "call"
    } else {
        "calls"
    };
    let error_clause = if error_count == 0 {
        "with zero 4xx/5xx responses".to_owned()
    } else {
        format!("with {error_count} 4xx/5xx responses")
    };

    let issuer = observation.issuer.as_deref().unwrap_or("none");
    let role = &observation.role;
    let auth_method = &observation.auth_method;
    let method = &observation.method;
    let endpoint_template = &observation.endpoint_template;
    format!(
        "Baseline allow candidate: observed {observation_count} {call_word} from role '{role}' through issuer '{issuer}' using '{auth_method}' to {method} {endpoint_template} over the last {window_hours}h, {error_clause}."
    )
}

fn suggestion_target_from_signal(signal: &Signal) -> Option<SignalSuggestionTarget> {
    let method = signal
        .target
        .identity
        .get("method")
        .and_then(Value::as_str)?
        .to_owned();
    let path_pattern = signal
        .target
        .identity
        .get("endpoint_template")
        .and_then(Value::as_str)?
        .to_owned();
    let principal = if signal.target.kind == signals::PRINCIPAL_ENDPOINT_TARGET_KIND {
        let principal = signal
            .target
            .identity
            .get("principal")
            .and_then(Value::as_str)?
            .to_owned();
        let auth_method = signal
            .target
            .identity
            .get("auth_method")
            .and_then(Value::as_str)?
            .to_owned();
        if !crate::rbac::rule::valid_auth_method_name(&auth_method) {
            return None;
        }
        let issuer = signal
            .target
            .identity
            .get("issuer")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if issuer.is_none() && auth_method != crate::rbac::rule::AUTH_METHOD_SERVICE_TOKEN {
            return None;
        }
        PrincipalMatcher {
            roles: Vec::new(),
            issuers: issuer.into_iter().collect(),
            auth_methods: vec![auth_method],
            principal_ids: vec![principal],
        }
    } else {
        PrincipalMatcher::default()
    };

    Some(SignalSuggestionTarget {
        method,
        path_pattern,
        principal,
    })
}

fn signal_shadow_suggestion_type(signal_type: &str) -> String {
    format!("signal_shadow_{signal_type}")
}

fn anomaly_rationale(signal: &Signal, method: &str, endpoint_template: &str) -> String {
    format!(
        "Signal-derived shadow candidate: open signal {} ({}) targets {method} {endpoint_template}. Suggested Shadow rather than Deny because anomaly signals can be false positives; review the signal evidence before enforcing a blocking rule.",
        signal.id, signal.signal_type
    )
}

/// The start of the baseline window, `lookback_hours` before now.
pub(crate) fn lookback_cutoff(lookback_hours: u64) -> String {
    let hours = i64::try_from(lookback_hours).unwrap_or(i64::MAX);
    (OffsetDateTime::now_utc() - TimeDuration::hours(hours))
        .format(&Rfc3339)
        .expect("UTC timestamp should format as RFC 3339")
}

fn encode_cursor<T: Serialize>(cursor: &T) -> Result<String, RuleSuggestionError> {
    let json = serde_json::to_vec(cursor).map_err(|source| RuleSuggestionError::Json {
        context: "cursor",
        source,
    })?;
    Ok(hex::encode(json))
}

fn decode_cursor<T: DeserializeOwned>(
    parameter: &'static str,
    value: &str,
) -> Result<T, RuleSuggestionError> {
    let bytes = hex::decode(value).map_err(|_| RuleSuggestionError::InvalidCursor { parameter })?;
    serde_json::from_slice(&bytes).map_err(|_| RuleSuggestionError::InvalidCursor { parameter })
}

fn query_limit(limit: usize) -> i64 {
    i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX)
}

fn utc_timestamp_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("current UTC timestamp should format as RFC 3339")
}

#[cfg(test)]
#[path = "suggestions_legacy_tests.rs"]
mod legacy;

#[cfg(test)]
#[path = "suggestions_differential_tests.rs"]
mod coverage_differential;

#[cfg(test)]
mod tests {
    use std::{
        fs, io,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    use rusqlite::{params, Connection};
    use serde_json::{json, Value};
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::rbac::{Policy, PrincipalMatcher, Rule, RuleAction};

    #[test]
    fn baseline_generation_persists_role_allow_suggestions_from_audit_history() {
        let discovery_db = TempDb::new("baseline-discovery");
        let audit_db = TempDb::new("baseline-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        seed_discovery_endpoint(&discovery_db.path, "POST", "/refunds");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "invoice-reader-1",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "invoice-reader-2",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: "bob",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/456",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "refund-writer",
                timestamp: "2024-06-01T12:00:02Z",
                actor_user_id: "carol",
                roles: &["billing-writer"],
                method: "POST",
                request_path: "/refunds",
                status: 201,
                policy_decision: Some("allowed"),
            },
        );
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "denied-admin",
                timestamp: "2024-06-01T12:00:03Z",
                actor_user_id: "mallory",
                roles: &["admin"],
                method: "GET",
                request_path: "/invoices/999",
                status: 403,
                policy_decision: Some("denied"),
            },
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert!(run.baseline.available);
        assert_eq!(run.baseline.skipped_denied_observations, 1);
        assert_eq!(run.inserted_count, 2);

        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 2);

        let invoice = suggestion_for(&suggestions, "GET", "/invoices/{id}", "billing-reader");
        assert_eq!(invoice.suggestion_type, BASELINE_ALLOW_SUGGESTION_TYPE);
        assert_eq!(invoice.proposed_rule.action, RuleAction::Allow);
        assert_eq!(invoice.proposed_rule.methods, vec!["GET".to_owned()]);
        assert_eq!(invoice.proposed_rule.path, "/invoices/{id}");
        assert_eq!(
            invoice.proposed_rule.dispatch,
            Some(RuleDispatchMatcher::contextless())
        );
        assert_eq!(
            invoice.proposed_rule.principal.roles,
            vec!["billing-reader".to_owned()]
        );
        assert_eq!(
            invoice.proposed_rule.principal.issuers,
            vec!["provider:test".to_owned()]
        );
        assert_eq!(
            invoice.proposed_rule.principal.auth_methods,
            vec!["bearer_token".to_owned()]
        );
        assert!(invoice.rationale.contains("observed 2 calls"));
        assert!(invoice.rationale.contains("zero 4xx/5xx responses"));
        assert_eq!(invoice.evidence["observation_count"], json!(2));
        assert_eq!(invoice.evidence["error_count"], json!(0));
        assert_eq!(invoice.state, RuleSuggestionLifecycleState::Open);

        let refund = suggestion_for(&suggestions, "POST", "/refunds", "billing-writer");
        assert_eq!(refund.proposed_rule.action, RuleAction::Allow);
        assert_eq!(refund.evidence["observation_count"], json!(1));
    }

    #[test]
    fn baseline_generation_separates_same_role_by_issuer() {
        let discovery_db = TempDb::new("baseline-issuer-bound-discovery");
        let audit_db = TempDb::new("baseline-issuer-bound-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/reports");
        create_audit_schema(&audit_db.path);

        for (event_id, issuer) in [
            ("provider-a", "https://idp-a.example"),
            ("provider-b", "https://idp-b.example"),
        ] {
            insert_observation_event(
                &audit_db.path,
                SeedObservationEvent {
                    event_id,
                    timestamp: "2024-06-01T12:00:00Z",
                    actor_user_id: "shared-subject",
                    roles: &["report-reader"],
                    method: "GET",
                    request_path: "/reports",
                    status: 200,
                    policy_decision: Some("allowed"),
                },
            );
            Connection::open(&audit_db.path)
                .expect("audit database should open")
                .execute(
                    "UPDATE audit_events SET actor_json = json_set(actor_json, '$.issuer', ?1) WHERE event_id = ?2",
                    params![issuer, event_id],
                )
                .expect("issuer should update");
        }

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");
        let suggestions = engine.list_suggestions().expect("suggestions should query");

        assert_eq!(run.inserted_count, 2);
        let issuers = suggestions
            .iter()
            .map(|suggestion| suggestion.proposed_rule.principal.issuers[0].clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            issuers,
            BTreeSet::from([
                "https://idp-a.example".to_owned(),
                "https://idp-b.example".to_owned()
            ])
        );
        assert!(suggestions.iter().all(|suggestion| {
            suggestion.proposed_rule.principal.auth_methods == vec!["bearer_token".to_owned()]
        }));
    }

    #[test]
    fn baseline_generation_skips_legacy_bearer_observation_without_issuer() {
        let discovery_db = TempDb::new("baseline-missing-issuer-discovery");
        let audit_db = TempDb::new("baseline-missing-issuer-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/legacy");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "legacy",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["reader"],
                method: "GET",
                request_path: "/legacy",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        Connection::open(&audit_db.path)
            .expect("audit database should open")
            .execute(
                "UPDATE audit_events SET actor_json = json_remove(actor_json, '$.issuer') WHERE event_id = 'legacy'",
                [],
            )
            .expect("legacy actor should update");

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.inserted_count, 0);
        assert_eq!(run.baseline.skipped_without_issuer_observations, 1);
    }

    #[test]
    fn service_token_baseline_generates_and_accepts_without_issuer() {
        let discovery_db = TempDb::new("baseline-service-token-discovery");
        let audit_db = TempDb::new("baseline-service-token-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/service-report");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "service-token-report",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "service-token:reporter",
                roles: &["report-reader"],
                method: "GET",
                request_path: "/service-report",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        Connection::open(&audit_db.path)
            .expect("audit database should open")
            .execute(
                r#"
                UPDATE audit_events
                SET actor_json = json_remove(
                    json_set(actor_json, '$.auth_mode', 'service_token'),
                    '$.issuer'
                )
                WHERE event_id = 'service-token-report'
                "#,
                [],
            )
            .expect("service-token actor should omit issuer");

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("service-token baseline generation should succeed");
        assert_eq!(run.inserted_count, 1);
        let suggestion = engine
            .list_suggestions()
            .expect("service-token suggestion should query")
            .into_iter()
            .next()
            .expect("service-token suggestion should exist");
        assert!(suggestion.proposed_rule.principal.issuers.is_empty());
        assert_eq!(
            suggestion.proposed_rule.principal.auth_methods,
            vec![crate::rbac::rule::AUTH_METHOD_SERVICE_TOKEN.to_owned()]
        );
        assert!(suggestion.is_identity_bound_for_acceptance());

        let accepted = engine
            .transition_suggestion(
                &suggestion.id,
                RuleSuggestionLifecycleState::Accepted,
                Some("reviewer"),
                TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open),
            )
            .expect("service-token suggestion acceptance should succeed")
            .expect_applied("service-token suggestion should still exist");
        assert_eq!(accepted.state, RuleSuggestionLifecycleState::Accepted);
        assert_eq!(accepted.revision, suggestion.revision + 1);
    }

    #[test]
    fn baseline_generation_never_emits_host_blind_rule_for_host_routed_traffic() {
        let discovery_db = TempDb::new("baseline-host-routing-discovery");
        let audit_db = TempDb::new("baseline-host-routing-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/invoices/{id}",
            "api.example.test",
            "/invoices",
            "https://billing.internal",
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "host-routed-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "host-routed-reader",
            "api.example.test",
            "/invoices",
            "https://billing.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.inserted_count, 0);
        assert_eq!(run.baseline.skipped_host_routed_observations, 1);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());

        let mut covered_policy = empty_policy();
        covered_policy.roles.insert(
            "billing-reader".to_owned(),
            crate::rbac::policy::RoleEntry {
                permissions: vec!["billing:read".to_owned()],
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                description: None,
            },
        );
        covered_policy.routes.push(crate::rbac::RouteRule {
            id: None,
            metadata: None,
            methods: vec!["GET".to_owned()],
            hosts: vec!["api.example.test".to_owned()],
            path_prefix: "/invoices".to_owned(),
            permission: "billing:read".to_owned(),
            enforcement_mode: None,
        });
        let covered_run = engine
            .generate(&covered_policy)
            .expect("covered suggestion generation should succeed");
        assert_eq!(covered_run.inserted_count, 0);
        assert_eq!(covered_run.baseline.skipped_policy_covered, 1);
        assert_eq!(covered_run.baseline.skipped_host_routed_observations, 0);
    }

    #[test]
    fn baseline_generation_rejects_hostless_fallback_for_mixed_host_routing() {
        let discovery_db = TempDb::new("baseline-mixed-host-routing-discovery");
        let audit_db = TempDb::new("baseline-mixed-host-routing-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/invoices/{id}",
            "",
            "/invoices",
            "https://fallback.internal",
        );
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/invoices/{id}",
            "api.example.test",
            "/invoices",
            "https://billing.internal",
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "fallback-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "fallback-reader",
            "",
            "/invoices",
            "https://fallback.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.observed_role_endpoint_count, 1);
        assert_eq!(run.baseline.skipped_host_routed_observations, 1);
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn baseline_generation_rejects_multiple_observed_path_only_dispatches() {
        let discovery_db = TempDb::new("baseline-observed-path-routing-discovery");
        let audit_db = TempDb::new("baseline-observed-path-routing-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/tenants/{id}/records");
        for (tenant, origin) in [
            ("1", "https://tenant-one.internal"),
            ("2", "https://tenant-two.internal"),
        ] {
            seed_discovery_routing_context(
                &discovery_db.path,
                "GET",
                "/tenants/{id}/records",
                "",
                &format!("/tenants/{tenant}"),
                origin,
            );
        }
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "tenant-one-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["tenant-reader"],
                method: "GET",
                request_path: "/tenants/1/records",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "tenant-one-reader",
            "",
            "/tenants/1",
            "https://tenant-one.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.observed_role_endpoint_count, 1);
        assert_eq!(run.baseline.skipped_path_routed_observations, 1);
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn baseline_generation_rejects_one_path_only_dispatch_identity() {
        let discovery_db = TempDb::new("baseline-single-path-routing-discovery");
        let audit_db = TempDb::new("baseline-single-path-routing-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/tenants/{id}/records");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/tenants/{id}/records",
            "",
            "/tenants/1",
            "https://tenant-one.internal",
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "single-tenant-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["tenant-reader"],
                method: "GET",
                request_path: "/tenants/1/records",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "single-tenant-reader",
            "",
            "/tenants/1",
            "https://tenant-one.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path))
            .with_configured_proxy_routes(vec![ConfiguredProxyRoute::new(
                None,
                Some("/tenants/1".to_owned()),
                "https://tenant-one.internal".to_owned(),
            )]);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.observed_role_endpoint_count, 1);
        assert_eq!(run.baseline.skipped_path_routed_observations, 1);
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn baseline_generation_rejects_configured_unseen_path_only_dispatch() {
        let discovery_db = TempDb::new("baseline-unseen-path-routing-discovery");
        let audit_db = TempDb::new("baseline-unseen-path-routing-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/tenants/{id}/records");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/tenants/{id}/records",
            "",
            "",
            "https://legacy.internal",
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "configured-tenant-one-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["tenant-reader"],
                method: "GET",
                request_path: "/tenants/1/records",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "configured-tenant-one-reader",
            "",
            "",
            "https://legacy.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path))
            .with_configured_proxy_routes(vec![ConfiguredProxyRoute::new(
                None,
                Some("/tenants/2".to_owned()),
                "https://tenant-two.internal".to_owned(),
            )]);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.observed_role_endpoint_count, 1);
        assert_eq!(run.baseline.skipped_path_routed_observations, 1);
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn baseline_generation_rejects_changed_legacy_upstream() {
        let discovery_db = TempDb::new("baseline-changed-legacy-discovery");
        let audit_db = TempDb::new("baseline-changed-legacy-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/reports/{id}");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/reports/{id}",
            "",
            "",
            "https://legacy-one.internal",
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "legacy-one-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["report-reader"],
                method: "GET",
                request_path: "/reports/1",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        set_observation_routing_context(
            &audit_db.path,
            "legacy-one-reader",
            "",
            "",
            "https://legacy-one.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path))
            .with_configured_proxy_routes(vec![ConfiguredProxyRoute::new(
                None,
                None,
                "https://legacy-two.internal".to_owned(),
            )]);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.observed_role_endpoint_count, 1);
        assert_eq!(run.baseline.skipped_ambiguous_routing_observations, 1);
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn direct_rule_safety_rejects_inactive_legacy_evidence() {
        let discovery_db = TempDb::new("inactive-legacy-safety");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/reports/{id}");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/reports/{id}",
            "",
            "",
            "https://inactive-legacy.internal",
        );

        let engine = suggestion_engine(&discovery_db.path, None);
        assert_eq!(
            engine
                .direct_rule_safety_for_target("GET", "/reports/{id}", "2024-06-02T00:00:00Z",)
                .expect("routing safety should evaluate"),
            DirectRuleSuggestionSafety::AmbiguousRouting
        );
    }

    #[test]
    fn direct_rule_safety_returns_active_legacy_origin_binding() {
        let discovery_db = TempDb::new("active-legacy-safety");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/reports/{id}");
        seed_discovery_routing_context(
            &discovery_db.path,
            "GET",
            "/reports/{id}",
            "",
            "",
            "https://legacy.internal",
        );

        let engine =
            suggestion_engine(&discovery_db.path, None).with_configured_proxy_routes(vec![
                ConfiguredProxyRoute::new(None, None, "https://legacy.internal".to_owned()),
            ]);
        assert_eq!(
            engine
                .direct_rule_safety_for_target("GET", "/reports/{id}", "2024-06-02T00:00:00Z",)
                .expect("routing safety should evaluate"),
            DirectRuleSuggestionSafety::Safe(RuleDispatchMatcher::legacy(
                "https://legacy.internal".to_owned()
            ))
        );
    }

    #[test]
    fn migrated_pre_context_data_never_generates_direct_rule_suggestions() {
        let discovery_db = TempDb::new("migrated-context-discovery");
        let audit_db = TempDb::new("migrated-context-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/legacy/{id}");
        clear_discovery_routing_classification(&discovery_db.path, "GET", "/legacy/{id}");
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "legacy-signal",
                signal_type: "schema_mismatch",
                target_kind: "endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/legacy/{id}"
                }),
                evidence: json!({ "schema_mismatch_count": 4 }),
                state: "open",
            },
        );
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "legacy-reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["legacy-reader"],
                method: "GET",
                request_path: "/legacy/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        clear_observation_routing_classification(&audit_db.path, "legacy-reader");

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("migration-safe suggestion generation should succeed");

        assert_eq!(run.inserted_count, 0);
        assert_eq!(run.baseline.skipped_unknown_routing_context_observations, 1);
        assert_eq!(run.anomaly.skipped_unknown_routing_context, 1);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn baseline_generation_suggests_tool_name_rule_for_mcp_tool_observation() {
        let discovery_db = TempDb::new("baseline-tool-discovery");
        let audit_db = TempDb::new("baseline-tool-audit");
        seed_discovery_endpoint(&discovery_db.path, "MCP", "/mcp/tools/echo");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "tool-operator",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["operator"],
                method: "MCP",
                request_path: "/mcp/tools/echo",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.inserted_count, 1);
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        let suggestion = suggestion_for(&suggestions, "MCP", "/mcp/tools/echo", "operator");
        assert_eq!(suggestion.proposed_rule.action, RuleAction::Allow);
        assert!(
            suggestion.proposed_rule.methods.is_empty(),
            "tool-name rules should not carry HTTP method matchers"
        );
        let proposed_rule =
            serde_json::to_value(&suggestion.proposed_rule).expect("rule should serialize");
        assert_eq!(proposed_rule.get("tool_name"), Some(&json!("echo")));
        assert!(
            proposed_rule.get("path").is_none(),
            "tool-name suggestions must not serialize an HTTP path matcher: {proposed_rule}"
        );
    }

    #[test]
    fn baseline_generation_skips_combinations_already_covered_by_allow_or_shadow_rules() {
        let discovery_db = TempDb::new("baseline-dedup-discovery");
        let audit_db = TempDb::new("baseline-dedup-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "writer",
                timestamp: "2024-06-01T12:00:01Z",
                actor_user_id: "bob",
                roles: &["billing-writer"],
                method: "GET",
                request_path: "/invoices/456",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        let mut policy = empty_policy();
        policy.rules.push(Rule {
            case_insensitive: false,
            id: Some("existing-reader-allow".to_owned()),
            metadata: None,
            enabled: true,
            methods: vec!["GET".to_owned()],
            path: "/invoices/{id}".to_owned(),
            tool_name: None,
            dispatch: None,
            principal: PrincipalMatcher {
                roles: vec!["billing-reader".to_owned()],
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                principal_ids: Vec::new(),
            },
            action: RuleAction::Allow,
            conditions: None,
        });

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let run = engine
            .generate(&policy)
            .expect("suggestion generation should succeed");

        assert_eq!(run.baseline.skipped_policy_covered, 1);
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(
            suggestions[0].proposed_rule.principal.roles,
            vec!["billing-writer"]
        );
    }

    #[test]
    fn anomaly_generation_persists_shadow_suggestion_for_open_signal_only() {
        let discovery_db = TempDb::new("anomaly-discovery");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "sig-open-error-rate",
                signal_type: "error_rate_spike",
                target_kind: "endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/invoices/{id}"
                }),
                evidence: json!({
                    "recent_error_rate": 0.75,
                    "baseline_error_rate": 0.05
                }),
                state: "open",
            },
        );
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "sig-dismissed-volume",
                signal_type: "volume_outlier",
                target_kind: "endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/invoices/{id}"
                }),
                evidence: json!({ "direction": "increase" }),
                state: "dismissed",
            },
        );

        let engine = suggestion_engine(&discovery_db.path, None);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert!(!run.baseline.available);
        assert_eq!(run.anomaly.open_signal_count, 1);
        assert_eq!(run.inserted_count, 1);

        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 1);
        let suggestion = &suggestions[0];
        assert_eq!(suggestion.suggestion_type, "signal_shadow_error_rate_spike");
        assert_eq!(suggestion.proposed_rule.action, RuleAction::Shadow);
        assert_eq!(suggestion.proposed_rule.methods, vec!["GET"]);
        assert_eq!(suggestion.proposed_rule.path, "/invoices/{id}");
        assert!(suggestion.proposed_rule.principal.is_unconstrained());
        assert!(suggestion.rationale.contains("sig-open-error-rate"));
        assert!(suggestion.rationale.contains("error_rate_spike"));
        assert_eq!(
            suggestion.evidence["source_signal_id"],
            json!("sig-open-error-rate")
        );
        assert_eq!(
            suggestion.evidence["source_signal_type"],
            json!("error_rate_spike")
        );
    }

    #[test]
    fn anomaly_generation_suggests_tool_name_rule_for_mcp_tool_signal() {
        let discovery_db = TempDb::new("anomaly-tool-discovery");
        seed_discovery_endpoint(&discovery_db.path, "MCP", "/mcp/tools/echo");
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "sig-tool-schema-mismatch",
                signal_type: "schema_mismatch",
                target_kind: "endpoint",
                target_identity: json!({
                    "method": "MCP",
                    "endpoint_template": "/mcp/tools/echo"
                }),
                evidence: json!({
                    "schema_mismatch_count": 5
                }),
                state: "open",
            },
        );

        let engine =
            suggestion_engine(&discovery_db.path, None).with_configured_proxy_routes(vec![
                ConfiguredProxyRoute::new(None, None, "https://http-fallback.internal".to_owned()),
            ]);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert_eq!(run.anomaly.open_signal_count, 1);
        assert_eq!(run.inserted_count, 1);
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 1);
        let suggestion = &suggestions[0];
        assert_eq!(suggestion.method, "MCP");
        assert_eq!(suggestion.path_pattern, "/mcp/tools/echo");
        assert_eq!(suggestion.proposed_rule.action, RuleAction::Shadow);
        assert!(
            suggestion.proposed_rule.methods.is_empty(),
            "tool-name anomaly rules should not carry HTTP method matchers"
        );
        let proposed_rule =
            serde_json::to_value(&suggestion.proposed_rule).expect("rule should serialize");
        assert_eq!(proposed_rule.get("tool_name"), Some(&json!("echo")));
        assert!(
            proposed_rule.get("path").is_none(),
            "tool-name anomaly suggestions must not serialize an HTTP path matcher: {proposed_rule}"
        );
        assert_eq!(
            engine
                .direct_rule_suggestion_safety(suggestion)
                .expect("tool suggestion safety should evaluate"),
            DirectRuleSuggestionSafety::Safe(RuleDispatchMatcher::contextless())
        );
    }

    #[test]
    fn anomaly_generation_warns_and_skips_tool_name_for_slash_mcp_tool_remainder() {
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();

        // Must participate in the same serialization as every other
        // subscriber-installing test; see `crate::tracing_test_guard`.
        let _tracing_lock = crate::TRACING_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (run, suggestions) = tracing::subscriber::with_default(subscriber, || {
            // Inside the closure: outside it this subscriber is not yet the
            // thread default, so the rebuild would stamp `NoSubscriber`.
            tracing::callsite::rebuild_interest_cache();
            let discovery_db = TempDb::new("anomaly-tool-slash-discovery");
            seed_discovery_endpoint(&discovery_db.path, "MCP", "/mcp/tools/foo/bar");
            seed_signal(
                &discovery_db.path,
                SeedSignal {
                    id: "sig-tool-slash",
                    signal_type: "schema_mismatch",
                    target_kind: "endpoint",
                    target_identity: json!({
                        "method": "MCP",
                        "endpoint_template": "/mcp/tools/foo/bar"
                    }),
                    evidence: json!({
                        "schema_mismatch_count": 5
                    }),
                    state: "open",
                },
            );

            let engine = suggestion_engine(&discovery_db.path, None);
            let run = engine
                .generate(&empty_policy())
                .expect("suggestion generation should succeed");
            let suggestions = engine.list_suggestions().expect("suggestions should query");
            (run, suggestions)
        });

        assert_eq!(run.anomaly.open_signal_count, 1);
        assert_eq!(run.inserted_count, 1);
        assert_eq!(suggestions.len(), 1);
        let proposed_rule =
            serde_json::to_value(&suggestions[0].proposed_rule).expect("rule should serialize");
        assert_ne!(proposed_rule.get("tool_name"), Some(&json!("foo/bar")));
        assert!(proposed_rule.get("tool_name").is_none());
        assert_eq!(
            proposed_rule.get("path"),
            Some(&json!("/mcp/tools/foo/bar"))
        );

        let logs = logs.contents();
        assert!(
            logs.contains("MCP tool observation path contains slash in tool-name position"),
            "missing slash invariant warning in logs: {logs}"
        );
        assert!(
            logs.contains("/mcp/tools/foo/bar"),
            "warning should include the rejected endpoint path: {logs}"
        );
    }

    #[test]
    fn anomaly_generation_targets_signal_principal_and_skips_existing_shadow_coverage() {
        let discovery_db = TempDb::new("anomaly-principal-discovery");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "sig-covered-principal",
                signal_type: "principal_new_to_endpoint",
                target_kind: "principal_endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/invoices/{id}",
                    "principal": "alice",
                    "issuer": "provider:test",
                    "auth_method": "bearer_token"
                }),
                evidence: json!({ "prior_distinct_principal_count": 5 }),
                state: "open",
            },
        );
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "sig-uncovered-principal",
                signal_type: "principal_new_to_endpoint",
                target_kind: "principal_endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/invoices/{id}",
                    "principal": "bob",
                    "issuer": "provider:test",
                    "auth_method": "bearer_token"
                }),
                evidence: json!({ "prior_distinct_principal_count": 5 }),
                state: "open",
            },
        );
        let mut policy = empty_policy();
        policy.rules.push(Rule {
            case_insensitive: false,
            id: Some("shadow-alice".to_owned()),
            metadata: None,
            enabled: true,
            methods: vec!["GET".to_owned()],
            path: "/invoices/{id}".to_owned(),
            tool_name: None,
            dispatch: None,
            principal: PrincipalMatcher {
                roles: Vec::new(),
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                principal_ids: vec!["alice".to_owned()],
            },
            action: RuleAction::Shadow,
            conditions: None,
        });

        let engine = suggestion_engine(&discovery_db.path, None);
        let run = engine
            .generate(&policy)
            .expect("suggestion generation should succeed");

        assert_eq!(run.anomaly.open_signal_count, 2);
        assert_eq!(run.anomaly.skipped_policy_covered, 1);
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(
            suggestions[0].proposed_rule.principal.principal_ids,
            vec!["bob".to_owned()]
        );
        assert!(suggestions[0].rationale.contains("sig-uncovered-principal"));
    }

    #[test]
    fn generation_is_idempotent_for_same_logical_suggestion_target() {
        let discovery_db = TempDb::new("idempotent-discovery");
        let audit_db = TempDb::new("idempotent-audit");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");
        create_audit_schema(&audit_db.path);
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "reader",
                timestamp: "2024-06-01T12:00:00Z",
                actor_user_id: "alice",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/123",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );

        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let first = engine
            .generate(&empty_policy())
            .expect("first generation should succeed");
        let second = engine
            .generate(&empty_policy())
            .expect("second generation should succeed");

        assert_eq!(first.inserted_count, 1);
        assert_eq!(second.inserted_count, 0);
        assert_eq!(
            engine
                .list_suggestions()
                .expect("suggestions should query")
                .len(),
            1
        );
    }

    /// A generation context against the policy ETag `"sha256:<c x 64>"`
    /// and a fixed set of resource components.
    fn binding_context(etag_digit: char) -> SuggestionGenerationContext {
        SuggestionGenerationContext::new(
            format!("\"sha256:{}\"", etag_digit.to_string().repeat(64)),
            None,
            Some(format!("sha256:{}", "d".repeat(64))),
            true,
            &json!({
                "gateway_build": "1.0.0",
                "evaluator": {},
                "configuration": "sha256:configuration",
                "egress": "sha256:egress",
                "tools": "sha256:tools",
                "connections": "\"connections:0\"",
            }),
        )
        .expect("the context is canonical")
    }

    /// One observed endpoint per path and one billing-reader call to each.
    fn seed_bound_generation_fixture(name: &str, paths: &[&str]) -> (TempDb, TempDb) {
        let discovery_db = TempDb::new(&format!("{name}-discovery"));
        let audit_db = TempDb::new(&format!("{name}-audit"));
        create_audit_schema(&audit_db.path);
        for (index, path) in paths.iter().enumerate() {
            seed_discovery_endpoint(&discovery_db.path, "GET", &format!("{path}/{{id}}"));
            insert_observation_event(
                &audit_db.path,
                SeedObservationEvent {
                    event_id: &format!("{name}-{index}"),
                    timestamp: "2024-06-01T12:00:00Z",
                    actor_user_id: "alice",
                    roles: &["billing-reader"],
                    method: "GET",
                    request_path: &format!("{path}/7"),
                    status: 200,
                    policy_decision: Some("allowed"),
                },
            );
        }
        (discovery_db, audit_db)
    }

    #[test]
    fn generation_records_the_binding_it_ran_against() {
        let (discovery_db, audit_db) = seed_bound_generation_fixture("bound", &["/invoices"]);
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let context = binding_context('a');
        let run = engine
            .generate_bound(&empty_policy(), &context)
            .expect("generation should succeed");
        assert_eq!(run.inserted_count, 1);
        assert_eq!(run.rebound_count, 0);

        let suggestions = engine.list_suggestions().expect("suggestions should query");
        let binding = suggestions[0]
            .generation
            .clone()
            .expect("a generated suggestion is bound");
        assert_eq!(
            binding.generator_version,
            crate::discovery::suggestion_binding::RULE_SUGGESTION_GENERATOR_VERSION
        );
        assert_eq!(
            binding.evidence_schema_version,
            crate::discovery::suggestion_binding::RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION
        );
        assert_eq!(binding.policy_etag, context.policy_etag);
        assert_eq!(binding.resource_components, context.resource_components);
        assert_eq!(
            binding.resource_snapshot_digest,
            context.resource_snapshot_digest
        );
        assert!(binding.resource_snapshot_complete);
        // The cutoff is the run's start, which is also the evidence window's
        // end and the row's creation time.
        assert_eq!(binding.evidence_cutoff, suggestions[0].created_at);
        assert_eq!(
            Some(binding.evidence_digest),
            crate::discovery::suggestion_binding::evidence_digest(&suggestions[0].evidence)
        );
    }

    /// A golden record of what the planner proposes for one fixed fixture: a
    /// baseline observation and an open discovery signal. Nothing but
    /// [`RULE_SUGGESTION_GENERATOR_VERSION`] marks an open suggestion stale
    /// after a planner change (the bound gateway version is the crate
    /// version, which does not move with every build), and nothing but
    /// [`RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION`] marks a change to the
    /// evidence shape. When this test fails because the planner now proposes
    /// something different, bump the matching constant in
    /// `discovery/suggestion_binding.rs` in the same change, then update the
    /// expected values here.
    ///
    /// [`RULE_SUGGESTION_GENERATOR_VERSION`]: crate::discovery::suggestion_binding::RULE_SUGGESTION_GENERATOR_VERSION
    /// [`RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION`]: crate::discovery::suggestion_binding::RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION
    #[test]
    fn planner_output_for_a_fixed_fixture_matches_the_generator_version() {
        use crate::discovery::suggestion_binding::{
            RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION, RULE_SUGGESTION_GENERATOR_VERSION,
        };

        let (discovery_db, audit_db) = seed_bound_generation_fixture("golden", &["/invoices"]);
        seed_discovery_endpoint(&discovery_db.path, "GET", "/orders/{id}");
        seed_signal(
            &discovery_db.path,
            SeedSignal {
                id: "golden-signal",
                signal_type: "schema_mismatch",
                target_kind: "endpoint",
                target_identity: json!({
                    "method": "GET",
                    "endpoint_template": "/orders/{id}"
                }),
                evidence: json!({ "schema_mismatch_count": 4 }),
                state: "open",
            },
        );
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        engine
            .generate(&empty_policy())
            .expect("generation should succeed");
        let mut suggestions = engine.list_suggestions().expect("suggestions should query");
        suggestions.sort_by(|left, right| {
            (&left.suggestion_type, &left.method, &left.path_pattern).cmp(&(
                &right.suggestion_type,
                &right.method,
                &right.path_pattern,
            ))
        });

        let proposals: Vec<Value> = suggestions
            .iter()
            .map(|suggestion| {
                json!({
                    "suggestion_type": suggestion.suggestion_type,
                    "method": suggestion.method,
                    "path_pattern": suggestion.path_pattern,
                    "principal_key": suggestion.principal_key,
                    "proposed_rule": suggestion.proposed_rule,
                })
            })
            .collect();
        let expected_proposals = json!([
            {
                "suggestion_type": "baseline_allow",
                "method": "GET",
                "path_pattern": "/invoices/{id}",
                "principal_key": "{\"roles\":[\"billing-reader\"],\"issuers\":[\"provider:test\"],\"auth_methods\":[\"bearer_token\"],\"principal_ids\":[]}",
                "proposed_rule": {
                    "action": "allow",
                    "dispatch": { "kind": "contextless" },
                    "methods": ["GET"],
                    "path": "/invoices/{id}",
                    "principal": {
                        "auth_methods": ["bearer_token"],
                        "issuers": ["provider:test"],
                        "principal_ids": [],
                        "roles": ["billing-reader"]
                    }
                }
            },
            {
                "suggestion_type": "signal_shadow_schema_mismatch",
                "method": "GET",
                "path_pattern": "/orders/{id}",
                "principal_key": "principal:any",
                "proposed_rule": {
                    "action": "shadow",
                    "dispatch": { "kind": "contextless" },
                    "methods": ["GET"],
                    "path": "/orders/{id}",
                    "principal": {
                        "auth_methods": [],
                        "issuers": [],
                        "principal_ids": [],
                        "roles": []
                    }
                }
            }
        ]);
        assert_eq!(
            Value::Array(proposals),
            expected_proposals,
            "the planner's proposals for the golden fixture changed: bump \
             RULE_SUGGESTION_GENERATOR_VERSION (now {RULE_SUGGESTION_GENERATOR_VERSION}) in \
             discovery/suggestion_binding.rs, so suggestions bound by the old planner read \
             stale, then update this expectation"
        );

        let evidence_shapes: Vec<Value> = suggestions
            .iter()
            .map(|suggestion| {
                let mut keys: Vec<&str> = suggestion
                    .evidence
                    .as_object()
                    .map(|object| object.keys().map(String::as_str).collect())
                    .unwrap_or_default();
                keys.sort_unstable();
                json!(keys)
            })
            .collect();
        let expected_evidence_shapes = json!([
            [
                "audit_scan_truncated",
                "audit_scanned_event_count",
                "auth_method",
                "endpoint_template",
                "error_count",
                "first_seen",
                "from",
                "issuer",
                "last_seen",
                "lookback_window_hours",
                "match_limitations",
                "match_strategy",
                "method",
                "observation_count",
                "role",
                "skipped_denied_observations",
                "skipped_unauthenticated_observations",
                "skipped_unknown_routing_context_observations",
                "skipped_unsupported_auth_method_observations",
                "skipped_without_issuer_observations",
                "skipped_without_roles_observations",
                "source",
                "to",
                "upstream_origin",
                "upstream_route_host",
                "upstream_route_path_prefix"
            ],
            [
                "mapped_action",
                "mapping_reason",
                "source",
                "source_signal_evidence",
                "source_signal_explanation",
                "source_signal_id",
                "source_signal_target",
                "source_signal_type"
            ]
        ]);
        assert_eq!(
            Value::Array(evidence_shapes),
            expected_evidence_shapes,
            "the evidence shape for the golden fixture changed: bump \
             RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION (now \
             {RULE_SUGGESTION_EVIDENCE_SCHEMA_VERSION}) in discovery/suggestion_binding.rs, \
             then update this expectation"
        );
    }

    #[test]
    fn a_rebind_from_a_different_signal_moves_the_source_signal_with_the_evidence() {
        let discovery_db = TempDb::new("rebind-signal-discovery");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/orders/{id}");
        let signal = |id: &'static str| SeedSignal {
            id,
            signal_type: "schema_mismatch",
            target_kind: "endpoint",
            target_identity: json!({
                "method": "GET",
                "endpoint_template": "/orders/{id}"
            }),
            evidence: json!({ "schema_mismatch_count": 4 }),
            state: "open",
        };
        seed_signal(&discovery_db.path, signal("first-signal"));
        let engine = suggestion_engine(&discovery_db.path, None);
        engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("generation should succeed");
        let first = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].source_signal_id.as_deref(), Some("first-signal"));

        // The same suggestion identity, now produced from another signal,
        // against a changed policy: the rebind takes the new signal's
        // evidence, and the row's source signal moves with it.
        Connection::open(&discovery_db.path)
            .expect("test discovery database should open")
            .execute(
                "DELETE FROM discovery_signals WHERE id = 'first-signal'",
                [],
            )
            .expect("the first signal should delete");
        seed_signal(&discovery_db.path, signal("second-signal"));
        let run = engine
            .generate_bound(&empty_policy(), &binding_context('b'))
            .expect("regeneration should succeed");
        assert_eq!(run.rebound_count, 1);
        let rebound = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(rebound.len(), 1);
        assert_eq!(rebound[0].id, first[0].id);
        assert_eq!(rebound[0].revision, 2);
        assert_eq!(
            rebound[0].evidence["source_signal_id"],
            json!("second-signal")
        );
        assert_eq!(
            rebound[0].source_signal_id.as_deref(),
            Some("second-signal")
        );
    }

    #[test]
    fn regeneration_rebinds_an_open_row_once_and_bumps_its_revision() {
        let (discovery_db, audit_db) = seed_bound_generation_fixture("rebind", &["/invoices"]);
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("generation should succeed");
        let first = engine.list_suggestions().expect("suggestions should query");

        // The policy changed: the open row is rebound to it, once.
        let rebound = engine
            .generate_bound(&empty_policy(), &binding_context('b'))
            .expect("regeneration should succeed");
        assert_eq!(rebound.inserted_count, 0);
        assert_eq!(rebound.rebound_count, 1);
        let second = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].id, first[0].id);
        assert_eq!(second[0].revision, 2);
        assert_eq!(second[0].created_at, first[0].created_at);
        assert_eq!(
            second[0]
                .generation
                .as_ref()
                .map(|binding| binding.policy_etag.clone()),
            Some(binding_context('b').policy_etag)
        );

        let again = engine
            .generate_bound(&empty_policy(), &binding_context('b'))
            .expect("regeneration should succeed");
        assert_eq!(again.rebound_count, 0);
        assert_eq!(
            engine.list_suggestions().expect("suggestions should query"),
            second
        );
    }

    #[test]
    fn regeneration_under_an_unchanged_policy_and_resources_writes_nothing_even_when_traffic_moved()
    {
        let (discovery_db, audit_db) = seed_bound_generation_fixture("traffic", &["/invoices"]);
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        let context = binding_context('a');
        engine
            .generate_bound(&empty_policy(), &context)
            .expect("generation should succeed");
        let first = engine.list_suggestions().expect("suggestions should query");

        // More traffic: the evidence a run would compute now differs (its
        // counts and window end), but the policy and resources do not.
        insert_observation_event(
            &audit_db.path,
            SeedObservationEvent {
                event_id: "traffic-later",
                timestamp: "2024-06-02T12:00:00Z",
                actor_user_id: "bob",
                roles: &["billing-reader"],
                method: "GET",
                request_path: "/invoices/8",
                status: 200,
                policy_decision: Some("allowed"),
            },
        );
        let run = engine
            .generate_bound(&empty_policy(), &context)
            .expect("regeneration should succeed");
        assert_eq!(run.inserted_count, 0);
        assert_eq!(run.rebound_count, 0);
        let after = engine.list_suggestions().expect("suggestions should query");
        // The row keeps the evidence and cutoff of the run that bound it.
        assert_eq!(after, first);
        assert_eq!(after[0].revision, 1);
    }

    #[test]
    fn regeneration_never_rebinds_accepted_or_dismissed_rows() {
        let (discovery_db, audit_db) =
            seed_bound_generation_fixture("terminal", &["/invoices", "/orders", "/refunds"]);
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("generation should succeed");
        let generated = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(generated.len(), 3);
        let id_of = |path: &str| {
            generated
                .iter()
                .find(|suggestion| suggestion.path_pattern == path)
                .map(|suggestion| suggestion.id.clone())
                .expect("the suggestion exists")
        };
        let from_open = TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open);
        for (path, state) in [
            ("/invoices/{id}", RuleSuggestionLifecycleState::Accepted),
            ("/orders/{id}", RuleSuggestionLifecycleState::Dismissed),
        ] {
            assert!(matches!(
                engine
                    .transition_suggestion(&id_of(path), state, Some("admin"), from_open)
                    .expect("the transition should apply"),
                TransitionOutcome::Applied(_)
            ));
        }
        let before = engine.list_suggestions().expect("suggestions should query");

        let run = engine
            .generate_bound(&empty_policy(), &binding_context('b'))
            .expect("regeneration should succeed");
        assert_eq!(run.inserted_count, 0);
        assert_eq!(run.rebound_count, 1, "only the open row is rebound");
        let after = engine.list_suggestions().expect("suggestions should query");
        for terminal in ["/invoices/{id}", "/orders/{id}"] {
            let find = |rows: &[RuleSuggestion]| {
                rows.iter()
                    .find(|row| row.path_pattern == terminal)
                    .cloned()
                    .expect("the row exists")
            };
            assert_eq!(find(&after), find(&before), "{terminal}");
        }
    }

    #[test]
    fn a_rebind_moves_the_revision_an_acceptance_must_name() {
        let (discovery_db, audit_db) = seed_bound_generation_fixture("rebind-cas", &["/invoices"]);
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("generation should succeed");
        let id = engine.list_suggestions().expect("suggestions should query")[0]
            .id
            .clone();
        engine
            .generate_bound(&empty_policy(), &binding_context('b'))
            .expect("regeneration should succeed");

        // An acceptance that read revision 1 loses to the rebind.
        let read_before_rebind =
            TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open)
                .with_revision(Some(1));
        match engine
            .transition_suggestion(
                &id,
                RuleSuggestionLifecycleState::Accepted,
                Some("admin"),
                read_before_rebind,
            )
            .expect("the transition should answer")
        {
            TransitionOutcome::Refused(refused) => {
                assert_eq!(refused.current.state, RuleSuggestionLifecycleState::Open);
                assert_eq!(refused.current.revision, 2);
            }
            other => panic!("the stale revision must be refused: {other:?}"),
        }
    }

    #[test]
    fn opening_a_database_from_before_bindings_adds_the_columns_and_leaves_rows_unbound() {
        let discovery_db = TempDb::new("pre-binding-file");
        {
            let connection =
                Connection::open(&discovery_db.path).expect("discovery database should open");
            connection
                .execute_batch(
                    r#"
                    CREATE TABLE discovery_rule_suggestions (
                        id TEXT PRIMARY KEY,
                        suggestion_type TEXT NOT NULL,
                        method TEXT NOT NULL,
                        path_pattern TEXT NOT NULL,
                        principal_key TEXT NOT NULL,
                        proposed_rule_json TEXT NOT NULL,
                        rationale TEXT NOT NULL,
                        evidence_json TEXT NOT NULL,
                        state TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        transitioned_at TEXT,
                        transitioned_by TEXT,
                        source_signal_id TEXT,
                        revision INTEGER NOT NULL DEFAULT 1
                    );
                    "#,
                )
                .expect("the pre-binding table should create");
            insert_stored_baseline(&connection, "old", &["provider:test"], &["bearer_token"]);
        }

        let engine = suggestion_engine(&discovery_db.path, None);
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].id, "old");
        assert_eq!(suggestions[0].revision, 1);
        assert_eq!(suggestions[0].generation, None);

        let connection =
            Connection::open(&discovery_db.path).expect("discovery database should open");
        let mut statement = connection
            .prepare("PRAGMA table_info(discovery_rule_suggestions)")
            .expect("table info should prepare");
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .expect("table info should read")
            .collect::<Result<Vec<_>, _>>()
            .expect("table info should decode");
        for (column, _) in RULE_SUGGESTION_BINDING_COLUMNS {
            assert!(columns.iter().any(|name| name == column), "{column}");
        }
    }

    #[test]
    fn a_partial_or_malformed_stored_binding_reads_as_unbound() {
        let (discovery_db, audit_db) = seed_bound_generation_fixture(
            "malformed",
            &["/invoices", "/orders", "/refunds", "/receipts"],
        );
        let engine = suggestion_engine(&discovery_db.path, Some(&audit_db.path));
        engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("generation should succeed");
        let connection =
            Connection::open(&discovery_db.path).expect("discovery database should open");
        // Present but malformed, in columns the rebind trigger does not
        // compare: every column is non-NULL and the compared ones still
        // equal what the next run records.
        connection
            .execute(
                "UPDATE discovery_rule_suggestions SET evidence_digest = 'sha256:not-a-digest'
                 WHERE path_pattern = '/refunds/{id}'",
                [],
            )
            .expect("the binding should be damaged");
        connection
            .execute(
                "UPDATE discovery_rule_suggestions SET evidence_cutoff = 'yesterday'
                 WHERE path_pattern = '/receipts/{id}'",
                [],
            )
            .expect("the binding should be damaged");
        connection
            .execute(
                "UPDATE discovery_rule_suggestions SET evidence_digest = NULL
                 WHERE path_pattern = '/invoices/{id}'",
                [],
            )
            .expect("the binding should be damaged");
        connection
            .execute(
                "UPDATE discovery_rule_suggestions SET binding_resource_snapshot_complete = 'yes'
                 WHERE path_pattern = '/orders/{id}'",
                [],
            )
            .expect("the binding should be damaged");

        // Neither row fails the listing or reads as bound.
        let suggestions = engine.list_suggestions().expect("suggestions should query");
        assert_eq!(suggestions.len(), 4);
        assert!(suggestions
            .iter()
            .all(|suggestion| suggestion.generation.is_none()));
        // A later run against the same inputs rebinds all four: a damaged
        // binding is no binding, and is repaired even where no compared
        // column differs.
        let run = engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("regeneration should succeed");
        assert_eq!(run.rebound_count, 4, "{run:?}");
        let repaired = engine.list_suggestions().expect("suggestions should query");
        assert!(
            repaired
                .iter()
                .all(|suggestion| suggestion.revision == 2 && suggestion.generation.is_some()),
            "{repaired:?}"
        );
        // Once repaired, an unchanged run writes nothing again.
        let unchanged = engine
            .generate_bound(&empty_policy(), &binding_context('a'))
            .expect("regeneration should succeed");
        assert_eq!(unchanged.rebound_count, 0, "{unchanged:?}");
    }

    #[test]
    fn baseline_generation_reports_audit_unavailable_without_principal_fallback() {
        let discovery_db = TempDb::new("audit-unavailable-discovery");
        seed_discovery_endpoint(&discovery_db.path, "GET", "/invoices/{id}");

        let engine = suggestion_engine(&discovery_db.path, None);
        let run = engine
            .generate(&empty_policy())
            .expect("suggestion generation should succeed");

        assert!(!run.baseline.available);
        assert_eq!(
            run.baseline.omitted_reason.as_deref(),
            Some(BASELINE_AUDIT_UNAVAILABLE_REASON)
        );
        assert_eq!(run.inserted_count, 0);
        assert!(engine
            .list_suggestions()
            .expect("suggestions should query")
            .is_empty());
    }

    #[test]
    fn configure_connection_dismisses_open_legacy_baselines_only() {
        let db = TempDb::new("legacy-baseline-migration");
        let connection = Connection::open(&db.path).expect("suggestion database should open");
        configure_connection(&connection).expect("suggestion schema should configure");
        insert_stored_baseline(&connection, "missing-issuer", &[], &["bearer_token"]);
        insert_stored_baseline(&connection, "missing-auth", &["provider:test"], &[]);
        insert_stored_baseline(
            &connection,
            "mixed-auth-without-issuer",
            &[],
            &["service_token", "bearer_token"],
        );
        insert_stored_baseline(
            &connection,
            "identity-bound",
            &["provider:test"],
            &["bearer_token"],
        );
        insert_stored_baseline(&connection, "service-token-bound", &[], &["service_token"]);

        configure_connection(&connection).expect("legacy suggestion migration should run");

        for id in [
            "missing-issuer",
            "missing-auth",
            "mixed-auth-without-issuer",
        ] {
            let (state, transitioned_by) = connection
                .query_row(
                    "SELECT state, transitioned_by FROM discovery_rule_suggestions WHERE id = ?1",
                    params![id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .expect("migrated suggestion should query");
            assert_eq!(state, RULE_SUGGESTION_STATE_DISMISSED);
            assert_eq!(transitioned_by, "system:issuer-bound-migration");
        }

        for id in ["identity-bound", "service-token-bound"] {
            let safe_state = connection
                .query_row(
                    "SELECT state FROM discovery_rule_suggestions WHERE id = ?1",
                    params![id],
                    |row| row.get::<_, String>(0),
                )
                .expect("identity-bound suggestion should query");
            assert_eq!(safe_state, RULE_SUGGESTION_STATE_OPEN);
        }
    }

    #[test]
    fn transition_rejects_unbound_baseline_inserted_after_configuration() {
        let db = TempDb::new("legacy-baseline-transition");
        let store = RuleSuggestionStore::open(&db.path).expect("suggestion store should open");
        let connection = Connection::open(&db.path).expect("suggestion database should open");
        insert_stored_baseline(&connection, "unsafe-baseline", &[], &[]);

        let error = store
            .transition_suggestion(
                "unsafe-baseline",
                RuleSuggestionLifecycleState::Accepted,
                Some("reviewer"),
                TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open),
            )
            .expect_err("unbound baseline acceptance should fail closed");

        assert!(matches!(
            error,
            RuleSuggestionError::UnsafeBaselineSuggestion { ref id }
                if id == "unsafe-baseline"
        ));
        let state = connection
            .query_row(
                "SELECT state FROM discovery_rule_suggestions WHERE id = 'unsafe-baseline'",
                [],
                |row| row.get::<_, String>(0),
            )
            .expect("unsafe suggestion should query");
        assert_eq!(state, RULE_SUGGESTION_STATE_OPEN);
    }

    /// Two store handles over one file (standalone's "two replicas") taking
    /// turns on the same Open suggestion: exactly one dismiss applies, the
    /// other is refused with the winner's row, and the revision predicate
    /// refuses a stale expectation on its own.
    #[test]
    fn two_handles_dismissing_one_suggestion_get_exactly_one_winner() {
        let db = TempDb::new("suggestion-race");
        let replica_a = RuleSuggestionStore::open(&db.path).expect("first store opens");
        let replica_b = RuleSuggestionStore::open(&db.path).expect("second store opens");
        let connection = Connection::open(&db.path).expect("suggestion database should open");
        insert_stored_baseline(&connection, "raced", &["provider:test"], &["bearer_token"]);
        let from_open = TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open);

        let seeded = replica_a
            .get_suggestion("raced")
            .expect("seeded suggestion loads")
            .expect("seeded suggestion exists");
        assert_eq!(
            seeded.revision, 1,
            "a row that predates the column starts at 1"
        );

        let winner = replica_a
            .transition_suggestion(
                "raced",
                RuleSuggestionLifecycleState::Dismissed,
                Some("admin-a"),
                from_open,
            )
            .expect("first dismiss")
            .expect_applied("the first replica wins");
        assert_eq!(winner.state, RuleSuggestionLifecycleState::Dismissed);
        assert_eq!(winner.revision, 2);

        let refused = replica_b
            .transition_suggestion(
                "raced",
                RuleSuggestionLifecycleState::Dismissed,
                Some("admin-b"),
                from_open,
            )
            .expect("second dismiss")
            .expect_refused("the second replica is refused");
        assert_eq!(refused.state, RuleSuggestionLifecycleState::Dismissed);
        assert_eq!(refused.revision, 2);
        assert_eq!(
            refused.transitioned_by.as_deref(),
            Some("admin-a"),
            "the refusal carries the winner's row; nothing was overwritten"
        );

        // Acceptance requires Open too, and the revision predicate refuses
        // a stale expectation even when the state matches.
        insert_stored_baseline(&connection, "open-2", &["provider:test"], &["bearer_token"]);
        let stale = replica_b
            .transition_suggestion(
                "open-2",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-b"),
                from_open.with_revision(Some(9)),
            )
            .expect("stale accept")
            .expect_refused("a stale revision is refused");
        assert_eq!(stale.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(stale.revision, 1);
        let accepted = replica_a
            .transition_suggestion(
                "open-2",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-a"),
                from_open.with_revision(Some(1)),
            )
            .expect("exact accept")
            .expect_applied("the exact revision applies");
        assert_eq!(accepted.revision, 2);
        let too_late = replica_b
            .transition_suggestion(
                "open-2",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-b"),
                from_open,
            )
            .expect("late accept")
            .expect_refused("an accepted suggestion is not Open");
        assert_eq!(too_late.transitioned_by.as_deref(), Some("admin-a"));
        assert!(replica_a
            .transition_suggestion(
                "missing",
                RuleSuggestionLifecycleState::Dismissed,
                None,
                from_open
            )
            .expect("unknown transition")
            .is_not_found());
    }

    fn acceptance_intent(suggestion_id: &str, candidate_etag: &str) -> SuggestionAcceptanceIntent {
        SuggestionAcceptanceIntent {
            suggestion_id: suggestion_id.to_owned(),
            suggestion_revision: 1,
            candidate_etag: candidate_etag.to_owned(),
            base_etag: "\"sha256:base\"".to_owned(),
            history_floor: Some(4),
            actor: "admin-a".to_owned(),
            origin: SuggestionAcceptanceOrigin::DraftPublish,
            created_at: "2024-06-01T00:00:00Z".to_owned(),
        }
    }

    /// The standalone acceptance intent (issue #243): one pending intent per
    /// suggestion, read back exactly, completed by moving the suggestion and
    /// clearing the intent together, and dropped without touching the
    /// suggestion.
    #[test]
    fn an_acceptance_intent_completes_with_its_transition_and_is_never_replaced() {
        let db = TempDb::new("acceptance-intent");
        let store = RuleSuggestionStore::open(&db.path).expect("suggestion store should open");
        let connection = Connection::open(&db.path).expect("suggestion database should open");
        insert_stored_baseline(
            &connection,
            "intended",
            &["provider:test"],
            &["bearer_token"],
        );
        insert_stored_baseline(
            &connection,
            "dropped",
            &["provider:test"],
            &["bearer_token"],
        );

        let intent = acceptance_intent("intended", "\"sha256:candidate\"");
        store
            .record_acceptance_intent(&intent)
            .expect("the intent records");
        assert!(
            store
                .record_acceptance_intent(&acceptance_intent("intended", "\"sha256:other\""))
                .is_err(),
            "a second pending intent for one suggestion is refused, not replaced"
        );
        store
            .record_acceptance_intent(&acceptance_intent("dropped", "\"sha256:never\""))
            .expect("another suggestion's intent records");
        assert_eq!(
            store.acceptance_intents().expect("intents read"),
            vec![
                acceptance_intent("dropped", "\"sha256:never\""),
                intent.clone()
            ]
        );

        // Completion names the candidate it was recorded for.
        assert_eq!(
            store
                .complete_acceptance_intent("intended", "\"sha256:other\"")
                .expect("an unknown candidate completes nothing"),
            AcceptanceIntentCompletion::Missing
        );
        let AcceptanceIntentCompletion::Accepted(accepted) = store
            .complete_acceptance_intent("intended", "\"sha256:candidate\"")
            .expect("the intent completes")
        else {
            panic!("an open suggestion at the intent's revision is accepted");
        };
        assert_eq!(accepted.state, RuleSuggestionLifecycleState::Accepted);
        assert_eq!(accepted.revision, 2);
        assert_eq!(accepted.transitioned_by.as_deref(), Some("admin-a"));

        assert!(store
            .discard_acceptance_intent("dropped", "\"sha256:never\"")
            .expect("the intent drops"));
        assert!(store.acceptance_intents().expect("intents read").is_empty());
        let untouched = store
            .get_suggestion("dropped")
            .expect("suggestion reads")
            .expect("suggestion exists");
        assert_eq!(untouched.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(untouched.revision, 1);
    }

    /// An intent whose suggestion moved (another transition, a revision the
    /// intent did not validate, or a deleted row) never overwrites it: the
    /// intent is cleared and the suggestion left exactly as it is.
    #[test]
    fn an_acceptance_intent_never_moves_a_suggestion_it_did_not_validate() {
        let db = TempDb::new("acceptance-intent-refused");
        let store = RuleSuggestionStore::open(&db.path).expect("suggestion store should open");
        let connection = Connection::open(&db.path).expect("suggestion database should open");
        insert_stored_baseline(
            &connection,
            "dismissed",
            &["provider:test"],
            &["bearer_token"],
        );
        insert_stored_baseline(&connection, "unbound", &[], &[]);
        store
            .transition_suggestion(
                "dismissed",
                RuleSuggestionLifecycleState::Dismissed,
                Some("admin-b"),
                TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open),
            )
            .expect("dismiss")
            .expect_applied("the dismissal applies");

        for id in ["dismissed", "unbound", "deleted"] {
            store
                .record_acceptance_intent(&acceptance_intent(id, "\"sha256:candidate\""))
                .expect("the intent records");
        }
        let AcceptanceIntentCompletion::Refused(Some(current)) = store
            .complete_acceptance_intent("dismissed", "\"sha256:candidate\"")
            .expect("completion")
        else {
            panic!("a dismissed suggestion refuses the intent");
        };
        assert_eq!(current.state, RuleSuggestionLifecycleState::Dismissed);
        assert_eq!(current.transitioned_by.as_deref(), Some("admin-b"));
        let AcceptanceIntentCompletion::Refused(Some(current)) = store
            .complete_acceptance_intent("unbound", "\"sha256:candidate\"")
            .expect("completion")
        else {
            panic!("an unbound baseline refuses the intent");
        };
        assert_eq!(current.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(
            store
                .complete_acceptance_intent("deleted", "\"sha256:candidate\"")
                .expect("completion"),
            AcceptanceIntentCompletion::Refused(None)
        );
        assert!(
            store.acceptance_intents().expect("intents read").is_empty(),
            "a refused completion still clears its intent"
        );
    }

    fn suggestion_engine(
        discovery_path: &PathBuf,
        audit_path: Option<&PathBuf>,
    ) -> RuleSuggestionEngine {
        RuleSuggestionEngine::open(
            discovery_path,
            audit_path,
            RuleSuggestionConfig {
                baseline_window_hours: 876_000,
            },
        )
        .expect("suggestion engine should open")
    }

    fn empty_policy() -> Policy {
        Policy {
            schema_version: "0.1.0".to_owned(),
            id: Some("test-policy".to_owned()),
            default_action: crate::rbac::DefaultAction::Deny,
            enforcement_mode: crate::rbac::EnforcementMode::Enforce,
            roles: Default::default(),
            routes: Vec::new(),
            rules: Vec::new(),
            egress: Default::default(),
            rate_limits: Vec::new(),
            tools: Default::default(),
            identity_mappings: None,
        }
    }

    fn insert_stored_baseline(
        connection: &Connection,
        id: &str,
        issuers: &[&str],
        auth_methods: &[&str],
    ) {
        let proposed_rule = rule_suggestion_for_endpoint(
            "GET",
            &format!("/legacy/{id}"),
            PrincipalMatcher {
                roles: vec!["reader".to_owned()],
                issuers: issuers.iter().map(|issuer| (*issuer).to_owned()).collect(),
                auth_methods: auth_methods
                    .iter()
                    .map(|auth_method| (*auth_method).to_owned())
                    .collect(),
                principal_ids: Vec::new(),
            },
            RuleAction::Allow,
            RuleDispatchMatcher::contextless(),
        );
        connection
            .execute(
                r#"
                INSERT INTO discovery_rule_suggestions (
                    id, suggestion_type, method, path_pattern, principal_key,
                    proposed_rule_json, rationale, evidence_json, state,
                    created_at, updated_at, transitioned_at, transitioned_by,
                    source_signal_id
                ) VALUES (?1, 'baseline_allow', 'GET', ?2, ?3, ?4, 'legacy test', '{}',
                          'open', '2024-06-01T00:00:00Z', '2024-06-01T00:00:00Z',
                          NULL, NULL, NULL)
                "#,
                params![
                    id,
                    proposed_rule.path.as_str(),
                    format!("legacy:{id}"),
                    serde_json::to_string(&proposed_rule)
                        .expect("proposed baseline rule should serialize"),
                ],
            )
            .expect("stored baseline should insert");
    }

    fn suggestion_for<'a>(
        suggestions: &'a [RuleSuggestion],
        method: &str,
        path_pattern: &str,
        role: &str,
    ) -> &'a RuleSuggestion {
        suggestions
            .iter()
            .find(|suggestion| {
                suggestion.method == method
                    && suggestion.path_pattern == path_pattern
                    && suggestion.proposed_rule.principal.roles == vec![role.to_owned()]
            })
            .expect("matching suggestion should exist")
    }

    fn seed_discovery_endpoint(path: &PathBuf, method: &str, endpoint_template: &str) {
        let connection = Connection::open(path).expect("test discovery database should open");
        connection
            .execute_batch(
                r#"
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
                CREATE TABLE IF NOT EXISTS discovery_endpoint_routing_classifications (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    first_classified_at TEXT NOT NULL,
                    PRIMARY KEY (method, endpoint_template)
                );
                "#,
            )
            .expect("discovery schema should create");
        connection
            .execute(
                r#"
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
                ) VALUES (?1, ?2, '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z', 1, 0, 1, 1, 1, 1, '[]', 0, '2024-06-01T12:00:00Z')
                "#,
                params![method, endpoint_template],
            )
            .expect("endpoint aggregate should insert");
        connection
            .execute(
                r#"
                INSERT INTO discovery_endpoint_routing_classifications (
                    method, endpoint_template, first_classified_at
                ) VALUES (?1, ?2, '2024-06-01T11:00:00Z')
                "#,
                params![method, endpoint_template],
            )
            .expect("routing classification should insert");
    }

    fn seed_discovery_routing_context(
        path: &PathBuf,
        method: &str,
        endpoint_template: &str,
        route_host: &str,
        route_path_prefix: &str,
        upstream_origin: &str,
    ) {
        DiscoveryQueryStore::open(path).expect("query store should create routing schema");
        let connection = Connection::open(path).expect("test discovery database should open");
        connection
            .execute(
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
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1, 1, ?6)
                "#,
                params![
                    method,
                    endpoint_template,
                    route_host,
                    route_path_prefix,
                    upstream_origin,
                    "2024-06-01T12:00:00Z",
                ],
            )
            .expect("routing context should insert");
    }

    fn clear_discovery_routing_classification(
        path: &PathBuf,
        method: &str,
        endpoint_template: &str,
    ) {
        let connection = Connection::open(path).expect("test discovery database should open");
        connection
            .execute(
                r#"
                DELETE FROM discovery_endpoint_routing_classifications
                WHERE method = ?1 AND endpoint_template = ?2
                "#,
                params![method, endpoint_template],
            )
            .expect("routing classification should clear");
    }

    fn create_audit_schema(path: &PathBuf) {
        let connection = Connection::open(path).expect("test audit database should open");
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    user_agent TEXT,
                    actor_user_id TEXT,
                    actor_json TEXT,
                    payload_method TEXT,
                    payload_path TEXT,
                    payload_status INTEGER,
                    payload_matched_rule_id TEXT,
                    payload_json TEXT NOT NULL
                );
                "#,
            )
            .expect("audit schema should create");
    }

    struct SeedObservationEvent<'a> {
        event_id: &'a str,
        timestamp: &'a str,
        actor_user_id: &'a str,
        roles: &'a [&'a str],
        method: &'a str,
        request_path: &'a str,
        status: i64,
        policy_decision: Option<&'a str>,
    }

    fn insert_observation_event(path: &PathBuf, event: SeedObservationEvent<'_>) {
        let connection = Connection::open(path).expect("test audit database should open");
        let actor_json = json!({
            "user_id": event.actor_user_id,
            "issuer": "provider:test",
            "roles": event.roles,
            "auth_mode": "bearer_token"
        })
        .to_string();
        let mut payload = json!({
            "method": event.method,
            "path": event.request_path,
            "status": event.status,
            "routing_context_known": true
        });
        if let Some(policy_decision) = event.policy_decision {
            payload["policy_decision"] = json!(policy_decision);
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
                    payload_json
                ) VALUES (?1, 'http.request_observed', ?2, '0.1.0', ?3, '203.0.113.10', ?4, ?5, ?6, ?7, ?8, ?9)
                "#,
                params![
                    event.event_id,
                    event.timestamp,
                    format!("request-{}", event.event_id),
                    event.actor_user_id,
                    actor_json,
                    event.method,
                    event.request_path,
                    event.status,
                    payload_json,
                ],
            )
            .expect("observation event should insert");
    }

    fn set_observation_routing_context(
        path: &PathBuf,
        event_id: &str,
        route_host: &str,
        route_path_prefix: &str,
        upstream_origin: &str,
    ) {
        let connection = Connection::open(path).expect("test audit database should open");
        let payload_json: String = connection
            .query_row(
                "SELECT payload_json FROM audit_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .expect("observation payload should query");
        let mut payload: Value =
            serde_json::from_str(&payload_json).expect("observation payload should parse");
        payload["upstream_route_host"] = json!(route_host);
        payload["upstream_route_path_prefix"] = json!(route_path_prefix);
        payload["upstream_origin"] = json!(upstream_origin);
        connection
            .execute(
                "UPDATE audit_events SET payload_json = ?2 WHERE event_id = ?1",
                params![event_id, payload.to_string()],
            )
            .expect("observation routing context should update");
    }

    fn clear_observation_routing_classification(path: &PathBuf, event_id: &str) {
        let connection = Connection::open(path).expect("test audit database should open");
        let payload_json: String = connection
            .query_row(
                "SELECT payload_json FROM audit_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .expect("observation payload should query");
        let mut payload: Value =
            serde_json::from_str(&payload_json).expect("observation payload should parse");
        payload
            .as_object_mut()
            .expect("observation payload should be an object")
            .remove("routing_context_known");
        connection
            .execute(
                "UPDATE audit_events SET payload_json = ?2 WHERE event_id = ?1",
                params![event_id, payload.to_string()],
            )
            .expect("observation routing classification should clear");
    }

    struct SeedSignal {
        id: &'static str,
        signal_type: &'static str,
        target_kind: &'static str,
        target_identity: Value,
        evidence: Value,
        state: &'static str,
    }

    fn seed_signal(path: &PathBuf, signal: SeedSignal) {
        let connection = Connection::open(path).expect("test discovery database should open");
        crate::discovery::signals::configure_connection(&connection)
            .expect("signal schema should create");
        let target_key = match signal.target_kind {
            "endpoint" => crate::discovery::signals::endpoint_target_key(
                signal
                    .target_identity
                    .get("method")
                    .and_then(Value::as_str)
                    .expect("signal method should exist"),
                signal
                    .target_identity
                    .get("endpoint_template")
                    .and_then(Value::as_str)
                    .expect("signal endpoint template should exist"),
            ),
            _ => signal.id.to_owned(),
        };
        connection
            .execute(
                r#"
                INSERT INTO discovery_signals (
                    id,
                    signal_type,
                    target_kind,
                    target_key,
                    target_identity_json,
                    explanation,
                    evidence_json,
                    state,
                    created_at,
                    updated_at,
                    transitioned_at,
                    transitioned_by
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z', NULL, NULL)
                "#,
                params![
                    signal.id,
                    signal.signal_type,
                    signal.target_kind,
                    target_key,
                    signal.target_identity.to_string(),
                    format!("seeded {} signal", signal.signal_type),
                    signal.evidence.to_string(),
                    signal.state,
                ],
            )
            .expect("signal should insert");
    }

    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new(test_name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "greengateway-rule-suggestions-{test_name}-{}.sqlite",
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

    #[derive(Clone, Default)]
    struct CapturedLogs {
        buffer: Arc<Mutex<Vec<u8>>>,
    }

    impl CapturedLogs {
        fn contents(&self) -> String {
            let bytes = self
                .buffer
                .lock()
                .expect("captured logs should not be poisoned")
                .clone();
            String::from_utf8(bytes).expect("captured logs should be UTF-8")
        }
    }

    impl<'a> MakeWriter<'a> for CapturedLogs {
        type Writer = CapturedLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedLogWriter {
                buffer: self.buffer.clone(),
            }
        }
    }

    struct CapturedLogWriter {
        buffer: Arc<Mutex<Vec<u8>>>,
    }

    impl io::Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.buffer
                .lock()
                .map_err(|_| io::Error::other("captured logs lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
