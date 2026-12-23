//! `POST /v1{ADMIN_PREFIX}/policy/simulations` (issue #243, slice 10):
//! evaluate synthetic cases against the active policy and a candidate --
//! the active policy itself, position-aware edits over it, an inline
//! document, a server-side draft the caller owns, or a version of the
//! policy history -- under the `as_authored` and `enforce_all_shadow`
//! projections, at a `terminal`, `matched` or `full` trace level.
//!
//! A simulation is a read with no side effects. It needs
//! `admin:policy:read` and `admin:policy:simulate`, both checked before the
//! body is read. A completed run emits one `policy.simulation_run` audit
//! event carrying digests, ETags and counts. The authorized HTTP handler
//! measures responses, latency and trace truncation without case labels. The
//! evaluation is the pure [`policy_simulation::run`] on a blocking thread,
//! behind a per-replica and a per-actor bound on concurrent simulations
//! and a deadline, and nothing about it touches a rate bucket, tool permit,
//! resolver or upstream. An isolated rate sequence runs on a fresh synthetic
//! bucket built from the selected lane's configured limits, and an egress case
//! is judged over the case's own hypothetical addresses by the egress client's
//! static egress lane or, on the side of a candidate whose `egress` section
//! differs, by that lane rebuilt with the candidate's section (see
//! `synthetic_resources`): both read configuration, never live state.
//!
//! The concurrency bound, [`PolicyEvaluationLimiter`], is shared with policy
//! test runs, historical replay jobs and policy analyses: each endpoint admits
//! a request only once its body is in hand, and the blocking work owns its
//! slot, so a slot counts evaluations doing work -- not uploads in flight, and
//! not work a cancelled request left running.
//!
//! So is the candidate: [`resolve_candidate`] builds it for simulations,
//! replay jobs and analyses, and test runs read their stored candidates
//! through [`draft_candidate`] and [`revision_candidate`]. A stored candidate
//! is read under the permissions the endpoint already demands, which include
//! `admin:policy:read`, the permission that reads a draft or a history
//! version directly, so naming one never reveals more than reading it would.
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

use super::*;

use policy_simulation::{
    edits::apply_edits,
    request::{parse_request, CandidateSource, SimulationRequest, StoredCandidate},
    run::{compile_pairs, simulate, SimulationError, MAX_TRACE_STAGES},
    RESULT_SCHEMA_VERSION,
};

/// Most simulations evaluating at once across this replica. A simulation is
/// CPU-only and bounded by its body, case, edit and deadline limits; this
/// bounds how many can compete with the data plane at the same moment. Over
/// the bound is `429`, never queued.
pub(super) const MAX_CONCURRENT_POLICY_SIMULATIONS: usize = 4;
/// Largest simulation request body, in bytes: room for a complete inline
/// candidate at the policy compiler's 1 MiB bound plus its cases.
pub(super) const MAX_POLICY_SIMULATION_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Largest rendered result, in bytes. A result over it is refused whole,
/// never cut short.
pub(super) const MAX_POLICY_SIMULATION_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// The wall-clock bound on one simulation's evaluation.
pub(super) const POLICY_SIMULATION_DEADLINE: Duration = Duration::from_secs(2);

fn simulation_body_limit(configured: usize) -> usize {
    configured.min(MAX_POLICY_SIMULATION_BODY_BYTES)
}

pub(super) fn policy_simulation_capabilities(configured_body_limit: usize) -> Value {
    json!({
        "request_schema": policy_simulation::SIMULATION_SCHEMA_VERSION,
        "result_schema": RESULT_SCHEMA_VERSION,
        "max_request_bytes": simulation_body_limit(configured_body_limit),
        "max_result_bytes": MAX_POLICY_SIMULATION_RESULT_BYTES,
        "max_cases": policy_simulation::request::MAX_SIMULATION_CASES,
        "max_edits": policy_simulation::edits::MAX_EDITS,
        "max_trace_stages": MAX_TRACE_STAGES,
        "max_concurrent_per_replica": MAX_CONCURRENT_POLICY_SIMULATIONS,
        // PolicyEvaluationLimiter holds one entry per issuer and subject.
        "max_concurrent_per_actor": 1,
        "evaluation_deadline_ms": POLICY_SIMULATION_DEADLINE.as_millis(),
    })
}

/// The concurrency bounds of one evaluation endpoint on one router, shared by
/// every request it serves: at most `limit` evaluations at once, and one at a
/// time per actor, so a single caller cannot hold every slot. Each route has
/// its own, so simulations, test runs, replay jobs and analyses never take
/// each other's slots.
pub(super) struct PolicyEvaluationLimiter {
    limit: usize,
    active: AtomicUsize,
    actors: Mutex<HashSet<String>>,
}

impl PolicyEvaluationLimiter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            active: AtomicUsize::new(0),
            actors: Mutex::new(HashSet::new()),
        }
    }

    /// Admit one evaluation for `actor`, or `None` when either bound is
    /// reached. The slot gives both back when it drops: at a refusal before
    /// any work started or, once [`PolicyEvaluationSlot::run_blocking`] has
    /// handed it to a blocking thread, when that work ends -- including by a
    /// panic.
    pub(super) fn try_acquire(self: &Arc<Self>, actor: String) -> Option<PolicyEvaluationSlot> {
        let limit = self.limit;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < limit).then_some(active + 1)
            })
            .ok()?;
        // The set holds owned keys only; a panic while it was held cannot
        // leave it half-updated, so a poisoned lock is still a sound set.
        let admitted = self
            .actors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(actor.clone());
        if !admitted {
            self.active.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(PolicyEvaluationSlot {
            limiter: Arc::clone(self),
            actor,
        })
    }
}

/// The key one caller's evaluations are bounded under: the canonical identity
/// authentication established, so two credentials for one subject share one
/// slot.
pub(super) fn policy_evaluation_actor(principal: &auth::Principal) -> String {
    format!(
        "{}\u{0}{}",
        principal.issuer.as_deref().unwrap_or_default(),
        principal.user_id
    )
}

pub(super) struct PolicyEvaluationSlot {
    limiter: Arc<PolicyEvaluationLimiter>,
    actor: String,
}

impl PolicyEvaluationSlot {
    /// Run `work` on a blocking thread that owns this slot.
    ///
    /// A request whose client goes away is dropped at its next `.await`, but
    /// a blocking thread it started runs to the end regardless. A slot the
    /// request held would come back at that drop, so a caller who cancelled
    /// each request once its work had started could pile evaluations onto the
    /// blocking pool far past the bound. Owned by the work, the slot comes
    /// back only when the work ends, however the request ends.
    pub(super) async fn run_blocking<T, F>(self, work: F) -> Result<T, tokio::task::JoinError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let _slot = self;
            work()
        })
        .await
    }

    /// Run one step of a longer evaluation on a blocking thread that owns
    /// this slot, and hand the slot back with the step's output, so an
    /// evaluation that alternates awaited reads with blocking work holds one
    /// slot throughout. As with [`Self::run_blocking`], a request dropped
    /// mid-step leaves the slot with the step, which gives it back when the
    /// step ends.
    pub(super) async fn run_blocking_step<T, F>(
        self,
        work: F,
    ) -> Result<(Self, T), tokio::task::JoinError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let output = work();
            (self, output)
        })
        .await
    }
}

impl Drop for PolicyEvaluationSlot {
    fn drop(&mut self) {
        self.limiter
            .actors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.actor);
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn simulation_refusal(status: StatusCode, error: &str, reason: &'static str) -> Response {
    (
        status,
        Json(json!({
            "error": error,
            "reason": reason,
        })),
    )
        .into_response()
}

fn simulation_invalid(diagnostics: &policy_testing::suite::Diagnostics) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": "policy simulation request is invalid",
            "reason": "policy_simulation_invalid",
            "diagnostics": diagnostics.diagnostics,
            "diagnostics_truncated": diagnostics.truncated,
        })),
    )
        .into_response()
}

/// The `422` a refused candidate answers, with the messages a policy write
/// refuses the same document with. Shared with historical replay.
pub(super) fn simulation_candidate_refused(errors: Vec<String>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": "candidate policy is invalid",
            "reason": "policy_candidate_invalid",
            "errors": errors,
        })),
    )
        .into_response()
}

/// The active policy, its ETag and the authority it was read under: the
/// authoritative document in cluster mode, at the revision it was read, and
/// the installed snapshot in standalone mode.
pub(super) async fn simulation_base(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
) -> ResponseResult<(rbac::Policy, String, policy_eval::PolicyAuthority)> {
    #[cfg(feature = "postgres")]
    if let Some(control_plane) = state.control_plane.as_ref() {
        return match control_plane.active().await {
            Ok(Some(active)) => Ok((
                active.policy,
                active.etag,
                policy_eval::PolicyAuthority::PostgreSql {
                    security_revision: active.security_revision,
                },
            )),
            Ok(None) => {
                tracing::error!("policy control plane has no active document");
                Err(Box::new(service_unavailable(
                    "policy control plane unavailable",
                )))
            }
            Err(error) => {
                tracing::error!(error = %error, "policy control plane read failed");
                Err(Box::new(service_unavailable(
                    "policy control plane unavailable",
                )))
            }
        };
    }
    #[cfg(not(feature = "postgres"))]
    let _ = state;
    let policy = rbac_state.current_policy();
    match policy_etag(&policy) {
        Ok(etag) => Ok((policy, etag, policy_eval::PolicyAuthority::Standalone)),
        Err(error) => {
            tracing::error!(error = %error, "failed to compute current policy ETag");
            Err(Box::new(internal_server_error(
                "policy ETag computation failed",
            )))
        }
    }
}

/// Why a request's candidate could not be built.
pub(super) enum CandidateRefusal {
    /// An edit did not apply to the base.
    Edits(policy_testing::suite::Diagnostics),
    /// The candidate is not a policy a write would accept, or not one this
    /// deployment could commit: the messages a policy write refuses it with.
    Invalid(Vec<String>),
    /// The draft or history version the request names cannot be its
    /// candidate -- missing, another owner's, expired, stale, pinned to
    /// another base, unreadable, or not a policy this build evaluates -- and
    /// the response says which, under a stable reason.
    Stored(Box<Response>),
    /// The base or a stored candidate could not be serialized.
    Internal,
}

/// A request's candidate, ready to evaluate.
pub(super) struct ResolvedCandidate {
    /// The candidate, or `None` when it is the base itself.
    pub(super) policy: Option<rbac::Policy>,
    /// The draft or history version it was read as, if it was read at all.
    pub(super) stored: Option<StoredCandidate>,
}

/// The candidate a request describes, validated exactly as a policy write
/// validates one. Shared by simulation, historical replay and analysis,
/// which take the same candidate sources; `base` and `base_etag` are the
/// active policy the request was pinned to, already checked to be live.
///
/// An inline candidate is read from its own bytes by the parser
/// `PUT .../policy` reads a body with, so a v1 document is held to the same
/// exact-source rules. An edited candidate has no bytes of its own -- it is
/// the base with the edits applied -- and is validated as the document that
/// produces. A draft or history version is read as [`draft_candidate`] and
/// [`revision_candidate`] read it. Each is then refused, as
/// `POST .../policy/validate` and a test run refuse it, when this deployment
/// could not commit its document format.
pub(super) async fn resolve_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    principal: &auth::Principal,
    base: &rbac::Policy,
    base_etag: &str,
    source: &CandidateSource,
) -> Result<ResolvedCandidate, CandidateRefusal> {
    let candidate = match source {
        CandidateSource::Active => {
            return Ok(ResolvedCandidate {
                policy: None,
                stored: None,
            })
        }
        CandidateSource::Inline(source) => {
            parse_policy_body(source.get().as_bytes()).map_err(CandidateRefusal::Invalid)?
        }
        CandidateSource::Edits(edits) => {
            let base_document = serde_json::to_value(base).map_err(|error| {
                tracing::error!(error = %error, "failed to serialize the candidate base");
                CandidateRefusal::Internal
            })?;
            let document = apply_edits(&base_document, edits, "/candidate/edits")
                .map_err(CandidateRefusal::Edits)?;
            rbac::Policy::validate_json_value(document)
                .map_err(|error| CandidateRefusal::Invalid(vec![policy_error_message(&error)]))?
        }
        CandidateSource::Draft {
            draft_id,
            draft_etag,
        } => {
            return draft_candidate(
                state, rbac_state, principal, draft_id, draft_etag, base_etag,
            )
            .await
        }
        CandidateSource::Revision { version } => {
            return revision_candidate(state, rbac_state, *version).await
        }
    };
    Ok(ResolvedCandidate {
        policy: Some(admitted_candidate(state, rbac_state, candidate)?),
        stored: None,
    })
}

/// The caller's draft `draft_id` as a candidate, read by
/// [`draft_as_candidate`] -- owner-scoped, at the strong ETag `draft_etag`,
/// pinned to `base_etag` -- and never written. The store validated the
/// candidate as it read it; it is judged again as a write of it would be
/// judged now, as draft publication judges it.
pub(super) async fn draft_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    principal: &auth::Principal,
    draft_id: &str,
    draft_etag: &str,
    base_etag: &str,
) -> Result<ResolvedCandidate, CandidateRefusal> {
    let draft = draft_as_candidate(state, principal, draft_id, draft_etag, base_etag)
        .await
        .map_err(CandidateRefusal::Stored)?;
    let candidate = revalidated(&draft.candidate)?;
    Ok(ResolvedCandidate {
        policy: Some(admitted_candidate(state, rbac_state, candidate)?),
        stored: Some(StoredCandidate::Draft {
            draft_id: draft.summary.draft_id,
            revision: draft.summary.revision,
        }),
    })
}

/// Policy history version `version` as a candidate: read from the history
/// authority -- the SQLite history in standalone mode, the immutable
/// `policy_documents` rows in cluster mode -- and validated again under this
/// build and this deployment. A version they would not accept today is
/// refused as `422 policy_revision_incompatible`, never evaluated as
/// something other than what it was.
pub(super) async fn revision_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    version: i64,
) -> Result<ResolvedCandidate, CandidateRefusal> {
    let stored = history_version(state, version)
        .await
        .map_err(CandidateRefusal::Stored)?;
    let candidate = revalidated(&stored)
        .and_then(|candidate| admitted_candidate(state, rbac_state, candidate))
        .map_err(|refusal| match refusal {
            CandidateRefusal::Invalid(errors) => {
                CandidateRefusal::Stored(Box::new(revision_incompatible(version, errors)))
            }
            refusal => refusal,
        })?;
    Ok(ResolvedCandidate {
        policy: Some(candidate),
        stored: Some(StoredCandidate::Revision { version }),
    })
}

/// A stored document as the policy validator of this build judges it.
fn revalidated(stored: &rbac::Policy) -> Result<rbac::Policy, CandidateRefusal> {
    let document = serde_json::to_value(stored).map_err(|error| {
        tracing::error!(error = %error, "failed to serialize a stored candidate");
        CandidateRefusal::Internal
    })?;
    rbac::Policy::validate_json_value(document)
        .map_err(|error| CandidateRefusal::Invalid(vec![policy_error_message(&error)]))
}

/// History version `version`'s document, as the history authority holds it.
async fn history_version(state: &PolicyAdminState, version: i64) -> ResponseResult<rbac::Policy> {
    let Some(history) = state.history_store.as_ref() else {
        return Err(Box::new(policy_history_not_configured()));
    };
    match history.get_version(version).await {
        Ok(Some(rbac::policy_history::PolicyVersion {
            policy: Some(policy),
            ..
        })) => Ok(policy),
        Ok(Some(_)) => {
            tracing::error!(version, "policy history version omitted its document");
            Err(Box::new(internal_server_error(
                "policy history query failed",
            )))
        }
        Ok(None) => Err(Box::new(simulation_refusal(
            StatusCode::NOT_FOUND,
            "the policy history has no such version",
            "policy_revision_not_found",
        ))),
        // The store validates a version's document as it reads it, so one
        // this build cannot read is incompatible, not missing or unavailable.
        Err(error) if error.kind() == storage::RepositoryErrorKind::InvalidData => {
            tracing::warn!(error = %error, version, "a policy history version is not a document this build reads");
            Err(Box::new(revision_incompatible(
                version,
                vec![
                    "the policy history version is not a policy document this build reads"
                        .to_owned(),
                ],
            )))
        }
        Err(error) => {
            tracing::error!(error = %error, version, "failed to read a policy history version as a candidate");
            Err(Box::new(simulation_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy history is unavailable",
                "policy_history_unavailable",
            )))
        }
    }
}

/// The `422` for a history version this build or deployment would not
/// accept today, with the policy validator's messages.
fn revision_incompatible(version: i64, errors: Vec<String>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": "the policy history version is not a policy this gateway accepts now",
            "reason": "policy_revision_incompatible",
            "version": version,
            "errors": errors,
        })),
    )
        .into_response()
}

/// A candidate as a result names it: its source and ETag, the number of
/// edits that made an `edits` candidate, and the draft or history version a
/// stored one was read as. Identifiers and counts only, never content.
pub(super) fn candidate_view(
    source: &str,
    etag: &str,
    edit_count: usize,
    stored: Option<&StoredCandidate>,
) -> Value {
    let mut view = serde_json::Map::new();
    view.insert("source".to_owned(), json!(source));
    view.insert("etag".to_owned(), json!(etag));
    if source == "edits" {
        view.insert("edits".to_owned(), json!(edit_count));
    }
    if let Some(stored) = stored {
        stored.describe("", &mut view);
    }
    Value::Object(view)
}

/// What a parsed candidate must also satisfy before it is evaluated: proxy
/// dispatch this deployment can serve, and a document format it can commit.
fn admitted_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    candidate: rbac::Policy,
) -> Result<rbac::Policy, CandidateRefusal> {
    if let Err(error) = rbac_state.validate_proxy_dispatch_policy(&candidate) {
        return Err(CandidateRefusal::Invalid(vec![policy_error_message(
            &error,
        )]));
    }
    if let Some(detail) = deployment_document_format_refusal(state, &candidate) {
        return Err(CandidateRefusal::Invalid(vec![detail]));
    }
    Ok(candidate)
}

async fn simulation_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    principal: &auth::Principal,
    base: &rbac::Policy,
    base_etag: &str,
    source: &CandidateSource,
) -> ResponseResult<ResolvedCandidate> {
    resolve_candidate(state, rbac_state, principal, base, base_etag, source)
        .await
        .map_err(|refusal| match refusal {
            CandidateRefusal::Edits(diagnostics) => Box::new(simulation_invalid(&diagnostics)),
            CandidateRefusal::Invalid(errors) => Box::new(simulation_candidate_refused(errors)),
            CandidateRefusal::Stored(response) => response,
            CandidateRefusal::Internal => {
                Box::new(internal_server_error("policy simulation failed"))
            }
        })
}

/// What a synthetic run of this gateway's admin API decides egress cases and
/// rate sequences by: the static egress lane the egress client decides every
/// destination by, and the global rate lanes' configured limits. Shared with
/// policy test runs.
///
/// The egress lane is recorded with the active policy's `egress` section, the
/// one this process layered. A policy judged with these resources whose
/// section is the same meets this lane; one whose section differs meets this
/// replica's environment controls with its own section layered, as a restart
/// with it would build them, and its answers are marked
/// `egress_change_requires_restart`: a policy write cannot change egress
/// without a restart, so they are never what the running gateway enforces.
///
/// The section is this replica's, while in cluster mode the simulation base
/// and the required-test gate read the authority's active document. The two
/// are equal because reconciliation refuses an authority document whose
/// section differs from the running one; the claims that edits-only
/// simulations and gate verdicts are unchanged rest on that.
pub(super) fn synthetic_resources(
    rbac_state: &middleware::rbac::RbacState,
) -> policy_testing::synthetic::SyntheticResources {
    policy_testing::synthetic::SyntheticResources {
        global_rate_lanes: rbac_state.global_rate_lanes(),
        egress: rbac_state.static_egress_policy(),
        egress_section: policy_testing::synthetic::EgressSection::Active(Arc::new(
            rbac_state.current_egress_policy(),
        )),
    }
}

struct SimulationBinding {
    base_etag: String,
    security_revision: Option<i64>,
    candidate_source: &'static str,
    candidate_etag: String,
    edit_count: usize,
    stored: Option<StoredCandidate>,
}

fn simulation_report(
    request: &SimulationRequest,
    binding: &SimulationBinding,
    resources: &policy_testing::synthetic::ResourceBinding,
    resource_snapshot: Value,
    resource_freshness: &rbac::policy_resources::ResourceFreshness,
    outcome: policy_simulation::run::SimulationOutcome,
) -> Value {
    let mut base = json!({ "source": "active", "etag": binding.base_etag });
    if let (Some(revision), Some(base)) = (binding.security_revision, base.as_object_mut()) {
        base.insert("security_revision".to_owned(), json!(revision));
    }
    let candidate = candidate_view(
        binding.candidate_source,
        &binding.candidate_etag,
        binding.edit_count,
        binding.stored.as_ref(),
    );
    // The base side's binding, with what decided the candidate side's egress
    // cases when its own section did.
    let mut synthetic_resources = json!(resources);
    if let Some(synthetic_resources) = synthetic_resources.as_object_mut() {
        if let Some(digest) = &outcome.candidate_egress_controls_digest {
            synthetic_resources
                .insert("candidate_egress_controls_digest".to_owned(), json!(digest));
        }
        if let Some(marker) = outcome.candidate_egress {
            synthetic_resources.insert("candidate_egress".to_owned(), json!(marker));
        }
    }
    json!({
        "schema_version": RESULT_SCHEMA_VERSION,
        "mode": "synthetic",
        "request_digest": request.digest,
        "evaluator": {
            "http_semantics_version": policy_eval::HTTP_SEMANTICS_VERSION,
            "http_context_version": policy_eval::CONTEXT_VERSION,
            "tool_semantics_version": policy_eval::tools::TOOL_SEMANTICS_VERSION,
            "tool_context_version": policy_eval::tools::TOOL_CONTEXT_VERSION,
            "egress_semantics_version": policy_eval::egress::EGRESS_SEMANTICS_VERSION,
            "egress_context_version": policy_eval::egress::EGRESS_CONTEXT_VERSION,
            "gateway_version": env!("CARGO_PKG_VERSION"),
        },
        "synthetic_resources": synthetic_resources,
        "resource_snapshot": resource_snapshot,
        "resource_freshness": resource_freshness,
        "base": base,
        "candidate": candidate,
        "trace": {
            "level": request.trace.as_str(),
            "max_stages": MAX_TRACE_STAGES,
            "stages_truncated": outcome.stages_truncated,
        },
        "projections": request
            .projections
            .iter()
            .map(|projection| projection.as_str())
            .collect::<Vec<_>>(),
        "not_evaluated": policy_testing::NOT_EVALUATED,
        "summary": outcome.summary,
        "cases": outcome.cases,
    })
}

fn emit_policy_simulation_run(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    request: &SimulationRequest,
    binding: &SimulationBinding,
    resource_snapshot: &rbac::policy_resources::PolicyResourceSnapshot,
    summary: &Value,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let mut payload = json!({
        "request_digest": request.digest,
        "base_etag": binding.base_etag,
        "candidate_source": binding.candidate_source,
        "candidate_etag": binding.candidate_etag,
        "edits": binding.edit_count,
        "trace": request.trace.as_str(),
        "projections": request
            .projections
            .iter()
            .map(|projection| projection.as_str())
            .collect::<Vec<_>>(),
        "cases": request.cases.len(),
        // Counts only: the summary holds no case id or value.
        "summary": summary,
        "resource_snapshot_complete": resource_snapshot.is_complete(),
        "http_semantics_version": policy_eval::HTTP_SEMANTICS_VERSION,
        "tool_semantics_version": policy_eval::tools::TOOL_SEMANTICS_VERSION,
    });
    if let Some(payload) = payload.as_object_mut() {
        if let Some(revision) = binding.security_revision {
            payload.insert("security_revision".to_owned(), json!(revision));
        }
        if let Some(digest) = resource_snapshot.digest() {
            payload.insert("resource_snapshot_digest".to_owned(), json!(digest));
        }
        // Which draft or history version, never its content.
        if let Some(stored) = &binding.stored {
            stored.describe("candidate_", payload);
        }
    }
    state.audit.emit(audit::AuditEvent::new(
        audit::event::POLICY_SIMULATION_RUN,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

pub(super) async fn policy_simulations_endpoint(
    State(state): State<PolicyAdminState>,
    Extension(limiter): Extension<Arc<PolicyEvaluationLimiter>>,
    Extension(routing): Extension<ProxyDispatchState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_SIMULATIONS_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, &principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };
    if !rbac_state.principal_has_permission(&principal, ADMIN_POLICY_SIMULATE_PERMISSION) {
        return admin_permission_denied_response(ADMIN_POLICY_SIMULATE_PERMISSION.to_owned());
    }
    let started = Instant::now();
    let response = simulate_authorized(
        &state, &routing, rbac_state, &limiter, &principal, parts, body,
    )
    .await;
    let outcome = match response.status() {
        StatusCode::OK => "completed",
        StatusCode::TOO_MANY_REQUESTS => "busy",
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => "conflict",
        status if status.is_client_error() => "refused",
        _ => "failed",
    };
    ::metrics::counter!(metrics::POLICY_SIMULATIONS_TOTAL, "outcome" => outcome).increment(1);
    ::metrics::histogram!(metrics::POLICY_SIMULATION_DURATION_SECONDS)
        .record(started.elapsed().as_secs_f64());
    response
}

/// Fills in each `gateway_routing` target from this gateway's configuration,
/// with the classification a live request with the case's path and host gets
/// (`routing::proxy_dispatch_context_middleware` and the RBAC adapter).
/// Nothing is resolved, selected or contacted.
fn derive_gateway_routing(
    cases: &mut [policy_testing::suite::SyntheticCase],
    routing: &ProxyDispatchState,
    rbac_state: &middleware::rbac::RbacState,
) {
    use policy_testing::suite::{CaseContext, SyntheticTarget};
    for case in cases {
        let CaseContext::Http { request, .. } = &mut case.context else {
            continue;
        };
        if !matches!(request.target, SyntheticTarget::GatewayRouting(_)) {
            continue;
        }
        let canonical_path = rbac_state.policy_path_for_request(&request.path);
        let target = if canonical_path != request.path {
            SyntheticTarget::McpAlias {
                canonical_path: canonical_path.to_owned(),
            }
        } else {
            // A live request's host reaches route matching in lower case.
            let host = request.host.as_deref().map(str::to_ascii_lowercase);
            routing
                .observation_context(&request.path, host.as_deref())
                .map_or(SyntheticTarget::Contextless, |facts| {
                    SyntheticTarget::ProxyDispatch(policy_eval::DispatchFacts {
                        route_id: facts.route_id,
                        route_host: facts.route_host,
                        route_path_prefix: facts.route_path_prefix,
                        upstream_origin: facts.upstream_origin,
                    })
                })
        };
        request.target = SyntheticTarget::GatewayRouting(Some(Box::new(target)));
    }
}

async fn simulate_authorized(
    state: &PolicyAdminState,
    routing: &ProxyDispatchState,
    rbac_state: &middleware::rbac::RbacState,
    limiter: &Arc<PolicyEvaluationLimiter>,
    principal: &auth::Principal,
    parts: http::request::Parts,
    body: Body,
) -> Response {
    let body_limit = simulation_body_limit(state.max_body_size);
    let body = match read_request_body(body, body_limit).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    // Admitted once the body is in hand, so a slot bounds simulations doing
    // work rather than uploads in flight.
    let Some(slot) = limiter.try_acquire(policy_evaluation_actor(principal)) else {
        return simulation_refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "too many policy simulations are in progress; retry later",
            "policy_simulation_busy",
        );
    };
    // A repeated member is refused before anything reads the body: a JSON
    // value keeps the last of two and says nothing, so the request digested
    // and simulated could differ from the one a reviewer read.
    if !policy_eval::input::has_unique_members(&body) {
        return simulation_refusal(
            StatusCode::BAD_REQUEST,
            "policy simulation body must be JSON with unique object members",
            "policy_simulation_request_invalid",
        );
    }
    let Ok(document) = serde_json::from_slice::<Value>(&body) else {
        return simulation_refusal(
            StatusCode::BAD_REQUEST,
            "policy simulation body must be JSON",
            "policy_simulation_request_invalid",
        );
    };
    let mut simulation = match parse_request(&body, &document) {
        Ok(simulation) => simulation,
        Err(diagnostics) => return simulation_invalid(&diagnostics),
    };

    let (base, base_etag, authority) = match simulation_base(state, rbac_state).await {
        Ok(base) => base,
        Err(response) => return *response,
    };
    // The pin is required and exact: a simulation describes the policy its
    // author read, or nothing. No rebase is attempted; a stale pin is the
    // same `412` a stale `If-Match` is.
    if simulation.base_etag != base_etag {
        return (
            StatusCode::PRECONDITION_FAILED,
            Json(json!({
                "error": "the active policy is no longer the one this simulation was written against",
                "reason": "policy_simulation_base_stale",
                "current_etag": base_etag,
            })),
        )
            .into_response();
    }
    let ResolvedCandidate {
        policy: candidate,
        stored,
    } = match simulation_candidate(
        state,
        rbac_state,
        principal,
        &base,
        &base_etag,
        &simulation.candidate,
    )
    .await
    {
        Ok(candidate) => candidate,
        Err(response) => return *response,
    };
    let candidate_etag = match candidate.as_ref().map(policy_etag) {
        None => base_etag.clone(),
        Some(Ok(etag)) => etag,
        Some(Err(error)) => {
            tracing::error!(error = %error, "failed to compute candidate policy ETag");
            return internal_server_error("policy ETag computation failed");
        }
    };
    let binding = SimulationBinding {
        base_etag,
        security_revision: match authority {
            policy_eval::PolicyAuthority::PostgreSql { security_revision } => {
                Some(security_revision)
            }
            policy_eval::PolicyAuthority::Standalone => None,
        },
        candidate_source: simulation.candidate.as_str(),
        candidate_etag,
        edit_count: match &simulation.candidate {
            CandidateSource::Edits(edits) => edits.len(),
            _ => 0,
        },
        stored,
    };

    // The policy resources this simulation is reported against, read as an
    // analysis reads them. A second read after evaluation says only whether
    // they changed meanwhile; the first is the one reported.
    let resource_snapshot =
        rbac::policy_resources::PolicyResourceSnapshot::of(&rbac_state.policy_resource_view());
    let resources = synthetic_resources(rbac_state);
    let resource_binding = resources.binding();
    derive_gateway_routing(&mut simulation.cases, routing, rbac_state);
    let simulation = Arc::new(simulation);
    let evaluated = Arc::clone(&simulation);
    // The blocking thread owns the slot, so a request dropped mid-evaluation
    // keeps its slot until the evaluation it started has ended. The deadline
    // starts before compilation, so compiling counts against it, and no case
    // is decided once it has passed.
    let outcome = match slot
        .run_blocking(move || {
            let deadline = Instant::now() + POLICY_SIMULATION_DEADLINE;
            let pairs = compile_pairs(&base, authority, candidate.as_ref(), &evaluated.projections)
                .map_err(|error| {
                    tracing::error!(
                        error = ?error,
                        "policy under simulation could not be compiled"
                    );
                    SimulationError::Internal("compile_failed")
                })?;
            simulate(
                &pairs,
                &evaluated.cases,
                evaluated.trace,
                &resources,
                deadline,
            )
        })
        .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(SimulationError::CaseRefused { pointer, code })) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "the evaluator refused a simulated case",
                    "reason": "policy_simulation_case_refused",
                    "pointer": pointer,
                    "code": code,
                })),
            )
                .into_response();
        }
        Ok(Err(SimulationError::DeadlineExceeded)) => {
            return simulation_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "the policy simulation did not finish within its deadline; simulate fewer cases",
                "policy_simulation_deadline_exceeded",
            );
        }
        // A policy the kernel will not compile, an evaluator invariant
        // failure, or a run that did not finish is a failed simulation: no
        // partial result and nothing that could read as an answer.
        Ok(Err(SimulationError::Internal(code))) => {
            tracing::error!(code, "policy simulation failed");
            return internal_server_error("policy simulation failed");
        }
        Err(error) => {
            tracing::error!(error = %error, "policy simulation did not complete");
            return internal_server_error("policy simulation failed");
        }
    };
    let live_snapshot =
        rbac::policy_resources::PolicyResourceSnapshot::of(&rbac_state.policy_resource_view());
    let resource_freshness = resource_snapshot.freshness_against(&live_snapshot);
    let reported_snapshot = match serde_json::to_value(&resource_snapshot) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::error!(error = %error, "failed to serialize the policy resource snapshot");
            return internal_server_error("policy simulation result could not be rendered");
        }
    };
    let truncated = outcome.stages_truncated;
    let summary = outcome.summary.clone();
    let report = simulation_report(
        &simulation,
        &binding,
        &resource_binding,
        reported_snapshot,
        &resource_freshness,
        outcome,
    );
    let body = match serde_json::to_vec(&report) {
        Ok(body) => body,
        Err(error) => {
            tracing::error!(error = %error, "failed to serialize policy simulation result");
            return internal_server_error("policy simulation result could not be rendered");
        }
    };
    if body.len() > MAX_POLICY_SIMULATION_RESULT_BYTES {
        return simulation_refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the policy simulation result exceeds its size bound; simulate fewer cases or a lower trace level",
            "policy_simulation_result_too_large",
        );
    }
    if truncated {
        ::metrics::counter!(metrics::POLICY_SIMULATION_TRACES_TRUNCATED_TOTAL).increment(1);
    }
    emit_policy_simulation_run(
        state,
        &parts,
        principal,
        &simulation,
        &binding,
        &resource_snapshot,
        &summary,
    );
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}
