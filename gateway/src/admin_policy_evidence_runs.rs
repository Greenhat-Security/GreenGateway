//! Stored policy evidence runs (issue #243, item 20): who owns a run, the
//! refusals the run store adds to `POST /v1{ADMIN_PREFIX}/policy/evidence`,
//! `GET /v1{ADMIN_PREFIX}/policy/evidence`, which lists the caller's
//! unexpired runs as metadata, `GET /v1{ADMIN_PREFIX}/policy/evidence/{id}`,
//! which serves a run to its owner again, and the sweeper that deletes
//! expired runs.
//!
//! Every package the export serves is stored as a frozen run owned by the
//! caller for one hour, within the store's per-owner and per-deployment
//! caps. At a cap the new run is refused, never evicted. The store is the
//! policy history database's table standalone and migration 38's table in
//! cluster mode.
//!
//! A fetch keeps the export's rules: authorization before any read, the
//! permissions of each section the stored package holds, owner scope (a run
//! the caller does not own is the same `404` as one nobody holds, expired or
//! not), no expired run ever served, and the package released only once its
//! `policy.evidence_retrieved` event is accepted. Every answer after the
//! `401` is `Cache-Control: no-store`.
use super::*;

use storage::policy_evidence_runs::{
    is_policy_evidence_run_id, is_policy_evidence_run_owner, EvidenceRunSections,
    PolicyEvidenceRunOwner, PolicyEvidenceRunRecord, PolicyEvidenceRunSummary,
    POLICY_EVIDENCE_RUN_PRUNE_BATCH,
};

/// How often the sweeper deletes a batch of expired runs. Reads judge expiry
/// on the store's clock themselves, so this bounds only how long an expired
/// row occupies space.
pub(super) const POLICY_EVIDENCE_RUN_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// The run owner a principal is: its canonical issuer (empty when it has
/// none) and its subject, exactly as a draft's owner is.
pub(super) fn policy_evidence_run_owner(principal: &auth::Principal) -> PolicyEvidenceRunOwner {
    PolicyEvidenceRunOwner {
        issuer: principal
            .issuer
            .as_deref()
            .and_then(auth::principal::canonical_issuer)
            .unwrap_or_default(),
        subject: principal.user_id.clone(),
    }
}

/// `503` when no run can be stored or read: no store is configured, no
/// identifier could be generated, the owner cannot be stored, or the store
/// failed.
pub(super) fn policy_evidence_runs_unavailable() -> Response {
    evidence_refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "policy evidence runs are unavailable",
        "policy_evidence_runs_unavailable",
    )
}

/// `429` when the caller already holds the per-owner maximum of runs.
pub(super) fn policy_evidence_run_owner_quota_exceeded(
    limits: storage::policy_evidence_runs::PolicyEvidenceRunLimits,
) -> Response {
    evidence_run_cap_refusal(
        "this principal already holds the maximum number of policy evidence runs",
        "policy_evidence_run_owner_quota_exceeded",
        "max_evidence_runs_per_owner",
        limits.max_per_owner,
    )
}

/// `429` when the deployment already holds its maximum of runs.
pub(super) fn policy_evidence_run_deployment_quota_exceeded(
    limits: storage::policy_evidence_runs::PolicyEvidenceRunLimits,
) -> Response {
    evidence_run_cap_refusal(
        "the deployment already holds the maximum number of policy evidence runs",
        "policy_evidence_run_deployment_quota_exceeded",
        "max_evidence_runs",
        limits.max_total,
    )
}

fn evidence_run_cap_refusal(
    error: &str,
    reason: &'static str,
    member: &'static str,
    limit: usize,
) -> Response {
    let mut body = json!({
        "error": error,
        "reason": reason,
    });
    body[member] = json!(limit);
    (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response()
}

/// Delete expired runs every [`POLICY_EVIDENCE_RUN_SWEEP_INTERVAL`] until
/// the lifecycle cancels background work or the store is dropped. Without a
/// Tokio runtime there is nothing to spawn on, and nothing is spawned.
pub(super) fn spawn_policy_evidence_run_sweeper(
    store: &Arc<dyn storage::PolicyEvidenceRunStore>,
    lifecycle: &GatewayLifecycle,
) {
    let _ = spawn_policy_evidence_run_sweeper_every(
        store,
        lifecycle,
        POLICY_EVIDENCE_RUN_SWEEP_INTERVAL,
    );
}

/// [`spawn_policy_evidence_run_sweeper`] at `interval`; a handle on the
/// task, or `None` when no runtime is running.
pub(super) fn spawn_policy_evidence_run_sweeper_every(
    store: &Arc<dyn storage::PolicyEvidenceRunStore>,
    lifecycle: &GatewayLifecycle,
    interval: Duration,
) -> Option<tokio::task::AbortHandle> {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return None;
    };
    // Held weakly, so a dropped router does not keep the store, or the
    // history database it holds open, alive.
    let store = Arc::downgrade(store);
    let stop = lifecycle.background_cancellation();
    let batch = u32::try_from(POLICY_EVIDENCE_RUN_PRUNE_BATCH).unwrap_or(u32::MAX);
    let task = runtime.spawn(async move {
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(interval) => {}
            }
            let Some(store) = store.upgrade() else {
                break;
            };
            // A failed batch is retried on the next tick; reads never serve
            // an expired run whether or not it was deleted.
            if let Err(error) = store.delete_expired(batch).await {
                tracing::warn!(error = %error, "failed to delete expired policy evidence runs");
            }
        }
    });
    let handle = task.abort_handle();
    lifecycle.register_background_task(task);
    Some(handle)
}

/// `404` for a malformed id, an id nobody holds and another owner's run
/// alike, expired or not.
fn policy_evidence_run_not_found() -> Response {
    evidence_refusal(
        StatusCode::NOT_FOUND,
        "policy evidence run was not found",
        "policy_evidence_run_not_found",
    )
}

/// The permissions a stored run's sections add to the two every package
/// needs: the mapping the export checks its request against.
fn stored_section_permissions(sections: &EvidenceRunSections) -> Vec<&'static str> {
    let mut permissions = Vec::new();
    if sections.tests || sections.simulation || sections.replay {
        permissions.push(ADMIN_POLICY_SIMULATE_PERMISSION);
    }
    if sections.replay {
        permissions.push(ADMIN_AUDIT_READ_PERMISSION);
    }
    if sections.analysis {
        permissions.push(ADMIN_POLICY_ANALYZE_PERMISSION);
    }
    permissions
}

fn rfc3339_from_unix(seconds: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// The `policy.evidence_retrieved` record of one fetch: identifiers,
/// digests, flags and sizes, never the package.
fn retrieved_event(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    record: &PolicyEvidenceRunRecord,
) -> audit::AuditEvent {
    let summary = &record.summary;
    let mut payload = json!({
        "run_id": summary.run_id,
        "candidate_kind": summary.candidate_kind,
        "policy_etag": summary.policy_etag,
        "request_digest": summary.request_digest,
        "report_digest": summary.report_digest,
        "package_digest": summary.package_digest,
        "completeness": if summary.complete { "complete" } else { "incomplete" },
        "tests_included": summary.sections.tests,
        "simulation_included": summary.sections.simulation,
        "analysis_included": summary.sections.analysis,
        "replay_included": summary.sections.replay,
        "package_bytes": summary.package_bytes,
        "created_at": rfc3339_from_unix(summary.created_at),
        "expires_at": rfc3339_from_unix(summary.expires_at),
    });
    if let Some(payload) = payload.as_object_mut() {
        if let Some(version) = summary.publication_version {
            payload.insert("publication_version".to_owned(), json!(version));
        }
        if let Some(draft_id) = &summary.draft_id {
            payload.insert("draft_id".to_owned(), json!(draft_id));
            payload.insert("draft_revision".to_owned(), json!(summary.draft_revision));
        }
    }
    audit::AuditEvent::new(
        audit::event::POLICY_EVIDENCE_RETRIEVED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        payload,
    )
}

/// One listed run: [`retrieved_event`]'s names, its four section flags as
/// one `sections` object, and neither the request nor the package digest.
/// `None` when a time cannot be rendered.
fn listed_run(summary: &PolicyEvidenceRunSummary) -> Option<Value> {
    let mut run = json!({
        "run_id": summary.run_id,
        "candidate_kind": summary.candidate_kind,
        "policy_etag": summary.policy_etag,
        "report_digest": summary.report_digest,
        "completeness": if summary.complete { "complete" } else { "incomplete" },
        "sections": {
            "tests": summary.sections.tests,
            "simulation": summary.sections.simulation,
            "analysis": summary.sections.analysis,
            "replay": summary.sections.replay,
        },
        "package_bytes": summary.package_bytes,
        "created_at": rfc3339_from_unix(summary.created_at)?,
        "expires_at": rfc3339_from_unix(summary.expires_at)?,
    });
    let members = run.as_object_mut()?;
    if let Some(version) = summary.publication_version {
        members.insert("publication_version".to_owned(), json!(version));
    }
    if let Some(draft_id) = &summary.draft_id {
        members.insert("draft_id".to_owned(), json!(draft_id));
        members.insert("draft_revision".to_owned(), json!(summary.draft_revision));
    }
    Some(run)
}

/// `GET .../policy/evidence`: the caller's unexpired stored runs, newest
/// first as the store orders them, as metadata only (never a package), and
/// the caps that apply. A list is not audited, as the draft and suppression
/// lists are not; each fetch of a run is.
pub(super) async fn policy_evidence_runs_list_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_EVIDENCE_ADMIN_ROUTE);

    let Some(principal) = request.extensions().get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let mut response = list_policy_evidence_runs(&state, &principal).await;
    // Every answer from here on, the refusals included: none may be kept.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn list_policy_evidence_runs(
    state: &PolicyAdminState,
    principal: &auth::Principal,
) -> Response {
    let rbac_state = match authorized_policy_state(state, principal, ADMIN_POLICY_READ_PERMISSION) {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };
    if !rbac_state.principal_has_permission(principal, ADMIN_POLICY_EVIDENCE_READ_PERMISSION) {
        return admin_permission_denied_response(ADMIN_POLICY_EVIDENCE_READ_PERMISSION.to_owned());
    }
    let Some(store) = state.evidence_run_store.as_ref() else {
        return policy_evidence_runs_unavailable();
    };
    // The caps a POST is refused at, under the names of its `429` members.
    // The deployment's own count is never sent.
    let limits = store.limits();
    let limits = json!({
        "ttl_seconds": limits.ttl_secs,
        "max_evidence_runs_per_owner": limits.max_per_owner,
        "max_evidence_runs": limits.max_total,
    });
    // An owner the store cannot hold (an empty, NUL-bearing or over-long
    // subject) can never own a run: nothing is listed, on both backends,
    // without asking the store.
    let owner = policy_evidence_run_owner(principal);
    if !is_policy_evidence_run_owner(&owner) {
        return (
            StatusCode::OK,
            Json(json!({ "runs": [], "limits": limits })),
        )
            .into_response();
    }
    // Owner-scoped and unexpired on the store's clock. Section permissions
    // are not re-checked: the list holds only what the owner's own export
    // answered, and a fetch re-checks them.
    let summaries = match store.list(&owner).await {
        Ok(summaries) => summaries,
        Err(error) => {
            tracing::error!(error = %error, "policy evidence runs could not be listed");
            return policy_evidence_runs_unavailable();
        }
    };
    let mut runs = Vec::with_capacity(summaries.len());
    for summary in &summaries {
        let Some(run) = listed_run(summary) else {
            tracing::error!("a policy evidence run timestamp is outside the representable range");
            return internal_server_error("policy evidence runs could not be rendered");
        };
        runs.push(run);
    }
    (
        StatusCode::OK,
        Json(json!({ "runs": runs, "limits": limits })),
    )
        .into_response()
}

/// `GET .../policy/evidence/{id}`: the caller's stored run, the same bytes
/// and headers its export was answered with.
pub(super) async fn policy_evidence_run_get_endpoint(
    State(state): State<PolicyAdminState>,
    Path(run_id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_EVIDENCE_RUN_ADMIN_ROUTE);

    let (parts, _) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let mut response = fetch_policy_evidence_run(&state, &parts, &principal, &run_id).await;
    // Every answer from here on, the refusals included: none may be kept.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The caller's unexpired run, once they hold the two permissions every
/// package needs, `also` when given, and those of the package's sections.
pub(super) async fn owned_policy_evidence_run(
    state: &PolicyAdminState,
    principal: &auth::Principal,
    run_id: &str,
    also: Option<&'static str>,
) -> ResponseResult<PolicyEvidenceRunRecord> {
    let rbac_state = match authorized_policy_state(state, principal, ADMIN_POLICY_READ_PERMISSION) {
        Ok(rbac_state) => rbac_state,
        Err(error) => return Err(Box::new(policy_admin_authz_error_response(error))),
    };
    let denied = |permission: &str| {
        Err(Box::new(admin_permission_denied_response(
            permission.to_owned(),
        )))
    };
    for permission in [Some(ADMIN_POLICY_EVIDENCE_READ_PERMISSION), also]
        .into_iter()
        .flatten()
    {
        if !rbac_state.principal_has_permission(principal, permission) {
            return denied(permission);
        }
    }
    let Some(store) = state.evidence_run_store.as_ref() else {
        return Err(Box::new(policy_evidence_runs_unavailable()));
    };
    // A malformed id never reaches the store.
    if !is_policy_evidence_run_id(run_id) {
        return Err(Box::new(policy_evidence_run_not_found()));
    }
    // An owner the store cannot hold (an empty, NUL-bearing or over-long
    // subject) can never own a run: the same `404` as any missing run, on
    // both backends, without asking the store.
    let owner = policy_evidence_run_owner(principal);
    if !is_policy_evidence_run_owner(&owner) {
        return Err(Box::new(policy_evidence_run_not_found()));
    }
    // Owner-scoped: another owner's run is not found, expired or not.
    let record = match store.get(&owner, run_id).await {
        Ok(Some(record)) => record,
        Ok(None) => return Err(Box::new(policy_evidence_run_not_found())),
        Err(error) => {
            tracing::error!(error = %error, "a policy evidence run could not be read");
            return Err(Box::new(policy_evidence_runs_unavailable()));
        }
    };
    // Judged on the store's clock when the row was read, so an expired run
    // is never served whether or not the sweeper has deleted it.
    if record.summary.expired {
        return Err(Box::new(evidence_refusal(
            StatusCode::GONE,
            "policy evidence run has expired",
            "policy_evidence_run_expired",
        )));
    }
    // Nobody reads through a stored package what they could not read
    // directly: each stored section's permission, as the export checks it.
    for permission in stored_section_permissions(&record.summary.sections) {
        if !rbac_state.principal_has_permission(principal, permission) {
            return denied(permission);
        }
    }
    Ok(record)
}

async fn fetch_policy_evidence_run(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    run_id: &str,
) -> Response {
    let record = match owned_policy_evidence_run(state, principal, run_id, None).await {
        Ok(record) => record,
        Err(response) => return *response,
    };

    // Released only once the retrieval is on the record.
    let receipt = state
        .audit
        .record(retrieved_event(state, parts, principal, &record));
    if let Err(error) = state.audit.confirm(receipt).await {
        tracing::error!(error = %error, run_id = %run_id, "a policy evidence retrieval was not recorded; the package is withheld");
        return evidence_refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "the evidence retrieval could not be recorded; no package was released",
            "policy_evidence_audit_unavailable",
        );
    }
    let PolicyEvidenceRunRecord { summary, package } = record;
    evidence_package_response(&summary, package)
}
