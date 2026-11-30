//! Stored policy evidence runs (issue #243, item 20): who owns a run, the
//! refusals the run store adds to `POST /v1{ADMIN_PREFIX}/policy/evidence`,
//! and the sweeper that deletes expired runs.
//!
//! Every package that route serves is stored as a frozen run owned by the
//! caller for one hour, within the store's per-owner and per-deployment
//! caps. At a cap the new run is refused, never evicted. The store is the
//! policy history database's table standalone and migration 38's table in
//! cluster mode.
use super::*;

use storage::policy_evidence_runs::{PolicyEvidenceRunOwner, POLICY_EVIDENCE_RUN_PRUNE_BATCH};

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
