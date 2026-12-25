//! A second person's approval of every policy change: with
//! `POLICY_APPROVAL_REQUIRED=true`, a policy change is committed only when
//! somebody other than the person who asked for it has approved exactly that
//! change.
//!
//! Every publication the policy API makes asks [`admit_policy_approval`] as
//! the last thing before its write, under the policy write lock and after
//! every other check: `commit_policy_mutation`, which `PUT .../policy`,
//! rollback, rule create, update, delete and reorder, a draft publication, a
//! standalone suggestion acceptance and an activated configuration change
//! commit through, and the cluster-mode suggestion acceptance, which commits
//! inside the suggestion's transaction. A configuration change that is only
//! staged is refused when it touches the policy
//! ([`refuse_staged_policy_change`]), because the next start would serve it
//! without passing here.
//!
//! The rules it keeps:
//!
//! - **Fail closed.** No approval, or no store to ask, means nothing is
//!   written.
//! - **An approval is for one replacement.** It names the live policy's ETag
//!   and the candidate's. Any other change to the policy leaves it unusable.
//! - **It is used once.** The gate claims it before the commit and puts it
//!   back only when the commit wrote nothing.
//! - **Two people.** The person who asks and the person who approves are
//!   signed-in principals with an issuer, and differ in issuer or subject;
//!   the store and its table refuse anything else. A service token or client
//!   certificate can neither ask nor approve, since whoever can issue one
//!   could be both people. Either may publish a change that is approved.
//! - **Asking is trying.** A signed-in person's change that needs approval is
//!   refused with `409 policy_approval_required` and filed as a request, with
//!   the candidate, in the same step. Once it is approved, sending the same
//!   change again commits it, and so does `POST
//!   .../policy/approvals/{id}/publish`, which commits the stored candidate.
//!
//! A change that leaves the policy as it is needs no approval. An edit of
//! `POLICY_FILE` or the environment, a restart and `import-standalone` are
//! the operator of the host's, and are not gated.
use super::*;

use storage::policy_approvals::{
    is_policy_approval_id, NewPolicyApproval, PolicyApprovalDecision, PolicyApprovalPerson,
    PolicyApprovalRecord, PolicyApprovalRequested, PolicyApprovalState, PolicyApprovalSummary,
    POLICY_APPROVAL_ID_PREFIX,
};
use storage::policy_drafts::MAX_POLICY_DRAFT_CANDIDATE_BYTES;

/// The stable reason of a publication no second person has approved.
pub(super) const POLICY_APPROVAL_REQUIRED_REASON: &str = "policy_approval_required";
/// The stable reason when the approvals cannot be read or written.
pub(super) const POLICY_APPROVALS_UNAVAILABLE_REASON: &str = "policy_approvals_unavailable";
/// The stable reason of a staged configuration change that touches the
/// policy.
pub(super) const POLICY_APPROVAL_STAGE_REASON: &str = "policy_approval_stage_refused";

/// Why a request about an approval was refused. Each has a stable `reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyApprovalRefusal {
    Unavailable,
    NotFound,
    Expired,
    /// The request was already rejected, withdrawn or published, or is not
    /// in the state the decision needs.
    Closed,
    /// It is not approved yet, so it cannot be published.
    NotApproved,
    /// The live policy is no longer the one it was asked against.
    Stale,
    /// The caller asked for this change, so cannot approve or reject it.
    OwnRequest,
    /// Only the person who asked can withdraw it.
    NotRequester,
    /// The caller is not a signed-in person.
    PersonRequired,
}

impl PolicyApprovalRefusal {
    fn status(self) -> StatusCode {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Expired => StatusCode::GONE,
            Self::Closed | Self::NotApproved | Self::Stale => StatusCode::CONFLICT,
            Self::OwnRequest | Self::NotRequester | Self::PersonRequired => StatusCode::FORBIDDEN,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => POLICY_APPROVALS_UNAVAILABLE_REASON,
            Self::NotFound => "policy_approval_not_found",
            Self::Expired => "policy_approval_expired",
            Self::Closed => "policy_approval_closed",
            Self::NotApproved => "policy_approval_not_approved",
            Self::Stale => "policy_approval_stale",
            Self::OwnRequest => "policy_approval_own_request",
            Self::NotRequester => "policy_approval_not_requester",
            Self::PersonRequired => "policy_approval_person_required",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "policy approvals are unavailable; nothing was written",
            Self::NotFound => "policy approval request was not found",
            Self::Expired => "policy approval request has expired; ask again",
            Self::Closed => "policy approval request is already closed",
            Self::NotApproved => "this policy change is not approved yet",
            Self::Stale => {
                "the live policy changed after this approval was asked for; make the change again on the current policy"
            }
            Self::OwnRequest => {
                "you asked for this policy change, so another person has to decide it"
            }
            Self::NotRequester => "only the person who asked for this policy change can withdraw it",
            Self::PersonRequired => {
                "only a signed-in person can decide a policy change; a service token or client certificate cannot"
            }
        }
    }

    fn response(self) -> Response {
        (
            self.status(),
            Json(json!({ "error": self.message(), "reason": self.reason() })),
        )
            .into_response()
    }
}

/// `POST .../policy/approvals/{id}/decision`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyApprovalDecisionRequest {
    decision: RequestedDecision,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestedDecision {
    Approve,
    Reject,
    Withdraw,
}

/// A request as the API shows it. `policy`, the candidate, is omitted from
/// listings.
#[derive(Serialize)]
struct PolicyApprovalView<'a> {
    approval_id: &'a str,
    state: PolicyApprovalState,
    action: &'a str,
    requested_by: &'a PolicyApprovalPerson,
    decided_by: Option<&'a PolicyApprovalPerson>,
    base_etag: &'a str,
    candidate_etag: &'a str,
    created_at: String,
    decided_at: Option<String>,
    published_at: Option<String>,
    expires_at: String,
    /// Whether the live policy is no longer the one the change was asked
    /// against, so that the request can no longer be approved or published.
    stale: bool,
    /// Whether the caller is the person who asked.
    requested_by_caller: bool,
    /// Whether the caller may approve or reject it, were it open.
    caller_may_decide: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a rbac::Policy>,
}

#[derive(Serialize)]
struct PolicyApprovalListView<'a> {
    /// `POLICY_APPROVAL_REQUIRED`.
    required: bool,
    approvals: Vec<PolicyApprovalView<'a>>,
}

/// The person a principal is, or `None` for anything but a signed-in
/// principal whose issuer is known.
fn approval_person(principal: &auth::Principal) -> Option<PolicyApprovalPerson> {
    if !matches!(
        principal.auth_method,
        auth::AuthMethod::Cookie | auth::AuthMethod::Bearer
    ) || principal.user_id.is_empty()
    {
        return None;
    }
    let issuer = principal
        .issuer
        .as_deref()
        .and_then(auth::principal::canonical_issuer)
        .filter(|issuer| !issuer.is_empty())?;
    Some(PolicyApprovalPerson {
        issuer,
        subject: principal.user_id.clone(),
    })
}

/// A fresh identifier from operating-system randomness, or `None` when the
/// operating system cannot supply it.
fn new_policy_approval_id() -> Option<String> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).ok()?;
    Some(format!(
        "{POLICY_APPROVAL_ID_PREFIX}{}",
        hex::encode(random)
    ))
}

fn store_failed(error: &storage::RepositoryError) -> Response {
    tracing::error!(error = %error, "policy approval store failed");
    PolicyApprovalRefusal::Unavailable.response()
}

/// Take the approval of exactly this change, or refuse the publication and
/// file the request for one. `Ok(None)` when approval is not required or the
/// candidate is the live policy. The caller commits next, and gives the
/// approval back with [`release_policy_approval`] when the commit wrote
/// nothing.
pub(super) async fn admit_policy_approval(
    request: PublicationRequest<'_>,
    live_etag: &str,
    candidate: &rbac::Policy,
    diff_summary: &Value,
    resource_snapshot_digest: Option<&str>,
) -> Result<Option<PolicyApprovalSummary>, PolicyMutationFailure> {
    if !request.state.policy_approval_required {
        return Ok(None);
    }
    let action = diff_summary.get("action").and_then(Value::as_str);
    let refuse = |refusal: PolicyCommitRefusal, response: Response| {
        emit_policy_publication_refused(
            request.state,
            request.parts,
            request.principal,
            PolicyPublicationRefusal {
                action,
                codes: &[commit_refusal_reason(refusal)],
                policy_etag: live_etag,
                resource_snapshot_digest,
                required_tests: None,
            },
        );
        PolicyMutationFailure::Refused(refusal, Box::new(response))
    };
    let unavailable = |response| refuse(PolicyCommitRefusal::ApprovalsUnavailable, response);
    let candidate_etag = policy_etag(candidate).map_err(|error| {
        tracing::error!(error = %error, "failed to compute a candidate policy ETag");
        unavailable(PolicyApprovalRefusal::Unavailable.response())
    })?;
    if candidate_etag == live_etag {
        return Ok(None);
    }
    let Some(store) = request.state.approval_store.as_ref() else {
        tracing::error!("policy approval is required, but no approval store is configured");
        return Err(unavailable(PolicyApprovalRefusal::Unavailable.response()));
    };
    let required = |response| refuse(PolicyCommitRefusal::ApprovalRequired, response);
    match store
        .claim(live_etag, &candidate_etag, request.approval_id)
        .await
    {
        Ok(Some(approval)) => return Ok(Some(approval)),
        // The named request was settled since it was read.
        Ok(None) if request.approval_id.is_some() => {
            return Err(required(PolicyApprovalRefusal::Closed.response()))
        }
        Ok(None) => {}
        Err(error) => return Err(unavailable(store_failed(&error))),
    }

    let Some(person) = approval_person(request.principal) else {
        return Err(required(approval_required_response(
            "this deployment requires a second person's approval of a policy change, and only a signed-in person can ask for it; nothing was written",
            None,
        )));
    };
    match serde_json::to_vec(candidate) {
        Ok(bytes) if bytes.len() <= MAX_POLICY_DRAFT_CANDIDATE_BYTES => {}
        _ => {
            return Err(required(
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "this policy is too large to be sent for approval; nothing was written",
                        "reason": "policy_approval_too_large",
                        "approval": null,
                        "max_candidate_bytes": MAX_POLICY_DRAFT_CANDIDATE_BYTES,
                    })),
                )
                    .into_response(),
            ))
        }
    }
    let Some(approval_id) = new_policy_approval_id() else {
        tracing::error!("the operating system could not supply a policy approval identifier");
        return Err(unavailable(PolicyApprovalRefusal::Unavailable.response()));
    };
    let requested = store
        .request(NewPolicyApproval {
            approval_id: &approval_id,
            requested_by: &person,
            action: action.unwrap_or("policy_changed"),
            base_etag: live_etag,
            candidate,
        })
        .await;
    let quota = |message: &str, max: usize| {
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": message,
                "reason": "policy_approval_quota_exceeded",
                "approval": null,
                "max_open_requests": max,
            })),
        )
            .into_response()
    };
    let filed = match requested {
        Ok(PolicyApprovalRequested::Created(filed)) => {
            emit_approval_event(
                request.state,
                request.parts,
                request.principal,
                audit::event::POLICY_APPROVAL_REQUESTED,
                &filed,
            );
            filed
        }
        Ok(PolicyApprovalRequested::Existing(filed)) => filed,
        Ok(PolicyApprovalRequested::PersonQuotaExceeded) => {
            return Err(required(quota(
                "you already have the most open approval requests one person may have; withdraw one first",
                store.limits().max_per_person,
            )))
        }
        Ok(PolicyApprovalRequested::DeploymentQuotaExceeded) => {
            return Err(required(quota(
                "this deployment already has the most open approval requests it may have",
                store.limits().max_total,
            )))
        }
        Err(error) => return Err(unavailable(store_failed(&error))),
    };
    let Some(expires_at) = rfc3339_from_unix(filed.expires_at) else {
        return Err(unavailable(PolicyApprovalRefusal::Unavailable.response()));
    };
    Err(required(approval_required_response(
        "this policy change needs a second person's approval; it was sent for approval and nothing was written",
        Some(json!({
            "approval_id": filed.approval_id,
            "state": filed.state,
            "base_etag": filed.base_etag,
            "candidate_etag": filed.candidate_etag,
            "expires_at": expires_at,
        })),
    )))
}

fn approval_required_response(message: &str, approval: Option<Value>) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": message,
            "reason": POLICY_APPROVAL_REQUIRED_REASON,
            "approval": approval,
        })),
    )
        .into_response()
}

/// Give back an approval whose commit wrote nothing. When that fails the
/// approval stays used, and the change has to be approved again.
pub(super) async fn release_policy_approval(
    state: &PolicyAdminState,
    approval: &PolicyApprovalSummary,
) {
    let Some(store) = state.approval_store.as_ref() else {
        return;
    };
    if let Err(error) = store.release(&approval.approval_id).await {
        tracing::error!(
            error = %error,
            "an approval whose policy change was not committed could not be given back; the change has to be approved again"
        );
    }
}

/// `409` for a configuration change that would only be staged, when approval
/// is required and the change touches the policy or a policy setting: the
/// next start would serve it without anybody's approval.
pub(super) fn refuse_staged_policy_change(
    state: &PolicyAdminState,
    required_permissions: &[&'static str],
) -> ResponseResult<()> {
    if !state.policy_approval_required
        || !required_permissions.contains(&gateway_config::revisions::ADMIN_POLICY_WRITE)
    {
        return Ok(());
    }
    Err(Box::new(
        (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "this deployment requires a second person's approval of a policy change, which a staged change cannot carry; change the policy on its own and let it take effect at once",
                "reason": POLICY_APPROVAL_STAGE_REASON,
            })),
        )
            .into_response(),
    ))
}

/// What `policy.changed` records of the approval that admitted the change.
pub(super) fn approval_evidence(approval: &PolicyApprovalSummary) -> Value {
    json!({
        "approval_id": approval.approval_id,
        "requested_by": approval.requested_by,
        "approved_by": approval.decided_by,
        // The change itself is recorded when it is published, which is later.
        "approved_at": approval.decided_at.and_then(rfc3339_from_unix),
    })
}

/// Identifiers, ETags and the two people only, never the candidate.
fn emit_approval_event(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    event_type: &'static str,
    approval: &PolicyApprovalSummary,
) {
    emit_policy_draft_event(
        state,
        parts,
        principal,
        event_type,
        json!({
            "approval_id": approval.approval_id,
            "action": approval.action,
            "requested_by": approval.requested_by,
            "base_etag": approval.base_etag,
            "candidate_etag": approval.candidate_etag,
        }),
    );
}

/// The caller an approval is shown to.
struct Viewer {
    person: Option<PolicyApprovalPerson>,
    may_approve: bool,
}

impl Viewer {
    fn of(rbac_state: &middleware::rbac::RbacState, principal: &auth::Principal) -> Self {
        Self {
            person: approval_person(principal),
            may_approve: rbac_state
                .principal_has_permission(principal, ADMIN_POLICY_APPROVE_PERMISSION),
        }
    }
}

fn approval_view<'a>(
    summary: &'a PolicyApprovalSummary,
    policy: Option<&'a rbac::Policy>,
    live_etag: &str,
    viewer: &Viewer,
) -> ResponseResult<PolicyApprovalView<'a>> {
    let time = |seconds: i64| {
        rfc3339_from_unix(seconds).ok_or_else(|| {
            tracing::error!("a policy approval timestamp is outside the representable range");
            Box::new(internal_server_error(
                "policy approval could not be rendered",
            ))
        })
    };
    let requested_by_caller = viewer.person.as_ref() == Some(&summary.requested_by);
    Ok(PolicyApprovalView {
        approval_id: &summary.approval_id,
        state: summary.state,
        action: &summary.action,
        requested_by: &summary.requested_by,
        decided_by: summary.decided_by.as_ref(),
        base_etag: &summary.base_etag,
        candidate_etag: &summary.candidate_etag,
        created_at: time(summary.created_at)?,
        decided_at: summary.decided_at.map(time).transpose()?,
        published_at: summary.published_at.map(time).transpose()?,
        expires_at: time(summary.expires_at)?,
        stale: summary.base_etag != live_etag,
        requested_by_caller,
        caller_may_decide: viewer.person.is_some() && viewer.may_approve && !requested_by_caller,
        policy,
    })
}

fn private_response(body: impl Serialize) -> Response {
    (
        StatusCode::OK,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )],
        Json(body),
    )
        .into_response()
}

/// The RBAC state and approval store behind an authorized request.
/// Permission is decided first.
fn authorized_approval_store<'a>(
    state: &'a PolicyAdminState,
    principal: &auth::Principal,
    permission: &str,
) -> ResponseResult<(
    &'a middleware::rbac::RbacState,
    &'a Arc<dyn storage::PolicyApprovalStore>,
)> {
    let rbac_state = authorized_policy_state(state, principal, permission)
        .map_err(|error| Box::new(policy_admin_authz_error_response(error)))?;
    if !policy_authority_configured(state) {
        return Err(Box::new(policy_not_configured()));
    }
    let store = state
        .approval_store
        .as_ref()
        .ok_or_else(|| Box::new(PolicyApprovalRefusal::Unavailable.response()))?;
    Ok((rbac_state, store))
}

/// The request `approval_id`, unless there is none or it lapsed.
async fn live_approval(
    store: &Arc<dyn storage::PolicyApprovalStore>,
    approval_id: &str,
) -> ResponseResult<PolicyApprovalRecord> {
    if !is_policy_approval_id(approval_id) {
        return Err(Box::new(PolicyApprovalRefusal::NotFound.response()));
    }
    match store.get(approval_id).await {
        Ok(Some(record)) if record.summary.expired => {
            Err(Box::new(PolicyApprovalRefusal::Expired.response()))
        }
        Ok(Some(record)) => Ok(record),
        Ok(None) => Err(Box::new(PolicyApprovalRefusal::NotFound.response())),
        Err(error) => Err(Box::new(store_failed(&error))),
    }
}

/// `GET .../policy/approvals`: every request that has not lapsed, newest
/// first, without its candidate.
pub(super) async fn policy_approvals_list_endpoint(
    State(state): State<PolicyAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(POLICY_APPROVALS_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let listed = async {
        let (rbac_state, store) =
            authorized_approval_store(&state, &principal, ADMIN_POLICY_READ_PERMISSION)?;
        let summaries = store
            .list()
            .await
            .map_err(|error| Box::new(store_failed(&error)))?;
        let (_, live_etag) = authoritative_policy_and_etag(&state, rbac_state).await?;
        let viewer = Viewer::of(rbac_state, &principal);
        let approvals = summaries
            .iter()
            .map(|summary| approval_view(summary, None, &live_etag, &viewer))
            .collect::<ResponseResult<Vec<_>>>()?;
        Ok(private_response(PolicyApprovalListView {
            required: state.policy_approval_required,
            approvals,
        }))
    };
    settle(listed.await)
}

/// `GET .../policy/approvals/{id}`: one request with its candidate.
pub(super) async fn policy_approval_get_endpoint(
    State(state): State<PolicyAdminState>,
    Path(approval_id): Path<String>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(POLICY_APPROVAL_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let read = async {
        let (rbac_state, store) =
            authorized_approval_store(&state, &principal, ADMIN_POLICY_READ_PERMISSION)?;
        let record = live_approval(store, &approval_id).await?;
        let (_, live_etag) = authoritative_policy_and_etag(&state, rbac_state).await?;
        let viewer = Viewer::of(rbac_state, &principal);
        let view = approval_view(
            &record.summary,
            Some(&record.candidate),
            &live_etag,
            &viewer,
        )?;
        Ok(private_response(view))
    };
    settle(read.await)
}

/// `POST .../policy/approvals/{id}/decision`. Approving and rejecting need
/// `admin:policy:approve` and another person than the one who asked;
/// withdrawing needs `admin:policy:write` and that person. Approving also
/// needs the live policy to be the one the change was asked against.
pub(super) async fn policy_approval_decision_endpoint(
    State(state): State<PolicyAdminState>,
    Path(approval_id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_APPROVAL_DECISION_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let decided = async {
        authorized_approval_store(&state, &principal, ADMIN_POLICY_READ_PERMISSION)?;
        let body = read_request_body(body, state.max_body_size).await?;
        let request: PolicyApprovalDecisionRequest =
            serde_json::from_slice(&body).map_err(|error| {
                Box::new(bad_request(&format!(
                    "invalid policy approval decision JSON: {error}"
                )))
            })?;
        let (decision, permission, event_type) = match request.decision {
            RequestedDecision::Approve => (
                PolicyApprovalDecision::Approve,
                ADMIN_POLICY_APPROVE_PERMISSION,
                audit::event::POLICY_APPROVAL_APPROVED,
            ),
            RequestedDecision::Reject => (
                PolicyApprovalDecision::Reject,
                ADMIN_POLICY_APPROVE_PERMISSION,
                audit::event::POLICY_APPROVAL_REJECTED,
            ),
            RequestedDecision::Withdraw => (
                PolicyApprovalDecision::Withdraw,
                ADMIN_POLICY_WRITE_PERMISSION,
                audit::event::POLICY_APPROVAL_WITHDRAWN,
            ),
        };
        let (rbac_state, store) = authorized_approval_store(&state, &principal, permission)?;
        let refuse = |refusal: PolicyApprovalRefusal| Err(Box::new(refusal.response()));
        let Some(person) = approval_person(&principal) else {
            return refuse(PolicyApprovalRefusal::PersonRequired);
        };
        let record = live_approval(store, &approval_id).await?;
        let own = record.summary.requested_by == person;
        match decision {
            PolicyApprovalDecision::Withdraw if !own => {
                return refuse(PolicyApprovalRefusal::NotRequester)
            }
            PolicyApprovalDecision::Approve | PolicyApprovalDecision::Reject if own => {
                return refuse(PolicyApprovalRefusal::OwnRequest)
            }
            _ => {}
        }
        let (_, live_etag) = authoritative_policy_and_etag(&state, rbac_state).await?;
        if decision == PolicyApprovalDecision::Approve
            && record.summary.state == PolicyApprovalState::Pending
            && record.summary.base_etag != live_etag
        {
            return refuse(PolicyApprovalRefusal::Stale);
        }
        let summary = match store.decide(&approval_id, &person, decision).await {
            Ok(Some(summary)) => summary,
            Ok(None) => return refuse(PolicyApprovalRefusal::Closed),
            Err(error) => return Err(Box::new(store_failed(&error))),
        };
        emit_approval_event(&state, &parts, &principal, event_type, &summary);
        let viewer = Viewer::of(rbac_state, &principal);
        let view = approval_view(&summary, None, &live_etag, &viewer)?;
        Ok(private_response(view))
    };
    settle(decided.await)
}

/// `POST .../policy/approvals/{id}/publish`: commit an approved candidate as
/// `PUT .../policy` would, over the policy it was approved against. Needs
/// `admin:policy:write`; whoever publishes, two people have already agreed.
pub(super) async fn policy_approval_publish_endpoint(
    State(state): State<PolicyAdminState>,
    Path(approval_id): Path<String>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(
        pins,
        Box::pin(async move { settle(policy_approval_publish(state, approval_id, request).await) }),
    )
    .await
}

async fn policy_approval_publish(
    state: PolicyAdminState,
    approval_id: String,
    request: AxumRequest,
) -> ResponseResult<Response> {
    record_request(POLICY_APPROVAL_PUBLISH_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return Err(Box::new(unauthorized()));
    };
    authorized_policy_state(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION)
        .map_err(|error| Box::new(policy_admin_authz_error_response(error)))?;
    require_writable_policy(&state)?;
    let (rbac_state, store) =
        authorized_approval_store(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION)?;
    let body = read_request_body(body, state.max_body_size).await?;
    if !body.is_empty()
        && !matches!(serde_json::from_slice(&body), Ok(Value::Object(members)) if members.is_empty())
    {
        return Err(Box::new(bad_request(
            "publishing an approved policy change takes no body",
        )));
    }
    let caller = admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyPublish,
            target: &approval_id,
            preconditions: &[RESOURCE_SNAPSHOT_HEADER],
            request: &body,
        },
    )
    .await?;
    let policy_write_guard = rbac_state.policy_write_guard().await;
    let record = live_approval(store, &approval_id).await?;
    let refuse = |refusal: PolicyApprovalRefusal| Err(Box::new(refusal.response()));
    match record.summary.state {
        PolicyApprovalState::Approved => {}
        PolicyApprovalState::Pending => return refuse(PolicyApprovalRefusal::NotApproved),
        _ => return refuse(PolicyApprovalRefusal::Closed),
    }
    let (live_policy, live_etag) = authoritative_policy_and_etag(&state, rbac_state).await?;
    if record.summary.base_etag != live_etag {
        return refuse(PolicyApprovalRefusal::Stale);
    }
    // It was validated when it was asked for, but is judged against this
    // binary and the resources current now.
    let candidate = validate_policy_candidate(&record.candidate)?;
    validate_policy_write_candidate(&state, rbac_state, &live_policy, &candidate)?;
    let commit = persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: Some(&approval_id),
        },
        storage::DocumentAction::PolicyPublish,
        &live_policy,
        &live_etag,
        &candidate,
        json!({
            "action": "policy_approval_published",
            "approval_id": record.summary.approval_id,
            "requested_action": record.summary.action,
            // History outlives the approval request, which lapses.
            "requested_by": record.summary.requested_by,
            "approved_by": record.summary.decided_by,
            // The approval and the publication are two steps, by two
            // people at two times; the version's own time is the second.
            "approved_at": record.summary.decided_at.and_then(rfc3339_from_unix),
        }),
    )
    .await?;
    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(commit.after_policy),
    )
        .into_response();
    Ok(with_policy_history_append_warning(
        response,
        commit.history_append_failed,
    ))
}
