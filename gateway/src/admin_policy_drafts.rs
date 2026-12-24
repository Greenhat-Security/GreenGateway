//! Server-side policy drafts (issue #243, slice 9): owner-scoped, expiring
//! candidate policies with strong ETags, and their conditional publication.
//!
//! A draft is a workspace, not authority. Creating, editing or deleting one
//! changes no enforcement, advances no revision and emits no
//! `policy.changed`; only `POST .../drafts/{id}/publish` can make a draft's
//! candidate live, and it does so through the same
//! [`persist_policy_mutation`] path as `PUT .../policy`, under an `If-Match`
//! that must name the live policy ETag.
//!
//! The rules every handler here keeps:
//!
//! - **Authorization before work.** `401` and `403` are answered before any
//!   store, body or policy read. Reads need `admin:policy:read`; every write,
//!   publication included, needs `admin:policy:write`.
//! - **Owner scope.** A draft is visible to the principal that created it
//!   (canonical issuer and subject) and to nobody else. Another owner's
//!   draft answers exactly like a missing one, `404`. The unpredictable
//!   identifier is defense in depth, not the authorization.
//! - **Pinned base, no silent rebase.** A draft is pinned to the live policy
//!   ETag named by `If-Match` when it was created. Publishing a draft whose
//!   base is no longer live is refused with `409 policy_draft_base_stale`
//!   and the draft is kept; re-pinning it is an explicit `PATCH` naming the
//!   current ETag as `base_etag`.
//! - **Pinned resources.** Every candidate write also records the policy
//!   resource snapshot it was validated against. Publishing a draft once
//!   those resources changed is refused with
//!   `409 policy_draft_resources_stale`, unless the request names the
//!   current snapshot in [`RESOURCE_SNAPSHOT_HEADER`], which says the
//!   candidate was reviewed against it; any `PATCH` records a new pin.
//! - **Strong ETags.** Every draft write requires the draft's current ETag
//!   (`If-Match` on `PATCH` and `DELETE`, [`POLICY_DRAFT_ETAG_HEADER`] on
//!   publish) as exactly one strong entity tag; the store applies the write
//!   as a compare-and-set on the revision that tag was computed from.
//! - **Validated like a policy write.** A candidate is parsed and checked
//!   exactly as `PUT .../policy` checks one -- from the bytes it was sent
//!   as, so a v1 document's exact-source rules apply; schema; proxy
//!   dispatch; no egress change; and a document format this deployment can
//!   commit -- when it is saved, and again against the current authority
//!   when it is published, where the cross-resource and lockout checks of
//!   [`commit_policy_mutation`] also run (issue #243, slice 8).
//! - **Every refused publication is audited.** A publication refused before
//!   the commit, or by the commit itself (the cross-resource checks, another
//!   replica's write, the cluster's operation gate, an authority that could
//!   not write), emits `policy.draft_publish_refused`. One whose commit was
//!   written is not a refusal and is not reported as one.
//!
//! `POST .../suggestions/{id}/draft` (issue #243, slice 19) is the review
//! path for a discovery suggestion: it writes the rule the suggestion
//! proposes into a draft, new or one the caller holds, under these same
//! rules, and changes neither the live policy nor the suggestion. Publishing
//! that draft with a body that binds the suggestion is the suggestion's
//! acceptance (issue #243): the candidate and the transition commit as one,
//! through [`commit_suggestion_acceptance`].
//!
//! Simulations, policy test runs, analyses and replay jobs can name a draft
//! as their candidate (issue #243): [`draft_as_candidate`] reads it under the
//! same owner scope and strong ETag, and never writes it.

use super::*;

use serde_json::value::RawValue;
use storage::policy_drafts::{
    is_policy_draft_id, NewPolicyDraft, PolicyDraftChange, PolicyDraftCreated, PolicyDraftOwner,
    PolicyDraftRecord, PolicyDraftSummary, PolicyResourcePin, MAX_POLICY_DRAFT_CANDIDATE_BYTES,
    POLICY_DRAFT_ID_PREFIX,
};

/// `POST .../policy/drafts`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftCreateRequest {
    /// The candidate document, as the exact bytes it was sent as. Absent
    /// (or `null`), the draft starts as a copy of the live policy `If-Match`
    /// names.
    #[serde(default)]
    policy: Option<Box<RawValue>>,
}

/// `PATCH .../policy/drafts/{id}`. At least one field is required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftPatchRequest {
    /// A replacement candidate document, as the exact bytes it was sent as.
    #[serde(default)]
    policy: Option<Box<RawValue>>,
    /// Re-pin the draft to this live policy ETag. It must be the current
    /// one; this is the only way a draft's base ever moves.
    #[serde(default)]
    base_etag: Option<String>,
}

/// A draft as the API shows it. `policy` is omitted from listings.
#[derive(Serialize)]
struct PolicyDraftView<'a> {
    draft_id: &'a str,
    revision: i64,
    state: &'static str,
    base_etag: &'a str,
    candidate_etag: &'a str,
    published_etag: Option<&'a str>,
    created_at: String,
    updated_at: String,
    expires_at: String,
    /// The digest of the resource snapshot the candidate was last validated
    /// against, when one was recorded.
    resource_snapshot_digest: Option<&'a str>,
    /// Whether those resources are still the live ones. Judged on every
    /// read, so unlike the rest of the view it is not covered by the ETag.
    resource_freshness: rbac::policy_resources::ResourceFreshness,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a rbac::Policy>,
}

#[derive(Serialize)]
struct PolicyDraftListView<'a> {
    drafts: Vec<PolicyDraftView<'a>>,
    limits: PolicyDraftLimitsView,
}

/// The bounds the store enforces, so a client can say why a create was
/// refused before it is.
#[derive(Serialize)]
struct PolicyDraftLimitsView {
    ttl_seconds: i64,
    max_drafts_per_owner: usize,
    max_drafts: usize,
    max_candidate_bytes: usize,
}

/// Why a draft request was refused. Each has a stable `reason` so a client
/// can tell them apart without parsing text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyDraftRefusal {
    /// No draft store is configured, or it could not be consulted.
    Unavailable,
    /// No draft with this identifier belongs to the caller.
    NotFound,
    /// The draft's TTL has passed.
    Expired,
    /// The draft was already published and accepts no further change.
    Published,
    /// The draft ETag precondition is missing.
    EtagRequired,
    /// The draft ETag precondition is not exactly one strong entity tag.
    EtagInvalid,
    /// The draft changed since the presented ETag was read.
    EtagMismatch,
    /// A read-only use of the draft (a simulation, test run, analysis or
    /// replay naming it as its candidate) named a draft ETag that is no
    /// longer the draft's.
    Stale,
    /// The live policy is no longer the one the draft was pinned to.
    BaseStale,
    /// The policy resources are no longer the ones the draft's candidate was
    /// validated against, and the publication does not name the current ones.
    ResourcesStale,
    /// A policy ETag the request names is not the live one.
    PolicyEtagMismatch,
    /// The serialized candidate exceeds the per-draft bound.
    TooLarge,
    /// A `PATCH` named nothing to change.
    EmptyPatch,
    /// The caller already holds the per-owner maximum.
    OwnerQuotaExceeded,
    /// The deployment already holds the deployment-wide maximum.
    DeploymentQuotaExceeded,
}

impl PolicyDraftRefusal {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Expired => StatusCode::GONE,
            Self::Published | Self::BaseStale | Self::ResourcesStale => StatusCode::CONFLICT,
            Self::EtagRequired => StatusCode::PRECONDITION_REQUIRED,
            Self::EtagInvalid | Self::EmptyPatch => StatusCode::BAD_REQUEST,
            Self::EtagMismatch | Self::Stale | Self::PolicyEtagMismatch => {
                StatusCode::PRECONDITION_FAILED
            }
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::OwnerQuotaExceeded | Self::DeploymentQuotaExceeded => {
                StatusCode::TOO_MANY_REQUESTS
            }
        }
    }

    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => "policy_drafts_unavailable",
            Self::NotFound => "policy_draft_not_found",
            Self::Expired => "policy_draft_expired",
            Self::Published => "policy_draft_published",
            Self::EtagRequired => "policy_draft_etag_required",
            Self::EtagInvalid => "policy_draft_etag_invalid",
            Self::EtagMismatch => "policy_draft_etag_mismatch",
            Self::Stale => "policy_draft_stale",
            Self::BaseStale => "policy_draft_base_stale",
            Self::ResourcesStale => "policy_draft_resources_stale",
            Self::PolicyEtagMismatch => "policy_etag_mismatch",
            Self::TooLarge => "policy_draft_too_large",
            Self::EmptyPatch => "policy_draft_patch_empty",
            Self::OwnerQuotaExceeded => "policy_draft_owner_quota_exceeded",
            Self::DeploymentQuotaExceeded => "policy_draft_deployment_quota_exceeded",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "policy drafts are unavailable",
            Self::NotFound => "policy draft was not found",
            Self::Expired => "policy draft has expired",
            Self::Published => "policy draft was already published",
            Self::EtagRequired => "the policy draft ETag precondition is required",
            Self::EtagInvalid => "the policy draft ETag must be exactly one strong entity tag",
            Self::EtagMismatch => "policy draft changed since this ETag was read",
            Self::Stale => {
                "policy draft changed since the named draft ETag was read; read the draft again"
            }
            Self::BaseStale => {
                "the live policy changed after this draft was pinned; review the draft and rebase it explicitly"
            }
            Self::ResourcesStale => {
                "the resources this draft was validated against have changed; validate it again and publish it with the current resource snapshot, or save it again"
            }
            Self::PolicyEtagMismatch => "the named policy ETag is not the current policy ETag",
            Self::TooLarge => "policy draft candidate is too large",
            Self::EmptyPatch => "a policy draft patch must name policy or base_etag",
            Self::OwnerQuotaExceeded => "this principal already holds the maximum number of policy drafts",
            Self::DeploymentQuotaExceeded => "the deployment already holds the maximum number of policy drafts",
        }
    }

    pub(super) fn response(self) -> Response {
        self.response_with(json!({}))
    }

    /// The refusal with extra fields beside `error` and `reason`.
    fn response_with(self, extra: Value) -> Response {
        let mut body = json!({
            "error": self.message(),
            "reason": self.reason(),
        });
        if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
            body.extend(extra);
        }
        (self.status(), Json(body)).into_response()
    }
}

/// The draft owner a principal is: its canonical issuer (empty when it has
/// none) and its subject, the identity `actor_from_principal` audits.
pub(super) fn policy_draft_owner(principal: &auth::Principal) -> PolicyDraftOwner {
    PolicyDraftOwner {
        issuer: principal
            .issuer
            .as_deref()
            .and_then(auth::principal::canonical_issuer)
            .unwrap_or_default(),
        subject: principal.user_id.clone(),
    }
}

/// The strong ETag of a draft's current representation.
///
/// Every write advances `revision` and is the only thing that changes the
/// representation, so a tag over the revision changes exactly when the
/// representation does. The draft identifier, base, candidate and
/// publication ETags are framed in as well, length-prefixed, so a tag is
/// meaningful only for the one draft state it was read from. Opaque to
/// clients: they copy it, never compute it.
pub(super) fn policy_draft_etag(summary: &PolicyDraftSummary) -> String {
    let mut digest = Sha256::new();
    digest.update(b"greengateway.policy-draft-etag\0");
    for part in [
        summary.draft_id.as_bytes(),
        summary.base_etag.as_bytes(),
        summary.candidate_etag.as_bytes(),
        summary.published_etag.as_deref().unwrap_or("").as_bytes(),
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    digest.update(summary.revision.to_be_bytes());
    format!("\"sha256:{}\"", hex::encode(digest.finalize()))
}

/// A fresh draft identifier from operating-system randomness, or `None`
/// when the operating system cannot supply it. Never a fallback generator.
fn new_policy_draft_id() -> Option<String> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).ok()?;
    Some(format!("{POLICY_DRAFT_ID_PREFIX}{}", hex::encode(random)))
}

pub(super) fn rfc3339_from_unix(seconds: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// The policy resource snapshot live now, without running a check.
pub(super) fn live_resource_snapshot(
    rbac_state: &middleware::rbac::RbacState,
) -> rbac::policy_resources::PolicyResourceSnapshot {
    rbac::policy_resources::PolicyResourceSnapshot::of(&rbac_state.policy_resource_view())
}

/// The pin a candidate write or a replay job records. Read before the
/// candidate is validated, so a resource that changes in between leaves the
/// draft or job stale rather than pinned to something it was not checked
/// against.
pub(super) fn policy_resource_pin(
    snapshot: &rbac::policy_resources::PolicyResourceSnapshot,
) -> ResponseResult<PolicyResourcePin> {
    let document = serde_json::to_value(snapshot).map_err(|error| {
        tracing::error!(error = %error, "failed to serialize a policy resource snapshot");
        Box::new(internal_server_error(
            "policy resource snapshot could not be serialized",
        ))
    })?;
    Ok(PolicyResourcePin {
        digest: snapshot.digest().map(str::to_owned),
        complete: snapshot.is_complete(),
        snapshot: document,
    })
}

fn draft_freshness(
    summary: &PolicyDraftSummary,
    live: &rbac::policy_resources::PolicyResourceSnapshot,
) -> rbac::policy_resources::PinnedResourceFreshness {
    rbac::policy_resources::pinned_resource_freshness(
        summary.resource_pin.as_ref().map(|pin| &pin.snapshot),
        live,
    )
}

fn draft_view<'a>(
    summary: &'a PolicyDraftSummary,
    policy: Option<&'a rbac::Policy>,
    live: &rbac::policy_resources::PolicyResourceSnapshot,
) -> ResponseResult<PolicyDraftView<'a>> {
    let times = (
        rfc3339_from_unix(summary.created_at),
        rfc3339_from_unix(summary.updated_at),
        rfc3339_from_unix(summary.expires_at),
    );
    let (Some(created_at), Some(updated_at), Some(expires_at)) = times else {
        tracing::error!("a policy draft timestamp is outside the representable range");
        return Err(Box::new(internal_server_error(
            "policy draft could not be rendered",
        )));
    };
    Ok(PolicyDraftView {
        draft_id: &summary.draft_id,
        revision: summary.revision,
        state: if summary.published_etag.is_some() {
            "published"
        } else {
            "open"
        },
        base_etag: &summary.base_etag,
        candidate_etag: &summary.candidate_etag,
        published_etag: summary.published_etag.as_deref(),
        created_at,
        updated_at,
        expires_at,
        resource_snapshot_digest: summary
            .resource_pin
            .as_ref()
            .and_then(|pin| pin.digest.as_deref()),
        resource_freshness: draft_freshness(summary, live).freshness,
        policy,
    })
}

/// A draft and its strong ETag. Never cached: the body is a policy document
/// owned by one principal.
fn draft_response(
    status: StatusCode,
    record: &PolicyDraftRecord,
    live: &rbac::policy_resources::PolicyResourceSnapshot,
) -> Response {
    let view = match draft_view(&record.summary, Some(&record.candidate), live) {
        Ok(view) => view,
        Err(response) => return *response,
    };
    private_draft_response(status, &record.summary, view)
}

/// `body`, which shows the draft `summary`, with that draft's strong ETag
/// and never cached.
fn private_draft_response<T: Serialize>(
    status: StatusCode,
    summary: &PolicyDraftSummary,
    body: T,
) -> Response {
    (
        status,
        [
            (header::ETAG, etag_header_value(&policy_draft_etag(summary))),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
        Json(body),
    )
        .into_response()
}

fn policy_draft_store_failed(error: &storage::RepositoryError) -> Response {
    tracing::error!(error = %error, "policy draft store failed");
    PolicyDraftRefusal::Unavailable.response()
}

/// The RBAC state and draft store behind an authorized request. Permission
/// is decided first, so an unauthorized caller learns nothing about whether
/// drafts are configured.
fn authorized_draft_store<'a>(
    state: &'a PolicyAdminState,
    principal: &auth::Principal,
    permission: &str,
) -> ResponseResult<(
    &'a middleware::rbac::RbacState,
    &'a Arc<dyn storage::PolicyDraftStore>,
)> {
    let rbac_state = authorized_policy_state(state, principal, permission)
        .map_err(|error| Box::new(policy_admin_authz_error_response(error)))?;
    // A draft exists to be published, which a bundle-owned policy never is.
    if permission == ADMIN_POLICY_WRITE_PERMISSION {
        require_writable_policy(state)?;
    } else if !policy_authority_configured(state) {
        return Err(Box::new(policy_not_configured()));
    }
    let Some(store) = state.draft_store.as_ref() else {
        return Err(Box::new(PolicyDraftRefusal::Unavailable.response()));
    };
    Ok((rbac_state, store))
}

/// The caller's draft, open or published; a missing or expired one ends
/// the request.
async fn owned_draft(
    store: &Arc<dyn storage::PolicyDraftStore>,
    owner: &PolicyDraftOwner,
    draft_id: &str,
) -> ResponseResult<PolicyDraftRecord> {
    if !is_policy_draft_id(draft_id) {
        return Err(Box::new(PolicyDraftRefusal::NotFound.response()));
    }
    match store.get(owner, draft_id).await {
        Ok(Some(record)) if record.summary.expired => {
            Err(Box::new(PolicyDraftRefusal::Expired.response()))
        }
        Ok(Some(record)) => Ok(record),
        Ok(None) => Err(Box::new(PolicyDraftRefusal::NotFound.response())),
        Err(error) => Err(Box::new(policy_draft_store_failed(&error))),
    }
}

/// The caller's draft `draft_id`, read as the candidate of a simulation,
/// test run, analysis or replay pinned to `base_etag`. Nothing is written:
/// the draft is never rebased, extended or marked.
///
/// The draft must belong to the caller (`404` otherwise, exactly as for one
/// that does not exist), be unexpired (`410`), still be at the strong ETag
/// `draft_etag` names (`412 policy_draft_stale`), and be pinned to
/// `base_etag` (`409 policy_draft_base_stale`), so a result compares exactly
/// the candidate its author reviewed with the base that candidate was edited
/// from. A published draft is still a candidate: it is frozen, so its ETag
/// names one document for good.
pub(super) async fn draft_as_candidate(
    state: &PolicyAdminState,
    principal: &auth::Principal,
    draft_id: &str,
    draft_etag: &str,
    base_etag: &str,
) -> ResponseResult<PolicyDraftRecord> {
    let Some(store) = state.draft_store.as_ref() else {
        return Err(Box::new(PolicyDraftRefusal::Unavailable.response()));
    };
    let draft = owned_draft(store, &policy_draft_owner(principal), draft_id).await?;
    if policy_draft_etag(&draft.summary) != draft_etag {
        return Err(Box::new(PolicyDraftRefusal::Stale.response()));
    }
    if draft.summary.base_etag != base_etag {
        return Err(Box::new(PolicyDraftRefusal::BaseStale.response_with(
            json!({
                "base_etag": draft.summary.base_etag,
                "policy_etag": base_etag,
            }),
        )));
    }
    Ok(draft)
}

/// Why a compare-and-set write changed nothing, read back after the fact:
/// the draft is gone, expired, published, or simply moved on.
async fn lost_draft_write(
    store: &Arc<dyn storage::PolicyDraftStore>,
    owner: &PolicyDraftOwner,
    draft_id: &str,
) -> Response {
    match store.get(owner, draft_id).await {
        Ok(None) => PolicyDraftRefusal::NotFound.response(),
        Ok(Some(record)) if record.summary.expired => PolicyDraftRefusal::Expired.response(),
        Ok(Some(record)) if record.summary.published_etag.is_some() => {
            PolicyDraftRefusal::Published.response()
        }
        Ok(Some(_)) => PolicyDraftRefusal::EtagMismatch.response(),
        Err(error) => policy_draft_store_failed(&error),
    }
}

/// The draft ETag a write presents in `name`, exactly one strong tag.
fn presented_draft_etag(headers: &HeaderMap, name: &HeaderName) -> ResponseResult<String> {
    exact_strong_entity_tag(headers, name).map_err(|error| {
        Box::new(match error {
            ToolPlaygroundIfMatchError::Missing => PolicyDraftRefusal::EtagRequired.response(),
            ToolPlaygroundIfMatchError::Invalid => PolicyDraftRefusal::EtagInvalid.response(),
        })
    })
}

/// The live policy ETag a create or publish presents in `If-Match`. Exactly
/// one strong tag: a draft is pinned to one base, never to any of a list.
fn presented_policy_etag(headers: &HeaderMap) -> ResponseResult<String> {
    exact_strong_if_match(headers).map_err(|error| {
        Box::new(match error {
            ToolPlaygroundIfMatchError::Missing => {
                precondition_required("If-Match header is required")
            }
            ToolPlaygroundIfMatchError::Invalid => {
                bad_request("If-Match must be exactly one strong entity tag")
            }
        })
    })
}

/// The candidate a draft request carries, read from the member's own bytes
/// by the parser `PUT .../policy` reads its body with. A `Value` would
/// already have kept the last of two repeated members and read serde_json's
/// private number tag as a number, so a v1 candidate that `PUT` refuses
/// could be saved, and later published, meaning something other than what
/// its author's bytes say at their first reading.
fn parse_draft_candidate(source: &RawValue) -> ResponseResult<rbac::Policy> {
    parse_policy_body(source.get().as_bytes())
        .map_err(|errors| Box::new(policy_validation_failed(errors)))
}

/// The `policy.draft_publish_refused` reason for a publication the commit
/// itself refused.
pub(super) fn commit_refusal_reason(refusal: PolicyCommitRefusal) -> &'static str {
    match refusal {
        PolicyCommitRefusal::CandidateInvalid => "policy_draft_candidate_invalid",
        PolicyCommitRefusal::ResourcesRefused => "policy_resources_refused",
        #[cfg(feature = "postgres")]
        PolicyCommitRefusal::EtagMismatch => PolicyDraftRefusal::PolicyEtagMismatch.reason(),
        #[cfg(feature = "postgres")]
        PolicyCommitRefusal::OperationRefused => "policy_operation_refused",
        PolicyCommitRefusal::AuthorityEvidenceUnsupported => {
            authority_events::required::REFUSAL_REASON
        }
        PolicyCommitRefusal::RequiredTestsFailed => POLICY_TESTS_REQUIRED_FAILED_REASON,
        PolicyCommitRefusal::RequiredTestsUnavailable => POLICY_TESTS_UNAVAILABLE_REASON,
        PolicyCommitRefusal::ApprovalRequired => POLICY_APPROVAL_REQUIRED_REASON,
        PolicyCommitRefusal::ApprovalsUnavailable => POLICY_APPROVALS_UNAVAILABLE_REASON,
        PolicyCommitRefusal::Failed => "policy_commit_failed",
    }
}

/// The per-draft size bound, judged on the candidate as the store will
/// serialize it, and the bound its publication is held to: the policy file
/// it would be written as ([`policy_file_size_refusal`]), which is larger.
/// Both are judged before the store is asked, and before the other write
/// checks, so a draft saved is one its publication could write, and a
/// candidate over either bound is `413` like any other too-large draft.
fn within_candidate_bound(candidate: &rbac::Policy) -> ResponseResult<()> {
    let too_large = || {
        Box::new(
            PolicyDraftRefusal::TooLarge
                .response_with(json!({ "max_candidate_bytes": MAX_POLICY_DRAFT_CANDIDATE_BYTES })),
        )
    };
    let unserializable = |error: &dyn std::fmt::Display| {
        tracing::error!(error = %error, "failed to serialize a policy draft candidate");
        Box::new(internal_server_error(
            "policy draft candidate could not be serialized",
        ))
    };
    match serde_json::to_vec(candidate) {
        Ok(bytes) if bytes.len() <= MAX_POLICY_DRAFT_CANDIDATE_BYTES => {}
        Ok(_) => return Err(too_large()),
        Err(error) => return Err(unserializable(&error)),
    }
    match candidate.persisted_bytes() {
        Ok(_) => Ok(()),
        Err(rbac::policy::PersistedPolicyError::TooLarge { .. }) => Err(too_large()),
        Err(error) => Err(unserializable(&error)),
    }
}

pub(super) fn emit_policy_draft_event(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    event_type: &'static str,
    payload: Value,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        event_type,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

/// `policy.draft_changed`: identifiers and ETags only, never the candidate.
fn emit_policy_draft_changed(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    action: &'static str,
    summary: &PolicyDraftSummary,
    rebased: bool,
) {
    emit_policy_draft_event(
        state,
        parts,
        principal,
        audit::event::POLICY_DRAFT_CHANGED,
        json!({
            "action": action,
            "draft_id": summary.draft_id,
            "revision": summary.revision,
            "base_etag": summary.base_etag,
            "candidate_etag": summary.candidate_etag,
            "rebased": rebased,
            "resource_snapshot_digest": summary
                .resource_pin
                .as_ref()
                .and_then(|pin| pin.digest.as_deref()),
        }),
    );
}

/// Answer a refused publication of a draft the caller holds, after
/// recording it: like the change it prevented, a decision not to change
/// enforcement belongs in the audit stream.
fn refuse_publication(
    context: &PublicationContext<'_>,
    draft: &PolicyDraftSummary,
    reason: &'static str,
    current_policy_etag: Option<&str>,
    response: Response,
) -> Response {
    emit_policy_draft_event(
        context.state,
        context.parts,
        context.principal,
        audit::event::POLICY_DRAFT_PUBLISH_REFUSED,
        json!({
            "draft_id": draft.draft_id,
            "draft_revision": draft.revision,
            "reason": reason,
            "base_etag": draft.base_etag,
            "candidate_etag": draft.candidate_etag,
            "current_policy_etag": current_policy_etag,
        }),
    );
    response
}

struct PublicationContext<'a> {
    state: &'a PolicyAdminState,
    parts: &'a http::request::Parts,
    principal: &'a auth::Principal,
}

/// `GET .../policy/drafts`: the caller's unexpired drafts, most recently
/// written first, without their candidates, and the bounds that apply.
pub(super) async fn policy_drafts_list_endpoint(
    State(state): State<PolicyAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(POLICY_DRAFTS_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let (rbac_state, store) =
        match authorized_draft_store(&state, &principal, ADMIN_POLICY_READ_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let summaries = match store.list(&policy_draft_owner(&principal)).await {
        Ok(summaries) => summaries,
        Err(error) => return policy_draft_store_failed(&error),
    };
    let live = live_resource_snapshot(rbac_state);
    let mut drafts = Vec::with_capacity(summaries.len());
    for summary in &summaries {
        match draft_view(summary, None, &live) {
            Ok(view) => drafts.push(view),
            Err(response) => return *response,
        }
    }
    let limits = store.limits();
    (
        StatusCode::OK,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )],
        Json(PolicyDraftListView {
            drafts,
            limits: PolicyDraftLimitsView {
                ttl_seconds: limits.ttl_secs,
                max_drafts_per_owner: limits.max_per_owner,
                max_drafts: limits.max_total,
                max_candidate_bytes: MAX_POLICY_DRAFT_CANDIDATE_BYTES,
            },
        }),
    )
        .into_response()
}

/// `POST .../policy/drafts`: a new draft pinned to the live policy ETag that
/// `If-Match` names.
pub(super) async fn policy_draft_create_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_DRAFTS_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let (rbac_state, store) =
        match authorized_draft_store(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let base_etag = match presented_policy_etag(&parts.headers) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };
    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let request = match serde_json::from_slice::<PolicyDraftCreateRequest>(&body) {
        Ok(request) => request,
        Err(error) => return bad_request(&format!("invalid policy draft JSON: {error}")),
    };

    let (live_policy, live_etag) = match authoritative_policy_and_etag(&state, rbac_state).await {
        Ok(view) => view,
        Err(response) => return *response,
    };
    if base_etag != live_etag {
        return PolicyDraftRefusal::PolicyEtagMismatch.response();
    }
    let candidate = match request.policy.as_deref() {
        Some(source) => match parse_draft_candidate(source) {
            Ok(candidate) => candidate,
            Err(response) => return *response,
        },
        None => live_policy.clone(),
    };
    if let Err(response) = within_candidate_bound(&candidate) {
        return *response;
    }
    let resources = live_resource_snapshot(rbac_state);
    let resource_pin = match policy_resource_pin(&resources) {
        Ok(pin) => pin,
        Err(response) => return *response,
    };
    if let Err(response) =
        validate_policy_write_candidate(&state, rbac_state, &live_policy, &candidate)
    {
        return *response;
    }
    let Some(draft_id) = new_policy_draft_id() else {
        tracing::error!("the operating system could not supply a policy draft identifier");
        return PolicyDraftRefusal::Unavailable.response();
    };

    let owner = policy_draft_owner(&principal);
    let created = store
        .create(NewPolicyDraft {
            draft_id: &draft_id,
            owner: &owner,
            base_etag: &live_etag,
            candidate: &candidate,
            resource_pin: &resource_pin,
        })
        .await;
    match created {
        Ok(PolicyDraftCreated::Created(record)) => {
            emit_policy_draft_changed(
                &state,
                &parts,
                &principal,
                "created",
                &record.summary,
                false,
            );
            draft_response(StatusCode::CREATED, &record, &resources)
        }
        Ok(PolicyDraftCreated::OwnerQuotaExceeded) => PolicyDraftRefusal::OwnerQuotaExceeded
            .response_with(json!({ "max_drafts_per_owner": store.limits().max_per_owner })),
        Ok(PolicyDraftCreated::DeploymentQuotaExceeded) => {
            PolicyDraftRefusal::DeploymentQuotaExceeded
                .response_with(json!({ "max_drafts": store.limits().max_total }))
        }
        Err(error) => policy_draft_store_failed(&error),
    }
}

/// `GET .../policy/drafts/{id}`: the caller's draft and its strong ETag.
pub(super) async fn policy_draft_get_endpoint(
    State(state): State<PolicyAdminState>,
    Path(draft_id): Path<String>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(POLICY_DRAFT_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let (rbac_state, store) =
        match authorized_draft_store(&state, &principal, ADMIN_POLICY_READ_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    match owned_draft(store, &policy_draft_owner(&principal), &draft_id).await {
        Ok(record) => draft_response(StatusCode::OK, &record, &live_resource_snapshot(rbac_state)),
        Err(response) => *response,
    }
}

/// `PATCH .../policy/drafts/{id}`: replace the candidate, re-pin the base to
/// the current live ETag, or both, under the draft's `If-Match`.
pub(super) async fn policy_draft_patch_endpoint(
    State(state): State<PolicyAdminState>,
    Path(draft_id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_DRAFT_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let (rbac_state, store) =
        match authorized_draft_store(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let presented = match presented_draft_etag(&parts.headers, &header::IF_MATCH) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };
    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let request = match serde_json::from_slice::<PolicyDraftPatchRequest>(&body) {
        Ok(request) => request,
        Err(error) => return bad_request(&format!("invalid policy draft JSON: {error}")),
    };
    if request.policy.is_none() && request.base_etag.is_none() {
        return PolicyDraftRefusal::EmptyPatch.response();
    }

    let owner = policy_draft_owner(&principal);
    let draft = match owned_draft(store, &owner, &draft_id).await {
        Ok(record) => record,
        Err(response) => return *response,
    };
    if draft.summary.published_etag.is_some() {
        return PolicyDraftRefusal::Published.response();
    }
    if policy_draft_etag(&draft.summary) != presented {
        return PolicyDraftRefusal::EtagMismatch.response();
    }

    let (live_policy, live_etag) = match authoritative_policy_and_etag(&state, rbac_state).await {
        Ok(view) => view,
        Err(response) => return *response,
    };
    let base_etag = match request.base_etag {
        Some(requested) if requested != live_etag => {
            return PolicyDraftRefusal::PolicyEtagMismatch.response();
        }
        Some(_) => live_etag,
        None => draft.summary.base_etag.clone(),
    };
    let rebased = base_etag != draft.summary.base_etag;
    let candidate = match request.policy.as_deref() {
        Some(source) => match parse_draft_candidate(source) {
            Ok(candidate) => candidate,
            Err(response) => return *response,
        },
        None => draft.candidate,
    };
    if let Err(response) = within_candidate_bound(&candidate) {
        return *response;
    }
    let resources = live_resource_snapshot(rbac_state);
    let resource_pin = match policy_resource_pin(&resources) {
        Ok(pin) => pin,
        Err(response) => return *response,
    };
    if let Err(response) =
        validate_policy_write_candidate(&state, rbac_state, &live_policy, &candidate)
    {
        return *response;
    }

    let updated = store
        .update(
            &owner,
            &draft_id,
            draft.summary.revision,
            PolicyDraftChange::Candidate {
                candidate: &candidate,
                base_etag: &base_etag,
                resource_pin: &resource_pin,
            },
        )
        .await;
    match updated {
        Ok(Some(record)) => {
            emit_policy_draft_changed(
                &state,
                &parts,
                &principal,
                "updated",
                &record.summary,
                rebased,
            );
            draft_response(StatusCode::OK, &record, &resources)
        }
        Ok(None) => lost_draft_write(store, &owner, &draft_id).await,
        Err(error) => policy_draft_store_failed(&error),
    }
}

/// `DELETE .../policy/drafts/{id}`, open or published, under the draft's
/// `If-Match`.
pub(super) async fn policy_draft_delete_endpoint(
    State(state): State<PolicyAdminState>,
    Path(draft_id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_DRAFT_ADMIN_ROUTE);

    let (parts, _body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let (_, store) = match authorized_draft_store(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION)
    {
        Ok(context) => context,
        Err(response) => return *response,
    };
    let presented = match presented_draft_etag(&parts.headers, &header::IF_MATCH) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };

    let owner = policy_draft_owner(&principal);
    let draft = match owned_draft(store, &owner, &draft_id).await {
        Ok(record) => record,
        Err(response) => return *response,
    };
    if policy_draft_etag(&draft.summary) != presented {
        return PolicyDraftRefusal::EtagMismatch.response();
    }
    match store
        .delete(&owner, &draft_id, draft.summary.revision)
        .await
    {
        Ok(true) => {
            emit_policy_draft_changed(&state, &parts, &principal, "deleted", &draft.summary, false);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => lost_draft_write(store, &owner, &draft_id).await,
        Err(error) => policy_draft_store_failed(&error),
    }
}

/// `POST .../policy/drafts/{id}/publish`. The body is optional: empty (or
/// `{}`) publishes the draft alone; `suggestion` binds the publication to
/// the acceptance of the discovery suggestion the draft holds the rule of.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftPublishRequest {
    #[serde(default)]
    suggestion: Option<PublishedSuggestionBinding>,
    /// What a validation of the candidate returned, sent back by a publisher
    /// who reviewed its risks. Required when the candidate carries any.
    #[serde(default)]
    risk_acknowledgement: Option<RiskAcknowledgement>,
}

/// The suggestion a publication accepts, and the revision it was read at.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedSuggestionBinding {
    id: String,
    revision: i64,
}

/// A suggestion binding that passed its permission and configuration
/// checks: what it names and the engine that holds it.
struct BoundSuggestion<'a> {
    id: String,
    revision: i64,
    engine: &'a discovery::suggestions::SuggestionEngineHandle,
}

/// Where a draft candidate holds the rule a bound suggestion proposes.
struct SuggestedRuleInCandidate {
    position: usize,
    rule_id: Option<String>,
    /// The recorded operator edit the rule carries, if any.
    operator_edit: Option<&'static str>,
}

/// The operator edit a publication may carry over a shadow proposal: the
/// rule enforced as `deny` in the draft. Recorded in the publication's
/// history summary and audit event.
const OPERATOR_EDIT_SHADOW_ENFORCED_AS_DENY: &str = "shadow_enforced_as_deny";

/// A rule's meaning without its identity: what two rules must agree on to
/// decide the same requests the same way. The id is ignored, and the method
/// and principal lists compare as sets.
pub(super) fn rule_semantics(rule: &rbac::Rule) -> rbac::Rule {
    let mut rule = rule.clone();
    rule.id = None;
    for list in [
        &mut rule.methods,
        &mut rule.principal.roles,
        &mut rule.principal.issuers,
        &mut rule.principal.auth_methods,
        &mut rule.principal.principal_ids,
    ] {
        list.sort();
        list.dedup();
    }
    rule
}

/// Whether `candidate` holds `drafted`, the rule a suggestion's review draft
/// takes, by meaning and under any id. A proposal drafted as `shadow` may
/// also be held as `deny`: enforcing a deny inferred from traffic is the
/// operator's explicit edit, and the publication records it. Every other
/// difference means the candidate does not hold the proposal.
fn suggested_rule_in_candidate(
    candidate: &rbac::Policy,
    drafted: &rbac::Rule,
) -> Option<SuggestedRuleInCandidate> {
    let proposed = rule_semantics(drafted);
    let found = |wanted: &rbac::Rule, operator_edit| {
        candidate
            .rules
            .iter()
            .position(|rule| rule_semantics(rule) == *wanted)
            .map(|position| SuggestedRuleInCandidate {
                position,
                rule_id: candidate.rules[position].id.clone(),
                operator_edit,
            })
    };
    if let Some(held) = found(&proposed, None) {
        return Some(held);
    }
    if drafted.action != rbac::RuleAction::Shadow {
        return None;
    }
    let mut enforced = proposed;
    enforced.action = rbac::RuleAction::Deny;
    found(&enforced, Some(OPERATOR_EDIT_SHADOW_ENFORCED_AS_DENY))
}

/// `409 suggestion_rule_absent`: the draft's candidate does not hold the
/// rule the bound suggestion proposes, so publishing it would not accept
/// the suggestion. Nothing was written.
fn suggestion_rule_absent() -> Response {
    suggestion_draft_conflict(
        "suggestion_rule_absent",
        "the draft does not hold the rule the bound suggestion proposes",
    )
}

/// `POST .../policy/drafts/{id}/publish`: make the draft's candidate the
/// live policy, and, when the body binds a suggestion, accept that
/// suggestion with it (issue #243).
///
/// Two preconditions, both required: [`POLICY_DRAFT_ETAG_HEADER`] names the
/// draft revision being published, and `If-Match` names the live policy
/// ETag it is published over. Under the policy write lock the handler reads
/// the draft, compares its ETag, reads the live policy from its authority,
/// refuses a draft whose pinned base is no longer live (checked before an
/// `If-Match` mismatch, so the usual stale case gets the binding's reason),
/// refuses one whose resources changed since it was saved unless the request
/// names the current resource snapshot,
/// re-validates the candidate against the current authority, and commits it
/// through [`commit_policy_mutation`] -- the same cross-resource and lockout
/// checks, transaction, history, audit and replica install as
/// `PUT .../policy`, whose `If-Match` compare-and-swap still decides a race
/// with another replica. Nothing is written on any refusal, the draft is
/// kept, and the refusal is audited as `policy.draft_publish_refused`.
///
/// A body `{"suggestion":{"id":...,"revision":N}}` also needs
/// `admin:suggestions:write`, decided once the body is read and before any
/// store is. The handler then takes the suggestion lifecycle lock before the
/// policy write lock, as acceptance does, so pending acceptances are
/// settled first and no dismissal or acceptance can interleave. The
/// suggestion is checked exactly as acceptance checks it, at the bound
/// revision (`409 suggestion_stale` when it moved), and the candidate must
/// hold the rule it proposes by meaning, under any id; a `shadow` proposal
/// may be held as `deny`, an operator edit the publication records
/// (`409 suggestion_rule_absent` otherwise). The candidate and the
/// suggestion's transition then commit as one acceptance
/// ([`commit_suggestion_acceptance`]): one transaction in cluster mode, the
/// durable intent sequence in standalone mode.
///
/// After the commit the draft is marked published, which freezes it. That
/// second write is not in the policy transaction: if it fails, the response
/// still reports the committed policy and carries
/// [`POLICY_DRAFT_WARNING_HEADER`], and the draft stays open on the base it
/// was published over. The commit moved the live ETag off that base (a
/// candidate identical to its base changes nothing either way), so a second
/// publication is refused as stale until the owner explicitly re-pins it,
/// and a bound suggestion, already accepted, refuses a second acceptance.
pub(super) async fn policy_draft_publish_endpoint(
    State(suggestions): State<SuggestionsAdminState>,
    Path(draft_id): Path<String>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(
        pins,
        Box::pin(policy_draft_publish(suggestions, draft_id, request)),
    )
    .await
}

/// The precondition headers a draft publication reads: the draft's ETag,
/// the live policy ETag and the optional resource snapshot binding.
const DRAFT_PUBLISH_PRECONDITIONS: &[&str] = &[
    POLICY_DRAFT_ETAG_HEADER,
    "if-match",
    RESOURCE_SNAPSHOT_HEADER,
];

async fn policy_draft_publish(
    suggestions: SuggestionsAdminState,
    draft_id: String,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_DRAFT_PUBLISH_ADMIN_ROUTE);

    let state = &suggestions.policy;
    let (mut parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let (rbac_state, store) =
        match authorized_draft_store(state, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let presented_draft = match presented_draft_etag(
        &parts.headers,
        &HeaderName::from_static(POLICY_DRAFT_ETAG_HEADER),
    ) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };
    let presented_policy = match presented_policy_etag(&parts.headers) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };
    // The optional resource snapshot binding is read like the two
    // preconditions, before any work: a malformed one is the request's
    // fault, not a refusal of the draft. The commit compares it.
    let names_resource_snapshot = match expected_resource_snapshot(&parts.headers) {
        Ok(expected) => expected.is_some(),
        Err(response) => return *response,
    };
    let raw_body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let request = if raw_body.is_empty() {
        PolicyDraftPublishRequest::default()
    } else {
        match serde_json::from_slice::<PolicyDraftPublishRequest>(&raw_body) {
            Ok(request) => request,
            Err(error) => {
                return bad_request(&format!("invalid policy draft publication JSON: {error}"));
            }
        }
    };
    // Whichever commit path the publication takes, it reaches the
    // cross-resource checks with this request, and they ask for it there.
    parts
        .extensions
        .insert(RiskGate(request.risk_acknowledgement));
    let bound = match request.suggestion {
        None => None,
        Some(binding) => {
            let id = binding.id.trim();
            if id.is_empty() || binding.revision < 1 {
                return bad_request(
                    "a suggestion binding names the suggestion id and the revision it was read at",
                );
            }
            // Accepting a suggestion needs the permission its own accept
            // route needs, on top of the policy write every publication
            // needs.
            if let Err(error) = authorized_suggestions_state(
                &suggestions,
                &principal,
                ADMIN_SUGGESTIONS_WRITE_PERMISSION,
            ) {
                return suggestions_admin_authz_error_response(error);
            }
            let Some(engine) = suggestions.suggestion_engine.as_ref() else {
                return suggestions_discovery_not_configured();
            };
            Some(BoundSuggestion {
                id: id.to_owned(),
                revision: binding.revision,
                engine,
            })
        }
    };
    // Every publication is admitted, a keyed one bound first and an exact
    // retry of a committed one answered with its receipt, before the draft,
    // the policy or the suggestion is read or the suggestion lifecycle is
    // reconciled (issue #425, I4). A bound publication is the suggestion's
    // acceptance and is keyed and gated as one. An unkeyed publication asks
    // only the evidence gate; its refusal is also recorded against the
    // draft the path names, which was not read.
    let keyed = parts.headers.contains_key("idempotency-key");
    let admitted = admit_keyed_policy_change(
        state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: if bound.is_some() {
                storage::DocumentAction::PolicySuggestionAccept
            } else {
                storage::DocumentAction::PolicyPublish
            },
            target: &draft_id,
            preconditions: DRAFT_PUBLISH_PRECONDITIONS,
            request: &raw_body,
        },
    )
    .await;
    let caller = match admitted {
        Ok(caller) => caller,
        Err(response) if keyed => return *response,
        Err(response) => {
            emit_policy_draft_event(
                state,
                &parts,
                &principal,
                audit::event::POLICY_DRAFT_PUBLISH_REFUSED,
                json!({
                    "draft_id": draft_id,
                    "draft_revision": null,
                    "reason": authority_events::required::REFUSAL_REASON,
                    "base_etag": null,
                    "candidate_etag": null,
                    "current_policy_etag": null,
                }),
            );
            return *response;
        }
    };

    let owner = policy_draft_owner(&principal);
    let context = PublicationContext {
        state,
        parts: &parts,
        principal: &principal,
    };
    // A bound publication is an acceptance: the lifecycle lock first, then
    // the policy write lane, the order acceptance takes them in.
    let mut lifecycle = match bound {
        Some(_) => match reconciled_suggestion_lifecycle(&suggestions).await {
            Ok(lifecycle) => Some(lifecycle),
            Err(response) => return *response,
        },
        None => None,
    };
    let policy_write_guard = rbac_state.policy_write_guard().await;

    let draft = match owned_draft(store, &owner, &draft_id).await {
        Ok(record) => record,
        Err(response) => return *response,
    };
    if let Some(published_etag) = draft.summary.published_etag.as_deref() {
        let response = PolicyDraftRefusal::Published
            .response_with(json!({ "published_etag": published_etag }));
        return refuse_publication(
            &context,
            &draft.summary,
            PolicyDraftRefusal::Published.reason(),
            None,
            response,
        );
    }
    if policy_draft_etag(&draft.summary) != presented_draft {
        return refuse_publication(
            &context,
            &draft.summary,
            PolicyDraftRefusal::EtagMismatch.reason(),
            None,
            PolicyDraftRefusal::EtagMismatch.response(),
        );
    }

    let (live_policy, live_etag) = match authoritative_policy_and_etag(state, rbac_state).await {
        Ok(view) => view,
        Err(response) => return *response,
    };
    if draft.summary.base_etag != live_etag {
        let response = PolicyDraftRefusal::BaseStale.response_with(json!({
            "base_etag": draft.summary.base_etag,
            "policy_etag": live_etag,
        }));
        return refuse_publication(
            &context,
            &draft.summary,
            PolicyDraftRefusal::BaseStale.reason(),
            Some(&live_etag),
            response,
        );
    }
    if presented_policy != live_etag {
        return refuse_publication(
            &context,
            &draft.summary,
            PolicyDraftRefusal::PolicyEtagMismatch.reason(),
            Some(&live_etag),
            PolicyDraftRefusal::PolicyEtagMismatch.response(),
        );
    }

    // The resources the candidate was validated against when it was saved. A
    // request that names a snapshot says the candidate was reviewed against
    // that one instead, and the commit refuses it unless it is the current
    // one, so the draft's own pin has nothing to add. The commit judges the
    // resources again under its own read; this decides only whether what
    // the owner last reviewed still holds.
    if !names_resource_snapshot {
        let current = live_resource_snapshot(rbac_state);
        let judged = draft_freshness(&draft.summary, &current);
        if judged.resources_changed {
            let response = PolicyDraftRefusal::ResourcesStale.response_with(json!({
                "resource_freshness": judged.freshness,
                "resource_snapshot": current,
            }));
            return refuse_publication(
                &context,
                &draft.summary,
                PolicyDraftRefusal::ResourcesStale.reason(),
                Some(&live_etag),
                response,
            );
        }
    }

    // The bound suggestion, checked exactly as acceptance checks it, at the
    // revision the binding names.
    let reviewed = match bound.as_ref() {
        None => None,
        Some(bound) => {
            let reviewed = reviewable_suggestion_rule(
                bound.engine,
                &bound.id,
                Some(bound.revision),
                suggestion_stale_response,
            )
            .await;
            match reviewed {
                Ok((suggestion, rule)) => {
                    let rule = drafted_suggestion_rule(&suggestion, rule);
                    Some((suggestion, rule))
                }
                Err(refusal) => {
                    return refuse_publication(
                        &context,
                        &draft.summary,
                        refusal.reason,
                        Some(&live_etag),
                        *refusal.response,
                    );
                }
            }
        }
    };

    // The candidate was validated when it was saved, but publication is
    // judged against this binary and the resources current now.
    let validated = validate_policy_candidate(&draft.candidate).and_then(|candidate| {
        validate_policy_write_candidate(state, rbac_state, &live_policy, &candidate)
            .map(|()| candidate)
    });
    let candidate = match validated {
        Ok(candidate) => candidate,
        Err(response) => {
            return refuse_publication(
                &context,
                &draft.summary,
                "policy_draft_candidate_invalid",
                Some(&live_etag),
                *response,
            );
        }
    };

    let mut diff_summary = json!({
        "action": "policy_draft_published",
        "draft_id": draft.summary.draft_id,
        "draft_revision": draft.summary.revision,
        "base_etag": draft.summary.base_etag,
    });
    let accepted = match reviewed.as_ref() {
        None => None,
        Some((suggestion, rule)) => {
            let Some(held) = suggested_rule_in_candidate(&candidate, rule) else {
                return refuse_publication(
                    &context,
                    &draft.summary,
                    "suggestion_rule_absent",
                    Some(&live_etag),
                    suggestion_rule_absent(),
                );
            };
            let binding = json!({
                "id": suggestion.id,
                "revision": suggestion.revision,
                "rule_id": held.rule_id,
                "position": held.position,
                "operator_edit": held.operator_edit,
            });
            if let Value::Object(fields) = &mut diff_summary {
                fields.insert("suggestion".to_owned(), binding.clone());
            }
            Some((suggestion, binding))
        }
    };

    // Publishing a draft replaces the whole live document, exactly as
    // `PUT /admin/policy` does, so its change evidence names the same
    // operation; the diff summary is what records the draft it came from.
    // A bound publication is the suggestion's acceptance, and commits as
    // one.
    let (commit, accepted_suggestion) = match (accepted.as_ref(), bound.as_ref()) {
        (Some((suggestion, _)), Some(bound)) => {
            let Some(lifecycle) = lifecycle.as_mut() else {
                tracing::error!(
                    "a bound draft publication does not hold the suggestion lifecycle lock"
                );
                return internal_server_error("policy draft publication failed");
            };
            let committed = commit_suggestion_acceptance(
                SuggestionAcceptContext {
                    state: &suggestions,
                    parts: &parts,
                    principal: &principal,
                    rbac_state,
                    policy_write_guard: &policy_write_guard,
                    caller: caller.as_ref(),
                },
                lifecycle,
                bound.engine,
                SuggestionAcceptanceCandidate {
                    origin: discovery::suggestions::SuggestionAcceptanceOrigin::DraftPublish,
                    suggestion,
                    before_policy: &live_policy,
                    current_etag: &live_etag,
                    candidate: &candidate,
                    diff_summary,
                },
            )
            .await;
            match committed {
                Ok(committed) => (
                    PolicyMutationCommitResult {
                        after_policy: committed.policy,
                        new_etag: committed.etag,
                        history_append_failed: committed.history_append_failed,
                    },
                    Some(committed.suggestion),
                ),
                Err(SuggestionAcceptanceFailure::Refused { reason, response }) => {
                    return refuse_publication(
                        &context,
                        &draft.summary,
                        reason,
                        Some(&live_etag),
                        *response,
                    );
                }
                // The policy was committed, so this is not a refusal and is
                // not recorded as one.
                Err(SuggestionAcceptanceFailure::Incomplete(response)) => return *response,
                // An exact keyed retry answered with its receipt: this
                // request wrote nothing and records nothing.
                Err(SuggestionAcceptanceFailure::Replayed(response)) => return *response,
            }
        }
        _ => {
            let committed = commit_policy_mutation(
                PolicyMutationCommitContext {
                    state,
                    rbac_state,
                    policy_write_guard: &policy_write_guard,
                    parts: &parts,
                    principal: &principal,
                    caller: caller.as_ref(),
                    planned: None,
                    approval_id: None,
                },
                storage::DocumentAction::PolicyPublish,
                &live_policy,
                &live_etag,
                &candidate,
                diff_summary,
            )
            .await;
            match committed {
                Ok(commit) => (commit, None),
                // The authority refused the commit and wrote nothing: as
                // much a decision not to change enforcement as a refusal
                // before it.
                Err(PolicyMutationFailure::Refused(refusal, response)) => {
                    return refuse_publication(
                        &context,
                        &draft.summary,
                        commit_refusal_reason(refusal),
                        Some(&live_etag),
                        *response,
                    );
                }
                // Something was written before a later step failed, so this
                // is not a refusal and is not recorded as one.
                Err(PolicyMutationFailure::Incomplete(response)) => return *response,
                // An exact keyed retry answered with its receipt: this
                // request wrote nothing and records nothing.
                Err(PolicyMutationFailure::Replayed(response)) => return *response,
            }
        }
    };
    if let Some(suggestion) = accepted_suggestion.as_ref() {
        if crashes_at(&suggestion.id, AcceptanceBoundary::SuggestionAccepted) {
            return crashed_at(AcceptanceBoundary::SuggestionAccepted);
        }
    }

    let marked = store
        .update(
            &owner,
            &draft_id,
            draft.summary.revision,
            PolicyDraftChange::Published {
                published_etag: &commit.new_etag,
            },
        )
        .await;
    let draft_state_recorded = match marked {
        Ok(Some(_)) => true,
        Ok(None) => {
            tracing::error!(
                "a published policy draft changed before it could be marked published; it stays open on a stale base"
            );
            false
        }
        Err(error) => {
            tracing::error!(
                error = %error,
                "a published policy draft could not be marked published; it stays open on a stale base"
            );
            false
        }
    };
    let mut published = json!({
        "draft_id": draft.summary.draft_id,
        "draft_revision": draft.summary.revision,
        "base_etag": draft.summary.base_etag,
        "candidate_etag": draft.summary.candidate_etag,
        "policy_etag": commit.new_etag,
        "draft_state_recorded": draft_state_recorded,
    });
    if let (Some((_, binding)), Value::Object(fields)) = (accepted, &mut published) {
        fields.insert("suggestion".to_owned(), binding);
    }
    emit_policy_draft_event(
        state,
        &parts,
        &principal,
        audit::event::POLICY_DRAFT_PUBLISHED,
        published,
    );

    let mut response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(commit.after_policy),
    )
        .into_response();
    if !draft_state_recorded {
        response.headers_mut().insert(
            HeaderName::from_static(POLICY_DRAFT_WARNING_HEADER),
            HeaderValue::from_static(POLICY_DRAFT_STATE_NOT_RECORDED_WARNING),
        );
    }
    with_policy_history_append_warning(response, commit.history_append_failed)
}

/// `POST .../suggestions/{id}/draft`. An empty body (or `{}`) opens the
/// suggestion in a new draft; `draft_id` names an open draft of the caller's
/// to add its rule to instead.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuggestionDraftRequest {
    #[serde(default)]
    draft_id: Option<String>,
}

/// A suggestion opened in a draft: the draft as `GET .../drafts/{id}` shows
/// it, the suggestion as it was read, and the rule the draft now holds for
/// it at `position` in the candidate's `rules`.
#[derive(Serialize)]
struct SuggestionDraftView<'a> {
    draft: PolicyDraftView<'a>,
    suggestion: &'a discovery::suggestions::RuleSuggestion,
    /// Whether the suggestion is still bound to the live policy and
    /// resources it was generated against (issue #243, item 19). Drafting
    /// is itself the review that re-checks it, so a stale or unbound
    /// suggestion is still drafted; this says what changed.
    freshness: &'a discovery::suggestion_binding::SuggestionFreshness,
    rule: &'a rbac::Rule,
    position: usize,
}

/// `409` for a candidate that cannot take a suggestion's rule, with a stable
/// reason. Nothing was written.
fn suggestion_draft_conflict(reason: &'static str, error: &'static str) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({ "error": error, "reason": reason })),
    )
        .into_response()
}

/// `base` with `rule` appended, the position a suggestion's rule always
/// takes, as `POST .../policy/rules` and acceptance append it. A rule the
/// candidate already holds (the same rule under any identifier) is refused
/// rather than added twice, and so is a proposed identifier the candidate
/// already uses; a rule without one gets a fresh identifier, so it keeps its
/// identity through later edits of the draft.
fn candidate_with_suggested_rule(
    base: &rbac::Policy,
    mut rule: rbac::Rule,
) -> ResponseResult<(rbac::Policy, usize)> {
    let already_present = base.rules.iter().any(|existing| {
        let mut existing = existing.clone();
        existing.id.clone_from(&rule.id);
        existing == rule
    });
    if already_present {
        return Err(Box::new(suggestion_draft_conflict(
            "suggestion_rule_already_present",
            "the candidate already holds the rule this suggestion proposes",
        )));
    }
    match rule.id.as_deref() {
        Some(rule_id) if policy_rule_ids(base).iter().any(|id| id == rule_id) => {
            return Err(Box::new(suggestion_draft_conflict(
                "suggestion_rule_id_taken",
                "the candidate already uses the rule id this suggestion proposes",
            )));
        }
        Some(_) => {}
        None => rule.id = Some(generate_unique_rule_id(base)),
    }
    let position = base.rules.len();
    let mut candidate = base.clone();
    candidate.rules.push(rule);
    Ok((candidate, position))
}

/// `POST .../suggestions/{id}/draft`: write the rule a discovery suggestion
/// proposes into a policy draft for review, instead of applying it (issue
/// #243, slice 19).
///
/// Needs `admin:suggestions:read`, to read the suggestion, and
/// `admin:policy:write`, the permission every draft write needs; both are
/// decided before any store or body is read. The suggestion is checked
/// exactly as acceptance checks it ([`reviewable_suggestion_rule`]): open,
/// at the revision [`SUGGESTION_REVISION_HEADER`] names when it names one,
/// identity-bound, and still describable as a direct rule by current
/// routing state, which also recomputes an HTTP rule's `dispatch`. A
/// signal-derived proposal to deny is drafted as `shadow`: a draft never
/// starts by enforcing a deny that was only inferred from traffic.
///
/// `If-Match` names the live policy ETag the suggestion was reviewed
/// against, exactly one strong tag. Without `draft_id` the rule is appended
/// to a copy of that live policy, saved as a new draft pinned to it. With
/// `draft_id`, [`POLICY_DRAFT_ETAG_HEADER`] must name the draft's current
/// ETag, and the draft must be the caller's, open, and pinned to that same
/// live ETag -- no silent rebase: a stale draft is
/// `409 policy_draft_base_stale` and is left alone -- and the rule is
/// appended to its candidate as a compare-and-set on the draft's revision.
/// Either way the candidate is validated like a policy write, and bounded
/// and owner-scoped like every draft.
///
/// Nothing live changes: the policy keeps its ETag, and the suggestion keeps
/// its state and revision. The draft is published, or not, through
/// `POST .../policy/drafts/{id}/publish` like any other; only a publication
/// whose body binds the suggestion moves it, accepting it with the commit.
/// A written draft emits `policy.draft_changed` and
/// `policy.suggestion_drafted`; a refusal writes and emits nothing.
///
/// The answer and the `policy.suggestion_drafted` event carry the
/// suggestion's generation freshness against the live policy and resources
/// (issue #243, item 19), as a status and reason codes only. Drafting never
/// refuses on it: opening a stale or unbound suggestion in a draft is the
/// review that re-checks it.
pub(super) async fn rule_suggestion_draft_endpoint(
    State(state): State<SuggestionsAdminState>,
    Path(id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(SUGGESTION_DRAFT_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    if let Err(error) =
        authorized_suggestions_state(&state, &principal, ADMIN_SUGGESTIONS_READ_PERMISSION)
    {
        return suggestions_admin_authz_error_response(error);
    }
    let (rbac_state, store) =
        match authorized_draft_store(&state.policy, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(context) => context,
            Err(response) => return *response,
        };

    let id = id.trim();
    if id.is_empty() {
        return bad_request("invalid suggestion id");
    }
    let Some(suggestion_engine) = state.suggestion_engine.as_ref() else {
        return suggestions_discovery_not_configured();
    };
    let presented_policy = match presented_policy_etag(&parts.headers) {
        Ok(etag) => etag,
        Err(response) => return *response,
    };
    let expected_revision = match expected_suggestion_revision(&parts.headers) {
        Ok(expected_revision) => expected_revision,
        Err(response) => return *response,
    };
    let draft_etag_header = HeaderName::from_static(POLICY_DRAFT_ETAG_HEADER);
    let presented_draft = if parts.headers.contains_key(&draft_etag_header) {
        match presented_draft_etag(&parts.headers, &draft_etag_header) {
            Ok(etag) => Some(etag),
            Err(response) => return *response,
        }
    } else {
        None
    };
    let body = match read_request_body(body, state.policy.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let request = if body.is_empty() {
        SuggestionDraftRequest::default()
    } else {
        match serde_json::from_slice::<SuggestionDraftRequest>(&body) {
            Ok(request) => request,
            Err(error) => {
                return bad_request(&format!("invalid suggestion draft JSON: {error}"));
            }
        }
    };
    // The draft ETag is a precondition on an existing draft, so it travels
    // with `draft_id` or not at all.
    let target = match (request.draft_id, presented_draft) {
        (Some(draft_id), Some(draft_etag)) => Some((draft_id, draft_etag)),
        (Some(_), None) => return PolicyDraftRefusal::EtagRequired.response(),
        (None, Some(_)) => {
            return bad_request(
                "the policy draft ETag precondition applies only to a request that names draft_id",
            );
        }
        (None, None) => None,
    };

    // Opening reads only, but under the lifecycle lock, so it waits for an
    // acceptance in flight and settles any an earlier request or process
    // left pending (issue #243) before it reads the suggestion.
    let _lifecycle = match reconciled_suggestion_lifecycle(&state).await {
        Ok(lifecycle) => lifecycle,
        Err(response) => return *response,
    };
    let (suggestion, rule) = match reviewable_suggestion_rule(
        suggestion_engine,
        id,
        expected_revision,
        suggestion_transition_refused_response,
    )
    .await
    {
        Ok(reviewed) => reviewed,
        Err(refusal) => return *refusal.response,
    };
    let rule = drafted_suggestion_rule(&suggestion, rule);

    let (live_policy, live_etag) =
        match authoritative_policy_and_etag(&state.policy, rbac_state).await {
            Ok(view) => view,
            Err(response) => return *response,
        };
    if presented_policy != live_etag {
        return PolicyDraftRefusal::PolicyEtagMismatch.response();
    }
    let freshness = discovery::suggestion_binding::suggestion_freshness(
        suggestion.generation.as_ref(),
        Some(&live_generation_state(&live_etag, rbac_state)),
        rule_is_live(&live_rule_semantics(&live_policy), &rule),
    );

    let owner = policy_draft_owner(&principal);
    let existing = match target {
        None => None,
        Some((draft_id, draft_etag)) => {
            let draft = match owned_draft(store, &owner, &draft_id).await {
                Ok(record) => record,
                Err(response) => return *response,
            };
            if let Some(published_etag) = draft.summary.published_etag.as_deref() {
                return PolicyDraftRefusal::Published
                    .response_with(json!({ "published_etag": published_etag }));
            }
            if policy_draft_etag(&draft.summary) != draft_etag {
                return PolicyDraftRefusal::EtagMismatch.response();
            }
            if draft.summary.base_etag != live_etag {
                return PolicyDraftRefusal::BaseStale.response_with(json!({
                    "base_etag": draft.summary.base_etag,
                    "policy_etag": live_etag,
                }));
            }
            Some(draft)
        }
    };

    let base = existing
        .as_ref()
        .map_or(&live_policy, |draft| &draft.candidate);
    let (candidate, position) = match candidate_with_suggested_rule(base, rule) {
        Ok(prepared) => prepared,
        Err(response) => return *response,
    };
    let candidate = match validate_policy_candidate(&candidate) {
        Ok(candidate) => candidate,
        Err(response) => return *response,
    };
    if let Err(response) = within_candidate_bound(&candidate) {
        return *response;
    }
    let resources = live_resource_snapshot(rbac_state);
    let resource_pin = match policy_resource_pin(&resources) {
        Ok(pin) => pin,
        Err(response) => return *response,
    };
    if let Err(response) =
        validate_policy_write_candidate(&state.policy, rbac_state, &live_policy, &candidate)
    {
        return *response;
    }

    let (status, action, record) = match existing {
        None => {
            let Some(draft_id) = new_policy_draft_id() else {
                tracing::error!("the operating system could not supply a policy draft identifier");
                return PolicyDraftRefusal::Unavailable.response();
            };
            let created = store
                .create(NewPolicyDraft {
                    draft_id: &draft_id,
                    owner: &owner,
                    base_etag: &live_etag,
                    candidate: &candidate,
                    resource_pin: &resource_pin,
                })
                .await;
            match created {
                Ok(PolicyDraftCreated::Created(record)) => {
                    (StatusCode::CREATED, "created", *record)
                }
                Ok(PolicyDraftCreated::OwnerQuotaExceeded) => {
                    return PolicyDraftRefusal::OwnerQuotaExceeded.response_with(
                        json!({ "max_drafts_per_owner": store.limits().max_per_owner }),
                    );
                }
                Ok(PolicyDraftCreated::DeploymentQuotaExceeded) => {
                    return PolicyDraftRefusal::DeploymentQuotaExceeded
                        .response_with(json!({ "max_drafts": store.limits().max_total }));
                }
                Err(error) => return policy_draft_store_failed(&error),
            }
        }
        Some(draft) => {
            let updated = store
                .update(
                    &owner,
                    &draft.summary.draft_id,
                    draft.summary.revision,
                    PolicyDraftChange::Candidate {
                        candidate: &candidate,
                        base_etag: &draft.summary.base_etag,
                        resource_pin: &resource_pin,
                    },
                )
                .await;
            match updated {
                Ok(Some(record)) => (StatusCode::OK, "updated", record),
                Ok(None) => return lost_draft_write(store, &owner, &draft.summary.draft_id).await,
                Err(error) => return policy_draft_store_failed(&error),
            }
        }
    };

    emit_policy_draft_changed(
        &state.policy,
        &parts,
        &principal,
        action,
        &record.summary,
        false,
    );
    let rule = record.candidate.rules.get(position);
    emit_policy_draft_event(
        &state.policy,
        &parts,
        &principal,
        audit::event::POLICY_SUGGESTION_DRAFTED,
        json!({
            "suggestion_id": suggestion.id,
            "suggestion_revision": suggestion.revision,
            "suggestion_type": suggestion.suggestion_type,
            "draft_id": record.summary.draft_id,
            "draft_revision": record.summary.revision,
            "draft_created": action == "created",
            "base_etag": record.summary.base_etag,
            "candidate_etag": record.summary.candidate_etag,
            "rule_id": rule.and_then(|rule| rule.id.as_deref()),
            "position": position,
            "generation_freshness": freshness.status,
            "generation_freshness_reasons": freshness.reasons,
        }),
    );
    // The store hands back the candidate it wrote, which is the one built
    // above; a rule missing from it is a store fault, answered after the
    // write it cannot undo has been recorded.
    let Some(rule) = rule else {
        tracing::error!("a policy draft written for a suggestion does not hold its rule");
        return internal_server_error("policy draft could not be rendered");
    };
    let draft = match draft_view(&record.summary, Some(&record.candidate), &resources) {
        Ok(view) => view,
        Err(response) => return *response,
    };
    private_draft_response(
        status,
        &record.summary,
        SuggestionDraftView {
            draft,
            suggestion: &suggestion,
            freshness: &freshness,
            rule,
            position,
        },
    )
}
