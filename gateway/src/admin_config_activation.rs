//! Making a planned configuration change take effect without a restart
//! (issue #242, ADR-0008, "Ledger mode").
//!
//! Only a change of one document, the policy or the tools, can. It passes two
//! sets of checks before anything is written: the ledger's
//! ([`gateway_config::revisions::RevisionService::prepare_apply`]) and the ones
//! the document's own admin API makes, so a bundle cannot carry in what a
//! policy or tools change would be refused for. The revision is then recorded
//! as the desired and active one in one transaction, and the document is
//! installed, which cannot fail, under the lock that API's changes take.
use super::*;
use gateway_config::{
    bundle::BundledResource,
    revisions::{edits::EditedResource, Applied, ApplyRequest, ApplyStep, RevisionError},
};
use std::{sync::PoisonError, time::SystemTime};

/// The largest answer of the policy API's checks that is passed on.
const MAX_CHECK_BYTES: usize = 1024 * 1024;

/// A planned change on its way through the policy commit
/// ([`commit_policy_mutation`]), which records it in place of an edit.
pub(super) struct PlannedActivation {
    prepared: Mutex<Option<config::bundle::ProductionApply>>,
    outcome: Mutex<Option<Activated>>,
}

struct Activated {
    applied: Applied,
    served: Arc<config::bundle::ServedBundle>,
}

impl PlannedActivation {
    fn new(prepared: config::bundle::ProductionApply) -> Self {
        Self {
            prepared: Mutex::new(Some(prepared)),
            outcome: Mutex::new(None),
        }
    }
}

fn take<T>(slot: &Mutex<Option<T>>) -> Option<T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// Applies `request`, which asks to take effect at once.
pub(super) async fn activate(
    state: &StatusAdminState,
    (principal, rbac): Caller,
    parts: &http::request::Parts,
    request: ApplyRequest,
) -> ResponseResult<Response> {
    let owner = state.config.bundle.clone().ok_or_else(unfinished)?;
    let plan = request.plan.clone();
    // Held from the checks to the commit, so the policy they were made
    // against is the one that is replaced.
    let guard = rbac.policy_write_guard().await;
    let (ledger, permissions, holder) = (Arc::clone(&owner), rbac.clone(), principal.clone());
    let step = tokio::task::spawn_blocking(move || {
        ledger.prepare_apply(
            request,
            |permission| permissions.principal_has_permission(&holder, permission),
            SystemTime::now(),
        )
    })
    .await
    .map_err(|_| unfinished())?
    .map_err(configuration_refusal)?;
    let prepared = match step {
        ApplyStep::Replayed(applied) => return applied_response(StatusCode::OK, &applied),
        ApplyStep::Ready(prepared) => *prepared,
    };
    let restart = || configuration_refusal(RevisionError::RestartRequired);
    let (activated, history_append_failed) = match prepared.resource() {
        Some(EditedResource::Policy) => {
            let Some(BundledResource::Bundle { document, .. }) = &prepared.bundle().policy else {
                return Err(restart());
            };
            let candidate = document.clone();
            let context = PolicyMutationCommitContext {
                state: &state.policy,
                rbac_state: &rbac,
                policy_write_guard: &guard,
                parts,
                principal: &principal,
                caller: None,
                planned: Some(&PlannedActivation::new(prepared)),
                approval_id: None,
            };
            activate_policy(context, &candidate, plan.as_str()).await?
        }
        Some(EditedResource::Tools) => {
            let activated = activate_tools(state, parts, &principal, owner, prepared).await?;
            (activated, false)
        }
        // The ledger prepares no other change to take effect at once.
        None => return Err(restart()),
    };
    emit_activated(state, parts, &principal, &plan, &activated);
    let response = applied_response(StatusCode::CREATED, &activated.applied)?;
    Ok(with_policy_history_append_warning(
        response,
        history_append_failed,
    ))
}

/// The whole of `PUT /policy` after its body is read, with the ledger's
/// prepared change in place of an edit.
async fn activate_policy(
    context: PolicyMutationCommitContext<'_, '_>,
    candidate: &rbac::Policy,
    plan: &str,
) -> ResponseResult<(Activated, bool)> {
    let planned = context.planned.ok_or_else(unfinished)?;
    let rollback = planned
        .prepared
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(config::bundle::ProductionApply::is_rollback);
    let (before, etag) = authoritative_policy_and_etag(context.state, context.rbac_state).await?;
    if candidate.egress != before.egress {
        return Err(configuration_refusal(RevisionError::RestartRequired));
    }
    if let Err(error) = context.rbac_state.validate_proxy_dispatch_policy(candidate) {
        let answer = policy_validation_failed(vec![policy_error_message(&error)]);
        return Err(policy_refused(answer).await);
    }
    let (action, summary) = if rollback {
        (
            storage::DocumentAction::PolicyRollback,
            "configuration_rolled_back",
        )
    } else {
        (
            storage::DocumentAction::PolicyPublish,
            "configuration_applied",
        )
    };
    let summary = json!({ "action": summary, "plan": plan });
    let committed =
        match commit_policy_mutation(context, action, &before, &etag, candidate, summary).await {
            Ok(committed) => committed,
            Err(PolicyMutationFailure::Refused(
                PolicyCommitRefusal::CandidateInvalid
                | PolicyCommitRefusal::ResourcesRefused
                | PolicyCommitRefusal::RequiredTestsFailed,
                answer,
            )) => return Err(policy_refused(*answer).await),
            Err(PolicyMutationFailure::Refused(
                PolicyCommitRefusal::AuthorityEvidenceUnsupported,
                _,
            )) => return Err(evidence_unsupported()),
            Err(failure) => return Err(failure.into_response()),
        };
    let activated = take(&planned.outcome).ok_or_else(unfinished)?;
    Ok((activated, committed.history_append_failed))
}

/// The commit of [`commit_policy_mutation`] for a planned change: the
/// prepared revision becomes the active one, and its policy the live snapshot.
pub(super) async fn record_planned_policy(
    context: &PolicyMutationCommitContext<'_, '_>,
    planned: &PlannedActivation,
) -> Result<(), PolicyMutationFailure> {
    let refused = |response| PolicyMutationFailure::Refused(PolicyCommitRefusal::Failed, response);
    require_writable_policy(context.state).map_err(refused)?;
    let owner = context.state.bundle.clone();
    let (Some(owner), Some(prepared)) = (owner, take(&planned.prepared)) else {
        return Err(refused(unfinished()));
    };
    let outcome = tokio::task::spawn_blocking(move || {
        owner.activate_apply(prepared, std::time::SystemTime::now())
    })
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "a configuration change did not finish");
        PolicyMutationFailure::Incomplete(unfinished())
    })?;
    let (applied, served) = outcome.map_err(|error| refused(configuration_refusal(error)))?;
    let Some(served) = served else {
        // Another request recorded the same change in between.
        let answer = applied_response(StatusCode::OK, &applied).map_err(refused)?;
        return Err(PolicyMutationFailure::Replayed(Box::new(answer)));
    };
    if let Some(policy) = &served.policy {
        context
            .rbac_state
            .install_policy_locked(policy.clone(), context.policy_write_guard);
    }
    *planned
        .outcome
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Activated { applied, served });
    Ok(())
}

/// Replaces the local tools, as an OpenAPI registration does: under the
/// tools' write lock, with the registry's checks around the commit.
async fn activate_tools(
    state: &StatusAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    owner: Arc<config::bundle::BundleAuthority>,
    prepared: config::bundle::ProductionApply,
) -> ResponseResult<Activated> {
    let tools_state = &state.tools;
    admit_authority_change_for(
        &tools_state.authority_evidence,
        storage::DocumentAction::ToolsPublish.into(),
        authority_events::required::RequestForm::of(
            false,
            &auth::change_actor::ChangeActor::from_principal(principal),
        ),
        &tools_state.audit,
        parts,
        principal,
        &tools_state.client_ip_policy,
    )
    .map_err(|_| evidence_unsupported())?;
    // A gateway whose tools have another writer takes none from its ledger.
    if tools_state.tools_file.is_some() || owner.served().tools.is_none() {
        return Err(configuration_refusal(RevisionError::RestartRequired));
    }
    let writer = tools_state.clone();
    let activated =
        tokio::task::spawn_blocking(move || replace_local_tools(&writer, &owner, prepared))
            .await
            .map_err(|_| unfinished())??;
    let count = activated
        .served
        .tools
        .as_ref()
        .map_or(0, |tools| tools.definitions.len());
    tools_state.audit.emit(audit::AuditEvent::new(
        audit::event::TOOL_REGISTRY_CHANGED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(
            &parts.headers,
            &parts.extensions,
            &tools_state.client_ip_policy,
        ),
        Some(auth::actor_from_principal(principal)),
        json!({
            "action": "configuration_applied",
            "tools_file": "configuration ledger",
            "tool_count": count,
        }),
    ));
    Ok(activated)
}

/// Blocking.
fn replace_local_tools(
    state: &ToolAdminState,
    owner: &config::bundle::BundleAuthority,
    prepared: config::bundle::ProductionApply,
) -> ResponseResult<Activated> {
    use tools::definitions::McpCatalogPublishError;
    let _guard = state
        .write_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(BundledResource::Bundle { document, .. }) = &prepared.bundle().tools else {
        return Err(configuration_refusal(RevisionError::RestartRequired));
    };
    let definitions = document.clone();
    let previous = owner
        .served()
        .tools
        .as_ref()
        .map(|tools| tools.definitions.clone())
        .unwrap_or_default();
    let mut activated = None;
    let mut replayed = None;
    let written =
        state
            .registry
            .replace_local_definitions_with_persist(definitions, || {
                match owner.activate_apply(prepared, SystemTime::now()) {
                    Ok((applied, Some(served))) => {
                        activated = Some(Activated { applied, served });
                        Ok(())
                    }
                    Ok((applied, None)) => {
                        replayed = Some(applied);
                        Err(None)
                    }
                    Err(error) => Err(Some(error)),
                }
            });
    let Err(error) = written else {
        return activated.ok_or_else(unfinished);
    };
    // As a refused registration does: the Connection dependency check keeps
    // what it was last shown, so show it what is served again.
    if state
        .registry
        .replace_local_definitions_with_persist(previous, || Ok::<(), Infallible>(()))
        .is_err()
    {
        tracing::error!("failed to restore the served tools after a refused configuration change");
    }
    if let Some(applied) = replayed {
        return Err(Box::new(applied_response(StatusCode::OK, &applied)?));
    }
    Err(match error {
        McpCatalogPublishError::Registry(error) => {
            tracing::warn!(error = %error, "a configuration change's tools conflict with the active registry");
            Box::new(refused(
                StatusCode::CONFLICT,
                "the tools conflict with the ones this gateway already serves from its Connections and MCP servers",
                "apply.tools_refused",
            ))
        }
        McpCatalogPublishError::Persist(Some(error)) => configuration_refusal(error),
        McpCatalogPublishError::Persist(None) => unfinished(),
    })
}

/// `config.activated`, and `config.rolled_back` when it was one.
fn emit_activated(
    state: &StatusAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    plan: &gateway_config::ledger::PlanId,
    activated: &Activated,
) {
    let edit = config::bundle::RecordedEdit {
        served: Arc::clone(&activated.served),
        revision: activated.applied.revision.clone(),
    };
    emit_configuration_edited(
        &state.audit,
        &state.policy.client_ip_policy,
        parts,
        principal,
        &edit,
        Some(plan),
    );
    if matches!(
        activated.applied.revision.operation,
        gateway_config::ledger::Operation::Rollback { .. }
    ) {
        emit_staged(state, parts, principal, plan, &activated.applied);
    }
}

fn evidence_unsupported() -> Box<Response> {
    Box::new(refused(
        StatusCode::CONFLICT,
        "this deployment requires durable evidence of an authority change, which this one does not record; nothing was changed",
        authority_events::required::REFUSAL_REASON,
    ))
}

/// A policy the policy API's own checks refused, with their answer.
async fn policy_refused(answer: Response) -> Box<Response> {
    let checks = axum::body::to_bytes(answer.into_body(), MAX_CHECK_BYTES)
        .await
        .ok()
        .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
        .unwrap_or_else(|| json!({}));
    Box::new(
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "the policy API's own checks refuse this policy; nothing was changed",
                "reason": "apply.policy_refused",
                "checks": checks,
            })),
        )
            .into_response(),
    )
}
