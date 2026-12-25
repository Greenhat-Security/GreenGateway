//! admin events boundary extracted from the application composition root.
use super::*;

/// The `policy.changed` record of a committed policy write: the before and
/// after summary and the `diff_summary`, plus what the cross-resource checks
/// that admitted it read and found (issue #243, slice 8) -- the digest of the
/// resource snapshot and the stable codes of the risks it carried, never
/// what they describe -- and, when policy tests are required, the stored
/// suite version and ETag that admitted it and its case count, and, when
/// approval is required, the request and the two people behind it.
pub(super) fn emit_policy_published(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    before: &rbac::Policy,
    after: &rbac::Policy,
    diff_summary: Value,
    review: &PublicationReview,
) {
    let mut payload = policy_change_payload(before, after);
    if let Some(payload) = payload.as_object_mut() {
        payload.insert("diff_summary".to_owned(), diff_summary);
        payload.insert(
            "resource_snapshot_digest".to_owned(),
            json!(review.resource_snapshot_digest),
        );
        payload.insert("risks".to_owned(), json!(review.risks));
        if review.risks_acknowledged {
            payload.insert("risks_acknowledged".to_owned(), json!(true));
        }
        if let Some(required_tests) = review.required_tests.as_ref() {
            payload.insert("required_tests".to_owned(), required_tests.to_json());
        }
        if let Some(approval) = review.approval.as_ref() {
            payload.insert("approval".to_owned(), approval_evidence(approval));
        }
    }

    emit_policy_changed_payload(state, parts, principal, payload);
}

/// A policy write the cross-resource checks, the required policy tests or the
/// required approval refused, and what it was compared with. Stable codes, an ETag, a digest
/// and counts only: no principals, hosts, paths, case ids or policy
/// contents.
pub(super) struct PolicyPublicationRefusal<'a> {
    /// The `diff_summary.action` the write would have recorded.
    pub(super) action: Option<&'a str>,
    /// The codes that refused it, sorted and unique.
    pub(super) codes: &'a [&'static str],
    /// The ETag of the policy it would have replaced.
    pub(super) policy_etag: &'a str,
    pub(super) resource_snapshot_digest: Option<&'a str>,
    /// What the required suite said, when it refused the write: its status,
    /// the stored suite's version and ETag, and the summary counts.
    pub(super) required_tests: Option<Value>,
}

pub(super) fn emit_policy_publication_refused(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    refusal: PolicyPublicationRefusal<'_>,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let mut payload = json!({
        "action": refusal.action,
        "codes": refusal.codes,
        "policy_etag": refusal.policy_etag,
        "resource_snapshot_digest": refusal.resource_snapshot_digest,
    });
    if let (Some(required_tests), Some(payload)) = (refusal.required_tests, payload.as_object_mut())
    {
        payload.insert("required_tests".to_owned(), required_tests);
    }

    state.audit.emit(audit::AuditEvent::new(
        audit::event::POLICY_PUBLICATION_REFUSED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

pub(super) fn emit_policy_changed_payload(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    payload: Value,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));

    state.audit.emit(audit::AuditEvent::new(
        audit::event::POLICY_CHANGED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

/// A promotion or disable bound to a shadow review that was refused, and
/// the bindings it was compared on. Digests, ETags and the stable reason
/// only: no principals, samples, paths or policy contents.
pub(super) struct ShadowTransitionRefusal<'a> {
    pub(super) transition: ShadowReviewTransition,
    pub(super) rule_id: &'a str,
    pub(super) reason: &'static str,
    pub(super) binding: &'a ShadowReviewBinding,
    pub(super) current_policy_etag: Option<&'a str>,
    pub(super) current_evidence_digest: Option<&'a str>,
}

pub(super) fn emit_policy_shadow_transition_refused(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    refusal: ShadowTransitionRefusal<'_>,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let mut payload = json!({
        "transition": refusal.transition.as_str(),
        "rule_id": refusal.rule_id,
        "reason": refusal.reason,
        "reviewed_policy_etag": refusal.binding.policy_etag,
        "reviewed_evidence_digest": refusal.binding.evidence_digest,
    });
    if let Some(payload) = payload.as_object_mut() {
        if let Some(etag) = refusal.current_policy_etag {
            payload.insert("current_policy_etag".to_owned(), json!(etag));
        }
        if let Some(digest) = refusal.current_evidence_digest {
            payload.insert("current_evidence_digest".to_owned(), json!(digest));
        }
    }

    state.audit.emit(audit::AuditEvent::new(
        audit::event::POLICY_SHADOW_TRANSITION_REFUSED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

pub(super) fn emit_service_token_changed(
    state: &TokenAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    action: &'static str,
    record: &auth::tokens::TokenRecord,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    let mut payload = json!({
        "action": action,
        "token_id": &record.id,
        "token_prefix": &record.token_prefix,
        "scopes": &record.scopes,
        "created_by": &record.created_by,
    });
    if let Some(name) = record.name.as_deref() {
        payload["token_name"] = json!(name);
    }
    if let Some(expires_at) = record.expires_at.as_deref() {
        payload["expires_at"] = json!(expires_at);
    }
    if let Some(revoked_at) = record.revoked_at.as_deref() {
        payload["revoked_at"] = json!(revoked_at);
    }

    state.audit.emit(audit::AuditEvent::new(
        audit::event::SERVICE_TOKEN_CHANGED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

pub(super) fn emit_connection_changed(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    action: &'static str,
    record: &connections::store::StoredConnection,
    changed_fields: &[&'static str],
    credential_changed: bool,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    let summary = record.safe_summary(None);
    let payload = json!({
        "action": action,
        "connection_id": &record.id,
        "kind": record.write.kind,
        "source": "managed",
        "enabled": record.write.enabled,
        "authentication": summary.authentication,
        "changed_fields": changed_fields,
        "revisions": &record.revisions,
    });

    state.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_CHANGED,
        request_id.clone(),
        source_ip.clone(),
        actor.clone(),
        payload.clone(),
    ));
    if credential_changed {
        state.audit.emit(audit::AuditEvent::new(
            audit::event::CONNECTION_CREDENTIAL_CHANGED,
            request_id,
            source_ip,
            actor,
            payload,
        ));
    }
}

pub(super) fn emit_connection_secret_changed(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    action: &'static str,
    metadata: &connections::secret::SecretAliasMetadata,
    dependency_count: usize,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_SECRET_CHANGED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "action": action,
            "resource": "encrypted_local_secret",
            "secret_id": metadata.id,
            "provider": metadata.provider,
            "purpose": metadata.purpose,
            "version": metadata.version,
            "dependency_count": dependency_count,
        }),
    ));
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_connection_refreshed(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    record: &connections::store::StoredConnection,
    outcome: &'static str,
    failure: Option<&ConnectionRefreshFailure>,
    elapsed: Duration,
    result: Option<&ConnectionRefreshAuditSummary>,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let mut payload = json!({
        "connection_id": &record.id,
        "kind": record.write.kind,
        "source": "managed",
        "outcome": outcome,
        "latency_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    });
    if let Some(failure) = failure {
        payload["reason"] = json!(failure.reason);
        if let Some(method) = failure.upstream_method {
            payload["upstream_method"] = json!(method);
        }
        if let Some(code) = failure.upstream_error_code {
            payload["upstream_error_code"] = json!(code);
        }
    }
    if let Some(result) = result {
        payload["catalog_revision"] = json!(result.catalog_revision);
        payload["total_count"] = json!(result.total_count);
        payload["added_count"] = json!(result.added_count);
        payload["changed_count"] = json!(result.changed_count);
        payload["removed_count"] = json!(result.removed_count);
    }
    state.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_REFRESHED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_connection_tested(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    record: &connections::store::StoredConnection,
    outcome: &'static str,
    reason: Option<connections::test::ConnectionTestReason>,
    latency_ms: u64,
    result: Option<&connections::test::ConnectionTestResult>,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let summary = record.safe_summary(None);
    let mut payload = json!({
        "connection_id": &record.id,
        "kind": record.write.kind,
        "source": "managed",
        "authentication": summary.authentication,
        "revisions": &record.revisions,
        "outcome": outcome,
        "latency_ms": latency_ms,
    });
    if let Some(reason) = reason {
        payload["reason"] = json!(reason);
    }
    if let Some(result) = result {
        payload["state"] = json!(result.state);
        payload["stages"] = json!(&result.stages);
    }
    state.audit.emit(audit::AuditEvent::new(
        audit::event::CONNECTION_TESTED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

pub(super) fn connection_secret_authority_forbidden(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    route_pattern: &'static str,
    operation: &'static str,
) -> Response {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        "authz.denied",
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "path": route_pattern,
            "method": parts.method.as_str(),
            "reason": "missing_permission",
            "permission": ADMIN_CONNECTIONS_SECRETS_WRITE_PERMISSION,
            "authorization_layer": "connection_secret_authority",
            "operation": operation,
        }),
    ));
    forbidden()
}

pub(super) fn connection_permission_forbidden(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    route_pattern: &'static str,
    permission: &'static str,
    operation: &'static str,
) -> Response {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        "authz.denied",
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "path": route_pattern,
            "method": parts.method.as_str(),
            "reason": "missing_permission",
            "permission": permission,
            "authorization_layer": "connection_endpoint",
            "operation": operation,
        }),
    ));
    forbidden()
}

pub(super) fn connection_test_status_persistence_reason(
    error: &connections::control_plane::ConnectionMutationError,
) -> connections::test::ConnectionTestReason {
    match error {
        connections::control_plane::ConnectionMutationError::DeadlineExceeded
        | connections::control_plane::ConnectionMutationError::Store(
            connections::store::ConnectionStoreError::DeadlineExceeded { .. },
        ) => connections::test::ConnectionTestReason::DeadlineExceeded,
        connections::control_plane::ConnectionMutationError::Store(
            connections::store::ConnectionStoreError::NotFound { .. }
            | connections::store::ConnectionStoreError::Conflict { .. },
        ) => connections::test::ConnectionTestReason::ConnectionChanged,
        _ => connections::test::ConnectionTestReason::InternalError,
    }
}

pub(super) fn connection_test_status_persistence_deadline_exceeded(
    error: &connections::control_plane::ConnectionMutationError,
) -> bool {
    matches!(
        error,
        connections::control_plane::ConnectionMutationError::DeadlineExceeded
            | connections::control_plane::ConnectionMutationError::Store(
                connections::store::ConnectionStoreError::DeadlineExceeded { .. }
            )
    )
}

pub(super) fn emit_service_token_delegation_rejected(
    state: &TokenAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    requested_scopes: &[String],
    disallowed_scopes: &[String],
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    let payload = json!({
        "decision": "deny",
        "reason": "requested_scopes_exceed_creator_authority",
        "requested_scopes": requested_scopes,
        "disallowed_scopes": disallowed_scopes,
    });

    state.audit.emit(audit::AuditEvent::new(
        audit::event::SERVICE_TOKEN_DELEGATION_REJECTED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

pub(super) fn emit_tool_registry_changed(
    state: &ToolAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    tools_source: &str,
    registered_tool_names: &[String],
    tool_count: usize,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    // The payload key keeps its historical name ("tools_file") so the
    // standalone audit shape is unchanged; in cluster mode the value
    // names the authority instead of a path.
    let payload = json!({
        "action": "openapi_tools_registered",
        "tools_file": tools_source,
        "registered_tool_names": registered_tool_names,
        "registered_tool_count": registered_tool_names.len(),
        "tool_count": tool_count,
    });

    state.audit.emit(audit::AuditEvent::new(
        audit::event::TOOL_REGISTRY_CHANGED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

pub(super) fn emit_managed_openapi_catalog_changed(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    result: &connections::openapi::OpenApiCatalogPublishResult,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        audit::event::TOOL_REGISTRY_CHANGED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "action": "managed_openapi_catalog_registered",
            "connection_id": &result.connection_id,
            "source": "managed",
            "spec_digest": &result.spec_digest,
            "spec_revision": result.spec_revision,
            "catalog_revision": result.catalog_revision,
            "registered_tool_names": &result.registered_tool_names,
            "registered_tool_count": result.registered_tool_names.len(),
            "tool_count": result.total_count,
            "added_count": result.added_count,
            "changed_count": result.changed_count,
            "removed_count": result.removed_count,
        }),
    ));
}

pub(super) fn emit_managed_openapi_catalog_rejected(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    connection_id: &connections::model::ConnectionId,
    reason: &'static str,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        audit::event::TOOL_REGISTRY_CHANGED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "action": "managed_openapi_catalog_registration_rejected",
            "connection_id": connection_id,
            "source": "managed",
            "outcome": "failure",
            "reason": reason,
        }),
    ));
}

/// A Connection save took a live managed OpenAPI catalog off the tool list,
/// because the saved Connection can no longer serve it. The save itself is
/// `connection.changed`; this records what it did to the tool list, and why.
pub(super) fn emit_managed_openapi_catalog_withdrawn(
    state: &ConnectionAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    withdrawal: &connections::openapi::OpenApiCatalogWithdrawal,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    state.audit.emit(audit::AuditEvent::new(
        audit::event::TOOL_REGISTRY_CHANGED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "action": "managed_openapi_catalog_withdrawn",
            "connection_id": &withdrawal.connection_id,
            "source": "managed",
            "outcome": if withdrawal.unlisted { "success" } else { "failure" },
            "reason": withdrawal.reason.safe_reason(),
            "withdrawn_tool_names": &withdrawal.tool_names,
            "withdrawn_tool_count": withdrawal.tool_names.len(),
        }),
    ));
}

pub(super) fn emit_traffic_endpoint_review_changed(
    state: &TrafficAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    method: &str,
    endpoint_template: &str,
    review: &discovery::query::EndpointReviewState,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    let payload = json!({
        "method": method,
        "endpoint_template": endpoint_template,
        "reviewed": review.reviewed,
        "reviewed_at": review.reviewed_at,
        "reviewed_by": review.reviewed_by,
    });

    state.audit.emit(audit::AuditEvent::new(
        audit::event::TRAFFIC_ENDPOINT_REVIEW_CHANGED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

pub(super) fn emit_signal_lifecycle_changed(
    state: &SignalsAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    signal: &discovery::signals::Signal,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);
    let actor = Some(auth::actor_from_principal(principal));
    let payload = json!({
        "id": &signal.id,
        "signal_type": &signal.signal_type,
        "target": &signal.target,
        "state": signal.state.as_str(),
        "transitioned_at": &signal.transitioned_at,
        "transitioned_by": &signal.transitioned_by,
    });

    state.audit.emit(audit::AuditEvent::new(
        audit::event::SIGNAL_LIFECYCLE_CHANGED,
        request_id,
        source_ip,
        actor,
        payload,
    ));
}

pub(super) fn emit_suggestion_lifecycle_changed(
    state: &SuggestionsAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    suggestion: &discovery::suggestions::RuleSuggestion,
) {
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip = client_ip::canonical_client_ip(
        &parts.headers,
        &parts.extensions,
        &state.policy.client_ip_policy,
    );
    let actor = Some(auth::actor_from_principal(principal));

    state.policy.audit.emit(audit::AuditEvent::new(
        audit::event::SUGGESTION_LIFECYCLE_CHANGED,
        request_id,
        source_ip,
        actor,
        suggestion_lifecycle_payload(suggestion),
    ));
}

/// `suggestion.generated` for a generation run that inserted or rebound
/// anything (issue #243, item 19): who ran it, how many rows it inserted
/// and rebound, and the policy ETag and generator version it bound them
/// to. Counts only: no path, principal or proposed rule.
pub(super) fn emit_suggestions_generated(
    state: &SuggestionsAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    run: &discovery::suggestions::RuleSuggestionRun,
    policy_etag: &str,
) {
    if run.inserted_count == 0 && run.rebound_count == 0 {
        return;
    }
    let request_id = client_ip::request_id(&parts.headers, &parts.extensions);
    let source_ip = client_ip::canonical_client_ip(
        &parts.headers,
        &parts.extensions,
        &state.policy.client_ip_policy,
    );
    state.policy.audit.emit(audit::AuditEvent::new(
        audit::event::SUGGESTIONS_GENERATED,
        request_id,
        source_ip,
        Some(auth::actor_from_principal(principal)),
        json!({
            "inserted_count": run.inserted_count,
            "rebound_count": run.rebound_count,
            "policy_etag": policy_etag,
            "generator_version":
                discovery::suggestion_binding::RULE_SUGGESTION_GENERATOR_VERSION,
        }),
    ));
}

/// `suggestion.lifecycle_changed` for a standalone acceptance the
/// reconciler completed (issue #243): its policy was committed by a request
/// that ended before it could move the suggestion. No request asks for this
/// transition, so the event comes from the reconciler, and
/// `transitioned_by` names the principal whose acceptance it was. The
/// `reconciled` member says which route the acceptance came from and which
/// candidate ETag was found committed.
pub(super) fn emit_suggestion_acceptance_reconciled(
    state: &SuggestionsAdminState,
    intent: &discovery::suggestions::SuggestionAcceptanceIntent,
    suggestion: &discovery::suggestions::RuleSuggestion,
) {
    let mut payload = suggestion_lifecycle_payload(suggestion);
    if let Value::Object(fields) = &mut payload {
        fields.insert(
            "reconciled".to_owned(),
            json!({
                "origin": intent.origin.as_str(),
                "candidate_etag": &intent.candidate_etag,
            }),
        );
    }
    state.policy.audit.emit(audit::AuditEvent::new(
        audit::event::SUGGESTION_LIFECYCLE_CHANGED,
        "suggestion-acceptance-reconciler",
        "internal",
        None,
        payload,
    ));
}

fn suggestion_lifecycle_payload(suggestion: &discovery::suggestions::RuleSuggestion) -> Value {
    json!({
        "id": &suggestion.id,
        "suggestion_type": &suggestion.suggestion_type,
        "method": &suggestion.method,
        "path_pattern": &suggestion.path_pattern,
        "proposed_rule": &suggestion.proposed_rule,
        "state": suggestion.state.as_str(),
        "transitioned_at": &suggestion.transitioned_at,
        "transitioned_by": &suggestion.transitioned_by,
        "source_signal_id": &suggestion.source_signal_id,
    })
}

pub(super) fn policy_change_payload(before: &rbac::Policy, after: &rbac::Policy) -> Value {
    json!({
        "before": policy_audit_summary(before),
        "after": policy_audit_summary(after),
        "changed_sections": changed_policy_sections(before, after),
        "changes": crate::policy_change_detail::policy_change_detail(before, after),
    })
}

pub(super) fn policy_audit_summary(policy: &rbac::Policy) -> Value {
    json!({
        "id": policy.id,
        "roles": policy.roles.len(),
        // `null` when the section is absent: an empty list is still
        // mapped-role mode, so the two must not both read as 0.
        "identity_mappings": policy.identity_mappings.as_ref().map(Vec::len),
        "routes": policy.routes.len(),
        "rules": policy.rules.len(),
        "egress_hosts": policy.egress.hosts.len(),
        "egress_cidrs": policy.egress.cidrs.len(),
        "egress_ports": policy.egress.ports.len(),
        "rate_limits": policy.rate_limits.len(),
        "tools": policy.tools.len(),
    })
}

pub(super) fn changed_policy_sections(
    before: &rbac::Policy,
    after: &rbac::Policy,
) -> Vec<&'static str> {
    let mut sections = Vec::new();

    if before.schema_version != after.schema_version {
        sections.push("schema_version");
    }
    if before.id != after.id {
        sections.push("id");
    }
    if before.default_action != after.default_action {
        sections.push("default_action");
    }
    if before.enforcement_mode != after.enforcement_mode {
        sections.push("enforcement_mode");
    }
    if before.roles != after.roles {
        sections.push("roles");
    }
    if before.identity_mappings != after.identity_mappings {
        sections.push("identity_mappings");
    }
    if before.routes != after.routes {
        sections.push("routes");
    }
    if before.rules != after.rules {
        sections.push("rules");
    }
    if before.egress != after.egress {
        sections.push("egress");
    }
    if before.rate_limits != after.rate_limits {
        sections.push("rate_limits");
    }
    if before.tools != after.tools {
        sections.push("tools");
    }

    sections
}
