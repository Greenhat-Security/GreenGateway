//! admin policy boundary extracted from the application composition root.
use super::*;
#[cfg(feature = "postgres")]
use crate::rbac::policy::ClusterDocumentFormat;
use crate::rbac::policy::PolicyFile;

pub(super) async fn policy_get_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_ADMIN_ROUTE);

    let Some(principal) = request.extensions().get::<auth::Principal>() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };

    // A mounted bundle is its policy's only writer, whatever the caller holds.
    let can_write = require_writable_policy(&state).is_ok()
        && rbac_state.principal_has_permission(principal, ADMIN_POLICY_WRITE_PERMISSION);

    // Cluster mode serves the authoritative active document (ETag already
    // verified against the document body by `active()`), not the local
    // snapshot: an admin reading the policy sees exactly what a commit
    // would compare against.
    #[cfg(feature = "postgres")]
    if let Some(control_plane) = state.control_plane.as_ref() {
        return match control_plane.active().await {
            Ok(Some(active)) => policy_read_response(active.policy, &active.etag, can_write),
            Ok(None) => {
                tracing::error!("policy control plane has no active document");
                service_unavailable("policy control plane unavailable")
            }
            Err(error) => {
                tracing::error!(error = %error, "policy control plane read failed");
                service_unavailable("policy control plane unavailable")
            }
        };
    }

    let policy = rbac_state.current_policy();
    let etag = match policy_etag(&policy) {
        Ok(etag) => etag,
        Err(err) => {
            tracing::error!(error = %err, "failed to compute policy ETag");
            return internal_server_error("policy ETag computation failed");
        }
    };

    policy_read_response(policy, &etag, can_write)
}

pub(super) fn policy_read_response(policy: rbac::Policy, etag: &str, can_write: bool) -> Response {
    // Authorization metadata belongs to this principal's response, not the
    // persisted document or its ETag. Every mutation still authorizes afresh.
    (
        StatusCode::OK,
        [
            (header::ETAG, etag_header_value(etag)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::HeaderName::from_static("x-greengateway-policy-write"),
                HeaderValue::from_static(if can_write { "true" } else { "false" }),
            ),
        ],
        Json(policy),
    )
        .into_response()
}

pub(super) async fn policy_put_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_put(state, request))).await
}

async fn policy_put(state: PolicyAdminState, request: AxumRequest) -> Response {
    record_request(POLICY_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let rbac_state =
        match authorized_policy_state(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(rbac_state) => rbac_state,
            Err(error) => return policy_admin_authz_error_response(error),
        };
    if let Err(response) = require_writable_policy(&state) {
        return *response;
    }

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let candidate = match parse_policy_body(&body) {
        Ok(policy) => policy,
        Err(errors) => return policy_validation_failed(errors),
    };
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyPublish,
            target: "",
            preconditions: POLICY_PRECONDITIONS,
            request: &body,
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };

    let _policy_write_guard = rbac_state.policy_write_guard().await;

    let (before_policy, current_etag) =
        match current_policy_and_matching_if_match(&state, rbac_state, &parts.headers).await {
            Ok(view) => view,
            Err(response) => return *response,
        };

    if candidate.egress != before_policy.egress {
        return egress_reload_unsupported();
    }

    if let Err(err) = rbac_state.validate_proxy_dispatch_policy(&candidate) {
        return policy_validation_failed(vec![policy_error_message(&err)]);
    }

    let diff_summary = json!({
        "action": "policy_replaced",
    });
    let commit = match persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyPublish,
        &before_policy,
        &current_etag,
        &candidate,
        diff_summary,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };

    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(commit.after_policy),
    )
        .into_response();
    with_policy_history_append_warning(response, commit.history_append_failed)
}

pub(super) async fn policy_history_endpoint(
    State(state): State<PolicyAdminState>,
    principal: Option<Extension<auth::Principal>>,
    Query(params): Query<PolicyHistoryParams>,
) -> Response {
    record_request(POLICY_HISTORY_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    if let Err(error) = authorized_policy_state(&state, &principal, ADMIN_POLICY_READ_PERMISSION) {
        return policy_admin_authz_error_response(error);
    }
    let Some(history_store) = state.history_store.as_ref() else {
        return policy_history_not_configured();
    };
    let filters = match params.into_filters() {
        Ok(filters) => filters,
        Err(parameter) => return bad_request(&format!("invalid query parameter: {parameter}")),
    };

    match history_store.list_versions(&filters).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) if err.invalid_parameter_name().is_some() => bad_request(&format!(
            "invalid query parameter: {}",
            err.invalid_parameter_name()
                .expect("guard ensures a parameter")
        )),
        Err(err) => {
            tracing::error!(error = %err, "failed to query policy history");
            internal_server_error("policy history query failed")
        }
    }
}

pub(super) async fn policy_rollback_endpoint(
    State(state): State<PolicyAdminState>,
    Path(version): Path<String>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_rollback(state, version, request))).await
}

async fn policy_rollback(
    state: PolicyAdminState,
    version: String,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_ROLLBACK_ADMIN_ROUTE);

    let target_version = match parse_policy_history_version(&version) {
        Ok(version) => version,
        Err(parameter) => return bad_request(&format!("invalid path parameter: {parameter}")),
    };
    let (parts, _body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let rbac_state =
        match authorized_policy_state(&state, &principal, ADMIN_POLICY_WRITE_PERMISSION) {
            Ok(rbac_state) => rbac_state,
            Err(error) => return policy_admin_authz_error_response(error),
        };
    if let Err(response) = require_writable_policy(&state) {
        return *response;
    }
    let Some(history_store) = state.history_store.as_ref() else {
        return policy_history_not_configured();
    };
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyRollback,
            target: &version,
            preconditions: POLICY_PRECONDITIONS,
            request: &[],
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };

    let target = match history_store.get_version(target_version).await {
        Ok(Some(version)) => version,
        Ok(None) => return not_found("policy version was not found"),
        Err(err) => {
            tracing::error!(error = %err, version = target_version, "failed to load policy history version");
            return internal_server_error("policy history query failed");
        }
    };
    let Some(target_policy) = target.policy else {
        tracing::error!(
            version = target_version,
            "policy history detail omitted target snapshot"
        );
        return internal_server_error("policy history query failed");
    };

    let _policy_write_guard = rbac_state.policy_write_guard().await;

    // The view reads the authority (file snapshot or the active row) and
    // checks the If-Match precondition against it; in cluster mode the
    // rollback commits as a NEW immutable version of the target document.
    let (before_policy, current_etag) =
        match current_policy_and_matching_if_match(&state, rbac_state, &parts.headers).await {
            Ok(view) => view,
            Err(response) => return *response,
        };

    let diff_summary = json!({
        "action": "policy_rolled_back",
        "target_version": target.version,
    });
    let commit = match persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyRollback,
        &before_policy,
        &current_etag,
        &target_policy,
        diff_summary,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };

    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(commit.after_policy),
    )
        .into_response();
    with_policy_history_append_warning(response, commit.history_append_failed)
}

/// Inspect policy source bytes as `POST .../policy/validate` judges them: the
/// document's own diagnostics, then what the document cannot show about
/// itself -- whether this deployment can enforce and commit it, the checks
/// that also refuse a replace. Policy evidence revalidates a publication with
/// the same function. Whether every live cluster member reads the format now
/// is the roster's answer, which validation adds on its own and evidence does
/// not ask for.
pub(super) fn inspect_policy_for_deployment(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    source: &[u8],
) -> rbac::policy_document::PolicyInspection {
    let mut inspection = rbac::policy_document::inspect_source(source);
    let dispatch_error = inspection.policy().and_then(|policy| {
        rbac_state
            .validate_proxy_dispatch_policy(policy)
            .err()
            .map(|error| policy_error_message(&error))
    });
    if let Some(detail) = dispatch_error {
        inspection.refuse(
            rbac::policy_document::IssueCode::DispatchNotConfigured,
            "/rules",
            detail,
        );
    }
    let format_error = inspection
        .policy()
        .and_then(|policy| deployment_document_format_refusal(state, policy));
    if let Some(detail) = format_error {
        inspection.refuse(
            rbac::policy_document::IssueCode::DocumentFormatUnsupportedInCluster,
            "/schema_version",
            detail,
        );
    }
    let size_error = inspection.policy().and_then(policy_file_size_refusal);
    if let Some(detail) = size_error {
        inspection.refuse(
            rbac::policy_document::IssueCode::PolicyFileTooLarge,
            "",
            detail,
        );
    }
    inspection
}

pub(super) async fn policy_validate_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_VALIDATE_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };

    let mut inspection = inspect_policy_for_deployment(&state, rbac_state, &body);
    // What only the roster can show: in cluster mode, whether every live
    // replica reads a v1 document's format now. It blocks publication
    // alone, as the commit's operation gate would refuse it.
    #[cfg(feature = "postgres")]
    {
        let roster_refusal = match inspection.policy() {
            Some(policy) => cluster_roster_document_format_refusal(&state, policy).await,
            None => None,
        };
        if let Some(detail) = roster_refusal {
            inspection.refuse(
                rbac::policy_document::IssueCode::DocumentFormatUnsupportedInCluster,
                "/schema_version",
                detail,
            );
        }
    }
    // What only the other resources can show: the same cross-resource,
    // lockout and risk checks a publication runs, as the replacement of
    // the policy the authority holds now, for this caller.
    let mut resource_snapshot = None;
    let mut risk_acknowledgement = None;
    if inspection.policy().is_some() {
        let live = match authoritative_policy(&state, rbac_state).await {
            Ok(live) => live,
            Err(response) => return *response,
        };
        let review = inspection.policy().map(|candidate| {
            let review = review_policy_resources(rbac_state, &parts, principal, &live, candidate);
            let live_etag = policy_etag(&live).map_err(|error| {
                tracing::error!(error = %error, "failed to compute the live policy ETag");
                Box::new(internal_server_error("policy ETag computation failed"))
            })?;
            let now = OffsetDateTime::now_utc();
            RiskAcknowledgement::of(&review, principal, &live_etag, candidate, now)
                .map(|acknowledgement| (review, acknowledgement))
        });
        if let Some(review) = review {
            let (review, acknowledgement) = match review {
                Ok(review) => review,
                Err(response) => return *response,
            };
            risk_acknowledgement = acknowledgement;
            let (findings, snapshot) = review.into_parts();
            for finding in findings {
                inspection.record_finding(finding.diagnostic, finding.detail);
            }
            resource_snapshot = Some(snapshot);
        }
    }

    let status = if inspection.is_valid() {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        Json(PolicyInspectionResponse {
            valid: inspection.is_valid(),
            errors: inspection.error_details(),
            schema_version: inspection.schema_version(),
            diagnostics: inspection.diagnostics(),
            source_digest: inspection.source_digest(),
            semantic_digest: inspection.semantic_digest(),
            resource_snapshot: resource_snapshot.as_ref(),
            risk_acknowledgement: risk_acknowledgement.filter(|_| inspection.is_valid()),
        }),
    )
        .into_response()
}

/// `POST /policy/convert`: converts the 0.x document in the body to policy
/// v1 and returns it, without persisting it or changing the live policy.
/// Pure like validation, and under the same permission: it reads nothing but
/// the request body. Whether this deployment can commit the result is a
/// separate question `POST /policy/validate` answers.
pub(super) async fn policy_convert_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_CONVERT_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>() else {
        return unauthorized();
    };
    if let Err(error) = authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION) {
        return policy_admin_authz_error_response(error);
    }

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };

    match rbac::policy_conversion::convert_v0_source(&body) {
        Ok(conversion) => (
            StatusCode::OK,
            Json(PolicyConversionResponse {
                converted: true,
                errors: &[],
                source_schema_version: Some(conversion.source_schema_version()),
                schema_version: Some(rbac::policy_document::POLICY_V1_SCHEMA_VERSION),
                diagnostics: &[],
                source_digest: Some(conversion.source_digest()),
                semantic_digest: Some(conversion.semantic_digest()),
                parity: Some("verified"),
                changes: conversion.changes(),
                policy: Some(conversion.document()),
            }),
        )
            .into_response(),
        Err(rbac::policy_conversion::ConversionError::Refused(inspection)) => (
            StatusCode::BAD_REQUEST,
            Json(PolicyConversionResponse {
                converted: false,
                errors: inspection.error_details(),
                source_schema_version: inspection.schema_version(),
                schema_version: None,
                diagnostics: inspection.diagnostics(),
                source_digest: None,
                semantic_digest: None,
                parity: None,
                changes: &[],
                policy: None,
            }),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(error = ?error, "policy conversion refused its own result");
            internal_server_error("policy conversion failed")
        }
    }
}

pub(super) async fn policy_rule_post_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_rule_post(state, request))).await
}

async fn policy_rule_post(state: PolicyAdminState, request: AxumRequest) -> Response {
    record_request(POLICY_RULES_ADMIN_ROUTE);

    let (parts, body, principal, rbac_state) =
        match split_authorized_policy_mutation_request(&state, request) {
            Ok(context) => context,
            Err(response) => return *response,
        };

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let rule = match parse_rule_body(&body) {
        Ok(rule) => rule,
        Err(errors) => return policy_validation_failed(errors),
    };
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyRuleCreate,
            target: "",
            preconditions: POLICY_PRECONDITIONS,
            request: &body,
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };

    let created = match create_policy_rule(
        &state,
        &parts,
        &principal,
        rbac_state,
        rule,
        caller.as_ref(),
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };

    let response = (
        StatusCode::CREATED,
        [(header::ETAG, etag_header_value(&created.new_etag))],
        Json(created.rule),
    )
        .into_response();
    with_policy_history_append_warning(response, created.history_append_failed)
}

pub(super) async fn policy_rule_patch_endpoint(
    State(state): State<PolicyAdminState>,
    Path(rule_id): Path<String>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_rule_patch(state, rule_id, request))).await
}

async fn policy_rule_patch(
    state: PolicyAdminState,
    rule_id: String,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_RULE_ADMIN_ROUTE);

    let (parts, body, principal, rbac_state) =
        match split_authorized_policy_mutation_request(&state, request) {
            Ok(context) => context,
            Err(response) => return *response,
        };

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let mut patch = match parse_rule_patch_body(&body) {
        Ok(patch) => patch,
        Err(errors) => return policy_validation_failed(errors),
    };
    if patch.is_empty() {
        return bad_request(
            "rule patch must include at least one of enabled, methods, path, tool_name, case_insensitive, metadata, principal, action",
        );
    }
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyRuleUpdate,
            target: &rule_id,
            preconditions: POLICY_PRECONDITIONS,
            request: &body,
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };
    // A patch without a binding is an ordinary rule edit, exactly as before.
    // With one, it is a promotion or disable from the shadow review, and it
    // is applied only to the policy revision and evidence that were reviewed.
    let bound = match patch.shadow_review.take() {
        None => None,
        Some(binding) => match prepare_bound_shadow_transition(
            &state, &parts, &principal, rbac_state, &rule_id, &patch, binding,
        ) {
            Ok(bound) => Some(bound),
            Err(response) => return *response,
        },
    };

    let _policy_write_guard = rbac_state.policy_write_guard().await;

    let (before_policy, current_etag) = if let Some(bound) = bound.as_ref() {
        match current_policy_matching_reviewed_revision(
            &state,
            rbac_state,
            &parts.headers,
            &bound.binding.policy_etag,
        )
        .await
        {
            Ok(view) => view,
            Err(ReviewedRevisionError::Response(response)) => return *response,
            Err(ReviewedRevisionError::Stale { current_etag }) => {
                return refuse_bound_shadow_transition(
                    BoundShadowRefusalContext {
                        state: &state,
                        parts: &parts,
                        principal: &principal,
                        rule_id: &rule_id,
                        bound,
                    },
                    ShadowReviewRefusal::RevisionStale,
                    Some(&current_etag),
                    None,
                );
            }
        }
    } else {
        match current_policy_and_matching_if_match(&state, rbac_state, &parts.headers).await {
            Ok(view) => view,
            Err(response) => return *response,
        }
    };

    let rule_index = match rule_index_by_id(&before_policy, &rule_id) {
        Ok(rule_index) => rule_index,
        Err(error) => return rule_lookup_error_response(&rule_id, error),
    };

    if let Some(bound) = bound.as_ref() {
        match verify_shadow_review_binding(bound, &before_policy, &current_etag, rule_index).await {
            Ok(()) => {}
            Err(ShadowBindingMismatch::Failed(response)) => return *response,
            Err(ShadowBindingMismatch::Refused {
                refusal,
                current_evidence_digest,
            }) => {
                return refuse_bound_shadow_transition(
                    BoundShadowRefusalContext {
                        state: &state,
                        parts: &parts,
                        principal: &principal,
                        rule_id: &rule_id,
                        bound,
                    },
                    refusal,
                    Some(&current_etag),
                    current_evidence_digest.as_deref(),
                );
            }
        }
    }

    let mut candidate = before_policy.clone();
    let before_rule = candidate.rules[rule_index].clone();
    apply_rule_patch(&mut candidate.rules[rule_index], patch);
    let changed_fields = changed_rule_fields(&before_rule, &candidate.rules[rule_index]);

    let candidate = match validate_policy_candidate(&candidate) {
        Ok(candidate) => candidate,
        Err(response) => return *response,
    };
    let updated_rule = candidate.rules[rule_index].clone();

    let mut diff_summary = json!({
        "action": "rule_updated",
        "rule_id": rule_id,
        "changed_fields": changed_fields,
    });
    if let (Some(bound), Some(summary)) = (bound.as_ref(), diff_summary.as_object_mut()) {
        summary.insert("shadow_review".to_owned(), bound.diff_summary());
    }
    let commit = match persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyRuleUpdate,
        &before_policy,
        &current_etag,
        &candidate,
        diff_summary,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };

    let updated_rule = commit
        .after_policy
        .rules
        .get(rule_index)
        .cloned()
        .unwrap_or(updated_rule);

    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(updated_rule),
    )
        .into_response();
    with_policy_history_append_warning(response, commit.history_append_failed)
}

pub(super) async fn policy_rule_delete_endpoint(
    State(state): State<PolicyAdminState>,
    Path(rule_id): Path<String>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_rule_delete(state, rule_id, request))).await
}

async fn policy_rule_delete(
    state: PolicyAdminState,
    rule_id: String,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_RULE_ADMIN_ROUTE);

    let (parts, _body, principal, rbac_state) =
        match split_authorized_policy_mutation_request(&state, request) {
            Ok(context) => context,
            Err(response) => return *response,
        };
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyRuleDelete,
            target: &rule_id,
            preconditions: POLICY_PRECONDITIONS,
            request: &[],
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };

    let _policy_write_guard = rbac_state.policy_write_guard().await;

    let (before_policy, current_etag) =
        match current_policy_and_matching_if_match(&state, rbac_state, &parts.headers).await {
            Ok(view) => view,
            Err(response) => return *response,
        };

    let rule_index = match rule_index_by_id(&before_policy, &rule_id) {
        Ok(rule_index) => rule_index,
        Err(error) => return rule_lookup_error_response(&rule_id, error),
    };

    let mut candidate = before_policy.clone();
    candidate.rules.remove(rule_index);
    let candidate = match validate_policy_candidate(&candidate) {
        Ok(candidate) => candidate,
        Err(response) => return *response,
    };

    let diff_summary = json!({
        "action": "rule_deleted",
        "rule_id": rule_id,
        "position": rule_index,
    });
    let commit = match persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyRuleDelete,
        &before_policy,
        &current_etag,
        &candidate,
        diff_summary,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };

    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(RuleDeletedResponse {
            deleted_rule_id: rule_id,
        }),
    )
        .into_response();
    with_policy_history_append_warning(response, commit.history_append_failed)
}

pub(super) async fn policy_rules_order_put_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    document_change_to_completion(pins, Box::pin(policy_rules_order_put(state, request))).await
}

async fn policy_rules_order_put(state: PolicyAdminState, request: AxumRequest) -> Response {
    record_request(POLICY_RULES_ORDER_ADMIN_ROUTE);

    let (parts, body, principal, rbac_state) =
        match split_authorized_policy_mutation_request(&state, request) {
            Ok(context) => context,
            Err(response) => return *response,
        };

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let requested_order = match parse_rule_order_body(&body) {
        Ok(order) => order,
        Err(errors) => return policy_validation_failed(errors),
    };
    let caller = match admit_keyed_policy_change(
        &state,
        &parts,
        &principal,
        DocumentChangeBinding {
            action: storage::DocumentAction::PolicyRuleReorder,
            target: "",
            preconditions: POLICY_PRECONDITIONS,
            request: &body,
        },
    )
    .await
    {
        Ok(caller) => caller,
        Err(response) => return *response,
    };

    let _policy_write_guard = rbac_state.policy_write_guard().await;

    let (before_policy, current_etag) =
        match current_policy_and_matching_if_match(&state, rbac_state, &parts.headers).await {
            Ok(view) => view,
            Err(response) => return *response,
        };

    let current_order = policy_rule_ids(&before_policy);
    if let Err(errors) = validate_rule_order(&current_order, &requested_order) {
        return policy_validation_failed(errors);
    }

    let mut candidate = before_policy.clone();
    candidate.rules = reordered_rules(&before_policy, &requested_order);
    let candidate = match validate_policy_candidate(&candidate) {
        Ok(candidate) => candidate,
        Err(response) => return *response,
    };

    let diff_summary = json!({
        "action": "rules_reordered",
        "new_order": requested_order,
    });
    let commit = match persist_policy_mutation(
        PolicyMutationCommitContext {
            state: &state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts: &parts,
            principal: &principal,
            caller: caller.as_ref(),
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyRuleReorder,
        &before_policy,
        &current_etag,
        &candidate,
        diff_summary,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return *response,
    };
    let order = policy_rule_ids(&commit.after_policy);

    let response = (
        StatusCode::OK,
        [(header::ETAG, etag_header_value(&commit.new_etag))],
        Json(RulesReorderedResponse { order }),
    )
        .into_response();
    with_policy_history_append_warning(response, commit.history_append_failed)
}

pub(super) async fn policy_rule_preview_endpoint(
    State(state): State<PolicyAdminState>,
    Extension(limiter): Extension<Arc<PolicyEvaluationLimiter>>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_RULE_PREVIEW_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };
    if !rbac_state.principal_has_permission(principal, ADMIN_AUDIT_READ_PERMISSION) {
        return admin_permission_denied_response(ADMIN_AUDIT_READ_PERMISSION.to_owned());
    }
    let Some(query_store) = state.event_store.as_ref() else {
        return policy_evidence_unavailable("policy rule preview requires an audit query store");
    };

    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let preview_request = match parse_rule_preview_body(&body) {
        Ok(request) => request,
        Err(errors) => return policy_validation_failed(errors),
    };
    // Admitted once the request is read and valid, so a slot bounds scans
    // doing work, and one caller holds at most one.
    let Some(slot) = limiter.try_acquire(policy_evaluation_actor(principal)) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "too many policy rule previews are in progress; retry later",
                "reason": "policy_rule_preview_busy",
            })),
        )
            .into_response();
    };

    let previewed = match preview_rule(query_store.as_ref(), preview_request, slot).await {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(error = %err, "failed to preview policy rule");
            return internal_server_error("policy rule preview failed");
        }
    };

    (StatusCode::OK, Json(previewed)).into_response()
}

pub(super) async fn policy_rule_hits_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_RULE_HITS_ADMIN_ROUTE);

    let Some(principal) = request.extensions().get::<auth::Principal>() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };
    // Without an audit store there are no counts to report, not counts of
    // zero: answering every rule with `hits: 0` would present unread evidence
    // as "never matched".
    let Some(query_store) = state.query_store.as_ref() else {
        return policy_evidence_unavailable("policy rule hit counts require an audit query store");
    };
    // Recorded results, not an evaluation: each count is how many observed
    // requests the gateway attributed to a rule id when it decided them. The
    // ids come from the live snapshot's own attribution, the one that writes
    // `matched_rule_id`, so the two cannot derive a rule's id differently.
    let snapshot = rbac_state.live_policy_snapshot();
    let counts = match query_store.rule_hit_counts().await {
        Ok(counts) => counts,
        Err(err) => {
            tracing::error!(error = %err, "failed to query policy rule hit counts");
            return internal_server_error("policy rule hit count query failed");
        }
    };

    Json(PolicyRuleHitsResponse {
        rules: snapshot
            .rule_ids()
            .iter()
            .map(|rule_id| PolicyRuleHitCount {
                rule_id: rule_id.clone(),
                hits: counts.get(rule_id).copied().unwrap_or(0),
            })
            .collect(),
    })
    .into_response()
}

pub(super) async fn policy_rule_shadow_review_endpoint(
    State(state): State<PolicyAdminState>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_RULE_SHADOW_REVIEW_ADMIN_ROUTE);

    let Some(principal) = request.extensions().get::<auth::Principal>() else {
        return unauthorized();
    };
    let rbac_state = match authorized_policy_state(&state, principal, ADMIN_POLICY_READ_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return policy_admin_authz_error_response(error),
    };
    // The response carries audit-history samples and the actor identities
    // behind them, which is the data class `admin:audit:read` gates. This is
    // the same second check the rule-preview endpoint applies for the same
    // reason; `admin:policy:read` alone covers only aggregate rule counts.
    if !rbac_state.principal_has_permission(principal, ADMIN_AUDIT_READ_PERMISSION) {
        return admin_permission_denied_response(ADMIN_AUDIT_READ_PERMISSION.to_owned());
    }
    // An empty summary per shadow rule would read as "this rule would deny
    // nothing" and invite promoting it to enforced deny on evidence that was
    // never read.
    let Some(query_store) = state.query_store.as_ref() else {
        return policy_evidence_unavailable("policy shadow review requires an audit query store");
    };
    // The same authority read a bound promotion compares against, so the
    // `policy_etag` reported here is exactly what that write will check.
    let (policy, policy_etag) = match authoritative_policy_and_etag(&state, rbac_state).await {
        Ok(view) => view,
        Err(response) => return *response,
    };

    match read_shadow_review(query_store, &policy, &policy_etag).await {
        Ok(review) => Json(review).into_response(),
        Err(response) => *response,
    }
}

/// Media type and schema version of the payload a shadow-review evidence
/// digest frames (ADR-0004, "Canonical digest contract"). Changing what the
/// digest covers changes the version, so a binding minted by one build is
/// never verified against a differently shaped payload by another.
const SHADOW_EVIDENCE_DIGEST_MEDIA_TYPE: &str =
    "application/vnd.greengateway.shadow-review-evidence+json";
const SHADOW_EVIDENCE_DIGEST_SCHEMA_VERSION: &str = "0.1.0";

/// Upper bounds on the strings a shadow-review binding carries. A review
/// never mints anything longer: ETags and digests are fixed-length
/// `sha256:` values and window bounds are recorded audit timestamps.
const MAX_SHADOW_REVIEW_ETAG_BYTES: usize = 256;
const MAX_SHADOW_REVIEW_TIMESTAMP_BYTES: usize = 128;

/// The shadow review of `policy`: one entry per enabled shadow rule, each
/// with the evidence window and digest a promotion or disable must later be
/// bound to.
///
/// The review endpoint and the bound rule PATCH both build the review here,
/// from the same audit query and the same policy, so a binding minted by one
/// is verified by the other against an identically computed digest.
pub(super) async fn read_shadow_review(
    query_store: &storage::SqliteAuditEventStore,
    policy: &rbac::Policy,
    policy_etag: &str,
) -> ResponseResult<PolicyRuleShadowReviewResponse> {
    let shadow_rules = policy
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.enabled && rule.action == rbac::RuleAction::Shadow)
        .map(|(rule_index, rule)| (effective_rule_id(rule, rule_index), rule.clone()))
        .collect::<Vec<_>>();
    let rule_ids = shadow_rules
        .iter()
        .map(|(rule_id, _)| rule_id.clone())
        .collect::<Vec<_>>();

    let review = match query_store
        .shadow_rule_would_deny_summaries(&rule_ids)
        .await
    {
        Ok(review) => review,
        Err(err) => {
            tracing::error!(error = %err, "failed to query shadow rule review summaries");
            return Err(Box::new(internal_server_error(
                "shadow rule review query failed",
            )));
        }
    };

    let mut rules = Vec::with_capacity(shadow_rules.len());
    for (rule_id, rule) in shadow_rules {
        let summary = review.summaries.get(&rule_id);
        let mut entry = PolicyRuleShadowReviewSummary {
            rule_id,
            rule,
            would_deny_count: summary.map(|summary| summary.would_deny_count).unwrap_or(0),
            affected_principals: summary
                .map(|summary| summary.affected_principals.clone())
                .unwrap_or_default(),
            samples: summary
                .map(|summary| summary.samples.clone())
                .unwrap_or_default(),
            evidence_window: ShadowEvidenceWindow {
                from: summary.and_then(|summary| summary.oldest_timestamp.clone()),
                to: summary.and_then(|summary| summary.newest_timestamp.clone()),
            },
            evidence_digest: String::new(),
        };
        entry.evidence_digest =
            match shadow_evidence_digest(&entry, review.scan_truncated, policy_etag) {
                Ok(digest) => digest,
                Err(err) => {
                    tracing::error!(error = %err, "failed to digest shadow rule review evidence");
                    return Err(Box::new(internal_server_error(
                        "shadow rule review evidence digest failed",
                    )));
                }
            };
        rules.push(entry);
    }

    Ok(PolicyRuleShadowReviewResponse {
        scanned_event_count: review.scanned_event_count,
        scan_truncated: review.scan_truncated,
        policy_etag: policy_etag.to_owned(),
        rules,
    })
}

/// What one shadow-review entry's digest covers: everything the operator is
/// shown about the rule, whether the scan behind it was truncated, and the
/// policy revision it was read under. The scan-wide `scanned_event_count` is
/// left out on purpose: it moves whenever any shadow rule records an event,
/// and only this rule's evidence justifies changing this rule.
#[derive(Serialize)]
struct ShadowEvidenceDigestSubject<'a> {
    policy_etag: &'a str,
    rule_id: &'a str,
    rule: &'a rbac::Rule,
    would_deny_count: u64,
    affected_principals: &'a [audit::query::ShadowRuleAffectedPrincipal],
    samples: &'a [audit::query::ShadowRuleWouldDenySample],
    evidence_window: &'a ShadowEvidenceWindow,
    scan_truncated: bool,
}

fn shadow_evidence_digest(
    entry: &PolicyRuleShadowReviewSummary,
    scan_truncated: bool,
    policy_etag: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let subject = serde_json::to_value(ShadowEvidenceDigestSubject {
        policy_etag,
        rule_id: &entry.rule_id,
        rule: &entry.rule,
        would_deny_count: entry.would_deny_count,
        affected_principals: &entry.affected_principals,
        samples: &entry.samples,
        evidence_window: &entry.evidence_window,
        scan_truncated,
    })?;
    Ok(canonical_json::semantic_digest(
        SHADOW_EVIDENCE_DIGEST_MEDIA_TYPE,
        SHADOW_EVIDENCE_DIGEST_SCHEMA_VERSION,
        &subject,
    )?)
}

/// The change a rule PATCH bound to a shadow review makes. A binding vouches
/// for exactly one of these: any other field would change the rule in a way
/// the review never showed the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShadowReviewTransition {
    /// `{"action":"deny"}`: enforce what the rule only reported.
    Promote,
    /// `{"enabled":false}`: stop evaluating the rule.
    Disable,
}

impl ShadowReviewTransition {
    pub(super) fn of(patch: &RulePatch) -> Option<Self> {
        if patch.methods.is_some()
            || patch.path.is_some()
            || patch.tool_name.is_some()
            || patch.case_insensitive.is_some()
            || patch.metadata.is_some()
            || patch.principal.is_some()
        {
            return None;
        }
        match (patch.enabled, patch.action.as_ref()) {
            (None, Some(rbac::RuleAction::Deny)) => Some(Self::Promote),
            (Some(false), None) => Some(Self::Disable),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::Disable => "disable",
        }
    }
}

/// Why a promotion or disable bound to a shadow review was refused. Each has
/// a stable `reason` so a client can tell them apart without parsing text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShadowReviewRefusal {
    /// The patch is not exactly a promotion or a disable.
    TransitionUnsupported,
    /// A binding field is empty or longer than any review produces.
    BindingInvalid,
    /// The policy changed after the review was read.
    RevisionStale,
    /// The target rule is not an enabled shadow rule, so no review covers it.
    RuleNotShadow,
    /// The rule's evidence now spans different events than were reviewed.
    WindowStale,
    /// Same window, but the evidence summary differs from what was reviewed.
    DigestStale,
}

impl ShadowReviewRefusal {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::TransitionUnsupported | Self::BindingInvalid => StatusCode::BAD_REQUEST,
            Self::RevisionStale => StatusCode::PRECONDITION_FAILED,
            Self::RuleNotShadow | Self::WindowStale | Self::DigestStale => StatusCode::CONFLICT,
        }
    }

    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::TransitionUnsupported => "shadow_review_transition_unsupported",
            Self::BindingInvalid => "shadow_review_binding_invalid",
            Self::RevisionStale => "shadow_review_revision_stale",
            Self::RuleNotShadow => "shadow_review_rule_not_shadow",
            Self::WindowStale => "shadow_evidence_window_stale",
            Self::DigestStale => "shadow_evidence_digest_stale",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::TransitionUnsupported => {
                "a shadow review binding accepts only {\"action\":\"deny\"} or {\"enabled\":false}"
            }
            Self::BindingInvalid => "shadow review binding is malformed",
            Self::RevisionStale => "policy changed after this shadow review was read",
            Self::RuleNotShadow => "rule is not an enabled shadow rule",
            Self::WindowStale => {
                "shadow evidence for this rule covers different events than were reviewed"
            }
            Self::DigestStale => "shadow evidence for this rule changed since it was reviewed",
        }
    }

    pub(super) fn response(self) -> Response {
        (
            self.status(),
            Json(json!({
                "error": self.message(),
                "reason": self.reason(),
            })),
        )
            .into_response()
    }
}

/// A rule PATCH that carries a shadow-review binding, after the checks that
/// need no policy read.
pub(super) struct BoundShadowTransition {
    pub(super) transition: ShadowReviewTransition,
    pub(super) binding: ShadowReviewBinding,
    pub(super) query_store: Arc<storage::SqliteAuditEventStore>,
}

impl BoundShadowTransition {
    /// What the policy history and `policy.changed` record about the review
    /// a successful change was bound to.
    fn diff_summary(&self) -> Value {
        json!({
            "transition": self.transition.as_str(),
            "policy_etag": self.binding.policy_etag,
            "evidence_window": self.binding.evidence_window,
            "evidence_digest": self.binding.evidence_digest,
        })
    }
}

impl ShadowReviewBinding {
    fn is_well_formed(&self) -> bool {
        let etag_ok =
            !self.policy_etag.is_empty() && self.policy_etag.len() <= MAX_SHADOW_REVIEW_ETAG_BYTES;
        let digest_ok = self
            .evidence_digest
            .strip_prefix("sha256:")
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
        let window_ok = [&self.evidence_window.from, &self.evidence_window.to]
            .into_iter()
            .flatten()
            .all(|bound| !bound.is_empty() && bound.len() <= MAX_SHADOW_REVIEW_TIMESTAMP_BYTES);
        etag_ok && digest_ok && window_ok
    }
}

/// Everything a bound promotion or disable can be refused for before the
/// policy is read: `admin:audit:read` (the review it re-reads carries
/// audit-derived principals and samples, and a refusal would otherwise
/// reveal whether new events arrived), the request shape, and whether there
/// is any evidence to compare against.
pub(super) fn prepare_bound_shadow_transition(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    rbac_state: &middleware::rbac::RbacState,
    rule_id: &str,
    patch: &RulePatch,
    binding: ShadowReviewBinding,
) -> ResponseResult<BoundShadowTransition> {
    if !rbac_state.principal_has_permission(principal, ADMIN_AUDIT_READ_PERMISSION) {
        return Err(Box::new(admin_permission_denied_response(
            ADMIN_AUDIT_READ_PERMISSION.to_owned(),
        )));
    }
    let Some(transition) = ShadowReviewTransition::of(patch) else {
        return Err(Box::new(
            ShadowReviewRefusal::TransitionUnsupported.response(),
        ));
    };
    if !binding.is_well_formed() {
        return Err(Box::new(ShadowReviewRefusal::BindingInvalid.response()));
    }
    let Some(query_store) = state.query_store.clone() else {
        emit_policy_shadow_transition_refused(
            state,
            parts,
            principal,
            ShadowTransitionRefusal {
                transition,
                rule_id,
                reason: POLICY_EVIDENCE_UNAVAILABLE_REASON,
                binding: &binding,
                current_policy_etag: None,
                current_evidence_digest: None,
            },
        );
        return Err(Box::new(policy_evidence_unavailable(
            "shadow rule promotion and disable require an audit query store",
        )));
    };

    Ok(BoundShadowTransition {
        transition,
        binding,
        query_store,
    })
}

/// Compare a bound transition with the evidence as it stands now. The caller
/// holds the policy write guard and has already matched the binding's
/// revision, so `policy` is the revision that was reviewed and nothing can
/// change it before the commit.
///
/// The review is re-read in full, exactly as the review endpoint reads it,
/// rather than for this rule alone: the scan ceiling is shared across every
/// shadow rule, so only the same query reproduces the same per-rule result.
pub(super) async fn verify_shadow_review_binding(
    bound: &BoundShadowTransition,
    policy: &rbac::Policy,
    policy_etag: &str,
    rule_index: usize,
) -> Result<(), ShadowBindingMismatch> {
    let Some(rule) = policy.rules.get(rule_index) else {
        return Err(ShadowBindingMismatch::refused(
            ShadowReviewRefusal::RuleNotShadow,
        ));
    };
    if !rule.enabled || rule.action != rbac::RuleAction::Shadow {
        return Err(ShadowBindingMismatch::refused(
            ShadowReviewRefusal::RuleNotShadow,
        ));
    }
    let rule_id = effective_rule_id(rule, rule_index);

    let review = read_shadow_review(bound.query_store.as_ref(), policy, policy_etag)
        .await
        .map_err(ShadowBindingMismatch::Failed)?;
    let Some(current) = review
        .rules
        .into_iter()
        .find(|entry| entry.rule_id == rule_id)
    else {
        return Err(ShadowBindingMismatch::refused(
            ShadowReviewRefusal::RuleNotShadow,
        ));
    };

    if current.evidence_window != bound.binding.evidence_window {
        return Err(ShadowBindingMismatch::Refused {
            refusal: ShadowReviewRefusal::WindowStale,
            current_evidence_digest: Some(current.evidence_digest),
        });
    }
    if current.evidence_digest != bound.binding.evidence_digest {
        return Err(ShadowBindingMismatch::Refused {
            refusal: ShadowReviewRefusal::DigestStale,
            current_evidence_digest: Some(current.evidence_digest),
        });
    }
    Ok(())
}

pub(super) enum ShadowBindingMismatch {
    /// The binding no longer describes the current evidence.
    Refused {
        refusal: ShadowReviewRefusal,
        current_evidence_digest: Option<String>,
    },
    /// The evidence could not be re-read; the change is refused with this
    /// response, never applied on the strength of the old review.
    Failed(Box<Response>),
}

impl ShadowBindingMismatch {
    fn refused(refusal: ShadowReviewRefusal) -> Self {
        Self::Refused {
            refusal,
            current_evidence_digest: None,
        }
    }
}

/// The request a refused bound promotion or disable belongs to.
struct BoundShadowRefusalContext<'a> {
    state: &'a PolicyAdminState,
    parts: &'a http::request::Parts,
    principal: &'a auth::Principal,
    rule_id: &'a str,
    bound: &'a BoundShadowTransition,
}

/// Answer a refused bound promotion or disable, after recording it: the
/// refusal is a decision not to change enforcement, and like the change it
/// prevented it belongs in the audit stream.
fn refuse_bound_shadow_transition(
    context: BoundShadowRefusalContext<'_>,
    refusal: ShadowReviewRefusal,
    current_policy_etag: Option<&str>,
    current_evidence_digest: Option<&str>,
) -> Response {
    emit_policy_shadow_transition_refused(
        context.state,
        context.parts,
        context.principal,
        ShadowTransitionRefusal {
            transition: context.bound.transition,
            rule_id: context.rule_id,
            reason: refusal.reason(),
            binding: &context.bound.binding,
            current_policy_etag,
            current_evidence_digest,
        },
    );
    refusal.response()
}

pub(super) fn split_authorized_policy_mutation_request(
    state: &PolicyAdminState,
    request: AxumRequest,
) -> ResponseResult<(
    http::request::Parts,
    Body,
    auth::Principal,
    &middleware::rbac::RbacState,
)> {
    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return Err(Box::new(unauthorized()));
    };
    let rbac_state = match authorized_policy_state(state, &principal, ADMIN_POLICY_WRITE_PERMISSION)
    {
        Ok(rbac_state) => rbac_state,
        Err(error) => return Err(Box::new(policy_admin_authz_error_response(error))),
    };
    require_writable_policy(state)?;

    Ok((parts, body, principal, rbac_state))
}

/// Refuses a policy change this deployment has no writer for: `404` when no
/// policy is configured, `409` when the mounted bundle is its only writer.
/// Every handler asks after authorization, so an unauthorized caller learns
/// neither.
pub(super) fn require_writable_policy(state: &PolicyAdminState) -> ResponseResult<()> {
    if let Some(owner) = &state.bundle {
        if !owner.records_edits() {
            return Err(Box::new(resource_managed_by_bundle()));
        }
    }
    if !policy_authority_configured(state) {
        return Err(Box::new(policy_not_configured()));
    }
    Ok(())
}

/// Whether any policy authority is wired: the standalone file, the mounted
/// bundle, or cluster mode's PostgreSQL control plane. One of them must exist for the
/// mutation endpoints to have anything to commit to.
pub(super) fn policy_authority_configured(state: &PolicyAdminState) -> bool {
    if state.policy_file.is_some() || state.bundle.is_some() {
        return true;
    }
    #[cfg(feature = "postgres")]
    if state.control_plane.is_some() {
        return true;
    }
    false
}

pub(super) fn parse_create_token_body(body: &Bytes) -> ResponseResult<CreateTokenAdminRequest> {
    serde_json::from_slice::<CreateTokenAdminRequest>(body)
        .map_err(|err| Box::new(bad_request(&format!("invalid token create JSON: {err}"))))
}

pub(super) fn parse_openapi_tools_register_body(
    body: &Bytes,
) -> ResponseResult<OpenApiToolsRegisterRequest> {
    serde_json::from_slice::<OpenApiToolsRegisterRequest>(body).map_err(|err| {
        Box::new(bad_request(&format!(
            "invalid OpenAPI tools register JSON: {err}"
        )))
    })
}

/// A whole-policy request body, read from its bytes so a v1 document is
/// held to its exact-source rules. A 0.x document reports its single error
/// in the words it always has; a v1 document reports every structural one.
///
/// A candidate that arrives as one member of a larger request (a draft, an
/// inline simulation or test-run candidate) is read through this too, from
/// that member's own bytes, so it is judged exactly as `PUT .../policy`
/// judges the same document: never from a `Value`, which keeps the last of
/// two repeated members and reads serde_json's private number tag as a
/// number, both silently.
pub(super) fn parse_policy_body(body: &[u8]) -> Result<rbac::Policy, Vec<String>> {
    rbac::policy_document::inspect_source(body).into_policy()
}

pub(super) fn parse_rule_body(body: &Bytes) -> Result<rbac::Rule, Vec<String>> {
    serde_json::from_slice::<rbac::Rule>(body)
        .map_err(|err| vec![format!("invalid rule JSON: {err}")])
}

pub(super) fn parse_rule_patch_body(body: &Bytes) -> Result<RulePatch, Vec<String>> {
    serde_json::from_slice::<RulePatch>(body)
        .map_err(|err| vec![format!("invalid rule patch JSON: {err}")])
}

pub(super) fn parse_rule_order_body(body: &Bytes) -> Result<Vec<String>, Vec<String>> {
    serde_json::from_slice::<Vec<String>>(body)
        .map_err(|err| vec![format!("invalid rule order JSON: {err}")])
}

pub(super) fn parse_rule_preview_body(
    body: &Bytes,
) -> Result<PolicyRulePreviewRequest, Vec<String>> {
    let mut request = serde_json::from_slice::<PolicyRulePreviewRequest>(body)
        .map_err(|err| vec![format!("invalid JSON: {err}")])?;
    rbac::policy::canonicalize_principal_matcher_issuers(&mut request.rule.principal);
    validate_rule_preview_request(&request)?;
    Ok(request)
}

pub(super) fn validate_rule_preview_request(
    request: &PolicyRulePreviewRequest,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    if let Err(parameter) = validate_rfc3339("from", request.from.clone()) {
        errors.push(format!("invalid {parameter}: expected RFC 3339 timestamp"));
    }
    if let Err(parameter) = validate_rfc3339("to", request.to.clone()) {
        errors.push(format!("invalid {parameter}: expected RFC 3339 timestamp"));
    }
    let has_path = !request.rule.path.is_empty();
    let has_tool_name = request.rule.tool_name.is_some();
    if has_path == has_tool_name {
        errors.push("rule must set exactly one of path or tool_name".to_owned());
    }
    if has_tool_name {
        errors.push("rule preview currently supports HTTP path rules only".to_owned());
    }
    // A condition reads facts a retained observation does not capture, so
    // every scanned row would be unevaluated however the tree is built, and
    // an unvalidated tree is evaluated once per row. Refused before any row
    // is read, as no other bound on its size exists here.
    if request.rule.conditions.is_some() {
        errors.push(
            "rule preview does not support conditions: retained observations do not capture \
             the facts conditions read"
                .to_owned(),
        );
    }
    if has_path && !request.rule.path.starts_with('/') {
        errors.push(format!(
            "rule.path must start with '/', got '{}'",
            request.rule.path
        ));
    }
    if request
        .rule
        .principal
        .issuers
        .iter()
        .any(|issuer| issuer.is_empty())
    {
        errors.push("rule.principal.issuers must not contain empty values".to_owned());
    }
    for auth_method in &request.rule.principal.auth_methods {
        if !rbac::rule::valid_auth_method_name(auth_method) {
            errors.push(format!(
                "rule.principal.auth_methods contains unknown auth method '{auth_method}', expected 'bearer_token' or 'session_cookie'"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub(super) async fn preview_rule(
    query_store: &dyn storage::AuditEventStore,
    request: PolicyRulePreviewRequest,
    slot: PolicyEvaluationSlot,
) -> Result<PolicyRulePreviewResponse, RulePreviewError> {
    preview_rule_within(
        query_store,
        request,
        slot,
        MAX_RULE_PREVIEW_SCAN_ROWS,
        Instant::now() + POLICY_RULE_PREVIEW_DEADLINE,
    )
    .await
}

/// Why a rule preview failed instead of answering.
#[derive(Debug)]
pub(super) enum RulePreviewError {
    /// The audit store could not be read.
    Storage(storage::RepositoryError),
    /// The evaluator refused the question the preview built, rather than an
    /// observation's facts. Only a preview bug can cause that, and ADR-0004
    /// fails an analysis on it rather than counting around it.
    Evaluation(policy_eval::EvaluationError),
    /// A page's evaluation did not finish on its blocking thread.
    Interrupted(tokio::task::JoinError),
}

impl std::fmt::Display for RulePreviewError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(error) => write!(formatter, "audit store read failed: {error}"),
            Self::Evaluation(error) => write!(formatter, "policy evaluation failed: {error:?}"),
            Self::Interrupted(error) => write!(formatter, "policy evaluation interrupted: {error}"),
        }
    }
}

impl From<storage::RepositoryError> for RulePreviewError {
    fn from(error: storage::RepositoryError) -> Self {
        Self::Storage(error)
    }
}

/// The reason a preview reports for an observation whose recorded facts the
/// evaluator refused: a method, path, principal or routing context no served
/// request could have presented to the policy stage.
pub(super) const PREVIEW_MALFORMED_OBSERVATION: &str = "malformed_observation";

/// How the shared evaluator answered the candidate rule for one observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreviewObservationOutcome {
    Matched,
    NotMatched,
    /// Neither: the evaluator could not judge the rule against this
    /// observation, for this stable reason.
    Unevaluated(&'static str),
}

/// What stopped a rule preview before it judged every pre-filtered
/// observation in its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RulePreviewStop {
    /// An observation was left after the scan ceiling.
    Ceiling,
    /// The deadline passed with an observation still to judge.
    Deadline,
}

/// A rule preview's running count. Each page of observations is judged on a
/// blocking thread, which takes the count and hands it back, so a scan never
/// evaluates on an async worker.
struct RulePreviewScan {
    candidate: policy_eval::CompiledPolicy,
    sample_limit: usize,
    max_scan_rows: u64,
    deadline: Instant,
    match_count: u64,
    scanned_event_count: u64,
    unevaluated_event_count: u64,
    unevaluated_reasons: BTreeMap<&'static str, u64>,
    samples: Vec<PolicyRulePreviewSample>,
    /// The id of the oldest observation judged, which the next page reads
    /// before.
    oldest_judged_id: Option<i64>,
    stopped: Option<RulePreviewStop>,
}

impl RulePreviewScan {
    /// Judge one page, newest first, until it ends, the ceiling is reached
    /// or the deadline passes.
    fn judge_page(
        mut self,
        observations: Vec<audit::query::RequestObservation>,
    ) -> Result<Self, policy_eval::EvaluationError> {
        for observation in observations {
            // Reaching one more row after the ceiling is what proves the
            // window held more than was scanned; a scan that ends exactly at
            // the ceiling with nothing left is complete. The deadline is
            // judged the same way: it stops a scan only with a row unjudged.
            if self.scanned_event_count >= self.max_scan_rows {
                self.stopped = Some(RulePreviewStop::Ceiling);
                break;
            }
            if Instant::now() >= self.deadline {
                self.stopped = Some(RulePreviewStop::Deadline);
                break;
            }
            self.oldest_judged_id = Some(observation.id);
            self.scanned_event_count = self.scanned_event_count.saturating_add(1);
            match preview_observation_outcome(&self.candidate, &observation)? {
                PreviewObservationOutcome::Matched => {
                    self.match_count = self.match_count.saturating_add(1);
                    if self.samples.len() < self.sample_limit {
                        self.samples.push(preview_sample(observation));
                    }
                }
                PreviewObservationOutcome::NotMatched => {}
                PreviewObservationOutcome::Unevaluated(reason) => {
                    self.unevaluated_event_count = self.unevaluated_event_count.saturating_add(1);
                    let count = self.unevaluated_reasons.entry(reason).or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
        }
        Ok(self)
    }

    fn into_response(self) -> PolicyRulePreviewResponse {
        let scan_truncated = self.stopped.is_some();
        PolicyRulePreviewResponse {
            match_count: self.match_count,
            scanned_event_count: self.scanned_event_count,
            unevaluated_event_count: self.unevaluated_event_count,
            unevaluated_reasons: self.unevaluated_reasons,
            scan_truncated,
            deadline_exceeded: self.stopped == Some(RulePreviewStop::Deadline),
            complete: !scan_truncated && self.unevaluated_event_count == 0,
            sample_strategy: "newest_matches",
            samples: self.samples,
        }
    }
}

/// Scan at most `max_scan_rows` observations, newest first, however wide the
/// requested window is, and stop at `deadline`. A window holding more rows
/// than the scan judged answers with `scan_truncated` and `complete: false`,
/// and also `deadline_exceeded` when the deadline stopped it, so a count over
/// the newest rows is never presented as a count over the whole window.
///
/// Each scanned observation is judged by the shared evaluator
/// ([`policy_eval::CompiledPolicy::match_direct_rules`]) over the candidate
/// rule alone. An observation it cannot judge is counted, by reason, in
/// `unevaluated_reasons` rather than as a non-match, and makes the answer
/// incomplete: a count that skipped it is a lower bound, not the count.
///
/// Pages are read here and judged on a blocking thread that owns `slot`, so
/// no evaluation runs on an async worker, and a request dropped mid-page
/// keeps its slot until that page's evaluation ends.
pub(super) async fn preview_rule_within(
    query_store: &dyn storage::AuditEventStore,
    request: PolicyRulePreviewRequest,
    slot: PolicyEvaluationSlot,
    max_scan_rows: usize,
    deadline: Instant,
) -> Result<PolicyRulePreviewResponse, RulePreviewError> {
    let sample_limit = request
        .sample_limit
        .unwrap_or(DEFAULT_RULE_PREVIEW_SAMPLE_LIMIT)
        .min(MAX_RULE_PREVIEW_SAMPLE_LIMIT);
    // The stored-path filters compare bytes, so a rule that folds letter
    // case reads every path of the window and leaves matching to the
    // evaluator; narrowing here would hide the spellings it is meant to catch.
    let (path_exact, path_prefix) = if request.rule.case_insensitive {
        (None, None)
    } else {
        (
            exact_preview_path_filter(&request.rule.path),
            prefix_preview_path_filter(&request.rule.path),
        )
    };
    let mut filters = audit::query::RequestObservationFilters {
        from: request.from,
        to: request.to,
        methods: request.rule.methods.clone(),
        path_exact,
        path_prefix,
        before_id: None,
    };
    let mut scan = RulePreviewScan {
        candidate: policy_eval::CompiledPolicy::for_candidate_rule(request.rule),
        sample_limit,
        max_scan_rows: u64::try_from(max_scan_rows).unwrap_or(u64::MAX),
        deadline,
        match_count: 0,
        scanned_event_count: 0,
        unevaluated_event_count: 0,
        unevaluated_reasons: BTreeMap::new(),
        samples: Vec::with_capacity(sample_limit),
        oldest_judged_id: None,
        stopped: None,
    };
    let mut slot = slot;
    loop {
        let observations = query_store.query_request_observations(&filters).await?;
        if observations.is_empty() {
            break;
        }
        let (returned, judged) = slot
            .run_blocking_step(move || scan.judge_page(observations))
            .await
            .map_err(RulePreviewError::Interrupted)?;
        slot = returned;
        scan = judged.map_err(RulePreviewError::Evaluation)?;
        if scan.stopped.is_some() {
            break;
        }
        filters.before_id = scan.oldest_judged_id;
    }
    drop(slot);

    Ok(scan.into_response())
}

/// Ask the shared evaluator whether the candidate rule matches one retained
/// observation, from the facts the observation recorded.
///
/// The facts are the ones the live HTTP adapter supplies, as the observation
/// recorded them: the method and exact path, the actor as a principal, and the
/// routing classification with its dispatch facts when `routing_context_known`
/// is set. An actor whose authentication mode no principal can carry is a
/// missing principal, not an anonymous one, and an unclassified observation a
/// missing dispatch; the evaluator answers either only when the rule reads it.
/// A fact the evaluator refuses -- a path no served request reaches the policy
/// stage with, for one -- makes the observation unevaluated, as does a method
/// that does not parse. Any other evaluator error is this function's own and
/// is returned.
pub(super) fn preview_observation_outcome(
    candidate: &policy_eval::CompiledPolicy,
    observation: &audit::query::RequestObservation,
) -> Result<PreviewObservationOutcome, policy_eval::EvaluationError> {
    let unevaluated = PreviewObservationOutcome::Unevaluated(PREVIEW_MALFORMED_OBSERVATION);
    let Ok(method) = Method::from_bytes(observation.method.as_bytes()) else {
        return Ok(unevaluated);
    };
    let payload = serde_json::from_str::<Value>(&observation.payload_json).ok();
    let payload_string = |key: &str| {
        payload
            .as_ref()
            .and_then(|payload| payload.get(key))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
    };
    let routing_context_known = payload
        .as_ref()
        .and_then(|payload| payload.get("routing_context_known"))
        .and_then(Value::as_bool)
        == Some(true);
    let (target, dispatch) = if routing_context_known {
        match policy_eval::analysis::recorded_dispatch(
            payload_string("upstream_route_id"),
            payload_string("upstream_route_host"),
            payload_string("upstream_route_path_prefix"),
            payload_string("upstream_origin"),
        ) {
            Ok(recorded) => recorded,
            Err(error) if error.rejects_supplied_facts() => return Ok(unevaluated),
            Err(error) => return Err(error),
        }
    } else {
        (policy_eval::HttpTarget::Missing, None)
    };
    let context = policy_eval::PolicyEvaluationContext {
        version: policy_eval::CONTEXT_VERSION,
        snapshot: candidate.snapshot(),
        method: Some(method),
        path: Some(observation.path.clone()),
        principal: audit_actor_principal_fact(observation.actor.as_ref()),
        target,
        // The preview's question reads no host; an observation's recorded
        // host is not offered as one.
        request_host: policy_eval::HostFact::Missing,
        dispatch,
    };
    match candidate.match_direct_rules(&context) {
        Ok(answer) => Ok(match answer {
            policy_eval::analysis::DirectRuleOutcome::Matched { .. } => {
                PreviewObservationOutcome::Matched
            }
            policy_eval::analysis::DirectRuleOutcome::NoMatch => {
                PreviewObservationOutcome::NotMatched
            }
            policy_eval::analysis::DirectRuleOutcome::Indeterminate(limitation) => {
                PreviewObservationOutcome::Unevaluated(limitation.as_str())
            }
        }),
        Err(error) if error.rejects_supplied_facts() => Ok(unevaluated),
        Err(error) => Err(error),
    }
}

pub(super) fn exact_preview_path_filter(pattern: &str) -> Option<String> {
    preview_path_filter(pattern).exact
}

pub(super) fn prefix_preview_path_filter(pattern: &str) -> Option<String> {
    preview_path_filter(pattern).prefix
}

pub(super) fn preview_path_filter(pattern: &str) -> PreviewPathFilter {
    let Some(tail) = pattern.strip_prefix('/') else {
        return PreviewPathFilter {
            exact: None,
            prefix: None,
        };
    };
    if tail.is_empty() {
        return PreviewPathFilter {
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
        return PreviewPathFilter {
            exact: Some(pattern.to_owned()),
            prefix: None,
        };
    };
    if literal_segments.is_empty() {
        return PreviewPathFilter {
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

    PreviewPathFilter {
        exact: None,
        prefix: Some(prefix),
    }
}

/// The principal fact a retained observation's actor supplies.
///
/// No actor is an anonymous request. An actor is the principal the live
/// adapter judged, projected to the policy facts the audit record keeps:
/// subject, issuer, roles and the authentication mode, each of the four modes
/// a principal can carry. A mode none of them names cannot be turned into a
/// principal, so the fact is missing rather than guessed; before the cutover
/// such an actor, and every client-certificate actor, was judged as
/// anonymous.
pub(super) fn audit_actor_principal_fact(
    actor: Option<&audit::Actor>,
) -> policy_eval::PrincipalFact {
    let Some(actor) = actor else {
        return policy_eval::PrincipalFact::Anonymous;
    };
    let auth_method = match actor.auth_mode.as_str() {
        rbac::rule::AUTH_METHOD_BEARER_TOKEN => auth::AuthMethod::Bearer,
        rbac::rule::AUTH_METHOD_SESSION_COOKIE => auth::AuthMethod::Cookie,
        rbac::rule::AUTH_METHOD_SERVICE_TOKEN => auth::AuthMethod::ServiceToken,
        rbac::rule::AUTH_METHOD_CLIENT_CERTIFICATE => auth::AuthMethod::ClientCertificate,
        _ => return policy_eval::PrincipalFact::Missing,
    };
    policy_eval::PrincipalFact::Authenticated(policy_eval::PrincipalIdentity::from_principal(
        &auth::Principal {
            user_id: actor.user_id.clone(),
            issuer: actor.issuer.clone(),
            email: None,
            org_id: None,
            roles: actor.roles.clone().unwrap_or_default(),
            session_id: String::new(),
            auth_method,
            scopes: None,
            verified_claims: Vec::new(),
        },
    ))
}

pub(super) fn preview_sample(
    observation: audit::query::RequestObservation,
) -> PolicyRulePreviewSample {
    let policy_decision = serde_json::from_str::<Value>(&observation.payload_json)
        .ok()
        .and_then(|payload| {
            payload
                .get("policy_decision")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });

    PolicyRulePreviewSample {
        event_id: observation.event_id,
        timestamp: observation.timestamp,
        request_id: observation.request_id,
        source_ip: observation.source_ip,
        user_agent: observation.user_agent,
        method: observation.method,
        path: observation.path,
        actor: observation.actor,
        status: observation.status,
        policy_decision,
        matched_rule_id: observation.matched_rule_id,
    }
}

pub(super) fn apply_rule_patch(rule: &mut rbac::Rule, patch: RulePatch) {
    if let Some(enabled) = patch.enabled {
        rule.enabled = enabled;
    }
    if let Some(methods) = patch.methods {
        rule.methods = methods;
    }
    if let Some(path) = patch.path {
        rule.path = match path {
            RulePathPatch::Set(value) => value,
            RulePathPatch::Clear => String::new(),
        };
    }
    if let Some(tool_name) = patch.tool_name {
        rule.tool_name = match tool_name {
            RuleToolNamePatch::Set(value) => Some(value),
            RuleToolNamePatch::Clear => None,
        };
    }
    if let Some(case_insensitive) = patch.case_insensitive {
        rule.case_insensitive = case_insensitive;
    }
    if let Some(metadata) = patch.metadata {
        rule.metadata = (metadata
            != gateway_config::rbac::element_metadata::ElementMetadata::default())
        .then_some(metadata);
    }
    if let Some(principal) = patch.principal {
        rule.principal = principal;
    }
    if let Some(action) = patch.action {
        rule.action = action;
    }
}

pub(super) fn changed_rule_fields(before: &rbac::Rule, after: &rbac::Rule) -> Vec<&'static str> {
    let mut fields = Vec::new();

    if before.methods != after.methods {
        fields.push("methods");
    }
    if before.enabled != after.enabled {
        fields.push("enabled");
    }
    if before.path != after.path {
        fields.push("path");
    }
    if before.tool_name != after.tool_name {
        fields.push("tool_name");
    }
    if before.case_insensitive != after.case_insensitive {
        fields.push("case_insensitive");
    }
    if before.metadata != after.metadata {
        fields.push("metadata");
    }
    if before.principal != after.principal {
        fields.push("principal");
    }
    if before.action != after.action {
        fields.push("action");
    }

    fields
}

pub(super) fn validate_policy_candidate(candidate: &rbac::Policy) -> ResponseResult<rbac::Policy> {
    let value = match serde_json::to_value(candidate) {
        Ok(value) => value,
        Err(err) => {
            tracing::error!(error = %err, "failed to serialize candidate policy for validation");
            return Err(Box::new(internal_server_error("policy validation failed")));
        }
    };

    rbac::Policy::validate_json_value(value)
        .map_err(|err| Box::new(policy_validation_failed(vec![policy_error_message(&err)])))
}

/// The current policy as its authority sees it, with no precondition:
/// cluster mode reads the active document from the control plane,
/// standalone reads the compiled snapshot, which IS the authority there.
///
/// Suggestion generation needs this rather than the local snapshot (issue
/// #241, PR 12). Generation suppresses candidates the policy already
/// covers, and a replica's snapshot converges only when the security
/// revision reconciler installs it; generating from a stale one mints
/// suggestions for rules another replica has already committed. Those
/// suggestions are stored by identity and never re-evaluated against a
/// later policy, so they would stay open until an admin dismisses them,
/// and accepting one would append a duplicate rule.
pub(super) async fn authoritative_policy(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
) -> ResponseResult<rbac::Policy> {
    #[cfg(feature = "postgres")]
    if let Some(control_plane) = state.control_plane.as_ref() {
        return match control_plane.active().await {
            Ok(Some(active)) => Ok(active.policy),
            // Startup refuses an uninitialized deployment and the pointer
            // is append-only, so both arms are defensive fail-closed paths.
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
    Ok(rbac_state.current_policy())
}

/// The current policy as its authority sees it, behind the request's
/// `If-Match` precondition: standalone reads the compiled snapshot and
/// hashes it; cluster mode reads the authoritative active document (whose
/// recorded ETag `active()` already verified against the document body).
///
/// The returned ETag is what a mutation must present to win its
/// compare-and-swap -- in cluster mode the commit transaction re-verifies
/// it, so a writer that raced another replica loses with `412` rather
/// than overwriting.
pub(super) async fn current_policy_and_matching_if_match(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    headers: &HeaderMap,
) -> ResponseResult<(rbac::Policy, String)> {
    let (before_policy, current_etag) = authoritative_policy_and_etag(state, rbac_state).await?;
    match if_match_matches(headers, &current_etag) {
        Ok(true) => Ok((before_policy, current_etag)),
        Ok(false) => Err(Box::new(precondition_failed(
            "If-Match does not match the current policy ETag",
        ))),
        Err(error) => Err(Box::new(if_match_error_response(error))),
    }
}

/// The current policy and its ETag as the authority sees them, with no
/// precondition: cluster mode reads the authoritative active document (whose
/// recorded ETag `active()` already verified against the document body),
/// standalone reads the compiled snapshot and hashes it.
pub(super) async fn authoritative_policy_and_etag(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
) -> ResponseResult<(rbac::Policy, String)> {
    #[cfg(feature = "postgres")]
    if let Some(control_plane) = state.control_plane.as_ref() {
        return match control_plane.active().await {
            Ok(Some(active)) => Ok((active.policy, active.etag)),
            // Startup refuses an uninitialized deployment and the pointer
            // is append-only, so both arms are defensive fail-closed paths.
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
        Ok(etag) => Ok((policy, etag)),
        Err(err) => {
            tracing::error!(error = %err, "failed to compute current policy ETag");
            Err(Box::new(internal_server_error(
                "policy ETag computation failed",
            )))
        }
    }
}

pub(super) enum ReviewedRevisionError {
    /// The reviewed revision is no longer the current one.
    Stale {
        current_etag: String,
    },
    Response(Box<Response>),
}

/// [`current_policy_and_matching_if_match`] for a change bound to a shadow
/// review, which also names the revision the review was read from.
///
/// A missing `If-Match` is still `428`. A reviewed revision that is no longer
/// current is reported before an `If-Match` mismatch, so the usual stale case
/// -- both carry the reviewed ETag -- gets the binding's stable reason.
pub(super) async fn current_policy_matching_reviewed_revision(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    headers: &HeaderMap,
    reviewed_etag: &str,
) -> Result<(rbac::Policy, String), ReviewedRevisionError> {
    let (before_policy, current_etag) = authoritative_policy_and_etag(state, rbac_state)
        .await
        .map_err(ReviewedRevisionError::Response)?;
    let if_match = if_match_matches(headers, &current_etag).map_err(|error| {
        ReviewedRevisionError::Response(Box::new(if_match_error_response(error)))
    })?;
    if reviewed_etag != current_etag {
        return Err(ReviewedRevisionError::Stale { current_etag });
    }
    if !if_match {
        return Err(ReviewedRevisionError::Response(Box::new(
            precondition_failed("If-Match does not match the current policy ETag"),
        )));
    }
    Ok((before_policy, current_etag))
}

/// Build and validate the candidate that appends `rule`, behind the
/// request's `If-Match` precondition. Writes nothing. The caller holds the
/// policy write guard across preparation AND commit, so the ETag this
/// returns is still current when the commit presents it.
pub(super) async fn prepare_policy_rule_create(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    headers: &HeaderMap,
    mut rule: rbac::Rule,
) -> ResponseResult<PreparedPolicyRuleCreate> {
    let (before_policy, current_etag) =
        current_policy_and_matching_if_match(state, rbac_state, headers).await?;

    if let Some(rule_id) = rule.id.as_deref() {
        if policy_rule_ids(&before_policy)
            .iter()
            .any(|existing_id| existing_id == rule_id)
        {
            return Err(Box::new(bad_request(&format!(
                "rule id '{rule_id}' already exists"
            ))));
        }
    } else if state.policy_approval_required {
        // An approval is for one exact document, so the same request sent
        // again once it is approved has to make the same one.
        rule.id = Some(repeatable_rule_id(&before_policy, &current_etag, &rule)?);
    } else {
        rule.id = Some(generate_unique_rule_id(&before_policy));
    }

    let rule_id = rule
        .id
        .clone()
        .unwrap_or_else(|| before_policy.rules.len().to_string());
    let position = before_policy.rules.len();
    let mut candidate = before_policy.clone();
    candidate.rules.push(rule);
    let candidate = validate_policy_candidate(&candidate)?;
    let created_rule = candidate.rules[position].clone();
    validate_policy_mutation_candidate(rbac_state, &before_policy, &candidate)?;

    let diff_summary = json!({
        "action": "rule_created",
        "rule_id": rule_id,
        "position": position,
    });

    Ok(PreparedPolicyRuleCreate {
        before_policy,
        current_etag,
        candidate,
        diff_summary,
        position,
        created_rule,
    })
}

pub(super) async fn create_policy_rule(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    rbac_state: &middleware::rbac::RbacState,
    rule: rbac::Rule,
    caller: Option<&authority_events::caller_operation::CallerOperation>,
) -> ResponseResult<PolicyRuleCreateResult> {
    let _policy_write_guard = rbac_state.policy_write_guard().await;

    let prepared = prepare_policy_rule_create(state, rbac_state, &parts.headers, rule).await?;
    let commit = persist_policy_mutation(
        PolicyMutationCommitContext {
            state,
            rbac_state,
            policy_write_guard: &_policy_write_guard,
            parts,
            principal,
            caller,
            planned: None,
            approval_id: None,
        },
        storage::DocumentAction::PolicyRuleCreate,
        &prepared.before_policy,
        &prepared.current_etag,
        &prepared.candidate,
        prepared.diff_summary,
    )
    .await?;

    debug_assert_ne!(prepared.current_etag, commit.new_etag);
    let created_rule = commit
        .after_policy
        .rules
        .get(prepared.position)
        .cloned()
        .unwrap_or(prepared.created_rule);

    Ok(PolicyRuleCreateResult {
        rule: created_rule,
        new_etag: commit.new_etag,
        history_append_failed: commit.history_append_failed,
    })
}

/// What every policy mutation must satisfy before any authority sees its
/// candidate: egress cannot change through a mutation endpoint, the
/// candidate's proxy dispatch must be valid for this deployment, and the
/// policy file it would be written as must be one the gateway reads back.
/// Pure -- shared by [`persist_policy_mutation`] and by suggestion
/// acceptance, which commits its candidate inside the suggestion's
/// transaction.
pub(super) fn validate_policy_mutation_candidate(
    rbac_state: &middleware::rbac::RbacState,
    before_policy: &rbac::Policy,
    candidate: &rbac::Policy,
) -> ResponseResult<()> {
    if candidate.egress != before_policy.egress {
        return Err(Box::new(egress_reload_unsupported()));
    }

    if let Err(error) = rbac_state.validate_proxy_dispatch_policy(candidate) {
        return Err(Box::new(policy_validation_failed(vec![
            policy_error_message(&error),
        ])));
    }

    if let Some(detail) = policy_file_size_refusal(candidate) {
        return Err(Box::new(policy_validation_failed(vec![detail])));
    }

    Ok(())
}

/// Why the policy file `candidate` would be written as -- the pretty-printed
/// document a standalone commit writes, measured by
/// [`rbac::Policy::persisted_bytes`] -- is one the gateway would refuse to
/// read back, or `None` when it fits. The pretty form is larger than the
/// compact one a body or a draft is measured in, so a candidate under every
/// other bound can still fail here, and a standalone commit that wrote it
/// would leave a file that neither its own reload nor the next start reads.
/// Judged in cluster mode too, so a committed policy always fits a policy
/// file.
pub(super) fn policy_file_size_refusal(candidate: &rbac::Policy) -> Option<String> {
    candidate
        .persisted_bytes()
        .err()
        .map(|error| error.to_string())
}

/// The request a publication is checked for: who is publishing, how they
/// reached the gateway, and the state that judges them.
#[derive(Clone, Copy)]
pub(super) struct PublicationRequest<'a> {
    pub(super) state: &'a PolicyAdminState,
    pub(super) rbac_state: &'a middleware::rbac::RbacState,
    pub(super) parts: &'a http::request::Parts,
    pub(super) principal: &'a auth::Principal,
    /// See [`PolicyMutationCommitContext::approval_id`].
    pub(super) approval_id: Option<&'a str>,
}

/// What the cross-resource checks said about a publication that went
/// ahead, for its `policy.changed` record: the resource snapshot it was
/// checked against, and the risks it carried; and, when
/// `POLICY_TESTS_REQUIRED` is on, the stored suite that admitted it
/// ([`admit_required_policy_tests`]).
pub(super) struct PublicationReview {
    pub(super) resource_snapshot_digest: Option<String>,
    pub(super) risks: Vec<&'static str>,
    /// Whether the publisher acknowledged exactly those risks
    /// ([`RiskGate`]).
    pub(super) risks_acknowledged: bool,
    pub(super) required_tests: Option<RequiredTestsPassed>,
    /// The approval that admitted it, when `POLICY_APPROVAL_REQUIRED` is on
    /// ([`admit_policy_approval`]).
    pub(super) approval: Option<storage::policy_approvals::PolicyApprovalSummary>,
}

/// The cross-resource, lockout and risk checks of `candidate` as the
/// replacement of `live`, from `principal`'s point of view (issue #243,
/// slice 8). Reads the RBAC state's resource view once and writes nothing.
pub(super) fn review_policy_resources(
    rbac_state: &middleware::rbac::RbacState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    live: &rbac::Policy,
    candidate: &rbac::Policy,
) -> rbac::policy_resources::ResourceValidation {
    let view = rbac_state.policy_resource_view();
    let publisher = rbac::policy_resources::Publisher {
        principal,
        request_host: upstream_route::request_host_without_port(&parts.uri, &parts.headers),
    };
    rbac::policy_resources::validate_resources(candidate, live, &view, Some(&publisher))
}

/// Refuses a publication the cross-resource checks block, before any
/// authority sees the candidate: `400` with every finding and the resource
/// snapshot they read, and a `policy.publication_refused` audit event, and
/// nothing written. Every commit the policy API makes passes through here:
/// [`commit_policy_mutation`], which every mutation endpoint, rollback, a
/// standalone suggestion acceptance and a draft publication use, and a
/// cluster-mode suggestion acceptance, which commits inside the
/// suggestion's transaction.
pub(super) fn admit_policy_resources(
    request: PublicationRequest<'_>,
    live: &rbac::Policy,
    live_etag: &str,
    candidate: &rbac::Policy,
    diff_summary: &Value,
) -> ResponseResult<PublicationReview> {
    let review = review_policy_resources(
        request.rbac_state,
        request.parts,
        request.principal,
        live,
        candidate,
    );
    let refuse = |codes: &[&'static str]| {
        emit_policy_publication_refused(
            request.state,
            request.parts,
            request.principal,
            PolicyPublicationRefusal {
                action: diff_summary.get("action").and_then(Value::as_str),
                codes,
                policy_etag: live_etag,
                resource_snapshot_digest: review.snapshot().digest(),
                required_tests: None,
            },
        );
    };
    // A write bound to the snapshot its caller reviewed is refused once the
    // resources have moved: the findings that were reviewed may no longer
    // be the ones that apply, and they are never silently re-judged.
    if let Some(expected) = expected_resource_snapshot(&request.parts.headers)? {
        let current = review.snapshot();
        if !current.is_complete() || current.digest() != Some(expected.as_str()) {
            refuse(&[RESOURCE_SNAPSHOT_STALE_REASON]);
            return Err(Box::new(resource_snapshot_stale(current)));
        }
    }
    if !review.blocks_publication() {
        let mut risks_acknowledged = false;
        if let Some(gate) = request.parts.extensions.get::<RiskGate>() {
            let now = OffsetDateTime::now_utc();
            let current =
                RiskAcknowledgement::of(&review, request.principal, live_etag, candidate, now)?;
            if let Err(refusal) = gate.admit(current.as_ref(), now) {
                refuse(&[refusal.code]);
                return Err(refusal.response);
            }
            risks_acknowledged = current.is_some();
        }
        return Ok(PublicationReview {
            resource_snapshot_digest: review.snapshot().digest().map(str::to_owned),
            risks: review.risk_codes(),
            risks_acknowledged,
            required_tests: None,
            approval: None,
        });
    }
    refuse(&review.blocking_codes());
    Err(Box::new(policy_publication_refused(&review)))
}

/// The header a policy write names the resource snapshot it was reviewed
/// against in: the `resource_snapshot.digest` a validation reported.
pub(super) const RESOURCE_SNAPSHOT_HEADER: &str = "x-greengateway-resource-snapshot";
/// The stable reason of a write whose named resource snapshot is no longer
/// the current one.
pub(super) const RESOURCE_SNAPSHOT_STALE_REASON: &str = "resource_snapshot_stale";

/// The resource snapshot digest the request binds its write to, if it names
/// one. Optional, and exactly one value when present: a repeated or
/// non-ASCII header is refused rather than read one way or the other.
pub(super) fn expected_resource_snapshot(headers: &HeaderMap) -> ResponseResult<Option<String>> {
    let mut values = headers.get_all(RESOURCE_SNAPSHOT_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Box::new(bad_request(
            "X-GreenGateway-Resource-Snapshot must appear at most once",
        )));
    }
    match value.to_str() {
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(_) => Err(Box::new(bad_request(
            "X-GreenGateway-Resource-Snapshot must be valid ASCII",
        ))),
    }
}

/// `409`: the write named a resource snapshot that is no longer current.
/// Carries the current one, so the caller can validate again and review
/// what it says now.
pub(super) fn resource_snapshot_stale(
    current: &rbac::policy_resources::PolicyResourceSnapshot,
) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "the resources this policy was reviewed against have changed; validate it again",
            "reason": RESOURCE_SNAPSHOT_STALE_REASON,
            "resource_snapshot": current,
        })),
    )
        .into_response()
}

/// [`validate_policy_mutation_candidate`] and, before any authority is
/// asked, whether this deployment can commit the candidate's document
/// format at all: everything a write refuses about a candidate without
/// trying to commit it, with the same responses. A policy draft is judged
/// by this when it is saved and again when it is published, so a draft
/// cluster mode could never commit (a document format replicas of this
/// build do not serve) is refused when it is saved rather than kept until
/// its publication fails. A policy v1 draft is not such a draft: whether
/// every live replica reads format 1 is the roster's answer at publication
/// (`policy.document_v1`), and a rollout that finishes makes it publishable.
pub(super) fn validate_policy_write_candidate(
    state: &PolicyAdminState,
    rbac_state: &middleware::rbac::RbacState,
    before_policy: &rbac::Policy,
    candidate: &rbac::Policy,
) -> ResponseResult<()> {
    validate_policy_mutation_candidate(rbac_state, before_policy, candidate)?;
    if let Some(detail) = deployment_document_format_refusal(state, candidate) {
        return Err(Box::new(policy_validation_failed(vec![detail])));
    }
    Ok(())
}

/// Why [`commit_policy_mutation`] wrote nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyCommitRefusal {
    /// The candidate failed a check the commit repeats: egress, proxy
    /// dispatch, or the document format cluster mode commits.
    CandidateInvalid,
    /// The cross-resource checks refused the candidate (issue #243, slice
    /// 8): a blocking finding such as an administrator lockout, or a
    /// resource snapshot the write was bound to that is no longer the
    /// current one. [`admit_policy_resources`] has already audited it as
    /// `policy.publication_refused`, with its codes.
    ResourcesRefused,
    /// The authority's compare-and-swap found another live policy: a writer
    /// on this replica or another got there first. Only the cluster
    /// authority compares and swaps; the file authority is serialized by
    /// the write lock alone.
    #[cfg(feature = "postgres")]
    EtagMismatch,
    /// The cluster's operation gate did not admit a document feature some
    /// live member cannot read, or had no roster to ask.
    #[cfg(feature = "postgres")]
    OperationRefused,
    /// `AUTHORITY_EVIDENCE_DURABILITY=required` refused a change this
    /// deployment mode records no evidence of (issue #425, PR 4).
    AuthorityEvidenceUnsupported,
    /// `POLICY_TESTS_REQUIRED` is on and the stored suite did not pass
    /// against the candidate, or there is no suite to run (issue #243).
    /// [`admit_required_policy_tests`] has already audited it as
    /// `policy.publication_refused`.
    RequiredTestsFailed,
    /// `POLICY_TESTS_REQUIRED` is on and the suite store could not be read.
    RequiredTestsUnavailable,
    /// `POLICY_APPROVAL_REQUIRED` is on and nobody else has approved this
    /// change. [`admit_policy_approval`] has already audited it as
    /// `policy.publication_refused`.
    ApprovalRequired,
    /// `POLICY_APPROVAL_REQUIRED` is on and the approvals could not be read.
    ApprovalsUnavailable,
    /// No authority is configured, or it could not write the candidate.
    Failed,
}

/// A policy mutation that did not complete, and whether it changed
/// anything. A caller that records refusals needs the difference: a
/// refusal left the authority, history and enforcement as they were, while
/// an incomplete mutation wrote something before a later step failed.
pub(super) enum PolicyMutationFailure {
    /// Nothing was written.
    Refused(PolicyCommitRefusal, Box<Response>),
    /// The commit (in standalone mode, the policy file) was written, and a
    /// step after it failed: the reload, the replica install or the ETag.
    Incomplete(Box<Response>),
    /// An exact keyed retry of a committed change, answered with its
    /// receipt (issue #425): this request wrote nothing and audits nothing.
    /// Only cluster mode binds a key.
    Replayed(Box<Response>),
}

impl PolicyMutationFailure {
    fn refused(refusal: PolicyCommitRefusal, response: Response) -> Self {
        Self::Refused(refusal, Box::new(response))
    }

    fn incomplete(response: Response) -> Self {
        Self::Incomplete(Box::new(response))
    }

    pub(super) fn into_response(self) -> Box<Response> {
        match self {
            Self::Refused(_, response) | Self::Incomplete(response) | Self::Replayed(response) => {
                response
            }
        }
    }
}

/// What a policy, tools or policy test change binds its caller key to
/// (issue #425), besides the action and the recorded actor.
pub(super) struct DocumentChangeBinding<'a> {
    pub(super) action: storage::DocumentAction,
    /// The resource the change names: the rule id, the rollback version,
    /// the draft or suggestion id; empty for the document itself or a
    /// create.
    pub(super) target: &'a str,
    /// The precondition headers the route reads, each bound with every
    /// value it carries, in this order.
    pub(super) preconditions: &'a [&'a str],
    /// The request body as received; a JSON body is bound in its canonical
    /// form.
    pub(super) request: &'a [u8],
}

/// The precondition a keyed change presents: each named header with its
/// values in order, one `name: value` line each. A header that is not
/// visible ASCII is `400`; the route's own check reads the same headers.
fn precondition_binding(headers: &HeaderMap, names: &[&str]) -> ResponseResult<String> {
    let mut binding = String::new();
    for name in names {
        for value in headers.get_all(*name) {
            let value = value
                .to_str()
                .map_err(|_| Box::new(bad_request("invalid precondition header")))?;
            binding.push_str(name);
            binding.push_str(": ");
            binding.push_str(value);
            binding.push('\n');
        }
    }
    Ok(binding)
}

/// The request bytes a key binds: a JSON body in canonical form (objects
/// with sorted members, as a Connection change binds its body), any other
/// body (a YAML policy) exactly as received. These documents carry no
/// secret value.
fn canonical_document_request(body: &[u8]) -> Vec<u8> {
    canonical_connection_request(body).unwrap_or_else(|_| body.to_vec())
}

/// Bind a policy, tools or policy test change's caller key and admit it
/// (issue #425). Called once the handler has authorized the caller and
/// validated the request, and before it reads the authority or compares
/// any precondition: the key is bound to the action, the recorded actor,
/// the target, the precondition headers and the canonical request, then
/// the evidence gate and, for a keyed request in cluster mode, the
/// operation gate are asked. `honours_keys` is false where the change's
/// store records no caller key (standalone mode, #242): a key there is
/// refused with `400 standalone_caller_key_unsupported` before anything is
/// read,
/// never ignored. `Ok(None)` is an unkeyed request the gates admitted;
/// `Ok(Some(_))` a keyed one, whose handler next runs the pre-check
/// ([`replayed_receipt`]) against its store.
pub(super) async fn admit_keyed_document_change(
    gates: &KeyedChangeGates<'_>,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    binding: DocumentChangeBinding<'_>,
    honours_keys: bool,
) -> ResponseResult<Option<authority_events::caller_operation::CallerOperation>> {
    let operation = authority_events::required::AuthorityOperation::from(binding.action);
    let actor = auth::change_actor::ChangeActor::from_principal(principal);
    let caller = if parts.headers.contains_key("idempotency-key") {
        if !honours_keys {
            return Err(Box::new(standalone_caller_key_unsupported()));
        }
        caller_operation(
            &parts.headers,
            &actor,
            operation.code(),
            binding.target,
            &precondition_binding(&parts.headers, binding.preconditions)?,
            &canonical_document_request(binding.request),
        )?
    } else {
        None
    };
    admit_keyed_authority_change(
        gates,
        KeyedChange::Gated(operation),
        caller.as_ref(),
        &actor,
        parts,
        principal,
    )
    .await?;
    Ok(caller)
}

/// The stable reason of [`standalone_caller_key_unsupported`].
pub(super) const STANDALONE_CALLER_KEY_UNSUPPORTED_REASON: &str =
    "standalone_caller_key_unsupported";

/// A caller key on a policy, tools or policy test change in standalone
/// mode: the route honours a key in cluster mode, but the standalone files
/// and suite store record none (#242), so the key is refused, never
/// ignored. `400`, and nothing was read or written.
pub(super) fn standalone_caller_key_unsupported() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "standalone mode records no Idempotency-Key for this change; nothing was changed",
            "reason": STANDALONE_CALLER_KEY_UNSUPPORTED_REASON,
        })),
    )
        .into_response()
}

/// The precondition headers every policy route reads: the live policy ETag
/// and the optional resource snapshot binding, which every policy commit
/// compares ([`admit_policy_resources`]).
pub(super) const POLICY_PRECONDITIONS: &[&str] = &["if-match", RESOURCE_SNAPSHOT_HEADER];

/// The precondition headers an OpenAPI tools registration reads: the tools
/// document ETag only.
pub(super) const TOOLS_PRECONDITIONS: &[&str] = &["if-match"];

/// The gates a keyed policy change asks.
pub(super) fn policy_change_gates(state: &PolicyAdminState) -> KeyedChangeGates<'_> {
    KeyedChangeGates {
        evidence: &state.authority_evidence,
        #[cfg(feature = "postgres")]
        membership: state.membership.as_deref(),
        audit: &state.audit,
        client_ip_policy: &state.client_ip_policy,
    }
}

/// Whether this deployment's policy store records a caller key: only
/// cluster mode's control plane does (standalone mode is #242).
pub(super) fn policy_store_honours_keys(state: &PolicyAdminState) -> bool {
    #[cfg(feature = "postgres")]
    {
        state.control_plane.is_some()
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = state;
        false
    }
}

/// [`admit_keyed_document_change`] for a policy change, with the pre-check:
/// an exact retry of a committed change is answered with its receipt, a key
/// bound to anything else with `409`, before the authority is read.
pub(super) async fn admit_keyed_policy_change(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    binding: DocumentChangeBinding<'_>,
) -> ResponseResult<Option<authority_events::caller_operation::CallerOperation>> {
    let caller = admit_keyed_document_change(
        &policy_change_gates(state),
        parts,
        principal,
        binding,
        policy_store_honours_keys(state),
    )
    .await?;
    #[cfg(feature = "postgres")]
    if let (Some(caller), Some(control_plane)) = (&caller, state.control_plane.as_ref()) {
        replayed_receipt(
            control_plane.caller_operation_state(caller),
            control_plane.caller_operation_receipt(caller),
        )
        .await?;
    }
    Ok(caller)
}

/// Install the authority's active policy on this replica, as the commit an
/// exact keyed retry answers for did (issue #425). The install never rolls
/// the snapshot back to an older revision; a failure is logged and left to
/// reconciliation, since the change itself is durable.
#[cfg(feature = "postgres")]
pub(super) async fn reinstall_active_policy(
    control_plane: &dyn storage::PolicyControlPlane,
    rbac_state: &middleware::rbac::RbacState,
    policy_write_guard: &middleware::rbac::PolicyWriteGuard<'_>,
) {
    match control_plane.active().await {
        Ok(Some(active)) => {
            if rbac_state
                .install_revision_snapshot_locked(
                    active.policy,
                    active.security_revision,
                    policy_write_guard,
                )
                .is_err()
            {
                tracing::error!(
                    "a replayed policy change could not install the active policy; reconciliation will retry"
                );
            }
        }
        Ok(None) => tracing::error!("policy control plane has no active document"),
        Err(error) => {
            tracing::error!(error = %error, "a replayed policy change could not read the active policy")
        }
    }
}

/// Runs an admitted policy, tools or policy test change on a task of its
/// own, so it finishes whether or not anyone is still waiting for the
/// response (issue #425), as `admin_connections` runs a Connection change.
/// axum drops a handler's future when the client disconnects, while a
/// PostgreSQL `COMMIT` already sent completes: dropped there, a change
/// would be committed but never installed on this replica or audited,
/// while a keyed retry is answered from its receipt. The request's pinned
/// snapshots are re-entered on the task and its span carried over; a panic
/// is resumed here.
pub(super) async fn document_change_to_completion(
    pins: http::Extensions,
    change: std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>>,
) -> Response {
    use tracing::Instrument as _;

    let task = tokio::spawn(
        async move { crate::middleware::rbac::with_request_pins(Some(&pins), change).await }
            .instrument(tracing::Span::current()),
    );
    let finished = task.await;
    #[cfg(test)]
    super::admin_connections::answer_unless_withheld(&finished).await;
    match finished {
        Ok(response) => response,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => {
            tracing::error!(error = %error, "a policy, tools or policy test change task was cancelled");
            service_unavailable("the change could not be completed")
        }
    }
}

pub(super) async fn persist_policy_mutation(
    context: PolicyMutationCommitContext<'_, '_>,
    action: storage::DocumentAction,
    before_policy: &rbac::Policy,
    expected_etag: &str,
    candidate: &rbac::Policy,
    diff_summary: Value,
) -> ResponseResult<PolicyMutationCommitResult> {
    commit_policy_mutation(
        context,
        action,
        before_policy,
        expected_etag,
        candidate,
        diff_summary,
    )
    .await
    .map_err(PolicyMutationFailure::into_response)
}

/// [`persist_policy_mutation`], saying on failure whether anything was
/// written, for a caller that audits the refusals itself (draft
/// publication).
pub(super) async fn commit_policy_mutation(
    context: PolicyMutationCommitContext<'_, '_>,
    action: storage::DocumentAction,
    before_policy: &rbac::Policy,
    expected_etag: &str,
    candidate: &rbac::Policy,
    diff_summary: Value,
) -> Result<PolicyMutationCommitResult, PolicyMutationFailure> {
    let state = context.state;
    let mut approval = None;
    let committed = commit_admitted_policy_mutation(
        context,
        action,
        before_policy,
        expected_etag,
        candidate,
        diff_summary,
        &mut approval,
    )
    .await;
    // An approval is used up by a commit, not by a try at one.
    if let (Some(approval), Err(PolicyMutationFailure::Refused(..))) = (&approval, &committed) {
        release_policy_approval(state, approval).await;
    }
    committed
}

/// [`commit_policy_mutation`] without its settling of `approval`, the
/// approval the commit went ahead under.
async fn commit_admitted_policy_mutation(
    context: PolicyMutationCommitContext<'_, '_>,
    action: storage::DocumentAction,
    before_policy: &rbac::Policy,
    expected_etag: &str,
    candidate: &rbac::Policy,
    diff_summary: Value,
    approval: &mut Option<storage::policy_approvals::PolicyApprovalSummary>,
) -> Result<PolicyMutationCommitResult, PolicyMutationFailure> {
    // Standalone writes record no change evidence (#425 PR 4): the file,
    // the reload and the optional history are separate steps. Required
    // authority evidence refuses them here, the one commit path every
    // policy mutation shares, before anything is validated or written.
    // A keyed request was admitted before anything was read
    // ([`admit_keyed_document_change`]); asking again in its form refuses
    // nothing it admitted and keeps every path through here gated.
    admit_authority_change_for(
        &context.state.authority_evidence,
        authority_events::required::AuthorityOperation::from(action),
        authority_events::required::RequestForm::of(
            context.caller.is_some(),
            &auth::change_actor::ChangeActor::from_principal(context.principal),
        ),
        &context.state.audit,
        context.parts,
        context.principal,
        &context.state.client_ip_policy,
    )
    .map_err(|response| {
        PolicyMutationFailure::Refused(PolicyCommitRefusal::AuthorityEvidenceUnsupported, response)
    })?;
    #[cfg(not(feature = "postgres"))]
    let _ = action;
    validate_policy_mutation_candidate(context.rbac_state, before_policy, candidate).map_err(
        |response| PolicyMutationFailure::Refused(PolicyCommitRefusal::CandidateInvalid, response),
    )?;
    let publication = PublicationRequest {
        state: context.state,
        rbac_state: context.rbac_state,
        parts: context.parts,
        principal: context.principal,
        approval_id: context.approval_id,
    };
    let mut review = admit_policy_resources(
        publication,
        before_policy,
        expected_etag,
        candidate,
        &diff_summary,
    )
    .map_err(|response| {
        PolicyMutationFailure::Refused(PolicyCommitRefusal::ResourcesRefused, response)
    })?;
    // With `POLICY_TESTS_REQUIRED` on, the stored suite must pass against
    // the candidate, still under the write lock and before any authority
    // sees it (issue #243).
    review.required_tests = admit_required_policy_tests(
        publication,
        expected_etag,
        candidate,
        &diff_summary,
        review.resource_snapshot_digest.as_deref(),
    )
    .await?;

    // Cluster mode: one transaction through the authority -- new immutable
    // version, revision advance, history row, and outbox record commit
    // together, or nothing does. The expected ETag is the compare-and-swap;
    // a racing writer (on this replica or another) makes this a `412`.
    #[cfg(feature = "postgres")]
    if let Some(control_plane) = context.state.control_plane.as_ref() {
        // [`admit_policy_document`] in its two halves, so a refusal says
        // which one refused.
        if let Some(detail) = cluster_document_format_refusal(candidate) {
            return Err(PolicyMutationFailure::refused(
                PolicyCommitRefusal::CandidateInvalid,
                policy_validation_failed(vec![detail]),
            ));
        }
        admit_policy_operations(context.state, context.parts, context.principal, candidate)
            .await
            .map_err(|response| {
                PolicyMutationFailure::Refused(PolicyCommitRefusal::OperationRefused, response)
            })?;
        // Last of all, so an approval is asked for, and used, only for a
        // change nothing else refuses.
        *approval = admit_policy_approval(
            publication,
            expected_etag,
            candidate,
            &diff_summary,
            review.resource_snapshot_digest.as_deref(),
        )
        .await?;
        review.approval.clone_from(approval);
        let commit = control_plane
            .commit_with_operation(
                storage::PolicyCommitRequest {
                    precondition: storage::PolicyCommitPrecondition::Expected {
                        etag: expected_etag.to_owned(),
                    },
                    candidate,
                    change: storage::DocumentChange::by_principal(action, context.principal),
                    diff_summary: &diff_summary,
                },
                context.caller,
            )
            .await;
        return match commit {
            // A writer racing this request under the same key committed
            // first: answer with its receipt, after the reload the original
            // made, and audit nothing.
            Ok(authority_events::caller_operation::CallerOutcome::Replayed(receipt)) => {
                reinstall_active_policy(
                    control_plane.as_ref(),
                    context.rbac_state,
                    context.policy_write_guard,
                )
                .await;
                Err(PolicyMutationFailure::Replayed(Box::new(
                    operation_receipt(&receipt),
                )))
            }
            Ok(authority_events::caller_operation::CallerOutcome::Committed(active)) => {
                let installed = context.rbac_state.install_revision_snapshot_locked(
                    active.policy.clone(),
                    active.security_revision,
                    context.policy_write_guard,
                );
                // The commit is durable either way, so the change is audited
                // either way. Returning the install failure first would leave a
                // security change that actually happened absent from the audit
                // stream, which is a worse outcome than the failure it reports.
                emit_policy_published(
                    context.state,
                    context.parts,
                    context.principal,
                    before_policy,
                    &active.policy,
                    diff_summary,
                    &review,
                );
                if installed.is_err() {
                    return Err(PolicyMutationFailure::incomplete(
                        policy_snapshot_not_installable(),
                    ));
                }
                Ok(PolicyMutationCommitResult {
                    after_policy: active.policy,
                    new_etag: active.etag,
                    // History is written inside the commit transaction; a
                    // mutation cannot succeed without it.
                    history_append_failed: false,
                })
            }
            Err(storage::PolicyCommitError::PreconditionFailed) => {
                Err(PolicyMutationFailure::refused(
                    PolicyCommitRefusal::EtagMismatch,
                    precondition_failed("If-Match does not match the current policy ETag"),
                ))
            }
            // Policies publish no tool names; the variant is unreachable
            // here and answered as the conflict it would be.
            Err(storage::PolicyCommitError::ToolNameTaken { tool_name, .. }) => {
                Err(PolicyMutationFailure::refused(
                    PolicyCommitRefusal::Failed,
                    conflict(&format!(
                        "policy commit reported a reserved tool name '{tool_name}'"
                    )),
                ))
            }
            Err(storage::PolicyCommitError::CallerOperationConflict) => {
                Err(PolicyMutationFailure::refused(
                    PolicyCommitRefusal::Failed,
                    caller_operation_conflict(),
                ))
            }
            Err(storage::PolicyCommitError::Store(error)) => {
                tracing::error!(
                    error = %error,
                    "policy control-plane commit failed; nothing was written"
                );
                Err(PolicyMutationFailure::refused(
                    PolicyCommitRefusal::Failed,
                    service_unavailable("policy mutation could not be committed"),
                ))
            }
        };
    }

    *approval = admit_policy_approval(
        publication,
        expected_etag,
        candidate,
        &diff_summary,
        review.resource_snapshot_digest.as_deref(),
    )
    .await?;
    review.approval.clone_from(approval);
    if let Some(planned) = context.planned {
        record_planned_policy(&context, planned).await?;
    } else if let Some(owner) = &context.state.bundle {
        record_policy_edit(&context, owner, candidate).await?;
    } else {
        write_policy_file(&context, candidate)?;
    }

    let after_policy = context.rbac_state.current_policy();
    let history_append_failed = append_policy_version_after_commit(
        context.state,
        context.principal,
        &after_policy,
        &diff_summary,
    )
    .await;
    emit_policy_published(
        context.state,
        context.parts,
        context.principal,
        before_policy,
        &after_policy,
        diff_summary,
        &review,
    );

    let new_etag = match policy_etag(&after_policy) {
        Ok(etag) => etag,
        Err(err) => {
            tracing::error!(error = %err, "failed to compute updated policy ETag");
            return Err(PolicyMutationFailure::incomplete(internal_server_error(
                "policy ETag computation failed",
            )));
        }
    };

    Ok(PolicyMutationCommitResult {
        after_policy,
        new_etag,
        history_append_failed,
    })
}

/// Ledger mode's commit: the candidate becomes the active revision of the
/// configuration ledger, and then the live snapshot. The caller holds the
/// policy write lock, so no other policy change comes between the two, and
/// installing the committed document cannot fail.
async fn record_policy_edit(
    context: &PolicyMutationCommitContext<'_, '_>,
    owner: &Arc<config::bundle::BundleAuthority>,
    candidate: &rbac::Policy,
) -> Result<(), PolicyMutationFailure> {
    let refused = |response| PolicyMutationFailure::Refused(PolicyCommitRefusal::Failed, response);
    require_writable_policy(context.state).map_err(refused)?;
    let actor = ledger_actor(context.principal).map_err(refused)?;
    // In one member order, so an unchanged part reads the same in every
    // revision; the size was held to the policy's bound above.
    let document = serde_json::to_value(candidate)
        .and_then(|mut value| {
            sort_json_value(&mut value);
            serde_json::to_vec_pretty(&value)
        })
        .map_err(|error| {
            tracing::error!(error = %error, "failed to render the policy for the configuration ledger");
            refused(Box::new(internal_server_error("policy persist failed")))
        })?;
    let writer = Arc::clone(owner);
    let outcome = tokio::task::spawn_blocking(move || {
        writer.edit(
            gateway_config::revisions::edits::EditedResource::Policy,
            document,
            actor,
            std::time::SystemTime::now(),
        )
    })
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "a policy change did not finish in the configuration ledger");
        PolicyMutationFailure::incomplete(internal_server_error("policy persist failed"))
    })?;
    let edit = match outcome {
        Ok(Some(edit)) => edit,
        // The ledger already holds this policy, and it is the live one.
        Ok(None) => return Ok(()),
        Err(error) => {
            return Err(match edit_problems(&error) {
                Some(problems) => PolicyMutationFailure::refused(
                    PolicyCommitRefusal::CandidateInvalid,
                    policy_validation_failed(problems),
                ),
                None => refused(configuration_refusal(error)),
            })
        }
    };
    if let Some(policy) = &edit.served.policy {
        context
            .rbac_state
            .install_policy_locked(policy.clone(), context.policy_write_guard);
    }
    emit_configuration_edited(
        &context.state.audit,
        &context.state.client_ip_policy,
        context.parts,
        context.principal,
        &edit,
        None,
    );
    Ok(())
}

/// Standalone's commit with a policy file: replace it, then reload it.
fn write_policy_file(
    context: &PolicyMutationCommitContext<'_, '_>,
    candidate: &rbac::Policy,
) -> Result<(), PolicyMutationFailure> {
    let Some(policy_file) = context.state.policy_file.as_deref() else {
        return Err(PolicyMutationFailure::refused(
            PolicyCommitRefusal::Failed,
            policy_not_configured(),
        ));
    };

    // The file is replaced by an atomic rename, so a failed persist leaves
    // the previous document in place. A candidate whose file would be too
    // large to read back was refused above, before anything was written,
    // and the persist measures the same bytes again before it writes them.
    if let Err(err) = candidate.persist_to_file(policy_file) {
        tracing::error!(policy_file = %policy_file.display(), error = %err, "failed to persist policy");
        return Err(PolicyMutationFailure::refused(
            PolicyCommitRefusal::Failed,
            internal_server_error("policy persist failed"),
        ));
    }

    if let Err(err) = middleware::rbac::reload_policy_from_file_locked(
        context.rbac_state,
        policy_file,
        context.policy_write_guard,
    ) {
        tracing::error!(policy_file = %policy_file.display(), error = %err, "failed to reload persisted policy");
        return Err(PolicyMutationFailure::incomplete(internal_server_error(
            "policy reload failed",
        )));
    }
    Ok(())
}

/// Ask the cluster's operation gate before committing a document that an
/// older member cannot read (issues #426 and #243).
///
/// A 0.x document without role descriptions needs nothing beyond the
/// schema-25 contract every member shares, and passes without a roster
/// read. A policy v1 document is the registered operation
/// `policy.document_v1`, and one that gives a role a `description` is
/// `policy.role_descriptions`: each is committed only while every live
/// member, draining ones included, advertises its capability
/// (`policy_document_v1`, which also needs a document range reaching
/// format 1, and `policy_role_descriptions`), because a member without it
/// refuses the whole document. A v1 document whose rules carry
/// `conditions` is also `policy.rule_conditions` (`policy_rule_conditions`),
/// because a member that serves format 1 but predates enforced rule
/// conditions refuses it the same way, and one whose conditions contain a
/// `tool_argument` leaf is also `policy.tool_argument_conditions`
/// (`policy_tool_argument_conditions`), which a member that enforces only
/// the other leaves refuses. One in which a rule, route, rate override or
/// identity mapping carries `metadata` is also `policy.element_metadata`
/// (`policy_element_metadata`). A document asks for each operation
/// it performs. The gate reads the roster for every such write, logs and
/// audits each refusal (`cluster.operation_refused`), and the refused write
/// commits nothing.
///
/// Every cluster-mode policy commit calls this: a discovery suggestion's
/// acceptance, which commits the whole document with the new rule in it,
/// and the policy API's mutations through [`commit_policy_mutation`] (the
/// replacement, rollback, the rule routes, bound shadow promotion and draft
/// publication), which takes its two halves (the format check and
/// [`admit_policy_operations`]) one at a time so it can say which refused.
/// A control plane with no roster to read refuses rather than admits.
///
/// Before any of that, the document's format must be one this build serves
/// in cluster mode, `cluster_membership::DOCUMENT_VERSION_RANGE`. Both
/// formats it parses are in that range, so the `400` this answers otherwise
/// guards only against a format added to the parser without the range.
#[cfg(feature = "postgres")]
pub(super) async fn admit_policy_document(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    candidate: &rbac::Policy,
) -> ResponseResult<()> {
    if let Some(detail) = cluster_document_format_refusal(candidate) {
        return Err(Box::new(policy_validation_failed(vec![detail])));
    }
    admit_policy_operations(state, parts, principal, candidate).await
}

/// The operation-gate half of [`admit_policy_document`]: a document that an
/// older member cannot read is committed only while every live member
/// advertises what each of its operations requires. The first refusal
/// answers the write, and is the only one audited.
#[cfg(feature = "postgres")]
async fn admit_policy_operations(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    candidate: &rbac::Policy,
) -> ResponseResult<()> {
    let operations = policy_document_operations(candidate);
    let Some(first) = operations.first() else {
        return Ok(());
    };
    let Some(membership) = state.membership.as_ref() else {
        tracing::error!(
            operation = first.operation,
            "a cluster-mode policy commit has no roster to ask; the gated write is refused"
        );
        return Err(Box::new(operation_refused(
            &storage::compatibility::OperationRefusal::RosterUnavailable,
        )));
    };
    let request = cluster_membership::GatedWriteRequest {
        request_id: client_ip::request_id(&parts.headers, &parts.extensions),
        source_ip: client_ip::canonical_client_ip(
            &parts.headers,
            &parts.extensions,
            &state.client_ip_policy,
        ),
        actor: Some(auth::actor_from_principal(principal)),
    };
    for requirement in operations {
        membership
            .admit_operation(requirement, &state.audit, &request)
            .await
            .map_err(|refusal| Box::new(operation_refused(&refusal)))?;
    }
    Ok(())
}

/// The registered operations committing `candidate` performs, in the
/// order the gate is asked: its document format first, then the features
/// inside it. Empty for a 0.x document without role descriptions.
#[cfg(feature = "postgres")]
fn policy_document_operations(
    candidate: &rbac::Policy,
) -> Vec<&'static storage::compatibility::OperationRequirement> {
    let mut operations = Vec::new();
    if candidate.is_document_format_v1() {
        operations.push(&storage::compatibility::POLICY_DOCUMENT_V1);
        // Only a v1 document can carry conditions; the 0.x reader refuses
        // them (`member_requires_v1`).
        if candidate.uses_rule_conditions() {
            operations.push(&storage::compatibility::POLICY_RULE_CONDITIONS);
        }
        if candidate.uses_tool_argument_conditions() {
            operations.push(&storage::compatibility::POLICY_TOOL_ARGUMENT_CONDITIONS);
        }
        if candidate.uses_element_metadata() {
            operations.push(&storage::compatibility::POLICY_ELEMENT_METADATA);
        }
    }
    if candidate.uses_role_descriptions() {
        operations.push(&storage::compatibility::POLICY_ROLE_DESCRIPTIONS);
    }
    if candidate.uses_case_insensitive_rules() {
        operations.push(&storage::compatibility::POLICY_RULE_CASE_INSENSITIVE);
    }
    operations
}

/// Why this cluster cannot commit `policy`'s document format now, as only
/// its roster can show, if it cannot: the read-only half of the gate a v1
/// commit asks (`policy.document_v1`), for `POST .../policy/validate`.
/// `None` outside cluster mode, for a 0.x document, and while every live
/// replica advertises `policy_document_v1` and a document range reaching
/// format 1. No roster, or one that cannot be read, is reported as refusing,
/// because the commit would be refused the same way. Counts and the stable
/// reason only; never a member identifier.
#[cfg(feature = "postgres")]
async fn cluster_roster_document_format_refusal(
    state: &PolicyAdminState,
    policy: &rbac::Policy,
) -> Option<String> {
    if state.control_plane.is_none() || !policy.is_document_format_v1() {
        return None;
    }
    let requirement = &storage::compatibility::POLICY_DOCUMENT_V1;
    let refusal = match state.membership.as_ref() {
        Some(membership) => membership.check_operation(requirement).await.err()?,
        None => storage::compatibility::OperationRefusal::RosterUnavailable,
    };
    let why = match &refusal {
        storage::compatibility::OperationRefusal::MembersLackRequirement { lacking, live } => {
            format!(
                "{} of {live} live cluster member(s) do not read document format 1; finish the \
                 rollout, or wait for departed members to go stale",
                lacking.len()
            )
        }
        _ => "the cluster cannot be shown to read document format 1 right now".to_owned(),
    };
    Some(format!(
        "policy schema_version '{}' cannot be committed in cluster mode yet ({}): {why}",
        policy.schema_version,
        refusal.reason()
    ))
}

/// Why this deployment could not commit `policy`, if it could not. Only
/// cluster mode restricts document formats; a standalone gateway commits
/// every format it parses.
pub(super) fn deployment_document_format_refusal(
    state: &PolicyAdminState,
    policy: &rbac::Policy,
) -> Option<String> {
    #[cfg(feature = "postgres")]
    if state.control_plane.is_some() {
        return cluster_document_format_refusal(policy);
    }
    #[cfg(not(feature = "postgres"))]
    let _ = (state, policy);
    None
}

/// Why cluster mode cannot commit `policy`, if it cannot: its document
/// format major is outside the range every replica of this build
/// advertises and reads. Both formats this build parses are inside it;
/// whether every live member reads the format too is the operation gate's
/// question ([`admit_policy_operations`]).
#[cfg(feature = "postgres")]
pub(super) fn cluster_document_format_refusal(policy: &rbac::Policy) -> Option<String> {
    if policy.cluster_serves_document_format() {
        return None;
    }
    let (minimum, maximum) = cluster_membership::DOCUMENT_VERSION_RANGE;
    Some(format!(
        "policy schema_version '{}' cannot be committed in cluster mode: replicas of this build \
         read only document formats {minimum} to {maximum}",
        policy.schema_version
    ))
}

pub(super) async fn append_policy_version_after_commit(
    state: &PolicyAdminState,
    principal: &auth::Principal,
    policy: &rbac::Policy,
    diff_summary: &Value,
) -> bool {
    match append_policy_version(state, principal, policy, diff_summary).await {
        Ok(()) => false,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to append policy history version after policy mutation committed; returning mutation success with warning"
            );
            true
        }
    }
}

pub(super) async fn append_policy_version(
    state: &PolicyAdminState,
    principal: &auth::Principal,
    policy: &rbac::Policy,
    diff_summary: &Value,
) -> Result<(), String> {
    let Some(history_store) = state.history_store.as_ref() else {
        return Err("policy history store is not configured".to_owned());
    };

    history_store
        .append_version(&principal.user_id, diff_summary, policy)
        .await
        .map(|_| ())
        .map_err(|err| err.to_string())
}

pub(super) fn effective_rule_id(rule: &rbac::Rule, rule_index: usize) -> String {
    rule.id.clone().unwrap_or_else(|| rule_index.to_string())
}

pub(super) fn policy_rule_ids(policy: &rbac::Policy) -> Vec<String> {
    policy
        .rules
        .iter()
        .enumerate()
        .map(|(rule_index, rule)| effective_rule_id(rule, rule_index))
        .collect()
}

pub(super) fn generate_unique_rule_id(policy: &rbac::Policy) -> String {
    let existing_ids = policy_rule_ids(policy).into_iter().collect::<HashSet<_>>();

    loop {
        let rule_id = format!("rule-{}", uuid::Uuid::new_v4());
        if !existing_ids.contains(&rule_id) {
            return rule_id;
        }
    }
}

/// An unused rule ID in [`generate_unique_rule_id`]'s form that depends only
/// on the policy the rule is added to and the rule.
fn repeatable_rule_id(
    policy: &rbac::Policy,
    policy_etag: &str,
    rule: &rbac::Rule,
) -> ResponseResult<String> {
    let rule = serde_json::to_vec(rule).map_err(|error| {
        tracing::error!(error = %error, "failed to serialize a rule for its ID");
        Box::new(internal_server_error("policy rule could not be prepared"))
    })?;
    let existing_ids = policy_rule_ids(policy).into_iter().collect::<HashSet<_>>();
    let mut attempt = 0_u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(policy_etag.as_bytes());
        hasher.update(attempt.to_be_bytes());
        hasher.update(&rule);
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&hasher.finalize()[..16]);
        let id = uuid::Builder::from_random_bytes(bytes).into_uuid();
        let rule_id = format!("rule-{id}");
        if !existing_ids.contains(&rule_id) {
            return Ok(rule_id);
        }
        attempt = attempt.wrapping_add(1);
    }
}

pub(super) fn rule_index_by_id(
    policy: &rbac::Policy,
    rule_id: &str,
) -> Result<usize, RuleLookupError> {
    let mut matched_index = None;

    for (rule_index, rule) in policy.rules.iter().enumerate() {
        if effective_rule_id(rule, rule_index) == rule_id {
            if matched_index.is_some() {
                return Err(RuleLookupError::Ambiguous);
            }
            matched_index = Some(rule_index);
        }
    }

    matched_index.ok_or(RuleLookupError::NotFound)
}

pub(super) fn rule_lookup_error_response(rule_id: &str, error: RuleLookupError) -> Response {
    match error {
        RuleLookupError::NotFound => not_found(&format!("rule id '{rule_id}' was not found")),
        RuleLookupError::Ambiguous => bad_request(&format!(
            "rule id '{rule_id}' is ambiguous in the current policy"
        )),
    }
}

pub(super) fn validate_rule_order(
    current_order: &[String],
    requested_order: &[String],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let current_ids = current_order.iter().cloned().collect::<HashSet<_>>();
    if current_ids.len() != current_order.len() {
        errors.push(
            "current policy contains duplicate rule ids; cannot reorder rules safely".to_owned(),
        );
    }

    if requested_order.len() != current_order.len() {
        errors.push(format!(
            "rule order length mismatch: expected {}, got {}",
            current_order.len(),
            requested_order.len()
        ));
    }

    let mut seen = HashSet::new();
    let mut duplicate_ids = Vec::new();
    for rule_id in requested_order {
        if !seen.insert(rule_id) && !duplicate_ids.iter().any(|id| id == rule_id) {
            duplicate_ids.push(rule_id.clone());
        }
    }
    if !duplicate_ids.is_empty() {
        errors.push(format!(
            "rule order contains duplicate ids: {}",
            duplicate_ids.join(", ")
        ));
    }

    let requested_ids = requested_order.iter().cloned().collect::<HashSet<_>>();
    let missing_ids = current_order
        .iter()
        .filter(|rule_id| !requested_ids.contains(*rule_id))
        .cloned()
        .collect::<Vec<_>>();
    if !missing_ids.is_empty() {
        errors.push(format!(
            "rule order is missing ids: {}",
            missing_ids.join(", ")
        ));
    }

    let unknown_ids = requested_order
        .iter()
        .filter(|rule_id| !current_ids.contains(*rule_id))
        .cloned()
        .collect::<Vec<_>>();
    if !unknown_ids.is_empty() {
        errors.push(format!(
            "rule order contains unknown ids: {}",
            unknown_ids.join(", ")
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub(super) fn reordered_rules(
    policy: &rbac::Policy,
    requested_order: &[String],
) -> Vec<rbac::Rule> {
    requested_order
        .iter()
        .filter_map(|requested_id| {
            policy
                .rules
                .iter()
                .enumerate()
                .find(|(rule_index, rule)| effective_rule_id(rule, *rule_index) == *requested_id)
                .map(|(_, rule)| rule.clone())
        })
        .collect()
}

pub(super) fn policy_etag(policy: &rbac::Policy) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(policy)?;
    canonical_json_value(&mut value);
    let bytes = serde_json::to_vec(&value)?;
    let digest = Sha256::digest(&bytes);

    Ok(format!("\"sha256:{}\"", hex::encode(digest)))
}

pub(super) fn tools_file_etag(value: &Value) -> Result<String, serde_json::Error> {
    let mut value = value.clone();
    canonical_json_value(&mut value);
    let bytes = serde_json::to_vec(&value)?;
    let digest = Sha256::digest(&bytes);

    Ok(format!("\"sha256:{}\"", hex::encode(digest)))
}

pub(super) fn serialized_response_etag<T: Serialize>(
    response: &T,
) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(response)?;
    sort_json_value(&mut value);
    let bytes = serde_json::to_vec(&value)?;
    let digest = Sha256::digest(&bytes);

    Ok(format!("\"sha256:{}\"", hex::encode(digest)))
}

pub(super) fn read_tools_file_document(
    path: &FsPath,
) -> Result<(Value, ToolsFileAdminDocument), String> {
    let contents = fs::read_to_string(path)
        .map_err(|err| format!("failed to read tools file {}: {err}", path.display()))?;
    let value = serde_json::from_str::<Value>(&contents).map_err(|err| {
        format!(
            "failed to parse tools file {} as JSON: {err}",
            path.display()
        )
    })?;

    tools::definitions::ToolRegistry::from_json_value(value.clone())
        .map_err(|err| err.to_string())?;
    let document = serde_json::from_value::<ToolsFileAdminDocument>(value.clone())
        .map_err(|err| format!("failed to decode tools file {}: {err}", path.display()))?;

    Ok((value, document))
}

pub(super) fn sort_json_value(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                sort_json_value(value);
            }
        }
        Value::Object(map) => {
            let mut entries = std::mem::take(map).into_iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            for (_, value) in &mut entries {
                sort_json_value(value);
            }
            map.extend(entries);
        }
        _ => {}
    }
}

/// `value` as every authority reads it back: members in one order, and each
/// number spelled as PostgreSQL's `jsonb` returns it. The cluster authorities
/// store their documents as `jsonb`, so a digest over the authored spelling
/// (`1e3`, `-0`) would not be reproduced by the stored `1000` or `0`, and a
/// document that does not reproduce its ETag is never served.
pub(super) fn canonical_json_value(value: &mut Value) {
    sort_json_value(value);
    canonical_json_numbers(value);
}

fn canonical_json_numbers(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(canonical_json_numbers),
        Value::Object(map) => map.values_mut().for_each(canonical_json_numbers),
        Value::Number(number) => {
            if let Some(canonical) =
                canonical_number(&number.to_string()).and_then(|text| text.parse().ok())
            {
                *number = canonical;
            }
        }
        _ => {}
    }
}

/// The longest number written out in full. A longer one is hashed as its
/// digits and exponent, so a short `1e100000` costs no more than it did.
const MAX_CANONICAL_NUMBER_DIGITS: u64 = 1024;

/// The canonical spelling of the JSON number `text`, or `None` when that is
/// `text` itself. `jsonb` writes the exponent out, keeps the digits after the
/// point (`1.50e1` is `15.0`) and has no negative zero.
fn canonical_number(text: &str) -> Option<String> {
    let (negative, magnitude) = match text.strip_prefix('-') {
        Some(magnitude) => (true, magnitude),
        None => (false, text),
    };
    let (mantissa, exponent) = match magnitude.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (magnitude, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let digits = digits.trim_start_matches('0');
    let sign = if negative && !digits.is_empty() {
        "-"
    } else {
        ""
    };
    // How many digits follow the point; a negative count is trailing zeros.
    let scale = i64::try_from(fraction.len()).ok()?.checked_sub(exponent)?;
    let places = usize::try_from(scale).unwrap_or(0);
    let zeros = if digits.is_empty() || scale >= 0 {
        0
    } else {
        scale.unsigned_abs()
    };
    let length = (digits.len() as u64)
        .saturating_add(zeros)
        .max(places as u64);
    let canonical = if length > MAX_CANONICAL_NUMBER_DIGITS {
        let significant = digits.trim_end_matches('0');
        if significant.is_empty() {
            "0".to_owned()
        } else {
            let dropped = i64::try_from(digits.len() - significant.len()).ok()?;
            format!("{sign}{significant}e{}", dropped.checked_sub(scale)?)
        }
    } else {
        let digits = format!("{digits}{}", "0".repeat(usize::try_from(zeros).ok()?));
        let digits = format!("{digits:0>width$}", width = places + 1);
        let (whole, fraction) = digits.split_at(digits.len() - places);
        let point = if fraction.is_empty() { "" } else { "." };
        format!("{sign}{whole}{point}{fraction}")
    };
    (canonical != text).then_some(canonical)
}

pub(super) fn etag_header_value(etag: &str) -> HeaderValue {
    HeaderValue::from_str(etag).expect("policy ETag should be a valid HTTP header value")
}

pub(super) fn with_etag(mut response: Response, etag: &str) -> Response {
    response
        .headers_mut()
        .insert(header::ETAG, etag_header_value(etag));
    response
}

pub(super) fn with_connection_collection_etag(mut response: Response, etag: &str) -> Response {
    response.headers_mut().insert(
        HeaderName::from_static(CONNECTION_COLLECTION_ETAG_HEADER),
        etag_header_value(etag),
    );
    response
}

pub(super) fn with_connection_secret_collection_etag(
    mut response: Response,
    etag: &str,
) -> Response {
    response.headers_mut().remove(header::ETAG);
    response.headers_mut().insert(
        HeaderName::from_static(CONNECTION_SECRET_COLLECTION_ETAG_HEADER),
        etag_header_value(etag),
    );
    response
}

pub(super) fn with_policy_history_append_warning(
    mut response: Response,
    history_append_failed: bool,
) -> Response {
    if history_append_failed {
        response.headers_mut().insert(
            HeaderName::from_static(POLICY_HISTORY_WARNING_HEADER),
            HeaderValue::from_static(POLICY_HISTORY_APPEND_FAILED_WARNING),
        );
    }

    response
}

pub(super) fn if_match_matches(
    headers: &HeaderMap,
    current_etag: &str,
) -> Result<bool, IfMatchError> {
    let mut saw_if_match = false;

    for value in headers.get_all(header::IF_MATCH) {
        saw_if_match = true;
        let value = value.to_str().map_err(|_| IfMatchError::InvalidHeader)?;
        if value
            .split(',')
            .map(str::trim)
            .any(|candidate| candidate == current_etag)
        {
            return Ok(true);
        }
    }

    if saw_if_match {
        Ok(false)
    } else {
        Err(IfMatchError::Missing)
    }
}

pub(super) fn exact_strong_if_match(
    headers: &HeaderMap,
) -> Result<String, ToolPlaygroundIfMatchError> {
    exact_strong_entity_tag(headers, &header::IF_MATCH)
}

/// Exactly one strong entity tag in the header `name`: no list, no `*`, no
/// weak tag. Shared by every precondition that compares one value exactly.
pub(super) fn exact_strong_entity_tag(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Result<String, ToolPlaygroundIfMatchError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Err(ToolPlaygroundIfMatchError::Missing);
    };
    if values.next().is_some() {
        return Err(ToolPlaygroundIfMatchError::Invalid);
    }
    let value = value
        .to_str()
        .map_err(|_| ToolPlaygroundIfMatchError::Invalid)?
        .trim();
    if !is_strong_entity_tag(value) {
        return Err(ToolPlaygroundIfMatchError::Invalid);
    }
    Ok(value.to_owned())
}

/// Whether `value` is one strong entity tag (RFC 9110 `entity-tag` without
/// `W/`), at most 1 KiB: a quoted run of `etagc` octets.
pub(super) fn is_strong_entity_tag(value: &str) -> bool {
    value.len() <= 1_024
        && value.len() >= 2
        && value.starts_with('"')
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|byte| *byte == b'!' || (b'#'..=b'~').contains(byte))
}

pub(super) fn if_match_error_response(error: IfMatchError) -> Response {
    match error {
        IfMatchError::Missing => precondition_required("If-Match header is required"),
        IfMatchError::InvalidHeader => bad_request("If-Match header must be valid ASCII"),
    }
}

pub(super) fn policy_validation_failed(errors: Vec<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(PolicyValidationResponse {
            valid: false,
            errors,
        }),
    )
        .into_response()
}

/// A publication the cross-resource checks refused: the `valid`/`errors`
/// pair every policy write has always refused with, plus every finding and
/// the resource snapshot they read.
pub(super) fn policy_publication_refused(
    review: &rbac::policy_resources::ResourceValidation,
) -> Response {
    let errors = review
        .findings()
        .iter()
        .filter_map(|finding| finding.detail.clone())
        .collect();
    let diagnostics = review
        .findings()
        .iter()
        .map(|finding| &finding.diagnostic)
        .collect();
    (
        StatusCode::BAD_REQUEST,
        Json(PolicyPublicationRefusedResponse {
            valid: false,
            errors,
            diagnostics,
            resource_snapshot: review.snapshot(),
        }),
    )
        .into_response()
}
