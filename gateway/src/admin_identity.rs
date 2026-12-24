//! admin identity boundary extracted from the application composition root.
use super::*;

/// The global CSRF layer can reject before the lifecycle handler records its
/// outcome. Observe only that explicit rejection signal to avoid duplicate
/// handler events or treating unrelated 403 responses as CSRF failures.
pub(super) async fn admin_session_csrf_audit_middleware(
    State(state): State<Arc<(config::Config, audit::AuditLog)>>,
    request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let (config, audit) = &*state;
    let path = request.uri().path();
    let phase = if request.method() != Method::POST
        || request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .map(|matched| matched.as_str())
            != Some(path)
    {
        None
    } else if path == format!("/v1{}/auth/callback", config.admin_prefix) {
        Some("completion")
    } else if path == format!("/v1{}/auth/logout", config.admin_prefix) {
        Some("logout")
    } else if path == format!("/v1{}/auth/session", config.admin_prefix) {
        Some("token_session")
    } else {
        None
    };
    let event = phase.map(|phase| {
        audit::AuditEvent::new(
            "admin_login.transaction",
            client_ip::request_id(request.headers(), request.extensions()),
            client_ip::canonical_client_ip(
                request.headers(),
                request.extensions(),
                &client_ip::ClientIpPolicy::from_config(config),
            ),
            None,
            json!({"phase": phase, "outcome": "denied", "reason": "csrf_rejected"}),
        )
    });
    let response = next.run(request).await;
    if response
        .extensions()
        .get::<middleware::csrf::CsrfRejection>()
        .is_some()
    {
        if let Some(event) = event {
            audit.emit(event);
        }
    }
    response
}

/// Public login capability metadata on the management origin. It exposes no
/// active identity, credentials, cookie values or identity-provider addresses.
pub(super) async fn admin_auth_config_endpoint(State(state): State<AdminAuthState>) -> Response {
    record_request("/v1/admin/auth/config");
    Json(json!({"bearer_completion": state.login.is_some(), "admin_session": state.session_capabilities()}))
        .into_response()
}

pub(super) async fn admin_auth_login_endpoint(
    State(state): State<AdminAuthState>,
    request: AxumRequest,
) -> Response {
    record_request(ADMIN_AUTH_LOGIN_ROUTE);
    let Some(login) = &state.login else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (parts, _) = request.into_parts();
    let source_ip =
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy);

    match login
        .begin_login(&client_ip::client_limit_key(&source_ip))
        .await
    {
        Ok(start) => {
            if let Some(sessions) = &state.sessions {
                if sessions
                    .begin_login(
                        &start.browser_binding,
                        Duration::from_secs(state.cookie_max_age),
                        &parts.headers,
                    )
                    .await
                    .is_err()
                {
                    state.record(
                        &parts,
                        "start",
                        "unavailable",
                        "session_authority_unavailable",
                    );
                    return service_unavailable("admin session authority is unavailable");
                }
            }
            state.record(&parts, "start", "accepted", "transaction_created");
            let mut response = found_redirect(start.authorization_url);
            state.set_browser_cookie(&mut response, &start.browser_binding, state.cookie_max_age);
            response
        }
        Err(err) if err.is_store_unavailable() => {
            state.record(&parts, "start", "unavailable", "store_unavailable");
            tracing::error!(error = %err, "admin OIDC login state store is unavailable");
            service_unavailable("login state store is unavailable")
        }
        Err(err) => {
            state.record(&parts, "start", "denied", "login_start_failed");
            tracing::warn!(error = %err, "failed to start admin OIDC login");
            found_redirect(admin_auth_error_url(
                &state.admin_prefix,
                "login_start_failed",
            ))
        }
    }
}

pub(super) async fn admin_auth_callback_endpoint(
    State(state): State<AdminAuthState>,
    Query(params): Query<AdminAuthCallbackParams>,
    parts: http::request::Parts,
) -> Response {
    record_request(ADMIN_AUTH_CALLBACK_ROUTE);

    if params.error.is_some() {
        state.record(&parts, "callback", "denied", "provider_error");
        return found_redirect(admin_auth_error_url(&state.admin_prefix, "provider_error"));
    }

    let Some(code) = params
        .code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    else {
        state.record(&parts, "callback", "denied", "missing_code");
        return found_redirect(admin_auth_error_url(&state.admin_prefix, "missing_code"));
    };
    let Some(oauth_state) = params
        .state
        .as_deref()
        .map(str::trim)
        .filter(|state| !state.is_empty())
    else {
        state.record(&parts, "callback", "denied", "invalid_state");
        return found_redirect(admin_auth_error_url(&state.admin_prefix, "invalid_state"));
    };

    let binding = state.browser_binding(&parts.headers).unwrap_or_default();
    if !auth::OidcLoginState::browser_binding_matches(oauth_state, &binding) {
        state.record(&parts, "callback", "denied", "browser_binding_mismatch");
        tracing::warn!(
            reason = "browser_binding_mismatch",
            "admin OIDC callback rejected"
        );
        return found_redirect(admin_auth_error_url(&state.admin_prefix, "invalid_state"));
    }

    // The fragment contains only a PKCE-protected authorization code and
    // state. The browser must POST them with its HttpOnly binding cookie;
    // only that exchange consumes the pending login and returns a token.
    state.record(&parts, "callback", "accepted", "browser_bound");
    found_redirect(admin_auth_complete_url(
        &state.admin_prefix,
        code,
        oauth_state,
    ))
}

pub(super) async fn admin_auth_completion_endpoint(
    State(state): State<AdminAuthState>,
    parts: http::request::Parts,
    Json(params): Json<AdminAuthCompletionParams>,
) -> Response {
    record_request(ADMIN_AUTH_CALLBACK_ROUTE);
    let Some(login) = &state.login else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // The double-submit token a cookie completion binds its session to, and
    // the CSRF cookie it sets again so the token lives as long as the
    // session. Both are settled before anything is consumed or issued.
    let mut session_csrf = None;
    if params.mode == AdminAuthCompletionMode::Cookie {
        let Some(sessions) = &state.sessions else {
            state.record(&parts, "session", "denied", "cookie_completion_unavailable");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "cookie_session_unavailable"})),
            )
                .into_response();
        };
        session_csrf = session_csrf_binding(&state, sessions, &parts.headers);
        if !sessions.origin_matches(&parts.headers) || session_csrf.is_none() {
            state.record(&parts, "session", "denied", "invalid_origin_or_csrf");
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "invalid_origin_or_csrf"})),
            )
                .into_response();
        }
    }
    let origin = login.redirect_origin();
    if origin.is_empty()
        || parts
            .headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(origin.as_str())
    {
        state.record(&parts, "completion", "denied", "origin_mismatch");
        tracing::warn!(reason = "origin_mismatch", "admin OIDC completion rejected");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid_origin"})),
        )
            .into_response();
    }
    let binding = state.browser_binding(&parts.headers).unwrap_or_default();
    if params.code.trim().is_empty()
        || params.code.len() > 8192
        || !auth::OidcLoginState::browser_binding_matches(&params.state, &binding)
    {
        state.record(&parts, "completion", "denied", "browser_binding_mismatch");
        tracing::warn!(
            reason = "browser_binding_mismatch",
            "admin OIDC completion rejected"
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_state"})),
        )
            .into_response();
    }

    let mut response = match login
        .exchange_code(&params.code, &params.state, &binding)
        .await
    {
        Ok(exchange) => {
            if let (Some(sessions), Some((csrf, csrf_cookie))) = (&state.sessions, session_csrf) {
                match sessions
                    .issue(exchange.access_token, &parts.headers, &binding, &csrf)
                    .await
                {
                    Ok(issued) => {
                        state.record(&parts, "session", "accepted", "session_issued");
                        session_issued_response(issued, csrf_cookie)
                    }
                    Err(auth::AuthError::InvalidSession(detail)) => {
                        state.record_with_detail(
                            &parts,
                            "session",
                            "denied",
                            "access_token_rejected",
                            Some(&detail),
                        );
                        unauthorized()
                    }
                    Err(auth::AuthError::Upstream(_)) => {
                        state.record(
                            &parts,
                            "session",
                            "unavailable",
                            "session_authority_unavailable",
                        );
                        service_unavailable("admin session authority is unavailable")
                    }
                }
            } else if params.mode == AdminAuthCompletionMode::Cookie {
                service_unavailable("admin session authority is unavailable")
            } else {
                state.record(&parts, "completion", "accepted", "token_exchanged");
                tracing::info!(outcome = "success", "admin OIDC completion exchanged");
                Json(json!({"access_token": exchange.access_token})).into_response()
            }
        }
        // A store that cannot be consulted is a dependency failure: 503,
        // never "unknown state" -- "cannot check" is not "checked and
        // denied", and no code is exchanged at the IdP.
        Err(err) if err.is_store_unavailable() => {
            state.record(&parts, "completion", "unavailable", "store_unavailable");
            tracing::error!(error = %err, "admin OIDC login state store is unavailable");
            return service_unavailable("login state store is unavailable");
        }
        Err(err) if err.is_invalid_state() => {
            state.record(&parts, "completion", "denied", "invalid_state");
            tracing::warn!("admin OIDC callback rejected unknown or expired state");
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_state"})),
            )
                .into_response()
        }
        Err(err) => {
            state.record(&parts, "completion", "denied", "token_exchange_failed");
            tracing::warn!(error = %err, "admin OIDC token exchange failed");
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "token_exchange_failed"})),
            )
                .into_response()
        }
    };
    state.set_browser_cookie(&mut response, "", 0);
    response
}

/// The double-submit token a new session binds to, and the CSRF cookie set
/// again so the token lives as long as the session. `None` when the request
/// does not present exactly one matching pair.
fn session_csrf_binding(
    state: &AdminAuthState,
    sessions: &auth::admin_session::AdminSessions,
    headers: &HeaderMap,
) -> Option<(String, HeaderValue)> {
    let token = middleware::csrf::admin_session_csrf_token(&state.csrf, headers)
        .filter(|token| middleware::auth::safe_cookie_value(token))?;
    let cookie =
        middleware::csrf::session_bound_cookie(&state.csrf, token, sessions.ttl_seconds()).ok()?;
    Some((token.to_owned(), cookie))
}

fn session_issued_response(
    issued: auth::admin_session::IssuedSession,
    csrf_cookie: HeaderValue,
) -> Response {
    let mut response =
        Json(json!({"authenticated": true, "expires_in": issued.expires_in})).into_response();
    let headers = response.headers_mut();
    headers.append(header::SET_COOKIE, issued.cookie);
    headers.append(header::SET_COOKIE, csrf_cookie);
    response
}

/// Exchange a pasted bearer token for a session, so a reload keeps the
/// operator signed in while the token itself stays out of browser storage.
/// The route is authentication-exempt because the session's own authority
/// judges the token here, and every later request judges it again; it
/// enforces the same exact Origin and CSRF pair as a cookie completion.
pub(super) async fn admin_auth_token_session_endpoint(
    State(state): State<AdminAuthState>,
    parts: http::request::Parts,
) -> Response {
    const PHASE: &str = "token_session";
    record_request("/v1/admin/auth/session");
    let Some(sessions) = &state.sessions else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((csrf, csrf_cookie)) = session_csrf_binding(&state, sessions, &parts.headers)
        .filter(|_| sessions.origin_matches(&parts.headers))
    else {
        state.record(&parts, PHASE, "denied", "invalid_origin_or_csrf");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid_origin_or_csrf"})),
        )
            .into_response();
    };
    let Some(token) = middleware::bearer::bearer_token(&parts.headers) else {
        state.record(&parts, PHASE, "denied", "missing_token");
        return unauthorized();
    };
    match sessions
        .issue_for_presented_token(token.to_owned(), &parts.headers, &csrf)
        .await
    {
        Ok(issued) => {
            state.record(&parts, PHASE, "accepted", "session_issued");
            session_issued_response(issued, csrf_cookie)
        }
        Err(auth::AuthError::InvalidSession(detail)) => {
            state.record_with_detail(
                &parts,
                PHASE,
                "denied",
                "access_token_rejected",
                Some(&detail),
            );
            unauthorized()
        }
        Err(auth::AuthError::Upstream(_)) => {
            state.record(
                &parts,
                PHASE,
                "unavailable",
                "session_authority_unavailable",
            );
            service_unavailable("admin session authority is unavailable")
        }
    }
}

/// Idempotent local session termination. This route is authentication-exempt
/// so an expired/revoked session can be cleared, but it independently enforces
/// exact Origin and the configured CSRF pair before mutating the store.
pub(super) async fn admin_auth_logout_endpoint(
    State(state): State<AdminAuthState>,
    parts: http::request::Parts,
) -> Response {
    record_request("/v1/admin/auth/logout");
    let Some(sessions) = &state.sessions else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !sessions.origin_matches(&parts.headers)
        || !middleware::csrf::admin_session_csrf_matches(&state.csrf, &parts.headers)
    {
        state.record(&parts, "logout", "denied", "invalid_origin_or_csrf");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid_origin_or_csrf"})),
        )
            .into_response();
    }
    let binding = state.browser_binding(&parts.headers);
    let response = sessions
        .revoke(&parts.headers, binding.as_deref())
        .await
        .and_then(|()| sessions.expired_cookie());
    match response {
        Ok(cookie) => {
            state.record(&parts, "logout", "accepted", "session_revoked");
            let mut response = StatusCode::NO_CONTENT.into_response();
            response.headers_mut().append(header::SET_COOKIE, cookie);
            // Also terminate a pending login; a later completion cannot restore
            // this browser's identity after logout cleared its binding.
            state.set_browser_cookie(&mut response, "", 0);
            response
        }
        Err(_) => {
            state.record(
                &parts,
                "logout",
                "unavailable",
                "session_authority_unavailable",
            );
            service_unavailable("admin session authority is unavailable")
        }
    }
}

pub(super) fn found_redirect(location: String) -> Response {
    match HeaderValue::from_str(&location) {
        Ok(location) => (StatusCode::FOUND, [(header::LOCATION, location)]).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to build redirect Location header");
            internal_server_error("redirect location was invalid")
        }
    }
}

pub(super) fn admin_auth_complete_url(admin_prefix: &str, code: &str, state: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("code", code)
        .append_pair("state", state);
    format!(
        "{}/#/auth/complete?{}",
        admin_prefix.trim_end_matches('/'),
        serializer.finish()
    )
}

pub(super) fn admin_auth_error_url(admin_prefix: &str, error: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("error", error);
    format!(
        "{}/#/auth/error?{}",
        admin_prefix.trim_end_matches('/'),
        serializer.finish()
    )
}

pub(super) async fn admin_capabilities_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(ADMIN_CAPABILITIES_ROUTE);
    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    let Some(rbac) = state.rbac_state.as_ref() else {
        return service_unavailable("policy state unavailable");
    };
    let permissions: Vec<&str> = ADMIN_PERMISSIONS
        .into_iter()
        .filter(|permission| rbac.principal_has_permission(&principal, permission))
        .collect();
    let can_simulate = permissions.contains(&ADMIN_POLICY_READ_PERMISSION)
        && permissions.contains(&ADMIN_POLICY_SIMULATE_PERMISSION);
    let mut capabilities = json!({ "permissions": permissions });
    if can_simulate {
        capabilities["policy_simulation"] =
            policy_simulation_capabilities(state.config.max_body_size);
    }
    let mut response = Json(capabilities).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) async fn admin_decision_audit_middleware(
    State((audit, ip_policy)): State<(audit::AuditLog, client_ip::ClientIpPolicy)>,
    request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let principal = request.extensions().get::<auth::Principal>().cloned();
    let request_id = client_ip::request_id(request.headers(), request.extensions());
    let source_ip =
        client_ip::canonical_client_ip(request.headers(), request.extensions(), &ip_policy);
    let method = request.method().clone();
    // MatchedPath is a bounded route template, never a raw URL/query.
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "admin".to_owned());
    let response = next.run(request).await;
    if let Some(decision) = response
        .extensions()
        .get::<middleware::decision::PolicyDecision>()
    {
        if decision.outcome == middleware::decision::PolicyDecisionOutcome::Denied
            && decision.permission.is_some()
        {
            audit.emit(audit::AuditEvent::new(
                "authz.denied",
                request_id,
                source_ip,
                principal.as_ref().map(auth::actor_from_principal),
                json!({
                    "path": path, "method": method.as_str(),
                    "reason": decision.reason, "permission": decision.permission,
                    "authorization_layer": "admin_endpoint",
                }),
            ));
        }
    }
    response
}

pub(super) fn admin_permission_denied_response(permission: String) -> Response {
    let mut response = forbidden();
    if let Some(decision) = response
        .extensions_mut()
        .get_mut::<middleware::decision::PolicyDecision>()
    {
        decision.permission = Some(permission);
        decision.reason = "missing_permission";
    }
    response
}

pub(super) async fn status_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(STATUS_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };

    if let Err(error) = authorized_status_state(&state, &principal, ADMIN_STATUS_READ_PERMISSION) {
        return status_admin_authz_error_response(error);
    }

    Json(StatusResponse::from_state(&state).await).into_response()
}

/// `GET /v1{ADMIN_PREFIX}/cluster` (issue #241, PR 14).
pub(super) async fn cluster_endpoint(
    State(state): State<ClusterAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(CLUSTER_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    if let Err(error) = authorized_cluster_state(&state, &principal) {
        return cluster_admin_authz_error_response(error);
    }

    let (local, readout) = state.read_facts().await;
    Json(cluster_status::cluster_status(&local, &readout)).into_response()
}

/// `GET /v1{ADMIN_PREFIX}/cluster/replicas` (issue #241, PR 14).
pub(super) async fn cluster_replicas_endpoint(
    State(state): State<ClusterAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(CLUSTER_REPLICAS_ADMIN_ROUTE);

    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    if let Err(error) = authorized_cluster_state(&state, &principal) {
        return cluster_admin_authz_error_response(error);
    }

    let (local, readout) = state.read_facts().await;
    Json(cluster_status::cluster_replicas(&local, &readout)).into_response()
}

/// The migration-manifest range this binary serves on. A build without
/// the PostgreSQL client carries no manifest, and reports the empty range
/// it can honestly claim.
pub(super) fn schema_version_range_for_status() -> (i32, i32) {
    #[cfg(feature = "postgres")]
    {
        storage::migrations::schema_version_range()
    }
    #[cfg(not(feature = "postgres"))]
    {
        (0, 0)
    }
}

/// The policy/tools document major range this binary enforces, which is
/// the same constant the membership registration advertises.
pub(super) fn document_version_range_for_status() -> (i32, i32) {
    #[cfg(feature = "postgres")]
    {
        cluster_membership::DOCUMENT_VERSION_RANGE
    }
    #[cfg(not(feature = "postgres"))]
    {
        (0, 0)
    }
}

/// This process's hostname, for `local.hostname` when
/// `CLUSTER_STATUS_EXPOSE_HOSTNAMES=true`.
///
/// Read from the environment rather than through a syscall crate because
/// the deployments this field exists for already publish it there: a
/// Kubernetes pod and a Docker container both get `HOSTNAME` set to the
/// name the operator is trying to match a roster UUID against, which is
/// more useful than whatever `gethostname(2)` would return inside the
/// container anyway. `COMPUTERNAME` is the Windows spelling. Neither set
/// means no hostname is reported, which is the same answer as the flag
/// being off -- this never guesses.
///
/// Called once at startup; the value is then stored on the state, so a
/// status request performs no environment read of its own.
pub(super) fn local_hostname() -> Option<String> {
    ["HOSTNAME", "COMPUTERNAME"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok())
        .filter(|value| !value.trim().is_empty())
}

/// The cluster status API's one authorization check, applied identically
/// on both routes: the same shape `admin:audit:read` is enforced with.
pub(super) fn authorized_cluster_state<'a>(
    state: &'a ClusterAdminState,
    principal: &auth::Principal,
) -> Result<&'a middleware::rbac::RbacState, AdminReadAuthzError> {
    authorized_admin_rbac_state(
        state.rbac_state.as_ref(),
        principal,
        ADMIN_CLUSTER_READ_PERMISSION,
    )
}
