//! Who is signed in to the admin console, and ending one person's sessions
//! (OWASP ASVS 5.0.0, 7.4.5).
//!
//! Both routes act on the sessions the gateway issues (`ADMIN_SESSION_MODE`).
//! They do not touch a bearer or service token, nor the person's session at
//! the sign-in provider: someone who may still sign in there can start a new
//! session here.
use super::*;

const SESSIONS_UNAVAILABLE: &str = "admin session authority is unavailable";
/// The most people one answer lists, the last active first.
const MAX_SIGNED_IN_PEOPLE: usize = 500;
/// The most session IDs one audit event names. Its count is always exact.
const MAX_AUDITED_SESSION_IDS: usize = 100;

#[derive(Serialize)]
struct SignedInPeopleResponse {
    people: Vec<SignedInPersonResponse>,
    /// More people are signed in than `people` lists.
    truncated: bool,
}

#[derive(Serialize)]
struct SignedInPersonResponse {
    subject: String,
    issuer: Option<String>,
    sessions: u64,
    signed_in_at: String,
    last_active_at: String,
    expires_at: String,
    /// The caller's own sessions are among these.
    current: bool,
}

/// Whose sessions to end, exactly as the list names them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndSessionsRequest {
    subject: String,
    /// `null` for sessions that carry no issuer. It must be present, so that
    /// leaving it out is refused rather than read as "no issuer".
    #[serde(deserialize_with = "Option::deserialize")]
    issuer: Option<String>,
}

/// `admin:principals:read`.
pub(super) async fn principal_sessions_endpoint(
    State(state): State<PrincipalAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(PRINCIPAL_SESSIONS_ADMIN_ROUTE);
    let Some(Extension(principal)) = principal else {
        return unauthorized();
    };
    if let Err(error) =
        authorized_principal_state(&state, &principal, ADMIN_PRINCIPALS_READ_PERMISSION)
    {
        return principal_admin_authz_error_response(error);
    }
    let Some(sessions) = state.sessions.as_ref() else {
        return sessions_not_configured();
    };
    let mut people = match sessions.people(MAX_SIGNED_IN_PEOPLE + 1).await {
        Ok(people) => people,
        Err(_) => return service_unavailable(SESSIONS_UNAVAILABLE),
    };
    let truncated = people.len() > MAX_SIGNED_IN_PEOPLE;
    people.truncate(MAX_SIGNED_IN_PEOPLE);
    let people = people
        .into_iter()
        .map(|person| SignedInPersonResponse {
            current: principal.auth_method == auth::AuthMethod::Cookie
                && person.user_id == principal.user_id
                && person.issuer == principal.issuer,
            subject: person.user_id,
            issuer: person.issuer,
            sessions: person.sessions,
            signed_in_at: person.signed_in_at,
            last_active_at: person.last_active_at,
            expires_at: person.expires_at,
        })
        .collect();
    Json(SignedInPeopleResponse { people, truncated }).into_response()
}

/// `admin:principals:write`. Runs on a task of its own, so that a client that
/// disconnects cannot end sessions without the audit record that names it.
pub(super) async fn principal_sessions_end_endpoint(
    State(state): State<PrincipalAdminState>,
    request: AxumRequest,
) -> Response {
    let pins = request.extensions().clone();
    change_to_completion(
        pins,
        Box::pin(end_sessions(state, request)),
        SESSIONS_UNAVAILABLE,
    )
    .await
}

async fn end_sessions(state: PrincipalAdminState, request: AxumRequest) -> Response {
    record_request(PRINCIPAL_SESSIONS_END_ADMIN_ROUTE);
    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    if let Err(error) =
        authorized_principal_state(&state, &principal, ADMIN_PRINCIPALS_WRITE_PERMISSION)
    {
        return principal_admin_authz_error_response(error);
    }
    let Some(sessions) = state.sessions.as_ref() else {
        return sessions_not_configured();
    };
    let body = match read_request_body(body, state.max_body_size).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let Ok(request) = serde_json::from_slice::<EndSessionsRequest>(&body) else {
        return bad_request("invalid end sessions request body");
    };
    // PostgreSQL text holds no NUL, so no session can belong to such a name.
    let unusable = |value: &str, max: usize| value.len() > max || value.contains('\0');
    if request.subject.is_empty()
        || unusable(
            &request.subject,
            auth::principal::MAX_PRINCIPAL_SUBJECT_BYTES,
        )
    {
        return bad_request("invalid end sessions request body: subject");
    }
    if request
        .issuer
        .as_deref()
        .is_some_and(|issuer| unusable(issuer, auth::principal::MAX_PRINCIPAL_ISSUER_BYTES))
    {
        return bad_request("invalid end sessions request body: issuer");
    }

    let ended = match sessions
        .end_person(&request.subject, request.issuer.as_deref())
        .await
    {
        Ok(ended) => ended,
        Err(_) => return service_unavailable(SESSIONS_UNAVAILABLE),
    };
    let receipt = state.audit.record(audit::AuditEvent::new(
        audit::event::ADMIN_SESSION_ENDED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy),
        Some(auth::actor_from_principal(&principal)),
        json!({
            "subject": &request.subject,
            "issuer": &request.issuer,
            "ended": ended.len(),
            "session_ids": &ended[..ended.len().min(MAX_AUDITED_SESSION_IDS)],
        }),
    ));
    if let Err(error) = state.audit.confirm(receipt).await {
        tracing::error!(error = %error, "ended admin sessions were not recorded");
        return service_unavailable(
            "the sessions were ended, but the audit record could not be stored",
        );
    }
    Json(json!({"ended": ended.len()})).into_response()
}

fn sessions_not_configured() -> Response {
    not_found("admin sessions require ADMIN_SESSION_MODE to be configured")
}
