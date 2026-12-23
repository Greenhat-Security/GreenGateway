//! CSRF protection for GreenGateway state-changing requests.
//!
//! This middleware implements the double-submit-cookie pattern. It is layered
//! over the whole router rather than over the admin surface alone, so proxied
//! passthrough traffic is in scope too: any `POST`/`PUT`/`PATCH`/`DELETE` on a
//! non-exempt path is rejected unless it carries a bearer credential or a
//! matching cookie/header token pair. Exempt paths are compared for equality
//! and default to the probe routes, so a deployment whose proxied clients
//! authenticate with anything other than a bearer token has to echo the token
//! or turn the layer off with `CSRF_ENABLED=false`.
//! MCP requests without cookies or a verified client certificate also proceed
//! to authentication so OAuth clients can receive their initial challenge.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use http::{
    header::{COOKIE, SET_COOKIE},
    HeaderMap, HeaderValue, Method, StatusCode,
};
use serde::Serialize;

use crate::{
    auth::{protected_resource, VerifiedClientIdentity},
    config::Config,
};

use super::bearer::bearer_token;

#[derive(Clone, Debug)]
pub struct CsrfConfig {
    pub enabled: bool,
    pub cookie_name: String,
    pub cookie_domain: Option<String>,
    pub header_name: String,
    pub exempt_paths: Vec<String>,
    pub mcp_route_paths: Vec<String>,
}

#[derive(Serialize)]
struct CsrfForbiddenBody {
    error: &'static str,
}

/// Internal signal for lifecycle audit middleware; never serialized to clients.
#[derive(Clone, Copy)]
pub(crate) struct CsrfRejection;

impl CsrfConfig {
    pub fn from_config(config: &Config) -> Self {
        Self {
            enabled: config.csrf_enabled,
            cookie_name: config.csrf_cookie_name.clone(),
            cookie_domain: config.csrf_cookie_domain.clone(),
            header_name: config.csrf_header_name.clone(),
            exempt_paths: config.csrf_exempt_paths.clone(),
            mcp_route_paths: protected_resource::mcp_route_paths(config),
        }
    }
}

pub async fn csrf_middleware(
    State(config): State<Arc<CsrfConfig>>,
    request: Request,
    next: Next,
) -> Response {
    if !config.enabled {
        return next.run(request).await;
    }

    let path = request.uri().path();
    let is_mcp_route = config
        .mcp_route_paths
        .iter()
        .any(|route_path| route_path == path);
    if !is_mcp_route
        && config
            .exempt_paths
            .iter()
            .any(|exempt_path| exempt_path == path)
    {
        return next.run(request).await;
    }

    let method = request.method().clone();
    let existing = first_cookie_value(request.headers(), &config.cookie_name);

    if is_state_changing(&method) {
        if bearer_auth_present(&request) {
            return next.run(request).await;
        }

        // An MCP OAuth client starts without credentials and needs auth's 401
        // challenge. Only bypass when neither form of ambient credential is
        // present; even empty or malformed Cookie headers remain protected.
        if is_mcp_route
            && !request.headers().contains_key(COOKIE)
            && request
                .extensions()
                .get::<VerifiedClientIdentity>()
                .is_none()
        {
            return next.run(request).await;
        }

        let cookie_tokens = all_cookie_values(request.headers(), &config.cookie_name);
        let header_token = request
            .headers()
            .get(config.header_name.as_str())
            .and_then(header_value_to_str);

        if !csrf_token_matches(&cookie_tokens, header_token) {
            let reason = csrf_failure_reason(&cookie_tokens, header_token);
            tracing::warn!(
                method = %method,
                path = path,
                reason = reason,
                "CSRF validation failed"
            );
            let mut response = csrf_forbidden();
            response.extensions_mut().insert(CsrfRejection);
            return response;
        }
    }

    let mut response = next.run(request).await;

    if !is_state_changing(&method) && existing.as_deref().is_none_or(str::is_empty) {
        match new_csrf_token() {
            Ok(token) => match set_cookie_header_value(&config, &token) {
                Ok(value) => {
                    response.headers_mut().append(SET_COOKIE, value);
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to build CSRF Set-Cookie header");
                }
            },
            // Without a cookie the caller's next state change is refused.
            Err(err) => tracing::error!(error = %err, "failed to generate a CSRF token"),
        }
    }

    response
}

/// 256 random bits, as every other secret the gateway mints for a browser.
fn new_csrf_token() -> Result<String, getrandom::Error> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random)?;
    Ok(hex::encode(random))
}

/// Mandatory check for issued-session lifecycle endpoints, including when a
/// caller sends an Authorization header. Configured names remain authoritative.
pub(crate) fn admin_session_csrf_matches(config: &CsrfConfig, headers: &HeaderMap) -> bool {
    admin_session_csrf_token(config, headers).is_some()
}

/// The double-submit token of a request that passes
/// [`admin_session_csrf_matches`]: exactly one CSRF cookie and exactly one
/// header carrying the same non-empty value. A cookie completion binds the
/// session it issues to this token.
pub(crate) fn admin_session_csrf_token<'a>(
    config: &CsrfConfig,
    headers: &'a HeaderMap,
) -> Option<&'a str> {
    let cookies = all_cookie_values(headers, &config.cookie_name);
    let mut values = headers.get_all(config.header_name.as_str()).iter();
    let header = values.next().and_then(header_value_to_str);
    let matches = config.enabled
        && cookies.len() == 1
        && values.next().is_none()
        && csrf_token_matches(&cookies, header);
    header.filter(|_| matches)
}

/// The configured CSRF cookie carrying `token` for `max_age` seconds. An
/// issued admin session sets it again so the token the session is bound to
/// lives as long as the session cookie. Name, domain and attributes are the
/// minted cookie's, so a browser replaces that cookie rather than keeping a
/// second one beside it.
pub(crate) fn session_bound_cookie(
    config: &CsrfConfig,
    token: &str,
    max_age: u64,
) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
    HeaderValue::from_str(&format!(
        "{}; Max-Age={max_age}",
        cookie_text(config, token)
    ))
}

fn csrf_token_matches(cookie_tokens: &[String], header_token: Option<&str>) -> bool {
    match header_token {
        Some(header_token) if !header_token.is_empty() => cookie_tokens
            .iter()
            .any(|cookie_token| !cookie_token.is_empty() && cookie_token == header_token),
        _ => false,
    }
}

fn csrf_failure_reason(cookie_tokens: &[String], header_token: Option<&str>) -> &'static str {
    if cookie_tokens.iter().all(|token| token.is_empty()) {
        "missing_csrf_cookie"
    } else if header_token.is_none_or(str::is_empty) {
        "missing_csrf_header"
    } else {
        "csrf_token_mismatch"
    }
}

fn csrf_forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(CsrfForbiddenBody {
            error: "csrf token missing or invalid",
        }),
    )
        .into_response()
}

fn is_state_changing(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn bearer_auth_present(request: &Request) -> bool {
    bearer_token(request.headers()).is_some()
}

fn first_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    all_cookie_values(headers, cookie_name).into_iter().next()
}

fn all_cookie_values(headers: &HeaderMap, cookie_name: &str) -> Vec<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(header_value_to_str)
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(name, _)| name.trim() == cookie_name)
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

fn header_value_to_str(value: &HeaderValue) -> Option<&str> {
    value.to_str().ok()
}

fn set_cookie_header_value(
    config: &CsrfConfig,
    token: &str,
) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
    HeaderValue::from_str(&cookie_text(config, token))
}

fn cookie_text(config: &CsrfConfig, token: &str) -> String {
    let mut cookie = format!("{}={token}; Path=/; SameSite=Lax", config.cookie_name);

    if let Some(domain) = &config.cookie_domain {
        cookie.push_str("; Domain=");
        cookie.push_str(domain);
    }

    cookie.push_str("; Secure");
    cookie
}

#[cfg(test)]
#[path = "csrf_tests.rs"]
mod tests;
