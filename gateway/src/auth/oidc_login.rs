//! OIDC authorization-code + PKCE login support for the admin UI.
//!
//! This module initiates an OAuth client flow only for the admin UI. The
//! resulting access token is still judged by the existing bearer-token
//! validator. The admin completion handler can retain it in an explicitly
//! configured server session; this transaction cookie is never authentication.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::Engine as _;
use http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    HeaderMap, HeaderValue, Method, StatusCode,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use url::Url;

use crate::{egress::EgressClient, metrics::LOCK_POISON_RECOVERIES_TOTAL};

use super::{AuthError, JwtAuthConfig, JwtValidator};

const PKCE_VERIFIER_RANDOM_BYTES: usize = 32;
const OIDC_SCOPE: &str = "openid email profile";

/// Abuse-resistance limits for the OIDC pending-login store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingLoginLimits {
    pub ttl: Duration,
    pub max_entries: usize,
    pub max_per_ip: usize,
}

impl Default for PendingLoginLimits {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(300),
            max_entries: 1_024,
            max_per_ip: 16,
        }
    }
}

/// How the client proves itself at the token endpoint (RFC 6749 section
/// 2.3.1): with its ID and secret in the form body, or in HTTP Basic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientAuthentication {
    Post,
    Basic,
}

#[derive(Clone, Eq, PartialEq)]
pub struct OidcLoginConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    /// RFC 8707 resource indicator for the authorization and token requests.
    pub resource: Option<String>,
    pub client_authentication: ClientAuthentication,
    pub issuer: String,
    pub jwks_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub http_timeout: Duration,
    /// See `JwtAuthConfig::jwks_max_key_age`.
    pub jwks_max_key_age: Duration,
}

impl fmt::Debug for OidcLoginConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcLoginConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("resource", &self.resource)
            .field("client_authentication", &self.client_authentication)
            .field("issuer", &self.issuer)
            .field("jwks_url", &self.jwks_url)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("http_timeout", &self.http_timeout)
            .finish()
    }
}

#[derive(Clone)]
pub struct OidcLoginState {
    cfg: Arc<OidcLoginConfig>,
    egress_client: Arc<EgressClient>,
    id_token_validator: Arc<JwtValidator>,
    pending: Arc<dyn PendingLoginBackend>,
}

pub struct LoginStart {
    pub authorization_url: String,
    /// A browser-only secret. Never place this in a URL or log it.
    pub browser_binding: String,
}

pub struct TokenExchange {
    pub access_token: String,
}

impl fmt::Debug for TokenExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenExchange")
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// The pending-login store could not be consulted (issue #241, PR 9).
/// Carries only the classified repository failure -- no state, no values.
#[derive(Debug)]
pub struct PendingLoginStoreError(pub crate::storage::RepositoryError);

impl fmt::Display for PendingLoginStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "pending-login store failed: {}", self.0)
    }
}

impl Error for PendingLoginStoreError {}

/// Where pending logins live. Standalone mode uses the process-local map;
/// cluster mode uses the PostgreSQL store, so the callback can land on
/// any replica.
#[async_trait::async_trait]
pub trait PendingLoginBackend: Send + Sync {
    /// Store a pending login. `Ok(false)` means a capacity limit refused
    /// it; still-valid entries are never evicted to make room.
    async fn insert(
        &self,
        state: &str,
        pending: PendingLogin,
    ) -> Result<bool, PendingLoginStoreError>;

    /// Consume a pending login exactly once. `Ok(None)` is unknown,
    /// expired, or already consumed -- indistinguishable by design.
    async fn take(&self, state: &str) -> Result<Option<PendingLogin>, PendingLoginStoreError>;
}

#[derive(Debug)]
pub enum OidcLoginError {
    Random(getrandom::Error),
    InvalidAuthorizationEndpoint(String),
    InvalidState,
    PendingStoreFull,
    /// The pending-login store could not be consulted: a dependency
    /// failure, answered `503`, never laundered into `InvalidState`.
    StoreUnavailable(PendingLoginStoreError),
    TokenExchangeTimedOut,
    TokenExchangeFailed,
    InvalidTokenResponse,
    MissingAccessToken,
    MissingIdToken,
    InvalidIdToken,
}

impl fmt::Display for OidcLoginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(err) => write!(formatter, "OIDC login random generation failed: {err}"),
            Self::InvalidAuthorizationEndpoint(err) => {
                write!(formatter, "OIDC authorization endpoint is invalid: {err}")
            }
            Self::InvalidState => write!(formatter, "OIDC login state is unknown or expired"),
            Self::PendingStoreFull => {
                write!(formatter, "OIDC login pending-state store is at capacity")
            }
            Self::StoreUnavailable(error) => write!(formatter, "OIDC login {error}"),
            Self::TokenExchangeTimedOut => write!(formatter, "OIDC token exchange timed out"),
            Self::TokenExchangeFailed => write!(formatter, "OIDC token exchange failed"),
            Self::InvalidTokenResponse => write!(formatter, "OIDC token response is invalid"),
            Self::MissingAccessToken => {
                write!(formatter, "OIDC token response missing access_token")
            }
            Self::MissingIdToken => write!(formatter, "OIDC token response missing id_token"),
            Self::InvalidIdToken => write!(formatter, "OIDC id_token validation failed"),
        }
    }
}

impl Error for OidcLoginError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Random(err) => Some(err),
            Self::StoreUnavailable(err) => Some(err),
            _ => None,
        }
    }
}

impl OidcLoginError {
    pub fn is_invalid_state(&self) -> bool {
        matches!(self, Self::InvalidState)
    }

    pub fn is_store_unavailable(&self) -> bool {
        matches!(self, Self::StoreUnavailable(_))
    }
}

impl OidcLoginState {
    pub fn new(
        cfg: OidcLoginConfig,
        egress_client: Arc<EgressClient>,
        limits: PendingLoginLimits,
    ) -> Result<Self, AuthError> {
        Self::new_with_backend(cfg, egress_client, Arc::new(PendingLoginStore::new(limits)))
    }

    /// Build over an explicit pending-login backend (cluster mode's
    /// PostgreSQL store).
    pub fn new_with_backend(
        cfg: OidcLoginConfig,
        egress_client: Arc<EgressClient>,
        pending: Arc<dyn PendingLoginBackend>,
    ) -> Result<Self, AuthError> {
        let id_token_validator = JwtValidator::new(
            JwtAuthConfig {
                jwks_url: cfg.jwks_url.clone(),
                issuer: Some(cfg.issuer.clone()),
                audience: Some(cfg.client_id.clone()),
                http_timeout: cfg.http_timeout,
                jwks_max_key_age: cfg.jwks_max_key_age,
                require_jti: false,
                roles_claim: "roles".to_owned(),
                roles_claim_delimiter: None,
                org_claim: None,
                verified_claims: Vec::new(),
            },
            Arc::clone(&egress_client),
        )?;

        Ok(Self {
            cfg: Arc::new(cfg),
            egress_client,
            id_token_validator: Arc::new(id_token_validator),
            pending,
        })
    }

    /// Register the ID-token validator's scheduled JWKS refresh with the
    /// lifecycle, exactly as the bearer validators are: a key removed from
    /// the issuer's JWKS then stops being accepted at the half-age
    /// refresh, not only when the cache reaches its maximum age.
    pub fn spawn_background_refresh(&self, lifecycle: &crate::lifecycle::GatewayLifecycle) {
        self.id_token_validator.spawn_background_refresh(lifecycle);
    }

    pub async fn begin_login(&self, client_ip: &str) -> Result<LoginStart, OidcLoginError> {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(OidcLoginError::Random)?;
        let browser_binding = base64url_no_padding(&random);
        let state = browser_bound_state(&browser_binding);
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(OidcLoginError::Random)?;
        let nonce = base64url_no_padding(&random);
        let pkce = PkcePair::generate()?;
        let authorization_url = self.authorization_url(&state, &nonce, &pkce.code_challenge)?;

        let accepted = self
            .pending
            .insert(
                &state,
                PendingLogin {
                    code_verifier: pkce.code_verifier,
                    nonce,
                    created_at: Instant::now(),
                    client_ip: client_ip.to_owned(),
                },
            )
            .await
            .map_err(OidcLoginError::StoreUnavailable)?;
        if !accepted {
            return Err(OidcLoginError::PendingStoreFull);
        }

        Ok(LoginStart {
            authorization_url,
            browser_binding,
        })
    }

    /// The callback and the completion POST must both come from the browser
    /// holding the secret minted at login start. Only its digest travels to
    /// the provider; neither a copied callback nor a copied fragment suffices.
    pub fn browser_binding_matches(state: &str, browser_binding: &str) -> bool {
        browser_binding.len() == 43
            && browser_binding
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            && state == browser_bound_state(browser_binding)
    }

    pub fn redirect_origin(&self) -> String {
        Url::parse(&self.cfg.redirect_uri)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default()
    }

    pub fn uses_secure_cookie(&self) -> bool {
        Url::parse(&self.cfg.redirect_uri).is_ok_and(|url| url.scheme() == "https")
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        state: &str,
        browser_binding: &str,
    ) -> Result<TokenExchange, OidcLoginError> {
        // Reject before touching the one-use store so a different browser
        // cannot consume the initiating browser's pending login.
        if !Self::browser_binding_matches(state, browser_binding) {
            return Err(OidcLoginError::InvalidState);
        }
        let Some(pending) = self
            .pending
            .take(state)
            .await
            .map_err(OidcLoginError::StoreUnavailable)?
        else {
            return Err(OidcLoginError::InvalidState);
        };

        self.exchange_code_with_pending(code, pending).await
    }

    fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, OidcLoginError> {
        let mut url = Url::parse(&self.cfg.authorization_endpoint)
            .map_err(|err| OidcLoginError::InvalidAuthorizationEndpoint(err.to_string()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_uri)
            .append_pair("scope", OIDC_SCOPE)
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(resource) = &self.cfg.resource {
            url.query_pairs_mut().append_pair("resource", resource);
        }

        Ok(url.into())
    }

    async fn exchange_code_with_pending(
        &self,
        code: &str,
        pending: PendingLogin,
    ) -> Result<TokenExchange, OidcLoginError> {
        let PendingLogin {
            code_verifier,
            nonce,
            created_at: _,
            client_ip: _,
        } = pending;

        let body = token_exchange_body(&self.cfg, code, &code_verifier);
        let response = timeout(
            self.cfg.http_timeout,
            self.egress_client.request_with_headers(
                Method::POST,
                &self.cfg.token_endpoint,
                token_exchange_headers(&self.cfg)?,
                Some(body),
            ),
        )
        .await
        .map_err(|_| OidcLoginError::TokenExchangeTimedOut)?
        .map_err(|err| {
            tracing::warn!(
                error_category = err.safe_category(),
                "OIDC token exchange through egress failed"
            );
            OidcLoginError::TokenExchangeFailed
        })?;

        if response.status != StatusCode::OK && !response.status.is_success() {
            tracing::warn!(
                status = response.status.as_u16(),
                "OIDC token endpoint returned non-success status"
            );
            return Err(OidcLoginError::TokenExchangeFailed);
        }

        let token_response = serde_json::from_slice::<TokenResponse>(&response.body)
            .map_err(|_| OidcLoginError::InvalidTokenResponse)?;
        let access_token = token_response
            .access_token
            .map(|token| token.trim().to_owned())
            .filter(|token| !token.is_empty())
            .ok_or(OidcLoginError::MissingAccessToken)?;

        let id_token = token_response
            .id_token
            .ok_or(OidcLoginError::MissingIdToken)?;
        let id_token = id_token.trim();
        if id_token.is_empty() {
            return Err(OidcLoginError::InvalidIdToken);
        }
        self.id_token_validator
            .validate_oidc_id_token_nonce(id_token, &nonce)
            .await
            .map_err(|err| {
                tracing::warn!(error = %err, "OIDC id_token validation failed");
                OidcLoginError::InvalidIdToken
            })?;

        Ok(TokenExchange { access_token })
    }
}

fn browser_bound_state(browser_binding: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"greengateway.admin-login.browser.v1\0");
    digest.update(browser_binding.as_bytes());
    base64url_no_padding(&digest.finalize())
}

#[derive(Debug)]
struct PkcePair {
    code_verifier: String,
    code_challenge: String,
}

impl PkcePair {
    fn generate() -> Result<Self, OidcLoginError> {
        let mut random = [0u8; PKCE_VERIFIER_RANDOM_BYTES];
        getrandom::fill(&mut random).map_err(OidcLoginError::Random)?;
        let code_verifier = base64url_no_padding(&random);
        let code_challenge = base64url_no_padding(&Sha256::digest(code_verifier.as_bytes()));

        Ok(Self {
            code_verifier,
            code_challenge,
        })
    }
}

/// One pending login. In the process-local store every field is held in
/// memory; the PostgreSQL store persists the verifier and nonce sealed and
/// reconstructs `created_at`/`client_ip` as placeholders on consumption
/// (neither is read after consumption -- expiry and the per-client quota
/// are enforced at insert and in the database).
pub struct PendingLogin {
    pub code_verifier: String,
    pub nonce: String,
    pub created_at: Instant,
    pub client_ip: String,
}

/// The process-local backend: standalone mode's store.
pub struct PendingLoginStore {
    limits: PendingLoginLimits,
    inner: Mutex<HashMap<String, PendingLogin>>,
}

impl PendingLoginStore {
    fn new(limits: PendingLoginLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` when the pending login was stored and `false` when a
    /// capacity limit rejected it. Still-valid entries are never evicted.
    fn insert(&self, state: String, pending: PendingLogin) -> bool {
        let mut inner = self.inner_guard();
        remove_expired_pending_logins(&mut inner, self.limits.ttl);

        let client_entries = inner
            .values()
            .filter(|existing| existing.client_ip == pending.client_ip)
            .count();
        if client_entries >= self.limits.max_per_ip {
            return false;
        }
        if inner.len() >= self.limits.max_entries {
            return false;
        }

        inner.insert(state, pending);
        true
    }

    fn take(&self, state: &str) -> Option<PendingLogin> {
        let mut inner = self.inner_guard();
        remove_expired_pending_logins(&mut inner, self.limits.ttl);
        inner.remove(state)
    }

    fn inner_guard(&self) -> MutexGuard<'_, HashMap<String, PendingLogin>> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                ::metrics::counter!(
                    LOCK_POISON_RECOVERIES_TOTAL,
                    "component" => "auth_oidc_login",
                    "lock" => "pending_login"
                )
                .increment(1);
                tracing::error!("OIDC pending-login lock poisoned; recovering");
                poisoned.into_inner()
            }
        }
    }
}

#[async_trait::async_trait]
impl PendingLoginBackend for PendingLoginStore {
    async fn insert(
        &self,
        state: &str,
        pending: PendingLogin,
    ) -> Result<bool, PendingLoginStoreError> {
        Ok(PendingLoginStore::insert(self, state.to_owned(), pending))
    }

    async fn take(&self, state: &str) -> Result<Option<PendingLogin>, PendingLoginStoreError> {
        Ok(PendingLoginStore::take(self, state))
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
}

fn remove_expired_pending_logins(inner: &mut HashMap<String, PendingLogin>, ttl: Duration) {
    let now = Instant::now();
    inner.retain(|_, pending| {
        now.checked_duration_since(pending.created_at)
            .is_some_and(|age| age < ttl)
    });
}

fn token_exchange_body(cfg: &OidcLoginConfig, code: &str, code_verifier: &str) -> Vec<u8> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &cfg.redirect_uri);
    // RFC 6749 section 2.3: a client uses one authentication method per request.
    if cfg.client_authentication == ClientAuthentication::Post {
        serializer
            .append_pair("client_id", &cfg.client_id)
            .append_pair("client_secret", &cfg.client_secret);
    }
    serializer.append_pair("code_verifier", code_verifier);
    if let Some(resource) = &cfg.resource {
        serializer.append_pair("resource", resource);
    }
    serializer.finish().into_bytes()
}

fn token_exchange_headers(cfg: &OidcLoginConfig) -> Result<HeaderMap, OidcLoginError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    if cfg.client_authentication == ClientAuthentication::Basic {
        headers.insert(AUTHORIZATION, basic_client_authorization(cfg)?);
    }
    Ok(headers)
}

/// RFC 6749 section 2.3.1: the ID and the secret are each form-encoded before
/// they are joined, so a colon in either cannot move the boundary.
fn basic_client_authorization(cfg: &OidcLoginConfig) -> Result<HeaderValue, OidcLoginError> {
    let encode = |value: &str| -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    };
    let credentials = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        encode(&cfg.client_id),
        encode(&cfg.client_secret)
    ));
    let mut value = HeaderValue::try_from(format!("Basic {credentials}"))
        .map_err(|_| OidcLoginError::TokenExchangeFailed)?;
    value.set_sensitive(true);
    Ok(value)
}

fn base64url_no_padding(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        output.push(ALPHABET[(b0 >> 2) as usize] as char);
        output.push(ALPHABET[(((b0 & 0b0000_0011) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[(((b1 & 0b0000_1111) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[(b2 & 0b0011_1111) as usize] as char);
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_login_config_debug_redacts_client_secret() {
        let secret = "oidc-client-secret-value";
        let config = OidcLoginConfig {
            client_id: "admin-ui".to_owned(),
            client_secret: secret.to_owned(),
            redirect_uri: "https://gateway.example.test/v1/admin/auth/callback".to_owned(),
            resource: None,
            client_authentication: ClientAuthentication::Post,
            issuer: "https://issuer.example.test".to_owned(),
            jwks_url: "https://issuer.example.test/jwks.json".to_owned(),
            authorization_endpoint: "https://issuer.example.test/oauth2/authorize".to_owned(),
            token_endpoint: "https://issuer.example.test/oauth2/token".to_owned(),
            http_timeout: Duration::from_secs(2),
            jwks_max_key_age: Duration::from_secs(300),
        };

        let output = format!("{config:?}");

        assert!(!output.contains(secret));
        assert!(output.contains("<redacted>"));
        assert!(output.contains("client_secret"));
    }

    /// The admin login's ID-token validator is registered for scheduled
    /// JWKS refresh like the bearer validators, so a retired signing key
    /// stops being accepted at the half-age refresh.
    #[tokio::test]
    async fn the_id_token_validator_registers_its_background_refresh() {
        let config = OidcLoginConfig {
            client_id: "admin-ui".to_owned(),
            client_secret: "oidc-client-secret-value".to_owned(),
            redirect_uri: "https://gateway.example.test/v1/admin/auth/callback".to_owned(),
            resource: None,
            client_authentication: ClientAuthentication::Post,
            issuer: "https://issuer.example.test".to_owned(),
            jwks_url: "https://issuer.example.test/jwks.json".to_owned(),
            authorization_endpoint: "https://issuer.example.test/oauth2/authorize".to_owned(),
            token_endpoint: "https://issuer.example.test/oauth2/token".to_owned(),
            http_timeout: Duration::from_secs(2),
            jwks_max_key_age: Duration::from_secs(300),
        };
        let egress_client = Arc::new(
            crate::egress::EgressClient::new(crate::egress::EgressConfig::from_config(
                &crate::config::Config::test_defaults(),
            ))
            .expect("egress client"),
        );
        let state = OidcLoginState::new(config, egress_client, PendingLoginLimits::default())
            .expect("login state");
        let lifecycle = crate::lifecycle::GatewayLifecycle::new();
        assert_eq!(lifecycle.background_task_count(), 0);
        state.spawn_background_refresh(&lifecycle);
        assert_eq!(
            lifecycle.background_task_count(),
            1,
            "the ID-token validator's JWKS refresh is a registered background task"
        );
    }

    fn login_config(
        client_authentication: ClientAuthentication,
        resource: Option<&str>,
    ) -> OidcLoginConfig {
        OidcLoginConfig {
            client_id: "admin ui".to_owned(),
            client_secret: "s:e+cret".to_owned(),
            redirect_uri: "https://gateway.example.test/callback".to_owned(),
            resource: resource.map(str::to_owned),
            client_authentication,
            issuer: "https://issuer.example.test".to_owned(),
            jwks_url: "https://issuer.example.test/jwks.json".to_owned(),
            authorization_endpoint: "https://issuer.example.test/oauth2/authorize".to_owned(),
            token_endpoint: "https://issuer.example.test/oauth2/token".to_owned(),
            http_timeout: Duration::from_secs(2),
            jwks_max_key_age: Duration::from_secs(300),
        }
    }

    fn body_names(config: &OidcLoginConfig) -> Vec<String> {
        url::form_urlencoded::parse(&token_exchange_body(config, "code", "verifier"))
            .map(|(name, _)| name.into_owned())
            .collect()
    }

    #[test]
    fn basic_client_authentication_keeps_the_client_out_of_the_body() {
        let config = login_config(ClientAuthentication::Basic, None);

        let headers = token_exchange_headers(&config).expect("headers");
        let authorization = &headers[AUTHORIZATION];
        // base64("admin+ui:s%3Ae%2Bcret")
        assert_eq!(authorization, "Basic YWRtaW4rdWk6cyUzQWUlMkJjcmV0");
        assert!(authorization.is_sensitive());
        assert_eq!(
            body_names(&config),
            ["grant_type", "code", "redirect_uri", "code_verifier"]
        );
    }

    #[test]
    fn post_client_authentication_sends_no_authorization_header() {
        let config = login_config(ClientAuthentication::Post, None);

        let headers = token_exchange_headers(&config).expect("headers");
        assert!(!headers.contains_key(AUTHORIZATION));
        assert_eq!(
            body_names(&config),
            [
                "grant_type",
                "code",
                "redirect_uri",
                "client_id",
                "client_secret",
                "code_verifier"
            ]
        );
    }

    #[test]
    fn a_configured_resource_is_in_the_token_request() {
        let resource = "https://gateway.example.test/api";
        let config = login_config(ClientAuthentication::Basic, Some(resource));

        let body = token_exchange_body(&config, "code", "verifier");
        assert!(url::form_urlencoded::parse(&body)
            .any(|(name, value)| name == "resource" && value == resource));
    }

    #[test]
    fn missing_id_token_error_has_clear_display_message() {
        assert_eq!(
            OidcLoginError::MissingIdToken.to_string(),
            "OIDC token response missing id_token"
        );
    }

    #[test]
    fn pending_store_rejects_new_entry_when_full_without_evicting_existing() {
        let store = PendingLoginStore::new(PendingLoginLimits {
            ttl: Duration::from_secs(60),
            max_entries: 2,
            max_per_ip: 10,
        });

        assert!(store.insert("first".to_owned(), pending_login("192.0.2.1")));
        assert!(store.insert("second".to_owned(), pending_login("192.0.2.2")));
        assert!(!store.insert("rejected".to_owned(), pending_login("192.0.2.3")));

        assert!(store.take("first").is_some());
        assert!(store.take("second").is_some());
        assert!(store.take("rejected").is_none());
    }

    #[test]
    fn pending_store_enforces_per_ip_cap() {
        let store = PendingLoginStore::new(PendingLoginLimits {
            ttl: Duration::from_secs(60),
            max_entries: 100,
            max_per_ip: 2,
        });

        assert!(store.insert("same-ip-1".to_owned(), pending_login("192.0.2.1")));
        assert!(store.insert("same-ip-2".to_owned(), pending_login("192.0.2.1")));
        assert!(!store.insert("same-ip-3".to_owned(), pending_login("192.0.2.1")));
        assert!(store.insert("other-ip".to_owned(), pending_login("192.0.2.2")));
    }

    #[test]
    fn pending_store_expiry_frees_capacity() {
        let ttl = Duration::from_millis(10);
        let store = PendingLoginStore::new(PendingLoginLimits {
            ttl,
            max_entries: 1,
            max_per_ip: 1,
        });
        let mut expired = pending_login("192.0.2.1");
        expired.created_at = Instant::now() - (ttl * 2);

        assert!(store.insert("expired".to_owned(), expired));
        assert!(store.insert("replacement".to_owned(), pending_login("192.0.2.1")));
        assert!(store.take("expired").is_none());
        assert!(store.take("replacement").is_some());
    }

    #[test]
    fn pending_store_full_error_has_clear_display_message() {
        let error = OidcLoginError::PendingStoreFull;

        assert_eq!(
            error.to_string(),
            "OIDC login pending-state store is at capacity"
        );
        assert!(!error.is_invalid_state());
    }

    fn pending_login(client_ip: &str) -> PendingLogin {
        PendingLogin {
            code_verifier: "test-code-verifier".to_owned(),
            nonce: "test-nonce".to_owned(),
            created_at: Instant::now(),
            client_ip: client_ip.to_owned(),
        }
    }
}
