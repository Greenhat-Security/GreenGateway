pub mod admin_session;
pub mod chain;
pub(crate) mod change_actor;
pub mod claims;
pub mod client_certificate;
pub mod cookie_session_validator;
pub mod jwt;
pub mod oidc;
pub mod oidc_login;
pub mod principal;
pub mod principal_directory;
pub mod protected_resource;
pub mod reauthentication;
pub mod service_token_validator;
pub mod tokens;
pub mod validator;

#[allow(unused_imports)] // Public chain API is used by gateway startup wiring.
pub use chain::ChainValidator;
#[allow(unused_imports)] // Public client-certificate API is wired by gateway startup.
pub use client_certificate::{
    identity_from_certificate, ClientCertIdentitySource, ClientCertificateValidator,
    VerifiedClientIdentity,
};
#[allow(unused_imports)] // Public cookie-session API is wired by gateway startup.
pub use cookie_session_validator::{CookieSessionAuthConfig, CookieSessionValidator};
pub(crate) use jwt::check_key_set;
#[allow(unused_imports)] // Public JWT API re-export reserved for PR 3 auth middleware.
pub use jwt::{
    JwtAuthConfig, JwtValidator, NoopRevocationStore, RevocationStore, RevokedCredentialObserver,
};
#[allow(unused_imports)] // Public OIDC-login API is wired by gateway startup.
pub use oidc_login::{OidcLoginConfig, OidcLoginState, PendingLoginLimits};
#[allow(unused_imports)] // Public auth API re-export reserved for later identity integration.
pub use principal::{actor_from_principal, AuthMethod, Principal, VerifiedClaim};
#[allow(unused_imports)] // Public principal directory handle is wired by gateway startup.
pub use principal_directory::PrincipalDirectory;
pub use reauthentication::{CredentialJudge, Reauthentication};
#[allow(unused_imports)] // Public service-token validator is wired by gateway startup.
pub use service_token_validator::ServiceTokenValidator;
#[allow(unused_imports)] // Public token-store API is consumed by admin endpoints and tests.
pub use tokens::{SqliteTokenStore, TokenStore};
#[allow(unused_imports)] // Public auth API re-export reserved for later identity integration.
pub use validator::{AuthError, SessionCredential, SessionValidator};
