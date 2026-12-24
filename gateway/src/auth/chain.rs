use std::sync::Arc;

use super::{refusal, AuthError, Principal, SessionCredential, SessionValidator};

const NO_PROVIDER_ACCEPTED: &str = "no configured auth provider accepted the credential";

/// Ordered session validator chain.
///
/// Invalid credentials fall through to later providers. An upstream identity
/// failure does not stop the chain, because a credential this provider could not
/// process may still belong to a later one: a validator is tried against every
/// credential, so one provider's IdP outage would otherwise deny tokens issued
/// by every other provider. The failure is remembered and returned only when no
/// provider accepted the credential, so an operational failure is still
/// surfaced as such rather than reported as an invalid session.
///
/// When every provider refused, the reason is that of the one that got
/// furthest with the credential, the first of them on a tie. It is for the
/// audit log only; the caller's answer does not depend on it.
pub struct ChainValidator {
    validators: Vec<Arc<dyn SessionValidator>>,
}

impl ChainValidator {
    pub fn new(validators: Vec<Arc<dyn SessionValidator>>) -> Self {
        Self { validators }
    }
}

#[async_trait::async_trait]
impl SessionValidator for ChainValidator {
    async fn validate_session(
        &self,
        credential: &SessionCredential,
    ) -> Result<Principal, AuthError> {
        self.validate_session_for_resource(credential, None).await
    }

    async fn validate_session_for_resource(
        &self,
        credential: &SessionCredential,
        resource: Option<&str>,
    ) -> Result<Principal, AuthError> {
        let mut upstream_failure = None;
        let mut refused = (0, NO_PROVIDER_ACCEPTED.to_owned());
        for validator in &self.validators {
            match validator
                .validate_session_for_resource(credential, resource)
                .await
            {
                Ok(principal) => return Ok(principal),
                Err(AuthError::InvalidSession(reason)) => {
                    let progress = refusal::progress(&reason);
                    if progress > refused.0 {
                        refused = (progress, reason);
                    }
                }
                Err(error @ AuthError::Upstream(_)) => {
                    // Keep the first operational failure and keep going: a later
                    // provider may own this credential. Nothing is authenticated
                    // by continuing — only the chance to authenticate correctly
                    // is preserved.
                    upstream_failure.get_or_insert(error);
                }
            }
        }

        match upstream_failure {
            Some(error) => Err(error),
            None => Err(AuthError::InvalidSession(refused.1)),
        }
    }

    fn supports_cookie(&self) -> bool {
        self.validators
            .iter()
            .any(|validator| validator.supports_cookie())
    }

    fn supports_bearer(&self) -> bool {
        self.validators
            .iter()
            .any(|validator| validator.supports_bearer())
    }

    fn supports_client_certificate(&self) -> bool {
        self.validators
            .iter()
            .any(|validator| validator.supports_client_certificate())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::auth::{AuthError, AuthMethod, Principal, SessionCredential, SessionValidator};

    #[derive(Clone)]
    struct MockValidator {
        name: &'static str,
        outcome: MockOutcome,
        supports_cookie: bool,
        supports_bearer: bool,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }

    #[derive(Clone)]
    enum MockOutcome {
        Principal(Principal),
        InvalidSession(&'static str),
        Upstream(&'static str),
    }

    #[async_trait::async_trait]
    impl SessionValidator for MockValidator {
        async fn validate_session(
            &self,
            _credential: &SessionCredential,
        ) -> Result<Principal, AuthError> {
            self.calls
                .lock()
                .expect("call log should not be poisoned")
                .push(self.name);

            match &self.outcome {
                MockOutcome::Principal(principal) => Ok(principal.clone()),
                MockOutcome::InvalidSession(reason) => {
                    Err(AuthError::InvalidSession((*reason).to_owned()))
                }
                MockOutcome::Upstream(reason) => Err(AuthError::Upstream((*reason).to_owned())),
            }
        }

        fn supports_cookie(&self) -> bool {
            self.supports_cookie
        }

        fn supports_bearer(&self) -> bool {
            self.supports_bearer
        }
    }

    #[tokio::test]
    async fn returns_first_successful_principal_and_stops() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![
            validator("first", MockOutcome::InvalidSession("wrong issuer"), &calls),
            validator(
                "second",
                MockOutcome::Principal(test_principal("user-second")),
                &calls,
            ),
            validator(
                "third",
                MockOutcome::Principal(test_principal("user-third")),
                &calls,
            ),
        ]);

        let principal = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect("second validator should accept the credential");

        assert_eq!(principal.user_id, "user-second");
        assert_eq!(logged_calls(&calls), vec!["first", "second"]);
    }

    #[tokio::test]
    async fn invalid_session_falls_through_to_later_validators() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![
            validator("first", MockOutcome::InvalidSession("unknown kid"), &calls),
            validator(
                "second",
                MockOutcome::InvalidSession("bad signature"),
                &calls,
            ),
            validator(
                "third",
                MockOutcome::Principal(test_principal("user-third")),
                &calls,
            ),
        ]);

        let principal = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect("third validator should accept the credential");

        assert_eq!(principal.user_id, "user-third");
        assert_eq!(logged_calls(&calls), vec!["first", "second", "third"]);
    }

    #[tokio::test]
    async fn an_upstream_failure_does_not_deny_a_credential_a_later_provider_owns() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![
            validator("first", MockOutcome::InvalidSession("unknown kid"), &calls),
            validator("second", MockOutcome::Upstream("JWKS fetch failed"), &calls),
            validator(
                "third",
                MockOutcome::Principal(test_principal("user-third")),
                &calls,
            ),
        ]);

        // Every validator is tried against every credential, so one provider's
        // IdP outage must not deny a token another provider issued.
        let principal = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect("a provider that owns the credential should still authenticate it");

        assert_eq!(principal.user_id, "user-third");
        assert_eq!(logged_calls(&calls), vec!["first", "second", "third"]);
    }

    #[tokio::test]
    async fn an_upstream_failure_is_reported_when_no_provider_accepts_the_credential() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![
            validator("first", MockOutcome::Upstream("JWKS fetch failed"), &calls),
            validator("second", MockOutcome::InvalidSession("unknown kid"), &calls),
        ]);

        let error = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect_err("an unauthenticated credential must not yield a principal");

        // The operational failure is surfaced as such rather than collapsing
        // into a generic invalid-session answer.
        assert!(matches!(
            error,
            AuthError::Upstream(message) if message == "JWKS fetch failed"
        ));
        assert_eq!(logged_calls(&calls), vec!["first", "second"]);
    }

    #[tokio::test]
    async fn empty_chain_returns_final_invalid_session() {
        let chain = ChainValidator::new(Vec::new());

        let error = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect_err("empty chain should reject credentials");

        assert_final_invalid_session(error);
    }

    #[tokio::test]
    async fn the_reason_is_from_the_validator_that_got_furthest() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![
            validator("first", MockOutcome::InvalidSession("unknown kid"), &calls),
            validator(
                "second",
                MockOutcome::InvalidSession(refusal::EXPIRED),
                &calls,
            ),
            validator(
                "third",
                MockOutcome::InvalidSession(refusal::WRONG_AUDIENCE),
                &calls,
            ),
            validator(
                "fourth",
                MockOutcome::InvalidSession(refusal::NOT_A_SERVICE_TOKEN),
                &calls,
            ),
        ]);

        let error = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect_err("chain should reject credentials no provider accepts");

        assert!(matches!(
            error,
            AuthError::InvalidSession(reason) if reason == refusal::EXPIRED
        ));
        assert_eq!(
            logged_calls(&calls),
            vec!["first", "second", "third", "fourth"]
        );
    }

    #[tokio::test]
    async fn a_credential_no_validator_is_for_keeps_the_general_reason() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let chain = ChainValidator::new(vec![validator(
            "first",
            MockOutcome::InvalidSession(refusal::NOT_A_SERVICE_TOKEN),
            &calls,
        )]);

        let error = chain
            .validate_session(&SessionCredential::Bearer("token".to_owned()))
            .await
            .expect_err("no validator judges this credential");

        assert_final_invalid_session(error);
    }

    #[test]
    fn supports_cookie_and_bearer_are_or_across_validators() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let bearer_only = Arc::new(MockValidator {
            name: "bearer",
            outcome: MockOutcome::Principal(test_principal("bearer-user")),
            supports_cookie: false,
            supports_bearer: true,
            calls: Arc::clone(&calls),
        }) as Arc<dyn SessionValidator>;
        let cookie_only = Arc::new(MockValidator {
            name: "cookie",
            outcome: MockOutcome::Principal(test_principal("cookie-user")),
            supports_cookie: true,
            supports_bearer: false,
            calls,
        }) as Arc<dyn SessionValidator>;

        let chain = ChainValidator::new(vec![bearer_only, cookie_only]);

        assert!(chain.supports_cookie());
        assert!(chain.supports_bearer());
    }

    #[test]
    fn empty_chain_supports_no_credential_channels() {
        let chain = ChainValidator::new(Vec::new());

        assert!(!chain.supports_cookie());
        assert!(!chain.supports_bearer());
    }

    fn validator(
        name: &'static str,
        outcome: MockOutcome,
        calls: &Arc<Mutex<Vec<&'static str>>>,
    ) -> Arc<dyn SessionValidator> {
        Arc::new(MockValidator {
            name,
            outcome,
            supports_cookie: true,
            supports_bearer: true,
            calls: Arc::clone(calls),
        })
    }

    fn logged_calls(calls: &Arc<Mutex<Vec<&'static str>>>) -> Vec<&'static str> {
        calls
            .lock()
            .expect("call log should not be poisoned")
            .clone()
    }

    fn assert_final_invalid_session(error: AuthError) {
        assert!(matches!(
            error,
            AuthError::InvalidSession(message)
                if message == "no configured auth provider accepted the credential"
        ));
    }

    fn test_principal(user_id: &str) -> Principal {
        Principal {
            user_id: user_id.to_owned(),
            issuer: None,
            email: Some(format!("{user_id}@example.test")),
            org_id: None,
            roles: vec!["member".to_owned()],
            session_id: format!("{user_id}-session"),
            auth_method: AuthMethod::Bearer,
            scopes: None,
            verified_claims: Vec::new(),
        }
    }
}
