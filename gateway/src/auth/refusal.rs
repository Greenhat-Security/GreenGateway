//! Why a credential was refused, in fixed words for the audit log.
//!
//! The caller never sees one of these: every refusal is the same `401`, so
//! that an answer says nothing about how close a guess came. None of them
//! holds a value read from the credential.

/// A validator was offered a credential of a kind it never judges.
pub(super) const NOT_BEARER_FOR_JWT: &str = "jwt validator only supports bearer tokens";
pub(super) const NOT_BEARER_FOR_SERVICE_TOKEN: &str = "service tokens require bearer credentials";
pub(super) const NOT_A_SERVICE_TOKEN: &str = "credential is not a GreenGateway service token";
pub(super) const NOT_A_COOKIE: &str = "cookie-session validator requires cookie credentials";
pub(super) const NOT_A_CERTIFICATE: &str =
    "client-certificate validator only accepts client-certificate credentials";
pub(super) const NOT_RESOURCE_BOUND: &str = "validator does not support resource-bound sessions";

pub(super) const MALFORMED_TOKEN: &str = "malformed token";
pub(super) const WRONG_TOKEN_TYPE: &str = "token type is not an access token";
pub(super) const UNKNOWN_KID: &str = "unknown kid";
pub(super) const WRONG_ALGORITHM: &str = "token algorithm does not match its signing key";
pub(super) const INVALID_SIGNATURE: &str = "invalid token signature";
pub(super) const WRONG_ISSUER: &str = "token issuer does not match";
pub(super) const WRONG_AUDIENCE: &str = "token audience does not match";
pub(super) const WRONG_RESOURCE: &str = "token audience does not name this MCP endpoint";
pub(super) const EXPIRED: &str = "token expired";
pub(super) const NOT_YET_VALID: &str = "token is not valid yet";
pub(super) const WRONG_NONCE: &str = "token nonce does not match";
pub(super) const INVALID_TOKEN: &str = "invalid token";

/// The reason for a claim that is missing or that has the wrong form.
pub(super) fn unusable_claim(claim: &str) -> &'static str {
    match claim {
        "exp" => "token has no usable exp claim",
        "nbf" => "token has no usable nbf claim",
        "iss" => "token has no usable iss claim",
        "aud" => "token has no usable aud claim",
        _ => INVALID_TOKEN,
    }
}

/// How far a validator got before it refused, so that a chain can report the
/// one that knew the credential best. Zero is a validator the credential was
/// never meant for; anything not named here was judged after the credential
/// itself had been recognised.
pub(super) fn progress(reason: &str) -> u8 {
    match reason {
        NOT_BEARER_FOR_JWT
        | NOT_BEARER_FOR_SERVICE_TOKEN
        | NOT_A_SERVICE_TOKEN
        | NOT_A_COOKIE
        | NOT_A_CERTIFICATE
        | NOT_RESOURCE_BOUND => 0,
        MALFORMED_TOKEN => 1,
        WRONG_TOKEN_TYPE | UNKNOWN_KID => 2,
        WRONG_ALGORITHM | INVALID_SIGNATURE => 3,
        WRONG_ISSUER => 4,
        _ => 5,
    }
}
