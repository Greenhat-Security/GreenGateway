//! Signed policy evidence (issue #243, item 21; ADR-0004): the detached
//! attestation a gateway signs over one stored evidence package, and the
//! offline verification `ggctl evidence verify` runs on it.
//!
//! An attestation is a DSSE envelope around an in-toto Statement v1. It is a
//! file of its own: the package keeps its exact bytes, and the statement binds
//! them by SHA-256. Both sides use this module, so a verifier cannot accept a
//! statement the producer would not have written.
//!
//! - **One algorithm.** [`ALGORITHM`] is the whole allowlist. The algorithm a
//!   key is used with comes from the verifier's trust bundle, never from the
//!   attestation, whose own claim must merely agree.
//! - **One statement per package.** [`statement`] derives every member from
//!   the package's bytes, the signing key and the signing time. Verification
//!   derives it again and requires equality, so nothing a statement says goes
//!   unchecked, and no caller-supplied text is ever signed.
//! - **Trust is out of band.** The attestation repeats the public key only so
//!   that a signature by an unknown key can be told from a broken one. It
//!   never makes a key trusted; only a [`TrustBundle`] does.
//!
//! Nothing here opens a file, a socket or a decompressor.

use std::{collections::BTreeSet, fmt};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::canonical_json::{canonical_json_bytes, source_digest};

/// The media type an attestation is served as.
pub const ENVELOPE_MEDIA_TYPE: &str = "application/vnd.dsse.envelope.v1+json";
/// The DSSE payload type of an in-toto statement.
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://greengateway.dev/policy-evidence/v1";
pub const PREDICATE_SCHEMA_VERSION: &str = "policy-evidence-attestation.v1";
pub const TRUST_SCHEMA_VERSION: &str = "policy-evidence-trust.v1";
/// The only signature algorithm produced or accepted.
pub const ALGORITHM: &str = "ed25519";
/// What a valid signature shows, and what it does not. Part of every
/// statement, so the limitation travels with the signature.
pub const LIMITATION: &str = "The signature proves that the evidence package was produced by the holder of the trusted signing key and was not changed afterward. It does not prove that the mutable SQLite/PostgreSQL audit source was complete or untampered before export.";

/// The largest attestation accepted. One is a few KiB.
pub const MAX_ATTESTATION_BYTES: usize = 64 * 1024;
/// The largest trust bundle accepted.
pub const MAX_TRUST_BYTES: usize = 256 * 1024;
const MAX_TRUST_KEYS: usize = 64;
const MAX_AGE_DAYS: u32 = 36_500;
/// How far ahead of the verifier's clock a signing time may be.
const CLOCK_SKEW: Duration = Duration::minutes(5);

const PACKAGE_MEDIA_TYPE: &str = "application/vnd.greengateway.policy-evidence+json";
const PACKAGE_SCHEMA_VERSION: &str = "policy-evidence.v1";
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
/// The DER of an Ed25519 `SubjectPublicKeyInfo`, up to its 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const PUBLIC_KEY_BYTES: usize = 32;

/// An Ed25519 public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl PublicKey {
    /// Reads base64 of the key's DER `SubjectPublicKeyInfo`: the one body
    /// line of the PEM file `openssl pkey -pubout` writes.
    pub fn from_base64(text: &str) -> Option<Self> {
        let der = STANDARD.decode(text).ok()?;
        let key = der.strip_prefix(&SPKI_PREFIX)?;
        Some(Self(key.try_into().ok()?))
    }

    fn der(&self) -> Vec<u8> {
        [&SPKI_PREFIX[..], &self.0].concat()
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.der())
    }

    /// `sha256:` and the SHA-256 of the key's DER, in lowercase hexadecimal.
    pub fn key_id(&self) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(self.der())))
    }

    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.0)
            .verify(message, signature)
            .is_ok()
    }
}

/// The key material is not exactly one unencrypted PKCS#8 PEM Ed25519
/// private key. Says nothing about what it is instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningKeyError;

impl fmt::Display for SigningKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the signing key is not one PKCS#8 PEM Ed25519 private key")
    }
}

impl std::error::Error for SigningKeyError {}

/// A private signing key. It signs evidence statements and nothing else: no
/// method takes bytes or a digest to sign.
pub struct SigningKey {
    pair: Ed25519KeyPair,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningKey(<redacted>)")
    }
}

impl SigningKey {
    pub fn from_pkcs8_pem(material: &[u8]) -> Result<Self, SigningKeyError> {
        let text = std::str::from_utf8(material).map_err(|_| SigningKeyError)?;
        let body = text
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|text| text.strip_suffix(PEM_END))
            .ok_or(SigningKeyError)?;
        // A second block's markers are not base64, so exactly one is read.
        let encoded: Zeroizing<Vec<u8>> = Zeroizing::new(
            body.bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect(),
        );
        let der = Zeroizing::new(
            STANDARD
                .decode(encoded.as_slice())
                .map_err(|_| SigningKeyError)?,
        );
        let pair = Ed25519KeyPair::from_pkcs8(&der).map_err(|_| SigningKeyError)?;
        let public = PublicKey(
            pair.public_key()
                .as_ref()
                .try_into()
                .map_err(|_| SigningKeyError)?,
        );
        Ok(Self { pair, public })
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// The attestation of `package`: canonical DSSE envelope bytes, checked
    /// with the public key before they are returned.
    pub fn attest(
        &self,
        package: &[u8],
        signed_at: OffsetDateTime,
    ) -> Result<Vec<u8>, AttestError> {
        let signed_at = signed_at
            .replace_nanosecond(0)
            .ok()
            .and_then(|time| time.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok())
            .ok_or(AttestError)?;
        let statement = statement(package, &self.public, &signed_at).ok_or(AttestError)?;
        let payload = canonical_json_bytes(&statement).map_err(|_| AttestError)?;
        let message = pre_authentication_encoding(PAYLOAD_TYPE, &payload);
        let signature = self.pair.sign(&message);
        if !self.public.verifies(&message, signature.as_ref()) {
            return Err(AttestError);
        }
        canonical_json_bytes(&json!({
            "payloadType": PAYLOAD_TYPE,
            "payload": STANDARD.encode(&payload),
            "signatures": [{
                "keyid": self.public.key_id(),
                "sig": STANDARD.encode(signature.as_ref()),
            }],
        }))
        .map_err(|_| AttestError)
    }
}

/// No attestation was made: the bytes are not an evidence package, or the
/// signature could not be made or did not verify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttestError;

impl fmt::Display for AttestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the evidence package could not be attested")
    }
}

impl std::error::Error for AttestError {}

/// DSSE's pre-authentication encoding: what is signed, which binds the
/// payload's type and both lengths.
fn pre_authentication_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut message = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    message.extend_from_slice(payload);
    message
}

/// The in-toto statement `key` makes about `package` at `signed_at`, or
/// `None` when the bytes are not a policy evidence package.
///
/// This reads only what it repeats. That the package's manifest matches its
/// artifacts is the package's own verification, which a verifier runs too.
fn statement(package: &[u8], key: &PublicKey, signed_at: &str) -> Option<Value> {
    let envelope: Value = serde_json::from_slice(package).ok()?;
    if envelope.get("schema_version")?.as_str()? != PACKAGE_SCHEMA_VERSION {
        return None;
    }
    let report = envelope.get("report")?;
    let kind = report.get("candidate_kind")?.as_str()?;
    let policy = match kind {
        "publication" | "draft" => report.get(kind)?.get("policy")?,
        _ => return None,
    };
    let etag = policy.get("etag")?.as_str()?;
    let policy_digest = etag
        .strip_prefix("\"sha256:")?
        .strip_suffix('"')
        .filter(|digest| is_hex_digest(digest))?;
    Some(json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": "policy-evidence.json",
                "digest": { "sha256": hex::encode(Sha256::digest(package)) },
            },
            {
                "name": "candidate-policy",
                "digest": { "sha256": policy_digest },
            },
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "schema_version": PREDICATE_SCHEMA_VERSION,
            "package": {
                "media_type": PACKAGE_MEDIA_TYPE,
                "schema_version": PACKAGE_SCHEMA_VERSION,
                "size": package.len(),
                "source_digest": source_digest(PACKAGE_MEDIA_TYPE, PACKAGE_SCHEMA_VERSION, package),
                "generated_at": envelope.get("generated_at")?.as_str()?,
                "manifest": envelope.get("manifest")?.as_array()?,
            },
            "candidate": {
                "kind": kind,
                "policy_etag": etag,
                "policy_semantic_digest": policy.get("semantic_digest")?,
            },
            "completeness": report.get("completeness")?.as_str()?,
            "signer": {
                "algorithm": ALGORITHM,
                "key_id": key.key_id(),
                "public_key": key.to_base64(),
            },
            "signed_at": signed_at,
            "limitation": LIMITATION,
        },
    }))
}

fn is_hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What a verifier trusts, obtained out of band.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustBundle {
    max_age: Option<Duration>,
    keys: Vec<TrustedKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TrustedKey {
    key: PublicKey,
    key_id: String,
    status: KeyStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyStatus {
    Active,
    /// Rotated out: what it signed up to then still verifies.
    Retired(OffsetDateTime),
    /// Compromised or withdrawn: nothing it signed verifies, whenever it
    /// says it was signed.
    Revoked,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrustBundle {
    schema_version: String,
    #[serde(default)]
    max_attestation_age_days: Option<u32>,
    keys: Vec<RawTrustedKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrustedKey {
    key_id: String,
    algorithm: String,
    public_key: String,
    status: RawKeyStatus,
    #[serde(default)]
    retired_at: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RawKeyStatus {
    Active,
    Retired,
    Revoked,
}

/// The trust bundle is not one this verifier can rely on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustBundleError;

impl TrustBundle {
    /// Reads a [`TRUST_SCHEMA_VERSION`] document. Anything unknown, repeated
    /// or inconsistent refuses the whole bundle, a key whose ID is not its
    /// own and an algorithm other than [`ALGORITHM`] included.
    pub fn parse(bytes: &[u8]) -> Result<Self, TrustBundleError> {
        if bytes.len() > MAX_TRUST_BYTES {
            return Err(TrustBundleError);
        }
        let raw: RawTrustBundle = serde_json::from_slice(bytes).map_err(|_| TrustBundleError)?;
        let max_age = raw.max_attestation_age_days;
        if raw.schema_version != TRUST_SCHEMA_VERSION
            || raw.keys.is_empty()
            || raw.keys.len() > MAX_TRUST_KEYS
            || max_age.is_some_and(|days| days == 0 || days > MAX_AGE_DAYS)
        {
            return Err(TrustBundleError);
        }
        let mut seen = BTreeSet::new();
        let mut keys = Vec::with_capacity(raw.keys.len());
        for raw in raw.keys {
            let key = PublicKey::from_base64(&raw.public_key).ok_or(TrustBundleError)?;
            let status = match (raw.status, raw.retired_at) {
                (RawKeyStatus::Active, None) => KeyStatus::Active,
                (RawKeyStatus::Revoked, None) => KeyStatus::Revoked,
                (RawKeyStatus::Retired, Some(at)) => KeyStatus::Retired(
                    OffsetDateTime::parse(&at, &Rfc3339).map_err(|_| TrustBundleError)?,
                ),
                _ => return Err(TrustBundleError),
            };
            if raw.algorithm != ALGORITHM
                || raw.key_id != key.key_id()
                || !seen.insert(raw.key_id.clone())
            {
                return Err(TrustBundleError);
            }
            keys.push(TrustedKey {
                key,
                key_id: raw.key_id,
                status,
            });
        }
        Ok(Self {
            max_age: max_age.map(|days| Duration::days(i64::from(days))),
            keys,
        })
    }
}

/// An attestation that verified under a trusted key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAttestation {
    pub key_id: String,
    pub signed_at: String,
}

/// Why an attestation is not trusted. Every variant refuses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttestationRefusal {
    /// Not one canonical DSSE envelope with one signature around one
    /// evidence statement.
    Malformed,
    /// A payload, statement or predicate type other than this one.
    UnsupportedType,
    /// The attestation claims an algorithm other than [`ALGORITHM`].
    UnsupportedAlgorithm,
    /// The signature is not the key's over this payload.
    SignatureInvalid,
    /// The signature verifies under the key the attestation itself carries,
    /// which the trust bundle does not hold.
    KeyUntrusted,
    /// The key was rotated out before the signing time.
    KeyRetired,
    KeyRevoked,
    /// The signed statement is not the one this package yields.
    PackageMismatch,
    /// Older than the trust bundle allows, or signed in the future.
    Expired,
}

/// Verifies `attestation` as a trusted statement about exactly `package`.
pub fn verify(
    attestation: &[u8],
    package: &[u8],
    trust: &TrustBundle,
    now: impl Into<OffsetDateTime>,
) -> Result<VerifiedAttestation, AttestationRefusal> {
    use AttestationRefusal as Refusal;

    if attestation.len() > MAX_ATTESTATION_BYTES {
        return Err(Refusal::Malformed);
    }
    let envelope = canonical_object(attestation).ok_or(Refusal::Malformed)?;
    let (payload_type, payload, key_id, signature) =
        envelope_parts(&envelope).ok_or(Refusal::Malformed)?;
    if payload_type != PAYLOAD_TYPE {
        return Err(Refusal::UnsupportedType);
    }
    let claimed = canonical_object(&payload).ok_or(Refusal::Malformed)?;
    if text(&claimed, "/_type") != Some(STATEMENT_TYPE)
        || text(&claimed, "/predicateType") != Some(PREDICATE_TYPE)
        || text(&claimed, "/predicate/schema_version") != Some(PREDICATE_SCHEMA_VERSION)
    {
        return Err(Refusal::UnsupportedType);
    }
    if text(&claimed, "/predicate/signer/algorithm") != Some(ALGORITHM) {
        return Err(Refusal::UnsupportedAlgorithm);
    }

    let message = pre_authentication_encoding(PAYLOAD_TYPE, &payload);
    let Some(trusted) = trust.keys.iter().find(|key| key.key_id == key_id) else {
        // Told apart for the reader only: both are refused.
        let embedded = text(&claimed, "/predicate/signer/public_key")
            .and_then(PublicKey::from_base64)
            .filter(|key| key.key_id() == key_id && key.verifies(&message, &signature));
        return Err(match embedded {
            Some(_) => Refusal::KeyUntrusted,
            None => Refusal::SignatureInvalid,
        });
    };
    if !trusted.key.verifies(&message, &signature) {
        return Err(Refusal::SignatureInvalid);
    }
    if trusted.status == KeyStatus::Revoked {
        return Err(Refusal::KeyRevoked);
    }

    let signed_at = text(&claimed, "/predicate/signed_at").ok_or(Refusal::Malformed)?;
    let signed = OffsetDateTime::parse(signed_at, &Rfc3339).map_err(|_| Refusal::Malformed)?;
    if statement(package, &trusted.key, signed_at).as_ref() != Some(&claimed) {
        return Err(Refusal::PackageMismatch);
    }
    if matches!(trusted.status, KeyStatus::Retired(at) if signed > at) {
        return Err(Refusal::KeyRetired);
    }
    let age = now.into() - signed;
    if age < -CLOCK_SKEW || trust.max_age.is_some_and(|maximum| age > maximum) {
        return Err(Refusal::Expired);
    }
    Ok(VerifiedAttestation {
        key_id: key_id.to_owned(),
        signed_at: signed_at.to_owned(),
    })
}

/// `bytes` as a JSON object that is exactly its own RFC 8785 bytes, which
/// also refuses a repeated member name.
fn canonical_object(bytes: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    (value.is_object() && canonical_json_bytes(&value).ok()?.as_slice() == bytes).then_some(value)
}

fn envelope_parts(envelope: &Value) -> Option<(&str, Vec<u8>, &str, Vec<u8>)> {
    let members = envelope.as_object()?;
    let [entry] = members.get("signatures")?.as_array()?.as_slice() else {
        return None;
    };
    let entry = entry.as_object()?;
    if members.len() != 3 || entry.len() != 2 {
        return None;
    }
    Some((
        members.get("payloadType")?.as_str()?,
        STANDARD.decode(members.get("payload")?.as_str()?).ok()?,
        entry.get("keyid")?.as_str()?,
        STANDARD.decode(entry.get("sig")?.as_str()?).ok()?,
    ))
}

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer)?.as_str()
}

#[cfg(test)]
mod tests;
