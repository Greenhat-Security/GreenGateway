//! Signed policy evidence (issue #243, item 21):
//! `POST /v1{ADMIN_PREFIX}/policy/evidence/{id}/attestation` signs one of the
//! caller's stored evidence runs and answers with a detached attestation, a
//! DSSE envelope `ggctl evidence verify` checks offline.
//!
//! This is not a signing oracle. The request names a run by its id and
//! carries nothing else: a body is refused. The run is one this gateway
//! assembled and froze, its stored bytes are held to their recorded digest
//! when they are read, and the statement is derived from them by
//! `gateway_config::evidence_signature`, whose key type signs nothing else.
//!
//! The private key is a secret alias, `POLICY_EVIDENCE_SIGNING_KEY_ALIAS`,
//! resolved through the configured secret providers for each signature and
//! wiped afterwards, so rotating the material needs no restart. It is never
//! stored, logged or answered. An attestation is released only once its
//! `policy.evidence_attested` event is accepted; every failure before that
//! answers a refusal and leaves nothing behind.
use super::*;

use connections::secret::{SecretPurpose, SecretResolver};
use gateway_config::evidence_signature::{PublicKey, SigningKey, ENVELOPE_MEDIA_TYPE};
use storage::policy_evidence_runs::PolicyEvidenceRunRecord;

/// Signatures being made at once on this replica. Each resolves a secret.
const MAX_CONCURRENT_ATTESTATIONS: usize = 4;
/// Every secret provider bounds its own calls; this bounds the whole wait.
const SIGNING_KEY_DEADLINE: Duration = Duration::from_secs(15);

/// The configured evidence signing key, by reference.
pub(super) struct PolicyEvidenceSigner {
    resolver: Arc<dyn SecretResolver>,
    alias: String,
    permits: tokio::sync::Semaphore,
}

/// Why no signature was made. Names no alias, provider or material.
#[derive(Clone, Copy, Debug)]
enum SignerFailure {
    /// Every permit is taken.
    Busy,
    /// The alias did not resolve in time to one usable key.
    KeyUnavailable,
    /// The stored package could not be attested.
    Failed,
}

struct Attestation {
    envelope: Vec<u8>,
    key: PublicKey,
}

impl PolicyEvidenceSigner {
    /// `None` when no key alias is configured, which leaves the route
    /// answering `policy_evidence_signing_not_configured`.
    pub(super) fn configured(
        alias: Option<&str>,
        resolver: Arc<dyn SecretResolver>,
    ) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            resolver,
            alias: alias?.to_owned(),
            permits: tokio::sync::Semaphore::new(MAX_CONCURRENT_ATTESTATIONS),
        }))
    }

    async fn attest(&self, package: &[u8]) -> Result<Attestation, SignerFailure> {
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| SignerFailure::Busy)?;
        let secret = tokio::time::timeout(
            SIGNING_KEY_DEADLINE,
            self.resolver
                .resolve(&self.alias, SecretPurpose::PolicyEvidenceSigningKey),
        )
        .await
        .map_err(|_| {
            tracing::error!("the policy evidence signing key was not resolved in time");
            SignerFailure::KeyUnavailable
        })?
        .map_err(|error| {
            tracing::error!(
                reason = error.kind().as_str(),
                "the policy evidence signing key could not be resolved"
            );
            SignerFailure::KeyUnavailable
        })?;
        let key = SigningKey::from_pkcs8_pem(secret.expose()).map_err(|error| {
            tracing::error!(error = %error, "the policy evidence signing key is unusable");
            SignerFailure::KeyUnavailable
        })?;
        let envelope = key
            .attest(package, OffsetDateTime::now_utc())
            .map_err(|error| {
                tracing::error!(error = %error, "a stored policy evidence run was not attested");
                SignerFailure::Failed
            })?;
        Ok(Attestation {
            envelope,
            key: key.public_key(),
        })
    }
}

/// The `policy.evidence_attested` record: the run and package signed, and
/// the public key's ID, never the alias, the envelope or the package.
fn attested_event(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    record: &PolicyEvidenceRunRecord,
    key: &PublicKey,
) -> audit::AuditEvent {
    let summary = &record.summary;
    audit::AuditEvent::new(
        audit::event::POLICY_EVIDENCE_ATTESTED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &state.client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        json!({
            "run_id": summary.run_id,
            "candidate_kind": summary.candidate_kind,
            "policy_etag": summary.policy_etag,
            "report_digest": summary.report_digest,
            "package_digest": summary.package_digest,
            "completeness": if summary.complete { "complete" } else { "incomplete" },
            "public_key_id": key.key_id(),
        }),
    )
}

/// `POST .../policy/evidence/{id}/attestation`.
pub(super) async fn policy_evidence_attestation_endpoint(
    State(state): State<PolicyAdminState>,
    Path(run_id): Path<String>,
    request: AxumRequest,
) -> Response {
    record_request(POLICY_EVIDENCE_ATTESTATION_ADMIN_ROUTE);

    let (parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<auth::Principal>().cloned() else {
        return unauthorized();
    };
    let mut response = attest_policy_evidence_run(&state, &parts, body, &principal, &run_id).await;
    // Every answer from here on, the refusals included: none may be kept.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn attest_policy_evidence_run(
    state: &PolicyAdminState,
    parts: &http::request::Parts,
    body: Body,
    principal: &auth::Principal,
    run_id: &str,
) -> Response {
    // The caller's own unexpired run, with every permission a fetch of it
    // needs: nobody signs what they could not read.
    let record = match owned_policy_evidence_run(
        state,
        principal,
        run_id,
        Some(ADMIN_POLICY_EVIDENCE_EXPORT_PERMISSION),
    )
    .await
    {
        Ok(record) => record,
        Err(response) => return *response,
    };
    // Nothing the caller sends is ever signed, so nothing is accepted.
    if !matches!(axum::body::to_bytes(body, 0).await, Ok(bytes) if bytes.is_empty()) {
        return evidence_refusal(
            StatusCode::BAD_REQUEST,
            "an evidence attestation takes no request body; it signs only the stored run",
            "policy_evidence_attestation_body_refused",
        );
    }
    let Some(signer) = state.evidence_signer.as_ref() else {
        record_attestation("not_configured");
        return evidence_refusal(
            StatusCode::CONFLICT,
            "no policy evidence signing key is configured; the package remains unsigned",
            "policy_evidence_signing_not_configured",
        );
    };
    let attestation = match signer.attest(&record.package).await {
        Ok(attestation) => attestation,
        Err(SignerFailure::Busy) => {
            record_attestation("busy");
            return evidence_refusal(
                StatusCode::TOO_MANY_REQUESTS,
                "too many evidence attestations are being signed; try again",
                "policy_evidence_busy",
            );
        }
        Err(SignerFailure::KeyUnavailable) => {
            record_attestation("key_unavailable");
            return evidence_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "the policy evidence signing key is unavailable; nothing was signed",
                "policy_evidence_signer_unavailable",
            );
        }
        Err(SignerFailure::Failed) => {
            record_attestation("failed");
            return internal_server_error("the policy evidence run could not be attested");
        }
    };

    // Released only once the signature is on the record.
    let receipt = state.audit.record(attested_event(
        state,
        parts,
        principal,
        &record,
        &attestation.key,
    ));
    if let Err(error) = state.audit.confirm(receipt).await {
        tracing::error!(error = %error, run_id = %run_id, "a policy evidence attestation was not recorded; it is withheld");
        record_attestation("audit_unavailable");
        return evidence_refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "the attestation could not be recorded; it was not released",
            "policy_evidence_audit_unavailable",
        );
    }
    record_attestation("signed");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ENVELOPE_MEDIA_TYPE),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"policy-evidence.attestation.json\"",
            ),
        ],
        attestation.envelope,
    )
        .into_response()
}

fn record_attestation(outcome: &'static str) {
    ::metrics::counter!(metrics::POLICY_EVIDENCE_ATTESTATIONS_TOTAL, "outcome" => outcome)
        .increment(1);
}
