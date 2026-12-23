//! `POST /v1{ADMIN_PREFIX}/policy/evidence/{id}/attestation` (issue #243,
//! item 21) over the run harness, with the signing key behind a scripted
//! secret resolver. What an attestation is and what refuses one is covered
//! in `gateway-config`; here, who gets one, over what, and that a failure
//! releases nothing.
use super::*;

use super::admin_policy_evidence_runs_tests::{
    caller_as, expire_run, owner_of, post_evidence, runs_harness_with, store_run_with, RunsHarness,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use connections::secret::{
    ResolvedSecret, SecretAliasMetadata, SecretPurpose, SecretResolveError, SecretResolveErrorKind,
    SecretResolver,
};
use gateway_config::evidence_signature::{
    self, AttestationRefusal, SigningKey, TrustBundle, ENVELOPE_MEDIA_TYPE,
};
use storage::policy_evidence_runs::EvidenceRunSections;

const ALIAS: &str = "evidence-signing-alias-canary";
const OWNER: &str = "evidence-signer-owner";

/// A PKCS#8 PEM Ed25519 key of one repeated byte.
fn key_pem(byte: u8) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&[byte; 32]);
    let label = "PRIVATE KEY";
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
    .into_bytes()
}

fn signing_key(byte: u8) -> SigningKey {
    SigningKey::from_pkcs8_pem(&key_pem(byte)).expect("a signing key")
}

fn trust_in(byte: u8) -> TrustBundle {
    let key = signing_key(byte).public_key();
    TrustBundle::parse(
        json!({
            "schema_version": evidence_signature::TRUST_SCHEMA_VERSION,
            "keys": [{
                "key_id": key.key_id(),
                "algorithm": evidence_signature::ALGORITHM,
                "public_key": key.to_base64(),
                "status": "active",
            }],
        })
        .to_string()
        .as_bytes(),
    )
    .expect("a trust bundle")
}

/// What the secret provider answers next; it can be rotated or broken.
struct ScriptedKey {
    material: std::sync::Mutex<Option<Vec<u8>>>,
    resolutions: std::sync::atomic::AtomicUsize,
    /// Resolution waits for a permit, so a test can hold it open.
    gate: tokio::sync::Semaphore,
}

impl ScriptedKey {
    fn new(material: Option<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            material: std::sync::Mutex::new(material),
            resolutions: std::sync::atomic::AtomicUsize::new(0),
            gate: tokio::sync::Semaphore::new(1),
        })
    }

    fn set(&self, material: Option<Vec<u8>>) {
        *self.material.lock().expect("the key lock") = material;
    }

    fn resolutions(&self) -> usize {
        self.resolutions.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl SecretResolver for ScriptedKey {
    async fn resolve(
        &self,
        alias_id: &str,
        purpose: SecretPurpose,
    ) -> Result<ResolvedSecret, SecretResolveError> {
        assert_eq!(alias_id, ALIAS);
        assert_eq!(purpose, SecretPurpose::PolicyEvidenceSigningKey);
        self.resolutions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _open = self.gate.acquire().await.expect("the gate");
        let material = self.material.lock().expect("the key lock").clone();
        material
            .and_then(|material| ResolvedSecret::new(purpose, material).ok())
            .ok_or_else(|| {
                SecretResolveError::new(alias_id, SecretResolveErrorKind::ProviderFailure)
            })
    }

    fn aliases(&self) -> Vec<SecretAliasMetadata> {
        Vec::new()
    }
}

pub(super) struct Signing {
    pub(super) runs: RunsHarness,
    key: Arc<ScriptedKey>,
    store: Arc<storage::SqlitePolicyEvidenceRunStore>,
    db: TempDb,
}

pub(super) async fn signing(name: &str) -> Signing {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    signing_with(name, audit_log, capture).await
}

async fn signing_with(
    name: &str,
    audit_log: audit::AuditLog,
    capture: audit::sink::tests::CaptureSink,
) -> Signing {
    let db = TempDb::new(name);
    let store = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let key = ScriptedKey::new(Some(key_pem(7)));
    let signer = PolicyEvidenceSigner::configured(Some(ALIAS), key.clone());
    Signing {
        runs: runs_harness_with(Some(store.clone()), signer, audit_log, capture).await,
        key,
        store,
        db,
    }
}

/// Store a package for `OWNER` and answer with its run id and bytes.
pub(super) async fn stored_package(router: &Router) -> (String, Vec<u8>) {
    let response = post_evidence(router, OWNER).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = response.headers()[POLICY_EVIDENCE_RUN_ID_HEADER]
        .to_str()
        .expect("a run id")
        .to_owned();
    (run_id, body_bytes(response).await)
}

async fn body_bytes(response: Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body should read")
        .to_vec()
}

pub(super) async fn sign(
    router: &Router,
    principal: Option<auth::Principal>,
    run_id: &str,
) -> Response {
    sign_with(router, principal, run_id, None).await
}

async fn sign_with(
    router: &Router,
    principal: Option<auth::Principal>,
    run_id: &str,
    body: Option<String>,
) -> Response {
    router
        .clone()
        .oneshot(policy_admin_request(
            Method::POST,
            &format!("{POLICY_EVIDENCE_ADMIN_ROUTE}/{run_id}/attestation"),
            principal,
            body,
            None,
        ))
        .await
        .expect("request should complete")
}

pub(super) fn exporter() -> Option<auth::Principal> {
    Some(caller_as(OWNER, &["exporter"]))
}

/// A refusal carries its reason and no part of an attestation.
async fn assert_refused(response: Response, status: StatusCode, reason: &str) {
    assert_eq!(response.status(), status, "{reason}");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/json",
        "{reason}"
    );
    assert!(response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .is_none());
    let body = json_body(response).await;
    assert_eq!(body["reason"], reason);
    for member in ["payload", "payloadType", "signatures"] {
        assert!(body.get(member).is_none(), "{member}");
    }
    assert!(!body.to_string().contains(ALIAS));
}

fn attested(events: Vec<audit::AuditEvent>) -> Vec<audit::AuditEvent> {
    events
        .into_iter()
        .filter(|event| event.event_type == audit::event::POLICY_EVIDENCE_ATTESTED)
        .collect()
}

#[tokio::test]
async fn a_stored_run_is_signed_and_verifies_offline_for_exactly_its_package() {
    let sink = audit::sink::tests::DurableCaptureSink::new();
    let audit_log = audit::AuditLog::new_required(
        Arc::new(sink.clone()) as Arc<dyn audit::AuditSink>,
        Duration::from_secs(2),
    );
    let harness = signing_with(
        "policy-evidence-attest",
        audit_log,
        audit::sink::tests::CaptureSink::new(),
    )
    .await;
    let router = &harness.runs.router;
    let (run_id, package) = stored_package(router).await;

    let response = sign(router, exporter(), &run_id).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        ENVELOPE_MEDIA_TYPE
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"policy-evidence.attestation.json\""
    );
    let attestation = body_bytes(response).await;
    let now = OffsetDateTime::now_utc();
    let verified = evidence_signature::verify(&attestation, &package, &trust_in(7), now)
        .expect("the attestation should verify");
    assert_eq!(verified.key_id, signing_key(7).public_key().key_id());

    // Only for the package signed, and only under the key trusted.
    let mut changed = package.clone();
    let last = changed.len() - 2;
    changed[last] ^= 1;
    assert_eq!(
        evidence_signature::verify(&attestation, &changed, &trust_in(7), now),
        Err(AttestationRefusal::PackageMismatch)
    );
    assert_eq!(
        evidence_signature::verify(&attestation, &package, &trust_in(8), now),
        Err(AttestationRefusal::KeyUntrusted)
    );

    // One record, naming the public key and neither its alias nor content.
    let events = attested(sink.events());
    assert_eq!(events.len(), 1);
    let payload = &events[0].payload;
    assert_eq!(payload["run_id"], json!(run_id));
    assert_eq!(payload["public_key_id"], json!(verified.key_id));
    assert_eq!(payload["candidate_kind"], "publication");
    for member in ["policy_etag", "report_digest", "package_digest"] {
        assert!(payload[member].is_string(), "{member}");
    }
    let text = payload.to_string();
    assert!(!text.contains(ALIAS));
    assert!(!text.contains(&STANDARD.encode([7_u8; 32])));
}

#[tokio::test]
async fn nothing_a_caller_sends_is_signed() {
    let harness = signing("policy-evidence-attest-body").await;
    let router = &harness.runs.router;
    let (run_id, package) = stored_package(router).await;
    for body in [
        "{}".to_owned(),
        " ".to_owned(),
        json!({ "digest": format!("sha256:{}", "a".repeat(64)) }).to_string(),
        String::from_utf8(package).expect("a package is UTF-8"),
    ] {
        let refused = sign_with(router, exporter(), &run_id, Some(body)).await;
        assert_refused(
            refused,
            StatusCode::BAD_REQUEST,
            "policy_evidence_attestation_body_refused",
        )
        .await;
    }
    // A digest in place of a run id names no run.
    let digest = format!("sha256:{}", "a".repeat(64));
    assert_refused(
        sign(router, exporter(), &digest).await,
        StatusCode::NOT_FOUND,
        "policy_evidence_run_not_found",
    )
    .await;

    // Nor is a stored run that is not an evidence package.
    let not_a_package = store_run_with(
        harness.store.as_ref(),
        &owner_of(OWNER),
        EvidenceRunSections::default(),
    )
    .await;
    assert_eq!(harness.key.resolutions(), 0);
    let refused = sign(router, exporter(), &not_a_package).await;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(json_body(refused).await.get("signatures").is_none());
    assert!(attested(harness.runs.capture.events()).is_empty());
}

#[tokio::test]
async fn signing_needs_the_export_permission_and_everything_a_fetch_needs() {
    let harness = signing("policy-evidence-attest-permissions").await;
    let router = &harness.runs.router;
    let (run_id, _) = stored_package(router).await;

    assert_eq!(
        sign(router, None, &run_id).await.status(),
        StatusCode::UNAUTHORIZED
    );
    for (role, missing) in [
        ("evidence-reader", ADMIN_POLICY_READ_PERMISSION),
        ("export-only", ADMIN_POLICY_EVIDENCE_READ_PERMISSION),
        ("admin", ADMIN_POLICY_EVIDENCE_EXPORT_PERMISSION),
    ] {
        let refused = sign(router, Some(caller_as(OWNER, &[role])), &run_id).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{role}");
        assert_eq!(
            refused
                .extensions()
                .get::<middleware::decision::PolicyDecision>()
                .and_then(|decision| decision.permission.clone())
                .as_deref(),
            Some(missing),
            "{role}"
        );
    }
    // A section's own permission too: the export permission implies none.
    let with_analysis = store_run_with(
        harness.store.as_ref(),
        &owner_of(OWNER),
        EvidenceRunSections {
            analysis: true,
            ..EvidenceRunSections::default()
        },
    )
    .await;
    assert_eq!(
        sign(router, exporter(), &with_analysis).await.status(),
        StatusCode::FORBIDDEN
    );

    // Another principal's run is one nobody holds; an expired one is gone.
    assert_refused(
        sign(
            router,
            Some(caller_as("evidence-signer-other", &["exporter"])),
            &run_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "policy_evidence_run_not_found",
    )
    .await;
    expire_run(&harness.db.path, &run_id);
    assert_refused(
        sign(router, exporter(), &run_id).await,
        StatusCode::GONE,
        "policy_evidence_run_expired",
    )
    .await;
    assert_eq!(harness.key.resolutions(), 0, "the key is never read");
}

#[tokio::test]
async fn a_signing_failure_releases_nothing_and_leaves_the_run_to_sign_later() {
    let sink = audit::sink::tests::DurableCaptureSink::new();
    let audit_log = audit::AuditLog::new_required(
        Arc::new(sink.clone()) as Arc<dyn audit::AuditSink>,
        Duration::from_secs(2),
    );
    let harness = signing_with(
        "policy-evidence-attest-failure",
        audit_log,
        audit::sink::tests::CaptureSink::new(),
    )
    .await;
    let router = &harness.runs.router;
    let (run_id, package) = stored_package(router).await;

    // No material, material that is not one key, and more than one key.
    for material in [
        None,
        Some(b"not a key".to_vec()),
        Some([key_pem(7), key_pem(8)].concat()),
    ] {
        harness.key.set(material);
        assert_refused(
            sign(router, exporter(), &run_id).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "policy_evidence_signer_unavailable",
        )
        .await;
    }
    assert!(attested(sink.events()).is_empty());

    // Signed, but the signature cannot be recorded: withheld.
    harness.key.set(Some(key_pem(7)));
    sink.set(audit::sink::tests::DurableBehaviour::Refuse);
    assert_refused(
        sign(router, exporter(), &run_id).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "policy_evidence_audit_unavailable",
    )
    .await;

    // The run is untouched, and a rotated key signs without a restart.
    sink.set(audit::sink::tests::DurableBehaviour::Store);
    harness.key.set(Some(key_pem(8)));
    let response = sign(router, exporter(), &run_id).await;
    assert_eq!(response.status(), StatusCode::OK);
    let attestation = body_bytes(response).await;
    evidence_signature::verify(
        &attestation,
        &package,
        &trust_in(8),
        OffsetDateTime::now_utc(),
    )
    .expect("the rotated key's attestation should verify");
}

#[tokio::test]
async fn signatures_in_progress_are_bounded() {
    let harness = signing("policy-evidence-attest-bound").await;
    let router = &harness.runs.router;
    let (run_id, _) = stored_package(router).await;
    let closed = harness.key.gate.acquire().await.expect("the gate");
    let waiting: Vec<_> = (0..4)
        .map(|_| {
            let (router, run_id) = (router.clone(), run_id.clone());
            tokio::spawn(async move { sign(&router, exporter(), &run_id).await.status() })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.key.resolutions() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("four signatures should be waiting on the key");
    assert_refused(
        sign(router, exporter(), &run_id).await,
        StatusCode::TOO_MANY_REQUESTS,
        "policy_evidence_busy",
    )
    .await;
    drop(closed);
    for signature in waiting {
        assert_eq!(signature.await.expect("a signature"), StatusCode::OK);
    }
}

#[tokio::test]
async fn without_a_configured_key_a_run_stays_unsigned() {
    let db = TempDb::new("policy-evidence-attest-unconfigured");
    let store = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let signer = PolicyEvidenceSigner::configured(None, ScriptedKey::new(Some(key_pem(7))));
    let harness = runs_harness_with(Some(store), signer, audit_log, capture).await;
    let (run_id, _) = stored_package(&harness.router).await;
    assert_refused(
        sign(&harness.router, exporter(), &run_id).await,
        StatusCode::CONFLICT,
        "policy_evidence_signing_not_configured",
    )
    .await;
}

/// The published trust bundle schema and the verifier agree on what a
/// bundle is, as far as a schema can say.
#[test]
fn the_published_trust_schema_admits_what_the_verifier_reads() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../docs/schemas/policy-evidence-trust.v1.schema.json"
    ))
    .expect("the schema is JSON");
    let schema = jsonschema::validator_for(&schema).expect("the schema compiles");
    let key = signing_key(7).public_key();
    let bundle = |change: &dyn Fn(&mut Value)| {
        let mut value = json!({
            "schema_version": evidence_signature::TRUST_SCHEMA_VERSION,
            "max_attestation_age_days": 400,
            "keys": [{
                "key_id": key.key_id(),
                "algorithm": evidence_signature::ALGORITHM,
                "public_key": key.to_base64(),
                "status": "active",
            }],
        });
        change(&mut value);
        value
    };
    for (expected, value) in [
        (true, bundle(&|_| {})),
        (
            true,
            bundle(&|value| value["max_attestation_age_days"] = Value::Null),
        ),
        (
            true,
            bundle(&|value| {
                value["keys"][0]["status"] = json!("retired");
                value["keys"][0]["retired_at"] = json!("2026-12-23T00:00:00Z");
            }),
        ),
        (
            false,
            bundle(&|value| value["keys"][0]["status"] = json!("retired")),
        ),
        (
            false,
            bundle(&|value| value["keys"][0]["retired_at"] = json!("2026-12-23T00:00:00Z")),
        ),
        (
            false,
            bundle(&|value| value["keys"][0]["status"] = json!("trusted")),
        ),
        (
            false,
            bundle(&|value| value["keys"][0]["algorithm"] = json!("rsa")),
        ),
        (
            false,
            bundle(&|value| value["keys"][0]["public_key"] = json!("AAAA")),
        ),
        (
            false,
            bundle(&|value| value["max_attestation_age_days"] = json!(0)),
        ),
        (
            false,
            bundle(&|value| value["max_attestation_age_days"] = json!(36_501)),
        ),
        (false, bundle(&|value| value["keys"] = json!([]))),
        (false, bundle(&|value| value["note"] = json!("unknown"))),
        (
            false,
            bundle(&|value| value["schema_version"] = json!("policy-evidence-trust.v2")),
        ),
    ] {
        assert_eq!(schema.is_valid(&value), expected, "schema: {value}");
        assert_eq!(
            TrustBundle::parse(value.to_string().as_bytes()).is_ok(),
            expected,
            "verifier: {value}"
        );
    }
}

/// The guide states what a signature means in exactly the words every
/// attestation carries.
#[test]
fn the_documentation_carries_the_signature_limitation_verbatim() {
    assert!(include_str!("../../docs/policy-evidence.md").contains(evidence_signature::LIMITATION));
}
