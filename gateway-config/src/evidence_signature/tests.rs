//! Vectors are built from a fixed package and seeds, then changed one thing
//! at a time. No private key is written down: each is derived from a
//! repeated byte.

use super::*;

const NOW: i64 = 1_798_000_000;

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).expect("a time")
}

/// The unencrypted PKCS#8 v1 PEM `openssl genpkey -algorithm ed25519` writes.
fn pem(seed: [u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", STANDARD.encode(der))
}

fn key(byte: u8) -> SigningKey {
    SigningKey::from_pkcs8_pem(pem([byte; 32]).as_bytes()).expect("a signing key")
}

fn package() -> Vec<u8> {
    canonical_json_bytes(&json!({
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "generated_at": "2026-12-20T00:00:00Z",
        "manifest": [{ "name": "report", "digest": format!("sha256:{}", "2".repeat(64)) }],
        "report": {
            "candidate_kind": "publication",
            "completeness": "complete",
            "publication": { "policy": {
                "etag": format!("\"sha256:{}\"", "1".repeat(64)),
                "semantic_digest": null,
            }},
        },
    }))
    .expect("canonical")
}

fn trust_entry(key: &SigningKey, status: &str) -> Value {
    json!({
        "key_id": key.public_key().key_id(),
        "algorithm": ALGORITHM,
        "public_key": key.public_key().to_base64(),
        "status": status,
    })
}

fn trust(keys: Vec<Value>) -> TrustBundle {
    parse_trust(&json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": keys }))
        .expect("a trust bundle")
}

fn parse_trust(value: &Value) -> Result<TrustBundle, TrustBundleError> {
    TrustBundle::parse(value.to_string().as_bytes())
}

fn attestation() -> Vec<u8> {
    key(7).attest(&package(), at(NOW)).expect("an attestation")
}

/// `attestation()` with its statement changed and signed again by `signer`.
fn resigned(signer: &SigningKey, change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let envelope = canonical_object(&attestation()).expect("canonical");
    let (_, payload, _, _) = envelope_parts(&envelope).expect("an envelope");
    let mut claimed = canonical_object(&payload).expect("a statement");
    change(&mut claimed);
    let payload = canonical_json_bytes(&claimed).expect("canonical");
    let signature = signer
        .pair
        .sign(&pre_authentication_encoding(PAYLOAD_TYPE, &payload));
    canonical_json_bytes(&json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": STANDARD.encode(&payload),
        "signatures": [{
            "keyid": signer.public.key_id(),
            "sig": STANDARD.encode(signature.as_ref()),
        }],
    }))
    .expect("canonical")
}

fn edited(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut envelope: Value = serde_json::from_slice(&attestation()).expect("JSON");
    change(&mut envelope);
    canonical_json_bytes(&envelope).expect("canonical")
}

fn check(attestation: &[u8]) -> Result<VerifiedAttestation, AttestationRefusal> {
    verify(
        attestation,
        &package(),
        &trust(vec![trust_entry(&key(7), "active")]),
        at(NOW),
    )
}

#[test]
fn a_trusted_key_verifies_exactly_the_package_it_signed() {
    let verified = check(&attestation()).expect("trusted");
    assert_eq!(verified.key_id, key(7).public_key().key_id());
    assert_eq!(verified.signed_at, "2026-12-23T04:26:40Z");
    // Ed25519 and the statement are deterministic.
    assert_eq!(attestation(), attestation());

    let mut other = package();
    let last = other.len() - 1;
    other[last - 1] ^= 1;
    for package in [other, b"{}".to_vec(), Vec::new()] {
        assert_eq!(
            verify(
                &attestation(),
                &package,
                &trust(vec![trust_entry(&key(7), "active")]),
                at(NOW)
            ),
            Err(AttestationRefusal::PackageMismatch)
        );
    }
}

#[test]
fn the_statement_is_in_toto_and_carries_the_limitation() {
    let envelope = canonical_object(&attestation()).expect("canonical");
    let (payload_type, payload, _, _) = envelope_parts(&envelope).expect("an envelope");
    assert_eq!(payload_type, "application/vnd.in-toto+json");
    let claimed = canonical_object(&payload).expect("a statement");
    assert_eq!(claimed["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(
        claimed["predicateType"],
        "https://greengateway.dev/policy-evidence/v1"
    );
    assert_eq!(
        claimed["subject"][0]["digest"]["sha256"],
        hex::encode(Sha256::digest(package()))
    );
    assert_eq!(claimed["subject"][1]["digest"]["sha256"], "1".repeat(64));
    assert_eq!(claimed["predicate"]["limitation"], LIMITATION);
}

/// The DSSE specification's own example of the encoding.
#[test]
fn the_pre_authentication_encoding_is_dsse_s() {
    assert_eq!(
        pre_authentication_encoding("http://example.com/HelloWorld", b"hello world"),
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    );
}

/// RFC 8032, section 7.1, test 1.
#[test]
fn a_known_seed_gives_its_published_public_key() {
    let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .expect("hex");
    let key = SigningKey::from_pkcs8_pem(pem(seed.try_into().expect("32 bytes")).as_bytes())
        .expect("a key");
    assert_eq!(
        hex::encode(key.public_key().0),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        PublicKey::from_base64(&key.public_key().to_base64()),
        Some(key.public_key())
    );
    assert_eq!(format!("{key:?}"), "SigningKey(<redacted>)");
}

#[test]
fn only_one_pkcs8_ed25519_private_key_signs() {
    let one = pem([7; 32]);
    for material in [
        String::new(),
        format!("{one}{one}"),
        one.replace("PRIVATE KEY", "PUBLIC KEY"),
        one.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
        // X25519, whose object identifier is one below Ed25519's.
        one.replace("AwBQYDK2Vw", "AwBQYDK2Vu"),
        format!("{PEM_BEGIN}\nAAAA\n{PEM_END}"),
    ] {
        assert_eq!(
            SigningKey::from_pkcs8_pem(material.as_bytes()).err(),
            Some(SigningKeyError)
        );
    }
}

#[test]
fn a_changed_payload_or_signature_is_refused() {
    let signature_of_another = {
        let other: Value = serde_json::from_slice(&resigned(&key(8), |_| ())).expect("an envelope");
        other["signatures"][0]["sig"].clone()
    };
    let payload_of_another = {
        let other: Value = serde_json::from_slice(&resigned(&key(7), |claimed| {
            claimed["predicate"]["completeness"] = json!("incomplete");
        }))
        .expect("an envelope");
        other["payload"].clone()
    };
    for changed in [
        edited(|envelope| envelope["signatures"][0]["sig"] = signature_of_another),
        edited(|envelope| envelope["signatures"][0]["sig"] = json!("")),
        edited(|envelope| envelope["payload"] = payload_of_another),
        // An unknown key ID, over a signature its embedded key did not make.
        edited(|envelope| envelope["signatures"][0]["keyid"] = json!(key(8).public_key().key_id())),
        edited(|envelope| {
            envelope["signatures"][0]["keyid"] = json!("https://keys.example/ed25519")
        }),
    ] {
        assert_eq!(check(&changed), Err(AttestationRefusal::SignatureInvalid));
    }
}

/// A trusted key signing something other than this package's statement is a
/// mismatch, whichever member differs.
#[test]
fn every_member_of_the_statement_is_checked() {
    let changes: [fn(&mut Value); 7] = [
        |claimed| claimed["subject"][0]["digest"]["sha256"] = json!("0".repeat(64)),
        |claimed| claimed["subject"][1]["digest"]["sha256"] = json!("0".repeat(64)),
        |claimed| claimed["predicate"]["package"]["manifest"] = json!([]),
        |claimed| claimed["predicate"]["completeness"] = json!("incomplete"),
        |claimed| claimed["predicate"]["limitation"] = json!("Certified compliant."),
        |claimed| claimed["predicate"]["signer"]["public_key"] = json!(key(8).public.to_base64()),
        |claimed| claimed["predicate"]["extra"] = json!(true),
    ];
    for change in changes {
        assert_eq!(
            check(&resigned(&key(7), change)),
            Err(AttestationRefusal::PackageMismatch)
        );
    }
}

#[test]
fn unknown_types_and_algorithms_are_refused_even_when_signed() {
    let unsupported: [fn(&mut Value); 3] = [
        |claimed| claimed["_type"] = json!("https://in-toto.io/Statement/v0.1"),
        |claimed| claimed["predicateType"] = json!("https://slsa.dev/provenance/v1"),
        |claimed| claimed["predicate"]["schema_version"] = json!("policy-evidence-attestation.v2"),
    ];
    for change in unsupported {
        assert_eq!(
            check(&resigned(&key(7), change)),
            Err(AttestationRefusal::UnsupportedType)
        );
    }
    assert_eq!(
        check(&edited(
            |envelope| envelope["payloadType"] = json!("application/json")
        )),
        Err(AttestationRefusal::UnsupportedType)
    );
    for algorithm in ["none", "ES256", "HS256", "Ed25519", ""] {
        assert_eq!(
            check(&resigned(&key(7), |claimed| {
                claimed["predicate"]["signer"]["algorithm"] = json!(algorithm)
            })),
            Err(AttestationRefusal::UnsupportedAlgorithm),
            "{algorithm}"
        );
    }
}

#[test]
fn an_unknown_rotated_or_revoked_key_is_never_trusted() {
    let attestation = attestation();
    let judge = |trust: &TrustBundle| verify(&attestation, &package(), trust, at(NOW));

    // The key the attestation carries does not vouch for itself.
    assert_eq!(
        judge(&trust(vec![trust_entry(&key(8), "active")])),
        Err(AttestationRefusal::KeyUntrusted)
    );
    assert_eq!(
        judge(&trust(vec![
            trust_entry(&key(8), "active"),
            trust_entry(&key(7), "revoked")
        ])),
        Err(AttestationRefusal::KeyRevoked)
    );
    let retired = |time: &str| {
        let mut entry = trust_entry(&key(7), "retired");
        entry["retired_at"] = json!(time);
        trust(vec![entry])
    };
    assert!(judge(&retired("2026-12-23T04:26:40Z")).is_ok());
    assert_eq!(
        judge(&retired("2026-12-23T04:26:39Z")),
        Err(AttestationRefusal::KeyRetired)
    );
}

#[test]
fn an_old_or_future_attestation_is_refused() {
    let bounded = parse_trust(&json!({
        "schema_version": TRUST_SCHEMA_VERSION,
        "max_attestation_age_days": 30,
        "keys": [trust_entry(&key(7), "active")],
    }))
    .expect("a trust bundle");
    let unbounded = trust(vec![trust_entry(&key(7), "active")]);
    let month = 30 * 24 * 60 * 60;
    for (bundle, offset, expected) in [
        (&bounded, month, None),
        (&bounded, month + 1, Some(AttestationRefusal::Expired)),
        (&unbounded, month * 100, None),
        (&unbounded, -300, None),
        (&unbounded, -301, Some(AttestationRefusal::Expired)),
    ] {
        assert_eq!(
            verify(&attestation(), &package(), bundle, at(NOW + offset)).err(),
            expected,
            "{offset}"
        );
    }
}

#[test]
fn a_malformed_envelope_is_refused_before_anything_is_verified() {
    let text = String::from_utf8(attestation()).expect("UTF-8");
    let repeated = text.replacen('{', "{\"payload\":\"AAAA\",", 1);
    let mut cases = vec![
        Vec::new(),
        b"[]".to_vec(),
        format!("{text}\n").into_bytes(),
        format!("\u{feff}{text}").into_bytes(),
        repeated.into_bytes(),
        // A gzip and a zip member: no archive is ever opened.
        vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0],
        b"PK\x03\x04../../etc/passwd".to_vec(),
        vec![b' '; MAX_ATTESTATION_BYTES + 1],
    ];
    let changes: [fn(&mut Value); 6] = [
        |envelope| envelope["signatures"] = json!([]),
        |envelope| {
            let one = envelope["signatures"][0].clone();
            envelope["signatures"] = json!([one, one]);
        },
        |envelope| envelope["signatures"][0]["cert"] = json!("https://keys.example/root.pem"),
        |envelope| envelope["url"] = json!("https://keys.example"),
        |envelope| envelope["payload"] = json!("%%%"),
        |envelope| envelope["payload"] = json!(STANDARD.encode(b"{ }")),
    ];
    cases.extend(changes.map(edited));
    for case in cases {
        assert_eq!(check(&case), Err(AttestationRefusal::Malformed));
    }
}

#[test]
fn an_inconsistent_trust_bundle_is_refused_whole() {
    let good = trust_entry(&key(7), "active");
    let with = |member: &str, value: Value| {
        let mut entry = good.clone();
        entry[member] = value;
        json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": [entry] })
    };
    for bundle in [
        json!({}),
        json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": [] }),
        json!({ "schema_version": "policy-evidence-trust.v2", "keys": [good] }),
        json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": [good, good] }),
        json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": [good], "url": "https://x" }),
        json!({ "schema_version": TRUST_SCHEMA_VERSION, "keys": [good], "max_attestation_age_days": 0 }),
        with("key_id", json!(key(8).public_key().key_id())),
        with("algorithm", json!("ES256")),
        with("public_key", json!("https://keys.example/key.pem")),
        with("status", json!("trusted")),
        with("status", json!("retired")),
        with("retired_at", json!("2026-12-23T00:00:00Z")),
        with("jku", json!("https://keys.example")),
    ] {
        assert_eq!(parse_trust(&bundle), Err(TrustBundleError), "{bundle}");
    }
    let repeated = format!(
        "{{\"schema_version\":\"{TRUST_SCHEMA_VERSION}\",\"keys\":[{good}],\"keys\":[{good}]}}"
    );
    assert_eq!(
        TrustBundle::parse(repeated.as_bytes()),
        Err(TrustBundleError)
    );
}

/// Only an evidence package with a known candidate can be attested: the
/// signer takes no other bytes.
#[test]
fn nothing_but_an_evidence_package_is_signed() {
    for bytes in [
        &b""[..],
        b"hello",
        b"{}",
        b"{\"schema_version\":\"policy-evidence.v1\"}",
        b"{\"schema_version\":\"other\",\"report\":{}}",
    ] {
        assert_eq!(key(7).attest(bytes, at(NOW)), Err(AttestError));
    }
}
