#[test]
fn retired_development_key_is_never_trusted_even_with_a_new_id() {
    for modulus in [
        super::RETIRED_DEV_RSA_MODULUS.to_owned(),
        format!("{}==", super::RETIRED_DEV_RSA_MODULUS),
    ] {
        let key = serde_json::from_value(serde_json::json!({
            "kty": "RSA", "kid": "renamed", "n": modulus, "e": "AQAB"
        }))
        .expect("valid public JWK fixture");
        assert!(super::cached_decoding_key(key).is_none());
    }
}
use std::{
    collections::{HashMap, HashSet},
    io::ErrorKind,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};

use crate::egress::{EgressClient, EgressConfig};

use super::corpus::{NoDns, NoRevocation};
use super::*;

const KID: &str = "test-kid";
const TEST_PRIVATE_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCnhXdj9xmwS1xg
0FSkz/Czegzbs7x52/LjNeVoaKsKFiiZh2X6TfeNv9FBHlqaP4crN3ONOutajg2o
jVy2LqOlmX0oWOsu7s9x1SZoy18N5jtOw/knSsYDc4y6ir/0H/WNRf+qMZXo/ZGU
eDU0C2fONU0XXaGWD3ypaQeqClnSInMIIjpJ0gATyGPJVNuVgmdeYdkNBdmlOKrX
dsRg7UjAmt9WXgCm6w1MRAIeZJ6cTNhQ5cx0JBVZRxeNRcVDpXx+IW6QC+HWTcbr
GxGpNzC1AaY9q67VyV/nLypaLF2m4SyKrYbkf5azoyH7zkpvpb6mgJPjdYlhO5M8
dVHvbB81AgMBAAECggEAByEJ7KomYLdETiZvg7gJsUmfZHYorjLrCjpP8fqKVNqO
jcISV+2bfF/OYuwMxQWxFei9NSRtwaPL9wFVEbe4ZSK8DcyC7bNiBqEgilMlT20d
1wNGBiMLfDgdpA6ljpkRlRqGf9KuY4Tu/heDhBx8JW1lQ3pLlxw/nOIIXnckTWny
I5qOpk5XZ/QzJNC2ze0F2VsQ5RAGNdDG9vKHm5qeYHzgM1z9SOUMXsfPYOiXvdZP
BPa59BdP7cmXDVCuh12ZhpVnDErYtA9iPXqmoAah14JP4xKju5QIvavsQt9S8gB5
cxhAu4LmT9p1iOsKaDsG44gxUzmHS0bcuoIgFzDh4QKBgQDp3q9If/ZfZuu3+NPr
F/o36JvUY5SPnbYf1p5hSyBkVhTzKyGiYq7W0Lxs/RcOhw8YlfNfzqRNnhjmZhlE
FXpUCSXVSAtdC3MpCx2XimZltJ+TdIzajeWmh2Wx6SpJJek10UL2n6ht2BBALWyz
Dt2s709dVlxfYwHnZWBe4xxJTQKBgQC3X4prVHXcIKTyNyMS8cC/iMgbOu+Q58CF
VnBuRWsL96vzrHUgUcoYNTPbMOjm98Wzrk2roW+fnDMp0Y8ZusceKOVraihDifN2
yQ2H053ctC8YEvZeOE6JlDq+llAGnRv+113pmfZ51qNeVFcwdR5ujhAunnW7UC28
+IGqI3H5iQKBgQDik2iUP8zsbqTuLrb5K9iyM7xND1DNtsjMnbwBnKw8KR3Q3LeQ
QDUNT1tN6AFfhL++XQBVkLijrgiHpuDRklFaeyZZNJw1v7MJT4iS2XYNEOoNDLyt
vQ2BwelnbPMXvQ/soNlUYCfoi4xq8Nc/vqZLNepZDiMeEqi0iwXLyBIOfQKBgQCv
wF1to2TXF16gXCI8vQKNUO7h0mncS5Mk+QUHW3dO4BGpmegkkt+Mtik+czE2ddHB
9lSxJChVJSOQeC6cbXz8thu1COkQWn7Doc1bGoLaDsR4YWxKP9NeX3iyRGTtAdXc
OdTj2VH30rV/6nwqkIYbVgPCetPCNQWxccjtJc3OaQKBgHGijhVSMmlnGeAIiPmq
0hj0A9bv7QQz5M2TS+yuhQjHDJWa4Asic+AkgfOu5belhSDd13QCou1r8CcUc9uv
mu96vvRxLhwFLatFo4mL0WnOwBvMrR+5YwboH7Er4PBhmVJ2UKiQn8bNX3qdhVTp
O2gecI9QwDJNpm29J9wJB2F8
-----END PRIVATE KEY-----"#;
const TEST_PUBLIC_KEY: &str = r#"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAp4V3Y/cZsEtcYNBUpM/w
s3oM27O8edvy4zXlaGirChYomYdl+k33jb/RQR5amj+HKzdzjTrrWo4NqI1cti6j
pZl9KFjrLu7PcdUmaMtfDeY7TsP5J0rGA3OMuoq/9B/1jUX/qjGV6P2RlHg1NAtn
zjVNF12hlg98qWkHqgpZ0iJzCCI6SdIAE8hjyVTblYJnXmHZDQXZpTiq13bEYO1I
wJrfVl4ApusNTEQCHmSenEzYUOXMdCQVWUcXjUXFQ6V8fiFukAvh1k3G6xsRqTcw
tQGmPauu1clf5y8qWixdpuEsiq2G5H+Ws6Mh+85Kb6W+poCT43WJYTuTPHVR72wf
NQIDAQAB
-----END PUBLIC KEY-----"#;
const TEST_PUBLIC_KEY_N: &str = "p4V3Y_cZsEtcYNBUpM_ws3oM27O8edvy4zXlaGirChYomYdl-k33jb_RQR5amj-HKzdzjTrrWo4NqI1cti6jpZl9KFjrLu7PcdUmaMtfDeY7TsP5J0rGA3OMuoq_9B_1jUX_qjGV6P2RlHg1NAtnzjVNF12hlg98qWkHqgpZ0iJzCCI6SdIAE8hjyVTblYJnXmHZDQXZpTiq13bEYO1IwJrfVl4ApusNTEQCHmSenEzYUOXMdCQVWUcXjUXFQ6V8fiFukAvh1k3G6xsRqTcwtQGmPauu1clf5y8qWixdpuEsiq2G5H-Ws6Mh-85Kb6W-poCT43WJYTuTPHVR72wfNQ";
const TEST_PUBLIC_KEY_E: &str = "AQAB";
const TEST_EC_PRIVATE_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWTFfCGljY6aw3Hrt
kHmPRiazukxPLb6ilpRAewjW8nihRANCAATDskChT+Altkm9X7MI69T3IUmrQU0L
950IxEzvw/x5BMEINRMrXLBJhqzO9Bm+d6JbqA21YQmd1Kt4RzLJR1W+
-----END PRIVATE KEY-----"#;
const TEST_EC_PUBLIC_KEY_X: &str = "w7JAoU_gJbZJvV-zCOvU9yFJq0FNC_edCMRM78P8eQQ";
const TEST_EC_PUBLIC_KEY_Y: &str = "wQg1EytcsEmGrM70Gb53oluoDbVhCZ3Uq3hHMslHVb4";
const TEST_ED25519_PRIVATE_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGrD/e7uKYqSY4twDEsRfMMuLSrODf14dpTiTK6K1YI0
-----END PRIVATE KEY-----"#;
const TEST_ED25519_PUBLIC_KEY_X: &str = "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8";
const OTHER_PUBLIC_KEY: &str = r#"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw/aUzeUUmwEI8FZH92NP
GVGZMV+rP6qUJSiRXlRvaNzj6Pr0vn6NrZtyiAwixyGRkzzVeoCNVek1U1eBOliJ
AF64QSM/9n4lxNLS5IyC/hm5swMdVwF4HQkvMVAoH2dskDVEw3cGWd8wEG/O8R2o
Wlxz8TC7nQxW0Aq24Rt64qUfgD2Q5AqlI4Wysc+KkD57MsNems+Fsj/JdpttjP5R
D06N4uTKth9Tvy8REyk8gqnvUm80RsHMIMjTzFyH2pMxKGVZ8YkFqubhfhBYaMK1
Mqr96rIzKrhNTlduosMC0/W5cHRPnTk3eGcnFRa5QIJ/uLJcX8WT5pKzPiIAX4Tx
mQIDAQAB
-----END PUBLIC KEY-----"#;
const SECOND_TEST_PRIVATE_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqm28zt83mBdz5
RB35PpFl1fr/jZGrxd/Z6T0sbZt5HYtQlPzW8s1byvvqG7ZbobPPCRDEP/k/3P4P
0JzIAxr5WZJBw0NGdOYw50OkxsBvHd4CCPFkT94dufYLznnISvq4tQ+7ONinw8VD
W7FyrrDwR5gRtubLOZQNI+sc46djMkLp7Tuv0ByHzwIWe2SpTlYGFtVhVqwn6C2O
A4oXXlFGRGIiKemVCyLvTfnTurpv8znN4xiyOgt0a8exLK6gM0qLLL3EJFXNZmL8
Uo0qe9frNkHU/Yd0ifEURQJlQ+td6iAvd4ViYdCxWp6NUReOWelp1zn7OtSYFoA9
zz4jKA7TAgMBAAECggEAPrt8vkWdvjD1uepkIxvwlsOB0aoaoFDYKOZsigOboYNN
kMnX1qnc/R28V67s9PCWj1BEDAWB/wuhl+sbWyhZKMrYzrmf6S5e3iiLZPF4HOOc
mJ71M+9yOvgAEwNPIGkBnB1ntW4HrFh+FnCG5SZ7BT8uGYVpg9yeJd7JOwwypnRf
izVPVewengB4Gdw5MK89yMJobXfLeJbMqFS1lGSjXFFx+RxQmXhT5ewli7J6dEbU
YUqUVMnEMPthNH6gQdRDKs7E4kjDYWcluhcPDU/rcH1seqpCjpBm/rEwG0HbOUlj
/miYceXcpVBRKUHFoGvrXLjaSL4La0GLNoadDljJAQKBgQDw6NvwYMwlh9FXEVuZ
Qtxv0kjtpQ5iO8vBEySw/RfYdtSoBIb3fZj72oypRXm35QzgiK2CkGFA8Dk6UQf5
q893Ajz+giTbeUUQ7XirQ1VXulPqs/+/xN3t+Z1tYuU9sUZtTRUbRhYUEeU9Y6gn
mY8RPi4U+/c8kDJ4N5ILnV7GEwKBgQC1Szrz821idr9qG7SzXFOz7tX80DsFWwPp
x79Rr74dL1W9Ro3qJcx6g4NYFCDcvKVI41DvT5GFCDpuyCWtHB2TFSoizt3TqzFp
103gaWcf9fq+C91H8Wt9r2vUBZmGvQ54b+bQaFWGlJHuDaWifTixBwzzQ2CHrark
8g6Ad1GsQQKBgDOg48mvJPECG2X6bVP6FT3Nph1v2xZIVFFLZficNOkKBmb/mWEe
xJNs8eow3nX/m3PfNrgdcwo0sT8DMJ9cJ7kMfL/aakWyxo9rJQonAvorD2LkMnIJ
obonXYqcwB4piLtR4q0WpxKkBynR2q6p5RQ/7CZJHWIYUQiceCsPDcmLAoGAVHc2
gk5aGlQFHqTF7gMIJH8UR/Oka/xZuGQOKTreMq7JHaRvnjX6LOJ1IWZPYUirIWh3
XugNfpO01cR+eUbuKIbl2M3U4DeUkCF18SZqm6N5LW5NrKU4VZiTfncVbodK5KYO
Pe8+WbOCwgytrST2ctQ8HmK36L7rLjvwsb3l2YECgYEAyzwjQCVHQ3b+GnvQnpn7
C28AjWRJLUugro3S8LefVTyiyxMzu3F59gizsagiX2z7Jn96/cdiP7286w+jtLF5
3h13yp87g9/lSJG7nDwHendJVw4ZdqF5nJVfIfg9pvWYjUmEQJgVNBWwCTQRzjge
RowSUZV5FSmOGJ7JyROZ80k=
-----END PRIVATE KEY-----"#;
const SECOND_TEST_PUBLIC_KEY_N: &str = "qptvM7fN5gXc-UQd-T6RZdX6_42Rq8Xf2ek9LG2beR2LUJT81vLNW8r76hu2W6GzzwkQxD_5P9z-D9CcyAMa-VmSQcNDRnTmMOdDpMbAbx3eAgjxZE_eHbn2C855yEr6uLUPuzjYp8PFQ1uxcq6w8EeYEbbmyzmUDSPrHOOnYzJC6e07r9Ach88CFntkqU5WBhbVYVasJ-gtjgOKF15RRkRiIinplQsi703507q6b_M5zeMYsjoLdGvHsSyuoDNKiyy9xCRVzWZi_FKNKnvX6zZB1P2HdInxFEUCZUPrXeogL3eFYmHQsVqejVEXjlnpadc5-zrUmBaAPc8-IygO0w";
const SECOND_TEST_PUBLIC_KEY_E: &str = "AQAB";

#[derive(Debug)]
struct StaticRevocationStore {
    revoked: HashSet<String>,
}

#[async_trait::async_trait]
impl RevocationStore for StaticRevocationStore {
    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthError> {
        Ok(self.revoked.contains(jti))
    }
}

/// The key a revocation store is built under must be exactly the
/// issuer the validator stamps on its principals, in both the
/// configured-issuer and the provider-fallback shapes.
#[test]
fn provider_principal_issuer_matches_the_validator_boundary() {
    let mut cfg = JwtAuthConfig::from_config(&test_config(Some("https://jwks.example.test/keys")))
        .expect("a JWKS URL yields a JWT config");
    cfg.issuer = Some("https://issuer.example.test/".to_owned());
    assert_eq!(
        JwtValidator::provider_principal_issuer(&cfg, "workforce").expect("issuer"),
        "https://issuer.example.test",
        "a configured issuer is normalized exactly as the validator normalizes it"
    );
    let validator = JwtValidator::new_for_provider(cfg.clone(), "workforce", test_egress_client())
        .expect("validator");
    assert_eq!(
        validator.principal_issuer.as_deref(),
        Some("https://issuer.example.test")
    );

    cfg.issuer = None;
    assert_eq!(
        JwtValidator::provider_principal_issuer(&cfg, "work force").expect("issuer"),
        "provider:work%20force",
        "without a configured issuer the provider label is the boundary"
    );
    let validator =
        JwtValidator::new_for_provider(cfg, "work force", test_egress_client()).expect("validator");
    assert_eq!(
        validator.principal_issuer.as_deref(),
        Some("provider:work%20force")
    );
    assert_eq!(
        JwtValidator::issuer_boundary("https://issuer.example.test///").expect("boundary"),
        "https://issuer.example.test",
        "the operator command normalizes an issuer the same way"
    );
}

#[tokio::test]
async fn valid_rs256_token_returns_principal_with_default_roles() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("valid token should produce a principal");

    assert_eq!(principal.user_id, "user-123");
    assert_eq!(principal.email, Some("user@example.com".to_owned()));
    assert_eq!(principal.roles, vec!["admin", "member"]);
    assert_eq!(principal.session_id, "session-123");
    assert_eq!(principal.auth_method, AuthMethod::Bearer);
    assert_eq!(principal.issuer, None);
}

#[tokio::test]
async fn principal_carries_normalized_configured_issuer() {
    let issuer = "https://issuer.example.test/";
    let mut claims = base_claims();
    claims["iss"] = json!(issuer);
    let mut cfg = default_cfg();
    cfg.issuer = Some(issuer.to_owned());

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(
        principal.issuer.as_deref(),
        Some("https://issuer.example.test")
    );
}

#[tokio::test]
async fn configurable_roles_claim_extracts_groups_and_default_roles_stays_empty() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert("groups".to_owned(), json!(["team-a", "team-b"]));
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let mut groups_cfg = default_cfg();
    groups_cfg.roles_claim = "groups".to_owned();
    let groups_validator = validator(groups_cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let groups_principal = groups_validator
        .validate_session(&SessionCredential::Bearer(token.clone()))
        .await
        .expect("groups claim should validate");

    let roles_validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let roles_principal = roles_validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("default roles claim should validate");

    assert_eq!(groups_principal.roles, vec!["team-a", "team-b"]);
    assert!(roles_principal.roles.is_empty());
}

#[tokio::test]
async fn nested_roles_claim_path_extracts_realm_access_roles() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert(
        "realm_access".to_owned(),
        json!({"roles": ["admin", "member"]}),
    );

    let mut cfg = default_cfg();
    cfg.roles_claim = "realm_access.roles".to_owned();

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.roles, vec!["admin", "member"]);
}

#[tokio::test]
async fn dotted_literal_roles_claim_prefers_exact_auth0_style_key() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert(
        "https://myapp.example.com/roles".to_owned(),
        json!(["literal-admin", "literal-member"]),
    );
    object.insert(
        "https://myapp".to_owned(),
        json!({"example": {"com/roles": ["wrong-split-role"]}}),
    );

    let mut cfg = default_cfg();
    cfg.roles_claim = "https://myapp.example.com/roles".to_owned();

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.roles, vec!["literal-admin", "literal-member"]);
}

#[tokio::test]
async fn delimiter_roles_claim_splits_scope_string() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert("scope".to_owned(), json!("read write admin"));

    let mut cfg = default_cfg();
    cfg.roles_claim = "scope".to_owned();
    cfg.roles_claim_delimiter = Some(" ".to_owned());

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.roles, vec!["read", "write", "admin"]);
}

#[tokio::test]
async fn string_roles_claim_without_delimiter_returns_empty_roles() {
    let mut claims = base_claims();
    claims["roles"] = json!("admin member");

    let principal = principal_for_claims(claims, default_cfg()).await;

    assert!(principal.roles.is_empty());
}

#[tokio::test]
async fn malformed_nested_roles_claim_path_returns_empty_roles() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert("a".to_owned(), json!("not-object"));

    let mut cfg = default_cfg();
    cfg.roles_claim = "a.b.c".to_owned();

    let principal = principal_for_claims(claims, cfg).await;

    assert!(principal.roles.is_empty());
}

#[tokio::test]
async fn missing_nested_roles_claim_path_returns_empty_roles() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.remove("roles");
    object.insert("a".to_owned(), json!({"other": ["admin"]}));

    let mut cfg = default_cfg();
    cfg.roles_claim = "a.b.c".to_owned();

    let principal = principal_for_claims(claims, cfg).await;

    assert!(principal.roles.is_empty());
}

#[tokio::test]
async fn org_claim_unset_leaves_org_id_none() {
    let mut claims = base_claims();
    claims["org_id"] = json!("acme-corp");

    let principal = principal_for_claims(claims, default_cfg()).await;

    assert_eq!(principal.org_id, None);
}

#[tokio::test]
async fn flat_org_claim_extracts_org_id() {
    let mut claims = base_claims();
    claims["org_id"] = json!("acme-corp");

    let mut cfg = default_cfg();
    cfg.org_claim = Some("org_id".to_owned());

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.org_id, Some("acme-corp".to_owned()));
}

#[tokio::test]
async fn nested_org_claim_extracts_org_id() {
    let mut claims = base_claims();
    let object = claims.as_object_mut().expect("claims should be an object");
    object.insert("tenant".to_owned(), json!({"id": "acme-corp"}));

    let mut cfg = default_cfg();
    cfg.org_claim = Some("tenant.id".to_owned());

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.org_id, Some("acme-corp".to_owned()));
}

#[tokio::test]
async fn non_string_org_claim_leaves_org_id_none() {
    let mut claims = base_claims();
    claims["org_id"] = json!({"id": "acme-corp"});

    let mut cfg = default_cfg();
    cfg.org_claim = Some("org_id".to_owned());

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(principal.org_id, None);
}

/// The verified `scope` and `scp` claims become the principal's scope fact,
/// sorted and unique, and never its roles: the roles claim alone decides
/// those.
#[tokio::test]
async fn verified_scopes_are_captured_beside_the_roles_and_never_become_roles() {
    let mut claims = base_claims();
    claims["scope"] = json!("orders.write orders.read");
    claims["scp"] = json!(["orders.read", "reports.read"]);

    let principal = principal_for_claims(claims, default_cfg()).await;

    assert_eq!(
        principal.scopes,
        Some(vec![
            "orders.read".to_owned(),
            "orders.write".to_owned(),
            "reports.read".to_owned()
        ])
    );
    assert!(principal
        .roles
        .iter()
        .all(|role| !role.starts_with("orders.") && !role.starts_with("reports.")));

    // A token without either claim granted none, which is a verified fact.
    let principal = principal_for_claims(base_claims(), default_cfg()).await;
    assert_eq!(principal.scopes, Some(Vec::new()));
}

/// A scope claim past the bounds, or in a shape no scope claim has, still
/// authenticates: it simply yields no scope fact, so a scope matcher is
/// undetermined rather than handed a shortened list.
#[tokio::test]
async fn an_oversized_or_malformed_scope_claim_authenticates_without_a_scope_fact() {
    let too_many = (0..=crate::auth::principal::MAX_PRINCIPAL_SCOPES)
        .map(|index| format!("s{index}"))
        .collect::<Vec<_>>()
        .join(" ");
    for scope in [
        json!(too_many),
        json!("s".repeat(crate::auth::principal::MAX_PRINCIPAL_SCOPE_BYTES + 1)),
        json!({ "orders": "write" }),
        json!(["orders.write", 7]),
    ] {
        let mut claims = base_claims();
        claims["scope"] = scope;
        let principal = principal_for_claims(claims, default_cfg()).await;
        assert_eq!(principal.scopes, None);
    }
}

/// Only the claims the provider allowlists are captured, read with the same
/// exact-key-first resolution as every claim mapping; an allowlisted claim
/// the token lacks is verified absent, and one past the bounds is left out.
#[tokio::test]
async fn only_allowlisted_claims_are_captured_as_verified_facts() {
    let mut claims = base_claims();
    claims["department"] = json!("engineering");
    claims["amr"] = json!(["pwd", "mfa"]);
    claims["tier"] = json!("x".repeat(crate::auth::principal::MAX_VERIFIED_CLAIM_VALUE_BYTES + 1));
    claims["tenant"] = json!({ "region": "eu" });
    claims["unlisted"] = json!("never-captured");

    let mut cfg = default_cfg();
    cfg.verified_claims = ["amr", "department", "missing", "tenant.region", "tier"]
        .map(str::to_owned)
        .to_vec();

    let principal = principal_for_claims(claims, cfg).await;

    assert_eq!(
        principal.verified_claims,
        vec![
            crate::auth::VerifiedClaim {
                name: "amr".to_owned(),
                values: vec![json!("pwd"), json!("mfa")]
            },
            crate::auth::VerifiedClaim {
                name: "department".to_owned(),
                values: vec![json!("engineering")]
            },
            crate::auth::VerifiedClaim {
                name: "missing".to_owned(),
                values: Vec::new()
            },
            crate::auth::VerifiedClaim {
                name: "tenant.region".to_owned(),
                values: vec![json!("eu")]
            },
        ]
    );
    // Without an allowlist nothing is captured, whatever the token carries.
    let mut claims = base_claims();
    claims["department"] = json!("engineering");
    let principal = principal_for_claims(claims, default_cfg()).await;
    assert!(principal.verified_claims.is_empty());
}

#[tokio::test]
async fn email_is_lowercased() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let mut claims = base_claims();
    claims["email"] = json!("USER@EXAMPLE.COM");
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("valid token should produce a principal");

    assert_eq!(principal.email, Some("user@example.com".to_owned()));
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let mut claims = base_claims();
    claims["exp"] = json!(past_timestamp());
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("expired token should be rejected");

    assert_invalid_session(error, refusal::EXPIRED);
}

#[tokio::test]
async fn a_token_typed_as_something_else_is_not_a_credential() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let mut claims = base_claims();
    claims["exp"] = json!(future_timestamp());
    for (typ, accepted) in [
        (None, true),
        (Some("JWT"), true),
        (Some("at+jwt"), true),
        (Some("application/at+JWT"), true),
        (Some("logout+jwt"), false),
        (Some("secevent+jwt"), false),
        (Some("dpop+jwt"), false),
        (Some("oauth-authz-req+jwt"), false),
        (Some(""), false),
    ] {
        let mut header = Header::new(Algorithm::RS256);
        header.typ = typ.map(str::to_owned);
        header.kid = Some(KID.to_owned());
        let key = EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY.as_bytes())
            .expect("test RSA private key should parse");
        let token = encode(&header, &claims, &key).expect("test token should sign");
        let result = validator
            .validate_session(&SessionCredential::Bearer(token))
            .await;
        if accepted {
            result.unwrap_or_else(|error| panic!("{typ:?} should be accepted: {error}"));
        } else {
            assert_invalid_session(
                result.expect_err("another token type should be refused"),
                refusal::WRONG_TOKEN_TYPE,
            );
        }
    }
}

#[tokio::test]
async fn wrong_issuer_is_rejected() {
    let mut cfg = default_cfg();
    cfg.issuer = Some("https://expected.example.test/".to_owned());
    let validator = validator(cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let mut claims = base_claims();
    claims["iss"] = json!("https://other.example.test/");
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("wrong issuer should be rejected");

    assert_invalid_session(error, refusal::WRONG_ISSUER);
}

#[tokio::test]
async fn wrong_audience_is_rejected() {
    let mut cfg = default_cfg();
    cfg.audience = Some("expected-audience".to_owned());
    let validator = validator(cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let mut claims = base_claims();
    claims["aud"] = json!("other-audience");
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("wrong audience should be rejected");

    assert_invalid_session(error, refusal::WRONG_AUDIENCE);
}

#[tokio::test]
async fn missing_audience_is_rejected_when_audience_is_configured() {
    let mut cfg = default_cfg();
    cfg.audience = Some("expected-audience".to_owned());
    let validator = validator(cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("missing audience should be rejected when audience is configured");

    assert_invalid_session(error, refusal::unusable_claim("aud"));
}

#[tokio::test]
async fn missing_issuer_is_rejected_when_issuer_is_configured() {
    let mut cfg = default_cfg();
    cfg.issuer = Some("https://expected.example.test/".to_owned());
    let validator = validator(cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("missing issuer should be rejected when issuer is configured");

    assert_invalid_session(error, refusal::unusable_claim("iss"));
}

#[tokio::test]
async fn missing_issuer_and_audience_are_allowed_when_not_configured() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("missing issuer and audience should be allowed by default");

    assert_eq!(principal.user_id, "user-123");
}

#[tokio::test]
async fn resource_audience_is_required_when_validating_for_resource() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let resource = "https://gateway.example.test/mcp";

    let missing_audience = signed_token(base_claims(), TEST_PRIVATE_KEY);
    let missing_error = validator
        .validate_session_for_resource(&SessionCredential::Bearer(missing_audience), Some(resource))
        .await
        .expect_err("missing resource audience should be rejected");
    assert_invalid_session(missing_error, refusal::WRONG_RESOURCE);

    let mut wrong_claims = base_claims();
    wrong_claims["aud"] = json!("https://other-api.example.test");
    let wrong_error = validator
        .validate_session_for_resource(
            &SessionCredential::Bearer(signed_token(wrong_claims, TEST_PRIVATE_KEY)),
            Some(resource),
        )
        .await
        .expect_err("wrong resource audience should be rejected");
    assert_invalid_session(wrong_error, refusal::WRONG_RESOURCE);

    let mut matching_claims = base_claims();
    matching_claims["aud"] = json!(["https://other-api.example.test", resource]);
    let principal = validator
        .validate_session_for_resource(
            &SessionCredential::Bearer(signed_token(matching_claims, TEST_PRIVATE_KEY)),
            Some(resource),
        )
        .await
        .expect("matching resource audience should be accepted");

    assert_eq!(principal.user_id, "user-123");
}

#[tokio::test]
async fn bad_signature_is_rejected() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        OTHER_PUBLIC_KEY,
    );
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("bad signature should be rejected");

    assert_invalid_session(error, refusal::INVALID_SIGNATURE);
}

#[tokio::test]
async fn cookie_credential_is_rejected() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );

    let error = validator
        .validate_session(&SessionCredential::Cookie("session=abc".to_owned()))
        .await
        .expect_err("cookie credential should be rejected");

    assert_invalid_session(error, "jwt validator only supports bearer tokens");
    assert!(!validator.supports_cookie());
    assert!(validator.supports_bearer());
}

#[tokio::test]
async fn require_jti_rejects_missing_jti_and_allows_when_disabled() {
    let mut claims = base_claims();
    claims
        .as_object_mut()
        .expect("claims should be an object")
        .remove("jti");
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let mut require_jti_cfg = default_cfg();
    require_jti_cfg.require_jti = true;
    let require_jti_validator = validator(
        require_jti_cfg,
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let error = require_jti_validator
        .validate_session(&SessionCredential::Bearer(token.clone()))
        .await
        .expect_err("missing jti should be rejected when required");

    let optional_jti_validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let principal = optional_jti_validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("missing jti should be accepted when not required");

    assert_invalid_session(error, "missing jti");
    assert_eq!(principal.session_id, "-");
}

#[tokio::test]
async fn revoked_jti_is_rejected_and_noop_revocation_allows() {
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);
    let revoked = Arc::new(StaticRevocationStore {
        revoked: HashSet::from(["session-123".to_owned()]),
    });
    let revoked_validator = validator(default_cfg(), revoked, TEST_PUBLIC_KEY);

    let error = revoked_validator
        .validate_session(&SessionCredential::Bearer(token.clone()))
        .await
        .expect_err("revoked jti should be rejected");

    let noop_validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let principal = noop_validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("noop revocation store should allow the token");

    assert_invalid_session(error, "revoked_token");
    assert_eq!(principal.session_id, "session-123");
}

/// Every principal a validator reported as presenting a revoked credential, with the credential's
/// `jti`.
#[derive(Default)]
struct RecordingRevokedCredentials(std::sync::Mutex<Vec<(String, String, String)>>);

impl RevokedCredentialObserver for RecordingRevokedCredentials {
    fn credential_revoked(&self, issuer: &str, subject: &str, jti: &str) {
        self.0.lock().expect("observer lock").push((
            issuer.to_owned(),
            subject.to_owned(),
            jti.to_owned(),
        ));
    }
}

impl RecordingRevokedCredentials {
    fn reported(&self) -> Vec<(String, String, String)> {
        self.0.lock().expect("observer lock").clone()
    }
}

#[tokio::test]
async fn a_revoked_jti_reports_the_principal_it_names_and_nothing_else_does() {
    let mut cfg = default_cfg();
    cfg.issuer = Some("https://issuer.example.test/".to_owned());
    let observer = Arc::new(RecordingRevokedCredentials::default());
    let revoked = Arc::new(StaticRevocationStore {
        revoked: HashSet::from(["session-123".to_owned()]),
    });
    let refusing = validator(cfg, revoked.clone(), TEST_PUBLIC_KEY)
        .with_revoked_credential_observer(observer.clone());
    let mut claims = base_claims();
    claims["iss"] = json!("https://issuer.example.test/");

    let error = refusing
        .validate_session(&SessionCredential::Bearer(signed_token(
            claims.clone(),
            TEST_PRIVATE_KEY,
        )))
        .await
        .expect_err("a revoked jti is refused");
    assert_invalid_session(error, "revoked_token");
    // The validator's own issuer boundary, normalized, the token's subject and its jti.
    assert_eq!(
        observer.reported(),
        [(
            "https://issuer.example.test".to_owned(),
            "user-123".to_owned(),
            "session-123".to_owned()
        )]
    );

    // A token that is not on the denylist is accepted and reports nothing.
    let mut current = claims.clone();
    current["jti"] = json!("session-456");
    refusing
        .validate_session(&SessionCredential::Bearer(signed_token(
            current,
            TEST_PRIVATE_KEY,
        )))
        .await
        .expect("a current token is accepted");
    // Nor does a revoked jti under a signature the validator does not trust:
    // it never reaches the denylist, so it can name nobody.
    refusing
        .validate_session(&SessionCredential::Bearer(signed_token(
            claims,
            SECOND_TEST_PRIVATE_KEY,
        )))
        .await
        .expect_err("an untrusted signature is refused");
    assert_eq!(observer.reported().len(), 1);

    // Without a principal issuer a subject names nobody, so nothing is reported.
    let boundless_observer = Arc::new(RecordingRevokedCredentials::default());
    let boundless = validator(default_cfg(), revoked, TEST_PUBLIC_KEY)
        .with_revoked_credential_observer(boundless_observer.clone());
    let error = boundless
        .validate_session(&SessionCredential::Bearer(signed_token(
            base_claims(),
            TEST_PRIVATE_KEY,
        )))
        .await
        .expect_err("a revoked jti is refused");
    assert_invalid_session(error, "revoked_token");
    assert!(boundless_observer.reported().is_empty());
}

#[tokio::test]
async fn jwt_validator_is_usable_as_dyn_session_validator() {
    let validator: Arc<dyn SessionValidator> = Arc::new(validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    ));
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("dyn validator should validate the token");

    assert_eq!(principal.user_id, "user-123");
    assert_eq!(principal.auth_method, AuthMethod::Bearer);
}

#[test]
fn jwks_key_parses_rsa_key_with_rs256_algorithm() {
    let cached = cached_decoding_key(jwks_key(json!({
        "kty": "RSA",
        "kid": KID,
        "n": TEST_PUBLIC_KEY_N,
        "e": TEST_PUBLIC_KEY_E
    })))
    .expect("RSA key should parse");

    assert_eq!(cached.algorithm, Algorithm::RS256);
}

#[test]
fn jwks_key_parses_p256_ec_key_with_es256_algorithm() {
    let cached = cached_decoding_key(jwks_key(json!({
        "kty": "EC",
        "kid": KID,
        "crv": "P-256",
        "x": TEST_EC_PUBLIC_KEY_X,
        "y": TEST_EC_PUBLIC_KEY_Y
    })))
    .expect("P-256 EC key should parse");

    assert_eq!(cached.algorithm, Algorithm::ES256);
}

#[test]
fn jwks_key_parses_ed25519_okp_key_with_eddsa_algorithm() {
    let cached = cached_decoding_key(jwks_key(json!({
        "kty": "OKP",
        "kid": KID,
        "crv": "Ed25519",
        "x": TEST_ED25519_PUBLIC_KEY_X
    })))
    .expect("Ed25519 OKP key should parse");

    assert_eq!(cached.algorithm, Algorithm::EdDSA);
}

#[test]
fn jwks_key_skips_unsupported_or_incomplete_keys() {
    let unsupported_ec = jwks_key(json!({
        "kty": "EC",
        "kid": KID,
        "crv": "P-384",
        "x": TEST_EC_PUBLIC_KEY_X,
        "y": TEST_EC_PUBLIC_KEY_Y
    }));
    assert!(cached_decoding_key(unsupported_ec).is_none());

    for incomplete in [
        json!({
            "kty": "RSA",
            "kid": KID,
            "n": TEST_PUBLIC_KEY_N
        }),
        json!({
            "kty": "EC",
            "kid": KID,
            "crv": "P-256",
            "x": TEST_EC_PUBLIC_KEY_X
        }),
        json!({
            "kty": "OKP",
            "kid": KID,
            "crv": "Ed25519"
        }),
    ] {
        assert!(cached_decoding_key(jwks_key(incomplete)).is_none());
    }
}

#[tokio::test]
async fn unknown_kid_fetches_jwks_through_egress_and_validates_token() {
    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": KID,
            "use": "sig",
            "alg": "RS256",
            "n": TEST_PUBLIC_KEY_N,
            "e": TEST_PUBLIC_KEY_E
        }]
    })
    .to_string();
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("JWKS test server should bind");
    let addr = listener
        .local_addr()
        .expect("JWKS test server address should be available");
    let server = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("JWKS test server should accept one request");
        read_one_request(&stream).await;
        let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                jwks.len(),
                jwks
            );
        write_all(&stream, response.as_bytes()).await;
    });
    let mut cfg = default_cfg();
    cfg.jwks_url = format!("http://127.0.0.1:{}/.well-known/jwks.json", addr.port());
    let mut config = test_config(Some(&cfg.jwks_url));
    config.egress_deny_private_ips = false;
    let egress_config = EgressConfig::from_config(&config);

    assert!(config.egress_allowed_hosts.is_empty());
    assert!(egress_config.allowed_hosts.contains("127.0.0.1"));

    let egress_client =
        Arc::new(EgressClient::new(egress_config).expect("test egress client should build"));
    let validator = JwtValidator::new(cfg, egress_client).expect("validator should build");
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("JWKS-fetched key should validate the token");

    assert_eq!(principal.user_id, "user-123");
    assert_eq!(principal.email, Some("user@example.com".to_owned()));
    server.await.expect("JWKS test server task should finish");
}

/// A `kid` the issuer withdrew is refused once the key set is refreshed:
/// a successful fetch replaces the whole set, and a request past the
/// maximum key age refreshes before trusting anything.
#[tokio::test]
async fn a_kid_withdrawn_from_a_fresh_jwks_is_refused_once_the_key_set_ages_out() {
    let with_kid = json!({
        "keys": [{
            "kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256",
            "n": TEST_PUBLIC_KEY_N, "e": TEST_PUBLIC_KEY_E
        }]
    })
    .to_string();
    let without_kid = json!({
        "keys": [{
            "kty": "RSA", "kid": "rotated-kid", "use": "sig", "alg": "RS256",
            "n": TEST_PUBLIC_KEY_N, "e": TEST_PUBLIC_KEY_E
        }]
    })
    .to_string();
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("JWKS test server should bind");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        for body in [with_kid, without_kid] {
            let (stream, _) = listener.accept().await.expect("accept");
            read_one_request(&stream).await;
            let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            write_all(&stream, response.as_bytes()).await;
        }
    });
    let mut cfg = default_cfg();
    cfg.jwks_url = format!("http://127.0.0.1:{}/.well-known/jwks.json", addr.port());
    cfg.jwks_max_key_age = Duration::from_secs(60);
    let mut config = test_config(Some(&cfg.jwks_url));
    config.egress_deny_private_ips = false;
    let egress_client =
        Arc::new(EgressClient::new(EgressConfig::from_config(&config)).expect("egress client"));
    let validator = JwtValidator::new(cfg, egress_client).expect("validator should build");
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    validator
        .validate_session(&SessionCredential::Bearer(token.clone()))
        .await
        .expect("the key is live in the first key set");

    // The issuer withdraws the key; the local set ages past its bound.
    validator.age_key_set(Duration::from_secs(61)).await;
    let error = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect_err("a withdrawn kid must be refused after the refresh");
    assert!(
        matches!(&error, AuthError::InvalidSession(reason) if reason == "unknown kid"),
        "refused as an unknown kid, got {error:?}"
    );
    server.await.expect("both fetches were served");
}

/// The scheduled refresh keeps the set fresh without any request
/// missing a kid -- the property that makes a withdrawn key disappear
/// promptly rather than eventually.
#[tokio::test]
async fn the_scheduled_refresh_fetches_without_a_kid_miss() {
    let jwks = json!({
        "keys": [{
            "kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256",
            "n": TEST_PUBLIC_KEY_N, "e": TEST_PUBLIC_KEY_E
        }]
    })
    .to_string();
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("JWKS test server should bind");
    let addr = listener.local_addr().expect("address");
    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served = Arc::clone(&fetches);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            read_one_request(&stream).await;
            let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    jwks.len(),
                    jwks
                );
            write_all(&stream, response.as_bytes()).await;
            served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let mut cfg = default_cfg();
    cfg.jwks_url = format!("http://127.0.0.1:{}/.well-known/jwks.json", addr.port());
    let mut config = test_config(Some(&cfg.jwks_url));
    config.egress_deny_private_ips = false;
    let egress_client =
        Arc::new(EgressClient::new(EgressConfig::from_config(&config)).expect("egress client"));
    let validator = Arc::new(JwtValidator::new(cfg, egress_client).expect("validator"));
    let lifecycle = GatewayLifecycle::new();
    validator.spawn_background_refresh_for_test(Duration::from_millis(40), &lifecycle);

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        fetches.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the scheduler fetched repeatedly with no request in flight"
    );
    assert!(
        validator.keys_are_fresh().await,
        "the set is fresh without a kid miss"
    );
    server.abort();
}

#[test]
fn background_refresh_runs_at_half_the_key_age_but_never_below_the_demand_floor() {
    assert_eq!(
        background_refresh_interval(Duration::from_secs(300)),
        Duration::from_secs(150)
    );
    assert_eq!(
        background_refresh_interval(Duration::from_secs(4)),
        MIN_JWKS_REFRESH_INTERVAL
    );
    let jitter = refresh_jitter(Duration::from_secs(80));
    assert!(
        jitter <= Duration::from_secs(10),
        "jitter is at most an eighth"
    );
}

#[tokio::test]
async fn concurrent_first_use_shares_jwks_refresh_without_rejecting_valid_tokens() {
    const CONCURRENCY: usize = 50;
    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": KID,
            "use": "sig",
            "alg": "RS256",
            "n": TEST_PUBLIC_KEY_N,
            "e": TEST_PUBLIC_KEY_E
        }]
    })
    .to_string();
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("JWKS test server should bind");
    let addr = listener
        .local_addr()
        .expect("JWKS test server address should be available");
    let server = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("JWKS test server should accept one request");
        read_one_request(&stream).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                jwks.len(),
                jwks
            );
        write_all(&stream, response.as_bytes()).await;
    });
    let mut cfg = default_cfg();
    cfg.jwks_url = format!("http://127.0.0.1:{}/.well-known/jwks.json", addr.port());
    let egress_client = egress_client(HashSet::from(["127.0.0.1".to_owned()]), false);
    let validator =
        Arc::new(JwtValidator::new(cfg, egress_client).expect("validator should build"));
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);
    let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENCY));
    let mut validations = Vec::with_capacity(CONCURRENCY);

    for _ in 0..CONCURRENCY {
        let validator = Arc::clone(&validator);
        let token = token.clone();
        let barrier = Arc::clone(&barrier);
        validations.push(tokio::spawn(async move {
            barrier.wait().await;
            validator
                .validate_session(&SessionCredential::Bearer(token))
                .await
        }));
    }

    for validation in validations {
        let principal = validation
            .await
            .expect("validation task should complete")
            .expect("valid concurrent token should not be rejected");
        assert_eq!(principal.user_id, "user-123");
    }
    server.await.expect("JWKS test server task should finish");
}

#[tokio::test]
async fn es256_token_validates_with_ec_jwk() {
    let jwks = json!({
        "keys": [{
            "kty": "EC",
            "kid": KID,
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "x": TEST_EC_PUBLIC_KEY_X,
            "y": TEST_EC_PUBLIC_KEY_Y
        }]
    })
    .to_string();
    let (jwks_url, server) = jwks_server(jwks, 1).await;
    let egress_client = egress_client(HashSet::from(["127.0.0.1".to_owned()]), false);
    let validator =
        JwtValidator::new(jwt_cfg(&jwks_url), egress_client).expect("validator should build");
    let token = signed_token_with_key(
        base_claims(),
        Algorithm::ES256,
        EncodingKey::from_ec_pem(TEST_EC_PRIVATE_KEY.as_bytes())
            .expect("test EC private key should parse"),
    );

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("ES256 token should validate with EC JWK");

    assert_eq!(principal.user_id, "user-123");
    server.await.expect("JWKS test server task should finish");
}

#[tokio::test]
async fn eddsa_token_validates_with_okp_jwk() {
    let jwks = json!({
        "keys": [{
            "kty": "OKP",
            "kid": KID,
            "use": "sig",
            "alg": "EdDSA",
            "crv": "Ed25519",
            "x": TEST_ED25519_PUBLIC_KEY_X
        }]
    })
    .to_string();
    let (jwks_url, server) = jwks_server(jwks, 1).await;
    let egress_client = egress_client(HashSet::from(["127.0.0.1".to_owned()]), false);
    let validator =
        JwtValidator::new(jwt_cfg(&jwks_url), egress_client).expect("validator should build");
    let token = signed_token_with_key(
        base_claims(),
        Algorithm::EdDSA,
        EncodingKey::from_ed_pem(TEST_ED25519_PRIVATE_KEY.as_bytes())
            .expect("test Ed25519 private key should parse"),
    );

    let principal = validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("EdDSA token should validate with OKP JWK");

    assert_eq!(principal.user_id, "user-123");
    server.await.expect("JWKS test server task should finish");
}

#[tokio::test]
async fn chain_validates_tokens_from_two_real_jwt_providers() {
    let provider_a_jwks = jwks_response(TEST_PUBLIC_KEY_N, TEST_PUBLIC_KEY_E);
    let provider_b_jwks = jwks_response(SECOND_TEST_PUBLIC_KEY_N, SECOND_TEST_PUBLIC_KEY_E);
    let (provider_a_url, provider_a_server) = jwks_server(provider_a_jwks, 2).await;
    let (provider_b_url, provider_b_server) = jwks_server(provider_b_jwks, 2).await;
    let egress_client = egress_client(HashSet::from(["127.0.0.1".to_owned()]), false);
    let provider_a = jwt_cfg(&provider_a_url);
    let provider_b = jwt_cfg(&provider_b_url);
    let chain_b_then_a = crate::auth::ChainValidator::new(vec![
        Arc::new(JwtValidator::new(provider_b.clone(), Arc::clone(&egress_client)).unwrap())
            as Arc<dyn SessionValidator>,
        Arc::new(JwtValidator::new(provider_a.clone(), Arc::clone(&egress_client)).unwrap())
            as Arc<dyn SessionValidator>,
    ]);
    let chain_a_then_b = crate::auth::ChainValidator::new(vec![
        Arc::new(JwtValidator::new(provider_a, Arc::clone(&egress_client)).unwrap())
            as Arc<dyn SessionValidator>,
        Arc::new(JwtValidator::new(provider_b, egress_client).unwrap())
            as Arc<dyn SessionValidator>,
    ]);

    let mut provider_a_claims = base_claims();
    provider_a_claims["sub"] = json!("provider-a-user");
    let provider_a_token = signed_token(provider_a_claims, TEST_PRIVATE_KEY);
    let mut provider_b_claims = base_claims();
    provider_b_claims["sub"] = json!("provider-b-user");
    let provider_b_token = signed_token(provider_b_claims, SECOND_TEST_PRIVATE_KEY);

    let provider_a_principal = chain_b_then_a
        .validate_session(&SessionCredential::Bearer(provider_a_token))
        .await
        .expect("provider A token should validate through the chain");
    let provider_b_principal = chain_a_then_b
        .validate_session(&SessionCredential::Bearer(provider_b_token))
        .await
        .expect("provider B token should validate through the chain");

    assert_eq!(provider_a_principal.user_id, "provider-a-user");
    assert_eq!(provider_b_principal.user_id, "provider-b-user");
    provider_a_server
        .await
        .expect("provider A JWKS server task should finish");
    provider_b_server
        .await
        .expect("provider B JWKS server task should finish");
}

#[test]
fn from_config_returns_none_without_jwks_url() {
    let config = test_config(None);

    let validator = JwtValidator::from_config(&config, test_egress_client())
        .expect("validator construction should not fail");

    assert!(validator.is_none());
}

#[test]
fn from_config_builds_validator_when_jwks_url_is_set() {
    let config = test_config(Some("https://issuer.example.test/jwks.json"));

    let validator = JwtValidator::from_config(&config, test_egress_client())
        .expect("validator construction should not fail");

    assert!(validator.is_some());
}

#[test]
fn provider_constructor_uses_configured_issuer_or_provider_fallback() {
    let fallback = JwtValidator::new_for_provider(default_cfg(), "workforce", test_egress_client())
        .expect("validator should build");
    assert_eq!(
        fallback.principal_issuer.as_deref(),
        Some("provider:workforce")
    );

    let mut cfg = default_cfg();
    cfg.issuer = Some("https://idp.example/".to_owned());
    let configured = JwtValidator::new_for_provider(cfg, "workforce", test_egress_client())
        .expect("validator should build");
    assert_eq!(
        configured.principal_issuer.as_deref(),
        Some("https://idp.example")
    );
}

#[tokio::test]
async fn a_jwks_with_no_usable_keys_never_replaces_a_working_key_set() {
    // The document must actually be fetched and parsed for this to exercise
    // anything: an unreachable host is rejected by the egress allowlist
    // before any HTTP happens, which reaches the fetch-failure path instead
    // and would pass with the guard deleted.
    for degraded in [
        json!({ "keys": [] }).to_string(),
        // Parses, but nothing a decoding key can be built from: an
        // unsupported curve, and an otherwise-fine key with no kid.
        json!({ "keys": [
                { "kty": "EC", "kid": KID, "use": "sig", "alg": "ES384",
                  "crv": "P-384", "x": TEST_EC_PUBLIC_KEY_X, "y": TEST_EC_PUBLIC_KEY_Y },
                { "kty": "RSA", "use": "sig", "alg": "RS256",
                  "n": TEST_PUBLIC_KEY_N, "e": TEST_PUBLIC_KEY_E }
            ] })
        .to_string(),
    ] {
        let (jwks_url, server) = jwks_server(degraded, 1).await;
        let validator = JwtValidator::new_with_keys(
            jwt_cfg(&jwks_url),
            egress_client(HashSet::from(["127.0.0.1".to_owned()]), false),
            Arc::new(NoopRevocationStore),
            decoding_keys(TEST_PUBLIC_KEY),
        )
        .expect("validator should build");
        let token = signed_token(base_claims(), TEST_PRIVATE_KEY);
        validator
            .decode(&token)
            .await
            .expect("the seeded key set should decode");
        assert_eq!(validator.keys.read().await.len(), 1);

        // A document that parses to zero usable keys is an IdP fault, not a
        // successful fetch. Committing it would wipe the working key set and
        // stamp it fresh, rejecting every token as an unknown kid.
        let error = validator
            .fetch_jwks()
            .await
            .expect_err("a JWKS with no usable key must not be committed");
        assert!(matches!(error, AuthError::Upstream(_)));
        assert_eq!(
            validator.keys.read().await.len(),
            1,
            "the working key set must survive a degraded document"
        );
        validator
            .decode(&token)
            .await
            .expect("the retained keys keep serving inside their window");
        server.await.expect("JWKS test server should finish");
    }
}

#[tokio::test]
async fn a_not_yet_valid_token_is_rejected_until_its_nbf() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let mut claims = base_claims();
    // Well outside jsonwebtoken's default 60s leeway.
    claims["nbf"] = json!(future_timestamp());
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    let error = validator
        .decode(&token)
        .await
        .expect_err("a token presented before its nbf must be rejected");
    assert!(matches!(error, AuthError::InvalidSession(_)));

    // The same token, once its window has opened, is accepted.
    let mut claims = base_claims();
    claims["nbf"] = json!(past_timestamp());
    let token = signed_token(claims, TEST_PRIVATE_KEY);
    validator
        .decode(&token)
        .await
        .expect("a token inside its nbf window should decode");
}

/// How far each boundary case sits from its leeway edge. The validator
/// reads its own whole-second clock after the test has read one, so ten
/// seconds keeps every case on its side of the edge on a loaded runner.
const LEEWAY_EDGE_MARGIN_SECS: u64 = 10;

#[test]
fn an_exp_inside_the_leeway_is_accepted_and_one_past_it_is_rejected() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let key = test_decoding_key();
    let now = now_seconds();

    let mut claims = base_claims();
    claims["exp"] = json!(now - JWT_EXP_LEEWAY_SECS + LEEWAY_EDGE_MARGIN_SECS);
    validator
        .decode_with_key(&signed_token(claims, TEST_PRIVATE_KEY), &key)
        .expect("an exp that lapsed less than the leeway ago is still accepted");

    let mut claims = base_claims();
    claims["exp"] = json!(now - JWT_EXP_LEEWAY_SECS - LEEWAY_EDGE_MARGIN_SECS);
    let error = validator
        .decode_with_key(&signed_token(claims, TEST_PRIVATE_KEY), &key)
        .expect_err("an exp that lapsed more than the leeway ago is rejected");
    assert_invalid_session(error, refusal::EXPIRED);
}

#[test]
fn an_nbf_inside_the_leeway_is_accepted_and_one_past_it_is_rejected() {
    let validator = validator(
        default_cfg(),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let key = test_decoding_key();
    let now = now_seconds();

    let mut claims = base_claims();
    claims["nbf"] = json!(now + JWT_EXP_LEEWAY_SECS - LEEWAY_EDGE_MARGIN_SECS);
    validator
        .decode_with_key(&signed_token(claims, TEST_PRIVATE_KEY), &key)
        .expect("an nbf less than the leeway ahead is already accepted");

    let mut claims = base_claims();
    claims["nbf"] = json!(now + JWT_EXP_LEEWAY_SECS + LEEWAY_EDGE_MARGIN_SECS);
    let error = validator
        .decode_with_key(&signed_token(claims, TEST_PRIVATE_KEY), &key)
        .expect_err("an nbf more than the leeway ahead is rejected");
    assert_invalid_session(error, refusal::NOT_YET_VALID);
}

/// `exp` and `nbf` must be non-negative integers that fit a `u64`. Each
/// malformed spelling replaces an integer the validator accepts in the same
/// payload, so only its form can refuse it, and most are what a wrapping,
/// saturating, rounding or string-coercing parse would read as an accepted
/// instant. Every one is refused for its form, never as expired or early,
/// before the revocation store is asked and without a JWKS fetch.
#[tokio::test]
async fn malformed_numeric_exp_and_nbf_fail_closed_with_the_generic_error() {
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let revocation_calls = Arc::new(AtomicUsize::new(0));
    let egress = EgressClient::new_with_resolver(
        EgressConfig {
            allowed_hosts: HashSet::from(["issuer.example.test".to_owned()]),
            ..EgressConfig::default()
        },
        Arc::new(NoDns(Arc::clone(&dns_calls))),
    )
    .expect("test egress client should build");
    let validator = JwtValidator::new_with_keys(
        default_cfg(),
        Arc::new(egress),
        Arc::new(NoRevocation(Arc::clone(&revocation_calls))),
        decoding_keys(TEST_PUBLIC_KEY),
    )
    .expect("validator should build");
    let key = test_decoding_key();
    let now = now_seconds();

    for (claim, valid) in [("exp", now + 3600), ("nbf", now - 3600)] {
        let expected = [refusal::MALFORMED_TOKEN, refusal::unusable_claim(claim)];
        let token_with = |value: &str| {
            signed_raw_payload(&match claim {
                "exp" => format!(r#"{{"sub":"user-123","jti":"session-123","exp":{value}}}"#),
                _ => format!(
                    r#"{{"sub":"user-123","jti":"session-123","exp":{},"nbf":{value}}}"#,
                    now + 3600
                ),
            })
        };
        // The integer spelling of the same instant is accepted, so each
        // refusal below is the form's, not the instant's or the signer's.
        validator
            .decode_with_key(&token_with(&valid.to_string()), &key)
            .unwrap_or_else(|error| panic!("{claim} = {valid} should be accepted: {error:?}"));

        for form in malformed_numeric_dates(valid) {
            let token = token_with(&form);
            let error = validator
                .decode_with_key(&token, &key)
                .err()
                .unwrap_or_else(|| panic!("{claim} = {form} must be rejected"));
            assert!(
                matches!(&error, AuthError::InvalidSession(message) if expected.contains(&message.as_str())),
                "{claim} = {form}: {error:?}"
            );
            let error = validator
                .validate_session(&SessionCredential::Bearer(token))
                .await
                .err()
                .unwrap_or_else(|| panic!("{claim} = {form} must not authenticate"));
            assert!(
                matches!(&error, AuthError::InvalidSession(message) if expected.contains(&message.as_str())),
                "{claim} = {form}: {error:?}"
            );
        }
    }

    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);
    assert_eq!(revocation_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_aged_key_set_is_not_trusted_without_a_successful_refresh() {
    let validator = validator(
        jwt_cfg("https://unreachable.invalid/.well-known/jwks.json"),
        Arc::new(NoopRevocationStore),
        TEST_PUBLIC_KEY,
    );
    let token = signed_token(base_claims(), TEST_PRIVATE_KEY);

    // Seeded keys count as freshly fetched, so this decodes.
    validator
        .decode(&token)
        .await
        .expect("a fresh key set should decode");

    // Age the key set past its trust window. The kid is still cached, but a
    // cache hit alone must no longer be enough: without a refresh the
    // issuer could have withdrawn this key and we would never notice.
    *validator.keys_fetched_at.write().await =
        Some(Instant::now() - validator.cfg.jwks_max_key_age - Duration::from_secs(1));

    let error = validator
        .decode(&token)
        .await
        .expect_err("an aged key set must not be trusted when refresh fails");
    assert!(matches!(error, AuthError::Upstream(_)));
    assert!(
        !validator.keys.read().await.is_empty(),
        "the aged key set is retained for a later successful refresh, it is \
             simply no longer trusted"
    );
}

#[tokio::test]
async fn claims_at_the_principal_bounds_authenticate_and_one_past_them_do_not() {
    use crate::auth::principal::{
        MAX_PRINCIPAL_ROLES, MAX_PRINCIPAL_ROLE_BYTES, MAX_PRINCIPAL_SUBJECT_BYTES,
    };

    let roles = |count: usize, len: usize| vec!["r".repeat(len); count];

    let mut claims = base_claims();
    claims["sub"] = json!("u".repeat(MAX_PRINCIPAL_SUBJECT_BYTES));
    claims["roles"] = json!(roles(MAX_PRINCIPAL_ROLES, MAX_PRINCIPAL_ROLE_BYTES));
    let principal = principal_for_claims(claims, default_cfg()).await;
    assert_eq!(principal.user_id.len(), MAX_PRINCIPAL_SUBJECT_BYTES);
    assert_eq!(principal.roles.len(), MAX_PRINCIPAL_ROLES);

    for (claims, expected) in [
        (
            json!({"sub": "u".repeat(MAX_PRINCIPAL_SUBJECT_BYTES + 1)}),
            "principal claims out of bounds: subject longer than 4096 bytes",
        ),
        (
            json!({"roles": roles(MAX_PRINCIPAL_ROLES + 1, 1)}),
            "principal claims out of bounds: more than 256 roles",
        ),
        (
            json!({"roles": roles(1, MAX_PRINCIPAL_ROLE_BYTES + 1)}),
            "principal claims out of bounds: a role longer than 256 bytes",
        ),
        (
            json!({"roles": ["admin", ""]}),
            "principal claims out of bounds: an empty role",
        ),
    ] {
        let mut token_claims = base_claims();
        for (name, value) in claims.as_object().expect("object") {
            token_claims[name] = value.clone();
        }
        let validator = validator(
            default_cfg(),
            Arc::new(NoopRevocationStore),
            TEST_PUBLIC_KEY,
        );
        let error = validator
            .validate_session(&SessionCredential::Bearer(signed_token(
                token_claims,
                TEST_PRIVATE_KEY,
            )))
            .await
            .expect_err("a credential outside the principal bounds must be rejected");
        assert_invalid_session(error, expected);
    }
}

#[tokio::test]
async fn an_out_of_bounds_credential_is_refused_before_the_revocation_store_is_consulted() {
    #[derive(Debug)]
    struct CountingRevocation(AtomicUsize);

    #[async_trait::async_trait]
    impl RevocationStore for CountingRevocation {
        async fn is_revoked(&self, _jti: &str) -> Result<bool, AuthError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
    }

    let revocation = Arc::new(CountingRevocation(AtomicUsize::new(0)));
    let validator = validator(default_cfg(), revocation.clone(), TEST_PUBLIC_KEY);
    let mut claims = base_claims();
    claims["roles"] = json!(["admin", ""]);

    let error = validator
        .validate_session(&SessionCredential::Bearer(signed_token(
            claims,
            TEST_PRIVATE_KEY,
        )))
        .await
        .expect_err("an empty role is a malformed credential");

    assert_invalid_session(error, "principal claims out of bounds: an empty role");
    assert_eq!(revocation.0.load(Ordering::SeqCst), 0);
}

fn validator(
    cfg: JwtAuthConfig,
    revocation: Arc<dyn RevocationStore>,
    public_key: &str,
) -> JwtValidator {
    JwtValidator::new_with_keys(
        cfg,
        test_egress_client(),
        revocation,
        decoding_keys(public_key),
    )
    .expect("validator should build")
}

fn test_egress_client() -> Arc<EgressClient> {
    egress_client(HashSet::from(["issuer.example.test".to_owned()]), false)
}

fn egress_client(allowed_hosts: HashSet<String>, deny_private_ips: bool) -> Arc<EgressClient> {
    Arc::new(
        EgressClient::new(EgressConfig {
            allowed_hosts,
            deny_private_ips,
            ..EgressConfig::default()
        })
        .expect("test egress client should build"),
    )
}

fn decoding_keys(public_key: &str) -> HashMap<String, CachedDecodingKey> {
    HashMap::from([(
        KID.to_owned(),
        CachedDecodingKey {
            kid: KID.to_owned(),
            decoding_key: DecodingKey::from_rsa_pem(public_key.as_bytes())
                .expect("test RSA public key should parse"),
            algorithm: Algorithm::RS256,
        },
    )])
}

fn signed_token(claims: Value, private_key: &str) -> String {
    signed_token_with_key(
        claims,
        Algorithm::RS256,
        EncodingKey::from_rsa_pem(private_key.as_bytes())
            .expect("test RSA private key should parse"),
    )
}

fn signed_token_with_key(mut claims: Value, algorithm: Algorithm, key: EncodingKey) -> String {
    let mut header = Header::new(algorithm);
    header.kid = Some(KID.to_owned());
    claims
        .as_object_mut()
        .expect("claims should be an object")
        .entry("exp")
        .or_insert_with(|| json!(future_timestamp()));

    encode(&header, &claims, &key).expect("test token should sign")
}

/// Signs `payload` byte for byte, so a claim can carry number text that a
/// `serde_json::Value` would not round-trip: an exponent, a fraction, or an
/// integer past `u64::MAX`.
fn signed_raw_payload(payload: &str) -> String {
    let header = json!({"alg": "RS256", "typ": "JWT", "kid": KID}).to_string();
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let key = EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY.as_bytes())
        .expect("test RSA private key should parse");
    let signature = jsonwebtoken::crypto::sign(signing_input.as_bytes(), &key, Algorithm::RS256)
        .expect("test payload should sign");
    format!("{signing_input}.{signature}")
}

/// Malformed spellings of the NumericDate `valid`, each chosen so that a
/// lenient parse would read it as `valid` or as another instant at which
/// the token is still accepted: `-1` wraps to `u64::MAX` (an `exp` that
/// never lapses) and is in the past as a signed `nbf`; a fraction or an
/// exponent rounds or scales to about `valid`; a string coerces to it;
/// `null` reads as an absent `nbf`; `2^64` saturates to `u64::MAX` or
/// wraps to 0, and `2^64 + valid` wraps to `valid` itself.
fn malformed_numeric_dates(valid: u64) -> Vec<String> {
    let wraps_to_valid = (1_u128 << 64) + u128::from(valid);
    vec![
        "-1".to_owned(),
        format!("-{valid}"),
        format!("{valid}.5"),
        format!("{valid}.0"),
        format!("{}e1", valid / 10),
        format!("{}E1", valid / 10),
        format!("{}.{:09}e9", valid / 1_000_000_000, valid % 1_000_000_000),
        format!("\"{valid}\""),
        "null".to_owned(),
        (1_u128 << 64).to_string(),
        wraps_to_valid.to_string(),
    ]
}

fn test_decoding_key() -> CachedDecodingKey {
    decoding_keys(TEST_PUBLIC_KEY)
        .remove(KID)
        .expect("test key should be seeded under its kid")
}

fn jwks_key(value: Value) -> JwksKey {
    serde_json::from_value(value).expect("test JWK should deserialize")
}

fn base_claims() -> Value {
    json!({
        "sub": "user-123",
        "email": "User@Example.COM",
        "exp": future_timestamp(),
        "jti": "session-123",
        "roles": ["admin", "member"]
    })
}

fn default_cfg() -> JwtAuthConfig {
    JwtAuthConfig {
        jwks_url: "https://issuer.example.test/.well-known/jwks.json".to_owned(),
        issuer: None,
        audience: None,
        http_timeout: Duration::from_secs(1),
        jwks_max_key_age: Duration::from_secs(300),
        require_jti: false,
        roles_claim: "roles".to_owned(),
        roles_claim_delimiter: None,
        org_claim: None,
        verified_claims: Vec::new(),
    }
}

fn jwt_cfg(jwks_url: &str) -> JwtAuthConfig {
    JwtAuthConfig {
        jwks_url: jwks_url.to_owned(),
        ..default_cfg()
    }
}

async fn principal_for_claims(claims: Value, cfg: JwtAuthConfig) -> Principal {
    let validator = validator(cfg, Arc::new(NoopRevocationStore), TEST_PUBLIC_KEY);
    let token = signed_token(claims, TEST_PRIVATE_KEY);

    validator
        .validate_session(&SessionCredential::Bearer(token))
        .await
        .expect("valid token should produce a principal")
}

fn jwks_response(n: &str, e: &str) -> String {
    json!({
        "keys": [{
            "kty": "RSA",
            "kid": KID,
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e
        }]
    })
    .to_string()
}

async fn jwks_server(jwks: String, request_count: usize) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("JWKS test server should bind");
    let addr = listener
        .local_addr()
        .expect("JWKS test server address should be available");
    let server = tokio::spawn(async move {
        for _ in 0..request_count {
            let (stream, _) = listener
                .accept()
                .await
                .expect("JWKS test server should accept a request");
            read_one_request(&stream).await;
            let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    jwks.len(),
                    jwks
                );
            write_all(&stream, response.as_bytes()).await;
        }
    });

    (
        format!("http://127.0.0.1:{}/.well-known/jwks.json", addr.port()),
        server,
    )
}

fn test_config(jwks_url: Option<&str>) -> Config {
    Config {
        sources: std::sync::Arc::new([]),
        listen_addr: "127.0.0.1:0"
            .parse()
            .expect("test listen address should parse"),
        admin_listen_addr: None,
        grpc_listen_addr: None,
        grpc_max_concurrent_streams: crate::config::DEFAULT_GRPC_MAX_CONCURRENT_STREAMS,
        grpc_max_metadata_bytes: crate::config::DEFAULT_GRPC_MAX_METADATA_BYTES,
        tls_cert_files: None,
        tls_key_files: None,
        admin_tls_cert_files: None,
        admin_tls_key_files: None,
        tls_min_version: crate::config::DEFAULT_TLS_MIN_VERSION,
        tls_handshake_timeout_ms: crate::config::DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS,
        tls_max_concurrent_handshakes: crate::config::DEFAULT_TLS_MAX_CONCURRENT_HANDSHAKES,
        client_cert_auth: None,
        admin_client_cert_auth: None,
        admin_prefix: "/admin".to_owned(),
        admin_login_provider: None,
        admin_session: None,
        admin_login_pending_ttl_secs: crate::config::DEFAULT_ADMIN_LOGIN_PENDING_TTL_SECS,
        admin_login_pending_max_entries: crate::config::DEFAULT_ADMIN_LOGIN_PENDING_MAX_ENTRIES,
        admin_login_pending_max_per_ip: crate::config::DEFAULT_ADMIN_LOGIN_PENDING_MAX_PER_IP,
        admin_login_keyring: Vec::new(),
        rate_limit_keyring: Vec::new(),
        gateway_public_url: None,
        audit_log_file: None,
        audit_sqlite_path: None,
        audit_sqlite_retention_days: None,
        audit_chain_key_file: None,
        audit_successful_probes_metrics_only: false,
        shutdown_drain_delay_ms: crate::config::DEFAULT_SHUTDOWN_DRAIN_DELAY_MS,
        shutdown_timeout_ms: crate::config::DEFAULT_SHUTDOWN_TIMEOUT_MS,
        audit_drain_timeout_ms: crate::config::DEFAULT_AUDIT_DRAIN_TIMEOUT_MS,
        audit_durability: crate::config::DEFAULT_AUDIT_DURABILITY,
        audit_durability_timeout_ms: crate::config::DEFAULT_AUDIT_DURABILITY_TIMEOUT_MS,
        discovery_sqlite_path: None,
        discovery_endpoint_limit: crate::config::DEFAULT_DISCOVERY_ENDPOINT_LIMIT,
        discovery_projector_lease_ttl_ms: crate::config::DEFAULT_DISCOVERY_PROJECTOR_LEASE_TTL_MS,
        discovery_projector_poll_ms: crate::config::DEFAULT_DISCOVERY_PROJECTOR_POLL_MS,
        discovery_projector_batch: crate::config::DEFAULT_DISCOVERY_PROJECTOR_BATCH,
        principal_sqlite_path: None,
        connections_sqlite_path: None,
        connection_local_secret_keyring: Vec::new(),
        connection_vault_provider: crate::connections::vault_secret::VaultProviderConfig::default(),
        connection_gcp_provider: crate::connections::gcp_secret::GcpProviderConfig::default(),
        connection_azure_provider: crate::connections::azure_secret::AzureProviderConfig::default(),
        connection_aws_provider: crate::connections::aws_secret::AwsProviderConfig::default(),
        connection_kubernetes_provider:
            crate::connections::kubernetes_secret::KubernetesProviderConfig::default(),
        connection_secret_aliases: Vec::new(),
        connection_secrets_root: None,
        payload_capture_enabled: false,
        payload_capture_sample_rate: crate::config::DEFAULT_PAYLOAD_CAPTURE_SAMPLE_RATE,
        schema_mismatch_signal_threshold:
            crate::discovery::signals::DEFAULT_SCHEMA_MISMATCH_SIGNAL_THRESHOLD,
        error_rate_spike_signal_threshold:
            crate::discovery::signals::DEFAULT_ERROR_RATE_SPIKE_SIGNAL_THRESHOLD,
        principal_new_to_endpoint_signal_threshold:
            crate::discovery::signals::DEFAULT_PRINCIPAL_NEW_TO_ENDPOINT_SIGNAL_THRESHOLD,
        volume_outlier_signal_threshold:
            crate::discovery::signals::DEFAULT_VOLUME_OUTLIER_SIGNAL_THRESHOLD,
        rule_suggestion_baseline_window_hours:
            crate::discovery::suggestions::DEFAULT_RULE_SUGGESTION_BASELINE_WINDOW_HOURS,
        openapi_spec_path: None,
        policy_file: None,
        tools_file: None,
        bundle: None,
        host_inputs: Default::default(),
        policy_history_sqlite_path: None,
        policy_tests_required: false,
        policy_approval_required: false,
        policy_evidence_signing_key_alias: None,
        cors_allow_origins: Vec::new(),
        max_body_size: 1_048_576,
        max_request_path_bytes: crate::config::DEFAULT_MAX_REQUEST_PATH_BYTES,
        rate_limit_read_rps: 50.0,
        rate_limit_read_burst: 100,
        rate_limit_write_rps: 10.0,
        rate_limit_write_burst: 20,
        rate_limit_max_buckets: crate::config::DEFAULT_RATE_LIMIT_MAX_BUCKETS,
        rate_limit_bucket_ttl_ms: crate::config::DEFAULT_RATE_LIMIT_BUCKET_TTL_MS,
        trust_proxy_headers: false,
        trusted_proxy_cidrs: Vec::new(),
        rbac_exempt_paths: vec![
            "/health".to_owned(),
            "/version".to_owned(),
            "/metrics".to_owned(),
        ],
        validation_allowed_content_types: vec!["application/json".to_owned()],
        auth_enabled: true,
        auth_mode: crate::config::AuthMode::Required,
        auth_cookie_name: "session".to_owned(),
        auth_exempt_paths: vec![
            "/health".to_owned(),
            "/version".to_owned(),
            "/metrics".to_owned(),
        ],
        auth_providers: Vec::new(),
        jwt_jwks_url: jwks_url.map(str::to_owned),
        jwt_issuer: None,
        jwt_audience: None,
        jwt_jwks_timeout_ms: 2000,
        jwt_jwks_max_key_age_secs: 300,
        jwt_require_jti: false,
        roles_claim: "roles".to_owned(),
        service_token_sqlite_path: None,
        service_token_cache_ttl_ms: crate::config::DEFAULT_SERVICE_TOKEN_CACHE_TTL_MS,
        tool_runtime_queue_depth: crate::config::DEFAULT_TOOL_RUNTIME_QUEUE_DEPTH,
        tool_runtime_global_concurrency: crate::config::DEFAULT_TOOL_RUNTIME_GLOBAL_CONCURRENCY,
        tool_runtime_queue_timeout_ms: crate::config::DEFAULT_TOOL_RUNTIME_QUEUE_TIMEOUT_MS,
        tool_lease_ttl_ms: crate::config::DEFAULT_TOOL_LEASE_TTL_MS,
        cluster_heartbeat_ms: crate::config::DEFAULT_CLUSTER_HEARTBEAT_MS,
        cluster_member_stale_ms: crate::config::DEFAULT_CLUSTER_MEMBER_STALE_MS,
        cluster_maintenance_interval_ms: crate::config::DEFAULT_CLUSTER_MAINTENANCE_INTERVAL_MS,
        cluster_maintenance_lease_ttl_ms: crate::config::DEFAULT_CLUSTER_MAINTENANCE_LEASE_TTL_MS,
        readiness_probe_cache_ms: crate::config::DEFAULT_READINESS_PROBE_CACHE_MS,
        cluster_status_expose_hostnames: false,
        audit_postgres_retention_days: None,
        authority_events: Default::default(),
        tool_runtime_default_timeout_ms: crate::config::DEFAULT_TOOL_RUNTIME_DEFAULT_TIMEOUT_MS,
        csrf_enabled: true,
        csrf_cookie_name: "csrf_token".to_owned(),
        csrf_header_name: "x-csrf-token".to_owned(),
        csrf_cookie_domain: None,
        csrf_exempt_paths: vec![
            "/health".to_owned(),
            "/version".to_owned(),
            "/metrics".to_owned(),
        ],
        upstream_url: None,
        upstream_routes: Vec::new(),
        mcp_upstream_servers: Vec::new(),
        upstream_timeout_ms: None,
        upstream_response_idle_timeout_ms: None,
        upstream_connect_timeout_ms: None,
        egress_allowed_hosts: Vec::new(),
        egress_timeout_ms: 30_000,
        egress_response_idle_timeout_ms: 30_000,
        egress_connect_timeout_ms: 10_000,
        egress_max_response_bytes: 5_242_880,
        egress_max_request_body_bytes: 1_048_576,
        egress_nat64_prefixes: Vec::new(),
        egress_deny_private_ips: true,
        state_backend: crate::config::StateBackend::Sqlite,
        deployment_id: None,
        database: crate::config::DatabaseSettings::default(),
    }
}

fn future_timestamp() -> u64 {
    now_seconds() + 3600
}

fn past_timestamp() -> u64 {
    now_seconds() - 3600
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after Unix epoch")
        .as_secs()
}

fn assert_invalid_session(error: AuthError, expected: &str) {
    match error {
        AuthError::InvalidSession(message) => assert_eq!(message, expected),
        AuthError::Upstream(message) => {
            panic!("expected invalid session, got upstream error: {message}")
        }
    }
}

async fn read_one_request(stream: &TcpStream) {
    let mut buffer = [0; 1024];

    loop {
        stream
            .readable()
            .await
            .expect("test stream should become readable");

        match stream.try_read(&mut buffer) {
            Ok(_) => return,
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => panic!("failed to read test request: {err}"),
        }
    }
}

async fn write_all(stream: &TcpStream, bytes: &[u8]) {
    let mut written = 0;

    while written < bytes.len() {
        stream
            .writable()
            .await
            .expect("test stream should become writable");

        match stream.try_write(&bytes[written..]) {
            Ok(0) => panic!("test stream closed before response was written"),
            Ok(count) => written += count,
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => panic!("failed to write test response: {err}"),
        }
    }
}
