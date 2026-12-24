//! The two routes over a memory store, held to the published document. The
//! stores' own behaviour is in `auth::admin_session` and
//! `storage::postgres_admin_sessions`.
use super::{
    admin_openapi_tests::{admin_openapi_document, admin_openapi_validator},
    *,
};
use crate::auth::admin_session::{
    tests::{cookie_headers, front, issue_across, Authority},
    AdminSessionConfig, AdminSessionStorage, AdminSessions, MemoryAdminSessionStore,
};

/// The document schemas only these two routes use.
pub(super) const SESSION_FAMILY_SCHEMAS: [&str; 4] = [
    "SignedInPeople",
    "SignedInPerson",
    "EndSessionsRequest",
    "EndedSessions",
];

const ISSUER: &str = "https://issuer.example.test";

fn new_sessions() -> Arc<AdminSessions> {
    let config = AdminSessionConfig {
        storage: AdminSessionStorage::StandaloneMemory,
        ttl: Duration::from_secs(60),
        idle_timeout: Duration::from_secs(60),
        max_entries: 8,
    };
    let store = Arc::new(MemoryAdminSessionStore::new(config.clone()));
    Arc::new(front(&Arc::new(Authority::default()), store, config))
}

fn router(sessions: Option<Arc<AdminSessions>>, audit: audit::AuditLog) -> Router {
    let policy = json!({
        "schema_version": "0.1.0", "default_action": "deny",
        "roles": {
            "reader": {"permissions": [ADMIN_PRINCIPALS_READ_PERMISSION]},
            "writer": {"permissions": [ADMIN_PRINCIPALS_WRITE_PERMISSION]}
        },
        "routes": []
    });
    Router::new()
        .route(
            PRINCIPAL_SESSIONS_ADMIN_ROUTE,
            get(principal_sessions_endpoint),
        )
        .route(
            PRINCIPAL_SESSIONS_END_ADMIN_ROUTE,
            post(principal_sessions_end_endpoint),
        )
        .with_state(PrincipalAdminState {
            directory: auth::PrincipalDirectory::disabled(),
            audit_query_store: None,
            discovery_store: None,
            rbac_state: Some(middleware::rbac::RbacState::new(
                parse_policy_body(policy.to_string().as_bytes()).expect("the policy parses"),
                Vec::new(),
                false,
                test_audit_log(),
            )),
            delegated_tokens: None,
            sessions,
            audit,
            client_ip_policy: client_ip::ClientIpPolicy::default(),
            max_body_size: 16 * 1024,
        })
}

fn caller(role: &str, auth_method: auth::AuthMethod) -> auth::Principal {
    let mut principal = test_principal(&[role]);
    principal.user_id = "operator".to_owned();
    principal.issuer = Some(ISSUER.to_owned());
    principal.auth_method = auth_method;
    principal
}

async fn ask(
    router: &Router,
    principal: Option<auth::Principal>,
    body: Option<&str>,
) -> (StatusCode, Value) {
    let (method, path) = match body {
        Some(_) => (Method::POST, PRINCIPAL_SESSIONS_END_ADMIN_ROUTE),
        None => (Method::GET, PRINCIPAL_SESSIONS_ADMIN_ROUTE),
    };
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body.unwrap_or_default().to_owned()))
        .unwrap();
    if let Some(principal) = principal {
        request.extensions_mut().insert(principal);
    }
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

fn assert_matches(schema: &str, body: &Value) {
    let document = admin_openapi_document();
    assert!(
        admin_openapi_validator(&document, schema).is_valid(body),
        "{schema} refuses {body}"
    );
}

#[tokio::test]
async fn a_reader_sees_who_is_signed_in_and_only_a_writer_ends_their_sessions() {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let sessions = new_sessions();
    let app = router(Some(Arc::clone(&sessions)), audit);
    let mut headers = Vec::new();
    for _ in 0..2 {
        let issued = issue_across(&sessions, &sessions, &http::HeaderMap::new())
            .await
            .unwrap();
        headers.push(cookie_headers(&issued));
    }

    let cookie = || caller("reader", auth::AuthMethod::Cookie);
    let writer = || caller("writer", auth::AuthMethod::Bearer);
    let (status, body) = ask(&app, Some(cookie()), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_matches("SignedInPeople", &body);
    assert_eq!(body["truncated"], false);
    assert_eq!(body["people"].as_array().unwrap().len(), 1);
    let person = &body["people"][0];
    assert_eq!(person["subject"], "operator");
    assert_eq!(person["issuer"], ISSUER);
    assert_eq!(person["sessions"], 2);
    assert_eq!(person["current"], true);
    // The same person asking with a token holds none of these sessions.
    let (_, body) = ask(&app, Some(caller("reader", auth::AuthMethod::Bearer)), None).await;
    assert_eq!(body["people"][0]["current"], false);

    let end = json!({"subject": "operator", "issuer": ISSUER}).to_string();
    assert_matches("EndSessionsRequest", &serde_json::from_str(&end).unwrap());
    for (principal, body, expected) in [
        (None, None, StatusCode::UNAUTHORIZED),
        (Some(writer()), None, StatusCode::FORBIDDEN),
        (None, Some(end.as_str()), StatusCode::UNAUTHORIZED),
        (Some(cookie()), Some(end.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, answer) = ask(&app, principal, body).await;
        assert_eq!(status, expected, "{answer}");
        assert_matches("AdminError", &answer);
    }
    let long = "s".repeat(auth::principal::MAX_PRINCIPAL_SUBJECT_BYTES + 1);
    for refused in [
        "".to_owned(),
        json!({"subject": "operator"}).to_string(),
        json!({"issuer": ISSUER}).to_string(),
        json!({"subject": "operator", "issuer": ISSUER, "all": true}).to_string(),
        json!({"subject": "", "issuer": ISSUER}).to_string(),
        json!({"subject": long, "issuer": ISSUER}).to_string(),
        json!({"subject": "oper\0ator", "issuer": ISSUER}).to_string(),
        json!({"subject": "operator", "issuer": long}).to_string(),
        json!({"subject": "operator", "issuer": "\0"}).to_string(),
    ] {
        let (status, _) = ask(&app, Some(writer()), Some(&refused)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused:.80}");
    }
    let (status, _) = ask(&app, Some(writer()), Some(&" ".repeat(17 * 1024))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (_, body) = ask(&app, Some(cookie()), None).await;
    assert_eq!(
        body["people"][0]["sessions"], 2,
        "a refusal changes nothing"
    );

    let (status, body) = ask(&app, Some(writer()), Some(&end)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({"ended": 2})));
    assert_matches("EndedSessions", &body);
    for headers in &headers {
        let value = sessions.credential(headers).unwrap();
        assert!(sessions
            .authenticate(&value, &Method::GET, headers)
            .await
            .is_err());
    }
    let (_, body) = ask(&app, Some(cookie()), None).await;
    assert_eq!(body, json!({"people": [], "truncated": false}));
    let (status, body) = ask(&app, Some(writer()), Some(&end)).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"ended": 0})));

    // The audit log hands events to its sink after the request was answered.
    tokio::time::timeout(Duration::from_secs(10), async {
        while capture.len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both requests should be recorded");
    let events = capture.events();
    assert_eq!(events.len(), 2, "one event for each accepted request");
    let event = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(event["event_type"], "admin_session.ended");
    assert_eq!(event["actor"]["user_id"], "operator");
    assert_eq!(event["payload"]["subject"], "operator");
    assert_eq!(event["payload"]["issuer"], ISSUER);
    assert_eq!(event["payload"]["ended"], 2);
    assert_eq!(event["payload"]["session_ids"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn without_a_session_mode_there_is_nothing_to_list_or_end() {
    let app = router(None, test_audit_log());
    let end = json!({"subject": "operator", "issuer": null}).to_string();
    for (role, body) in [("reader", None), ("writer", Some(end.as_str()))] {
        let principal = caller(role, auth::AuthMethod::Bearer);
        let (status, answer) = ask(&app, Some(principal), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            answer["error"],
            "admin sessions require ADMIN_SESSION_MODE to be configured"
        );
    }
}

/// The sessions end first, so an audit record that cannot be stored is told to
/// the caller rather than hidden behind a success.
#[tokio::test]
async fn an_unrecorded_change_is_not_reported_as_a_success() {
    let sink = audit::sink::tests::DurableCaptureSink::new();
    let audit = audit::AuditLog::new_required(
        Arc::new(sink.clone()) as Arc<dyn audit::AuditSink>,
        Duration::from_secs(2),
    );
    let sessions = new_sessions();
    let app = router(Some(Arc::clone(&sessions)), audit);
    issue_across(&sessions, &sessions, &http::HeaderMap::new())
        .await
        .unwrap();
    sink.set(audit::sink::tests::DurableBehaviour::Refuse);
    let end = json!({"subject": "operator", "issuer": ISSUER}).to_string();
    let writer = caller("writer", auth::AuthMethod::Bearer);
    let (status, body) = ask(&app, Some(writer), Some(&end)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body["error"],
        "the sessions were ended, but the audit record could not be stored"
    );
    assert!(sessions.people(1).await.unwrap().is_empty());
}
