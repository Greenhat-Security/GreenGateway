//! Server contract tests use the existing disposable OIDC/JWKS fixtures. The
//! real HTTPS browser/IdP acceptance is admin-ui/tests/admin-session-live.spec.ts.
use super::*;
use axum::body::to_bytes;

const ORIGIN: &str = "https://management.example.test";
const PREFIX: &str = "/v1/operations";

fn request(
    method: Method,
    path: &str,
    cookies: &str,
    csrf: Option<&str>,
    origin: Option<&str>,
    body: Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookies)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(csrf) = csrf {
        builder = builder.header("x-ops-csrf", csrf);
    }
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn admin_session_oidc_contract_preserves_csrf_origins_prefix_and_listener_boundaries() {
    for split in [false, true] {
        let jwks_addr = spawn_test_jwks_server().await;
        let token_endpoint =
            spawn_mock_oidc_token_endpoint(Ipv4Addr::new(127, 0, 0, 2), None).await;
        let oidc = spawn_mock_oidc_discovery_endpoint(Some(token_endpoint.url.clone()));
        let access = signed_token_with_issuer("admin-operator", &["admin"], &oidc.issuer);
        token_endpoint.set_access_token(access.clone());
        let policy_body = json!({
            "schema_version":"0.1.0", "default_action":"deny",
            "roles":{"admin":{"permissions":["admin:status:read", "admin:policy:read"]}},
            "routes":[
                {"methods":["GET"], "path_prefix":format!("{PREFIX}/status"), "permission":"admin:status:read"},
                {"methods":["POST"], "path_prefix":format!("{PREFIX}/policy/validate"), "permission":"admin:policy:read"}
            ]
        });
        let policy = TempPolicyFile::new(&policy_body.to_string());
        let mut config = admin_oidc_login_config(&oidc.issuer);
        config.admin_prefix = "/operations".to_owned();
        config.admin_session = Some(auth::admin_session::AdminSessionConfig {
            storage: auth::admin_session::AdminSessionStorage::StandaloneMemory,
            ttl: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(60),
            max_entries: 8,
        });
        config.auth_providers[0].jwks_url =
            Some(format!("http://127.0.0.1:{}/jwks.json", jwks_addr.port()));
        config.auth_providers[0].redirect_uri = Some(format!("{ORIGIN}{PREFIX}/auth/callback"));
        config.policy_file = Some(policy.path.to_string_lossy().into_owned());
        config.gateway_public_url = Some("https://public.example.test/mcp".to_owned());
        config.csrf_cookie_name = "ops_csrf".to_owned();
        config.csrf_header_name = "x-ops-csrf".to_owned();
        config.egress_deny_private_ips = false;
        if split {
            config.admin_listen_addr = Some("127.0.0.1:0".parse().unwrap());
        }
        for route in ["login", "callback", "logout", "config", "session"] {
            config
                .auth_exempt_paths
                .push(format!("{PREFIX}/auth/{route}"));
            config
                .rbac_exempt_paths
                .push(format!("{PREFIX}/auth/{route}"));
        }
        let recorder = PrometheusBuilder::new().build_recorder();
        let capture = audit::sink::tests::CaptureSink::new();
        let audit_log =
            audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
        let apps = gateway_app_with_process_started_at(
            config,
            recorder.handle(),
            audit_log,
            test_audit_event_sender(),
            Instant::now(),
        )
        .unwrap();
        let (admin, data) = match apps.http {
            GatewayApp::Unified(router) => (router, None),
            GatewayApp::Split { admin, data } => (admin, Some(data)),
        };
        let discovery = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{PREFIX}/auth/config"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(discovery.status(), StatusCode::OK);
        assert_eq!(discovery.headers()[header::CACHE_CONTROL], "no-store");
        let metadata: Value =
            serde_json::from_slice(&to_bytes(discovery.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(
            metadata,
            json!({
                "bearer_completion": true,
                "admin_session": {
                    "storage":"standalone_memory", "completion_mode":"cookie",
                    "login_url":format!("{PREFIX}/auth/login"),
                    "completion_url":format!("{PREFIX}/auth/callback"),
                    "token_url":format!("{PREFIX}/auth/session"),
                    "logout_url":format!("{PREFIX}/auth/logout"),
                    "max_age_seconds":60
                }
            })
        );
        let version = data
            .as_ref()
            .unwrap_or(&admin)
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(version.status(), StatusCode::OK);
        let version: Value =
            serde_json::from_slice(&to_bytes(version.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(version["admin_session"]["storage"], "standalone_memory");
        assert_eq!(
            version["admin_session"]["logout_url"],
            format!("{PREFIX}/auth/logout")
        );
        let login = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{PREFIX}/auth/login"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::FOUND);
        let login_cookies = admin_oidc_cookies(&login);
        let csrf = login_cookies
            .split(';')
            .find_map(|pair| pair.trim().strip_prefix("ops_csrf="))
            .unwrap()
            .to_owned();
        let query = url_query_pairs(&Url::parse(&response_location(&login)).unwrap());
        token_endpoint.set_id_token(signed_admin_id_token(
            &oidc.issuer,
            "admin-ui",
            &query["nonce"],
        ));
        let completion =
            json!({"code":"generated-fixture-code", "state":query["state"], "mode":"cookie"});
        let denied = admin
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("{PREFIX}/auth/callback"),
                &login_cookies,
                None,
                Some(ORIGIN),
                completion.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(token_endpoint.requests().is_empty());
        let response = admin
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("{PREFIX}/auth/callback"),
                &login_cookies,
                Some(&csrf),
                Some(ORIGIN),
                completion,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let session_cookie = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find(|cookie| cookie.to_str().unwrap().contains("ggw-admin-session-"))
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        for attribute in ["__Host-", "HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
            assert!(session_cookie.contains(attribute));
        }
        // The CSRF token the session is bound to is set again with the
        // session's lifetime and the minted cookie's attributes, still
        // readable by page script.
        let csrf_cookies: Vec<_> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|cookie| cookie.to_str().unwrap().to_owned())
            .filter(|cookie| cookie.starts_with("ops_csrf="))
            .collect();
        assert_eq!(
            csrf_cookies,
            [format!(
                "ops_csrf={csrf}; Path=/; SameSite=Lax; Secure; Max-Age=60"
            )]
        );
        let cookies = format!(
            "{}; ops_csrf={csrf}",
            session_cookie.split(';').next().unwrap()
        );
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, json!({"authenticated":true, "expires_in":60}));
        let read = admin
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("{PREFIX}/status"),
                &cookies,
                None,
                None,
                Value::Null,
            ))
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        for (csrf_header, origin, expected) in [
            (None, Some(ORIGIN), StatusCode::FORBIDDEN),
            (Some("wrong"), Some(ORIGIN), StatusCode::FORBIDDEN),
            (
                Some(csrf.as_str()),
                Some("https://other.example.test"),
                StatusCode::FORBIDDEN,
            ),
            (Some(csrf.as_str()), Some(ORIGIN), StatusCode::OK),
        ] {
            let response = admin
                .clone()
                .oneshot(request(
                    Method::POST,
                    &format!("{PREFIX}/policy/validate"),
                    &cookies,
                    csrf_header,
                    origin,
                    policy_body.clone(),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        // A pair that agrees with itself, but is not the one the session was
        // issued with, is refused as a CSRF failure before the handler.
        let unbound_cookies = format!(
            "{}; ops_csrf=unbound-fixture-token",
            session_cookie.split(';').next().unwrap()
        );
        let unbound = admin
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("{PREFIX}/policy/validate"),
                &unbound_cookies,
                Some("unbound-fixture-token"),
                Some(ORIGIN),
                policy_body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(unbound.status(), StatusCode::FORBIDDEN);
        let unbound: Value =
            serde_json::from_slice(&to_bytes(unbound.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(unbound, json!({"error": "csrf token missing or invalid"}));
        assert_eventually(Duration::from_secs(1), || {
            capture.events().iter().any(|event| {
                event.event_type == "auth.failure"
                    && event.payload["reason"] == "admin_session_csrf_unbound"
            })
        });
        // Reading needs no CSRF token, so the session still reads under the
        // other cookie.
        let read = admin
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("{PREFIX}/status"),
                &unbound_cookies,
                None,
                None,
                Value::Null,
            ))
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        for path in ["/mcp", "/v1/operations/unregistered"] {
            let response = admin
                .clone()
                .oneshot(request(
                    Method::GET,
                    path,
                    &cookies,
                    None,
                    None,
                    Value::Null,
                ))
                .await
                .unwrap();
            assert!(!response.status().is_success());
        }
        if let Some(data) = data {
            let response = data
                .clone()
                .oneshot(request(
                    Method::GET,
                    &format!("{PREFIX}/status"),
                    &cookies,
                    None,
                    None,
                    Value::Null,
                ))
                .await
                .unwrap();
            assert!(!response.status().is_success());
            let response = data
                .oneshot(
                    Request::builder()
                        .uri(format!("{PREFIX}/auth/config"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        let denied = admin
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("{PREFIX}/auth/logout"),
                &cookies,
                None,
                Some(ORIGIN),
                Value::Null,
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        for csrf_header in [None, Some("wrong")] {
            let denied = admin
                .clone()
                .oneshot(request(
                    Method::POST,
                    &format!("{PREFIX}/auth/callback"),
                    &cookies,
                    csrf_header,
                    Some(ORIGIN),
                    json!({"mode":"cookie", "completion_code":"unused-fixture"}),
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }
        assert_eventually(Duration::from_secs(1), || {
            capture
                .events()
                .iter()
                .filter(|event| {
                    event.event_type == "admin_login.transaction"
                        && event.payload["reason"] == "csrf_rejected"
                })
                .count()
                == 4
        });
        let csrf_events: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|event| {
                event.event_type == "admin_login.transaction"
                    && event.payload["reason"] == "csrf_rejected"
            })
            .collect();
        assert_eq!(
            csrf_events
                .iter()
                .filter(|event| event.payload["phase"] == "completion")
                .count(),
            3
        );
        assert_eq!(
            csrf_events
                .iter()
                .filter(|event| event.payload["phase"] == "logout")
                .count(),
            1
        );
        for event in csrf_events {
            assert_eq!(event.payload.as_object().unwrap().len(), 3);
            assert_eq!(event.payload["outcome"], "denied");
            assert!(event.actor.is_none());
            assert!(!serde_json::to_string(&event).unwrap().contains(&access));
            assert!(!serde_json::to_string(&event).unwrap().contains(&csrf));
        }
        let logout = admin
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PREFIX}/auth/logout"))
                    .header(header::COOKIE, &cookies)
                    .header("x-ops-csrf", &csrf)
                    .header(header::ORIGIN, ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        let cleared = logout
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find(|cookie| cookie.to_str().unwrap().contains("ggw-admin-session-"))
            .unwrap()
            .to_str()
            .unwrap();
        for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=0"] {
            assert!(cleared.contains(attribute));
        }
        let rejected = admin
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("{PREFIX}/status"),
                &cookies,
                None,
                None,
                Value::Null,
            ))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        let bearer = admin
            .oneshot(
                Request::builder()
                    .uri(format!("{PREFIX}/status"))
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bearer.status(),
            StatusCode::OK,
            "local logout does not revoke automation bearer tokens at the issuer"
        );
        oidc.finish();
        token_endpoint.abort();
    }
}

#[tokio::test]
async fn admin_session_discovery_is_absent_when_mode_is_disabled() {
    let jwks_addr = spawn_test_jwks_server().await;
    let oidc = spawn_mock_oidc_discovery_endpoint(None);
    let mut config = admin_oidc_login_config(&oidc.issuer);
    config.admin_prefix = "/operations".to_owned();
    config.auth_providers[0].jwks_url =
        Some(format!("http://127.0.0.1:{}/jwks.json", jwks_addr.port()));
    config.auth_providers[0].redirect_uri = Some(format!("{ORIGIN}{PREFIX}/auth/callback"));
    let router = admin_oidc_login_router_from_config(config);
    let version = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(version.status(), StatusCode::OK);
    let metadata: Value =
        serde_json::from_slice(&to_bytes(version.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(metadata["admin_login_configured"], true);
    assert!(metadata.get("admin_session").is_none());
    let bearer = signed_token_with_issuer("admin-operator", &["admin"], &oidc.issuer);
    let response = router
        .oneshot(
            Request::builder()
                .uri(format!("{PREFIX}/auth/config"))
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    oidc.finish();
}

/// Cluster mode's store rides the PostgreSQL pending-login seed. Without it
/// startup fails; it never falls back to a process-local map.
#[test]
fn the_cluster_session_store_never_falls_back_to_process_memory() {
    let mut config = auth::admin_session::AdminSessionConfig {
        storage: auth::admin_session::AdminSessionStorage::ClusterPostgres,
        ttl: Duration::from_secs(60),
        idle_timeout: Duration::from_secs(60),
        max_entries: 8,
    };
    let refused = admin_session_store(&config, None)
        .err()
        .expect("no cluster store without the PostgreSQL seed");
    assert!(refused
        .to_string()
        .contains("cluster_postgres requires the PostgreSQL session store"));
    config.storage = auth::admin_session::AdminSessionStorage::StandaloneMemory;
    assert!(admin_session_store(&config, None).is_ok());
}

/// The admin session routes refuse an `Idempotency-Key` too (issue #425): a
/// key is honoured or refused on every admin mutation, and neither login
/// completion nor logout honours one. A keyed completion is `400
/// idempotency_key_unsupported` before the handler runs, so the identity
/// provider is never asked and no session is minted; a keyed logout is `400`
/// and the session stays live. Without the header both work as before.
#[tokio::test]
async fn the_admin_session_routes_refuse_an_idempotency_key_and_change_nothing() {
    let jwks_addr = spawn_test_jwks_server().await;
    let token_endpoint = spawn_mock_oidc_token_endpoint(Ipv4Addr::new(127, 0, 0, 2), None).await;
    let oidc = spawn_mock_oidc_discovery_endpoint(Some(token_endpoint.url.clone()));
    let access = signed_token_with_issuer("admin-operator", &["admin"], &oidc.issuer);
    token_endpoint.set_access_token(access);
    let policy_body = json!({
        "schema_version":"0.1.0", "default_action":"deny",
        "roles":{"admin":{"permissions":["admin:status:read"]}},
        "routes":[
            {"methods":["GET"], "path_prefix":format!("{PREFIX}/status"), "permission":"admin:status:read"}
        ]
    });
    let policy = TempPolicyFile::new(&policy_body.to_string());
    let mut config = admin_oidc_login_config(&oidc.issuer);
    config.admin_prefix = "/operations".to_owned();
    config.admin_session = Some(auth::admin_session::AdminSessionConfig {
        storage: auth::admin_session::AdminSessionStorage::StandaloneMemory,
        ttl: Duration::from_secs(60),
        idle_timeout: Duration::from_secs(60),
        max_entries: 8,
    });
    config.auth_providers[0].jwks_url =
        Some(format!("http://127.0.0.1:{}/jwks.json", jwks_addr.port()));
    config.auth_providers[0].redirect_uri = Some(format!("{ORIGIN}{PREFIX}/auth/callback"));
    config.policy_file = Some(policy.path.to_string_lossy().into_owned());
    config.gateway_public_url = Some("https://public.example.test/mcp".to_owned());
    config.csrf_cookie_name = "ops_csrf".to_owned();
    config.csrf_header_name = "x-ops-csrf".to_owned();
    config.egress_deny_private_ips = false;
    for route in ["login", "callback", "logout", "config", "session"] {
        config
            .auth_exempt_paths
            .push(format!("{PREFIX}/auth/{route}"));
        config
            .rbac_exempt_paths
            .push(format!("{PREFIX}/auth/{route}"));
    }
    let apps = gateway_app_with_process_started_at(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        test_audit_log(),
        test_audit_event_sender(),
        Instant::now(),
    )
    .unwrap();
    let GatewayApp::Unified(admin) = apps.http else {
        panic!("expected a unified router");
    };
    let key = crate::auth::tokens::test_revoke_operation_id(9).to_string();
    let keyed = |mut request: Request<Body>| {
        request
            .headers_mut()
            .insert("idempotency-key", key.parse().unwrap());
        request
    };
    let refused_for_the_key = |response: Response| async move {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["reason"], IDEMPOTENCY_KEY_UNSUPPORTED_REASON);
    };

    let login = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{PREFIX}/auth/login"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::FOUND);
    let login_cookies = admin_oidc_cookies(&login);
    let csrf = login_cookies
        .split(';')
        .find_map(|pair| pair.trim().strip_prefix("ops_csrf="))
        .unwrap()
        .to_owned();
    let query = url_query_pairs(&Url::parse(&response_location(&login)).unwrap());
    token_endpoint.set_id_token(signed_admin_id_token(
        &oidc.issuer,
        "admin-ui",
        &query["nonce"],
    ));
    let completion =
        json!({"code":"generated-fixture-code", "state":query["state"], "mode":"cookie"});
    let completion_request = || {
        request(
            Method::POST,
            &format!("{PREFIX}/auth/callback"),
            &login_cookies,
            Some(&csrf),
            Some(ORIGIN),
            completion.clone(),
        )
    };

    // A keyed completion reaches neither the handler nor the provider, and
    // mints no session.
    let response = admin
        .clone()
        .oneshot(keyed(completion_request()))
        .await
        .unwrap();
    assert!(response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .all(|cookie| !cookie.to_str().unwrap().contains("ggw-admin-session-")));
    refused_for_the_key(response).await;
    assert!(token_endpoint.requests().is_empty());

    // Without the header the same completion signs in.
    let response = admin.clone().oneshot(completion_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let session_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find(|cookie| cookie.to_str().unwrap().contains("ggw-admin-session-"))
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookies = format!(
        "{}; ops_csrf={csrf}",
        session_cookie.split(';').next().unwrap()
    );
    let logout_request = || {
        Request::builder()
            .method(Method::POST)
            .uri(format!("{PREFIX}/auth/logout"))
            .header(header::COOKIE, &cookies)
            .header("x-ops-csrf", &csrf)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())
            .unwrap()
    };
    let status = || {
        request(
            Method::GET,
            &format!("{PREFIX}/status"),
            &cookies,
            None,
            None,
            Value::Null,
        )
    };

    // A keyed logout is refused and the session stays live.
    let response = admin
        .clone()
        .oneshot(keyed(logout_request()))
        .await
        .unwrap();
    refused_for_the_key(response).await;
    let read = admin.clone().oneshot(status()).await.unwrap();
    assert_eq!(read.status(), StatusCode::OK);

    // Without the header the logout ends it.
    let logout = admin.clone().oneshot(logout_request()).await.unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let read = admin.oneshot(status()).await.unwrap();
    assert_eq!(read.status(), StatusCode::UNAUTHORIZED);
    oidc.finish();
    token_endpoint.abort();
}

/// Without a login provider a pasted token begins the session. The token
/// stays on the server, the exchange needs the exact origin and the CSRF pair
/// even with a valid token, and a refused token gets nothing.
#[tokio::test]
async fn a_pasted_token_begins_a_session_without_a_login_provider() {
    const LOCAL_ORIGIN: &str = "http://localhost:8080";
    const CSRF: &str = "fixture-csrf-token";
    let policy = TempPolicyFile::new(
        &json!({
            "schema_version":"0.1.0", "default_action":"deny",
            "roles":{"admin":{"permissions":["admin:status:read"]}},
            "routes":[
                {"methods":["GET"], "path_prefix":"/v1/admin/status", "permission":"admin:status:read"}
            ]
        })
        .to_string(),
    );
    let mut config = test_config(Vec::new());
    configure_test_jwt_provider(&mut config, spawn_test_jwks_server().await);
    config.egress_deny_private_ips = false;
    config.policy_file = Some(policy.path.to_string_lossy().into_owned());
    config.gateway_public_url = Some(format!("{LOCAL_ORIGIN}/"));
    config.admin_session = Some(auth::admin_session::AdminSessionConfig {
        storage: auth::admin_session::AdminSessionStorage::StandaloneMemory,
        ttl: Duration::from_secs(60),
        idle_timeout: Duration::from_secs(60),
        max_entries: 8,
    });
    for route in ["logout", "config", "session"] {
        let path = format!("/v1/admin/auth/{route}");
        config.auth_exempt_paths.push(path.clone());
        config.rbac_exempt_paths.push(path);
    }
    let capture = audit::sink::tests::CaptureSink::new();
    let apps = gateway_app_with_process_started_at(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>),
        test_audit_event_sender(),
        Instant::now(),
    )
    .expect("sessions for pasted tokens need no login provider");
    let GatewayApp::Unified(router) = apps.http else {
        panic!("the app should be unified");
    };

    let get = |path: &str, cookies: &str| {
        router.clone().oneshot(
            Request::builder()
                .uri(path)
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .unwrap(),
        )
    };
    let version = get("/version", "").await.unwrap();
    let version: Value =
        serde_json::from_slice(&to_bytes(version.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(version["admin_login_configured"], false);
    assert_eq!(
        version["admin_session"],
        json!({
            "storage":"standalone_memory", "completion_mode":"cookie",
            "token_url":"/v1/admin/auth/session",
            "logout_url":"/v1/admin/auth/logout",
            "max_age_seconds":60
        })
    );
    // The login pair is neither served nor exempt.
    let login = get("/v1/admin/auth/login", "").await.unwrap();
    assert_eq!(login.status(), StatusCode::UNAUTHORIZED);

    let token = signed_token("admin-operator", &["admin"]);
    let exchange = |token: Option<&str>, origin: &str, csrf: Option<&str>| {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/auth/session")
            .header(header::COOKIE, format!("csrf_token={CSRF}"))
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        router
            .clone()
            .oneshot(builder.body(Body::from("{}")).unwrap())
    };
    for (token, origin, csrf, expected) in [
        (
            Some(token.as_str()),
            "http://127.0.0.1:8080",
            Some(CSRF),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(token.as_str()),
            LOCAL_ORIGIN,
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            Some(token.as_str()),
            LOCAL_ORIGIN,
            Some("other"),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("not-a-token"),
            LOCAL_ORIGIN,
            Some(CSRF),
            StatusCode::UNAUTHORIZED,
        ),
        (None, LOCAL_ORIGIN, Some(CSRF), StatusCode::UNAUTHORIZED),
    ] {
        let refused = exchange(token, origin, csrf).await.unwrap();
        assert_eq!(refused.status(), expected, "{origin} {csrf:?}");
        assert!(refused
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .all(|cookie| !cookie.to_str().unwrap().contains("session")));
    }

    let issued = exchange(Some(&token), LOCAL_ORIGIN, Some(CSRF))
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::OK);
    assert_eq!(issued.headers()[header::CACHE_CONTROL], "no-store");
    let session = issued
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|cookie| cookie.to_str().unwrap().to_owned())
        .find(|cookie| cookie.starts_with("__Host-ggw-admin-session-"))
        .expect("a session cookie");
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(session.contains(attribute), "{attribute}");
    }
    assert!(!session.contains(&token));
    let body = to_bytes(issued.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"authenticated": true, "expires_in": 60})
    );

    // The cookie alone now signs in, as after a reload.
    let cookies = format!("{}; csrf_token={CSRF}", session.split(';').next().unwrap());
    let status = get("/v1/admin/status", &cookies).await.unwrap();
    assert_eq!(status.status(), StatusCode::OK);

    assert_eventually(Duration::from_secs(1), || {
        let reasons: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|event| event.payload["phase"] == "token_session")
            .map(|event| event.payload["reason"].as_str().unwrap().to_owned())
            .collect();
        reasons
            == [
                "invalid_origin_or_csrf",
                "invalid_origin_or_csrf",
                "invalid_origin_or_csrf",
                "access_token_rejected",
                "missing_token",
                "session_issued",
            ]
    });
    assert!(capture.events().iter().any(|event| {
        event.payload["reason"] == "access_token_rejected"
            && event.payload["detail"] == "malformed token"
    }));
    for event in capture.events() {
        assert!(!serde_json::to_string(&event).unwrap().contains(&token));
    }

    let logout = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/auth/logout")
                .header(header::COOKIE, &cookies)
                .header("x-csrf-token", CSRF)
                .header(header::ORIGIN, LOCAL_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let status = get("/v1/admin/status", &cookies).await.unwrap();
    assert_eq!(status.status(), StatusCode::UNAUTHORIZED);
}

/// The compiler refuses this configuration first; the composition root does
/// not rely on it.
#[tokio::test]
async fn sessions_for_pasted_tokens_refuse_to_start_without_an_origin() {
    let mut config = test_config(Vec::new());
    configure_test_jwt_provider(&mut config, spawn_test_jwks_server().await);
    config.egress_deny_private_ips = false;
    config.admin_session = Some(auth::admin_session::AdminSessionConfig {
        storage: auth::admin_session::AdminSessionStorage::StandaloneMemory,
        ttl: Duration::from_secs(60),
        idle_timeout: Duration::from_secs(60),
        max_entries: 8,
    });
    let error = gateway_app_with_process_started_at(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        test_audit_log(),
        test_audit_event_sender(),
        Instant::now(),
    )
    .err()
    .expect("no origin, no sessions");
    assert!(error.to_string().contains("GATEWAY_PUBLIC_URL"));
}
