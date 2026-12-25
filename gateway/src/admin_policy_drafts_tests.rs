//! Server-side policy drafts (issue #243, slice 9) through the admin API, in
//! standalone mode: the SQLite store beside the policy history database and
//! the file authority. The store contract itself, for both backends, is in
//! `storage::contract_tests`; cluster-mode publication is in
//! `cluster_policy_tests`.
use super::*;
use crate::rbac::policy::PolicyFile;

fn draft_uri(draft_id: &str) -> String {
    format!("{POLICY_DRAFTS_ADMIN_ROUTE}/{draft_id}")
}

fn draft_publish_uri(draft_id: &str) -> String {
    format!("{POLICY_DRAFTS_ADMIN_ROUTE}/{draft_id}/publish")
}

fn draft_request(
    method: Method,
    uri: &str,
    principal: Option<auth::Principal>,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let body = body.map(|body| body.to_string());
    raw_draft_request(method, uri, principal, body.as_deref(), headers)
}

/// [`draft_request`] with the body's exact bytes, for documents a `Value`
/// cannot spell, such as one that repeats a member.
fn raw_draft_request(
    method: Method,
    uri: &str,
    principal: Option<auth::Principal>,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    // Request validation wants an allowed media type on every POST, PUT
    // and PATCH, a body-less publication included.
    if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        builder = builder.header(header::AUTHORIZATION, "Bearer test-token");
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_owned()));
    let mut request = builder.body(body).expect("draft request should build");
    if let Some(principal) = principal {
        request.extensions_mut().insert(principal);
    }
    request
}

fn admin() -> Option<auth::Principal> {
    Some(test_principal(&["admin"]))
}

fn other_admin(user_id: &str, issuer: Option<&str>) -> Option<auth::Principal> {
    let mut principal = test_principal(&["admin"]);
    principal.user_id = user_id.to_owned();
    principal.issuer = issuer.map(str::to_owned);
    Some(principal)
}

async fn send(router: &Router, request: Request<Body>) -> Response {
    router
        .clone()
        .oneshot(request)
        .await
        .expect("draft request should complete")
}

async fn refusal(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await)
}

/// Create a draft of `candidate` (or a copy of the live policy) on `base`.
async fn create_draft(
    router: &Router,
    base: &str,
    candidate: Option<Value>,
) -> (String, String, Value) {
    let body = match candidate {
        Some(policy) => json!({ "policy": policy }),
        None => json!({}),
    };
    let response = send(
        router,
        draft_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            admin(),
            Some(body),
            &[("if-match", base)],
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = policy_etag_header(&response);
    let body = json_body(response).await;
    let draft_id = body["draft_id"]
        .as_str()
        .expect("a created draft names its id")
        .to_owned();
    (draft_id, etag, body)
}

async fn publish(router: &Router, draft_id: &str, draft_etag: &str, policy_etag: &str) -> Response {
    send(router, publish_request(draft_id, draft_etag, policy_etag)).await
}

fn publish_request(draft_id: &str, draft_etag: &str, policy_etag: &str) -> Request<Body> {
    draft_request(
        Method::POST,
        &draft_publish_uri(draft_id),
        admin(),
        None,
        &[
            (POLICY_DRAFT_ETAG_HEADER, draft_etag),
            ("if-match", policy_etag),
        ],
    )
}

fn captured_router(policy: &TempPolicyFile) -> (Router, audit::sink::tests::CaptureSink) {
    // These tests send more writes than the global write lane's default
    // burst admits, faster than it refills; that lane is not what they test.
    captured_router_with_write_burst(policy, 1_000)
}

/// [`captured_router`] under another write burst. The burst is part of the
/// configuration fingerprint, so a second router on the same files stands in
/// for the gateway restarted with changed configuration.
fn captured_router_with_write_burst(
    policy: &TempPolicyFile,
    write_burst: u32,
) -> (Router, audit::sink::tests::CaptureSink) {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let mut config = policy_admin_config_with_sqlite(Some(policy), None);
    config.rate_limit_write_burst = write_burst;
    let recorder = PrometheusBuilder::new().build_recorder();
    let router = app(
        config,
        recorder.handle(),
        audit_log,
        test_audit_event_sender(),
    )
    .expect("app should build");
    (router, capture)
}

fn events_of(capture: &audit::sink::tests::CaptureSink, event_type: &str) -> Vec<Value> {
    capture
        .events()
        .into_iter()
        .filter(|event| event.event_type == event_type)
        .map(|event| event.payload)
        .collect()
}

#[tokio::test]
async fn a_policy_draft_is_inactive_until_published_under_both_preconditions() {
    let policy = TempPolicyFile::new(&policy_document_string("live-policy", "test:old"));
    let (router, capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;
    let disk_before = fs::read_to_string(&policy.path).expect("policy file should read");

    let candidate = policy_document("draft-candidate", "test:new");
    let (draft_id, created_etag, created) =
        create_draft(&router, &live_etag, Some(candidate.clone())).await;
    assert!(
        draft_id.starts_with("pd_") && draft_id.len() == 35,
        "{draft_id}"
    );
    assert_eq!(created["revision"], 1);
    assert_eq!(created["state"], "open");
    assert_eq!(created["base_etag"], json!(live_etag));
    assert_eq!(created["published_etag"], Value::Null);
    assert_eq!(created["policy"]["id"], "draft-candidate");
    let expires = OffsetDateTime::parse(created["expires_at"].as_str().unwrap(), &Rfc3339)
        .expect("expires_at is RFC 3339");
    let updated = OffsetDateTime::parse(created["updated_at"].as_str().unwrap(), &Rfc3339)
        .expect("updated_at is RFC 3339");
    assert_eq!(
        (expires - updated).whole_seconds(),
        storage::policy_drafts::POLICY_DRAFT_TTL_SECS
    );

    // Saving a draft changes nothing live.
    assert_eq!(current_policy(&router).await, (live_etag.clone(), live));
    assert_eq!(
        fs::read_to_string(&policy.path).expect("policy file should read"),
        disk_before
    );
    assert!(events_of(&capture, audit::event::POLICY_CHANGED).is_empty());

    // Read back: the same strong ETag, never cached.
    let read = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(policy_etag_header(&read), created_etag);
    assert_eq!(
        read.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("private, no-store")
    );
    let listed = json_body(
        send(
            &router,
            draft_request(Method::GET, POLICY_DRAFTS_ADMIN_ROUTE, admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(listed["drafts"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["drafts"][0]["draft_id"], json!(draft_id));
    assert!(
        listed["drafts"][0].get("policy").is_none(),
        "a listing carries no candidates"
    );
    assert_eq!(
        listed["limits"],
        json!({
            "ttl_seconds": storage::policy_drafts::POLICY_DRAFT_TTL_SECS,
            "max_drafts_per_owner": storage::policy_drafts::MAX_POLICY_DRAFTS_PER_OWNER,
            "max_drafts": storage::policy_drafts::MAX_POLICY_DRAFTS,
            "max_candidate_bytes": storage::policy_drafts::MAX_POLICY_DRAFT_CANDIDATE_BYTES,
        })
    );

    // Edit under the draft's strong ETag; the old one is then stale.
    let edited = policy_document("draft-edited", "test:new");
    let patched = send(
        &router,
        draft_request(
            Method::PATCH,
            &draft_uri(&draft_id),
            admin(),
            Some(json!({ "policy": edited })),
            &[("if-match", &created_etag)],
        ),
    )
    .await;
    assert_eq!(patched.status(), StatusCode::OK);
    let edited_etag = policy_etag_header(&patched);
    assert_ne!(edited_etag, created_etag);
    let patched = json_body(patched).await;
    assert_eq!(patched["revision"], 2);
    assert_eq!(patched["policy"]["id"], "draft-edited");
    let (status, body) = refusal(
        send(
            &router,
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                admin(),
                Some(json!({ "policy": candidate })),
                &[("if-match", &created_etag)],
            ),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_draft_etag_mismatch");

    // Publication needs the current draft ETag as well as the live one.
    let (status, body) =
        refusal(publish(&router, &draft_id, &created_etag, &live_etag).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_draft_etag_mismatch");
    assert_eq!(current_policy(&router).await.0, live_etag);

    let published = publish(&router, &draft_id, &edited_etag, &live_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert!(published
        .headers()
        .get(POLICY_DRAFT_WARNING_HEADER)
        .is_none());
    let new_etag = policy_etag_header(&published);
    assert_ne!(new_etag, live_etag);
    assert_eq!(
        json!(new_etag),
        patched["candidate_etag"],
        "the committed policy is exactly the candidate the draft recorded"
    );
    assert_eq!(json_body(published).await["id"], "draft-edited");
    let (now_etag, now_live) = current_policy(&router).await;
    assert_eq!(now_etag, new_etag);
    assert_eq!(now_live["id"], "draft-edited");

    // The draft is frozen as published and cannot publish or change again.
    let frozen = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    let frozen_etag = policy_etag_header(&frozen);
    let frozen = json_body(frozen).await;
    assert_eq!(frozen["state"], "published");
    assert_eq!(frozen["revision"], 3);
    assert_eq!(frozen["published_etag"], json!(new_etag));
    let (status, body) = refusal(publish(&router, &draft_id, &frozen_etag, &new_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["reason"], "policy_draft_published");
    assert_eq!(body["published_etag"], json!(new_etag));
    let (status, body) = refusal(
        send(
            &router,
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                admin(),
                Some(json!({ "policy": candidate })),
                &[("if-match", &frozen_etag)],
            ),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["reason"], "policy_draft_published");

    // Audit: workspace changes, one publication, one policy change, and the
    // refusals -- identifiers and ETags only, never the candidate.
    // The publish-after-publish refusal is the last event this test causes;
    // the audit writer delivers in order, so once it lands every earlier one
    // has too.
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 2
    });
    let changes = events_of(&capture, audit::event::POLICY_DRAFT_CHANGED);
    assert_eq!(
        changes
            .iter()
            .map(|payload| payload["action"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["created", "updated"]
    );
    let publications = events_of(&capture, audit::event::POLICY_DRAFT_PUBLISHED);
    assert_eq!(publications.len(), 1);
    assert_eq!(publications[0]["draft_id"], json!(draft_id));
    assert_eq!(publications[0]["policy_etag"], json!(new_etag));
    assert_eq!(publications[0]["draft_state_recorded"], true);
    let policy_changes = events_of(&capture, audit::event::POLICY_CHANGED);
    assert_eq!(policy_changes.len(), 1);
    assert_eq!(
        policy_changes[0]["diff_summary"]["action"],
        "policy_draft_published"
    );
    assert_eq!(
        policy_changes[0]["diff_summary"]["draft_id"],
        json!(draft_id)
    );
    let refusals = events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED);
    assert_eq!(
        refusals
            .iter()
            .map(|payload| payload["reason"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["policy_draft_etag_mismatch", "policy_draft_published"]
    );
    for payload in changes.iter().chain(&publications).chain(&refusals) {
        assert!(payload.get("policy").is_none(), "{payload}");
        assert!(!payload.to_string().contains("draft-edited"), "{payload}");
    }

    // History records the publication like any other policy write.
    let history = policy_history_entries(&router, Some(1)).await;
    assert_eq!(
        history[0]["diff_summary"]["action"],
        "policy_draft_published"
    );
    assert_eq!(history[0]["diff_summary"]["draft_revision"], 2);
}

#[tokio::test]
async fn a_draft_without_a_candidate_starts_as_a_copy_of_its_base() {
    let policy = TempPolicyFile::new(&policy_document_string("copied-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;

    let (_, _, created) = create_draft(&router, &live_etag, None).await;
    assert_eq!(created["policy"], live);
    assert_eq!(
        created["candidate_etag"],
        json!(live_etag),
        "an unedited copy carries the live policy's own ETag"
    );
}

#[tokio::test]
async fn publishing_a_draft_whose_base_moved_is_refused_until_it_is_rebased() {
    let policy = TempPolicyFile::new(&policy_document_string("base-policy", "test:old"));
    let (router, capture) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("draft-over-base", "test:new")),
    )
    .await;

    // Someone else changes the live policy.
    let moved = send(
        &router,
        policy_admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            admin(),
            Some(policy_document_string("moved-policy", "test:old")),
            Some(&base_etag),
        ),
    )
    .await;
    assert_eq!(moved.status(), StatusCode::OK);
    let moved_etag = policy_etag_header(&moved);

    // Stale base is the binding's conflict whichever live ETag is presented;
    // nothing changes and the draft is kept.
    for presented in [&base_etag, &moved_etag] {
        let (status, body) =
            refusal(publish(&router, &draft_id, &draft_etag, presented).await).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["reason"], "policy_draft_base_stale");
        assert_eq!(body["base_etag"], json!(base_etag));
        assert_eq!(body["policy_etag"], json!(moved_etag));
    }
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, moved_etag);
    assert_eq!(live["id"], "moved-policy");
    let kept = json_body(
        send(
            &router,
            draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(kept["revision"], 1);
    assert_eq!(kept["base_etag"], json!(base_etag));
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 2
    });
    let refusals = events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED);
    assert!(refusals.iter().all(|payload| {
        payload["reason"] == "policy_draft_base_stale"
            && payload["current_policy_etag"] == json!(moved_etag)
    }));

    // A rebase must name the current live ETag; only then does it move.
    let (status, body) = refusal(
        send(
            &router,
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                admin(),
                Some(json!({ "base_etag": base_etag })),
                &[("if-match", &draft_etag)],
            ),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_etag_mismatch");
    let rebased = send(
        &router,
        draft_request(
            Method::PATCH,
            &draft_uri(&draft_id),
            admin(),
            Some(json!({ "base_etag": moved_etag })),
            &[("if-match", &draft_etag)],
        ),
    )
    .await;
    assert_eq!(rebased.status(), StatusCode::OK);
    let rebased_etag = policy_etag_header(&rebased);
    let rebased = json_body(rebased).await;
    assert_eq!(rebased["base_etag"], json!(moved_etag));
    assert_eq!(rebased["policy"]["id"], "draft-over-base");
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_CHANGED)
            .iter()
            .any(|payload| payload["rebased"] == true)
    });

    // A live If-Match that is not current is still refused.
    let (status, body) =
        refusal(publish(&router, &draft_id, &rebased_etag, &base_etag).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_etag_mismatch");
    let published = publish(&router, &draft_id, &rebased_etag, &moved_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(current_policy(&router).await.1["id"], "draft-over-base");
}

#[tokio::test]
async fn publishing_a_draft_runs_the_cross_resource_checks_of_every_policy_write() {
    let policy = TempPolicyFile::new(&policy_document_string("base-policy", "test:old"));
    let (router, capture) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;

    // Saving a candidate that leaves nobody able to write the policy is
    // allowed: a draft is a workspace, and only publication is blocked.
    let mut locked_out = policy_document("locked-out", "test:new");
    locked_out["roles"]["admin"]["permissions"] = json!([ADMIN_POLICY_READ_PERMISSION]);
    let (locked_id, locked_etag, locked) =
        create_draft(&router, &base_etag, Some(locked_out)).await;

    let (status, body) =
        refusal(publish(&router, &locked_id, &locked_etag, &base_etag).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["valid"], json!(false));
    let codes: Vec<&str> = body["diagnostics"]
        .as_array()
        .expect("a refusal carries its diagnostics")
        .iter()
        .filter(|diagnostic| diagnostic["blocks"]["publication"] == json!(true))
        .filter_map(|diagnostic| diagnostic["code"].as_str())
        .collect();
    assert_eq!(
        codes,
        ["policy_write_unreachable", "publisher_policy_write_lost"],
        "{body}"
    );
    let reviewed = body["resource_snapshot"]["digest"]
        .as_str()
        .expect("a refusal names the snapshot it read")
        .to_owned();
    assert_eq!(body["resource_snapshot"]["complete"], json!(true));

    // Nothing was written and the draft is kept, still open on its base.
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, base_etag);
    assert_eq!(live["id"], "base-policy");
    let kept = json_body(
        send(
            &router,
            draft_request(Method::GET, &draft_uri(&locked_id), admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(kept["revision"], 1);
    assert_eq!(kept["state"], "open");
    assert_eq!(kept["published_etag"], Value::Null);
    assert_eventually(Duration::from_secs(1), || {
        !events_of(&capture, audit::event::POLICY_PUBLICATION_REFUSED).is_empty()
    });
    assert_eq!(
        events_of(&capture, audit::event::POLICY_PUBLICATION_REFUSED),
        [json!({
            "action": "policy_draft_published",
            "codes": ["policy_write_unreachable", "publisher_policy_write_lost"],
            "policy_etag": base_etag,
            "resource_snapshot_digest": reviewed,
        })]
    );
    // Like every refused publication of a draft, it is also audited as one.
    let draft_refusal = |draft_id: &str, created: &Value| {
        json!({
            "draft_id": draft_id,
            "draft_revision": 1,
            "reason": "policy_resources_refused",
            "base_etag": base_etag,
            "candidate_etag": created["candidate_etag"],
            "current_policy_etag": base_etag,
        })
    };
    assert_eventually(Duration::from_secs(1), || {
        !events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).is_empty()
    });
    assert_eq!(
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED),
        [draft_refusal(&locked_id, &locked)]
    );
    assert!(events_of(&capture, audit::event::POLICY_DRAFT_PUBLISHED).is_empty());
    assert!(events_of(&capture, audit::event::POLICY_CHANGED).is_empty());

    // A sound draft published against a resource snapshot that is not the
    // current one is refused as stale, and kept.
    let (sound_id, sound_etag, sound) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("sound-draft", "test:new")),
    )
    .await;
    let bound_publish = |snapshot: &str| {
        draft_request(
            Method::POST,
            &draft_publish_uri(&sound_id),
            admin(),
            None,
            &[
                (POLICY_DRAFT_ETAG_HEADER, sound_etag.as_str()),
                ("if-match", base_etag.as_str()),
                ("x-greengateway-resource-snapshot", snapshot),
            ],
        )
    };
    // A repeated binding is the request's fault, answered before the draft
    // is read, like a malformed precondition, and is no refusal of it.
    let repeated = send(
        &router,
        draft_request(
            Method::POST,
            &draft_publish_uri(&sound_id),
            admin(),
            None,
            &[
                (POLICY_DRAFT_ETAG_HEADER, sound_etag.as_str()),
                ("if-match", base_etag.as_str()),
                ("x-greengateway-resource-snapshot", reviewed.as_str()),
                ("x-greengateway-resource-snapshot", reviewed.as_str()),
            ],
        ),
    )
    .await;
    assert_eq!(repeated.status(), StatusCode::BAD_REQUEST);
    let stale = format!("sha256:{}", "0".repeat(64));
    let (status, body) = refusal(send(&router, bound_publish(&stale)).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "resource_snapshot_stale");
    assert_eq!(body["resource_snapshot"]["digest"], json!(reviewed));
    assert_eq!(current_policy(&router).await.0, base_etag);
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 2
    });
    assert_eq!(
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED),
        [
            draft_refusal(&locked_id, &locked),
            draft_refusal(&sound_id, &sound)
        ]
    );
    assert_eq!(
        events_of(&capture, audit::event::POLICY_PUBLICATION_REFUSED)[1],
        json!({
            "action": "policy_draft_published",
            "codes": ["resource_snapshot_stale"],
            "policy_etag": base_etag,
            "resource_snapshot_digest": reviewed,
        })
    );

    // Bound to the snapshot that is current, it publishes, and the commit's
    // policy.changed names that snapshot.
    let published = send(&router, bound_publish(&reviewed)).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(current_policy(&router).await.1["id"], "sound-draft");
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_CHANGED)
            .iter()
            .any(|payload| payload["resource_snapshot_digest"] == json!(reviewed))
    });
}

#[tokio::test]
async fn policy_drafts_belong_to_their_owner_alone() {
    let policy = TempPolicyFile::new(&policy_document_string("owned-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;

    // Another subject, and the same subject from another issuer, are
    // strangers: every route answers as if the draft did not exist.
    for stranger in [
        other_admin("someone-else", None),
        other_admin("user-123", Some("https://other-issuer.example")),
    ] {
        let listed = json_body(
            send(
                &router,
                draft_request(
                    Method::GET,
                    POLICY_DRAFTS_ADMIN_ROUTE,
                    stranger.clone(),
                    None,
                    &[],
                ),
            )
            .await,
        )
        .await;
        assert_eq!(listed["drafts"], json!([]));
        for request in [
            draft_request(
                Method::GET,
                &draft_uri(&draft_id),
                stranger.clone(),
                None,
                &[],
            ),
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                stranger.clone(),
                Some(json!({ "base_etag": live_etag })),
                &[("if-match", &draft_etag)],
            ),
            draft_request(
                Method::DELETE,
                &draft_uri(&draft_id),
                stranger.clone(),
                None,
                &[("if-match", &draft_etag)],
            ),
            draft_request(
                Method::POST,
                &draft_publish_uri(&draft_id),
                stranger.clone(),
                None,
                &[
                    (POLICY_DRAFT_ETAG_HEADER, &draft_etag),
                    ("if-match", &live_etag),
                ],
            ),
        ] {
            let (status, body) = refusal(send(&router, request).await).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(body["reason"], "policy_draft_not_found");
        }
    }
    // The owner still has it, untouched.
    let kept = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(policy_etag_header(&kept), draft_etag);
    assert_eq!(current_policy(&router).await.0, live_etag);
}

#[tokio::test]
async fn policy_draft_routes_authorize_before_any_work_and_require_preconditions() {
    let policy = TempPolicyFile::new(&policy_document_string("authz-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;
    let routes = |principal: Option<auth::Principal>| {
        [
            draft_request(
                Method::GET,
                POLICY_DRAFTS_ADMIN_ROUTE,
                principal.clone(),
                None,
                &[],
            ),
            draft_request(
                Method::POST,
                POLICY_DRAFTS_ADMIN_ROUTE,
                principal.clone(),
                Some(json!({})),
                &[("if-match", &live_etag)],
            ),
            draft_request(
                Method::GET,
                &draft_uri(&draft_id),
                principal.clone(),
                None,
                &[],
            ),
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                principal.clone(),
                Some(json!({ "base_etag": live_etag })),
                &[("if-match", &draft_etag)],
            ),
            draft_request(
                Method::DELETE,
                &draft_uri(&draft_id),
                principal.clone(),
                None,
                &[("if-match", &draft_etag)],
            ),
            draft_request(
                Method::POST,
                &draft_publish_uri(&draft_id),
                principal.clone(),
                None,
                &[
                    (POLICY_DRAFT_ETAG_HEADER, &draft_etag),
                    ("if-match", &live_etag),
                ],
            ),
        ]
    };
    for request in routes(None) {
        assert_eq!(
            send(&router, request).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    for request in routes(Some(test_principal(&["reader"]))) {
        assert_eq!(send(&router, request).await.status(), StatusCode::FORBIDDEN);
    }
    // A policy reader may read its drafts but change nothing.
    let reader = Some(test_principal(&["policy-reader"]));
    let statuses = {
        let mut statuses = Vec::new();
        for request in routes(reader) {
            statuses.push(send(&router, request).await.status());
        }
        statuses
    };
    assert_eq!(
        statuses,
        [
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
        ]
    );

    // Preconditions are required and must be exactly one strong tag.
    let create = |headers: &[(&str, &str)]| {
        draft_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            admin(),
            Some(json!({})),
            headers,
        )
    };
    assert_eq!(
        send(&router, create(&[])).await.status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    let list = format!("{live_etag}, \"sha256:other\"");
    assert_eq!(
        send(&router, create(&[("if-match", &list)])).await.status(),
        StatusCode::BAD_REQUEST
    );
    let weak = format!("W/{live_etag}");
    assert_eq!(
        send(&router, create(&[("if-match", &weak)])).await.status(),
        StatusCode::BAD_REQUEST
    );
    let (status, body) =
        refusal(send(&router, create(&[("if-match", "\"sha256:stale\"")])).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_etag_mismatch");

    let patch = |body: Value, headers: &[(&str, &str)]| {
        draft_request(
            Method::PATCH,
            &draft_uri(&draft_id),
            admin(),
            Some(body),
            headers,
        )
    };
    let (status, body) =
        refusal(send(&router, patch(json!({ "base_etag": live_etag }), &[])).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["reason"], "policy_draft_etag_required");
    let (status, body) =
        refusal(send(&router, patch(json!({}), &[("if-match", &draft_etag)])).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["reason"], "policy_draft_patch_empty");
    assert_eq!(
        send(
            &router,
            patch(json!({ "force": true }), &[("if-match", &draft_etag)])
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST,
        "unknown fields are rejected: there is no force flag"
    );
    let (status, body) = refusal(
        send(
            &router,
            draft_request(Method::DELETE, &draft_uri(&draft_id), admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["reason"], "policy_draft_etag_required");

    let publish_with = |headers: &[(&str, &str)]| {
        draft_request(
            Method::POST,
            &draft_publish_uri(&draft_id),
            admin(),
            None,
            headers,
        )
    };
    let (status, body) =
        refusal(send(&router, publish_with(&[("if-match", &live_etag)])).await).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["reason"], "policy_draft_etag_required");
    assert_eq!(
        send(
            &router,
            publish_with(&[(POLICY_DRAFT_ETAG_HEADER, &draft_etag)])
        )
        .await
        .status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    // Publication has no options: a body is refused, not ignored.
    let with_body = draft_request(
        Method::POST,
        &draft_publish_uri(&draft_id),
        admin(),
        Some(json!({ "force": true })),
        &[
            (POLICY_DRAFT_ETAG_HEADER, &draft_etag),
            ("if-match", &live_etag),
        ],
    );
    assert_eq!(
        send(&router, with_body).await.status(),
        StatusCode::BAD_REQUEST
    );

    // An identifier of the wrong shape names no draft.
    for malformed in [
        "not-a-draft",
        "pd_ABC",
        "pd_00000000000000000000000000000000x",
    ] {
        let (status, body) = refusal(
            send(
                &router,
                draft_request(Method::GET, &draft_uri(malformed), admin(), None, &[]),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["reason"], "policy_draft_not_found");
    }

    // None of it touched the live policy or the draft.
    assert_eq!(current_policy(&router).await.0, live_etag);
    let kept = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(policy_etag_header(&kept), draft_etag);
}

#[tokio::test]
async fn a_draft_candidate_is_validated_like_a_policy_write() {
    let policy = TempPolicyFile::new(&policy_document_string("validated-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;

    let invalid = json!({ "schema_version": "0.1.0", "default_action": "sometimes" });
    let mut egress_change = policy_document("egress-policy", "test:old");
    egress_change["egress"] = json!({ "hosts": ["upstream.example.test"] });
    for (candidate, expected) in [
        (invalid, StatusCode::BAD_REQUEST),
        (egress_change, StatusCode::CONFLICT),
    ] {
        let created = send(
            &router,
            draft_request(
                Method::POST,
                POLICY_DRAFTS_ADMIN_ROUTE,
                admin(),
                Some(json!({ "policy": candidate })),
                &[("if-match", &live_etag)],
            ),
        )
        .await;
        assert_eq!(created.status(), expected);
        let patched = send(
            &router,
            draft_request(
                Method::PATCH,
                &draft_uri(&draft_id),
                admin(),
                Some(json!({ "policy": candidate })),
                &[("if-match", &draft_etag)],
            ),
        )
        .await;
        assert_eq!(patched.status(), expected);
    }
    let listed = json_body(
        send(
            &router,
            draft_request(Method::GET, POLICY_DRAFTS_ADMIN_ROUTE, admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(
        listed["drafts"].as_array().map(Vec::len),
        Some(1),
        "no refused candidate was saved"
    );
    assert_eq!(listed["drafts"][0]["revision"], 1);
}

/// A draft candidate is read from the bytes it was sent as, by the parser
/// `PUT /policy` reads its body with. Read through a `Value` first, a v1
/// rule naming `action` twice would keep its last copy, and a number spelled
/// through serde_json's private tag would read as a number: a reviewer of
/// the submitted bytes would read `deny` where the gateway enforced
/// `allow`. Both are refused on create and on patch with exactly the errors
/// `PUT` gives the same document, and nothing is saved; spelled once and
/// plainly, the same candidate is.
#[tokio::test]
async fn a_draft_candidate_is_read_from_its_bytes_like_a_policy_write() {
    let policy = TempPolicyFile::new(&policy_document_string("exact-source-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;

    let repeated = r#"{"schema_version":"1.0.0","rules":[{"id":"r1","path":"/x","action":"deny","action":"allow"}]}"#;
    let tagged = r#"{"schema_version":"1.0.0","rate_limits":[{"id":"l","requests_per_second":{"$serde_json::private::Number":"0.5"},"burst":1}]}"#;
    for (candidate, detail) in [
        (repeated, "/rules/0/action"),
        (tagged, "not one this location accepts"),
    ] {
        let (status, put) = refusal(
            send(
                &router,
                raw_draft_request(
                    Method::PUT,
                    POLICY_ADMIN_ROUTE,
                    admin(),
                    Some(candidate),
                    &[("if-match", &live_etag)],
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{put}");
        assert!(
            put["errors"][0]
                .as_str()
                .is_some_and(|error| error.contains(detail)),
            "{put}"
        );
        let body = format!(r#"{{"policy":{candidate}}}"#);
        for (method, uri, precondition) in [
            (
                Method::POST,
                POLICY_DRAFTS_ADMIN_ROUTE.to_owned(),
                &live_etag,
            ),
            (Method::PATCH, draft_uri(&draft_id), &draft_etag),
        ] {
            let (status, refused) = refusal(
                send(
                    &router,
                    raw_draft_request(
                        method.clone(),
                        &uri,
                        admin(),
                        Some(&body),
                        &[("if-match", precondition)],
                    ),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {refused}");
            assert_eq!(refused, put, "{method}: refused exactly as PUT refuses it");
        }
    }

    let plain = json!({
        "schema_version": "1.0.0",
        "rules": [{ "id": "r1", "path": "/x", "action": "deny" }],
        "rate_limits": [{ "id": "l", "requests_per_second": 0.5, "burst": 1 }]
    });
    let patched = send(
        &router,
        draft_request(
            Method::PATCH,
            &draft_uri(&draft_id),
            admin(),
            Some(json!({ "policy": plain })),
            &[("if-match", &draft_etag)],
        ),
    )
    .await;
    assert_eq!(patched.status(), StatusCode::OK);
    let patched = json_body(patched).await;
    assert_eq!(patched["revision"], 2, "no refused candidate was saved");
    assert_eq!(patched["policy"]["rules"][0]["action"], "deny");
    let listed = json_body(
        send(
            &router,
            draft_request(Method::GET, POLICY_DRAFTS_ADMIN_ROUTE, admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(listed["drafts"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn an_owner_holds_a_bounded_number_of_drafts_and_deleting_frees_one() {
    let policy = TempPolicyFile::new(&policy_document_string("quota-policy", "test:old"));
    let (router, capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let mut drafts = Vec::new();
    for _ in 0..storage::policy_drafts::MAX_POLICY_DRAFTS_PER_OWNER {
        let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;
        drafts.push((draft_id, draft_etag));
    }
    let over = send(
        &router,
        draft_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            admin(),
            Some(json!({})),
            &[("if-match", &live_etag)],
        ),
    )
    .await;
    let (status, body) = refusal(over).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["reason"], "policy_draft_owner_quota_exceeded");
    assert_eq!(
        body["max_drafts_per_owner"],
        storage::policy_drafts::MAX_POLICY_DRAFTS_PER_OWNER
    );

    // Another owner is not held to this owner's quota.
    let other = send(
        &router,
        draft_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            other_admin("second-owner", None),
            Some(json!({})),
            &[("if-match", &live_etag)],
        ),
    )
    .await;
    assert_eq!(other.status(), StatusCode::CREATED);

    // A stale ETag deletes nothing; the current one frees the slot.
    let (draft_id, draft_etag) = &drafts[0];
    let (status, body) = refusal(
        send(
            &router,
            draft_request(
                Method::DELETE,
                &draft_uri(draft_id),
                admin(),
                None,
                &[("if-match", "\"sha256:stale\"")],
            ),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["reason"], "policy_draft_etag_mismatch");
    let deleted = send(
        &router,
        draft_request(
            Method::DELETE,
            &draft_uri(draft_id),
            admin(),
            None,
            &[("if-match", draft_etag)],
        ),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        send(
            &router,
            draft_request(Method::GET, &draft_uri(draft_id), admin(), None, &[]),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    create_draft(&router, &live_etag, None).await;
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_CHANGED)
            .iter()
            .any(|payload| payload["action"] == "deleted" && payload["draft_id"] == json!(draft_id))
    });
}

#[tokio::test]
async fn an_expired_draft_is_gone_for_every_route() {
    let policy = TempPolicyFile::new(&policy_document_string("expiry-policy", "test:old"));
    let (router, _capture) = captured_router(&policy);
    let (live_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &live_etag, None).await;

    // Age the row on the store's own clock, in the history database the
    // standalone store shares.
    let history = default_policy_history_sqlite_path(&policy.path.to_string_lossy());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let changed = rusqlite::Connection::open(&history)
        .expect("history database should open")
        .execute(
            "UPDATE policy_drafts
             SET created_at = ?1 - 7200, updated_at = ?1 - 7200, expires_at = ?1 - 1
             WHERE draft_id = ?2",
            rusqlite::params![now, draft_id],
        )
        .expect("draft should age");
    assert_eq!(changed, 1);

    for request in [
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
        draft_request(
            Method::PATCH,
            &draft_uri(&draft_id),
            admin(),
            Some(json!({ "base_etag": live_etag })),
            &[("if-match", &draft_etag)],
        ),
        draft_request(
            Method::DELETE,
            &draft_uri(&draft_id),
            admin(),
            None,
            &[("if-match", &draft_etag)],
        ),
        draft_request(
            Method::POST,
            &draft_publish_uri(&draft_id),
            admin(),
            None,
            &[
                (POLICY_DRAFT_ETAG_HEADER, &draft_etag),
                ("if-match", &live_etag),
            ],
        ),
    ] {
        let (status, body) = refusal(send(&router, request).await).await;
        assert_eq!(status, StatusCode::GONE, "{body}");
        assert_eq!(body["reason"], "policy_draft_expired");
    }
    let listed = json_body(
        send(
            &router,
            draft_request(Method::GET, POLICY_DRAFTS_ADMIN_ROUTE, admin(), None, &[]),
        )
        .await,
    )
    .await;
    assert_eq!(listed["drafts"], json!([]));
    assert_eq!(current_policy(&router).await.0, live_etag);
}

#[tokio::test]
async fn draft_routes_without_a_policy_authority_answer_like_the_policy_api() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let mut config = test_config(Vec::new());
    config.auth_enabled = false;
    let router = app(
        config,
        recorder.handle(),
        test_audit_log(),
        test_audit_event_sender(),
    )
    .expect("app should build");
    // No POLICY_FILE: there is no policy authority to draft against, and
    // the draft routes say so exactly as the policy API does.
    for uri in [POLICY_ADMIN_ROUTE, POLICY_DRAFTS_ADMIN_ROUTE] {
        let (status, body) =
            refusal(send(&router, draft_request(Method::GET, uri, admin(), None, &[])).await).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        assert_eq!(
            body["error"],
            "policy API requires POLICY_FILE to be configured"
        );
    }
}

/// The draft routes and `PUT /admin/policy` over a file authority at
/// `policy_file` whose live policy is `policy_document(policy_id, ..)`,
/// `store`, and `history_store` when one is given.
/// A draft is pinned to the resources its candidate was validated against
/// (issue #243, items 8 and 9): once they change, reading it says so and
/// publishing it is refused until the owner reviews it again, by saving it or
/// by naming the current snapshot.
#[tokio::test]
async fn publishing_a_draft_whose_resources_changed_is_refused_until_it_is_reviewed_again() {
    let policy = TempPolicyFile::new(&policy_document_string("base-policy", "test:old"));
    let (router, _) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let (first_id, first_etag, first) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("first-draft", "test:new")),
    )
    .await;
    let (second_id, second_etag, _) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("second-draft", "test:new")),
    )
    .await;
    assert_eq!(
        first["resource_freshness"],
        json!({ "status": "current", "reasons": [] })
    );
    let pinned = first["resource_snapshot_digest"]
        .as_str()
        .expect("a saved draft names its resource snapshot")
        .to_owned();

    // The gateway restarts with changed configuration. The draft itself did
    // not change, so its ETag did not either.
    let (router, capture) = captured_router_with_write_burst(&policy, 999);
    let read = send(
        &router,
        draft_request(Method::GET, &draft_uri(&first_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(policy_etag_header(&read), first_etag);
    let read = json_body(read).await;
    let stale = json!({ "status": "stale", "reasons": ["configuration_changed"] });
    assert_eq!(read["resource_freshness"], stale);
    assert_eq!(read["resource_snapshot_digest"], json!(pinned));
    let listed = json_body(
        send(
            &router,
            draft_request(Method::GET, POLICY_DRAFTS_ADMIN_ROUTE, admin(), None, &[]),
        )
        .await,
    )
    .await;
    for draft in listed["drafts"].as_array().expect("a listing") {
        assert_eq!(draft["resource_freshness"], stale);
    }

    // Refused, with what changed and the current snapshot; nothing written.
    let (status, body) = refusal(publish(&router, &first_id, &first_etag, &base_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_draft_resources_stale");
    assert_eq!(body["resource_freshness"], stale);
    let current = body["resource_snapshot"]["digest"]
        .as_str()
        .expect("the refusal carries the current snapshot")
        .to_owned();
    assert_ne!(current, pinned);
    assert_eq!(current_policy(&router).await.0, base_etag);
    assert_eventually(Duration::from_secs(1), || {
        !events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).is_empty()
    });
    assert_eq!(
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED),
        [json!({
            "draft_id": first_id,
            "draft_revision": 1,
            "reason": "policy_draft_resources_stale",
            "base_etag": base_etag,
            "candidate_etag": first["candidate_etag"],
            "current_policy_etag": base_etag,
        })]
    );
    assert!(events_of(&capture, audit::event::POLICY_CHANGED).is_empty());

    // Naming the snapshot the draft was saved against is stale as well.
    let bound = |draft_id: &str, draft_etag: &str, policy_etag: &str, snapshot: &str| {
        draft_request(
            Method::POST,
            &draft_publish_uri(draft_id),
            admin(),
            None,
            &[
                (POLICY_DRAFT_ETAG_HEADER, draft_etag),
                ("if-match", policy_etag),
                (RESOURCE_SNAPSHOT_HEADER, snapshot),
            ],
        )
    };
    let (status, body) =
        refusal(send(&router, bound(&first_id, &first_etag, &base_etag, &pinned)).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "resource_snapshot_stale");

    // Saving the draft again validates and pins it to the current resources.
    let saved = send(
        &router,
        draft_request(
            Method::PATCH,
            &draft_uri(&first_id),
            admin(),
            Some(json!({ "base_etag": base_etag })),
            &[("if-match", &first_etag)],
        ),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_etag = policy_etag_header(&saved);
    let saved = json_body(saved).await;
    assert_eq!(saved["resource_snapshot_digest"], json!(current));
    assert_eq!(saved["resource_freshness"]["status"], "current");
    let published = publish(&router, &first_id, &saved_etag, &base_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    let live_etag = policy_etag_header(&published);

    // Naming the current snapshot is the other way to say it was reviewed:
    // the second draft, rebased before the resources move once more, is
    // published without being saved again.
    let rebased = send(
        &router,
        draft_request(
            Method::PATCH,
            &draft_uri(&second_id),
            admin(),
            Some(json!({ "base_etag": live_etag })),
            &[("if-match", &second_etag)],
        ),
    )
    .await;
    assert_eq!(rebased.status(), StatusCode::OK);
    let rebased_etag = policy_etag_header(&rebased);
    let (router, _) = captured_router_with_write_burst(&policy, 998);
    let (status, body) =
        refusal(publish(&router, &second_id, &rebased_etag, &live_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let current = body["resource_snapshot"]["digest"]
        .as_str()
        .expect("the refusal carries the current snapshot");
    let published = send(
        &router,
        bound(&second_id, &rebased_etag, &live_etag, current),
    )
    .await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(current_policy(&router).await.1["id"], "second-draft");
}

fn direct_draft_router(
    policy_file: std::path::PathBuf,
    policy_id: &str,
    store: Arc<dyn storage::PolicyDraftStore>,
    history_store: Option<Arc<dyn storage::PolicyHistory>>,
    audit_log: audit::AuditLog,
) -> Router {
    let live_policy = parse_policy_body(policy_document_string(policy_id, "test:old").as_bytes())
        .expect("policy should parse");
    let rbac_state =
        middleware::rbac::RbacState::new(live_policy, Vec::new(), false, audit_log.clone());
    let policy_state = PolicyAdminState {
        policy_file: Some(policy_file),
        bundle: None,
        rbac_state: Some(rbac_state),
        history_store,
        draft_store: Some(store),
        evidence_run_store: None,
        evidence_signer: None,
        test_suite_store: None,
        analysis_suppression_store: None,
        approval_store: None,
        policy_approval_required: false,
        policy_tests_required: false,
        #[cfg(feature = "postgres")]
        control_plane: None,
        #[cfg(feature = "postgres")]
        membership: None,
        #[cfg(feature = "postgres")]
        replay_cluster: None,
        event_store: None,
        query_store: None,
        authority_evidence: authority_events::required::AuthorityEvidenceGate::best_effort(),
        audit: audit_log,
        client_ip_policy: client_ip::ClientIpPolicy::default(),
        max_body_size: 1024 * 1024,
    };
    Router::new()
        .route(
            POLICY_ADMIN_ROUTE,
            get(policy_get_endpoint).put(policy_put_endpoint),
        )
        .route(
            POLICY_DRAFTS_ADMIN_ROUTE,
            post(policy_draft_create_endpoint),
        )
        .route(POLICY_DRAFT_ADMIN_ROUTE, get(policy_draft_get_endpoint))
        .with_state(policy_state.clone())
        .merge(
            Router::new()
                .route(
                    POLICY_DRAFT_PUBLISH_ADMIN_ROUTE,
                    post(policy_draft_publish_endpoint),
                )
                .with_state(SuggestionsAdminState {
                    suggestion_engine: None,
                    policy: policy_state,
                    lifecycle_guard: Arc::default(),
                }),
        )
}

/// A draft store that cannot record a publication, standing in for one that
/// fails, or loses a race with its owner's edit, after the policy committed.
struct UnmarkableDraftStore(storage::SqlitePolicyDraftStore);

#[async_trait::async_trait]
impl storage::PolicyDraftStore for UnmarkableDraftStore {
    fn limits(&self) -> storage::policy_drafts::PolicyDraftLimits {
        self.0.limits()
    }

    async fn create(
        &self,
        draft: storage::policy_drafts::NewPolicyDraft<'_>,
    ) -> Result<storage::policy_drafts::PolicyDraftCreated, storage::RepositoryError> {
        self.0.create(draft).await
    }

    async fn get(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
    ) -> Result<Option<storage::policy_drafts::PolicyDraftRecord>, storage::RepositoryError> {
        self.0.get(owner, draft_id).await
    }

    async fn list(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
    ) -> Result<Vec<storage::policy_drafts::PolicyDraftSummary>, storage::RepositoryError> {
        self.0.list(owner).await
    }

    async fn update(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
        expected_revision: i64,
        change: storage::policy_drafts::PolicyDraftChange<'_>,
    ) -> Result<Option<storage::policy_drafts::PolicyDraftRecord>, storage::RepositoryError> {
        match change {
            storage::policy_drafts::PolicyDraftChange::Published { .. } => {
                Err(storage::RepositoryError::new(
                    storage::RepositoryErrorKind::Unavailable,
                    "policy_draft_update",
                ))
            }
            change => {
                self.0
                    .update(owner, draft_id, expected_revision, change)
                    .await
            }
        }
    }

    async fn delete(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
        expected_revision: i64,
    ) -> Result<bool, storage::RepositoryError> {
        self.0.delete(owner, draft_id, expected_revision).await
    }
}

/// The policy commit and the draft's published mark are two writes. When
/// the second fails, the response still reports the committed policy, says
/// the draft state was not recorded, and the draft -- left open on the base
/// it was published over -- cannot publish a second time.
#[tokio::test]
async fn a_publication_whose_draft_cannot_be_marked_still_reports_the_commit() {
    let policy = TempPolicyFile::new(&policy_document_string("unmarked-policy", "test:old"));
    let drafts_db = TempDb::new("policy-drafts-unmarkable");
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let store =
        storage::SqlitePolicyDraftStore::open(&drafts_db.path).expect("draft store should open");
    let router = direct_draft_router(
        policy.path.clone(),
        "unmarked-policy",
        Arc::new(UnmarkableDraftStore(store)),
        None,
        audit_log,
    );
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("unmarked-candidate", "test:new")),
    )
    .await;

    let published = publish(&router, &draft_id, &draft_etag, &base_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(
        published
            .headers()
            .get(POLICY_DRAFT_WARNING_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some(POLICY_DRAFT_STATE_NOT_RECORDED_WARNING)
    );
    let new_etag = policy_etag_header(&published);
    assert_eq!(json!(new_etag), created["candidate_etag"]);
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, new_etag);
    assert_eq!(live["id"], "unmarked-candidate");

    // The draft is still open on the old base, so it cannot publish again.
    let kept = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(policy_etag_header(&kept), draft_etag);
    let kept = json_body(kept).await;
    assert_eq!(kept["state"], "open");
    assert_eq!(kept["base_etag"], json!(base_etag));
    let (status, body) = refusal(publish(&router, &draft_id, &draft_etag, &new_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_draft_base_stale");
    assert_eq!(current_policy(&router).await.0, new_etag);

    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 1
    });
    let publications = events_of(&capture, audit::event::POLICY_DRAFT_PUBLISHED);
    assert_eq!(publications.len(), 1);
    assert_eq!(publications[0]["draft_state_recorded"], false);
    assert_eq!(publications[0]["policy_etag"], json!(new_etag));
    assert_eq!(events_of(&capture, audit::event::POLICY_CHANGED).len(), 1);
}

/// A publication the commit itself refuses -- here the policy file cannot be
/// replaced, so nothing is written -- is audited as a refused publication
/// exactly like one refused before the commit, and keeps the draft and the
/// live policy as they were.
#[tokio::test]
async fn a_publication_the_commit_refuses_is_audited_as_refused() {
    let drafts_db = TempDb::new("policy-drafts-commit-refused");
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let store =
        storage::SqlitePolicyDraftStore::open(&drafts_db.path).expect("draft store should open");
    // A policy file in a directory that does not exist: the authority
    // cannot create its temporary file, so the persist fails before the
    // rename that would replace anything.
    let unwritable = std::env::temp_dir()
        .join(format!("greengateway-missing-{}", uuid::Uuid::new_v4()))
        .join("policy.json");
    let router = direct_draft_router(
        unwritable.clone(),
        "commit-refused-policy",
        Arc::new(store),
        None,
        audit_log,
    );
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) = create_draft(
        &router,
        &base_etag,
        Some(policy_document("commit-refused-candidate", "test:new")),
    )
    .await;

    let (status, body) = refusal(publish(&router, &draft_id, &draft_etag, &base_etag).await).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "policy persist failed");
    assert!(!unwritable.exists());
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, base_etag);
    assert_eq!(live["id"], "commit-refused-policy");
    let kept = send(
        &router,
        draft_request(Method::GET, &draft_uri(&draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(policy_etag_header(&kept), draft_etag);
    assert_eq!(json_body(kept).await["state"], "open");

    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 1
    });
    let refused = events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED);
    assert_eq!(
        refused[0],
        json!({
            "draft_id": draft_id,
            "draft_revision": 1,
            "reason": "policy_commit_failed",
            "base_etag": base_etag,
            "candidate_etag": created["candidate_etag"],
            "current_policy_etag": base_etag,
        })
    );
    assert!(events_of(&capture, audit::event::POLICY_DRAFT_PUBLISHED).is_empty());
    assert!(events_of(&capture, audit::event::POLICY_CHANGED).is_empty());
}

// Crash recovery of an unbound policy write and a draft publication
// (V-PUB-03). A test-only history or draft store parks the real handler at
// one step; the router is then dropped and a new one built on the same
// files, which is the durable state a process death at that step leaves.
// The point before the policy file's rename has no seam in the handler, so
// it is rebuilt on disk instead. Nothing here asserts whether an audit event
// survived the stop, or the history row a stop between the rename and the
// history append never writes.

/// How long a request may take to reach its stop, or to finish once released.
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// The store side of a stop: signals once it is reached, then waits until
/// the test releases it.
struct Park {
    reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

/// The test side of a stop.
pub(super) struct ParkHandle {
    reached: tokio::sync::oneshot::Receiver<()>,
    release: tokio::sync::oneshot::Sender<()>,
}

fn park() -> (Park, ParkHandle) {
    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    (
        Park {
            reached: std::sync::Mutex::new(Some(reached_tx)),
            release: std::sync::Mutex::new(Some(release_rx)),
        },
        ParkHandle {
            reached: reached_rx,
            release: release_tx,
        },
    )
}

impl Park {
    async fn wait(&self) {
        let reached = self.reached.lock().expect("park should lock").take();
        if let Some(reached) = reached {
            let _ = reached.send(());
        }
        let release = self.release.lock().expect("park should lock").take();
        if let Some(release) = release {
            let _ = release.await;
        }
    }
}

/// A policy history that stops the handler at its append, after the policy
/// file was replaced and reloaded, and never writes a version.
pub(super) struct ParkedHistory(Park);

impl ParkedHistory {
    pub(super) fn new() -> (Self, ParkHandle) {
        let (park, handle) = park();
        (Self(park), handle)
    }
}

#[async_trait::async_trait]
impl storage::PolicyHistory for ParkedHistory {
    async fn append_version(
        &self,
        _actor_user_id: &str,
        _diff_summary: &Value,
        _policy: &rbac::Policy,
    ) -> Result<rbac::policy_history::PolicyVersion, storage::RepositoryError> {
        self.0.wait().await;
        Err(storage::RepositoryError::new(
            storage::RepositoryErrorKind::Unavailable,
            "policy_history_append",
        ))
    }

    async fn list_versions(
        &self,
        _filters: &rbac::PolicyHistoryListFilters,
    ) -> Result<rbac::PolicyHistoryPage, storage::RepositoryError> {
        Ok(rbac::PolicyHistoryPage {
            versions: Vec::new(),
            next_cursor: None,
            baseline: None,
        })
    }

    async fn get_version(
        &self,
        _version: i64,
    ) -> Result<Option<rbac::policy_history::PolicyVersion>, storage::RepositoryError> {
        Ok(None)
    }
}

/// A draft store that delegates every call to `inner`, except the published
/// mark: that stops the handler before the inner store is called, so no
/// database lock is held while it waits, and it never writes the mark.
pub(super) struct ParkedDraftStore {
    inner: Arc<dyn storage::PolicyDraftStore>,
    park: Park,
}

impl ParkedDraftStore {
    pub(super) fn new(inner: Arc<dyn storage::PolicyDraftStore>) -> (Self, ParkHandle) {
        let (park, handle) = park();
        (Self { inner, park }, handle)
    }
}

#[async_trait::async_trait]
impl storage::PolicyDraftStore for ParkedDraftStore {
    fn limits(&self) -> storage::policy_drafts::PolicyDraftLimits {
        self.inner.limits()
    }

    async fn create(
        &self,
        draft: storage::policy_drafts::NewPolicyDraft<'_>,
    ) -> Result<storage::policy_drafts::PolicyDraftCreated, storage::RepositoryError> {
        self.inner.create(draft).await
    }

    async fn get(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
    ) -> Result<Option<storage::policy_drafts::PolicyDraftRecord>, storage::RepositoryError> {
        self.inner.get(owner, draft_id).await
    }

    async fn list(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
    ) -> Result<Vec<storage::policy_drafts::PolicyDraftSummary>, storage::RepositoryError> {
        self.inner.list(owner).await
    }

    async fn update(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
        expected_revision: i64,
        change: storage::policy_drafts::PolicyDraftChange<'_>,
    ) -> Result<Option<storage::policy_drafts::PolicyDraftRecord>, storage::RepositoryError> {
        match change {
            storage::policy_drafts::PolicyDraftChange::Published { .. } => {
                self.park.wait().await;
                Err(storage::RepositoryError::new(
                    storage::RepositoryErrorKind::Unavailable,
                    "policy_draft_update",
                ))
            }
            change => {
                self.inner
                    .update(owner, draft_id, expected_revision, change)
                    .await
            }
        }
    }

    async fn delete(
        &self,
        owner: &storage::policy_drafts::PolicyDraftOwner,
        draft_id: &str,
        expected_revision: i64,
    ) -> Result<bool, storage::RepositoryError> {
        self.inner.delete(owner, draft_id, expected_revision).await
    }
}

/// A request parked at its stop, on a router the test no longer holds.
///
/// Only `release` waits for the parked task. If an assertion fails first,
/// the task is still holding the policy history files when the test's
/// `TempPolicyFile` is dropped, so on Windows a failing test may leave its
/// history files behind in the temp directory. A passing test does not.
pub(super) struct StoppedRequest {
    task: tokio::task::JoinHandle<Result<Response, std::convert::Infallible>>,
    release: tokio::sync::oneshot::Sender<()>,
}

/// Send `request` to `router` on its own task and wait until it reaches the
/// stop `handle` belongs to. The router goes with the task.
pub(super) async fn stop_request_at(
    router: Router,
    request: Request<Body>,
    handle: ParkHandle,
) -> StoppedRequest {
    let task = tokio::spawn(router.oneshot(request));
    tokio::time::timeout(STOP_TIMEOUT, handle.reached)
        .await
        .expect("the request should reach its stop in time")
        .expect("the parked store should signal its stop");
    StoppedRequest {
        task,
        release: handle.release,
    }
}

impl StoppedRequest {
    /// Let the parked request finish, so it closes its database connections
    /// before the policy file's history database is deleted. What it answers
    /// is not asserted.
    pub(super) async fn release(self) {
        let _ = self.release.send(());
        let _ = tokio::time::timeout(STOP_TIMEOUT, self.task)
            .await
            .expect("the released request should finish in time");
    }
}

/// A route path that only a candidate's body carries: no identifier, ETag
/// or audit summary contains it, so a message that holds it printed a body.
pub(super) fn sentinel_route(test: &str) -> String {
    format!("/x6-sentinel-{test}")
}

/// `policy_document(policy_id, "test:new")` with one more route, at
/// `sentinel`.
pub(super) fn sentinel_policy(policy_id: &str, sentinel: &str) -> Value {
    let mut policy = policy_document(policy_id, "test:new");
    policy["routes"]
        .as_array_mut()
        .expect("a test policy has routes")
        .push(json!({
            "methods": ["GET"],
            "path_prefix": sentinel,
            "permission": "test:new"
        }));
    policy
}

/// Whether `policy` has the route at `sentinel`.
pub(super) fn serves_sentinel(policy: &Value, sentinel: &str) -> bool {
    policy["routes"].as_array().is_some_and(|routes| {
        routes
            .iter()
            .any(|route| route["path_prefix"].as_str() == Some(sentinel))
    })
}

/// The temporary files a policy write leaves beside `policy_file`, removed
/// when this is dropped, a failed assertion included.
pub(super) struct LeftoverTempFiles(Vec<std::path::PathBuf>);

impl Drop for LeftoverTempFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn leftover_temp_files(policy_file: &std::path::Path) -> LeftoverTempFiles {
    let prefix = format!(
        ".{}.",
        policy_file
            .file_name()
            .expect("the policy file has a name")
            .to_string_lossy()
    );
    let directory = policy_file
        .parent()
        .expect("the policy file has a directory");
    LeftoverTempFiles(
        fs::read_dir(directory)
            .expect("the policy directory should list")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".tmp"))
            })
            .collect(),
    )
}

/// What a write killed before its rename leaves: the candidate's complete
/// temporary file beside the untouched policy file. Rebuilt through the
/// authority's own persist with a rename that does nothing.
pub(super) fn rebuild_a_write_that_dies_before_its_rename(
    policy_file: &std::path::Path,
    candidate: &Value,
) -> LeftoverTempFiles {
    let candidate =
        rbac::Policy::validate_json_value(candidate.clone()).expect("candidate should validate");
    candidate
        .persist_to_file_with_rename(policy_file, |_temp, _target| Ok(()))
        .expect("the temporary file should be written");
    let leftovers = leftover_temp_files(policy_file);
    assert_eq!(
        leftovers.0.len(),
        1,
        "one temporary policy file should be left beside the policy file"
    );
    leftovers
}

fn captured_audit_log() -> (audit::AuditLog, audit::sink::tests::CaptureSink) {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    (audit_log, capture)
}

/// The SQLite draft store where a gateway on `policy` keeps its drafts.
fn default_draft_store(policy: &TempPolicyFile) -> Arc<dyn storage::PolicyDraftStore> {
    let path = default_policy_history_sqlite_path(&policy.path.to_string_lossy());
    Arc::new(storage::SqlitePolicyDraftStore::open(&path).expect("draft store should open"))
}

/// The draft as `GET` shows it: its ETag and body.
async fn draft_now(router: &Router, draft_id: &str) -> (String, Value) {
    let response = send(
        router,
        draft_request(Method::GET, &draft_uri(draft_id), admin(), None, &[]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let etag = policy_etag_header(&response);
    (etag, json_body(response).await)
}

async fn history_len(router: &Router) -> usize {
    policy_history_entries(router, None).await.len()
}

/// No audit payload carries a policy body: no `policy` member and no
/// `sentinel`.
fn assert_no_policy_body(capture: &audit::sink::tests::CaptureSink, sentinel: &str) {
    for event in capture.events() {
        let carries_body =
            event.payload.get("policy").is_some() || event.payload.to_string().contains(sentinel);
        assert!(!carries_body, "{} carries a policy body", event.event_type);
    }
}

fn candidate_etag_of(created: &Value) -> String {
    created["candidate_etag"]
        .as_str()
        .expect("a created draft names its candidate's ETag")
        .to_owned()
}

/// A `PUT /admin/policy` stopped after the policy file was replaced and
/// reloaded, before its history row: at restart the candidate is live whole,
/// and the retry the client would send is stale and changes nothing.
#[tokio::test]
async fn a_policy_write_that_dies_after_its_file_is_replaced_is_live_at_restart_and_its_retry_is_stale(
) {
    const POLICY_ID: &str = "x6-put-after-rename";
    let sentinel = sentinel_route("put-after-rename");
    let policy = TempPolicyFile::new(&policy_document_string(POLICY_ID, "test:old"));
    let (history, parked) = ParkedHistory::new();
    let (audit_log, first_capture) = captured_audit_log();
    let router = direct_draft_router(
        policy.path.clone(),
        POLICY_ID,
        default_draft_store(&policy),
        Some(Arc::new(history)),
        audit_log,
    );
    let (base_etag, _) = current_policy(&router).await;
    let candidate = sentinel_policy("x6-put-after-rename-candidate", &sentinel).to_string();
    let stopped = stop_request_at(
        router,
        policy_admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            admin(),
            Some(candidate.clone()),
            Some(&base_etag),
        ),
        parked,
    )
    .await;

    let (router, capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;
    assert_ne!(live_etag, base_etag, "the candidate should be live");
    assert!(serves_sentinel(&live, &sentinel));

    let disk_before = fs::read(&policy.path).expect("policy file should read");
    let history_before = history_len(&router).await;
    let retry = send(
        &router,
        policy_admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            admin(),
            Some(candidate),
            Some(&base_etag),
        ),
    )
    .await;
    assert_eq!(retry.status(), StatusCode::PRECONDITION_FAILED);
    let disk_unchanged = fs::read(&policy.path).expect("policy file should read") == disk_before;
    assert!(disk_unchanged, "the refused retry rewrote the policy file");
    assert_eq!(current_policy(&router).await.0, live_etag);
    assert_eq!(history_len(&router).await, history_before);

    assert_no_policy_body(&first_capture, &sentinel);
    assert_no_policy_body(&capture, &sentinel);
    stopped.release().await;
}

/// A draft publication killed before the policy file's rename leaves the
/// base live and the draft open, and its retry publishes exactly once.
#[tokio::test]
async fn a_draft_publication_that_dies_before_its_policy_file_is_replaced_publishes_once_at_restart(
) {
    let sentinel = sentinel_route("draft-before-rename");
    let policy = TempPolicyFile::new(&policy_document_string(
        "x6-draft-before-rename",
        "test:old",
    ));
    let candidate = sentinel_policy("x6-draft-before-rename-candidate", &sentinel);
    let (router, first_capture) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) =
        create_draft(&router, &base_etag, Some(candidate.clone())).await;
    let candidate_etag = candidate_etag_of(&created);
    drop(router);
    let _leftovers = rebuild_a_write_that_dies_before_its_rename(&policy.path, &candidate);

    let (router, capture) = captured_router(&policy);
    assert_eq!(current_policy(&router).await.0, base_etag);
    let (kept_etag, kept) = draft_now(&router, &draft_id).await;
    assert_eq!(kept_etag, draft_etag);
    assert_eq!(kept["state"], "open");
    assert_eq!(kept["base_etag"], json!(base_etag));
    assert_eq!(history_len(&router).await, 0);

    let published = publish(&router, &draft_id, &draft_etag, &base_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(policy_etag_header(&published), candidate_etag);
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, candidate_etag);
    assert!(serves_sentinel(&live, &sentinel));
    let history = policy_history_entries(&router, None).await;
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0]["diff_summary"]["action"],
        "policy_draft_published"
    );

    let (frozen_etag, _) = draft_now(&router, &draft_id).await;
    let (status, body) =
        refusal(publish(&router, &draft_id, &frozen_etag, &candidate_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{}", body["reason"]);
    assert_eq!(body["reason"], "policy_draft_published");
    assert_eq!(current_policy(&router).await.0, candidate_etag);
    assert_eq!(history_len(&router).await, 1);

    assert_no_policy_body(&first_capture, &sentinel);
    assert_no_policy_body(&capture, &sentinel);
}

/// A draft publication stopped after the policy file was replaced, before
/// its history row and its draft mark: at restart the candidate is live and
/// the draft is still open on the old base, so it cannot publish again.
#[tokio::test]
async fn a_draft_publication_that_dies_after_its_policy_file_is_replaced_cannot_publish_again_at_restart(
) {
    const POLICY_ID: &str = "x6-draft-after-rename";
    let sentinel = sentinel_route("draft-after-rename");
    let policy = TempPolicyFile::new(&policy_document_string(POLICY_ID, "test:old"));
    let (history, parked) = ParkedHistory::new();
    let (audit_log, first_capture) = captured_audit_log();
    let router = direct_draft_router(
        policy.path.clone(),
        POLICY_ID,
        default_draft_store(&policy),
        Some(Arc::new(history)),
        audit_log,
    );
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) = create_draft(
        &router,
        &base_etag,
        Some(sentinel_policy(
            "x6-draft-after-rename-candidate",
            &sentinel,
        )),
    )
    .await;
    let candidate_etag = candidate_etag_of(&created);
    let stopped = stop_request_at(
        router,
        publish_request(&draft_id, &draft_etag, &base_etag),
        parked,
    )
    .await;

    let (router, capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, candidate_etag);
    assert!(serves_sentinel(&live, &sentinel));
    let (kept_etag, kept) = draft_now(&router, &draft_id).await;
    assert_eq!(kept_etag, draft_etag);
    assert_eq!(kept["state"], "open");
    assert_eq!(kept["base_etag"], json!(base_etag));

    let disk_before = fs::read(&policy.path).expect("policy file should read");
    let history_before = history_len(&router).await;
    let (status, body) = refusal(publish(&router, &draft_id, &kept_etag, &live_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{}", body["reason"]);
    assert_eq!(body["reason"], "policy_draft_base_stale");
    let disk_unchanged = fs::read(&policy.path).expect("policy file should read") == disk_before;
    assert!(disk_unchanged, "the refused retry rewrote the policy file");
    assert_eq!(current_policy(&router).await.0, live_etag);
    assert_eq!(history_len(&router).await, history_before);

    assert_no_policy_body(&first_capture, &sentinel);
    assert_no_policy_body(&capture, &sentinel);
    stopped.release().await;
}

/// A draft publication stopped after its history row, before the draft is
/// marked published: at restart the candidate is live with its one history
/// row, and the draft, still open on the old base, cannot publish again.
#[tokio::test]
async fn a_draft_publication_that_dies_before_its_draft_is_marked_keeps_its_history_at_restart() {
    const POLICY_ID: &str = "x6-draft-before-mark";
    let sentinel = sentinel_route("draft-before-mark");
    let policy = TempPolicyFile::new(&policy_document_string(POLICY_ID, "test:old"));
    let history = rbac::PolicyHistoryStore::open(default_policy_history_sqlite_path(
        &policy.path.to_string_lossy(),
    ))
    .expect("history store should open");
    let (drafts, parked) = ParkedDraftStore::new(default_draft_store(&policy));
    let (audit_log, first_capture) = captured_audit_log();
    let router = direct_draft_router(
        policy.path.clone(),
        POLICY_ID,
        Arc::new(drafts),
        Some(Arc::new(history)),
        audit_log,
    );
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) = create_draft(
        &router,
        &base_etag,
        Some(sentinel_policy("x6-draft-before-mark-candidate", &sentinel)),
    )
    .await;
    let candidate_etag = candidate_etag_of(&created);
    let stopped = stop_request_at(
        router,
        publish_request(&draft_id, &draft_etag, &base_etag),
        parked,
    )
    .await;

    let (router, capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, candidate_etag);
    assert!(serves_sentinel(&live, &sentinel));
    let history = policy_history_entries(&router, None).await;
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0]["diff_summary"]["action"],
        "policy_draft_published"
    );
    assert_eq!(history[0]["diff_summary"]["draft_id"], json!(draft_id));
    let (kept_etag, kept) = draft_now(&router, &draft_id).await;
    assert_eq!(kept_etag, draft_etag);
    assert_eq!(kept["state"], "open");
    assert_eq!(kept["base_etag"], json!(base_etag));

    let disk_before = fs::read(&policy.path).expect("policy file should read");
    let (status, body) = refusal(publish(&router, &draft_id, &kept_etag, &live_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{}", body["reason"]);
    assert_eq!(body["reason"], "policy_draft_base_stale");
    let disk_unchanged = fs::read(&policy.path).expect("policy file should read") == disk_before;
    assert!(disk_unchanged, "the refused retry rewrote the policy file");
    assert_eq!(history_len(&router).await, 1);

    assert_no_policy_body(&first_capture, &sentinel);
    assert_no_policy_body(&capture, &sentinel);
    stopped.release().await;
}

/// A publication that got as far as its draft mark is whole at restart:
/// `policy.draft_published` is the only step left, and standalone does not
/// make it durable.
#[tokio::test]
async fn a_draft_publication_that_dies_after_its_draft_is_marked_is_complete_at_restart() {
    let sentinel = sentinel_route("draft-after-mark");
    let policy = TempPolicyFile::new(&policy_document_string("x6-draft-after-mark", "test:old"));
    let (router, first_capture) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let (draft_id, draft_etag, created) = create_draft(
        &router,
        &base_etag,
        Some(sentinel_policy("x6-draft-after-mark-candidate", &sentinel)),
    )
    .await;
    let candidate_etag = candidate_etag_of(&created);
    let published = publish(&router, &draft_id, &draft_etag, &base_etag).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(policy_etag_header(&published), candidate_etag);
    drop(published);
    drop(router);

    let (router, capture) = captured_router(&policy);
    let (live_etag, live) = current_policy(&router).await;
    assert_eq!(live_etag, candidate_etag);
    assert!(serves_sentinel(&live, &sentinel));
    let (frozen_etag, frozen) = draft_now(&router, &draft_id).await;
    assert_eq!(frozen["state"], "published");
    assert_eq!(frozen["published_etag"], json!(candidate_etag));
    assert_eq!(history_len(&router).await, 1);

    let (status, body) =
        refusal(publish(&router, &draft_id, &frozen_etag, &candidate_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{}", body["reason"]);
    assert_eq!(body["reason"], "policy_draft_published");
    assert_eq!(current_policy(&router).await.0, candidate_etag);
    assert_eq!(history_len(&router).await, 1);

    assert_no_policy_body(&first_capture, &sentinel);
    assert_no_policy_body(&capture, &sentinel);
}

fn risky_document(id: &str) -> Value {
    let mut document = policy_document(id, "test:new");
    document["default_action"] = json!("allow");
    document["enforcement_mode"] = json!("shadow");
    document
}

/// What validating `document` tells `principal` to send back when it
/// publishes it.
async fn risk_acknowledgement(
    router: &Router,
    principal: Option<auth::Principal>,
    document: &Value,
) -> Value {
    let response = send(
        router,
        draft_request(
            Method::POST,
            POLICY_VALIDATE_ADMIN_ROUTE,
            principal,
            Some(document.clone()),
            &[],
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["risk_acknowledgement"].clone()
}

async fn publish_acknowledging(
    router: &Router,
    (draft_id, draft_etag, base_etag): (&str, &str, &str),
    acknowledgement: &Value,
) -> Response {
    send(
        router,
        draft_request(
            Method::POST,
            &draft_publish_uri(draft_id),
            admin(),
            Some(json!({ "risk_acknowledgement": acknowledgement })),
            &[
                (POLICY_DRAFT_ETAG_HEADER, draft_etag),
                ("if-match", base_etag),
            ],
        ),
    )
    .await
}

/// Issue #243, item 9: a draft that carries risks is published only by a
/// request that acknowledges exactly those risks, of exactly that candidate,
/// over exactly that policy and those resources, as exactly that publisher,
/// and recently. Anything else writes nothing.
#[tokio::test]
async fn a_draft_with_risks_is_published_only_with_an_exact_recent_acknowledgement() {
    let policy = TempPolicyFile::new(&policy_document_string("base-policy", "test:old"));
    let (router, capture) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let document = risky_document("risky-draft");
    let (draft_id, draft_etag, draft) =
        create_draft(&router, &base_etag, Some(document.clone())).await;
    let target = (draft_id.as_str(), draft_etag.as_str(), base_etag.as_str());

    // Without one: refused, naming the risks, and nothing to send back, so a
    // publisher has to validate and read them.
    let (status, body) = refusal(publish(&router, &draft_id, &draft_etag, &base_etag).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_risks_unacknowledged");
    let risks = body["risks"].clone();
    let codes: Vec<&str> = risks
        .as_array()
        .expect("the refusal names the risks")
        .iter()
        .filter_map(|risk| risk["code"].as_str())
        .collect();
    assert!(codes.contains(&"default_action_allow"), "{body}");
    assert!(codes.contains(&"enforcement_mode_shadow"), "{body}");
    assert!(body.get("stale").is_none() && body.get("risk_acknowledgement").is_none());

    let valid = risk_acknowledgement(&router, admin(), &document).await;
    assert_eq!(valid["risks"], risks);
    assert_eq!(valid["base_etag"], json!(base_etag));
    assert_eq!(valid["candidate_etag"], draft["candidate_etag"]);
    assert_eq!(
        valid["resource_snapshot_digest"],
        draft["resource_snapshot_digest"]
    );
    assert!(
        !valid.to_string().contains("user-123"),
        "the publisher is named by a digest only"
    );

    // Each binding refuses alone.
    let with = |member: &str, value: Value| {
        let mut acknowledgement = valid.clone();
        acknowledgement[member] = value;
        acknowledgement
    };
    let at = |offset: time::Duration| {
        json!((OffsetDateTime::now_utc() + offset)
            .format(&Rfc3339)
            .expect("a time formats"))
    };
    let mut one_risk = risks.clone();
    one_risk.as_array_mut().expect("risks").pop();
    let others = risk_acknowledgement(&router, other_admin("someone-else", None), &document).await;
    for (member, acknowledgement) in [
        ("candidate_etag", with("candidate_etag", json!(base_etag))),
        (
            "base_etag",
            with("base_etag", draft["candidate_etag"].clone()),
        ),
        (
            "resource_snapshot_digest",
            with("resource_snapshot_digest", Value::Null),
        ),
        ("risks", with("risks", one_risk)),
        ("publisher", with("publisher", others["publisher"].clone())),
        (
            "issued_at",
            with(
                "issued_at",
                at(-RISK_ACKNOWLEDGEMENT_TTL - time::Duration::minutes(1)),
            ),
        ),
        (
            "issued_at",
            with("issued_at", at(time::Duration::minutes(5))),
        ),
        ("issued_at", with("issued_at", json!("yesterday"))),
    ] {
        let (status, body) =
            refusal(publish_acknowledging(&router, target, &acknowledgement).await).await;
        assert_eq!(status, StatusCode::CONFLICT, "{member}: {body}");
        assert_eq!(body["reason"], "policy_risk_acknowledgement_stale");
        assert_eq!(body["stale"], json!([member]));
        assert_eq!(body["risks"], risks);
    }
    // There is no blanket form.
    for blanket in [json!(true), json!({ "force": true })] {
        assert_eq!(
            publish_acknowledging(&router, target, &blanket)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(current_policy(&router).await.0, base_etag);
    assert!(events_of(&capture, audit::event::POLICY_CHANGED).is_empty());
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_PUBLICATION_REFUSED).len() == 9
    });
    let refused = events_of(&capture, audit::event::POLICY_PUBLICATION_REFUSED);
    assert_eq!(refused[0]["codes"], json!(["policy_risks_unacknowledged"]));
    assert_eq!(
        refused[1]["codes"],
        json!(["policy_risk_acknowledgement_stale"])
    );
    assert_eventually(Duration::from_secs(1), || {
        events_of(&capture, audit::event::POLICY_DRAFT_PUBLISH_REFUSED).len() == 9
    });

    // The exact one publishes, and the change says the risks were
    // acknowledged.
    let published = publish_acknowledging(&router, target, &valid).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eventually(Duration::from_secs(1), || {
        !events_of(&capture, audit::event::POLICY_CHANGED).is_empty()
    });
    let changed = &events_of(&capture, audit::event::POLICY_CHANGED)[0];
    assert_eq!(changed["risks_acknowledged"], json!(true));
    assert!(changed["risks"]
        .as_array()
        .expect("risks")
        .contains(&json!("default_action_allow")));
}

/// A candidate without risks needs no acknowledgement, and one sent for it
/// is of another candidate.
#[tokio::test]
async fn a_draft_without_risks_needs_no_acknowledgement() {
    let policy = TempPolicyFile::new(&policy_document_string("base-policy", "test:old"));
    let (router, _) = captured_router(&policy);
    let (base_etag, _) = current_policy(&router).await;
    let document = policy_document("plain-draft", "test:new");
    assert_eq!(
        risk_acknowledgement(&router, admin(), &document).await,
        Value::Null
    );
    let risky = risk_acknowledgement(&router, admin(), &risky_document("plain-draft")).await;
    let (draft_id, draft_etag, _) = create_draft(&router, &base_etag, Some(document)).await;
    let target = (draft_id.as_str(), draft_etag.as_str(), base_etag.as_str());
    let (status, body) = refusal(publish_acknowledging(&router, target, &risky).await).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "policy_risk_acknowledgement_stale");
    assert_eq!(
        publish(&router, &draft_id, &draft_etag, &base_etag)
            .await
            .status(),
        StatusCode::OK
    );
}
