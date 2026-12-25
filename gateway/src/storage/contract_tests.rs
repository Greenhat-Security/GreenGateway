//! Behavior-level contract tests for the repository traits.
//!
//! Every assertion goes through a `&dyn Trait`, never a concrete adapter,
//! so the same contracts can run against the PostgreSQL implementations in
//! later PRs of issue #241. The SQLite adapters here are the reference
//! implementations.
//!
//! These tests also prove the blocking-migration claim: a repository call
//! held hostage by a long-held SQLite write lock (or a deliberately gated
//! store) must not stall Tokio's request executors.

use std::{
    fs,
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

use serde_json::{json, Value};

use crate::audit::{
    query::{AuditQueryFilters, AuditQueryPage},
    Actor, AuditEvent,
};
use crate::auth::{
    change_actor::ChangeActor,
    principal_directory::{
        PrincipalDirectory, PrincipalDirectoryKey, PrincipalDirectoryListFilters,
        PrincipalObservation,
    },
    tokens::{
        CreateTokenRequest, SqliteTokenStore, TokenListFilters, TokenVerification,
        TokenVerificationFailure, VerifiedToken,
    },
    ServiceTokenValidator, SessionCredential, SessionValidator,
};
use crate::authority_events::caller_operation::{
    test_caller_key, CallerKeyReservation, CallerKeyState, CallerOperation, CallerOperationBinding,
};
use crate::rbac::{
    policy_history::{PolicyHistoryListFilters, PolicyHistoryStore},
    Policy,
};
use crate::storage::{
    analysis_suppressions::{
        is_analysis_suppression_id, is_policy_etag, is_sha256_digest, AnalysisSuppressionActor,
        AnalysisSuppressionCreated, AnalysisSuppressionLimits, NewAnalysisSuppression,
        ANALYSIS_SUPPRESSION_ID_PREFIX,
    },
    policy_approvals::{
        is_policy_approval_id, NewPolicyApproval, PolicyApprovalDecision, PolicyApprovalLimits,
        PolicyApprovalPerson, PolicyApprovalRequested, PolicyApprovalState, PolicyApprovalSummary,
        POLICY_APPROVAL_CLOSED_KEPT, POLICY_APPROVAL_ID_PREFIX,
    },
    policy_drafts::{
        is_policy_draft_id, NewPolicyDraft, PolicyDraftChange, PolicyDraftCreated,
        PolicyDraftLimits, PolicyDraftOwner, PolicyResourcePin, MAX_POLICY_RESOURCE_SNAPSHOT_BYTES,
        POLICY_DRAFT_ID_PREFIX,
    },
    AnalysisSuppressionStore, AuditEventStore, PolicyApprovalStore, PolicyDraftStore,
    PolicyHistory, PrincipalDirectoryStore, RepositoryError, RepositoryErrorKind,
    ServiceTokenStore, SqliteAnalysisSuppressionStore, SqliteAuditEventStore,
    SqlitePolicyApprovalStore, SqlitePolicyDraftStore,
};

// ---------------------------------------------------------------------------
// Audit event/query store contract
// ---------------------------------------------------------------------------

/// Assert the audit store contract: idempotent inserts keyed by `event_id`,
/// newest-first keyset pagination, and filter behavior.
async fn audit_event_store_contract(store: &dyn AuditEventStore) {
    let mut event_a_payload = json!({ "status": 200 });
    event_a_payload
        .as_object_mut()
        .expect("contract payload is an object")
        .insert("path".to_owned(), json!("/a"));
    let event_a = contract_event("evt-a", "audit.contract", event_a_payload);
    let event_b = contract_event("evt-b", "audit.contract", json!({ "status": 403 }));

    // At-least-once insertion: replaying a batch and duplicating an
    // event_id inside one batch must still store exactly one row per id.
    store
        .insert_events(std::slice::from_ref(&event_a))
        .await
        .expect("first audit insert should succeed");
    store
        .insert_events(&[event_a.clone(), event_b.clone()])
        .await
        .expect("replayed audit insert should succeed");
    store
        .insert_events(&[
            contract_event("evt-c", "audit.contract", json!({ "status": 200 })),
            contract_event("evt-c", "audit.contract", json!({ "status": 200 })),
        ])
        .await
        .expect("audit insert with an intra-batch duplicate should succeed");

    for index in 0..4 {
        store
            .insert_events(&[contract_event(
                &format!("evt-page-{index}"),
                "audit.contract.page",
                json!({ "status": 200 }),
            )])
            .await
            .expect("audit insert should succeed");
    }

    // Keyset pagination: walking the cursor must enumerate every stored row
    // exactly once, newest-first, and terminate.
    let mut collected = Vec::new();
    let mut before_id = None;
    loop {
        let page = store
            .query_events(&query_filters(before_id, 2))
            .await
            .expect("keyset page should query");
        collected.extend(event_ids(&page));
        assert!(
            page.events.len() <= 2,
            "pages must respect the requested limit"
        );
        match page.next_cursor {
            Some(cursor) => before_id = Some(cursor),
            None => break,
        }
    }
    assert_eq!(
        collected,
        [
            "evt-page-3",
            "evt-page-2",
            "evt-page-1",
            "evt-page-0",
            "evt-c",
            "evt-b",
            "evt-a"
        ],
        "keyset walk must be newest-first, gapless, and duplicate-free"
    );

    // Idempotency: exactly one stored row per event_id.
    let all = store
        .query_events(&query_filters(None, 100))
        .await
        .expect("full audit page should query");
    assert_eq!(all.next_cursor, None);
    let mut all_ids = event_ids(&all);
    all_ids.sort();
    assert_eq!(
        all_ids,
        [
            "evt-a",
            "evt-b",
            "evt-c",
            "evt-page-0",
            "evt-page-1",
            "evt-page-2",
            "evt-page-3"
        ],
        "replayed and intra-batch duplicate event_ids must be stored exactly once"
    );

    // Filters: type, method-derived status, and actor.
    let denied = store
        .query_events(&AuditQueryFilters {
            from: None,
            to: None,
            event_type: Some("audit.contract".to_owned()),
            actor: None,
            actor_issuer: None,
            actor_auth_mode: None,
            method: None,
            path: Some("/a".to_owned()),
            status: Some(200),
            matched_rule_id: None,
            reason: None,
            request_id: None,
            client_request_id: None,
            source_ip: None,
            limit: 100,
            before_id: None,
        })
        .await
        .expect("filtered audit query should succeed");
    assert_eq!(
        event_ids(&denied),
        ["evt-a"],
        "path and status filters must combine"
    );

    let by_actor = store
        .query_events(&AuditQueryFilters {
            from: None,
            to: None,
            event_type: None,
            actor: Some("user-contract".to_owned()),
            actor_issuer: None,
            actor_auth_mode: None,
            method: None,
            path: None,
            status: None,
            matched_rule_id: None,
            reason: None,
            request_id: None,
            client_request_id: None,
            source_ip: None,
            limit: 100,
            before_id: None,
        })
        .await
        .expect("actor-filtered audit query should succeed");
    assert_eq!(
        by_actor.events.len(),
        all.events.len(),
        "every contract event carries the contract actor"
    );

    audit_reason_filter_contract(store).await;
    audit_request_id_filter_contract(store).await;
}

async fn audit_reason_filter_contract(store: &dyn AuditEventStore) {
    let mut events = [
        ("reason-direct", json!({"reason": "invalid_params"})),
        (
            "reason-detailed",
            json!({"reason": "work_error", "failure_reason": "invalid_params"}),
        ),
        (
            "reason-both",
            json!({"reason": "invalid_params", "failure_reason": "invalid_params"}),
        ),
        (
            "reason-detail-only",
            json!({"failure_reason": "invalid_params"}),
        ),
        ("reason-prefix", json!({"reason": "invalid_params_extra"})),
        ("reason-case", json!({"failure_reason": "INVALID_PARAMS"})),
        ("reason-missing", json!({})),
        ("reason-unrelated", json!({"message": "invalid_params"})),
        (
            "reason-nested",
            json!({"data": {"reason": "invalid_params", "failure_reason": "invalid_params"}}),
        ),
        (
            "reason-null",
            json!({"reason": null, "failure_reason": null}),
        ),
        (
            "reason-number",
            json!({"reason": 123, "failure_reason": 456}),
        ),
        (
            "reason-bool",
            json!({"reason": true, "failure_reason": false}),
        ),
        (
            "reason-array",
            json!({"reason": ["invalid_params"], "failure_reason": {"reason": "invalid_params"}}),
        ),
    ]
    .into_iter()
    .map(|(id, payload)| contract_event(id, "audit.contract.reason", payload))
    .collect::<Vec<_>>();
    events.push(contract_event(
        "reason-other-event-type",
        "audit.contract.other",
        json!({"reason": "invalid_params", "failure_reason": "invalid_params"}),
    ));
    store
        .insert_events(&events)
        .await
        .expect("reason filter fixtures should insert");

    let mut filters = AuditQueryFilters {
        event_type: Some("audit.contract.reason".to_owned()),
        reason: Some("invalid_params".to_owned()),
        ..query_filters(None, 2)
    };
    let mut collected = Vec::new();
    loop {
        let page = store
            .query_events(&filters)
            .await
            .expect("reason-filtered page should query");
        assert!(page.events.len() <= filters.limit);
        collected.extend(event_ids(&page));
        match page.next_cursor {
            Some(cursor) => {
                assert!(filters.before_id.is_none_or(|previous| cursor < previous));
                filters.before_id = Some(cursor);
            }
            None => break,
        }
    }
    assert_eq!(
        collected,
        [
            "reason-detail-only",
            "reason-both",
            "reason-detailed",
            "reason-direct"
        ],
        "reason matches either top-level string exactly and paginates without duplicates or gaps"
    );

    filters.before_id = None;
    filters.reason = Some("work_error".to_owned());
    let category = store
        .query_events(&filters)
        .await
        .expect("existing category should remain queryable");
    assert_eq!(event_ids(&category), ["reason-detailed"]);
    assert_eq!(category.next_cursor, None);

    for reason in [
        "invalid",
        "params",
        "123",
        "456",
        "true",
        "false",
        "unknown_reason",
    ] {
        filters.reason = Some(reason.to_owned());
        let page = store
            .query_events(&filters)
            .await
            .expect("nonmatching reason should query");
        assert!(page.events.is_empty(), "unexpected match for {reason}");
        assert_eq!(page.next_cursor, None);
    }
}

/// One request's events share its ID; the filter finds all of them and
/// nothing else, and combines with the other filters.
async fn audit_request_id_filter_contract(store: &dyn AuditEventStore) {
    let events = [
        ("request-id-auth", "auth.success", "gw/one+1="),
        ("request-id-other", "auth.success", "gw/one+1"),
        ("request-id-observed", "http.request_observed", "gw/one+1="),
    ]
    .map(|(event_id, event_type, request_id)| {
        let mut event = contract_event(event_id, event_type, json!({}));
        event.request_id = request_id.to_owned();
        event
    });
    store
        .insert_events(&events)
        .await
        .expect("request ID fixtures should insert");

    let mut filters = AuditQueryFilters {
        request_id: Some("gw/one+1=".to_owned()),
        client_request_id: None,
        source_ip: None,
        ..query_filters(None, 10)
    };
    let page = store
        .query_events(&filters)
        .await
        .expect("a request ID should query");
    assert_eq!(event_ids(&page), ["request-id-observed", "request-id-auth"]);
    filters.event_type = Some("auth.success".to_owned());
    let page = store
        .query_events(&filters)
        .await
        .expect("a request ID should combine with another filter");
    assert_eq!(event_ids(&page), ["request-id-auth"]);
    filters.request_id = Some("gw/one".to_owned());
    let page = store
        .query_events(&filters)
        .await
        .expect("an unknown request ID should query");
    assert!(page.events.is_empty());

    // The ID a caller sent is kept on the request record, apart from the
    // request's own ID, and found by its own filter only.
    let mut sent = contract_event(
        "request-id-sent",
        "http.request_observed",
        json!({ "client_request_id": "caller/one" }),
    );
    sent.request_id = "gw/two".to_owned();
    let mut not_text = contract_event(
        "request-id-sent-number",
        "http.request_observed",
        json!({ "client_request_id": 7 }),
    );
    not_text.request_id = "caller/one".to_owned();
    store
        .insert_events(&[sent, not_text])
        .await
        .expect("caller request ID fixtures should insert");
    let filters = AuditQueryFilters {
        client_request_id: Some("caller/one".to_owned()),
        ..query_filters(None, 10)
    };
    let page = store
        .query_events(&filters)
        .await
        .expect("a caller's request ID should query");
    assert_eq!(event_ids(&page), ["request-id-sent"]);

    // The client address is matched whole: no prefix of it finds the event.
    let mut from_address = contract_event("request-from-address", "auth.failure", json!({}));
    from_address.source_ip = "203.0.113.77".to_owned();
    from_address.request_id = "gw/three".to_owned();
    store
        .insert_events(&[from_address])
        .await
        .expect("the address fixture should insert");
    for (address, found) in [("203.0.113.77", true), ("203.0.113.7", false)] {
        let filters = AuditQueryFilters {
            source_ip: Some(address.to_owned()),
            ..query_filters(None, 10)
        };
        let page = store
            .query_events(&filters)
            .await
            .expect("a client address should query");
        assert_eq!(
            event_ids(&page),
            if found {
                vec!["request-from-address".to_owned()]
            } else {
                Vec::new()
            },
            "{address}"
        );
    }
}

async fn request_observation_contract(store: &dyn AuditEventStore) {
    use crate::audit::query::RequestObservationFilters;
    let mut events = (0..1005).map(|index| {
        let mut event = contract_event(&format!("observation-{index:04}"), "http.request_observed",
            json!({"method": "GET", "path": "/a_%/items", "status": 200, "routing_context_known": true}));
        event.timestamp = "2026-01-01T00:00:00Z".to_owned();
        event
    }).collect::<Vec<_>>();
    for (id, event_type, method, path, timestamp) in [
        (
            "different-method",
            "http.request_observed",
            "POST",
            "/a_%/items",
            "2026-01-01T00:00:00Z",
        ),
        (
            "different-case",
            "http.request_observed",
            "GET",
            "/A_%/items",
            "2026-01-01T00:00:00Z",
        ),
        (
            "literal-prefix",
            "http.request_observed",
            "GET",
            "/abc/items",
            "2026-01-01T00:00:00Z",
        ),
        (
            "different-type",
            "audit.other",
            "GET",
            "/a_%/items",
            "2026-01-01T00:00:00Z",
        ),
        (
            "outside-window",
            "http.request_observed",
            "GET",
            "/a_%/items",
            "2026-01-02T00:00:00Z",
        ),
    ] {
        let mut event = contract_event(id, event_type, json!({"method": method, "path": path}));
        event.timestamp = timestamp.to_owned();
        events.push(event);
    }
    store
        .insert_events(&events)
        .await
        .expect("observations ingest");
    let historical = store
        .query_events(&AuditQueryFilters {
            from: Some("2026-01-01T00:00:00Z".to_owned()),
            to: Some("2026-01-01T00:00:00Z".to_owned()),
            event_type: Some("http.request_observed".to_owned()),
            path: Some("/abc/items".to_owned()),
            ..query_filters(None, 100)
        })
        .await
        .expect("historical time bounds bind as text on both backends");
    assert_eq!(event_ids(&historical), ["literal-prefix"]);
    let mut filters = RequestObservationFilters {
        from: Some("2026-01-01T00:00:00Z".to_owned()),
        to: Some("2026-01-01T00:00:00Z".to_owned()),
        methods: vec![" get ".to_owned(), "GET".to_owned()],
        path_exact: None,
        path_prefix: Some("/a_%/".to_owned()),
        before_id: None,
    };
    let first = store
        .query_request_observations(&filters)
        .await
        .expect("first page");
    assert_eq!(first.len(), 1000);
    assert_eq!(first[0].event_id, "observation-1004");
    assert_eq!(
        first[0].actor.as_ref().expect("actor").user_id,
        "user-contract"
    );
    assert_eq!(first[0].status, Some(200));
    assert!(first[0].payload_json.contains("routing_context_known"));
    filters.before_id = first.last().map(|row| row.id);
    let last = store
        .query_request_observations(&filters)
        .await
        .expect("last page");
    assert_eq!(
        last.iter()
            .map(|row| row.event_id.as_str())
            .collect::<Vec<_>>(),
        [
            "observation-0004",
            "observation-0003",
            "observation-0002",
            "observation-0001",
            "observation-0000"
        ]
    );
    filters.before_id = last.last().map(|row| row.id);
    assert!(store
        .query_request_observations(&filters)
        .await
        .expect("end")
        .is_empty());
    filters.before_id = None;
    filters.methods = vec!["*".to_owned()];
    filters.path_exact = Some("/abc/items".to_owned());
    let exact = store
        .query_request_observations(&filters)
        .await
        .expect("exact overrides prefix");
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].event_id, "literal-prefix");
    filters.path_exact = None;
    let wildcard = store
        .query_request_observations(&filters)
        .await
        .expect("wildcard method");
    assert_eq!(wildcard[0].event_id, "different-method");
}

#[tokio::test]
async fn sqlite_audit_event_store_satisfies_the_contract() {
    let db = TempDb::new("audit-contract");
    let store = SqliteAuditEventStore::open(&db.path).expect("audit store should open");
    audit_event_store_contract(&store).await;
    request_observation_contract(&store).await;
}

#[tokio::test]
async fn sqlite_audit_event_store_classifies_a_non_database_file_as_unavailable() {
    let db = TempDb::new("audit-notadb");
    fs::write(&db.path, b"this is not a sqlite database at all").expect("junk file should write");

    let error = match SqliteAuditEventStore::open(&db.path) {
        Ok(_) => panic!("opening a non-database file should fail"),
        Err(error) => error,
    };

    assert_eq!(
        error.kind(),
        RepositoryErrorKind::Unavailable,
        "a file that is not a database must classify as unavailable: {error}"
    );
}

// ---------------------------------------------------------------------------
// Service-token store contract
// ---------------------------------------------------------------------------

/// Assert the service-token contract: create/verify/revoke/rotate lifecycle
/// with revocation that is idempotent, monotonic, and never resurrected.
async fn service_token_store_contract(store: &dyn ServiceTokenStore) {
    // A name is kept through a listing and a rotation, and is not unique.
    let mut named = Vec::new();
    for _ in 0..2 {
        let created = store
            .create(
                CreateTokenRequest {
                    name: Some("Nightly \u{e9}xport".to_owned()),
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "contract-actor".to_owned(),
                    expires_at: None,
                },
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("a named token should create");
        assert_eq!(created.record.name.as_deref(), Some("Nightly \u{e9}xport"));
        named.push(created.record.id);
    }
    let rotated = store
        .rotate(&named[0], &ChangeActor::for_test("rotating-admin"))
        .await
        .expect("rotation should answer")
        .expect("the token exists");
    assert_eq!(rotated.record.name.as_deref(), Some("Nightly \u{e9}xport"));
    let listed = store
        .list(&TokenListFilters {
            limit: 100,
            cursor: None,
        })
        .await
        .expect("list")
        .tokens;
    assert!(named.iter().all(|id| listed.iter().any(|record| {
        &record.id == id && record.name.as_deref() == Some("Nightly \u{e9}xport")
    })));

    let created = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "contract-actor".to_owned(),
                expires_at: None,
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .await
        .expect("token should create");

    assert!(
        created.plaintext_token.starts_with("ggw_"),
        "plaintext tokens must use the service-token marker"
    );
    assert_eq!(
        created.record.token_prefix.len(),
        "ggw_".len() + 10,
        "only a bounded display prefix is exposed"
    );

    // Verify accepts the fresh token and records use.
    match store
        .verify(&created.plaintext_token)
        .await
        .expect("fresh token verification should query")
    {
        TokenVerification::Valid(verified) => {
            assert_eq!(verified.id, created.record.id);
            assert_eq!(verified.scopes, vec!["admin:tokens:read".to_owned()]);
            assert!(
                verified.last_used_at.is_some(),
                "successful verification must update last_used_at"
            );
        }
        other => panic!("fresh token should verify, got {other:?}"),
    }

    // Revoke is idempotent and keeps the first revoked_at.
    let first_revoke = store
        .revoke(
            &created.record.id,
            &ChangeActor::for_test("contract-revoker"),
        )
        .await
        .expect("revoke should query")
        .expect("revoked token should exist");
    let revoked_at = first_revoke
        .revoked_at
        .clone()
        .expect("revoke must set revoked_at");
    let second_revoke = store
        .revoke(
            &created.record.id,
            &ChangeActor::for_test("contract-revoker"),
        )
        .await
        .expect("second revoke should query")
        .expect("revoked token should still exist");
    assert_eq!(
        second_revoke.revoked_at.as_deref(),
        Some(revoked_at.as_str()),
        "revocation must be idempotent and keep the first timestamp"
    );

    assert_eq!(
        store
            .verify(&created.plaintext_token)
            .await
            .expect("revoked verification should query"),
        TokenVerification::Invalid(TokenVerificationFailure::Revoked),
        "a revoked token must never verify again"
    );

    // Rotating a revoked token is a conflict, not a silent success.
    let rotate_error = match store
        .rotate(
            &created.record.id,
            &ChangeActor::for_test("contract-rotator"),
        )
        .await
    {
        // `CreatedToken` deliberately has no `Debug`: the plaintext token
        // must never be formattable into a panic message.
        Ok(_) => panic!("rotating a revoked token must fail"),
        Err(error) => error,
    };
    assert_eq!(
        rotate_error.kind(),
        RepositoryErrorKind::Conflict,
        "rotate-after-revoke must classify as conflict: {rotate_error}"
    );

    // Rotation mints a new plaintext and invalidates the old one, while
    // preserving the record's identity, scopes, and expiry.
    let live = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned(), "mcp:tools".to_owned()],
                created_by: "contract-actor".to_owned(),
                expires_at: Some("2999-01-01T00:00:00Z".to_owned()),
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .await
        .expect("live token should create");
    let rotated = store
        .rotate(&live.record.id, &ChangeActor::for_test("contract-rotator"))
        .await
        .expect("live rotate should query")
        .expect("live token should exist");
    assert_eq!(rotated.record.id, live.record.id);
    assert_eq!(rotated.record.scopes, live.record.scopes);
    assert_ne!(rotated.plaintext_token, live.plaintext_token);
    assert_eq!(
        store
            .verify(&live.plaintext_token)
            .await
            .expect("old plaintext verification should query"),
        TokenVerification::Invalid(TokenVerificationFailure::NotFound),
        "the pre-rotation plaintext must stop verifying"
    );
    assert!(matches!(
        store
            .verify(&rotated.plaintext_token)
            .await
            .expect("rotated plaintext verification should query"),
        TokenVerification::Valid(_)
    ));
}

#[tokio::test]
async fn sqlite_service_token_store_satisfies_the_contract() {
    let db = TempDb::new("token-contract");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    service_token_store_contract(&store).await;
}

// ---------------------------------------------------------------------------
// Service-token change evidence (issue #425, PR 2b)
// ---------------------------------------------------------------------------

/// One change-evidence row as both stores record it: the generated
/// identifiers, who acted (subject, issuer, kind and auth mode), what they
/// did and to which token.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TokenChangeEvidence {
    event_id: String,
    operation_id: String,
    actor_user_id: String,
    actor_issuer: Option<String>,
    actor_kind: Option<String>,
    actor_auth_mode: Option<String>,
    action: String,
    token_id: String,
}

/// The actor an admin endpoint would build for a principal authenticated
/// by `auth_method`, optionally vouched for by `issuer`.
fn principal_actor(
    subject: &str,
    issuer: Option<&str>,
    auth_method: crate::auth::AuthMethod,
) -> ChangeActor {
    ChangeActor::from_principal(&crate::auth::Principal {
        user_id: subject.to_owned(),
        issuer: issuer.map(str::to_owned),
        email: Some("evidence-actor@example.test".to_owned()),
        org_id: Some("org-evidence".to_owned()),
        roles: vec!["token-admin".to_owned()],
        session_id: "session-evidence".to_owned(),
        auth_method,
        scopes: None,
        verified_claims: Vec::new(),
    })
}

/// How the shared contract reads a store's evidence. Test-only: nothing in
/// production reads evidence yet (delivery is a later #425 slice), so each
/// backend's reader queries its own table directly.
#[async_trait::async_trait]
trait TokenChangeEvidenceReader: Send + Sync {
    /// Every row, in commit order.
    async fn rows(&self) -> Vec<TokenChangeEvidence>;

    /// Every stored column of every row as text, for the no-token-material
    /// check and for comparing the table across a restart.
    async fn stored_text(&self) -> Vec<String>;
}

struct SqliteTokenEvidence {
    path: PathBuf,
}

#[async_trait::async_trait]
impl TokenChangeEvidenceReader for SqliteTokenEvidence {
    async fn rows(&self) -> Vec<TokenChangeEvidence> {
        sqlite_token_evidence(&self.path)
    }

    async fn stored_text(&self) -> Vec<String> {
        sqlite_token_evidence_text(&self.path)
    }
}

fn sqlite_token_evidence(path: &PathBuf) -> Vec<TokenChangeEvidence> {
    let connection = rusqlite::Connection::open(path).expect("evidence database should open");
    let mut statement = connection
        .prepare(
            "SELECT event_id, operation_id, actor_user_id, actor_issuer, actor_kind, \
                    actor_auth_mode, action, token_id \
             FROM service_token_change_evidence ORDER BY sequence",
        )
        .expect("evidence query should prepare");
    statement
        .query_map([], |row| {
            Ok(TokenChangeEvidence {
                event_id: row.get(0)?,
                operation_id: row.get(1)?,
                actor_user_id: row.get(2)?,
                actor_issuer: row.get(3)?,
                actor_kind: row.get(4)?,
                actor_auth_mode: row.get(5)?,
                action: row.get(6)?,
                token_id: row.get(7)?,
            })
        })
        .expect("evidence query should run")
        .collect::<Result<Vec<_>, _>>()
        .expect("evidence rows should decode")
}

/// Every column the SQLite evidence table holds, rendered as text whatever
/// its storage class, one string per row in commit order.
fn sqlite_token_evidence_text(path: &PathBuf) -> Vec<String> {
    use rusqlite::types::ValueRef;

    let connection = rusqlite::Connection::open(path).expect("evidence database should open");
    let mut statement = connection
        .prepare("SELECT * FROM service_token_change_evidence ORDER BY sequence")
        .expect("evidence query should prepare");
    let columns = statement.column_count();
    statement
        .query_map([], |row| {
            (0..columns)
                .map(|index| {
                    row.get_ref(index).map(|value| match value {
                        ValueRef::Null => "NULL".to_owned(),
                        ValueRef::Integer(value) => value.to_string(),
                        ValueRef::Real(value) => value.to_string(),
                        ValueRef::Text(text) => String::from_utf8_lossy(text).into_owned(),
                        ValueRef::Blob(blob) => hex::encode(blob),
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|values| values.join("|"))
        })
        .expect("evidence query should run")
        .collect::<Result<Vec<_>, _>>()
        .expect("evidence rows should decode")
}

/// Assert the change-evidence contract both service-token stores share
/// (issue #425): every committed issue, rotate and revoke records its actor
/// -- subject, canonical issuer, kind and auth mode -- and action exactly
/// once, in commit order and under its own operation; a call that changes
/// nothing records nothing; an actor evidence cannot record exactly is
/// refused before anything changes; the creator stays the creator; and no
/// row carries token material.
async fn service_token_change_evidence_contract(
    store: &dyn ServiceTokenStore,
    evidence: &dyn TokenChangeEvidenceReader,
) {
    use crate::auth::AuthMethod;

    // A bearer principal from a provider issues.
    let created = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "creating-admin".to_owned(),
                expires_at: None,
            },
            &principal_actor(
                "creating-admin",
                Some("https://issuer-idp.example.test"),
                AuthMethod::Bearer,
            ),
        )
        .await
        .expect("token should create");
    let id = created.record.id.clone();
    assert_eq!(
        evidence
            .rows()
            .await
            .iter()
            .map(|row| (row.action.as_str(), row.token_id.as_str()))
            .collect::<Vec<_>>(),
        [("service_token.issue", id.as_str())],
        "the issue is the token's first evidence row"
    );

    // A person signed in through a provider rotates (its issuer recorded in
    // the canonical form audit and policy use); a service token revokes.
    let rotated = store
        .rotate(
            &id,
            &principal_actor(
                "rotating-admin",
                Some(" https://idp.example.test/ "),
                AuthMethod::Cookie,
            ),
        )
        .await
        .expect("rotate should commit")
        .expect("token should exist");
    let revoked = store
        .revoke(
            &id,
            &principal_actor(
                "service-token:token_revoker",
                None,
                AuthMethod::ServiceToken,
            ),
        )
        .await
        .expect("revoke should commit")
        .expect("token should exist");
    let revoked_at = revoked.revoked_at.clone().expect("revoke sets revoked_at");

    // Calls that change nothing record nothing: a repeat revoke, a rotate
    // of a revoked token, and either change against an unknown token.
    let repeat = store
        .revoke(&id, &ChangeActor::for_test("second-revoker"))
        .await
        .expect("a repeat revoke should answer")
        .expect("token should still exist");
    assert_eq!(repeat.revoked_at.as_deref(), Some(revoked_at.as_str()));
    let refused = match store
        .rotate(&id, &ChangeActor::for_test("late-rotator"))
        .await
    {
        Ok(_) => panic!("rotating a revoked token must fail"),
        Err(error) => error,
    };
    assert_eq!(refused.kind(), RepositoryErrorKind::Conflict, "{refused}");
    assert!(store
        .revoke("token_absent", &ChangeActor::for_test("revoking-admin"))
        .await
        .expect("an unknown revoke should answer")
        .is_none());
    assert!(matches!(
        store
            .rotate("token_absent", &ChangeActor::for_test("rotating-admin"))
            .await,
        Ok(None)
    ));

    let rows = evidence.rows().await;
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.action.as_str(),
                row.actor_user_id.as_str(),
                row.actor_issuer.as_deref(),
                row.actor_kind.as_deref(),
                row.actor_auth_mode.as_deref(),
                row.token_id.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "service_token.issue",
                "creating-admin",
                Some("https://issuer-idp.example.test"),
                Some("principal"),
                Some("bearer_token"),
                id.as_str()
            ),
            (
                "service_token.rotate",
                "rotating-admin",
                Some("https://idp.example.test"),
                Some("principal"),
                Some("session_cookie"),
                id.as_str()
            ),
            (
                "service_token.revoke",
                "service-token:token_revoker",
                None,
                Some("service_token"),
                Some("service_token"),
                id.as_str()
            ),
        ],
        "one row per committed change, naming who made it and how they authenticated"
    );
    for row in &rows {
        for generated in [&row.event_id, &row.operation_id] {
            uuid::Uuid::parse_str(generated).expect("generated identifiers are UUIDs");
        }
        assert_ne!(row.event_id, row.operation_id);
    }
    assert_eq!(
        rows.iter()
            .map(|row| row.operation_id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        rows.len(),
        "each store call is its own operation"
    );
    assert_eq!(
        store
            .get_by_id(&id)
            .await
            .expect("token should read")
            .expect("token should exist")
            .created_by,
        "creating-admin",
        "the creator is not rewritten; the evidence names who changed the token"
    );

    // An unattributable change is refused before anything changes, and is
    // not mistaken for the caller's parameter error.
    let live = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "creating-admin".to_owned(),
                expires_at: None,
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .await
        .expect("live token should create");
    let listed = || async {
        store
            .list(&TokenListFilters {
                limit: 100,
                cursor: None,
            })
            .await
            .expect("tokens should list")
            .tokens
            .len()
    };
    let tokens_before = listed().await;
    let oversized = "a".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_BYTES + 1);
    let oversized_issuer = "i".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_ISSUER_BYTES + 1);
    for actor in [
        ChangeActor::for_test(""),
        ChangeActor::for_test(&oversized),
        ChangeActor::for_test_with_issuer("issuing-admin", ""),
        ChangeActor::for_test_with_issuer("issuing-admin", &oversized_issuer),
        // Only a principal is vouched for by an issuer.
        ChangeActor::service_token_with_issuer_for_test(
            "service-token:token_revoker",
            "https://idp.example.test",
        ),
    ] {
        let rotate_error = match store.rotate(&live.record.id, &actor).await {
            Ok(_) => panic!("an unrecordable rotate must be refused: {actor:?}"),
            Err(error) => error,
        };
        let revoke_error = store
            .revoke(&live.record.id, &actor)
            .await
            .expect_err("an unrecordable revoke must be refused");
        let issue_error = match store
            .create(
                CreateTokenRequest {
                    name: None,
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "creating-admin".to_owned(),
                    expires_at: None,
                },
                &actor,
            )
            .await
        {
            Ok(_) => panic!("an unrecordable issue must be refused: {actor:?}"),
            Err(error) => error,
        };
        for error in [rotate_error, revoke_error, issue_error] {
            assert_eq!(error.kind(), RepositoryErrorKind::InvalidData, "{error}");
            assert_eq!(error.invalid_parameter_name(), None);
        }
    }
    assert!(
        matches!(
            store
                .verify(&live.plaintext_token)
                .await
                .expect("verification should query"),
            TokenVerification::Valid(_)
        ),
        "the refused changes changed nothing"
    );
    assert_eq!(
        listed().await,
        tokens_before,
        "a refused issue minted nothing"
    );
    assert_eq!(evidence.rows().await.len(), 4);
    let longest = "a".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_BYTES);
    let longest_issuer = "i".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_ISSUER_BYTES);
    let rerotated = store
        .rotate(
            &live.record.id,
            &ChangeActor::for_test_with_issuer(&longest, &longest_issuer),
        )
        .await
        .expect("an actor at the principal bounds is recorded")
        .expect("token should exist");
    let rows = evidence.rows().await;
    assert_eq!(rows.len(), 5);
    assert_eq!(
        (rows[3].action.as_str(), rows[3].token_id.as_str()),
        ("service_token.issue", live.record.id.as_str())
    );
    assert_eq!(rows[4].actor_user_id, longest);
    assert_eq!(
        rows[4].actor_issuer.as_deref(),
        Some(longest_issuer.as_str())
    );
    assert_eq!(
        (
            rows[4].actor_kind.as_deref(),
            rows[4].actor_auth_mode.as_deref()
        ),
        (Some("principal"), Some("bearer_token"))
    );

    // Identifiers and actors only: no plaintext, hash, display prefix or
    // scope reaches a row.
    let stored = evidence.stored_text().await.join("\n");
    for plaintext in [
        &created.plaintext_token,
        &rotated.plaintext_token,
        &live.plaintext_token,
        &rerotated.plaintext_token,
    ] {
        assert!(
            !stored.contains(plaintext.as_str()),
            "plaintext in evidence"
        );
        assert!(
            !stored.contains(crate::auth::tokens::hash_token(plaintext).as_str()),
            "token hash in evidence"
        );
    }
    assert!(!stored.contains("ggw_"), "no display prefix: {stored}");
    assert!(!stored.contains("admin:tokens:read"), "no scopes: {stored}");
    // The actor is its subject, issuer, kind and auth mode, never the rest
    // of the principal it came from.
    for principal_detail in [
        "evidence-actor@example.test",
        "org-evidence",
        "token-admin",
        "session-evidence",
    ] {
        assert!(
            !stored.contains(principal_detail),
            "no email, organization, role or session in evidence: {stored}"
        );
    }
    caller_bound_revocation_contract(store, evidence).await;
}

async fn caller_bound_revocation_contract(
    store: &dyn ServiceTokenStore,
    evidence: &dyn TokenChangeEvidenceReader,
) {
    use crate::auth::{tokens::test_revoke_operation_id, AuthMethod};

    let owner = principal_actor(
        "operator",
        Some("https://one.example.test"),
        AuthMethod::Bearer,
    );
    let other_issuer = principal_actor(
        "operator",
        Some("https://two.example.test"),
        AuthMethod::Bearer,
    );
    let issue = || {
        store.create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["read".to_owned()],
                created_by: owner.subject().to_owned(),
                expires_at: None,
            },
            &owner,
        )
    };
    let first = issue().await.expect("first token").record.id;
    let second = issue().await.expect("second token").record.id;
    let before = evidence.rows().await;
    let key = test_revoke_operation_id(1);
    // No mutation may race past the evidence lookup. Both calls report the
    // same committed revoke even when the original response was lost.
    let (a, b) = tokio::join!(
        store.revoke_with_operation(&first, &owner, Some(key)),
        store.revoke_with_operation(&first, &owner, Some(key))
    );
    let committed = a.expect("first response").expect("revoked token");
    let replay = b.expect("second response").expect("revoked token");
    assert!(committed.revoked_at.is_some());
    assert_eq!(committed.revoked_at, replay.revoked_at);
    let after = evidence.rows().await;
    assert_eq!(after.len(), before.len() + 1);
    let row = after.last().expect("one committed revoke");
    assert_eq!(row.operation_id, key.to_string());
    assert_eq!(row.token_id, first);
    assert_eq!(row.action, "service_token.revoke");

    let other_method = principal_actor(
        "operator",
        Some("https://one.example.test"),
        AuthMethod::Cookie,
    );
    let other_subject =
        ChangeActor::for_test_with_issuer("another operator", "https://one.example.test");
    for (target, actor, reused) in [
        (first.as_str(), &other_issuer, key),
        (first.as_str(), &other_subject, key),
        (first.as_str(), &other_method, key),
        (second.as_str(), &owner, key),
        ("unknown", &owner, key),
        (first.as_str(), &owner, test_revoke_operation_id(2)),
    ] {
        let error = store
            .revoke_with_operation(target, actor, Some(reused))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), RepositoryErrorKind::Conflict);
    }
    for (actor, key) in [
        (
            ChangeActor::for_test("operator"),
            test_revoke_operation_id(3),
        ),
        (ChangeActor::system("operator"), test_revoke_operation_id(4)),
        (owner.clone(), uuid::Uuid::nil()),
        (owner.clone(), uuid::Uuid::new_v4()),
    ] {
        assert_eq!(
            store
                .revoke_with_operation(&second, &actor, Some(key))
                .await
                .unwrap_err()
                .kind(),
            RepositoryErrorKind::InvalidData
        );
    }
    assert!(store
        .get_by_id(&second)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    assert_eq!(evidence.rows().await.len(), after.len());

    let service = ChangeActor::service_token_for_test("service-token:example");
    let unused = test_revoke_operation_id(5);
    assert!(store
        .revoke_with_operation("unknown", &service, Some(unused))
        .await
        .unwrap()
        .is_none());
    let changed = store
        .revoke_with_operation(&second, &service, Some(unused))
        .await
        .unwrap()
        .unwrap();
    let replay = store
        .revoke_with_operation(&second, &service, Some(unused))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.revoked_at, changed.revoked_at);
    assert_eq!(evidence.rows().await.len(), after.len() + 1);

    // Competing targets cannot both commit under one caller ID.
    let left = issue().await.unwrap().record.id;
    let right = issue().await.unwrap().record.id;
    let key = test_revoke_operation_id(6);
    let (a, b) = tokio::join!(
        store.revoke_with_operation(&left, &owner, Some(key)),
        store.revoke_with_operation(&right, &owner, Some(key))
    );
    let (winner, loser, conflict) = match (a, b) {
        (Ok(Some(_)), Err(conflict)) => (&left, &right, conflict),
        (Err(conflict), Ok(Some(_))) => (&right, &left, conflict),
        outcomes => panic!("exactly one target may be revoked: {outcomes:?}"),
    };
    assert_eq!(
        conflict.operation(),
        crate::auth::tokens::REVOKE_OPERATION_BINDING
    );
    assert!(store
        .get_by_id(loser)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    let rows = evidence.rows().await;
    let committed: Vec<_> = rows
        .iter()
        .filter(|r| r.operation_id == key.to_string())
        .collect();
    assert_eq!(committed.len(), 1);
    assert_eq!(&committed[0].token_id, winner);

    // Learning the old server-generated UUID cannot convert a legacy revoke
    // into a caller-bound operation, even for the identical actor and token.
    let legacy = issue().await.unwrap().record.id;
    store.revoke(&legacy, &owner).await.unwrap().unwrap();
    let rows = evidence.rows().await;
    let generated = uuid::Uuid::parse_str(&rows.last().unwrap().operation_id).unwrap();
    assert_eq!(generated.get_version(), Some(uuid::Version::Random));
    let refused = store
        .revoke_with_operation(&legacy, &owner, Some(generated))
        .await
        .unwrap_err();
    assert_eq!(refused.invalid_parameter_name(), Some("operation_id"));
    assert_eq!(evidence.rows().await, rows);
}

#[tokio::test]
async fn sqlite_service_token_change_evidence_satisfies_the_contract() {
    let db = TempDb::new("token-evidence-contract");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    service_token_change_evidence_contract(
        &store,
        &SqliteTokenEvidence {
            path: db.path.clone(),
        },
    )
    .await;
}

// ---------------------------------------------------------------------------
// Keyed service-token issue and rotation (issue #425, plan P5): the caller
// key is reserved with the change and its evidence row in one transaction,
// an exact retry is answered from the receipt with no second token and no
// plaintext, and every other use of the key changes nothing. Run against both
// stores: `sqlite_*` here, `postgres_audit_tests::keyed_token_changes::*` in
// the PostgreSQL jobs.
// ---------------------------------------------------------------------------

/// One evidence row as the keyed contract reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyedTokenEvidence {
    operation_id: String,
    action: String,
    token_id: String,
    prior_version: Option<i64>,
    new_version: Option<i64>,
}

/// One store's tables, read the way the keyed contract checks them.
#[async_trait::async_trait]
trait KeyedTokenDatabase: Send + Sync {
    /// Every reservation as (operation ID, action, binding digest).
    async fn reservations(&self) -> Vec<(String, String, Option<String>)>;

    /// Every evidence row in commit order.
    async fn evidence(&self) -> Vec<KeyedTokenEvidence>;

    /// How many token rows exist.
    async fn token_rows(&self) -> i64;

    /// Every stored column of the evidence and token tables as text.
    async fn evidence_and_token_text(&self) -> String;

    /// Make every evidence insert fail until [`Self::restore_evidence_inserts`].
    async fn fail_evidence_inserts(&self);

    async fn restore_evidence_inserts(&self);
}

/// The token actions a caller key can be reserved for.
const TOKEN_KEYED_ACTIONS: [&str; 3] = [
    "service_token.issue",
    "service_token.rotate",
    "service_token.revoke",
];

/// I3 over the token tables: a reservation for a token action exists exactly
/// when an evidence row with that operation ID and action exists. Unkeyed
/// changes mint v4 operation IDs and reserve nothing.
async fn assert_token_reservations_match_evidence(database: &dyn KeyedTokenDatabase) {
    let reserved: std::collections::BTreeSet<(String, String)> = database
        .reservations()
        .await
        .into_iter()
        .filter(|(_, action, _)| TOKEN_KEYED_ACTIONS.contains(&action.as_str()))
        .map(|(id, action, _)| (id, action))
        .collect();
    let keyed: std::collections::BTreeSet<(String, String)> = database
        .evidence()
        .await
        .into_iter()
        .filter(|row| {
            uuid::Uuid::parse_str(&row.operation_id)
                .is_ok_and(crate::auth::tokens::valid_caller_operation_id)
        })
        .map(|row| (row.operation_id, row.action))
        .collect();
    assert_eq!(
        reserved, keyed,
        "a reservation exists exactly for each keyed evidence row"
    );
}

/// A caller key bound to a token change.
fn token_operation(
    seed: u8,
    action: &'static str,
    actor: &ChangeActor,
    target: &str,
    request: &[u8],
) -> CallerOperation {
    CallerOperation::bind(
        test_caller_key(seed),
        &CallerOperationBinding {
            action,
            actor,
            target,
            precondition: "",
            request,
        },
    )
    .expect("the key binds")
}

fn keyed_token_request(scopes: &[&str]) -> CreateTokenRequest {
    CreateTokenRequest {
        name: None,
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        created_by: "operator".to_owned(),
        expires_at: None,
    }
}

fn assert_caller_operation_conflict<T: std::fmt::Debug>(outcome: Result<T, RepositoryError>) {
    let error = outcome.expect_err("the key is bound to another request");
    assert_eq!(error.kind(), RepositoryErrorKind::Conflict, "{error}");
    assert_eq!(
        error.operation(),
        crate::auth::tokens::CALLER_OPERATION_BINDING,
        "{error}"
    );
}

/// The keyed issue and rotation contract both stores share.
async fn service_token_caller_operation_contract(
    store: &dyn ServiceTokenStore,
    database: &dyn KeyedTokenDatabase,
) {
    use crate::authority_events::caller_operation::{CallerOutcome, OperationReceipt};

    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let other_issuer = ChangeActor::for_test_with_issuer("operator", "https://two.example.test");
    let read_scopes = br#"{"expires_at":null,"scopes":["read"]}"#;
    let issue = token_operation(41, "service_token.issue", &owner, "", read_scopes);

    // A keyed issue commits its token, its evidence under the caller's key
    // and the key's reservation.
    let created = match store
        .create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue))
        .await
        .expect("the keyed issue commits")
    {
        CallerOutcome::Committed(created) => created,
        CallerOutcome::Replayed(receipt) => panic!("a first attempt commits: {receipt:?}"),
    };
    let id = created.record.id.clone();
    let issued_plaintext = created.plaintext_token.clone();
    let evidence = database.evidence().await;
    assert_eq!(evidence.len(), 1);
    assert_eq!(
        evidence[0],
        KeyedTokenEvidence {
            operation_id: issue.id().to_string(),
            action: "service_token.issue".to_owned(),
            token_id: id.clone(),
            prior_version: None,
            new_version: Some(1),
        }
    );

    // The exact retry is answered from the committed evidence: no second
    // token, no second row, and no plaintext (the type has none to carry).
    let receipt = match store
        .create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue))
        .await
        .expect("the retry is answered")
    {
        CallerOutcome::Replayed(receipt) => receipt,
        CallerOutcome::Committed(created) => {
            panic!("a retry never issues a second token: {}", created.record.id)
        }
    };
    assert_eq!(receipt.operation_id, issue.id().to_string());
    assert_eq!(receipt.operation, "service_token.issue");
    assert_eq!(receipt.resource_id, id);
    assert_eq!(receipt.revision, Some(1));
    assert!(!receipt.committed_at.is_empty());
    assert_eq!(database.token_rows().await, 1);
    assert_eq!(database.evidence().await.len(), 1);
    // The read-only pre-check agrees.
    assert_eq!(
        store.caller_operation_state(&issue).await.expect("reads"),
        CallerKeyState::SameBinding
    );
    assert_eq!(
        store.caller_operation_receipt(&issue).await.expect("reads"),
        Some(receipt.clone())
    );

    // The same key with another request or another actor is a conflict and
    // changes nothing.
    let other_scopes = token_operation(
        41,
        "service_token.issue",
        &owner,
        "",
        br#"{"expires_at":null,"scopes":["write"]}"#,
    );
    let other_actor = token_operation(41, "service_token.issue", &other_issuer, "", read_scopes);
    for (operation, actor, scopes) in [
        (&other_scopes, &owner, ["write"]),
        (&other_actor, &other_issuer, ["read"]),
    ] {
        assert_eq!(
            store
                .caller_operation_state(operation)
                .await
                .expect("reads"),
            CallerKeyState::OtherBinding
        );
        assert_caller_operation_conflict(
            store
                .create_with_operation(keyed_token_request(&scopes), actor, Some(operation))
                .await,
        );
    }
    assert_eq!(database.token_rows().await, 1);
    assert_eq!(database.evidence().await.len(), 1);

    // A keyed rotation advances the revision and mints a new plaintext; its
    // exact retry is answered with the receipt and rotates nothing again.
    let rotation = token_operation(42, "service_token.rotate", &owner, &id, b"");
    let rotated = match store
        .rotate_with_operation(&id, &owner, Some(&rotation))
        .await
        .expect("the keyed rotation commits")
        .expect("the token exists")
    {
        CallerOutcome::Committed(rotated) => rotated,
        CallerOutcome::Replayed(receipt) => panic!("a first attempt commits: {receipt:?}"),
    };
    let rotated_plaintext = rotated.plaintext_token.clone();
    assert_ne!(rotated_plaintext, issued_plaintext);
    let rotation_receipt: OperationReceipt = match store
        .rotate_with_operation(&id, &owner, Some(&rotation))
        .await
        .expect("the retry is answered")
        .expect("a receipt, not a missing token")
    {
        CallerOutcome::Replayed(receipt) => receipt,
        CallerOutcome::Committed(_) => panic!("a retry never rotates again"),
    };
    assert_eq!(rotation_receipt.operation, "service_token.rotate");
    assert_eq!(rotation_receipt.resource_id, id);
    assert_eq!(rotation_receipt.revision, Some(2));
    assert!(matches!(
        store.verify(&rotated_plaintext).await.expect("verifies"),
        TokenVerification::Valid(_)
    ));
    assert!(matches!(
        store.verify(&issued_plaintext).await.expect("verifies"),
        TokenVerification::Invalid(_)
    ));

    // A key reserved by another action, or for another token, cannot take
    // effect here, nor can a key a keyed revoke used; and a revoke cannot
    // take an issue's key.
    let other = store
        .create(keyed_token_request(&["read"]), &owner)
        .await
        .expect("an unkeyed issue commits")
        .record
        .id;
    let issue_key_on_rotate = CallerOperation::bind(
        issue.id(),
        &CallerOperationBinding {
            action: "service_token.rotate",
            actor: &owner,
            target: &id,
            precondition: "",
            request: b"",
        },
    )
    .expect("binds");
    assert_caller_operation_conflict(
        store
            .rotate_with_operation(&id, &owner, Some(&issue_key_on_rotate))
            .await,
    );
    let rotation_of_other = token_operation(42, "service_token.rotate", &owner, &other, b"");
    assert_caller_operation_conflict(
        store
            .rotate_with_operation(&other, &owner, Some(&rotation_of_other))
            .await,
    );
    let revoke_key = test_caller_key(43);
    let revoked_other = store
        .revoke_with_operation(&other, &owner, Some(revoke_key))
        .await
        .expect("the keyed revoke commits")
        .expect("the token exists");
    assert!(revoked_other.revoked_at.is_some());
    let revoke_key_on_issue = token_operation(43, "service_token.issue", &owner, "", read_scopes);
    assert_caller_operation_conflict(
        store
            .create_with_operation(
                keyed_token_request(&["read"]),
                &owner,
                Some(&revoke_key_on_issue),
            )
            .await,
    );
    let refused_revoke = store
        .revoke_with_operation(&id, &owner, Some(issue.id()))
        .await
        .expect_err("a revoke cannot take an issue's key");
    assert_eq!(refused_revoke.kind(), RepositoryErrorKind::Conflict);
    assert_eq!(
        refused_revoke.operation(),
        crate::auth::tokens::REVOKE_OPERATION_BINDING
    );

    // A keyed rotation of an unknown token, or of a revoked one, reserves
    // nothing.
    let reservations = database.reservations().await;
    let unknown = token_operation(44, "service_token.rotate", &owner, "unknown", b"");
    assert!(store
        .rotate_with_operation("unknown", &owner, Some(&unknown))
        .await
        .expect("an unknown token is not an error")
        .is_none());
    let revoked_rotation = token_operation(45, "service_token.rotate", &owner, &other, b"");
    let refused = store
        .rotate_with_operation(&other, &owner, Some(&revoked_rotation))
        .await
        .expect_err("a revoked token is not rotated");
    assert_eq!(refused.kind(), RepositoryErrorKind::Conflict);
    assert_ne!(
        refused.operation(),
        crate::auth::tokens::CALLER_OPERATION_BINDING,
        "the revoked-token conflict, not a key conflict"
    );
    assert_eq!(database.reservations().await, reservations);

    // The token a replayed issue receipt names can be revoked by its ID:
    // what a caller whose first response was lost does before issuing again.
    store
        .revoke(&receipt.resource_id, &owner)
        .await
        .expect("the revoke commits")
        .expect("the receipt names a real token");
    assert!(matches!(
        store.verify(&rotated_plaintext).await.expect("verifies"),
        TokenVerification::Invalid(TokenVerificationFailure::Revoked)
    ));
    // Both receipts are still answered after the revocation.
    for (operation, expected) in [(&issue, &receipt), (&rotation, &rotation_receipt)] {
        assert_eq!(
            store
                .caller_operation_receipt(operation)
                .await
                .expect("reads"),
            Some(expected.clone())
        );
    }
    assert!(matches!(
        store
            .rotate_with_operation(&id, &owner, Some(&rotation))
            .await
            .expect("the retry is answered"),
        Some(CallerOutcome::Replayed(_))
    ));

    // The token's revisions: issued at 1, rotated to 2, revoked to 3.
    let chain: Vec<_> = database
        .evidence()
        .await
        .into_iter()
        .filter(|row| row.token_id == id)
        .map(|row| (row.action, row.prior_version, row.new_version))
        .collect();
    assert_eq!(
        chain,
        [
            ("service_token.issue".to_owned(), None, Some(1)),
            ("service_token.rotate".to_owned(), Some(1), Some(2)),
            ("service_token.revoke".to_owned(), Some(2), Some(3)),
        ]
    );

    // I5: no plaintext reaches the evidence, the token table, a reservation
    // or a receipt, and a binding digest is stored in its reservation only.
    let stored = database.evidence_and_token_text().await;
    let receipts = serde_json::to_string(&[&receipt, &rotation_receipt]).expect("serializes");
    for secret in [&issued_plaintext, &rotated_plaintext] {
        assert!(!stored.contains(secret.as_str()), "a plaintext was stored");
        assert!(
            !receipts.contains(secret.as_str()),
            "a plaintext was returned"
        );
    }
    for operation in [&issue, &rotation] {
        let digest = operation.binding_digest();
        assert!(!stored.contains(digest), "a digest left its reservation");
        assert!(!receipts.contains(digest), "a digest reached a receipt");
    }
    let reservations = database.reservations().await;
    for (operation, action) in [
        (&issue, "service_token.issue"),
        (&rotation, "service_token.rotate"),
    ] {
        assert!(reservations.contains(&(
            operation.id().to_string(),
            action.to_owned(),
            Some(operation.binding_digest().to_owned())
        )));
    }
    assert_token_reservations_match_evidence(database).await;
}

/// Competing writers under caller keys: two attempts of one keyed issue
/// commit one token, the other answered from its receipt; so do two
/// attempts of one keyed rotation, which advance the token's revision once;
/// and a keyed rotation racing a keyed revoke never leaves a live plaintext.
/// The two halves of each race go through `store` and `other`, which may be
/// two handles on one database (in SQLite, two connections to one file, so
/// that the database decides each race, not a lock in this process).
async fn service_token_caller_operation_race_contract(
    store: &dyn ServiceTokenStore,
    other: &dyn ServiceTokenStore,
    database: &dyn KeyedTokenDatabase,
) {
    use crate::authority_events::caller_operation::CallerOutcome;

    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let issue = token_operation(
        51,
        "service_token.issue",
        &owner,
        "",
        br#"{"expires_at":null,"scopes":["read"]}"#,
    );
    let tokens_before = database.token_rows().await;
    let (left, right) = tokio::join!(
        store.create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue)),
        other.create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue)),
    );
    let outcomes = [
        left.expect("one attempt answers"),
        right.expect("the other attempt answers"),
    ];
    let committed: Vec<_> = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            CallerOutcome::Committed(created) => Some(created.record.id.clone()),
            CallerOutcome::Replayed(_) => None,
        })
        .collect();
    let replayed: Vec<_> = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            CallerOutcome::Replayed(receipt) => Some(receipt.resource_id.clone()),
            CallerOutcome::Committed(_) => None,
        })
        .collect();
    assert_eq!(committed.len(), 1, "exactly one attempt commits");
    assert_eq!(
        replayed, committed,
        "the other is answered with its receipt"
    );
    assert_eq!(database.token_rows().await, tokens_before + 1);

    // Two attempts of one keyed rotation: one commits, the other is answered
    // with its receipt, naming the same token and revision.
    let token = store
        .create(keyed_token_request(&["read"]), &owner)
        .await
        .expect("an unkeyed issue commits")
        .record
        .id;
    let rotation = token_operation(52, "service_token.rotate", &owner, &token, b"");
    let (left, right) = tokio::join!(
        store.rotate_with_operation(&token, &owner, Some(&rotation)),
        other.rotate_with_operation(&token, &owner, Some(&rotation)),
    );
    let outcomes = [
        left.expect("one attempt answers")
            .expect("the token exists"),
        right
            .expect("the other attempt answers")
            .expect("the token exists"),
    ];
    let committed = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, CallerOutcome::Committed(_)))
        .count();
    assert_eq!(committed, 1, "exactly one attempt rotates");
    let receipt = outcomes
        .iter()
        .find_map(|outcome| match outcome {
            CallerOutcome::Replayed(receipt) => Some(receipt),
            CallerOutcome::Committed(_) => None,
        })
        .expect("the other is answered with its receipt");
    assert_eq!(receipt.operation_id, rotation.id().to_string());
    assert_eq!(receipt.resource_id, token);
    assert_eq!(
        receipt.revision,
        Some(2),
        "the rotation advanced the revision once"
    );
    let rotations: Vec<_> = database
        .evidence()
        .await
        .into_iter()
        .filter(|row| row.token_id == token && row.action == "service_token.rotate")
        .map(|row| (row.prior_version, row.new_version))
        .collect();
    assert_eq!(rotations, [(Some(1), Some(2))]);

    for round in 0..4_u8 {
        let token = store
            .create(keyed_token_request(&["read"]), &owner)
            .await
            .expect("an unkeyed issue commits")
            .record
            .id;
        let rotation = token_operation(60 + round, "service_token.rotate", &owner, &token, b"");
        let (rotated, revoked) = tokio::join!(
            store.rotate_with_operation(&token, &owner, Some(&rotation)),
            other.revoke_with_operation(&token, &owner, Some(test_caller_key(70 + round))),
        );
        assert!(revoked
            .expect("the revoke commits")
            .expect("the token exists")
            .revoked_at
            .is_some());
        match rotated {
            Ok(Some(CallerOutcome::Committed(created))) => {
                // The rotation committed first: the revoke withdrew its
                // plaintext.
                assert!(matches!(
                    store
                        .verify(&created.plaintext_token)
                        .await
                        .expect("verifies"),
                    TokenVerification::Invalid(TokenVerificationFailure::Revoked)
                ));
            }
            Err(error) => {
                // The revoke committed first: the rotation was refused and
                // reserved nothing.
                assert_eq!(error.kind(), RepositoryErrorKind::Conflict, "{error}");
                assert!(!database
                    .reservations()
                    .await
                    .iter()
                    .any(|(id, _, _)| *id == rotation.id().to_string()));
            }
            other => panic!("an unexpected rotation outcome: {other:?}"),
        }
    }
    assert_token_reservations_match_evidence(database).await;
}

/// I1 and I2: an evidence insert that fails rolls back the keyed issue or
/// rotation and its reservation, so the same key commits once evidence can
/// be written.
async fn service_token_failed_keyed_evidence_contract(
    store: &dyn ServiceTokenStore,
    database: &dyn KeyedTokenDatabase,
) {
    use crate::authority_events::caller_operation::CallerOutcome;

    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let created = store
        .create(keyed_token_request(&["read"]), &owner)
        .await
        .expect("an unkeyed issue commits");
    let id = created.record.id.clone();
    let issue = token_operation(
        81,
        "service_token.issue",
        &owner,
        "",
        br#"{"expires_at":null,"scopes":["read"]}"#,
    );
    let rotation = token_operation(82, "service_token.rotate", &owner, &id, b"");
    let reservations = database.reservations().await;
    let evidence = database.evidence().await;
    let tokens = database.token_rows().await;

    database.fail_evidence_inserts().await;
    let issue_error = store
        .create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue))
        .await
        .expect_err("an issue whose evidence cannot commit fails");
    let rotate_error = store
        .rotate_with_operation(&id, &owner, Some(&rotation))
        .await
        .expect_err("a rotation whose evidence cannot commit fails");
    database.restore_evidence_inserts().await;
    for error in [issue_error, rotate_error] {
        assert_ne!(
            error.kind(),
            RepositoryErrorKind::Conflict,
            "an evidence failure is a store failure: {error}"
        );
    }
    assert_eq!(database.reservations().await, reservations);
    assert_eq!(database.evidence().await, evidence);
    assert_eq!(database.token_rows().await, tokens);
    assert!(matches!(
        store
            .verify(&created.plaintext_token)
            .await
            .expect("verifies"),
        TokenVerification::Valid(_)
    ));

    // The same keys commit once evidence can be written.
    assert!(matches!(
        store
            .create_with_operation(keyed_token_request(&["read"]), &owner, Some(&issue))
            .await
            .expect("the issue commits"),
        CallerOutcome::Committed(_)
    ));
    assert!(matches!(
        store
            .rotate_with_operation(&id, &owner, Some(&rotation))
            .await
            .expect("the rotation commits"),
        Some(CallerOutcome::Committed(_))
    ));
    assert_token_reservations_match_evidence(database).await;
}

struct SqliteKeyedTokenDatabase {
    path: PathBuf,
}

impl SqliteKeyedTokenDatabase {
    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.path).expect("the token database opens")
    }
}

#[async_trait::async_trait]
impl KeyedTokenDatabase for SqliteKeyedTokenDatabase {
    async fn reservations(&self) -> Vec<(String, String, Option<String>)> {
        let connection = self.connection();
        let mut statement = connection
            .prepare(
                "SELECT operation_id, action, binding_digest \
                 FROM authority_caller_operation_ids ORDER BY operation_id",
            )
            .expect("the reservations prepare");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("the reservations read")
            .collect::<Result<_, _>>()
            .expect("every reservation reads")
    }

    async fn evidence(&self) -> Vec<KeyedTokenEvidence> {
        let connection = self.connection();
        let mut statement = connection
            .prepare(
                "SELECT operation_id, action, token_id, prior_version, new_version \
                 FROM service_token_change_evidence ORDER BY sequence",
            )
            .expect("the evidence prepares");
        statement
            .query_map([], |row| {
                Ok(KeyedTokenEvidence {
                    operation_id: row.get(0)?,
                    action: row.get(1)?,
                    token_id: row.get(2)?,
                    prior_version: row.get(3)?,
                    new_version: row.get(4)?,
                })
            })
            .expect("the evidence reads")
            .collect::<Result<_, _>>()
            .expect("every evidence row reads")
    }

    async fn token_rows(&self) -> i64 {
        self.connection()
            .query_row("SELECT count(*) FROM service_tokens", [], |row| row.get(0))
            .expect("the tokens count")
    }

    async fn evidence_and_token_text(&self) -> String {
        let mut text = sqlite_token_evidence_text(&self.path).join("\n");
        let connection = self.connection();
        let mut statement = connection
            .prepare("SELECT * FROM service_tokens")
            .expect("the tokens prepare");
        let columns = statement.column_count();
        let rows: Vec<String> = statement
            .query_map([], |row| {
                (0..columns)
                    .map(|index| {
                        row.get_ref(index).map(|value| match value {
                            rusqlite::types::ValueRef::Text(text) => {
                                String::from_utf8_lossy(text).into_owned()
                            }
                            other => format!("{other:?}"),
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(|values| values.join("|"))
            })
            .expect("the tokens read")
            .collect::<Result<_, _>>()
            .expect("every token reads");
        text.push('\n');
        text.push_str(&rows.join("\n"));
        text
    }

    async fn fail_evidence_inserts(&self) {
        self.connection()
            .execute_batch(
                "CREATE TRIGGER fail_keyed_token_evidence \
                 BEFORE INSERT ON service_token_change_evidence \
                 BEGIN SELECT RAISE(ABORT, 'injected evidence failure'); END;",
            )
            .expect("the failure trigger installs");
    }

    async fn restore_evidence_inserts(&self) {
        self.connection()
            .execute_batch("DROP TRIGGER fail_keyed_token_evidence;")
            .expect("the failure trigger drops");
    }
}

#[tokio::test]
async fn sqlite_service_token_caller_operation_contract() {
    let db = TempDb::new("token-caller-operation-contract");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    service_token_caller_operation_contract(
        &store,
        &SqliteKeyedTokenDatabase {
            path: db.path.clone(),
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_keyed_token_writers_racing_commit_one_change_and_never_leave_a_live_plaintext() {
    let db = TempDb::new("token-caller-operation-race");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    // A second store on the same file, with its own connection: each race
    // is decided by SQLite's write lock (IMMEDIATE), the loser reading the
    // winner's reservation inside its own transaction.
    let other = SqliteTokenStore::open(&db.path).expect("a second token store should open");
    service_token_caller_operation_race_contract(
        &store,
        &other,
        &SqliteKeyedTokenDatabase {
            path: db.path.clone(),
        },
    )
    .await;
}

#[tokio::test]
async fn sqlite_a_failed_evidence_insert_rolls_back_the_keyed_issue_and_rotation_and_their_reservations(
) {
    let db = TempDb::new("token-caller-operation-fault");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    service_token_failed_keyed_evidence_contract(
        &store,
        &SqliteKeyedTokenDatabase {
            path: db.path.clone(),
        },
    )
    .await;
}

/// I2 and I5 for the SQLite token store, driven on this thread so that its
/// log lines and metrics are captured: a reservation that cannot be written
/// rolls the keyed issue back and is counted once on
/// `greengateway_standalone_evidence_failures_total{store="service_tokens"}`,
/// an unkeyed issue counts nothing, and no issued or rotated plaintext and
/// no binding digest appears in a log line or in the rendered metrics after
/// a keyed issue, a keyed rotation, their replays, a conflict and the failed
/// reservation.
#[test]
fn sqlite_a_failed_token_reservation_is_counted_and_no_secret_reaches_logs_or_metrics() {
    use crate::auth::tokens::{TokenStore, TokenStoreError};
    use crate::authority_events::caller_operation::CallerOutcome;

    let logs = SharedLogBuffer::default();
    let _logging = crate::tracing_test_guard(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(logs.clone())
            .finish(),
    );
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recording = ::metrics::set_default_local_recorder(&recorder);
    let failures = || {
        metrics
            .render()
            .lines()
            .find(|line| {
                line.starts_with(&format!(
                    "{}{{store=\"service_tokens\"}} ",
                    crate::metrics::STANDALONE_EVIDENCE_FAILURES_TOTAL
                ))
            })
            .map(|line| line.rsplit(' ').next().unwrap_or_default().to_owned())
    };

    let db = TempDb::new("token-caller-operation-reservation-fault");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let body = br#"{"expires_at":null,"scopes":["read"]}"#;
    let issue = token_operation(101, "service_token.issue", &owner, "", body);
    let CallerOutcome::Committed(issued) = TokenStore::create_with_operation(
        &store,
        keyed_token_request(&["read"]),
        &owner,
        Some(&issue),
    )
    .expect("the keyed issue commits") else {
        panic!("a first issue commits");
    };
    let id = issued.record.id.clone();
    let rotation = token_operation(102, "service_token.rotate", &owner, &id, b"");
    let Some(CallerOutcome::Committed(rotated)) =
        TokenStore::rotate_with_operation(&store, &id, &owner, Some(&rotation))
            .expect("the keyed rotation commits")
    else {
        panic!("a first rotation commits");
    };
    assert!(matches!(
        TokenStore::create_with_operation(
            &store,
            keyed_token_request(&["read"]),
            &owner,
            Some(&issue)
        ),
        Ok(CallerOutcome::Replayed(_))
    ));
    assert!(matches!(
        TokenStore::rotate_with_operation(&store, &id, &owner, Some(&rotation)),
        Ok(Some(CallerOutcome::Replayed(_)))
    ));
    let other_body = token_operation(
        101,
        "service_token.issue",
        &owner,
        "",
        br#"{"expires_at":null,"scopes":["write"]}"#,
    );
    assert!(matches!(
        TokenStore::create_with_operation(
            &store,
            keyed_token_request(&["write"]),
            &owner,
            Some(&other_body)
        ),
        Err(TokenStoreError::CallerOperationConflict)
    ));
    assert_eq!(failures(), None, "nothing failed yet");

    // Test-only fault injection through a second connection.
    rusqlite::Connection::open(&db.path)
        .expect("the token database opens")
        .execute_batch(
            "CREATE TRIGGER fail_caller_key_reservation \
             BEFORE INSERT ON authority_caller_operation_ids \
             BEGIN SELECT RAISE(ABORT, 'injected reservation failure'); END;",
        )
        .expect("the fault installs");
    let database = SqliteKeyedTokenDatabase {
        path: db.path.clone(),
    };
    // Reads the tables only; the store above is driven synchronously.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime builds");
    let tokens = runtime.block_on(database.token_rows());
    let refused = token_operation(103, "service_token.issue", &owner, "", body);
    assert!(
        TokenStore::create_with_operation(
            &store,
            keyed_token_request(&["read"]),
            &owner,
            Some(&refused)
        )
        .is_err(),
        "an issue whose key cannot be reserved fails"
    );
    assert_eq!(failures().as_deref(), Some("1"));
    assert_eq!(
        runtime.block_on(database.token_rows()),
        tokens,
        "the issue rolled back"
    );
    TokenStore::create(&store, keyed_token_request(&["read"]), &owner)
        .expect("an unkeyed issue reserves nothing and commits");
    assert_eq!(
        failures().as_deref(),
        Some("1"),
        "an unkeyed issue counts nothing"
    );

    let digests: Vec<String> = runtime
        .block_on(database.reservations())
        .into_iter()
        .filter_map(|(_, _, digest)| digest)
        .collect();
    assert_eq!(digests.len(), 2);
    let logged = logs.contents();
    let rendered = metrics.render();
    for marker in [
        issued.plaintext_token.as_str(),
        rotated.plaintext_token.as_str(),
    ]
    .into_iter()
    .chain(digests.iter().map(String::as_str))
    {
        assert!(!logged.contains(marker), "a secret marker reached the logs");
        assert!(
            !rendered.contains(marker),
            "a secret marker reached the metrics"
        );
    }
}

/// Log lines captured from a `tracing` subscriber, for marker checks.
#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl SharedLogBuffer {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("log buffer lock")).into_owned()
    }
}

impl std::io::Write for SharedLogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("log buffer lock poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
    type Writer = SharedLogBuffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

// ---------------------------------------------------------------------------
// Caller operation keys bound to one request (issue #425; PostgreSQL
// migration 36, the standalone reservation table)
// ---------------------------------------------------------------------------

/// One store's reservation table, driven the way a keyed change drives it:
/// a read-only look before any work, and a reservation inside a
/// transaction that commits or rolls back.
#[async_trait::async_trait]
trait CallerOperationHarness: Send + Sync {
    /// The read-only look, outside any transaction.
    async fn read(&self, operation: &CallerOperation) -> Result<CallerKeyState, RepositoryError>;

    /// Reserve in one transaction, then commit it, or roll it back.
    async fn reserve(
        &self,
        operation: &CallerOperation,
        commit: bool,
    ) -> Result<CallerKeyReservation, RepositoryError>;

    /// Reserve `id` the way a keyed service-token revoke does, with no
    /// binding digest, and commit.
    async fn reserve_for_a_keyed_revoke(&self, id: uuid::Uuid);

    /// Reserve `first` in one transaction and hold it open while a second
    /// transaction tries to reserve `second`; commit the first, then let the
    /// second finish and commit. Both answers, in that order.
    async fn race(
        &self,
        first: &CallerOperation,
        second: &CallerOperation,
    ) -> (CallerKeyReservation, CallerKeyReservation);

    /// Every reservation, as `(operation_id, action, binding_digest)`.
    async fn reservations(&self) -> Vec<(String, String, Option<String>)>;
}

fn bound_operation(
    key: uuid::Uuid,
    action: &'static str,
    actor: &ChangeActor,
    request: &[u8],
) -> CallerOperation {
    CallerOperation::bind(
        key,
        &CallerOperationBinding {
            action,
            actor,
            target: "",
            precondition: "",
            request,
        },
    )
    .expect("the key binds")
}

/// Reserve, exact replay, a different digest and a different action. A key
/// is reserved once; its request's exact retry is recognized before and
/// inside the transaction and writes nothing; every other use of the key --
/// another request body, another actor, another action, or a key a keyed
/// revoke holds without a digest -- is a conflict and writes nothing. An
/// action the store keys no digest for is refused before anything is read.
async fn caller_operation_reservation_contract(harness: &dyn CallerOperationHarness) {
    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let other = ChangeActor::for_test_with_issuer("operator", "https://two.example.test");
    let key = test_caller_key(11);
    let issue = bound_operation(
        key,
        "service_token.issue",
        &owner,
        br#"{"scopes":["read"]}"#,
    );

    assert_eq!(harness.read(&issue).await.unwrap(), CallerKeyState::Unused);
    assert_eq!(
        harness.reserve(&issue, true).await.unwrap(),
        CallerKeyReservation::Reserved
    );
    assert_eq!(
        harness.read(&issue).await.unwrap(),
        CallerKeyState::SameBinding
    );
    assert_eq!(
        harness.reserve(&issue, true).await.unwrap(),
        CallerKeyReservation::SameBinding,
        "an exact retry is recognized inside the transaction too"
    );
    for conflicting in [
        bound_operation(
            key,
            "service_token.issue",
            &owner,
            br#"{"scopes":["write"]}"#,
        ),
        bound_operation(
            key,
            "service_token.issue",
            &other,
            br#"{"scopes":["read"]}"#,
        ),
        bound_operation(
            key,
            "service_token.rotate",
            &owner,
            br#"{"scopes":["read"]}"#,
        ),
        bound_operation(key, "connection.create", &owner, br#"{"scopes":["read"]}"#),
    ] {
        assert_eq!(
            harness.read(&conflicting).await.unwrap(),
            CallerKeyState::OtherBinding
        );
        assert_eq!(
            harness.reserve(&conflicting, true).await.unwrap(),
            CallerKeyReservation::OtherBinding
        );
    }
    assert_eq!(
        harness.reservations().await,
        [(
            key.to_string(),
            "service_token.issue".to_owned(),
            Some(issue.binding_digest().to_owned())
        )],
        "one reservation, as the first request made it"
    );

    // A keyed revoke's key has no digest, so no digest-bound request owns it.
    let revoked = test_caller_key(12);
    harness.reserve_for_a_keyed_revoke(revoked).await;
    for action in ["service_token.issue", "connection.create"] {
        let reuse = bound_operation(revoked, action, &owner, b"{}");
        assert_eq!(
            harness.read(&reuse).await.unwrap(),
            CallerKeyState::OtherBinding
        );
        assert_eq!(
            harness.reserve(&reuse, true).await.unwrap(),
            CallerKeyReservation::OtherBinding
        );
    }

    // The keyed revoke keeps its own path, and an action no key is bound
    // to is refused before anything is read or written.
    for action in ["service_token.revoke", "jwt.revoke", "admin_session.grant"] {
        let refused = bound_operation(test_caller_key(13), action, &owner, b"{}");
        for error in [
            harness.read(&refused).await.unwrap_err(),
            harness.reserve(&refused, true).await.unwrap_err(),
        ] {
            assert_eq!(error.kind(), RepositoryErrorKind::InvalidData, "{action}");
            assert_eq!(error.invalid_parameter_name(), Some("action"), "{action}");
        }
    }
    assert_eq!(harness.reservations().await.len(), 2);
}

/// I1 for the reservation alone: a reservation made inside a transaction
/// that rolls back leaves nothing, so the key is still unused and the next
/// attempt reserves it.
async fn caller_operation_rolled_back_reservation_contract(harness: &dyn CallerOperationHarness) {
    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let operation = bound_operation(test_caller_key(21), "connection.replace", &owner, b"{}");
    assert_eq!(
        harness.reserve(&operation, false).await.unwrap(),
        CallerKeyReservation::Reserved
    );
    assert!(harness.reservations().await.is_empty());
    assert_eq!(
        harness.read(&operation).await.unwrap(),
        CallerKeyState::Unused
    );
    assert_eq!(
        harness.reserve(&operation, true).await.unwrap(),
        CallerKeyReservation::Reserved
    );
    assert_eq!(harness.reservations().await.len(), 1);
}

/// Competing writers: two transactions reserving one key commit one
/// reservation. The loser waits for the winner and then reads its
/// committed row: the same request is an exact retry, another request a
/// conflict.
async fn caller_operation_race_contract(harness: &dyn CallerOperationHarness) {
    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let same = bound_operation(test_caller_key(31), "catalog.mcp.publish", &owner, b"{}");
    assert_eq!(
        harness.race(&same, &same).await,
        (
            CallerKeyReservation::Reserved,
            CallerKeyReservation::SameBinding
        )
    );
    let first = bound_operation(test_caller_key(32), "connection.delete", &owner, b"{}");
    let second = bound_operation(
        test_caller_key(32),
        "connection.delete",
        &owner,
        b"{\"x\":1}",
    );
    assert_eq!(
        harness.race(&first, &second).await,
        (
            CallerKeyReservation::Reserved,
            CallerKeyReservation::OtherBinding
        )
    );
    let reservations = harness.reservations().await;
    assert_eq!(reservations.len(), 2);
    assert!(reservations.contains(&(
        test_caller_key(32).to_string(),
        "connection.delete".to_owned(),
        Some(first.binding_digest().to_owned())
    )));
}

/// The standalone reservation table in a token database, as the token store
/// creates it on open. Each call opens its own connection, as another store
/// on the same file would.
struct SqliteCallerOperations {
    path: PathBuf,
}

impl SqliteCallerOperations {
    fn new(db: &TempDb) -> Self {
        drop(SqliteTokenStore::open(&db.path).expect("token store should open"));
        Self {
            path: db.path.clone(),
        }
    }

    fn connection(path: &std::path::Path) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(path).expect("the file opens");
        connection
            .busy_timeout(Duration::from_secs(10))
            .expect("the busy budget sets");
        connection
    }

    fn reserve_on(
        path: &std::path::Path,
        operation: &CallerOperation,
        commit: bool,
    ) -> Result<CallerKeyReservation, RepositoryError> {
        Self::reserve_with(&Self::connection(path), operation, commit)
    }

    fn reserve_with(
        connection: &rusqlite::Connection,
        operation: &CallerOperation,
        commit: bool,
    ) -> Result<CallerKeyReservation, RepositoryError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            connection,
            rusqlite::TransactionBehavior::Immediate,
        )
        .expect("the write lock is taken");
        let reserved =
            super::standalone_authority_events::reserve_bound_operation(&transaction, operation);
        if commit {
            transaction.commit().expect("the reservation commits");
        } else {
            transaction.rollback().expect("the reservation rolls back");
        }
        reserved
    }
}

#[async_trait::async_trait]
impl CallerOperationHarness for SqliteCallerOperations {
    async fn read(&self, operation: &CallerOperation) -> Result<CallerKeyState, RepositoryError> {
        super::standalone_authority_events::read_caller_operation(
            &Self::connection(&self.path),
            operation,
        )
    }

    async fn reserve(
        &self,
        operation: &CallerOperation,
        commit: bool,
    ) -> Result<CallerKeyReservation, RepositoryError> {
        Self::reserve_on(&self.path, operation, commit)
    }

    async fn reserve_for_a_keyed_revoke(&self, id: uuid::Uuid) {
        assert!(
            super::standalone_authority_events::reserve_unbound_operation(
                &Self::connection(&self.path),
                id,
                crate::auth::tokens::TOKEN_CHANGE_ACTION_REVOKE,
            )
            .expect("the reservation inserts")
        );
    }

    async fn race(
        &self,
        first: &CallerOperation,
        second: &CallerOperation,
    ) -> (CallerKeyReservation, CallerKeyReservation) {
        let holder = Self::connection(&self.path);
        let transaction =
            rusqlite::Transaction::new_unchecked(&holder, rusqlite::TransactionBehavior::Immediate)
                .expect("the write lock is taken");
        let won = super::standalone_authority_events::reserve_bound_operation(&transaction, first)
            .expect("the first reservation succeeds");
        let (path, second) = (self.path.clone(), second.clone());
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let noted = Arc::clone(&blocked);
        let loser = std::thread::spawn(move || {
            let mut contender = rusqlite::Connection::open(&path).expect("the file opens");
            // SQLite calls this each time the contender finds the write lock
            // taken: the proof that it waited for the first transaction. It
            // retries for a budget of about ten seconds.
            contender
                .busy_handler(Some(move |attempts: i32| {
                    noted.store(true, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    attempts < 2_000
                }))
                .expect("the busy handler installs");
            Self::reserve_with(&contender, &second, true)
        });
        // Commit only once the second writer is blocked on the write lock,
        // so the two genuinely overlap on every passing run.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !blocked.load(std::sync::atomic::Ordering::SeqCst)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            blocked.load(std::sync::atomic::Ordering::SeqCst),
            "the second writer waits for the first"
        );
        assert!(
            !loser.is_finished(),
            "the second writer cannot finish while the first holds the lock"
        );
        transaction.commit().expect("the first reservation commits");
        let lost = loser
            .join()
            .expect("the second writer finishes")
            .expect("the second reservation answers");
        (won, lost)
    }

    async fn reservations(&self) -> Vec<(String, String, Option<String>)> {
        let connection = Self::connection(&self.path);
        let mut statement = connection
            .prepare(
                "SELECT operation_id, action, binding_digest FROM authority_caller_operation_ids \
                 ORDER BY operation_id",
            )
            .expect("the reservations query prepares");
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("the reservations query runs")
            .collect::<Result<Vec<_>, _>>()
            .expect("the reservations read");
        rows
    }
}

#[tokio::test]
async fn sqlite_caller_operation_reservation_contract() {
    let db = TempDb::new("caller-operation-contract");
    caller_operation_reservation_contract(&SqliteCallerOperations::new(&db)).await;
}

#[tokio::test]
async fn sqlite_a_rolled_back_transaction_leaves_no_reservation() {
    let db = TempDb::new("caller-operation-rollback");
    caller_operation_rolled_back_reservation_contract(&SqliteCallerOperations::new(&db)).await;
}

#[tokio::test]
async fn sqlite_two_transactions_racing_one_key_reserve_it_once() {
    let db = TempDb::new("caller-operation-race");
    caller_operation_race_contract(&SqliteCallerOperations::new(&db)).await;
}

/// One key, one action, per file: once a keyed revoke used a key, no
/// issue, rotation or (through the Connections store on the same file)
/// Connection create can reserve it, and a key an issue or a Connection
/// create reserved cannot be used by a keyed revoke. Every refusal writes
/// nothing.
#[test]
fn sqlite_a_key_used_by_a_revoke_cannot_be_reserved_by_another_action() {
    use crate::auth::tokens::{TokenStore, TokenStoreError};
    use crate::storage::standalone_authority_events::{
        reserve_bound_operation, StandaloneEvidenceAuthority,
    };

    let db = TempDb::new("caller-operation-cross-action");
    let tokens = SqliteTokenStore::open(&db.path).expect("token store should open");
    let connections = crate::connections::store::SqliteConnectionStore::open(&db.path)
        .expect("the Connections store opens on the same file");
    let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
    let issue = || {
        TokenStore::create(
            &tokens,
            CreateTokenRequest {
                name: None,
                scopes: vec!["read".to_owned()],
                created_by: "operator".to_owned(),
                expires_at: None,
            },
            &owner,
        )
        .expect("token should issue")
        .record
        .id
    };
    let reserve_in = |connection: &rusqlite::Connection, operation: &CallerOperation| {
        let transaction = rusqlite::Transaction::new_unchecked(
            connection,
            rusqlite::TransactionBehavior::Immediate,
        )
        .expect("the write lock is taken");
        let reserved = reserve_bound_operation(&transaction, operation).expect("answers");
        transaction.commit().expect("commits");
        reserved
    };
    let reservations = || {
        rusqlite::Connection::open(&db.path)
            .expect("the file opens")
            .query_row(
                "SELECT COUNT(*) FROM authority_caller_operation_ids",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect("the reservations count")
    };

    let revoked = issue();
    let key = test_caller_key(41);
    TokenStore::revoke_with_operation(&tokens, &revoked, &owner, Some(key))
        .expect("the keyed revoke commits")
        .expect("token should exist");
    assert_eq!(reservations(), 1);
    let file = SqliteCallerOperations::connection(&db.path);
    for action in ["service_token.issue", "service_token.rotate"] {
        assert_eq!(
            reserve_in(&file, &bound_operation(key, action, &owner, b"{}")),
            CallerKeyReservation::OtherBinding,
            "{action}"
        );
    }
    assert_eq!(
        reserve_in(
            &connections.evidence_connection(),
            &bound_operation(key, "connection.create", &owner, b"{}")
        ),
        CallerKeyReservation::OtherBinding
    );
    assert_eq!(reservations(), 1);

    // The reverse order: a key another action reserved refuses the revoke.
    let live = issue();
    for (seed, action) in [(42, "service_token.issue"), (43, "connection.create")] {
        let key = test_caller_key(seed);
        let operation = bound_operation(key, action, &owner, b"{}");
        let reserved = if action == "connection.create" {
            reserve_in(&connections.evidence_connection(), &operation)
        } else {
            reserve_in(&file, &operation)
        };
        assert_eq!(reserved, CallerKeyReservation::Reserved);
        assert!(matches!(
            TokenStore::revoke_with_operation(&tokens, &live, &owner, Some(key)),
            Err(TokenStoreError::RevokeOperationConflict)
        ));
    }
    assert!(TokenStore::get_by_id(&tokens, &live)
        .expect("token should load")
        .expect("token should exist")
        .revoked_at
        .is_none());
    assert_eq!(reservations(), 3);
    assert_eq!(
        sqlite_token_evidence(&db.path).len(),
        3,
        "two issues and one revoke: the refused revokes recorded nothing"
    );
}

// ---------------------------------------------------------------------------
// Service-token issue evidence (issue #425; PostgreSQL migration 27)
// ---------------------------------------------------------------------------

/// What the shared issue-evidence contract needs beyond a store and its
/// evidence reader: a test-only fault on the evidence insert, a count of the
/// stored token rows, and a restart. Each backend implements it over its own
/// database; no production hook exists for any of it.
#[async_trait::async_trait]
trait TokenIssueEvidenceHarness: Send + Sync {
    /// Make every insert into the evidence table fail (`true`), or succeed
    /// again (`false`).
    async fn fail_evidence_inserts(&self, fail: bool);

    /// How many token rows the store holds.
    async fn token_rows(&self) -> i64;

    /// The store a restarted process opens over the same authority.
    async fn reopen(&self) -> Arc<dyn ServiceTokenStore>;
}

/// Assert the issue-evidence contract both service-token stores share (issue
/// #425): a committed issue records its actor -- subject, canonical issuer,
/// kind and auth mode -- as the token's first evidence row, in the create's
/// own transaction; an issue whose evidence cannot be written commits no
/// token and is a store failure, neither a conflict nor the caller's
/// parameter error; an actor evidence cannot record exactly is refused before
/// anything is written; no row carries the plaintext the create returned, its
/// hash, the display prefix or the scopes; the rows survive a restart
/// unchanged; and a token's issue, rotate and revoke are one contiguous chain
/// in commit order, each under its own operation.
async fn service_token_issue_evidence_contract(
    store: &dyn ServiceTokenStore,
    evidence: &dyn TokenChangeEvidenceReader,
    harness: &dyn TokenIssueEvidenceHarness,
) {
    use crate::auth::AuthMethod;

    const SCOPE_MARKER: &str = "issue-evidence-scope-marker";
    let request = || CreateTokenRequest {
        name: None,
        scopes: vec![SCOPE_MARKER.to_owned()],
        created_by: "issuing-admin".to_owned(),
        expires_at: None,
    };

    // A person signed in through a provider issues; the issuer is recorded
    // in the canonical form audit and policy use.
    let issued = store
        .create(
            request(),
            &principal_actor(
                "issuing-admin",
                Some(" https://idp.example.test/ "),
                AuthMethod::Cookie,
            ),
        )
        .await
        .expect("token should issue");
    let id = issued.record.id.clone();
    let rows = evidence.rows().await;
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.action.as_str(),
                row.actor_user_id.as_str(),
                row.actor_issuer.as_deref(),
                row.actor_kind.as_deref(),
                row.actor_auth_mode.as_deref(),
                row.token_id.as_str()
            ))
            .collect::<Vec<_>>(),
        [(
            "service_token.issue",
            "issuing-admin",
            Some("https://idp.example.test"),
            Some("principal"),
            Some("session_cookie"),
            id.as_str()
        )],
        "the issue is the token's first evidence row, naming who issued it and how"
    );
    for generated in [&rows[0].event_id, &rows[0].operation_id] {
        uuid::Uuid::parse_str(generated).expect("generated identifiers are UUIDs");
    }
    assert_ne!(rows[0].event_id, rows[0].operation_id);
    assert_eq!(
        issued.record.created_by, "issuing-admin",
        "the token row still names its creator"
    );

    // Required, not best effort: an issue whose evidence cannot be written
    // commits no token.
    let tokens_before = harness.token_rows().await;
    harness.fail_evidence_inserts(true).await;
    let faulted = store
        .create(request(), &ChangeActor::for_test("faulted-admin"))
        .await;
    harness.fail_evidence_inserts(false).await;
    let error = match faulted {
        Ok(_) => panic!("an issue whose evidence cannot commit must fail"),
        Err(error) => error,
    };
    assert_eq!(
        error.kind(),
        RepositoryErrorKind::Internal,
        "an evidence failure is a store failure, never a conflict: {error}"
    );
    assert_eq!(error.invalid_parameter_name(), None);
    assert_eq!(
        harness.token_rows().await,
        tokens_before,
        "no token row survived its failed evidence"
    );
    assert_eq!(evidence.rows().await, rows);

    // An unattributable issue is refused before anything is written.
    let oversized = "a".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_BYTES + 1);
    for actor in [
        ChangeActor::for_test(""),
        ChangeActor::for_test(&oversized),
        ChangeActor::for_test_with_issuer("issuing-admin", ""),
        ChangeActor::service_token_with_issuer_for_test(
            "service-token:token_issuer",
            "https://idp.example.test",
        ),
    ] {
        let error = match store.create(request(), &actor).await {
            Ok(_) => panic!("an unrecordable issue must be refused: {actor:?}"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RepositoryErrorKind::InvalidData, "{error}");
        assert_eq!(error.invalid_parameter_name(), None);
    }
    assert_eq!(harness.token_rows().await, tokens_before);
    assert_eq!(evidence.rows().await, rows);

    // Issue, rotate and revoke are one chain for the token, contiguous in
    // commit order, and a service token issuing another records its own kind.
    let rotated = store
        .rotate(&id, &ChangeActor::for_test("rotating-admin"))
        .await
        .expect("rotate should commit")
        .expect("token should exist");
    store
        .revoke(
            &id,
            &ChangeActor::service_token_for_test("service-token:token_revoker"),
        )
        .await
        .expect("revoke should commit")
        .expect("token should exist");
    let second = store
        .create(
            request(),
            &ChangeActor::service_token_for_test("service-token:token_issuer"),
        )
        .await
        .expect("a service token issues");
    let rows = evidence.rows().await;
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.action.as_str(),
                row.actor_user_id.as_str(),
                row.actor_kind.as_deref(),
                row.token_id.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "service_token.issue",
                "issuing-admin",
                Some("principal"),
                id.as_str()
            ),
            (
                "service_token.rotate",
                "rotating-admin",
                Some("principal"),
                id.as_str()
            ),
            (
                "service_token.revoke",
                "service-token:token_revoker",
                Some("service_token"),
                id.as_str()
            ),
            (
                "service_token.issue",
                "service-token:token_issuer",
                Some("service_token"),
                second.record.id.as_str()
            ),
        ],
        "the token's chain is issue, rotate, revoke, with nothing between them"
    );
    assert_eq!(
        rows.iter()
            .map(|row| row.operation_id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        rows.len(),
        "each store call is its own operation"
    );

    // Identifiers and actors only: no plaintext, hash, display prefix or
    // scope reaches a row, and nothing of the principal beyond the actor.
    let stored = evidence.stored_text().await.join("\n");
    for plaintext in [
        &issued.plaintext_token,
        &rotated.plaintext_token,
        &second.plaintext_token,
    ] {
        assert!(
            !stored.contains(plaintext.as_str()),
            "plaintext in evidence"
        );
        assert!(
            !stored.contains(crate::auth::tokens::hash_token(plaintext).as_str()),
            "token hash in evidence"
        );
    }
    for marker in [
        "ggw_",
        SCOPE_MARKER,
        "evidence-actor@example.test",
        "org-evidence",
        "token-admin",
        "session-evidence",
    ] {
        assert!(!stored.contains(marker), "{marker} in evidence: {stored}");
    }

    // A restart reads the same rows, and the restarted store's issue follows
    // them.
    let stored_before = evidence.stored_text().await;
    let restarted = harness.reopen().await;
    assert_eq!(evidence.stored_text().await, stored_before);
    let third = restarted
        .create(request(), &ChangeActor::for_test("restarted-admin"))
        .await
        .expect("the restarted store issues");
    let after = evidence.rows().await;
    assert_eq!(after.len(), rows.len() + 1);
    assert_eq!(after[..rows.len()], rows[..], "earlier rows are unchanged");
    assert_eq!(
        (
            after[rows.len()].action.as_str(),
            after[rows.len()].token_id.as_str()
        ),
        ("service_token.issue", third.record.id.as_str())
    );

    // The caller can reuse the same key after a failed evidence insert and
    // reconcile the successful retry through a separate store connection.
    let key = crate::auth::tokens::test_revoke_operation_id(1);
    let actor = ChangeActor::for_test_with_issuer("admin", "https://issuer.example.test");
    harness.fail_evidence_inserts(true).await;
    let faulted = store
        .revoke_with_operation(&third.record.id, &actor, Some(key))
        .await;
    harness.fail_evidence_inserts(false).await;
    assert_eq!(faulted.unwrap_err().kind(), RepositoryErrorKind::Internal);
    assert_eq!(evidence.rows().await, after);
    assert!(store
        .get_by_id(&third.record.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    let committed = store
        .revoke_with_operation(&third.record.id, &actor, Some(key))
        .await
        .unwrap()
        .unwrap();
    let reopened = harness.reopen().await;
    let replay = reopened
        .revoke_with_operation(&third.record.id, &actor, Some(key))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay, committed);
    let rows = evidence.rows().await;
    assert_eq!(rows.len(), after.len() + 1);
    assert_eq!(rows.last().unwrap().operation_id, key.to_string());
}

struct SqliteTokenIssueHarness {
    path: PathBuf,
}

#[async_trait::async_trait]
impl TokenIssueEvidenceHarness for SqliteTokenIssueHarness {
    async fn fail_evidence_inserts(&self, fail: bool) {
        let sql = if fail {
            "CREATE TRIGGER fail_token_change_evidence \
             BEFORE INSERT ON service_token_change_evidence \
             BEGIN SELECT RAISE(ABORT, 'injected evidence failure'); END;"
        } else {
            "DROP TRIGGER fail_token_change_evidence;"
        };
        rusqlite::Connection::open(&self.path)
            .expect("token database should open")
            .execute_batch(sql)
            .expect("the failure trigger should change");
    }

    async fn token_rows(&self) -> i64 {
        rusqlite::Connection::open(&self.path)
            .expect("token database should open")
            .query_row("SELECT COUNT(*) FROM service_tokens", [], |row| row.get(0))
            .expect("token rows should count")
    }

    async fn reopen(&self) -> Arc<dyn ServiceTokenStore> {
        Arc::new(SqliteTokenStore::open(&self.path).expect("token store should reopen"))
    }
}

#[tokio::test]
async fn sqlite_service_token_issue_evidence_satisfies_the_contract() {
    let db = TempDb::new("token-issue-evidence-contract");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    service_token_issue_evidence_contract(
        &store,
        &SqliteTokenEvidence {
            path: db.path.clone(),
        },
        &SqliteTokenIssueHarness {
            path: db.path.clone(),
        },
    )
    .await;
}

/// The evidence outlives the token row and the process: a token row
/// removed outside the gateway leaves its evidence exactly as it was, a
/// reopened store reads it unchanged, and a retry against the removed token
/// records nothing. The issue row's commit time is the token's own
/// `created_at`, and the revoke row's its `revoked_at`.
#[tokio::test]
async fn sqlite_change_evidence_survives_token_deletion_and_restart() {
    let db = TempDb::new("token-evidence-restart");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    let created = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "creating-admin".to_owned(),
                expires_at: None,
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .await
        .expect("token should create");
    let id = created.record.id.clone();
    store
        .rotate(&id, &ChangeActor::for_test("rotating-admin"))
        .await
        .expect("rotate should commit")
        .expect("token should exist");
    let revoked = store
        .revoke(&id, &ChangeActor::for_test("revoking-admin"))
        .await
        .expect("revoke should commit")
        .expect("token should exist");
    let before = sqlite_token_evidence_text(&db.path);
    assert_eq!(before.len(), 3, "{before:?}");
    let revoked_at = revoked.revoked_at.expect("revoke sets revoked_at");
    // The commit time is followed by the actor metadata columns the store
    // adds on open: kind, auth mode and (for this issuer-less principal) no
    // issuer; then the revision columns it adds after them (issue #425):
    // the revision before and after, and the `revised` marker.
    assert!(
        before[0].ends_with(&format!(
            "|{}|principal|bearer_token|NULL|NULL|1|1",
            created.record.created_at
        )),
        "the issue's evidence carries the token's own creation instant: {before:?}"
    );
    assert!(
        before[2].ends_with(&format!("|{revoked_at}|principal|bearer_token|NULL|2|3|1")),
        "the revoke's evidence carries the revoke's own instant: {before:?}"
    );
    drop(store);

    // No gateway path deletes a token row; an operator with the file can.
    rusqlite::Connection::open(&db.path)
        .expect("token database should open")
        .execute("DELETE FROM service_tokens WHERE id = ?1", [&id])
        .expect("token row should delete");

    let reopened = SqliteTokenStore::open(&db.path).expect("token store should reopen");
    assert_eq!(reopened.get_by_id(&id).await.expect("token read"), None);
    assert_eq!(
        sqlite_token_evidence_text(&db.path),
        before,
        "the evidence survives the token row and the restart unchanged"
    );
    assert!(reopened
        .revoke(&id, &ChangeActor::for_test("revoking-admin"))
        .await
        .expect("a retry should answer")
        .is_none());
    assert_eq!(sqlite_token_evidence_text(&db.path), before);
}

/// The evidence is required, not best effort: when its insert fails, the
/// rotate and the revoke each report failure -- not the revoked-token
/// conflict, although SQLite raises a constraint error -- and leave the
/// token exactly as it was. Once evidence can be written, the same revoke
/// commits with its one row.
#[tokio::test]
async fn sqlite_failed_evidence_insert_rolls_back_rotate_and_revoke() {
    let db = TempDb::new("token-evidence-fault");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    let created = store
        .create(
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "creating-admin".to_owned(),
                expires_at: None,
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .await
        .expect("token should create");
    let id = created.record.id.clone();
    let token_row = |path: &PathBuf| -> (String, String, Option<String>) {
        rusqlite::Connection::open(path)
            .expect("token database should open")
            .query_row(
                "SELECT token_hash, token_prefix, revoked_at FROM service_tokens WHERE id = ?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("token row should read")
    };
    let before = token_row(&db.path);

    // Test-only fault injection through a second connection; no production
    // hook exists for it.
    rusqlite::Connection::open(&db.path)
        .expect("token database should open")
        .execute_batch(
            "CREATE TRIGGER fail_token_change_evidence \
             BEFORE INSERT ON service_token_change_evidence \
             BEGIN SELECT RAISE(ABORT, 'injected evidence failure'); END;",
        )
        .expect("failure trigger should install");
    let rotate_error = match store
        .rotate(&id, &ChangeActor::for_test("faulted-admin"))
        .await
    {
        Ok(_) => panic!("a rotate whose evidence cannot commit must fail"),
        Err(error) => error,
    };
    let revoke_error = store
        .revoke(&id, &ChangeActor::for_test("faulted-admin"))
        .await
        .expect_err("a revoke whose evidence cannot commit must fail");
    for error in [rotate_error, revoke_error] {
        assert_eq!(
            error.kind(),
            RepositoryErrorKind::Internal,
            "an evidence failure is a store failure, never a revoked-token conflict: {error}"
        );
    }
    rusqlite::Connection::open(&db.path)
        .expect("token database should open")
        .execute_batch("DROP TRIGGER fail_token_change_evidence;")
        .expect("failure trigger should drop");

    assert_eq!(
        token_row(&db.path),
        before,
        "no hash, prefix or revoked_at change survived the failed evidence"
    );
    assert_eq!(
        sqlite_token_evidence(&db.path)
            .iter()
            .map(|row| row.action.as_str())
            .collect::<Vec<_>>(),
        ["service_token.issue"],
        "only the issue's evidence"
    );
    assert!(
        matches!(
            store
                .verify(&created.plaintext_token)
                .await
                .expect("verification should query"),
            TokenVerification::Valid(_)
        ),
        "the original plaintext is still the live one"
    );

    store
        .revoke(&id, &ChangeActor::for_test("recovered-admin"))
        .await
        .expect("the revoke commits once evidence can be written")
        .expect("token should exist");
    let rows = sqlite_token_evidence(&db.path);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1].actor_user_id, "recovered-admin");
}

/// A rotate and a revoke race on two connections to one standalone token
/// database. Each runs as one immediate transaction, so the loser waits for
/// the winner and then sees its committed state: revoke-first refuses the
/// rotate and records only the revoke; rotate-first records the rotate and
/// then the revoke. A change that cannot take the write lock inside the
/// store's contention budget is refused cleanly instead -- `Busy`, which the
/// admin API answers with its stable `503` -- and writes nothing; it never
/// fails with a raw SQLite lock error. Whatever happened, the evidence is
/// exactly the changes that committed, in order, and a plaintext is live
/// exactly when no revoke committed and no later rotate replaced it.
#[test]
fn sqlite_rotate_and_revoke_race_records_exactly_the_committed_changes() {
    use crate::auth::tokens::{TokenStore, TokenStoreError};

    fn assert_refused_cleanly(operation: &'static str, error: TokenStoreError) {
        assert!(
            matches!(error, TokenStoreError::Busy { .. }),
            "the {operation} must commit or be refused cleanly: {error}"
        );
        assert_eq!(
            super::service_token::map_token_store_error(operation, error).kind(),
            RepositoryErrorKind::Timeout,
            "a refused {operation} is the store-unavailable answer"
        );
    }

    const ITERATIONS: usize = 8;
    let db = TempDb::new("token-evidence-race");
    let revoker = SqliteTokenStore::open(&db.path).expect("token store should open");
    let rotator = SqliteTokenStore::open(&db.path).expect("second connection should open");
    let mut saw_revoke_first = false;
    let mut saw_rotate_first = false;
    let mut refused_as_busy = 0;
    let mut decided = 0;
    for _ in 0..ITERATIONS {
        let created = TokenStore::create(
            &revoker,
            CreateTokenRequest {
                name: None,
                scopes: vec!["admin:tokens:read".to_owned()],
                created_by: "creating-admin".to_owned(),
                expires_at: None,
            },
            &ChangeActor::for_test("creating-admin"),
        )
        .expect("token should create");
        let id = created.record.id.clone();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let revoke = {
            let store = revoker.clone();
            let id = id.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                TokenStore::revoke(&store, &id, &ChangeActor::for_test("revoking-admin"))
            })
        };
        let rotate = {
            let store = rotator.clone();
            let id = id.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                TokenStore::rotate(&store, &id, &ChangeActor::for_test("rotating-admin"))
            })
        };
        let revoked = match revoke.join().expect("revoke thread") {
            Ok(Some(record)) => {
                assert!(record.revoked_at.is_some());
                true
            }
            Ok(None) => panic!("the token exists"),
            Err(error) => {
                assert_refused_cleanly("service_token_revoke", error);
                refused_as_busy += 1;
                false
            }
        };
        let (rotated, refused_as_revoked) = match rotate.join().expect("rotate thread") {
            Ok(Some(rotated)) => (Some(rotated.plaintext_token), false),
            Ok(None) => panic!("the token exists"),
            Err(TokenStoreError::RevokedToken { .. }) => (None, true),
            Err(error) => {
                assert_refused_cleanly("service_token_rotate", error);
                refused_as_busy += 1;
                (None, false)
            }
        };
        assert!(
            revoked || !refused_as_revoked,
            "only a committed revoke refuses the rotate as revoked"
        );
        if revoked && (rotated.is_some() || refused_as_revoked) {
            decided += 1;
        }

        // The token's issue always committed before either change.
        let mut expected = vec![("service_token.issue", "creating-admin")];
        if rotated.is_some() {
            // A rotate after the revoke is refused, so a committed rotate
            // always committed first.
            saw_rotate_first |= revoked;
            expected.push(("service_token.rotate", "rotating-admin"));
        }
        if revoked {
            saw_revoke_first |= refused_as_revoked;
            expected.push(("service_token.revoke", "revoking-admin"));
        }
        let recorded = sqlite_token_evidence(&db.path)
            .into_iter()
            .filter(|row| row.token_id == id)
            .map(|row| (row.action, row.actor_user_id))
            .collect::<Vec<_>>();
        assert_eq!(
            recorded,
            expected
                .iter()
                .map(|(action, actor)| ((*action).to_owned(), (*actor).to_owned()))
                .collect::<Vec<_>>(),
            "the evidence is exactly the committed changes, in order"
        );

        let live = (!revoked).then(|| {
            rotated
                .clone()
                .unwrap_or_else(|| created.plaintext_token.clone())
        });
        for plaintext in std::iter::once(&created.plaintext_token).chain(rotated.as_ref()) {
            let verification =
                TokenStore::verify(&revoker, plaintext).expect("verification should query");
            if Some(plaintext) == live.as_ref() {
                assert!(
                    matches!(verification, TokenVerification::Valid(_)),
                    "a change refused for contention leaves the last committed plaintext live"
                );
            } else {
                assert!(
                    matches!(verification, TokenVerification::Invalid(_)),
                    "no plaintext may be live after a revoke or a later rotate, whichever order won"
                );
            }
        }
    }
    eprintln!(
        "orders observed: revoke-first={saw_revoke_first} rotate-first={saw_rotate_first} \
         refused-as-busy={refused_as_busy}"
    );
    assert!(
        decided > 0,
        "in {ITERATIONS} races neither change ever decided the other: {refused_as_busy} \
         refusals for contention means the store cannot make progress with two writers"
    );
}

/// The standalone token store runs in write-ahead-log mode, so a reader
/// never holds up a change. A rotate and a revoke commit while another
/// connection sits inside a read transaction on the same file, and that
/// reader keeps the snapshot it began with. In the rollback-journal mode the
/// store used to run in, each commit needed an EXCLUSIVE lock the open read
/// held off, so both changes ran out of their budget and were refused: the
/// lock wait that, on loaded Windows runners, made concurrent admin changes
/// fail.
#[test]
fn sqlite_token_changes_commit_while_another_connection_reads() {
    use crate::auth::tokens::TokenStore;

    let db = TempDb::new("token-reader-does-not-block");
    // A short budget, so a commit the reader could hold off is refused in a
    // quarter second rather than after the default five.
    let store = SqliteTokenStore::open_with_busy_timeout(&db.path, Duration::from_millis(250))
        .expect("token store should open");
    let journal_mode: String = rusqlite::Connection::open(&db.path)
        .expect("token database should open")
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal mode should read");
    assert_eq!(journal_mode, "wal");
    let request = || CreateTokenRequest {
        name: None,
        scopes: vec!["admin:tokens:read".to_owned()],
        created_by: "creating-admin".to_owned(),
        expires_at: None,
    };
    let to_rotate = TokenStore::create(&store, request(), &ChangeActor::for_test("creating-admin"))
        .expect("token should create");
    let to_revoke = TokenStore::create(&store, request(), &ChangeActor::for_test("creating-admin"))
        .expect("token should create");

    let reader = rusqlite::Connection::open(&db.path).expect("reader should open");
    reader.execute_batch("BEGIN").expect("read should begin");
    let read_revoked_at = |id: &str| -> Option<String> {
        reader
            .query_row(
                "SELECT revoked_at FROM service_tokens WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .expect("reader should read the token")
    };
    assert_eq!(read_revoked_at(&to_revoke.record.id), None);

    let rotated = TokenStore::rotate(
        &store,
        &to_rotate.record.id,
        &ChangeActor::for_test("rotating-admin"),
    )
    .expect("a rotate commits while another connection reads")
    .expect("token should exist");
    let revoked = TokenStore::revoke(
        &store,
        &to_revoke.record.id,
        &ChangeActor::for_test("revoking-admin"),
    )
    .expect("a revoke commits while another connection reads")
    .expect("token should exist");
    assert!(revoked.revoked_at.is_some());
    assert_eq!(
        read_revoked_at(&to_revoke.record.id),
        None,
        "the open read keeps the snapshot it began with"
    );
    reader.execute_batch("COMMIT").expect("read should end");

    for (plaintext, live) in [
        (&to_rotate.plaintext_token, false),
        (&rotated.plaintext_token, true),
        (&to_revoke.plaintext_token, false),
    ] {
        let verification =
            TokenStore::verify(&store, plaintext).expect("verification should query");
        assert_eq!(
            matches!(verification, TokenVerification::Valid(_)),
            live,
            "after the read ends every reader sees both commits"
        );
    }
    let recorded = sqlite_token_evidence(&db.path)
        .into_iter()
        .map(|row| (row.action, row.token_id))
        .collect::<Vec<_>>();
    assert_eq!(
        recorded,
        vec![
            (
                "service_token.issue".to_owned(),
                to_rotate.record.id.clone()
            ),
            (
                "service_token.issue".to_owned(),
                to_revoke.record.id.clone()
            ),
            (
                "service_token.rotate".to_owned(),
                to_rotate.record.id.clone()
            ),
            (
                "service_token.revoke".to_owned(),
                to_revoke.record.id.clone()
            ),
        ]
    );
}

/// A change waits for a writer on another connection, then judges the
/// state that writer committed. Here the other writer revokes the token and
/// commits while the rotate is waiting, so the rotate is refused as revoked:
/// not failed at once for the lock, and not committed against the state it
/// would have read before the revoke. The outcome does not depend on how
/// the two threads are scheduled -- a rotate that only starts after the
/// commit is refused the same way -- so the test cannot flake.
#[test]
fn sqlite_token_rotate_waits_for_a_concurrent_writer_and_judges_its_commit() {
    use crate::auth::tokens::{TokenStore, TokenStoreError};

    let db = TempDb::new("token-waits-for-writer");
    let store = SqliteTokenStore::open(&db.path).expect("token store should open");
    let created = TokenStore::create(
        &store,
        CreateTokenRequest {
            name: None,
            scopes: vec!["admin:tokens:read".to_owned()],
            created_by: "creating-admin".to_owned(),
            expires_at: None,
        },
        &ChangeActor::for_test("creating-admin"),
    )
    .expect("token should create");
    let id = created.record.id.clone();

    let writer = rusqlite::Connection::open(&db.path).expect("writer should open");
    writer
        .execute_batch("BEGIN IMMEDIATE")
        .expect("writer should take the write lock");
    writer
        .execute(
            "UPDATE service_tokens SET revoked_at = '2026-01-01T00:00:00Z' WHERE id = ?1",
            [&id],
        )
        .expect("writer should revoke");
    let (started_tx, started_rx) = mpsc::channel();
    let rotate = {
        let store = store.clone();
        let id = id.clone();
        std::thread::spawn(move || {
            started_tx.send(()).expect("test should be waiting");
            TokenStore::rotate(&store, &id, &ChangeActor::for_test("rotating-admin"))
        })
    };
    started_rx.recv().expect("rotate thread should start");
    // Hold the lock a moment longer so the rotate is almost surely queued
    // behind it; a slower thread reaches the same answer.
    std::thread::sleep(Duration::from_millis(100));
    writer
        .execute_batch("COMMIT")
        .expect("writer should commit");

    match rotate.join().expect("rotate thread") {
        Err(TokenStoreError::RevokedToken { .. }) => {}
        Ok(_) => panic!("a rotate after a committed revoke must be refused"),
        Err(error) => panic!("the rotate must wait for the writer, not fail: {error}"),
    }
    assert_eq!(
        sqlite_token_evidence(&db.path)
            .iter()
            .map(|row| row.action.as_str())
            .collect::<Vec<_>>(),
        ["service_token.issue"],
        "a refused rotate records nothing"
    );
    assert_eq!(
        TokenStore::verify(&store, &created.plaintext_token).expect("verification should query"),
        TokenVerification::Invalid(TokenVerificationFailure::Revoked)
    );
}

/// A change that cannot take the write lock inside the store's contention
/// budget is refused cleanly. It waits the budget out rather than failing at
/// once, reports `Busy` -- not the raw SQLite lock error -- which the
/// repository answers as `Timeout` and the admin API as its stable
/// `503 service-token store is unavailable`, and it writes nothing. Once the
/// other writer is done, the same change commits.
#[tokio::test]
async fn sqlite_token_change_blocked_past_its_budget_is_refused_and_writes_nothing() {
    use crate::auth::tokens::{TokenStore, TokenStoreError};

    let budget = Duration::from_millis(200);
    let db = TempDb::new("token-busy-refusal");
    let store = SqliteTokenStore::open_with_busy_timeout(&db.path, budget)
        .expect("token store should open");
    let created = TokenStore::create(
        &store,
        CreateTokenRequest {
            name: None,
            scopes: vec!["admin:tokens:read".to_owned()],
            created_by: "creating-admin".to_owned(),
            expires_at: None,
        },
        &ChangeActor::for_test("creating-admin"),
    )
    .expect("token should create");
    let id = created.record.id.clone();
    let token_row = || -> (String, String, Option<String>) {
        rusqlite::Connection::open(&db.path)
            .expect("token database should open")
            .query_row(
                "SELECT token_hash, token_prefix, revoked_at FROM service_tokens WHERE id = ?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("token row should read")
    };
    let before = token_row();

    let writer = rusqlite::Connection::open(&db.path).expect("writer should open");
    writer
        .execute_batch("BEGIN IMMEDIATE")
        .expect("writer should take the write lock");

    let started = std::time::Instant::now();
    let rotate_error =
        match TokenStore::rotate(&store, &id, &ChangeActor::for_test("rotating-admin")) {
            Ok(_) => panic!("a rotate behind a held write lock must not commit"),
            Err(error) => error,
        };
    assert!(
        started.elapsed() >= budget / 2,
        "the rotate waited for the writer rather than failing at once: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(rotate_error, TokenStoreError::Busy { .. }),
        "a lock the budget could not outwait is `Busy`: {rotate_error}"
    );
    assert!(
        !rotate_error.to_string().contains("database is locked"),
        "the refusal is the store's, not the raw SQLite error: {rotate_error}"
    );

    let started = std::time::Instant::now();
    let revoke_error =
        ServiceTokenStore::revoke(&store, &id, &ChangeActor::for_test("revoking-admin"))
            .await
            .expect_err("a revoke behind a held write lock must not commit");
    assert!(
        started.elapsed() >= budget / 2,
        "the revoke waited for the writer rather than failing at once: {:?}",
        started.elapsed()
    );
    assert_eq!(
        revoke_error.kind(),
        RepositoryErrorKind::Timeout,
        "the repository answers a refused change as the store being unavailable: {revoke_error}"
    );
    writer.execute_batch("ROLLBACK").expect("writer should end");

    assert_eq!(token_row(), before, "neither refused change wrote anything");
    assert_eq!(
        sqlite_token_evidence(&db.path)
            .iter()
            .map(|row| row.action.as_str())
            .collect::<Vec<_>>(),
        ["service_token.issue"]
    );
    assert!(matches!(
        TokenStore::verify(&store, &created.plaintext_token).expect("verification should query"),
        TokenVerification::Valid(_)
    ));
    TokenStore::revoke(&store, &id, &ChangeActor::for_test("revoking-admin"))
        .expect("the revoke commits once the writer is done")
        .expect("token should exist");
    let rows = sqlite_token_evidence(&db.path);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1].action, "service_token.revoke");
}

/// The standalone store versions its schema by creating what is missing on
/// open. A token database written before change evidence existed gains the
/// table on the first open by this binary, keeps its tokens, fabricates no
/// history for them, and records the first change after it.
#[tokio::test]
async fn sqlite_store_adds_change_evidence_to_a_database_written_without_it() {
    let db = TempDb::new("token-evidence-upgrade");
    let created = {
        let store = SqliteTokenStore::open(&db.path).expect("token store should open");
        store
            .create(
                CreateTokenRequest {
                    name: None,
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "creating-admin".to_owned(),
                    expires_at: None,
                },
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("token should create")
    };
    // The database an older binary left behind: its token, no evidence table.
    let connection = rusqlite::Connection::open(&db.path).expect("token database should open");
    connection
        .execute_batch(
            "DROP INDEX idx_service_token_change_evidence_token; \
             DROP TABLE service_token_change_evidence;",
        )
        .expect("evidence table should drop");
    let tables: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'service_token_change_evidence'",
            [],
            |row| row.get(0),
        )
        .expect("schema should read");
    assert_eq!(tables, 0);
    drop(connection);

    let upgraded = SqliteTokenStore::open(&db.path).expect("older database should open");
    assert!(
        sqlite_token_evidence(&db.path).is_empty(),
        "no evidence is fabricated for the token that predates the table"
    );
    assert!(matches!(
        upgraded
            .verify(&created.plaintext_token)
            .await
            .expect("verification should query"),
        TokenVerification::Valid(_)
    ));
    upgraded
        .revoke(&created.record.id, &ChangeActor::for_test("upgraded-admin"))
        .await
        .expect("revoke should commit")
        .expect("token should exist");
    let rows = sqlite_token_evidence(&db.path);
    assert_eq!(
        rows.iter()
            .map(|row| (row.action.as_str(), row.actor_user_id.as_str()))
            .collect::<Vec<_>>(),
        [("service_token.revoke", "upgraded-admin")]
    );
}

// ---------------------------------------------------------------------------
// Policy-history contract
// ---------------------------------------------------------------------------

/// Assert the policy-history contract: append/list/get with newest-first
/// version cursors and round-trippable snapshots.
async fn policy_history_contract(history: &dyn PolicyHistory) {
    let policy_one = contract_policy("contract-policy-one");
    let policy_two = contract_policy("contract-policy-two");

    let first = history
        .append_version(
            "contract-actor",
            &json!({ "action": "created" }),
            &policy_one,
        )
        .await
        .expect("first version should append");
    let second = history
        .append_version(
            "contract-actor",
            &json!({ "action": "edited" }),
            &policy_two,
        )
        .await
        .expect("second version should append");
    assert!(
        second.version > first.version,
        "appended versions must be ordered"
    );

    let page = history
        .list_versions(&PolicyHistoryListFilters {
            limit: 1,
            cursor: None,
            include_policy: false,
        })
        .await
        .expect("history should list");
    assert_eq!(page.versions.len(), 1);
    assert_eq!(page.versions[0].version, second.version);
    assert!(
        page.versions[0].policy.is_none(),
        "include_policy=false must omit snapshots"
    );
    let cursor = page
        .next_cursor
        .expect("a single-version page of two must have a cursor");

    let rest = history
        .list_versions(&PolicyHistoryListFilters {
            limit: 5,
            cursor: Some(cursor),
            include_policy: false,
        })
        .await
        .expect("keyset history page should list");
    assert_eq!(rest.versions.len(), 1);
    assert_eq!(rest.versions[0].version, first.version);
    assert_eq!(rest.next_cursor, None);

    let snapshot = history
        .get_version(second.version)
        .await
        .expect("history version should load")
        .expect("history version should exist");
    assert_eq!(
        snapshot.policy,
        Some(policy_two),
        "stored snapshots must round-trip the exact policy"
    );

    assert_eq!(
        history
            .get_version(i64::MAX)
            .await
            .expect("missing history version should query"),
        None
    );
}

#[tokio::test]
async fn sqlite_policy_history_satisfies_the_contract() {
    let db = TempDb::new("history-contract");
    let history = PolicyHistoryStore::open(&db.path).expect("history store should open");
    policy_history_contract(&history).await;
}

// ---------------------------------------------------------------------------
// Policy-draft contract (issue #243, slice 9)
// ---------------------------------------------------------------------------

/// What a draft contract test needs from an adapter beyond the trait: a way
/// to move time and a way to corrupt a row, each on the adapter's own
/// storage, so expiry and tamper refusal are tested without waiting and
/// without a store method that could do either in production.
#[async_trait::async_trait]
pub(crate) trait PolicyDraftBackdoor: Sync {
    /// Move the draft's expiry (and its earlier timestamps) into the past
    /// on the adapter's clock.
    async fn expire(&self, draft_id: &str);
    /// Rewrite the recorded candidate ETag so it no longer describes the
    /// stored candidate.
    async fn tamper(&self, draft_id: &str);
    /// Advance the revision and touch no pin column, as a build that does
    /// not know them would.
    async fn write_without_pin(&self, draft_id: &str);
    /// Rewrite the pinned snapshot document so the recorded digest is no
    /// longer its own.
    async fn tamper_pin(&self, draft_id: &str);
}

/// The bounds the draft contract runs under: small enough to fill.
pub(crate) const CONTRACT_DRAFT_LIMITS: PolicyDraftLimits = PolicyDraftLimits {
    ttl_secs: 3_600,
    max_per_owner: 2,
    max_total: 3,
};

fn contract_draft_id(index: u8) -> String {
    format!(
        "{POLICY_DRAFT_ID_PREFIX}{:032x}",
        u128::from(index) + 0xd7a0
    )
}

fn contract_owner(issuer: &str, subject: &str) -> PolicyDraftOwner {
    PolicyDraftOwner {
        issuer: issuer.to_owned(),
        subject: subject.to_owned(),
    }
}

fn contract_etag(policy: &Policy) -> String {
    crate::policy_etag(policy).expect("contract policy ETag")
}

/// A resource pin whose digest is `digit` repeated.
fn contract_resource_pin(digit: &str) -> PolicyResourcePin {
    let digest = format!("sha256:{}", digit.repeat(64));
    PolicyResourcePin {
        digest: Some(digest.clone()),
        complete: true,
        snapshot: serde_json::json!({
            "schema_version": "1.0.0",
            "digest": digest,
            "complete": true,
            "components": { "tools": digit },
        }),
    }
}

async fn create_contract_draft(
    store: &dyn PolicyDraftStore,
    index: u8,
    owner: &PolicyDraftOwner,
    candidate: &Policy,
    base_etag: &str,
) -> PolicyDraftCreated {
    store
        .create(NewPolicyDraft {
            draft_id: &contract_draft_id(index),
            owner,
            base_etag,
            candidate,
            resource_pin: &contract_resource_pin("a"),
        })
        .await
        .expect("draft create should not fail")
}

/// Assert the draft contract: owner scope, revision compare-and-set,
/// publication freezing a draft, quotas, expiry on the store's clock, and
/// fail-closed reads of a row that does not reproduce its ETag.
pub(crate) async fn policy_draft_store_contract(
    store: &dyn PolicyDraftStore,
    backdoor: &dyn PolicyDraftBackdoor,
) {
    assert_eq!(store.limits(), CONTRACT_DRAFT_LIMITS);
    let alice = contract_owner("https://issuer.example", "alice");
    let alice_elsewhere = contract_owner("https://other-issuer.example", "alice");
    let bob = contract_owner("", "bob");
    let base = contract_policy("draft-base");
    let base_etag = contract_etag(&base);
    let candidate = contract_policy("draft-candidate");
    let candidate_etag = contract_etag(&candidate);

    // Create: revision 1, open, the store's own ETag for the candidate.
    let PolicyDraftCreated::Created(created) =
        create_contract_draft(store, 1, &alice, &candidate, &base_etag).await
    else {
        panic!("the first draft should be admitted");
    };
    let draft_id = contract_draft_id(1);
    assert_eq!(created.summary.draft_id, draft_id);
    assert_eq!(created.summary.revision, 1);
    assert_eq!(created.summary.base_etag, base_etag);
    assert_eq!(created.summary.candidate_etag, candidate_etag);
    assert_eq!(created.summary.published_etag, None);
    assert!(!created.summary.expired);
    assert_eq!(created.summary.created_at, created.summary.updated_at);
    assert_eq!(
        created.summary.expires_at - created.summary.updated_at,
        CONTRACT_DRAFT_LIMITS.ttl_secs
    );
    assert_eq!(created.candidate, candidate);
    assert_eq!(
        created.summary.resource_pin,
        Some(contract_resource_pin("a"))
    );

    // Owner scope: the same subject under another issuer, and another
    // subject, see nothing and change nothing.
    let read = store
        .get(&alice, &draft_id)
        .await
        .expect("owner read")
        .expect("the owner sees the draft");
    assert_eq!(read.summary, created.summary);
    assert_eq!(read.candidate, candidate);
    for stranger in [&alice_elsewhere, &bob] {
        assert!(store
            .get(stranger, &draft_id)
            .await
            .expect("stranger read")
            .is_none());
        assert!(store
            .list(stranger)
            .await
            .expect("stranger list")
            .is_empty());
        assert!(store
            .update(
                stranger,
                &draft_id,
                1,
                PolicyDraftChange::Candidate {
                    candidate: &base,
                    base_etag: &base_etag,
                    resource_pin: &contract_resource_pin("a"),
                },
            )
            .await
            .expect("stranger update")
            .is_none());
        assert!(!store
            .delete(stranger, &draft_id, 1)
            .await
            .expect("stranger delete"));
    }
    assert_eq!(
        store.list(&alice).await.expect("owner list"),
        vec![created.summary.clone()]
    );

    // Compare-and-set: a stale revision writes nothing; the current one
    // advances the revision and restarts the TTL.
    let edited = contract_policy("draft-edited");
    let rebased_etag = contract_etag(&contract_policy("draft-new-base"));
    assert!(store
        .update(
            &alice,
            &draft_id,
            7,
            PolicyDraftChange::Candidate {
                candidate: &edited,
                base_etag: &rebased_etag,
                resource_pin: &contract_resource_pin("a"),
            },
        )
        .await
        .expect("stale update")
        .is_none());
    let updated = store
        .update(
            &alice,
            &draft_id,
            1,
            PolicyDraftChange::Candidate {
                candidate: &edited,
                base_etag: &rebased_etag,
                resource_pin: &contract_resource_pin("a"),
            },
        )
        .await
        .expect("update")
        .expect("the current revision wins");
    assert_eq!(updated.summary.revision, 2);
    assert_eq!(updated.summary.base_etag, rebased_etag);
    assert_eq!(updated.summary.candidate_etag, contract_etag(&edited));
    assert_eq!(updated.summary.created_at, created.summary.created_at);
    assert_eq!(
        updated.summary.expires_at - updated.summary.updated_at,
        CONTRACT_DRAFT_LIMITS.ttl_secs
    );
    assert_eq!(updated.candidate, edited);

    // Two writers holding one revision: exactly one wins.
    let racing_pin = contract_resource_pin("c");
    let (first, second) = tokio::join!(
        store.update(
            &alice,
            &draft_id,
            2,
            PolicyDraftChange::Candidate {
                candidate: &candidate,
                base_etag: &rebased_etag,
                resource_pin: &racing_pin,
            },
        ),
        store.update(
            &alice,
            &draft_id,
            2,
            PolicyDraftChange::Candidate {
                candidate: &base,
                base_etag: &rebased_etag,
                resource_pin: &racing_pin,
            },
        ),
    );
    let winners = [first.expect("first racer"), second.expect("second racer")]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(winners.len(), 1, "one revision admits exactly one write");
    assert_eq!(winners[0].summary.revision, 3);
    assert_eq!(
        winners[0].summary.resource_pin,
        Some(contract_resource_pin("c")),
        "a candidate write records the resources it was validated against"
    );

    // Publication freezes the draft without extending its TTL.
    let published_etag = contract_etag(&winners[0].candidate);
    let published = store
        .update(
            &alice,
            &draft_id,
            3,
            PolicyDraftChange::Published {
                published_etag: &published_etag,
            },
        )
        .await
        .expect("publish mark")
        .expect("the current revision is marked");
    assert_eq!(published.summary.revision, 4);
    assert_eq!(
        published.summary.published_etag.as_deref(),
        Some(published_etag.as_str())
    );
    assert_eq!(published.summary.expires_at, winners[0].summary.expires_at);
    assert_eq!(
        published.summary.resource_pin,
        Some(contract_resource_pin("c")),
        "a published draft keeps its pin"
    );
    for change in [
        PolicyDraftChange::Candidate {
            candidate: &base,
            base_etag: &base_etag,
            resource_pin: &contract_resource_pin("a"),
        },
        PolicyDraftChange::Published {
            published_etag: &published_etag,
        },
    ] {
        assert!(
            store
                .update(&alice, &draft_id, 4, change)
                .await
                .expect("write to a published draft")
                .is_none(),
            "a published draft accepts no further change"
        );
    }

    // Delete: stale revisions delete nothing; a published draft can go.
    assert!(!store
        .delete(&alice, &draft_id, 3)
        .await
        .expect("stale delete"));
    assert!(store.delete(&alice, &draft_id, 4).await.expect("delete"));
    assert!(store
        .get(&alice, &draft_id)
        .await
        .expect("read after delete")
        .is_none());

    // Quotas count unexpired drafts per owner, then per deployment.
    for index in [2, 3] {
        assert!(matches!(
            create_contract_draft(store, index, &alice, &candidate, &base_etag).await,
            PolicyDraftCreated::Created(_)
        ));
    }
    assert!(matches!(
        create_contract_draft(store, 4, &alice, &candidate, &base_etag).await,
        PolicyDraftCreated::OwnerQuotaExceeded
    ));
    assert!(matches!(
        create_contract_draft(store, 5, &bob, &candidate, &base_etag).await,
        PolicyDraftCreated::Created(_)
    ));
    assert!(matches!(
        create_contract_draft(store, 6, &alice_elsewhere, &candidate, &base_etag).await,
        PolicyDraftCreated::DeploymentQuotaExceeded
    ));
    assert!(store
        .get(&alice, &contract_draft_id(4))
        .await
        .expect("refused draft read")
        .is_none());

    // Expiry is the store's: an expired draft reads as expired, takes no
    // write, leaves the listing and the quota, and is pruned by a create.
    let expiring = contract_draft_id(2);
    backdoor.expire(&expiring).await;
    let expired = store
        .get(&alice, &expiring)
        .await
        .expect("expired read")
        .expect("an expired row is still reported until it is pruned");
    assert!(expired.summary.expired);
    assert!(store
        .update(
            &alice,
            &expiring,
            1,
            PolicyDraftChange::Candidate {
                candidate: &base,
                base_etag: &base_etag,
                resource_pin: &contract_resource_pin("a"),
            },
        )
        .await
        .expect("write to an expired draft")
        .is_none());
    assert!(!store
        .delete(&alice, &expiring, 1)
        .await
        .expect("delete of an expired draft"));
    assert_eq!(
        store
            .list(&alice)
            .await
            .expect("list without the expired draft")
            .into_iter()
            .map(|summary| summary.draft_id)
            .collect::<Vec<_>>(),
        vec![contract_draft_id(3)]
    );
    assert!(matches!(
        create_contract_draft(store, 7, &alice, &candidate, &base_etag).await,
        PolicyDraftCreated::Created(_)
    ));
    assert!(
        store
            .get(&alice, &expiring)
            .await
            .expect("read after the prune")
            .is_none(),
        "the create pruned the expired row"
    );

    // Two creators racing for one owner's last slot: exactly one is admitted.
    assert!(store
        .delete(&bob, &contract_draft_id(5), 1)
        .await
        .expect("free a deployment slot"));
    assert!(store
        .delete(&alice, &contract_draft_id(7), 1)
        .await
        .expect("free an owner slot"));
    let (first, second) = tokio::join!(
        create_contract_draft(store, 8, &alice, &candidate, &base_etag),
        create_contract_draft(store, 9, &alice, &candidate, &base_etag),
    );
    let admitted = [&first, &second]
        .into_iter()
        .filter(|outcome| matches!(outcome, PolicyDraftCreated::Created(_)))
        .count();
    assert_eq!(admitted, 1, "{first:?} / {second:?}");

    // A pin a build without the columns left behind describes an earlier
    // candidate, so it reads as none; the next candidate write records one.
    let pinned = contract_draft_id(3);
    backdoor.write_without_pin(&pinned).await;
    let left_behind = store
        .get(&alice, &pinned)
        .await
        .expect("read of a left-behind pin")
        .expect("the draft is still served");
    assert_eq!(left_behind.summary.revision, 2);
    assert_eq!(left_behind.summary.resource_pin, None);
    let incomplete = PolicyResourcePin {
        digest: None,
        complete: false,
        snapshot: serde_json::json!({ "complete": false, "components": {} }),
    };
    let repinned = store
        .update(
            &alice,
            &pinned,
            2,
            PolicyDraftChange::Candidate {
                candidate: &candidate,
                base_etag: &base_etag,
                resource_pin: &incomplete,
            },
        )
        .await
        .expect("re-pin")
        .expect("the current revision wins");
    assert_eq!(repinned.summary.resource_pin, Some(incomplete.clone()));
    for misdescribed in [
        PolicyResourcePin {
            digest: Some(format!("sha256:{}", "a".repeat(64))),
            ..incomplete.clone()
        },
        PolicyResourcePin {
            complete: true,
            ..incomplete.clone()
        },
        PolicyResourcePin {
            snapshot: serde_json::json!({
                "complete": false,
                "padding": "x".repeat(MAX_POLICY_RESOURCE_SNAPSHOT_BYTES),
            }),
            ..incomplete
        },
    ] {
        let refused = store
            .update(
                &alice,
                &pinned,
                3,
                PolicyDraftChange::Candidate {
                    candidate: &candidate,
                    base_etag: &base_etag,
                    resource_pin: &misdescribed,
                },
            )
            .await
            .expect_err("a pin that does not describe its snapshot is not stored");
        assert_eq!(refused.kind(), RepositoryErrorKind::InvalidData);
    }

    // A pin that no longer describes its document is refused, never read as
    // no pin.
    let racer = match (&first, &second) {
        (PolicyDraftCreated::Created(record), _) | (_, PolicyDraftCreated::Created(record)) => {
            record.summary.draft_id.clone()
        }
        _ => panic!("one racer was admitted"),
    };
    backdoor.tamper_pin(&racer).await;
    let refused = store
        .get(&alice, &racer)
        .await
        .expect_err("a tampered pin must not be served");
    assert_eq!(refused.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(
        store.list(&alice).await.expect_err("nor listed").kind(),
        RepositoryErrorKind::InvalidData
    );

    // A row that does not reproduce its recorded ETag is never served.
    backdoor.tamper(&contract_draft_id(3)).await;
    let refused = store
        .get(&alice, &contract_draft_id(3))
        .await
        .expect_err("a tampered draft must not be served");
    assert_eq!(refused.kind(), RepositoryErrorKind::InvalidData);
}

struct SqliteDraftBackdoor {
    path: PathBuf,
}

impl SqliteDraftBackdoor {
    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.path).expect("backdoor connection")
    }
}

#[async_trait::async_trait]
impl PolicyDraftBackdoor for SqliteDraftBackdoor {
    async fn expire(&self, draft_id: &str) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_drafts
                 SET created_at = ?1 - 7200, updated_at = ?1 - 7200, expires_at = ?1 - 1
                 WHERE draft_id = ?2",
                rusqlite::params![now, draft_id],
            )
            .expect("expire draft");
        assert_eq!(changed, 1);
    }

    async fn tamper(&self, draft_id: &str) {
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_drafts SET candidate_etag = ?1 WHERE draft_id = ?2",
                rusqlite::params![format!("\"sha256:{}\"", "0".repeat(64)), draft_id],
            )
            .expect("tamper draft");
        assert_eq!(changed, 1);
    }

    async fn write_without_pin(&self, draft_id: &str) {
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_drafts SET revision = revision + 1 WHERE draft_id = ?1",
                [draft_id],
            )
            .expect("unpinned write");
        assert_eq!(changed, 1);
    }

    async fn tamper_pin(&self, draft_id: &str) {
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_drafts SET resource_snapshot_json = '{\"complete\":true}'
                 WHERE draft_id = ?1",
                [draft_id],
            )
            .expect("tamper pin");
        assert_eq!(changed, 1);
    }
}

/// A drafts table an earlier build created gains the pin columns in place,
/// and its drafts are served unpinned.
#[tokio::test]
async fn sqlite_policy_drafts_from_before_the_resource_pin_are_served_unpinned() {
    let db = TempDb::new("draft-pin-upgrade");
    let candidate = contract_policy("draft-before-pins");
    let etag = contract_etag(&candidate);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let connection = rusqlite::Connection::open(&db.path).expect("earlier database");
    connection
        .execute_batch(
            "CREATE TABLE policy_drafts (
                 draft_id TEXT PRIMARY KEY NOT NULL,
                 owner_issuer TEXT NOT NULL,
                 owner_subject TEXT NOT NULL,
                 revision INTEGER NOT NULL CHECK (revision >= 1),
                 base_etag TEXT NOT NULL,
                 candidate_json TEXT NOT NULL,
                 candidate_etag TEXT NOT NULL,
                 published_etag TEXT,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL CHECK (expires_at > updated_at)
             );",
        )
        .expect("earlier table");
    connection
        .execute(
            "INSERT INTO policy_drafts VALUES (?1, '', 'bob', 4, ?2, ?3, ?2, NULL, ?4, ?4, ?5)",
            rusqlite::params![
                contract_draft_id(1),
                etag,
                serde_json::to_string(&candidate).expect("candidate serializes"),
                now,
                now + 3_600
            ],
        )
        .expect("earlier draft");
    drop(connection);

    // Opening twice adds the columns once.
    drop(SqlitePolicyDraftStore::open(&db.path).expect("first open"));
    let store = SqlitePolicyDraftStore::open(&db.path).expect("second open");
    let bob = contract_owner("", "bob");
    let read = store
        .get(&bob, &contract_draft_id(1))
        .await
        .expect("read")
        .expect("the earlier draft is served");
    assert_eq!(read.candidate, candidate);
    assert_eq!(read.summary.resource_pin, None);
    let repinned = store
        .update(
            &bob,
            &contract_draft_id(1),
            4,
            PolicyDraftChange::Candidate {
                candidate: &candidate,
                base_etag: &etag,
                resource_pin: &contract_resource_pin("b"),
            },
        )
        .await
        .expect("update")
        .expect("the current revision wins");
    assert_eq!(
        repinned.summary.resource_pin,
        Some(contract_resource_pin("b"))
    );
}

#[tokio::test]
async fn sqlite_policy_draft_store_satisfies_the_contract() {
    let db = TempDb::new("draft-contract");
    let store = SqlitePolicyDraftStore::open(&db.path)
        .expect("draft store should open")
        .with_limits(CONTRACT_DRAFT_LIMITS);
    policy_draft_store_contract(
        &store,
        &SqliteDraftBackdoor {
            path: db.path.clone(),
        },
    )
    .await;
}

/// The draft table shares the policy history database: opening both on one
/// file leaves each its own table, and reopening keeps the drafts.
#[tokio::test]
async fn sqlite_policy_drafts_share_the_history_database_and_survive_reopen() {
    let db = TempDb::new("draft-history-share");
    let history = PolicyHistoryStore::open(&db.path).expect("history store should open");
    let store = SqlitePolicyDraftStore::open(&db.path).expect("draft store should open");
    let candidate = contract_policy("shared-file-candidate");
    let owner = contract_owner("", "operator");
    assert!(matches!(
        create_contract_draft(&store, 1, &owner, &candidate, &contract_etag(&candidate)).await,
        PolicyDraftCreated::Created(_)
    ));
    PolicyHistory::append_version(
        &history,
        "operator",
        &json!({ "action": "test" }),
        &candidate,
    )
    .await
    .expect("history should append beside drafts");
    drop(store);

    let reopened = SqlitePolicyDraftStore::open(&db.path).expect("draft store should reopen");
    let read = reopened
        .get(&owner, &contract_draft_id(1))
        .await
        .expect("draft read after reopen")
        .expect("the draft survives a reopen");
    assert_eq!(read.candidate, candidate);
}

#[test]
fn policy_draft_ids_have_one_exact_shape() {
    assert!(is_policy_draft_id(&contract_draft_id(1)));
    for invalid in [
        "",
        "pd_",
        "pd_0123456789abcdef0123456789abcde",
        "pd_0123456789abcdef0123456789abcdef0",
        "pd_0123456789ABCDEF0123456789ABCDEF",
        "px_0123456789abcdef0123456789abcdef",
        "pd_0123456789abcdef0123456789abcdeg",
        "../pd_0123456789abcdef0123456789abcd",
    ] {
        assert!(!is_policy_draft_id(invalid), "{invalid:?}");
    }
}

// ---------------------------------------------------------------------------
// Policy change approvals
// ---------------------------------------------------------------------------

/// What an approval contract test needs from an adapter beyond the trait.
#[async_trait::async_trait]
pub(crate) trait PolicyApprovalBackdoor: Sync {
    /// Move the request's creation and expiry into the past on the adapter's
    /// clock.
    async fn expire(&self, approval_id: &str);
    /// Replace the stored candidate with another valid policy, leaving its
    /// recorded ETag.
    async fn tamper(&self, approval_id: &str);
}

/// Small bounds, so the quotas are reachable.
pub(crate) const CONTRACT_APPROVAL_LIMITS: PolicyApprovalLimits = PolicyApprovalLimits {
    ttl_secs: 3_600,
    max_per_person: 2,
    max_total: 3,
};

fn contract_approval_id(index: u32) -> String {
    format!("{POLICY_APPROVAL_ID_PREFIX}{:032x}", index + 0xa990)
}

fn contract_person(subject: &str) -> PolicyApprovalPerson {
    PolicyApprovalPerson {
        issuer: "https://idp.example.test".to_owned(),
        subject: subject.to_owned(),
    }
}

async fn request_contract_approval(
    store: &dyn PolicyApprovalStore,
    index: u32,
    person: &PolicyApprovalPerson,
    base_etag: &str,
    candidate: &Policy,
) -> PolicyApprovalRequested {
    store
        .request(NewPolicyApproval {
            approval_id: &contract_approval_id(index),
            requested_by: person,
            action: "policy_replaced",
            base_etag,
            candidate,
        })
        .await
        .expect("an approval request should not fail")
}

fn created_approval(requested: PolicyApprovalRequested) -> PolicyApprovalSummary {
    match requested {
        PolicyApprovalRequested::Created(summary) => summary,
        other => panic!("a new request should be created, got {other:?}"),
    }
}

/// Assert the approval contract: one open request for one change by one
/// person, no approval by the person who asked, one claim per approval and
/// only of exactly what was approved, quotas, expiry on the store's clock,
/// and fail-closed reads of a candidate that does not reproduce its ETag.
pub(crate) async fn policy_approval_store_contract(
    store: &dyn PolicyApprovalStore,
    backdoor: &dyn PolicyApprovalBackdoor,
) {
    use PolicyApprovalDecision::{Approve, Reject, Withdraw};

    let (alice, bob, carol) = (
        contract_person("alice"),
        contract_person("bob"),
        contract_person("carol"),
    );
    let base = contract_etag(&contract_policy("approval-base"));
    let candidate = contract_policy("approval-candidate");
    let etag = contract_etag(&candidate);
    let id = contract_approval_id(1);
    let decide = |id: String, person: PolicyApprovalPerson, decision| async move {
        store
            .decide(&id, &person, decision)
            .await
            .expect("a decision should not fail")
    };
    let claim = |base: String, candidate: String| async move {
        store
            .claim(&base, &candidate, None)
            .await
            .expect("a claim should not fail")
    };

    // A new request is pending, and asking again answers it.
    let created =
        created_approval(request_contract_approval(store, 1, &alice, &base, &candidate).await);
    assert_eq!(
        (created.approval_id.as_str(), created.state, created.expired),
        (id.as_str(), PolicyApprovalState::Pending, false)
    );
    assert_eq!(
        (
            &created.requested_by,
            &created.base_etag,
            &created.candidate_etag
        ),
        (&alice, &base, &etag)
    );
    assert_eq!((&created.decided_by, created.decided_at), (&None, None));
    assert_eq!(created.expires_at - created.created_at, 3_600);
    assert_eq!(
        request_contract_approval(store, 2, &alice, &base, &candidate).await,
        PolicyApprovalRequested::Existing(created.clone())
    );
    let read = store
        .get(&id)
        .await
        .expect("read")
        .expect("the request exists");
    assert_eq!((&read.summary, &read.candidate), (&created, &candidate));
    assert!(store
        .get(&contract_approval_id(2))
        .await
        .expect("read")
        .is_none());

    // Nothing is claimed before it is approved, and never by the person who
    // asked.
    assert_eq!(claim(base.clone(), etag.clone()).await, None);
    for decision in [Approve, Reject] {
        assert_eq!(decide(id.clone(), alice.clone(), decision).await, None);
    }
    assert_eq!(decide(id.clone(), bob.clone(), Withdraw).await, None);
    let approved = decide(id.clone(), bob.clone(), Approve)
        .await
        .expect("another person approves");
    assert_eq!(
        (approved.state, &approved.decided_by),
        (PolicyApprovalState::Approved, &Some(bob.clone()))
    );
    assert_eq!(decide(id.clone(), carol.clone(), Approve).await, None);

    // The same subject at another issuer is another person.
    let elsewhere = PolicyApprovalPerson {
        issuer: "https://other.example.test".to_owned(),
        ..alice.clone()
    };
    let other = contract_policy("approval-other");
    created_approval(request_contract_approval(store, 3, &alice, &base, &other).await);
    assert!(decide(contract_approval_id(3), elsewhere, Approve)
        .await
        .is_some());
    assert!(decide(contract_approval_id(3), bob.clone(), Reject)
        .await
        .is_some_and(|rejected| rejected.state == PolicyApprovalState::Rejected));

    // An approval is for its exact pair, is claimed once however many ask at
    // the same time, and is usable again when released.
    let other_etag = contract_etag(&other);
    for (wrong_base, wrong_candidate) in [
        (&etag, &etag),
        (&base, &base),
        (&base, &other_etag),
        (&etag, &base),
    ] {
        assert_eq!(
            claim(wrong_base.clone(), wrong_candidate.clone()).await,
            None
        );
    }
    let claims =
        futures_util::future::join_all((0..4).map(|_| claim(base.clone(), etag.clone()))).await;
    let taken: Vec<_> = claims.into_iter().flatten().collect();
    assert_eq!(taken.len(), 1, "one approval admits one commit");
    assert_eq!(taken[0].state, PolicyApprovalState::Published);
    assert!(taken[0].published_at.is_some());
    for (person, decision) in [(&bob, Reject), (&alice, Withdraw)] {
        assert_eq!(decide(id.clone(), person.clone(), decision).await, None);
    }
    store.release(&id).await.expect("release");
    assert!(claim(base.clone(), etag.clone()).await.is_some());
    assert_eq!(claim(base.clone(), etag.clone()).await, None);
    // Releasing what was never claimed approves nothing.
    store
        .release(&contract_approval_id(3))
        .await
        .expect("release");
    assert_eq!(claim(base.clone(), other_etag).await, None);

    // Of two approvals of one change, the named one is taken, or the oldest.
    let shared = contract_policy("approval-shared");
    let shared_etag = contract_etag(&shared);
    for (index, person) in [(4, &alice), (5, &bob)] {
        created_approval(request_contract_approval(store, index, person, &base, &shared).await);
        assert!(decide(contract_approval_id(index), carol.clone(), Approve)
            .await
            .is_some());
    }
    for (named, taken) in [(1, None), (5, Some(5)), (5, None), (4, Some(4))] {
        let claimed = store
            .claim(&base, &shared_etag, Some(&contract_approval_id(named)))
            .await
            .expect("a claim should not fail");
        assert_eq!(
            claimed.map(|summary| summary.approval_id),
            taken.map(contract_approval_id)
        );
    }

    // Quotas count open requests only.
    let numbered = |index: u32| contract_policy(&format!("approval-{index}"));
    for index in [10, 11] {
        created_approval(
            request_contract_approval(store, index, &alice, &base, &numbered(index)).await,
        );
    }
    assert_eq!(
        request_contract_approval(store, 12, &alice, &base, &numbered(12)).await,
        PolicyApprovalRequested::PersonQuotaExceeded
    );
    created_approval(request_contract_approval(store, 13, &bob, &base, &numbered(13)).await);
    assert_eq!(
        request_contract_approval(store, 14, &carol, &base, &numbered(14)).await,
        PolicyApprovalRequested::DeploymentQuotaExceeded
    );
    assert!(decide(contract_approval_id(10), alice.clone(), Withdraw)
        .await
        .is_some());
    created_approval(request_contract_approval(store, 14, &carol, &base, &numbered(14)).await);

    // An approval lapses: it admits nothing, is not listed, and its slot is
    // free again.
    assert!(decide(contract_approval_id(11), bob.clone(), Approve)
        .await
        .is_some());
    backdoor.expire(&contract_approval_id(11)).await;
    assert_eq!(
        claim(base.clone(), contract_etag(&numbered(11))).await,
        None
    );
    assert!(store
        .get(&contract_approval_id(11))
        .await
        .expect("read")
        .is_none_or(|record| record.summary.expired));
    let listed = store.list().await.expect("list");
    assert!(listed
        .iter()
        .all(|summary| summary.approval_id != contract_approval_id(11)));
    created_approval(request_contract_approval(store, 15, &alice, &base, &numbered(15)).await);
    backdoor.expire(&contract_approval_id(15)).await;
    assert_eq!(
        decide(contract_approval_id(15), bob.clone(), Approve).await,
        None
    );

    // Closed requests are pruned to a bound, whatever happens to open ones.
    let kept = u32::try_from(POLICY_APPROVAL_CLOSED_KEPT).expect("a small bound");
    for index in 100..(100 + kept + 5) {
        created_approval(request_contract_approval(store, index, &alice, &base, &candidate).await);
        assert!(decide(contract_approval_id(index), alice.clone(), Withdraw)
            .await
            .is_some());
    }
    created_approval(request_contract_approval(store, 99, &alice, &base, &candidate).await);
    let listed = store.list().await.expect("list");
    let closed = listed
        .iter()
        .filter(|summary| {
            !matches!(
                summary.state,
                PolicyApprovalState::Pending | PolicyApprovalState::Approved
            )
        })
        .count();
    assert_eq!(closed, kept as usize);
    assert!(listed
        .iter()
        .any(|summary| summary.approval_id == contract_approval_id(13)));

    // A stored candidate that is not what its ETag names is never served.
    backdoor.tamper(&contract_approval_id(99)).await;
    assert_eq!(
        store
            .get(&contract_approval_id(99))
            .await
            .expect_err("a tampered candidate fails closed")
            .kind(),
        RepositoryErrorKind::InvalidData
    );
}

struct SqliteApprovalBackdoor {
    path: PathBuf,
}

#[async_trait::async_trait]
impl PolicyApprovalBackdoor for SqliteApprovalBackdoor {
    async fn expire(&self, approval_id: &str) {
        let changed = rusqlite::Connection::open(&self.path)
            .and_then(|db| {
                db.execute(
                    "UPDATE policy_approvals
                     SET created_at = created_at - 7200, expires_at = expires_at - 7200
                     WHERE approval_id = ?1",
                    [approval_id],
                )
            })
            .expect("expire");
        assert_eq!(changed, 1);
    }

    async fn tamper(&self, approval_id: &str) {
        let other = serde_json::to_string(&contract_policy("tampered")).expect("JSON");
        let changed = rusqlite::Connection::open(&self.path)
            .and_then(|db| {
                db.execute(
                    "UPDATE policy_approvals SET candidate_json = ?2 WHERE approval_id = ?1",
                    [approval_id, &other],
                )
            })
            .expect("tamper");
        assert_eq!(changed, 1);
    }
}

#[tokio::test]
async fn sqlite_policy_approval_store_satisfies_the_contract() {
    let db = TempDb::new("approval-contract");
    let store = SqlitePolicyApprovalStore::open(&db.path)
        .expect("approval store should open")
        .with_limits(CONTRACT_APPROVAL_LIMITS);
    policy_approval_store_contract(
        &store,
        &SqliteApprovalBackdoor {
            path: db.path.clone(),
        },
    )
    .await;

    // The table itself refuses an approval by the person who asked, for a
    // writer that is not this store.
    let refused = rusqlite::Connection::open(&db.path)
        .expect("open")
        .execute(
            "UPDATE policy_approvals
             SET state = 'approved', decided_by_issuer = requested_by_issuer,
                 decided_by_subject = requested_by_subject, decided_at = 1
             WHERE approval_id = ?1",
            [contract_approval_id(99)],
        )
        .expect_err("the table should refuse it");
    assert!(refused.to_string().contains("CHECK"), "{refused}");
}

#[test]
fn policy_approval_ids_have_one_exact_shape() {
    assert!(is_policy_approval_id(&contract_approval_id(1)));
    for invalid in [
        "",
        "pa_",
        "pa_0123456789abcdef0123456789abcde",
        "pa_0123456789ABCDEF0123456789ABCDEF",
        "pd_0123456789abcdef0123456789abcdef",
        "pa_0123456789abcdef0123456789abcdeg",
    ] {
        assert!(!is_policy_approval_id(invalid), "{invalid:?}");
    }
}

// ---------------------------------------------------------------------------
// Policy analysis suppressions (issue #243, slice 15)
// ---------------------------------------------------------------------------

/// What a suppression contract test needs from an adapter beyond the trait:
/// a way to move a suppression's expiry into the past and a way to corrupt
/// a row, each on the adapter's own storage.
#[async_trait::async_trait]
pub(crate) trait AnalysisSuppressionBackdoor: Sync {
    /// Move the suppression's creation and expiry into the past on the
    /// adapter's clock.
    async fn expire(&self, suppression_id: &str);
    /// Rewrite the row into one no gateway path writes but the adapter's
    /// own constraints admit.
    async fn tamper(&self, suppression_id: &str);
}

/// The bounds the suppression contract runs under: small enough to fill.
pub(crate) const CONTRACT_SUPPRESSION_LIMITS: AnalysisSuppressionLimits =
    AnalysisSuppressionLimits {
        max_ttl_secs: 3_600,
        max_total: 2,
    };

fn contract_suppression_id(index: u8) -> String {
    format!(
        "{ANALYSIS_SUPPRESSION_ID_PREFIX}{:032x}",
        u128::from(index) + 0x5a00
    )
}

fn contract_digest(seed: u8) -> String {
    format!("sha256:{}", hex::encode([seed; 32]))
}

fn contract_suppression_actor() -> AnalysisSuppressionActor {
    AnalysisSuppressionActor {
        issuer: "https://issuer.example".to_owned(),
        subject: "reviewer".to_owned(),
    }
}

/// A suppression of the finding `finding`, bound to the snapshot
/// `snapshot`, expiring `expires_in` seconds after the test's clock read.
fn new_contract_suppression<'a>(
    suppression_id: &'a str,
    finding: &'a str,
    snapshot: &'a str,
    actor: &'a AnalysisSuppressionActor,
    expires_at: i64,
) -> NewAnalysisSuppression<'a> {
    NewAnalysisSuppression {
        suppression_id,
        fingerprint: finding,
        code: "rule_shadowed",
        reason: "reviewed: the deny is kept for the alias lane",
        actor,
        policy_etag: CONTRACT_SUPPRESSION_POLICY_ETAG,
        policy_semantic_digest: None,
        resource_snapshot_digest: snapshot,
        expires_at,
    }
}

const CONTRACT_SUPPRESSION_POLICY_ETAG: &str =
    "\"sha256:0101010101010101010101010101010101010101010101010101010101010101\"";

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Assert the suppression contract: the expiry window on the store's clock,
/// the duplicate rule, the deployment bound counted over unended rows,
/// withdrawal as a compare-and-set on the revision, ended rows kept until a
/// create needs their room, and fail-closed reads of a row no gateway path
/// writes.
pub(crate) async fn analysis_suppression_store_contract(
    store: &dyn AnalysisSuppressionStore,
    backdoor: &dyn AnalysisSuppressionBackdoor,
) {
    assert_eq!(store.limits(), CONTRACT_SUPPRESSION_LIMITS);
    let actor = contract_suppression_actor();
    let finding = contract_digest(0xf1);
    let other_finding = contract_digest(0xf2);
    let snapshot = contract_digest(0x51);
    let moved_snapshot = contract_digest(0x52);
    let first_id = contract_suppression_id(1);
    // Ten minutes of margin either side of the window, so a database clock a
    // little off the test's cannot move a case across a bound.
    let in_window = unix_now() + 600;

    // The expiry window is judged on the store's clock: not after now, or
    // more than the maximum lifetime ahead, writes nothing.
    for expires_at in [unix_now() - 600, unix_now() + 3_600 + 600] {
        assert_eq!(
            store
                .create(new_contract_suppression(
                    &first_id, &finding, &snapshot, &actor, expires_at
                ))
                .await
                .expect("an out-of-window create is an outcome"),
            AnalysisSuppressionCreated::ExpiryOutOfRange
        );
    }
    assert!(store.list().await.expect("list").is_empty());

    // Create: revision 1, unended, exactly what was written.
    let AnalysisSuppressionCreated::Created(created) = store
        .create(new_contract_suppression(
            &first_id, &finding, &snapshot, &actor, in_window,
        ))
        .await
        .expect("create")
    else {
        panic!("the first suppression should be admitted");
    };
    assert_eq!(created.suppression_id, first_id);
    assert_eq!(created.revision, 1);
    assert_eq!(created.fingerprint, finding);
    assert_eq!(created.code, "rule_shadowed");
    assert_eq!(created.actor, actor);
    assert_eq!(created.policy_etag, CONTRACT_SUPPRESSION_POLICY_ETAG);
    assert_eq!(created.policy_semantic_digest, None);
    assert_eq!(created.resource_snapshot_digest, snapshot);
    assert_eq!(created.expires_at, in_window);
    assert_eq!(created.withdrawn_at, None);
    assert!(!created.ended);
    assert!(created.created_at < created.expires_at);
    assert_eq!(
        store.get(&first_id).await.expect("get").as_ref(),
        Some(&*created)
    );
    assert_eq!(store.list().await.expect("list"), vec![(*created).clone()]);

    // The same finding under the same binding is not suppressed twice; under
    // another resource snapshot it is a separate decision.
    assert_eq!(
        store
            .create(new_contract_suppression(
                &contract_suppression_id(2),
                &finding,
                &snapshot,
                &actor,
                in_window,
            ))
            .await
            .expect("duplicate create"),
        AnalysisSuppressionCreated::Duplicate {
            suppression_id: first_id.clone()
        }
    );
    let second_id = contract_suppression_id(3);
    assert!(matches!(
        store
            .create(new_contract_suppression(
                &second_id,
                &finding,
                &moved_snapshot,
                &actor,
                in_window,
            ))
            .await
            .expect("create under another snapshot"),
        AnalysisSuppressionCreated::Created(_)
    ));

    // The deployment bound counts unended suppressions.
    assert_eq!(
        store
            .create(new_contract_suppression(
                &contract_suppression_id(4),
                &other_finding,
                &snapshot,
                &actor,
                in_window,
            ))
            .await
            .expect("create over the bound"),
        AnalysisSuppressionCreated::DeploymentQuotaExceeded
    );
    assert!(store
        .get(&contract_suppression_id(4))
        .await
        .expect("refused read")
        .is_none());

    // Withdrawal is a compare-and-set on the revision, and ends the row.
    assert!(store
        .withdraw(&first_id, 2)
        .await
        .expect("stale withdrawal")
        .is_none());
    let withdrawn = store
        .withdraw(&first_id, 1)
        .await
        .expect("withdrawal")
        .expect("the current revision wins");
    assert_eq!(withdrawn.revision, 2);
    assert!(withdrawn.ended);
    assert!(withdrawn
        .withdrawn_at
        .is_some_and(|at| at >= withdrawn.created_at && at < withdrawn.expires_at));
    assert_eq!(
        withdrawn.expires_at, in_window,
        "the granted expiry is kept"
    );
    for revision in [1, 2] {
        assert!(store
            .withdraw(&first_id, revision)
            .await
            .expect("withdrawal of an ended suppression")
            .is_none());
    }
    // An ended row stays readable, and no longer counts as a duplicate.
    assert_eq!(
        store.get(&first_id).await.expect("get").as_ref(),
        Some(&withdrawn)
    );
    let third_id = contract_suppression_id(5);
    assert!(matches!(
        store
            .create(new_contract_suppression(
                &third_id, &finding, &snapshot, &actor, in_window,
            ))
            .await
            .expect("re-suppress after withdrawal"),
        AnalysisSuppressionCreated::Created(_)
    ));
    // That create needed the ended row's room: the table holds at most the
    // bound, and the earliest-ended row went.
    assert_eq!(
        store
            .list()
            .await
            .expect("list")
            .into_iter()
            .map(|record| record.suppression_id)
            .collect::<Vec<_>>(),
        vec![second_id.clone(), third_id.clone()]
    );

    // Expiry is the store's: an expired row reads as ended and takes no
    // withdrawal.
    backdoor.expire(&second_id).await;
    let expired = store
        .get(&second_id)
        .await
        .expect("expired read")
        .expect("an expired row is kept until its room is needed");
    assert!(expired.ended);
    assert_eq!(expired.withdrawn_at, None);
    assert!(store
        .withdraw(&second_id, 1)
        .await
        .expect("withdrawal of an expired suppression")
        .is_none());

    // Two creators racing for the last slot: exactly one is admitted.
    let (left, right) = (contract_suppression_id(6), contract_suppression_id(7));
    let (left_finding, right_finding) = (contract_digest(0xf3), contract_digest(0xf4));
    let (first, second) = tokio::join!(
        store.create(new_contract_suppression(
            &left,
            &left_finding,
            &snapshot,
            &actor,
            in_window
        )),
        store.create(new_contract_suppression(
            &right,
            &right_finding,
            &snapshot,
            &actor,
            in_window
        )),
    );
    let outcomes = [first.expect("first racer"), second.expect("second racer")];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, AnalysisSuppressionCreated::Created(_)))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&AnalysisSuppressionCreated::DeploymentQuotaExceeded));

    // Two withdrawals holding one revision: exactly one wins.
    let (first, second) = tokio::join!(store.withdraw(&third_id, 1), store.withdraw(&third_id, 1));
    assert_eq!(
        [first.expect("first"), second.expect("second")]
            .into_iter()
            .flatten()
            .count(),
        1
    );

    // A row no gateway path writes is never served, alone or in a listing.
    backdoor.tamper(&third_id).await;
    let refused = store
        .get(&third_id)
        .await
        .expect_err("a tampered suppression must not be served");
    assert_eq!(refused.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(
        store.list().await.expect_err("nor listed").kind(),
        RepositoryErrorKind::InvalidData
    );

    // A malformed suppression never reaches the storage.
    let refused = store
        .create(NewAnalysisSuppression {
            reason: "\u{7}",
            ..new_contract_suppression(
                &contract_suppression_id(8),
                &other_finding,
                &snapshot,
                &actor,
                in_window,
            )
        })
        .await
        .expect_err("a control character is refused");
    assert_eq!(refused.invalid_parameter_name(), Some("reason"));
}

struct SqliteSuppressionBackdoor {
    path: PathBuf,
}

#[async_trait::async_trait]
impl AnalysisSuppressionBackdoor for SqliteSuppressionBackdoor {
    async fn expire(&self, suppression_id: &str) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let changed = rusqlite::Connection::open(&self.path)
            .expect("backdoor connection")
            .execute(
                "UPDATE policy_analysis_suppressions
                 SET created_at = ?1 - 7200, expires_at = ?1 - 1
                 WHERE suppression_id = ?2",
                rusqlite::params![now, suppression_id],
            )
            .expect("expire suppression");
        assert_eq!(changed, 1);
    }

    async fn tamper(&self, suppression_id: &str) {
        let changed = rusqlite::Connection::open(&self.path)
            .expect("backdoor connection")
            .execute(
                "UPDATE policy_analysis_suppressions SET fingerprint = 'sha256:short'
                 WHERE suppression_id = ?1",
                rusqlite::params![suppression_id],
            )
            .expect("tamper suppression");
        assert_eq!(changed, 1);
    }
}

#[tokio::test]
async fn sqlite_analysis_suppression_store_satisfies_the_contract() {
    let db = TempDb::new("suppression-contract");
    let store = SqliteAnalysisSuppressionStore::open(&db.path)
        .expect("suppression store should open")
        .with_limits(CONTRACT_SUPPRESSION_LIMITS);
    analysis_suppression_store_contract(
        &store,
        &SqliteSuppressionBackdoor {
            path: db.path.clone(),
        },
    )
    .await;
}

/// The suppression table shares the policy history database with the
/// history and the drafts, and reopening keeps the suppressions.
#[tokio::test]
async fn sqlite_analysis_suppressions_share_the_history_database_and_survive_reopen() {
    let db = TempDb::new("suppression-history-share");
    let _history = PolicyHistoryStore::open(&db.path).expect("history store should open");
    let _drafts = SqlitePolicyDraftStore::open(&db.path).expect("draft store should open");
    let store =
        SqliteAnalysisSuppressionStore::open(&db.path).expect("suppression store should open");
    let actor = contract_suppression_actor();
    let (finding, snapshot) = (contract_digest(0xf1), contract_digest(0x51));
    let id = contract_suppression_id(1);
    assert!(matches!(
        store
            .create(new_contract_suppression(
                &id,
                &finding,
                &snapshot,
                &actor,
                unix_now() + 600
            ))
            .await
            .expect("create"),
        AnalysisSuppressionCreated::Created(_)
    ));
    drop(store);
    let reopened =
        SqliteAnalysisSuppressionStore::open(&db.path).expect("suppression store should reopen");
    assert!(reopened
        .get(&id)
        .await
        .expect("read after reopen")
        .is_some_and(|record| !record.ended));
}

#[test]
fn analysis_suppression_ids_and_digests_have_one_exact_shape() {
    assert!(is_analysis_suppression_id(&contract_suppression_id(1)));
    for invalid in [
        "",
        "pas_",
        "pas_0123456789abcdef0123456789abcde",
        "pas_0123456789abcdef0123456789abcdef0",
        "pas_0123456789ABCDEF0123456789ABCDEF",
        "pd_0123456789abcdef0123456789abcdef",
        "../pas_0123456789abcdef0123456789ab",
    ] {
        assert!(!is_analysis_suppression_id(invalid), "{invalid:?}");
    }
    assert!(is_sha256_digest(&contract_digest(1)));
    for invalid in ["sha256:", "sha256:ABCD", "sha512:00", "00"] {
        assert!(!is_sha256_digest(invalid), "{invalid:?}");
    }
    assert!(is_policy_etag(CONTRACT_SUPPRESSION_POLICY_ETAG));
    assert!(!is_policy_etag("W/\"sha256:00\""));
}

// ---------------------------------------------------------------------------
// Principal-directory contract
// ---------------------------------------------------------------------------

/// Assert the principal-directory contract: identity-keyed upserts that
/// accumulate counts and merge seen windows, plus keyset listing.
async fn principal_directory_contract(directory: &dyn PrincipalDirectoryStore) {
    let key = PrincipalDirectoryKey {
        subject: "contract-subject".to_owned(),
        issuer: "https://issuer.example/".to_owned(),
        auth_method: "bearer".to_owned(),
    };
    let mut other_method = key.clone();
    other_method.auth_method = "service_token".to_owned();

    directory
        .upsert_principals(&[
            PrincipalObservation {
                subject: key.subject.clone(),
                issuer: key.issuer.clone(),
                auth_method: key.auth_method.clone(),
                email: Some("old@example.com".to_owned()),
                org_id: None,
                seen_at: "2024-06-01T12:00:00Z".to_owned(),
            },
            PrincipalObservation {
                subject: key.subject.clone(),
                issuer: key.issuer.clone(),
                auth_method: key.auth_method.clone(),
                email: Some("new@example.com".to_owned()),
                org_id: Some("org-1".to_owned()),
                seen_at: "2024-06-02T12:00:00Z".to_owned(),
            },
            PrincipalObservation {
                subject: other_method.subject.clone(),
                issuer: other_method.issuer.clone(),
                auth_method: other_method.auth_method.clone(),
                email: None,
                org_id: None,
                seen_at: "2024-06-01T12:00:00Z".to_owned(),
            },
        ])
        .await
        .expect("principal upserts should succeed");

    let record = directory
        .get(&key)
        .await
        .expect("principal get should query")
        .expect("merged principal should exist");
    assert_eq!(record.request_count, 2, "upserts must accumulate counts");
    assert_eq!(
        record.first_seen, "2024-06-01T12:00:00Z",
        "upserts must keep the earliest first_seen"
    );
    assert_eq!(
        record.last_seen, "2024-06-02T12:00:00Z",
        "upserts must keep the latest last_seen"
    );
    assert_eq!(
        record.email.as_deref(),
        Some("new@example.com"),
        "mutable profile fields reflect the most recent observation"
    );

    let separate = directory
        .get(&other_method)
        .await
        .expect("principal get should query")
        .expect("identity triple must key a separate row");
    assert_eq!(separate.request_count, 1);

    // Keyset listing across both identities.
    let page = directory
        .list(&PrincipalDirectoryListFilters {
            issuer: None,
            auth_method: None,
            principal_type: None,
            last_seen_after: None,
            last_seen_before: None,
            limit: 1,
            cursor: None,
        })
        .await
        .expect("principal list should query");
    assert_eq!(page.principals.len(), 1);
    let cursor = page
        .next_cursor
        .expect("a second principal must leave a cursor");
    let rest = directory
        .list(&PrincipalDirectoryListFilters {
            issuer: None,
            auth_method: None,
            principal_type: None,
            last_seen_after: None,
            last_seen_before: None,
            limit: 1,
            cursor: Some(cursor),
        })
        .await
        .expect("keyset principal page should query");
    assert_eq!(rest.principals.len(), 1);
    assert_eq!(rest.next_cursor, None);

    // Unknown keys are absent, not errors.
    let mut unknown = key.clone();
    unknown.subject = "never-seen".to_owned();
    assert_eq!(
        directory
            .get(&unknown)
            .await
            .expect("unknown principal get should query"),
        None
    );
}

#[tokio::test]
async fn sqlite_principal_directory_satisfies_the_contract() {
    let db = TempDb::new("principal-contract");
    let directory =
        PrincipalDirectory::open(db.path.clone()).expect("principal directory should open");
    principal_directory_contract(&directory).await;
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invalid_cursors_classify_as_invalid_request_data_without_leaking_the_value() {
    let token_db = TempDb::new("cursor-token");
    let tokens = SqliteTokenStore::open(&token_db.path).expect("token store should open");
    let error = tokens
        .list(&TokenListFilters {
            limit: 10,
            cursor: Some("not-a-valid-cursor".to_owned()),
        })
        .await
        .expect_err("a malformed cursor must be rejected");
    assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(error.invalid_parameter_name(), Some("cursor"));
    assert!(
        !error.to_string().contains("not-a-valid-cursor"),
        "classified errors must not echo query values: {}",
        error
    );

    let history_db = TempDb::new("cursor-history");
    let history = PolicyHistoryStore::open(&history_db.path).expect("history store should open");
    let error = PolicyHistory::list_versions(
        &history,
        &PolicyHistoryListFilters {
            limit: 10,
            cursor: Some("0".to_owned()),
            include_policy: false,
        },
    )
    .await
    .expect_err("a non-positive version cursor must be rejected");
    assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(error.invalid_parameter_name(), Some("cursor"));

    let principal_db = TempDb::new("cursor-principal");
    let directory =
        PrincipalDirectory::open(principal_db.path.clone()).expect("directory should open");
    let error = PrincipalDirectoryStore::list(
        &directory,
        &PrincipalDirectoryListFilters {
            issuer: None,
            auth_method: None,
            principal_type: None,
            last_seen_after: None,
            last_seen_before: None,
            limit: 10,
            cursor: Some("%zz".to_owned()),
        },
    )
    .await
    .expect_err("a malformed principal cursor must be rejected");
    assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(error.invalid_parameter_name(), Some("cursor"));
}

#[test]
fn rusqlite_constraint_violations_classify_as_conflict() {
    let db = TempDb::new("classify-conflict");
    let connection = rusqlite::Connection::open(&db.path).expect("connection should open");
    connection
        .execute_batch("CREATE TABLE contract_unique (value TEXT UNIQUE);")
        .expect("schema should create");
    connection
        .execute("INSERT INTO contract_unique (value) VALUES ('one')", [])
        .expect("first row should insert");

    let error = connection
        .execute("INSERT INTO contract_unique (value) VALUES ('one')", [])
        .expect_err("duplicate insert must fail");
    let classified = crate::storage::classify_rusqlite("contract_probe", &error);
    assert_eq!(
        classified.kind(),
        RepositoryErrorKind::Conflict,
        "uniqueness violations must classify as conflict: {error}"
    );
}

// ---------------------------------------------------------------------------
// Blocking-migration proof
// ---------------------------------------------------------------------------

/// A hostage SQLite write lock must not stall the request executors: an
/// independent async task keeps making progress while a repository write
/// waits on the lock, and the write completes once the lock is released.
#[tokio::test(flavor = "current_thread")]
async fn hostage_database_write_does_not_stall_the_executor() {
    let db = TempDb::new("executor-hostage");
    let store = Arc::new(SqliteAuditEventStore::open(&db.path).expect("audit store should open"));
    store
        .insert_events(&[contract_event(
            "evt-warm",
            "audit.contract",
            json!({ "warm": true }),
        )])
        .await
        .expect("warm-up insert should succeed");

    let lock_holder = rusqlite::Connection::open(&db.path).expect("lock connection should open");
    lock_holder
        .busy_timeout(Duration::from_secs(5))
        .expect("lock connection busy timeout should set");
    lock_holder
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("write lock should acquire");

    let insert = {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            store
                .insert_events(&[contract_event(
                    "evt-hostage",
                    "audit.contract",
                    json!({ "hostage": true }),
                )])
                .await
        })
    };

    let (probe_tx, probe_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = probe_tx.send(());
    });

    tokio::time::timeout(Duration::from_millis(400), probe_rx)
        .await
        .expect("an async probe must run while a repository write is hostage")
        .expect("probe channel should deliver");

    assert!(
        !insert.is_finished(),
        "the hostage insert must still be waiting on the database write lock"
    );

    drop(lock_holder);

    tokio::time::timeout(Duration::from_secs(5), insert)
        .await
        .expect("the hostage insert must complete after the lock is released")
        .expect("insert task must not panic")
        .expect("released insert must succeed");

    let page = store
        .query_events(&query_filters(None, 100))
        .await
        .expect("post-release query should succeed");
    assert!(
        event_ids(&page).contains(&"evt-hostage".to_owned()),
        "the hostage event must be durably stored after release"
    );
}

/// The authenticated request path stays responsive while service-token
/// verification is hostage inside the store, proving the validator awaits
/// its store off the executor instead of calling it synchronously.
#[tokio::test(flavor = "current_thread")]
async fn request_path_stays_responsive_while_token_verification_is_hostage() {
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let store = Arc::new(GatedTokenStore {
        gate: Mutex::new(Some(release_rx)),
    });
    let validator = Arc::new(ServiceTokenValidator::new(
        Arc::clone(&store) as Arc<dyn ServiceTokenStore>,
        Duration::from_secs(60),
    ));

    let authentication = {
        let validator = Arc::clone(&validator);
        tokio::spawn(async move {
            validator
                .validate_session(&SessionCredential::Bearer("ggw_hostage-token".to_owned()))
                .await
        })
    };

    let (probe_tx, probe_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = probe_tx.send(());
    });

    tokio::time::timeout(Duration::from_millis(400), probe_rx)
        .await
        .expect("async work must keep running while token verification is hostage")
        .expect("probe channel should deliver");

    release_tx
        .send(())
        .expect("gated verification should still be waiting for release");

    let principal = tokio::time::timeout(Duration::from_secs(5), authentication)
        .await
        .expect("released verification must complete")
        .expect("authentication task must not panic")
        .expect("gated verification resolves to a valid token");
    assert_eq!(principal.user_id, "service-token:tok-gated");
}

/// A store whose verification blocks until released. The gate blocks on the
/// blocking pool, honoring the repository contract; the contract tests in
/// this module prove the executor survives that hostage call.
struct GatedTokenStore {
    gate: Mutex<Option<mpsc::Receiver<()>>>,
}

#[async_trait::async_trait]
impl ServiceTokenStore for GatedTokenStore {
    async fn create_with_operation(
        &self,
        _request: CreateTokenRequest,
        _actor: &ChangeActor,
        _caller: Option<&crate::authority_events::caller_operation::CallerOperation>,
    ) -> Result<
        crate::authority_events::caller_operation::CallerOutcome<crate::auth::tokens::CreatedToken>,
        RepositoryError,
    > {
        unimplemented!("not needed by the executor proof")
    }

    async fn list(
        &self,
        _filters: &TokenListFilters,
    ) -> Result<crate::auth::tokens::TokenPage, RepositoryError> {
        unimplemented!("not needed by the executor proof")
    }

    async fn get_by_id(
        &self,
        _id: &str,
    ) -> Result<Option<crate::auth::tokens::TokenRecord>, RepositoryError> {
        unimplemented!("not needed by the executor proof")
    }

    async fn revoke_with_operation(
        &self,
        _id: &str,
        _actor: &ChangeActor,
        _operation_id: Option<uuid::Uuid>,
    ) -> Result<Option<crate::auth::tokens::TokenRecord>, RepositoryError> {
        unimplemented!("not needed by the executor proof")
    }

    async fn rotate_with_operation(
        &self,
        _id: &str,
        _actor: &ChangeActor,
        _caller: Option<&crate::authority_events::caller_operation::CallerOperation>,
    ) -> Result<
        Option<
            crate::authority_events::caller_operation::CallerOutcome<
                crate::auth::tokens::CreatedToken,
            >,
        >,
        RepositoryError,
    > {
        unimplemented!("not needed by the executor proof")
    }

    async fn verify(&self, _plaintext_token: &str) -> Result<TokenVerification, RepositoryError> {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(gate) = gate {
            super::run_blocking(move || {
                let _ = gate.recv();
                Ok(())
            })
            .await?;
        }
        Ok(TokenVerification::Valid(VerifiedToken {
            id: "tok-gated".to_owned(),
            token_prefix: "ggw_gated1234".to_owned(),
            scopes: vec!["admin:tokens:read".to_owned()],
            expires_at: None,
            last_used_at: None,
            remaining_lifetime: None,
        }))
    }

    async fn touch_last_used(
        &self,
        _id: &str,
    ) -> Result<Option<crate::auth::tokens::TokenRecord>, RepositoryError> {
        unimplemented!("not needed by the executor proof")
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn contract_event(event_id: &str, event_type: &str, payload: Value) -> AuditEvent {
    let mut event = AuditEvent::new(
        event_type,
        "request-contract",
        "203.0.113.10",
        Some(Actor {
            user_id: "user-contract".to_owned(),
            issuer: Some("https://issuer.example/".to_owned()),
            email: None,
            roles: Some(vec!["reader".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        }),
        payload,
    );
    event.event_id = event_id.to_owned();
    event
}

fn query_filters(before_id: Option<i64>, limit: usize) -> AuditQueryFilters {
    AuditQueryFilters {
        from: None,
        to: None,
        event_type: None,
        actor: None,
        actor_issuer: None,
        actor_auth_mode: None,
        method: None,
        path: None,
        status: None,
        matched_rule_id: None,
        reason: None,
        request_id: None,
        client_request_id: None,
        source_ip: None,
        limit,
        before_id,
    }
}

fn event_ids(page: &AuditQueryPage) -> Vec<String> {
    page.events
        .iter()
        .map(|event| event.event_id.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// PostgreSQL audit store (issue #241, PR 5): the same contract, plus the
// commit-safe stream proofs, against a real database. Gated on the test
// harness locator (CI sets it; a checkout without a database skips).
// ---------------------------------------------------------------------------

// The database helpers are `pub(crate)` so the PostgreSQL sink's tests
// (`audit::postgres_sink`) run against the same per-test databases under
// the same serialization instead of carrying a second copy of them.
#[cfg(all(test, feature = "postgres"))]
pub(crate) mod postgres_audit_tests {
    use super::*;
    use crate::storage::{
        migrations,
        postgres::PostgresFoundation,
        postgres_audit::{IngestIdentity, PostgresAuditEventStore},
    };

    use std::sync::LazyLock;
    use tokio::sync::Mutex;

    /// Serializes the real-database tests and gives each one its OWN
    /// DATABASE: the audit tests reset the schema, the migration tests
    /// reset the schema, and both share one server -- running them against
    /// one database makes every reset a cross-test race. A dedicated
    /// database per test (created from the locator's DSN, dropped on
    /// release) removes the interference entirely.
    pub(crate) static DATABASE: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::const_new(()));

    // The locator, the DSN files and the TLS policy every connection here
    // takes are the shared harness's, so a verified-TLS run reaches these
    // databases the way the gateway does (issue #425).
    pub(crate) use crate::storage::postgres::test_support::{locator, write_dsn_file, DsnFile};
    use crate::storage::postgres::test_support::{test_pool, unconnected_pool, use_test_tls};

    /// One test's disposable database: created on acquisition, dropped
    /// (forced) on release. The `dsn` rewrites only the locator DSN's
    /// database path segment.
    pub(crate) struct TestDatabase {
        pub(crate) dsn: String,
        name: String,
        admin_pool: deadpool_postgres::Pool,
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            // Blocking drop inside a tokio test: run on a dedicated
            // single-thread runtime so teardown cannot be skipped by an
            // already-shutting-down test runtime.
            let name = self.name.clone();
            let pool = self.admin_pool.clone();
            let _ = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(runtime) = runtime {
                    runtime.block_on(async move {
                        if let Ok(client) = pool.get().await {
                            let _ = client
                                .batch_execute(&format!(
                                    "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                                ))
                                .await;
                        }
                    });
                }
            })
            .join();
        }
    }

    pub(crate) async fn create_test_database(admin_dsn: &str) -> TestDatabase {
        let name = format!("ggw_audit_test_{}", uuid::Uuid::new_v4().simple());
        let admin = test_pool(admin_dsn).await;

        // Single-statement simple protocol: CREATE DATABASE cannot run in a
        // transaction block.
        admin
            .pool()
            .get()
            .await
            .expect("admin checkout")
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap_or_else(|error| panic!("test database should create: {error}"));
        drop(admin);

        // Rewrite ONLY the database path segment of the DSN: a plain string
        // replace would also rewrite the username, which for these test
        // DSNs is spelled like the database.
        let database_start = admin_dsn
            .rfind('/')
            .expect("locator DSN has a database path segment");
        let dsn = format!("{}/{}", &admin_dsn[..database_start], name);
        // The teardown pool must connect to the ADMIN database, not the
        // disposable one: DROP DATABASE cannot run on a session that has
        // the target open. (An adversarial review caught this exact leak:
        // every teardown failed with "cannot drop the currently open
        // database", stranding 800+ MB of test databases per run.) It
        // connects only when the teardown asks, on the teardown's runtime.
        TestDatabase {
            dsn,
            name,
            admin_pool: unconnected_pool(admin_dsn).expect("admin pool should build"),
        }
    }

    async fn migrated_store(database: &TestDatabase) -> PostgresAuditEventStore {
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-audit-contract".to_owned());
        let test_dsn_file = write_dsn_file(&database.dsn);
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the audit schema should migrate");
        PostgresAuditEventStore::new(
            foundation.pool().clone(),
            Some(IngestIdentity {
                instance_id: uuid::Uuid::new_v4(),
                boot_id: uuid::Uuid::new_v4(),
            }),
        )
    }

    #[tokio::test]
    async fn postgres_audit_event_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;
        super::audit_event_store_contract(&store).await;
        super::request_observation_contract(&store).await;
    }

    /// The readiness probe's one bounded authority check against a real
    /// PostgreSQL (issue #241, PR 14). The statement is the only piece of
    /// SQL `/readyz` runs, so what it reports on a migrated database, on
    /// a ledger that no longer matches the manifest, on a ledger that is
    /// not there at all, and on a session that cannot write is worth
    /// proving rather than assuming.
    #[tokio::test]
    async fn postgres_readiness_authority_reports_storage_and_schema_state() {
        use crate::ha::ClusterReadiness;
        use crate::ha_status::test_support::healthy_settings;
        use crate::ha_status::{
            AuthorityObservation, PostgresReadinessAuthority, ReadinessAuthority as _,
            ReadinessProbe, ReadinessProbeSettings, SCHEMA_INCOMPATIBLE, STORAGE_UNAVAILABLE,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;

        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-readiness-contract".to_owned());
        let test_dsn_file = write_dsn_file(&database.dsn);
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the schema should migrate");
        let pool = foundation.pool().clone();
        let (schema_minimum, schema_maximum) = migrations::schema_version_range();
        // The newest migration this binary's own migrator applies. A prepared
        // build also serves an approved extension above it (schema_maximum),
        // which only its successor applies.
        let newest_migration =
            i32::try_from(migrations::manifest_len()).expect("the manifest is short");
        let authority = PostgresReadinessAuthority::new(pool.clone());

        // A migrated database on a writable session: the ledger covers
        // exactly this binary's manifest.
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::Writable {
                schema_version: newest_migration
            }
        );
        let readiness = ClusterReadiness::new();
        readiness.record_fingerprint_agreement();
        let probe = ReadinessProbe::new(
            readiness,
            PostgresReadinessAuthority::new(pool.clone()),
            None,
            ReadinessProbeSettings {
                accepted_schema_versions: (schema_minimum, schema_maximum),
                ..healthy_settings()
            },
        );
        assert_eq!(probe.blocked_reason().await, None);

        // A ledger short of the manifest: the database was not migrated
        // for this binary, and the probe refuses readiness for it.
        let client = pool.get().await.expect("client checkout");
        // The ledger's `version` column is bigint; the manifest range is
        // the i32 a member row advertises.
        client
            .execute(
                "DELETE FROM greengateway.schema_migrations WHERE version = $1",
                &[&i64::from(newest_migration)],
            )
            .await
            .expect("the ledger row should delete");
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema {
                schema_version: newest_migration - 1
            }
        );
        assert_eq!(probe.blocked_reason().await, Some(SCHEMA_INCOMPATIBLE));

        // A session that cannot write is storage_unavailable, not a
        // schema problem: the setting is applied to the database, so the
        // fresh pool below picks it up on connect.
        client
            .batch_execute(&format!(
                "ALTER DATABASE {name} SET default_transaction_read_only = on",
                name = database.name
            ))
            .await
            .expect("the database should be made read-only");
        drop(client);
        let read_only_foundation = PostgresFoundation::establish(&config)
            .await
            .expect("a read-only database should still establish");
        let read_only_authority =
            PostgresReadinessAuthority::new(read_only_foundation.pool().clone());
        assert_eq!(
            read_only_authority.observe().await,
            AuthorityObservation::ReadOnly
        );
        let read_only_readiness = ClusterReadiness::new();
        read_only_readiness.record_fingerprint_agreement();
        let read_only_probe = ReadinessProbe::new(
            read_only_readiness,
            PostgresReadinessAuthority::new(read_only_foundation.pool().clone()),
            None,
            ReadinessProbeSettings {
                accepted_schema_versions: (schema_minimum, schema_maximum),
                ..healthy_settings()
            },
        );
        assert_eq!(
            read_only_probe.blocked_reason().await,
            Some(STORAGE_UNAVAILABLE)
        );

        // No ledger at all: reported as a ledger covering nothing, which
        // no accepted range contains, rather than as an outage.
        let client = pool.get().await.expect("client checkout");
        client
            .batch_execute(&format!(
                "ALTER DATABASE {name} RESET default_transaction_read_only",
                name = database.name
            ))
            .await
            .expect("the read-only setting should reset");
        client
            .batch_execute("DROP TABLE greengateway.schema_migrations")
            .await
            .expect("the ledger should drop");
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema { schema_version: 0 }
        );
        assert_eq!(probe.blocked_reason().await, Some(SCHEMA_INCOMPATIBLE));

        // No ledger *and* a session that cannot write: storage answers
        // before the schema does, so this is storage_unavailable. The
        // one statement carries both answers and failed before returning
        // either, so a standby whose role cannot see the ledger would
        // otherwise be reported as a database migrated by the wrong
        // gateway -- which is the reason chain's order inverted, and
        // sends an operator to the wrong runbook.
        client
            .batch_execute(&format!(
                "ALTER DATABASE {name} SET default_transaction_read_only = on",
                name = database.name
            ))
            .await
            .expect("the database should be made read-only again");
        drop(client);
        let unmigrated_read_only = PostgresFoundation::establish(&config)
            .await
            .expect("an unmigrated read-only database should still establish");
        let unmigrated_read_only_authority =
            PostgresReadinessAuthority::new(unmigrated_read_only.pool().clone());
        assert_eq!(
            unmigrated_read_only_authority.observe().await,
            AuthorityObservation::ReadOnly
        );
        let unmigrated_readiness = ClusterReadiness::new();
        unmigrated_readiness.record_fingerprint_agreement();
        let unmigrated_probe = ReadinessProbe::new(
            unmigrated_readiness,
            PostgresReadinessAuthority::new(unmigrated_read_only.pool().clone()),
            None,
            ReadinessProbeSettings {
                accepted_schema_versions: (schema_minimum, schema_maximum),
                ..healthy_settings()
            },
        );
        assert_eq!(
            unmigrated_probe.blocked_reason().await,
            Some(STORAGE_UNAVAILABLE)
        );

        // A pool with nothing free answers `storage_unavailable` like any
        // other checkout failure -- a replica that cannot check out a
        // connection cannot serve a protected request either -- but the
        // operation timing must carry the kind the failure actually had.
        // An operator watching
        // `greengateway_database_operation_seconds{operation="readiness_probe"}`
        // during an incident has to be able to tell a saturated pool
        // (`timeout`, alongside `database_pool_timeouts_total` climbing)
        // from a database that is gone (`unavailable`); stamping every
        // failure `unavailable` sends them to the wrong runbook.
        let mut saturated_config = config.clone();
        saturated_config.database.pool_max = 1;
        saturated_config.database.acquire_timeout_ms = 50;
        let saturated = PostgresFoundation::establish(&saturated_config)
            .await
            .expect("a one-connection pool should establish");
        let held = saturated
            .pool()
            .get()
            .await
            .expect("the pool's only connection");
        let saturated_authority = PostgresReadinessAuthority::new(saturated.pool().clone());
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        // The recorder is a thread-local, so the observation runs on a
        // thread of its own with its own runtime rather than across this
        // test's awaits.
        let observation = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime for the recording thread");
                    ::metrics::with_local_recorder(&recorder, || {
                        runtime.block_on(saturated_authority.observe())
                    })
                })
                .join()
                .expect("the recording thread")
        });
        drop(held);
        assert_eq!(observation, AuthorityObservation::Unavailable);
        assert_eq!(
            recorder
                .histogram_values(
                    crate::metrics::DATABASE_OPERATION_SECONDS,
                    &[
                        ("operation", "readiness_probe"),
                        (
                            "error_class",
                            crate::storage::RepositoryErrorKind::Timeout.metric_label()
                        ),
                    ],
                )
                .len(),
            1,
            "a saturated pool is timed as a timeout, not as an outage"
        );
    }

    // ------------------------------------------------------------------
    // Versioned policy control plane (issue #241, PR 7)
    // ------------------------------------------------------------------

    use crate::storage::policy_history::{
        PolicyCommitError, PolicyCommitPrecondition, PolicyCommitRequest, PolicyControlPlane,
    };
    use crate::storage::postgres_policy::PostgresPolicyStore;

    async fn migrated_policy_store(
        database: &TestDatabase,
    ) -> (Arc<PostgresPolicyStore>, deadpool_postgres::Pool) {
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-policy-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the policy schema should migrate");
        let pool = foundation.pool().clone();
        (Arc::new(PostgresPolicyStore::new(pool.clone())), pool)
    }

    /// A pool of exactly one connection on `database` whose checkouts give
    /// up after `acquire_timeout_ms`. Holding that one connection is a
    /// saturated pool on demand, which is the regime the acquisition
    /// series exists to show.
    async fn one_connection_foundation(
        database: &TestDatabase,
        acquire_timeout_ms: u64,
    ) -> PostgresFoundation {
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-acquire-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        config.database.pool_max = 1;
        config.database.acquire_timeout_ms = acquire_timeout_ms;
        PostgresFoundation::establish(&config)
            .await
            .expect("a one-connection pool should establish")
    }

    /// An authority read times its pool checkout and its statement in two
    /// separate series, against a real pool (issue #439).
    ///
    /// A served revision read lands one sample in each. A read that cannot
    /// get a connection lands its wait in the acquisition series as
    /// `timeout` -- counted as a pool timeout, like every checkout timeout
    /// -- and nothing in the statement series, because no statement ran:
    /// `greengateway_database_operation_seconds{error_class="timeout"}` on
    /// this operation is the database's time and nothing else. The refusal
    /// itself is what it always was: the read fails with `Timeout`, which
    /// the gate answers `503`.
    ///
    /// A read whose caller gives up first is the request-path case: the
    /// gates bound the revision read with `RECONCILE_DEADLINE`, well inside
    /// the pool's default wait, and drop the checkout when it passes. That
    /// wait still lands in the acquisition series, as `cancelled`, for as
    /// long as the caller waited -- and is not a pool timeout, because the
    /// pool never gave up.
    #[tokio::test]
    async fn an_authority_read_times_its_checkout_apart_from_its_statement() {
        use crate::security_cluster::RECONCILE_DEADLINE;
        use crate::storage::postgres::{CheckoutClass, CHECKOUT_ERROR_CLASS_CANCELLED};
        use crate::storage::{RepositoryErrorKind, SecurityRevisionSource};

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        // The recorder is a thread-local and a pool's connections are
        // driven by the runtime that opened them, so the whole exercise --
        // every pool included -- runs on one thread with a runtime of its
        // own.
        let (served, saturated, abandoned) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime for the recording thread");
                    ::metrics::with_local_recorder(&recorder, || {
                        runtime.block_on(async {
                            let (store, _pool) = migrated_policy_store(&database).await;
                            let served = store.revision_source().current().await;

                            let one_connection = one_connection_foundation(&database, 50).await;
                            let held = one_connection
                                .pool()
                                .get()
                                .await
                                .expect("the pool's only connection");
                            let saturated =
                                SecurityRevisionSource::new(one_connection.pool().clone())
                                    .current()
                                    .await;
                            drop(held);

                            // The pool would wait far longer than the gate does.
                            let patient = one_connection_foundation(&database, 5_000).await;
                            let held = patient
                                .pool()
                                .get()
                                .await
                                .expect("the pool's only connection");
                            let abandoned = tokio::time::timeout(
                                RECONCILE_DEADLINE,
                                SecurityRevisionSource::new(patient.pool().clone()).current(),
                            )
                            .await
                            .is_err();
                            drop(held);
                            (served, saturated, abandoned)
                        })
                    })
                })
                .join()
                .expect("the recording thread")
        });

        assert!(served.is_ok(), "a free pool serves the revision read");
        assert_eq!(
            saturated
                .expect_err("a saturated pool must refuse, not answer")
                .kind(),
            RepositoryErrorKind::Timeout
        );
        assert!(
            abandoned,
            "the caller's deadline, not the pool's, ended the second wait"
        );
        let checkouts = |error_class: &str| {
            recorder.histogram_values(
                crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
                &[
                    (
                        "operation_class",
                        CheckoutClass::RevisionCheck.metric_label(),
                    ),
                    ("error_class", error_class),
                ],
            )
        };
        let statements = |error_class: &str| {
            recorder.histogram_values(
                crate::metrics::DATABASE_OPERATION_SECONDS,
                &[
                    ("operation", "policy_revision_read"),
                    ("error_class", error_class),
                ],
            )
        };
        let timeout = RepositoryErrorKind::Timeout.metric_label();
        assert_eq!(checkouts("none").len(), 1, "the served read's checkout");
        assert_eq!(statements("none").len(), 1, "the served read's statement");
        let waited = checkouts(timeout);
        assert_eq!(waited.len(), 1, "the refused read's checkout");
        assert!(
            waited[0] >= 0.04,
            "the sample is the wait the checkout gave up after, not zero: {waited:?}"
        );
        assert!(
            statements(timeout).is_empty(),
            "a checkout that never produced a connection ran no statement to time"
        );
        let given_up = checkouts(CHECKOUT_ERROR_CLASS_CANCELLED);
        assert_eq!(given_up.len(), 1, "the abandoned read's checkout");
        assert!(
            given_up[0] >= RECONCILE_DEADLINE.as_secs_f64() * 0.8,
            "the sample is how long the caller waited, not zero: {given_up:?}"
        );
        assert_eq!(
            statements("none").len(),
            1,
            "the abandoned read ran no statement either"
        );
        assert_eq!(
            recorder.count(crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL, &[]),
            1,
            "the refused checkout is still counted as a pool timeout, and the abandoned one is not"
        );
    }

    /// The other per-request authority calls, once each over `pool`: the
    /// service-token verification, the JWT revocation lookup, the shared
    /// rate-limit decision and the global lease acquire.
    async fn request_path_calls(
        pool: &deadpool_postgres::Pool,
        limit: SharedLimit,
    ) -> (
        Result<TokenVerification, RepositoryError>,
        Result<bool, crate::auth::AuthError>,
        Result<SharedDecision, RepositoryError>,
        Result<LeaseAttempt, RepositoryError>,
    ) {
        let deployment = "deploy-acquire-contract";
        let tokens = PostgresServiceTokenStore::new(pool.clone());
        let revocations =
            PostgresJwtRevocationStore::new(pool.clone(), deployment, "https://issuer-a.example");
        let limits = PostgresRateLimitStore::new(pool.clone(), deployment, limits_keyring(), 1_000);
        let leases = PostgresExecutionLeaseStore::new(
            pool.clone(),
            deployment,
            uuid::Uuid::new_v4(),
            Duration::from_secs(5),
        );
        (
            tokens.verify("ggw_unknown").await,
            revocations.is_revoked("jti-unknown").await,
            limits
                .decide(SharedLane::Read, "ip:203.0.113.7", limit)
                .await,
            leases.try_acquire("global", 1, "req-1").await,
        )
    }

    /// Every other per-request authority call checks out under the class
    /// its call site names, and starts its statement clock only once it
    /// holds the connection (issue #439).
    ///
    /// The registry audit in `cluster_app_tests.rs` drives the emitter directly,
    /// so it proves the label space and nothing about who records into
    /// it. This is the other half, against a real pool. Served, each call
    /// lands one acquisition sample under its class and one statement
    /// sample under its operation. On a saturated pool each still refuses
    /// -- the denylist as a dependency failure, the rest as `Timeout` --
    /// with its wait under its class as `timeout` and nothing in the
    /// statement series, which is what timing the statement after the
    /// checkout means.
    #[tokio::test]
    async fn each_request_path_authority_call_checks_out_under_its_own_class() {
        use crate::storage::postgres::CheckoutClass;
        use crate::storage::RepositoryErrorKind;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        let limit = SharedLimit {
            requests_per_second: 1.0,
            burst: 3,
        };
        // One thread with a runtime of its own, for the reason the
        // revision-read test above gives.
        let (served, refused) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime for the recording thread");
                    ::metrics::with_local_recorder(&recorder, || {
                        runtime.block_on(async {
                            let pool = migrated_limits_pool(&database).await;
                            let served = request_path_calls(&pool, limit).await;

                            let one_connection = one_connection_foundation(&database, 50).await;
                            let held = one_connection
                                .pool()
                                .get()
                                .await
                                .expect("the pool's only connection");
                            let refused = request_path_calls(one_connection.pool(), limit).await;
                            drop(held);
                            (served, refused)
                        })
                    })
                })
                .join()
                .expect("the recording thread")
        });

        let (verified, revocation, decided, leased) = served;
        assert!(verified.is_ok(), "a free pool serves the verification");
        assert!(
            revocation.is_ok(),
            "a free pool serves the revocation lookup"
        );
        assert!(
            decided.is_ok(),
            "a free pool serves the rate-limit decision"
        );
        assert!(leased.is_ok(), "a free pool serves the lease acquire");
        let (verified, revocation, decided, leased) = refused;
        assert_eq!(
            verified.err().map(|error| error.kind()),
            Some(RepositoryErrorKind::Timeout),
            "a verification without a connection refuses"
        );
        assert!(
            matches!(revocation, Err(crate::auth::AuthError::Upstream(_))),
            "a revocation lookup without a connection is a dependency failure, never `not revoked`"
        );
        assert_eq!(
            decided.err().map(|error| error.kind()),
            Some(RepositoryErrorKind::Timeout),
            "a rate-limit decision without a connection refuses"
        );
        assert_eq!(
            leased.err().map(|error| error.kind()),
            Some(RepositoryErrorKind::Timeout),
            "a lease acquire without a connection refuses"
        );

        let checkouts = |class: CheckoutClass, error_class: &str| {
            recorder.histogram_values(
                crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
                &[
                    ("operation_class", class.metric_label()),
                    ("error_class", error_class),
                ],
            )
        };
        let statements = |operation: &str, error_class: &str| {
            recorder.histogram_values(
                crate::metrics::DATABASE_OPERATION_SECONDS,
                &[("operation", operation), ("error_class", error_class)],
            )
        };
        let timeout = RepositoryErrorKind::Timeout.metric_label();
        // The verification and the revocation lookup share a class.
        for (class, calls) in [
            (CheckoutClass::CredentialCheck, 2),
            (CheckoutClass::RateLimit, 1),
            (CheckoutClass::ExecutionLease, 1),
        ] {
            assert_eq!(
                checkouts(class, "none").len(),
                calls,
                "the served checkouts under {class:?}"
            );
            assert_eq!(
                checkouts(class, timeout).len(),
                calls,
                "the refused checkouts under {class:?}"
            );
        }
        for class in [
            CheckoutClass::RevisionCheck,
            CheckoutClass::SecurityStateRead,
            CheckoutClass::ControlPlaneWrite,
            CheckoutClass::Maintenance,
        ] {
            assert!(
                checkouts(class, "none").is_empty() && checkouts(class, timeout).is_empty(),
                "none of these calls checks out as {class:?}"
            );
        }
        for operation in [
            "service_token_verify",
            "jwt_revocation_lookup",
            "rate_limit_decide",
            "execution_lease_acquire",
        ] {
            assert_eq!(
                statements(operation, "none").len(),
                1,
                "the served {operation} statement"
            );
            assert!(
                statements(operation, timeout).is_empty(),
                "a refused {operation} ran no statement to time"
            );
        }
        assert_eq!(
            recorder.count(crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL, &[]),
            4,
            "each refused checkout is still counted as a pool timeout"
        );
    }

    // ------------------------------------------------------------------
    // Shared service-token store (issue #241, PR 9)
    // ------------------------------------------------------------------

    use crate::storage::postgres_service_tokens::PostgresServiceTokenStore;

    /// A migrated store on its own pool. Called twice by the race tests so
    /// the two writers are two replicas, not two tasks on one pool.
    async fn migrated_service_token_store(
        database: &TestDatabase,
    ) -> (Arc<PostgresServiceTokenStore>, deadpool_postgres::Pool) {
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-token-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the service-token schema should migrate");
        let pool = foundation.pool().clone();
        (Arc::new(PostgresServiceTokenStore::new(pool.clone())), pool)
    }

    async fn scalar_i64(pool: &deadpool_postgres::Pool, sql: &str) -> i64 {
        let client = pool.get().await.expect("client");
        client
            .query_one(sql, &[])
            .await
            .expect("scalar query")
            .get(0)
    }

    fn token_request(scopes: &[&str]) -> CreateTokenRequest {
        CreateTokenRequest {
            name: None,
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            created_by: "contract-actor".to_owned(),
            expires_at: None,
        }
    }

    // ------------------------------------------------------------------
    // Shared JWT revocation denylist (issue #241, PR 9)
    // ------------------------------------------------------------------

    use crate::auth::RevocationStore;
    use crate::storage::postgres_jwt_revocations::{
        JwtRevocationOutcome, PostgresJwtRevocationStore,
    };

    /// One revoke through one replica is refused by another replica on its
    /// next lookup; an equal jti under a different issuer is untouched; a
    /// revocation past its expiry is a no-op on read and is removed by
    /// cleanup; a repeat revoke is idempotent and spends no revision.
    #[tokio::test]
    async fn jwt_revocations_are_shared_issuer_scoped_and_expire_on_database_time() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool_a) = migrated_service_token_store(&database).await;
        let (_tokens_b, pool_b) = migrated_service_token_store(&database).await;
        const SHARED: &str =
            "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton";
        let deployment = "deploy-jwt-contract";
        let replica_a =
            PostgresJwtRevocationStore::new(pool_a.clone(), deployment, "https://issuer-a.example");
        let replica_b =
            PostgresJwtRevocationStore::new(pool_b.clone(), deployment, "https://issuer-a.example");
        let other_issuer =
            PostgresJwtRevocationStore::new(pool_b.clone(), deployment, "https://issuer-b.example");

        assert!(!replica_b.is_revoked("jti-1").await.expect("lookup"));
        let before = scalar_i64(&pool_a, SHARED).await;
        let first = replica_a
            .revoke("jti-1", None, &ChangeActor::system("operator"))
            .await
            .expect("revoke");
        let JwtRevocationOutcome::Revoked { security_revision } = first else {
            panic!("the first revoke inserts");
        };
        assert_eq!(
            security_revision,
            before + 1,
            "a revoke advances the shared revision once"
        );
        assert!(
            replica_b.is_revoked("jti-1").await.expect("lookup"),
            "the other replica refuses the jti on its next lookup"
        );
        assert!(
            !other_issuer.is_revoked("jti-1").await.expect("lookup"),
            "an equal jti under another issuer is a different JWT"
        );
        assert_eq!(
            replica_b
                .revoke("jti-1", None, &ChangeActor::system("operator"))
                .await
                .expect("revoke again"),
            JwtRevocationOutcome::AlreadyRevoked
        );
        assert_eq!(
            scalar_i64(&pool_a, SHARED).await,
            before + 1,
            "a repeat revoke spends no revision"
        );
        let digest = replica_a.jti_digest("jti-1");
        let outbox = scalar_i64(
            &pool_a,
            &format!(
                "SELECT COUNT(*) FROM greengateway.security_outbox \
                 WHERE resource_type = 'jwt_revocation' AND resource_id = '{digest}'"
            ),
        )
        .await;
        assert_eq!(outbox, 1, "exactly one outbox row, naming the digest");
        let raw_jti_rows = scalar_i64(
            &pool_a,
            "SELECT COUNT(*) FROM greengateway.security_outbox WHERE resource_id = 'jti-1'",
        )
        .await;
        assert_eq!(raw_jti_rows, 0, "the raw jti is nowhere in the database");

        // Expiry by the database clock: a short retention so the test can
        // watch the row lapse (an expiry already in the past is refused as
        // the caller's error, which the reactivation test covers).
        let short_lived =
            PostgresJwtRevocationStore::new(pool_a.clone(), deployment, "https://issuer-a.example")
                .with_retention_leeway_for_test(0.5);
        let in_one_second = (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(1))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        short_lived
            .revoke(
                "jti-expired",
                Some(&in_one_second),
                &ChangeActor::system("operator"),
            )
            .await
            .expect("revoke with a short expiry");
        tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
        assert!(
            !short_lived.is_revoked("jti-expired").await.expect("lookup"),
            "a revocation past its expiry and retention is a no-op on read"
        );
        assert_eq!(short_lived.cleanup_expired(100).await.expect("cleanup"), 1);
        assert_eq!(
            short_lived
                .cleanup_expired(100)
                .await
                .expect("cleanup again"),
            0
        );
        assert!(
            replica_b.is_revoked("jti-1").await.expect("lookup"),
            "unexpired rows survive cleanup"
        );
    }

    /// A denylist that cannot be consulted is a dependency failure (503),
    /// never "not revoked" and never an invalid credential.
    #[tokio::test]
    async fn an_unreachable_revocation_authority_is_a_dependency_failure() {
        let mut pg_config = tokio_postgres::Config::new();
        pg_config
            .host("127.0.0.1")
            .port(1)
            .user("nobody")
            .dbname("nowhere")
            .connect_timeout(std::time::Duration::from_millis(200));
        let mut pool_config = deadpool_postgres::PoolConfig::new(1);
        pool_config.timeouts.wait = Some(std::time::Duration::from_millis(500));
        pool_config.timeouts.create = Some(std::time::Duration::from_millis(500));
        let unreachable = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
            pg_config,
            tokio_postgres::NoTls,
        ))
        .config(pool_config)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .build()
        .expect("pool builds without connecting");
        let store =
            PostgresJwtRevocationStore::new(unreachable, "deploy", "https://issuer.example");
        let error = store
            .is_revoked("jti")
            .await
            .expect_err("no authority, no answer");
        assert!(
            matches!(error, crate::auth::AuthError::Upstream(_)),
            "dependency failure must be Upstream (503), got {error:?}"
        );
    }

    // ------------------------------------------------------------------
    // Shared rate limits and execution leases (issue #241, PR 10)
    // ------------------------------------------------------------------

    use crate::storage::{
        PostgresExecutionLeaseStore, PostgresRateLimitStore, SharedDecision, SharedLane,
        SharedLimit,
    };
    use crate::tools::lease::{ExecutionLeaseStore, LeaseAttempt};
    use std::time::Duration;

    fn limits_keyring() -> LocalSecretKeyring {
        LocalSecretKeyring::from_material_for_test(
            "rl-key-1",
            vec![("rl-key-1".to_owned(), [9u8; 32])],
        )
    }

    async fn migrated_limits_pool(database: &TestDatabase) -> deadpool_postgres::Pool {
        migrated_limits_pool_sized(database, crate::config::DEFAULT_DATABASE_POOL_MAX).await
    }

    async fn migrated_limits_pool_sized(
        database: &TestDatabase,
        pool_max: usize,
    ) -> deadpool_postgres::Pool {
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.database.pool_max = pool_max;
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-limits-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the limits schema should migrate");
        foundation.pool().clone()
    }

    async fn decide(
        store: &PostgresRateLimitStore,
        lane: SharedLane,
        key: &str,
        limit: SharedLimit,
    ) -> SharedDecision {
        store
            .decide(lane, key, limit)
            .await
            .expect("the shared limiter decides")
    }

    /// The cluster contract: one configured burst permits that many
    /// requests across every replica together, refills on the database
    /// clock, and keeps lanes and callers apart.
    #[tokio::test]
    async fn one_burst_permits_that_many_requests_across_replicas() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let replica_a =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let replica_b =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let limit = SharedLimit {
            requests_per_second: 1.0,
            burst: 3,
        };
        let caller = "ip:203.0.113.7";
        let mut allowed = 0;
        for (index, replica) in [&replica_a, &replica_b, &replica_a, &replica_b]
            .into_iter()
            .enumerate()
        {
            match decide(replica, SharedLane::Read, caller, limit).await {
                SharedDecision::Allowed => allowed += 1,
                SharedDecision::Denied => assert_eq!(index, 3, "only the fourth request is denied"),
            }
        }
        assert_eq!(
            allowed, 3,
            "a burst of three permits three across both replicas"
        );
        assert_eq!(
            decide(&replica_a, SharedLane::Read, caller, limit).await,
            SharedDecision::Denied
        );
        // Another caller, and the other lane, are separate buckets.
        assert_eq!(
            decide(&replica_b, SharedLane::Read, "ip:203.0.113.8", limit).await,
            SharedDecision::Allowed
        );
        assert_eq!(
            decide(&replica_b, SharedLane::Write, caller, limit).await,
            SharedDecision::Allowed
        );
        // Refill on database time: at one request per second, one permit
        // has returned after a second, and only one.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(
            decide(&replica_b, SharedLane::Read, caller, limit).await,
            SharedDecision::Allowed
        );
        assert_eq!(
            decide(&replica_a, SharedLane::Read, caller, limit).await,
            SharedDecision::Denied
        );
        // A zero burst denies the very first request, as the local store does.
        let zero = SharedLimit {
            requests_per_second: 1.0,
            burst: 0,
        };
        assert_eq!(
            decide(&replica_a, SharedLane::Read, "ip:203.0.113.9", zero).await,
            SharedDecision::Denied
        );
        assert_eq!(replica_a.live_buckets().await.expect("count"), 4);
    }

    /// A decision commits without waiting for the server to flush its log,
    /// so a bucket is not held to one flush per request, and the setting
    /// ends with the decision: the connection's next borrower may be the
    /// audit sink, whose commits must reach the disk. A deferred trigger
    /// runs as part of the commit, so it sees what the commit runs under.
    #[tokio::test]
    async fn a_decision_does_not_wait_for_the_log_and_leaves_the_session_as_it_was() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool_sized(&database, 1).await;
        let store =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let limit = SharedLimit {
            requests_per_second: 1.0,
            burst: 3,
        };
        pool.get()
            .await
            .expect("checkout")
            .batch_execute(
                "CREATE TABLE public.seen_at_commit (setting text NOT NULL);
                 CREATE FUNCTION public.note_commit() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN
                     INSERT INTO public.seen_at_commit
                     VALUES (current_setting('synchronous_commit'));
                     RETURN NULL;
                 END $$;
                 CREATE CONSTRAINT TRIGGER note_commit
                     AFTER INSERT OR UPDATE ON greengateway.rate_limit_buckets
                     DEFERRABLE INITIALLY DEFERRED
                     FOR EACH ROW EXECUTE FUNCTION public.note_commit()",
            )
            .await
            .expect("the observing trigger installs");

        // The first decision inserts the bucket, the second updates it.
        for _ in 0..2 {
            assert_eq!(
                decide(&store, SharedLane::Read, "ip:203.0.113.7", limit).await,
                SharedDecision::Allowed
            );
        }

        let client = pool.get().await.expect("the same connection again");
        let seen: Vec<String> = client
            .query("SELECT setting FROM public.seen_at_commit", &[])
            .await
            .expect("the observations read")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(seen, ["off", "off"]);
        let after: String = client
            .query_one("SHOW synchronous_commit", &[])
            .await
            .expect("the session setting reads")
            .get(0);
        assert_eq!(after, "on");
    }

    /// The row lock, not the statement start, orders the decisions. A
    /// decision whose statement started first can still reach the bucket
    /// row second -- planning or scheduling jitter, an `ON CONFLICT` waiter
    /// retrying behind a newer version -- and must not be charged for the
    /// time between its own start and the decision that overtook it: a
    /// burst of two still permits two concurrent requests, and only two.
    #[tokio::test]
    async fn a_decision_overtaken_on_the_bucket_row_is_not_denied_below_the_burst() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let replica_a =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let replica_b =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        // A slow refill, so the burst is the only credit in play while the
        // test runs.
        let limit = SharedLimit {
            requests_per_second: 0.1,
            burst: 2,
        };
        let caller = "ip:203.0.113.7";

        // Park the first decision after its statement has started, so its
        // `now()` is fixed, and before it reaches the bucket row: a BEFORE
        // INSERT trigger fires ahead of the conflict check, and the first
        // statement to claim its advisory lock then waits on one this
        // session holds. Every other statement finds the claim taken and
        // goes straight through.
        let gate = pool.get().await.expect("client");
        gate.batch_execute(
            "CREATE FUNCTION greengateway.test_park_first_decision() RETURNS trigger
             LANGUAGE plpgsql AS $$
             BEGIN
                 IF pg_try_advisory_xact_lock(241001) THEN
                     PERFORM pg_advisory_xact_lock_shared(241002);
                 END IF;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER test_park_first_decision
                 BEFORE INSERT ON greengateway.rate_limit_buckets
                 FOR EACH ROW EXECUTE FUNCTION greengateway.test_park_first_decision();
             SELECT pg_advisory_lock(241002);",
        )
        .await
        .expect("install the parking trigger");
        let parked = tokio::spawn({
            let replica_a = replica_a.clone();
            async move { replica_a.decide(SharedLane::Read, caller, limit).await }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let waiting: i64 = gate
                .query_one(
                    "SELECT count(*) FROM pg_locks
                     WHERE locktype = 'advisory' AND objid = 241002 AND NOT granted
                       AND database = (SELECT oid FROM pg_database
                                       WHERE datname = current_database())",
                    &[],
                )
                .await
                .expect("lock probe")
                .get(0);
            if waiting == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first decision never parked"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The later statement takes the row first, then the parked one.
        assert_eq!(
            decide(&replica_b, SharedLane::Read, caller, limit).await,
            SharedDecision::Allowed,
            "the overtaking decision is the burst's first"
        );
        gate.batch_execute("SELECT pg_advisory_unlock(241002)")
            .await
            .expect("release the parked decision");
        let overtaken = parked
            .await
            .expect("the parked decision completes")
            .expect("the shared limiter decides");
        assert_eq!(
            overtaken,
            SharedDecision::Allowed,
            "a burst of two permits two, whatever order the row lock took them in"
        );
        assert_eq!(
            decide(&replica_a, SharedLane::Read, caller, limit).await,
            SharedDecision::Denied,
            "and only two: the third is denied"
        );
        assert_eq!(replica_a.live_buckets().await.expect("count"), 1);
    }

    /// A burst for one bucket parks one pooled connection per replica on the
    /// bucket's row, not the pool.
    ///
    /// The row lock serializes a bucket's decisions, so a decision queued
    /// behind another can do nothing on its connection until that one
    /// commits. Here a session outside the serving pool holds the row and
    /// two replicas' stores, sharing a pool of four, each send a burst for
    /// the same caller. One decision per replica may wait on the row, and
    /// the rest of the pool must stay free for the work that shares it: the
    /// revision gate's read, which has 250 ms for its checkout and statement
    /// together, is the first to be refused when it is not (issue #420's
    /// `ha_smoke` declines). Without the per-bucket line all four
    /// connections park on the row and the checkout below waits out the
    /// pool's acquire timeout.
    #[tokio::test]
    async fn a_burst_for_one_bucket_parks_one_connection_per_replica_on_its_row() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool_sized(&database, 4).await;
        // The row holder and the lock probe, outside the serving pool.
        let outside = migrated_limits_pool_sized(&database, 2).await;
        let replica_a =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let replica_b =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        // Lifted, as the smoke suite lifts it: every decision is an allow,
        // and every one still takes the row.
        let limit = SharedLimit {
            requests_per_second: 1.0e6,
            burst: 1_000_000,
        };
        let caller = "ip:203.0.113.7";
        assert_eq!(
            decide(&replica_a, SharedLane::Read, caller, limit).await,
            SharedDecision::Allowed,
            "the first decision creates the bucket row"
        );

        let holder = outside.get().await.expect("holder");
        holder
            .batch_execute(
                "BEGIN; SELECT 1 FROM greengateway.rate_limit_buckets \
                 WHERE deployment_id = 'deploy-limits' FOR UPDATE",
            )
            .await
            .expect("hold the bucket row");
        let burst: Vec<_> = [&replica_a, &replica_b]
            .into_iter()
            .flat_map(|replica| (0..4).map(move |_| replica.clone()))
            .map(|replica| {
                tokio::spawn(async move { replica.decide(SharedLane::Read, caller, limit).await })
            })
            .collect();

        let probe = outside.get().await.expect("probe");
        let waiting_on_locks = || async {
            probe
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock'",
                    &[],
                )
                .await
                .expect("lock probe")
                .get::<_, i64>(0)
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while waiting_on_locks().await < 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "each replica's first decision should reach the held row"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Long enough for the rest of the burst to have reached the row too
        // if anything were sending it there.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            waiting_on_locks().await,
            2,
            "one decision per replica waits on the bucket's row; the others wait in their \
             replica's line, holding no connection"
        );
        let free = tokio::time::timeout(Duration::from_secs(2), pool.get())
            .await
            .expect("the serving pool still has a connection for other work")
            .expect("checkout");
        free.query_one("SELECT 1", &[])
            .await
            .expect("and it is usable");
        drop(free);

        holder
            .batch_execute("ROLLBACK")
            .await
            .expect("release the bucket row");
        for decision in burst {
            assert_eq!(
                decision
                    .await
                    .expect("the decision task completes")
                    .expect("the shared limiter decides"),
                SharedDecision::Allowed
            );
        }
        assert_eq!(
            replica_a.buckets_in_flight(),
            0,
            "no line outlives its burst"
        );
        assert_eq!(
            replica_b.buckets_in_flight(),
            0,
            "no line outlives its burst"
        );
        assert_eq!(replica_a.live_buckets().await.expect("count"), 1);
    }

    /// The policy lane keys buckets by rule as well as principal, and what
    /// the table holds is a keyed digest: never the caller key, and never
    /// the plain hash of it that a table reader could precompute.
    #[tokio::test]
    async fn policy_buckets_are_per_rule_and_digests_hide_the_caller() {
        use sha2::{Digest, Sha256};
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store =
            PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1_000);
        let one = SharedLimit {
            requests_per_second: 1.0,
            burst: 1,
        };
        let principal = "principal:0::jwt:alice";
        let under_rule_a = format!("rule:aaaa:{principal}");
        let under_rule_b = format!("rule:bbbb:{principal}");
        assert_eq!(
            decide(&store, SharedLane::Policy, &under_rule_a, one).await,
            SharedDecision::Allowed
        );
        assert_eq!(
            decide(&store, SharedLane::Policy, &under_rule_b, one).await,
            SharedDecision::Allowed,
            "a second rule is a second bucket"
        );
        assert_eq!(
            decide(&store, SharedLane::Policy, &under_rule_a, one).await,
            SharedDecision::Denied
        );

        let client = pool.get().await.expect("client");
        let rows = client
            .query(
                "SELECT lane, encode(key_digest, 'hex') AS digest FROM greengateway.rate_limit_buckets WHERE deployment_id = $1",
                &[&"deploy-limits"],
            )
            .await
            .expect("query");
        assert_eq!(rows.len(), 2);
        for row in rows {
            let lane: String = row.get("lane");
            let digest: String = row.get("digest");
            assert_eq!(lane, "policy");
            assert_eq!(digest.len(), 64);
            for raw in [&under_rule_a, &under_rule_b] {
                assert!(
                    !digest.contains(&hex::encode(raw.as_bytes())),
                    "the caller key is not stored"
                );
                let plain = hex::encode(Sha256::digest(raw.as_bytes()));
                assert_ne!(
                    digest, plain,
                    "the digest is keyed, not a plain hash of the caller key"
                );
            }
        }
        // A different deployment over the same key is a different digest.
        let other =
            PostgresRateLimitStore::new(pool.clone(), "deploy-other", limits_keyring(), 1_000);
        assert_eq!(
            decide(&other, SharedLane::Policy, &under_rule_a, one).await,
            SharedDecision::Allowed
        );
        let distinct: i64 = client
            .query_one(
                "SELECT count(DISTINCT key_digest) FROM greengateway.rate_limit_buckets",
                &[],
            )
            .await
            .expect("count")
            .get(0);
        assert_eq!(distinct, 3);
    }

    /// The hard cardinality bound: a spray of fresh identities evicts the
    /// oldest buckets rather than growing the table, the counter stays
    /// exact, and the idle sweep reclaims what nobody touches.
    #[tokio::test]
    async fn the_cardinality_bound_evicts_the_oldest_and_the_count_stays_exact() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 5);
        let one = SharedLimit {
            requests_per_second: 0.0,
            burst: 1,
        };
        for index in 0..8 {
            assert_eq!(
                decide(
                    &store,
                    SharedLane::Read,
                    &format!("ip:198.51.100.{index}"),
                    one
                )
                .await,
                SharedDecision::Allowed
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let client = pool.get().await.expect("client");
        let rows: i64 = client
            .query_one(
                "SELECT count(*) FROM greengateway.rate_limit_buckets WHERE deployment_id = $1",
                &[&"deploy-limits"],
            )
            .await
            .expect("count")
            .get(0);
        assert_eq!(rows, 5, "the table never exceeds the bound");
        assert_eq!(
            store.live_buckets().await.expect("counter"),
            5,
            "the counter is exact"
        );
        // The oldest were evicted: the first caller starts a fresh bucket
        // (and is allowed again), while the newest still has its spent one.
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.0", one).await,
            SharedDecision::Allowed
        );
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.7", one).await,
            SharedDecision::Denied
        );
        assert_eq!(store.live_buckets().await.expect("counter"), 5);
        // The idle sweep, on database time, with a bound per call.
        assert_eq!(store.cleanup_idle(0.0, 2).await.expect("sweep"), 2);
        assert_eq!(store.live_buckets().await.expect("counter"), 3);
        assert_eq!(store.cleanup_idle(0.0, 100).await.expect("sweep"), 3);
        assert_eq!(store.live_buckets().await.expect("counter"), 0);
        assert_eq!(store.cleanup_idle(3_600.0, 100).await.expect("sweep"), 0);
    }

    /// A new key past the bound is evicted for on its decision's own
    /// connection, never a second one. A decision that held its connection
    /// while it waited for another would, a pool's worth at a time, wait on
    /// the others until the acquire timeout, and every other authority call
    /// on the pool -- the revision gate, credential checks, leases -- would
    /// wait behind them. On a one-connection pool any single such decision
    /// is that pool's worth, so several new keys at the bound at once must
    /// each be decided in turn rather than refused for want of a connection.
    #[tokio::test]
    async fn new_keys_at_the_bound_never_wait_on_a_second_connection() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let _migrated = migrated_limits_pool(&database).await;
        let one_connection = one_connection_foundation(&database, 2_000).await;
        let store = Arc::new(PostgresRateLimitStore::new(
            one_connection.pool().clone(),
            "deploy-limits",
            limits_keyring(),
            1,
        ));
        let one = SharedLimit {
            requests_per_second: 0.0,
            burst: 1,
        };
        // The bound is one bucket, and this fills it.
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.0", one).await,
            SharedDecision::Allowed
        );
        let decisions: Vec<_> = (1..=8)
            .map(|index| {
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    store
                        .decide(SharedLane::Read, &format!("ip:198.51.100.{index}"), one)
                        .await
                })
            })
            .collect();
        for decision in decisions {
            assert_eq!(
                decision
                    .await
                    .expect("the decision task")
                    .map_err(|error| error.kind()),
                Ok(SharedDecision::Allowed),
                "a new key at the bound is decided, not refused for want of a second connection"
            );
        }
        assert_eq!(
            store.live_buckets().await.expect("counter"),
            1,
            "every one of them still evicted down to the bound"
        );
    }

    /// The decision is committed before its eviction runs, so an eviction
    /// that fails cannot take the decision back: the request gets the
    /// decision it was given -- an allowance or a denial -- rather than a
    /// `503` for housekeeping, and the next key past the bound evicts the
    /// excess the failed one left.
    #[tokio::test]
    async fn a_failed_eviction_does_not_refuse_the_committed_decision() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = PostgresRateLimitStore::new(pool.clone(), "deploy-limits", limits_keyring(), 1);
        let one = SharedLimit {
            requests_per_second: 0.0,
            burst: 1,
        };
        let zero = SharedLimit {
            requests_per_second: 0.0,
            burst: 0,
        };
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.0", one).await,
            SharedDecision::Allowed
        );
        let client = pool.get().await.expect("client");
        client
            .batch_execute(
                "CREATE FUNCTION greengateway.refuse_bucket_delete() RETURNS trigger
                     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'eviction refused'; END $$;
                 CREATE TRIGGER refuse_bucket_delete
                     BEFORE DELETE ON greengateway.rate_limit_buckets
                     FOR EACH ROW EXECUTE FUNCTION greengateway.refuse_bucket_delete();",
            )
            .await
            .expect("make every eviction fail");
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.1", one).await,
            SharedDecision::Allowed,
            "the committed allowance stands"
        );
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.2", zero).await,
            SharedDecision::Denied,
            "the committed denial stands"
        );
        assert_eq!(
            store.live_buckets().await.expect("counter"),
            3,
            "neither eviction removed anything, and the count says so"
        );
        client
            .batch_execute("DROP TRIGGER refuse_bucket_delete ON greengateway.rate_limit_buckets")
            .await
            .expect("let evictions run again");
        assert_eq!(
            decide(&store, SharedLane::Read, "ip:198.51.100.3", one).await,
            SharedDecision::Allowed
        );
        assert_eq!(
            store.live_buckets().await.expect("counter"),
            1,
            "the next key past the bound evicts the excess the failed ones left"
        );
    }

    /// Fail closed: a shared limiter that cannot be consulted answers 503
    /// with zero upstream attempts; it is never a silent allow and never a
    /// 429. Then, with the authority back, two replicas' middleware share
    /// one burst: the configured two requests are allowed across both, and
    /// the third is denied by the shared store while each replica's own
    /// bucket would still have allowed it.
    #[tokio::test]
    async fn an_unavailable_shared_limiter_is_a_503_with_no_upstream_attempt() {
        use axum::{
            body::Body, http::Request, middleware::from_fn_with_state, routing::get, Router,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = Arc::new(PostgresRateLimitStore::new(
            pool.clone(),
            "deploy-limits",
            limits_keyring(),
            1_000,
        ));
        let mut config = crate::config::Config::test_defaults();
        config.rate_limit_read_rps = 1.0;
        config.rate_limit_read_burst = 2;
        let upstream_attempts = Arc::new(AtomicUsize::new(0));
        let replica = |store: &Arc<PostgresRateLimitStore>| {
            let state = crate::middleware::rate_limit::RateLimitState::from_config(&config)
                .with_shared_store(Arc::clone(store));
            let counter = Arc::clone(&upstream_attempts);
            Router::new()
                .route(
                    "/echo",
                    get(move || {
                        let counter = Arc::clone(&counter);
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            "ok"
                        }
                    }),
                )
                .layer(from_fn_with_state(
                    Arc::new(state),
                    crate::middleware::rate_limit::rate_limit_request,
                ))
        };
        let replica_a = replica(&store);
        let replica_b = replica(&store);
        let request = || {
            Request::builder()
                .uri("/echo")
                .body(Body::empty())
                .expect("request")
        };

        // The authority's table is gone: the decision fails and the request
        // is refused with no upstream attempt (the local bucket still spent
        // a token on it: local first, then the authority).
        let client = pool.get().await.expect("client");
        client
            .batch_execute(
                "ALTER TABLE greengateway.rate_limit_buckets RENAME TO rate_limit_buckets_gone",
            )
            .await
            .expect("hide the table");
        let response = replica_a
            .clone()
            .oneshot(request())
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            upstream_attempts.load(Ordering::SeqCst),
            0,
            "no upstream attempt behind a 503"
        );
        client
            .batch_execute(
                "ALTER TABLE greengateway.rate_limit_buckets_gone RENAME TO rate_limit_buckets",
            )
            .await
            .expect("restore the table");

        // The authority is back. Replica A has one local token left and the
        // shared burst is untouched (the failed decision spent nothing):
        // A allows one; B, with a fresh local bucket, allows the second;
        // B's third is denied by the shared store, not by B's own bucket.
        let response = replica_a
            .clone()
            .oneshot(request())
            .await
            .expect("response");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let response = replica_b
            .clone()
            .oneshot(request())
            .await
            .expect("response");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let response = replica_b
            .clone()
            .oneshot(request())
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "one configured burst is shared across both replicas"
        );
        assert_eq!(upstream_attempts.load(Ordering::SeqCst), 2);
    }

    /// Two acquirers that both saw the same slot free race on the row: the
    /// conflict predicate lets only an expired lease be taken over, so the
    /// loser sees no row and the winner's fence is never overwritten.
    #[tokio::test]
    async fn concurrent_acquirers_never_share_a_slot() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = Arc::new(PostgresExecutionLeaseStore::new(
            pool.clone(),
            "deploy-limits",
            uuid::Uuid::new_v4(),
            Duration::from_secs(5),
        ));
        let mut attempts = Vec::new();
        for index in 0..12 {
            let store = Arc::clone(&store);
            attempts.push(tokio::spawn(async move {
                store
                    .try_acquire("global", 1, &format!("req-{index}"))
                    .await
                    .expect("acquire")
            }));
        }
        let mut winners = Vec::new();
        for attempt in attempts {
            if let LeaseAttempt::Acquired(lease) = attempt.await.expect("task") {
                winners.push(lease);
            }
        }
        assert_eq!(
            winners.len(),
            1,
            "exactly one acquirer holds the single slot"
        );
        assert!(
            store.is_current(&winners[0]).await.expect("check"),
            "the winner's fence was not overwritten by a losing acquirer"
        );
        let client = pool.get().await.expect("client");
        let fence: i64 = client
            .query_one(
                "SELECT fence FROM greengateway.execution_leases WHERE deployment_id = $1 AND scope = 'global' AND slot = 0",
                &[&"deploy-limits"],
            )
            .await
            .expect("row")
            .get(0);
        assert_eq!(fence, winners[0].fence);
    }

    /// The lease contract on PostgreSQL: slots are bounded across holders,
    /// fences strictly increase, a lapsed holder can neither renew nor
    /// release a successor's slot, and a crashed holder's slot returns only
    /// by database-time expiry.
    #[tokio::test]
    async fn leases_bound_slots_across_holders_and_fence_lapsed_holders() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ttl = Duration::from_millis(600);
        let holder_a = PostgresExecutionLeaseStore::new(
            pool.clone(),
            "deploy-limits",
            uuid::Uuid::new_v4(),
            ttl,
        );
        let holder_b = PostgresExecutionLeaseStore::new(
            pool.clone(),
            "deploy-limits",
            uuid::Uuid::new_v4(),
            ttl,
        );
        let acquired = |attempt: LeaseAttempt| match attempt {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("expected a free slot"),
        };
        let first = acquired(
            holder_a
                .try_acquire("global", 2, "req-1")
                .await
                .expect("acquire"),
        );
        let second = acquired(
            holder_b
                .try_acquire("global", 2, "x".repeat(300).as_str())
                .await
                .expect("acquire"),
        );
        assert_ne!(first.slot, second.slot);
        assert!(second.fence > first.fence, "fences strictly increase");
        assert!(matches!(
            holder_a
                .try_acquire("global", 2, "req-3")
                .await
                .expect("acquire"),
            LeaseAttempt::Full
        ));
        assert!(matches!(
            holder_b
                .try_acquire("global", 2, "req-3")
                .await
                .expect("acquire"),
            LeaseAttempt::Full
        ));
        // Another scope is another set of slots.
        let tool_slot = acquired(
            holder_a
                .try_acquire("tool:alpha", 1, "req-4")
                .await
                .expect("acquire"),
        );
        assert!(tool_slot.fence > second.fence);

        assert!(holder_a.renew(&first).await.expect("renew"));
        assert!(holder_a.is_current(&first).await.expect("check"));
        assert!(
            !holder_b.is_current(&first).await.expect("check"),
            "a lease is current only for its holder"
        );
        holder_b.release(&second).await.expect("release");
        assert!(!holder_b.is_current(&second).await.expect("check"));
        let third = acquired(
            holder_b
                .try_acquire("global", 2, "req-5")
                .await
                .expect("acquire"),
        );
        assert_eq!(third.slot, second.slot, "a released slot is free at once");
        assert!(third.fence > tool_slot.fence);

        // Nobody renews: after the TTL on the database clock, both slots are
        // reclaimable, and the lapsed holders are fenced out.
        tokio::time::sleep(ttl + Duration::from_millis(300)).await;
        let successor = acquired(
            holder_b
                .try_acquire("global", 2, "req-6")
                .await
                .expect("acquire"),
        );
        assert_eq!(
            successor.slot, first.slot,
            "the lowest expired slot is taken first"
        );
        assert!(successor.fence > third.fence);
        assert!(
            !holder_a.renew(&first).await.expect("renew"),
            "a lapsed lease cannot be renewed"
        );
        assert!(!holder_a.is_current(&first).await.expect("check"));
        holder_a.release(&first).await.expect("release");
        assert!(
            holder_b.is_current(&successor).await.expect("check"),
            "a lapsed holder's release does not free the successor's slot"
        );
        assert!(holder_b.renew(&successor).await.expect("renew"));
    }

    // ------------------------------------------------------------------
    // Shared admin pending-login store (issue #241, PR 9)
    // ------------------------------------------------------------------

    use crate::auth::oidc_login::{PendingLogin, PendingLoginBackend, PendingLoginLimits};
    use crate::connections::local_secret::LocalSecretKeyring;
    use crate::storage::postgres_pending_logins::PostgresPendingLoginStore;

    fn login_keyring() -> LocalSecretKeyring {
        LocalSecretKeyring::from_material_for_test(
            "login-key-1",
            vec![("login-key-1".to_owned(), [7u8; 32])],
        )
    }

    fn pending(client_ip: &str) -> PendingLogin {
        PendingLogin {
            code_verifier: "verifier-abcdefghijklmnopqrstuvwxyz0123456789".to_owned(),
            nonce: "nonce-0123456789".to_owned(),
            created_at: std::time::Instant::now(),
            client_ip: client_ip.to_owned(),
        }
    }

    async fn pending_store(
        database: &TestDatabase,
        limits: PendingLoginLimits,
    ) -> (PostgresPendingLoginStore, deadpool_postgres::Pool) {
        let (_tokens, pool) = migrated_service_token_store(database).await;
        (
            PostgresPendingLoginStore::new(
                pool.clone(),
                "deploy-login-contract",
                login_keyring(),
                limits,
            ),
            pool,
        )
    }

    /// A login begun on one replica is consumed exactly once, on whichever
    /// replica the callback lands; the second callback -- on either -- gets
    /// nothing. Nothing in the database is the state or the verifier.
    #[tokio::test]
    async fn a_pending_login_is_consumed_exactly_once_across_replicas() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (replica_a, pool) = pending_store(&database, PendingLoginLimits::default()).await;
        let (replica_b, _) = pending_store(&database, PendingLoginLimits::default()).await;

        assert!(replica_a
            .insert("state-1", pending("203.0.113.9"))
            .await
            .expect("insert"));
        let stored_verifiers = scalar_i64(
            &pool,
            "SELECT COUNT(*) FROM greengateway.admin_pending_logins \
             WHERE state_hash = 'state-1' OR client_key = '203.0.113.9' \
             OR verifier_ct = 'verifier-abcdefghijklmnopqrstuvwxyz0123456789'::bytea",
        )
        .await;
        assert_eq!(
            stored_verifiers, 0,
            "no raw state, client, or verifier in the table"
        );

        let consumed = replica_b
            .take("state-1")
            .await
            .expect("take")
            .expect("the other replica consumes the login");
        assert_eq!(
            consumed.code_verifier,
            "verifier-abcdefghijklmnopqrstuvwxyz0123456789"
        );
        assert_eq!(consumed.nonce, "nonce-0123456789");
        assert!(
            replica_a.take("state-1").await.expect("take").is_none(),
            "consumed once"
        );
        assert!(
            replica_b.take("state-1").await.expect("take").is_none(),
            "consumed once"
        );
        assert!(replica_a
            .take("never-issued")
            .await
            .expect("take")
            .is_none());
    }

    /// Two callbacks with the same state race on two replicas: exactly one
    /// wins the row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_callbacks_consume_a_login_exactly_once() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (replica_a, _) = pending_store(&database, PendingLoginLimits::default()).await;
        let (replica_b, _) = pending_store(&database, PendingLoginLimits::default()).await;
        let replica_a = Arc::new(replica_a);
        let replica_b = Arc::new(replica_b);
        for round in 0..6 {
            let state = format!("race-{round}");
            assert!(replica_a
                .insert(&state, pending("198.51.100.4"))
                .await
                .expect("insert"));
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let take_on = |store: Arc<PostgresPendingLoginStore>, state: String| {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    store.take(&state).await
                })
            };
            let (first, second) = tokio::join!(
                take_on(replica_a.clone(), state.clone()),
                take_on(replica_b.clone(), state.clone())
            );
            let winners = [
                first.expect("task").expect("take"),
                second.expect("task").expect("take"),
            ]
            .into_iter()
            .filter(Option::is_some)
            .count();
            assert_eq!(winners, 1, "exactly one callback consumes the login");
        }
    }

    /// Expiry is the database clock's; the quotas are enforced in the
    /// insert transaction, per client and globally, without evicting a
    /// still-valid login.
    #[tokio::test]
    async fn pending_logins_expire_on_database_time_and_quotas_hold() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (short_lived, _) = pending_store(
            &database,
            PendingLoginLimits {
                ttl: std::time::Duration::from_secs(1),
                max_entries: 3,
                max_per_ip: 2,
            },
        )
        .await;
        assert!(short_lived
            .insert("expiring", pending("192.0.2.1"))
            .await
            .expect("insert"));
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
        assert!(
            short_lived.take("expiring").await.expect("take").is_none(),
            "an expired login cannot complete"
        );

        assert!(short_lived
            .insert("a-1", pending("192.0.2.1"))
            .await
            .expect("insert"));
        assert!(short_lived
            .insert("a-2", pending("192.0.2.1"))
            .await
            .expect("insert"));
        assert!(
            !short_lived
                .insert("a-3", pending("192.0.2.1"))
                .await
                .expect("insert"),
            "the per-client quota refuses the third login from one client"
        );
        assert!(short_lived
            .insert("b-1", pending("192.0.2.2"))
            .await
            .expect("insert"));
        assert!(
            !short_lived
                .insert("c-1", pending("192.0.2.3"))
                .await
                .expect("insert"),
            "the global quota refuses the fourth login"
        );
        assert!(
            short_lived.take("a-1").await.expect("take").is_some(),
            "a refused admission never evicted a valid login"
        );
    }

    /// A row whose ciphertext was altered, or that was sealed under a key
    /// this replica does not hold, fails closed as a store failure -- the
    /// handlers answer 503 -- never as "unknown state".
    #[tokio::test]
    async fn a_tampered_or_foreign_key_row_fails_closed() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = pending_store(&database, PendingLoginLimits::default()).await;

        assert!(store
            .insert("tampered", pending("192.0.2.9"))
            .await
            .expect("insert"));
        let digest = store.state_digest("tampered");
        let client = pool.get().await.expect("client");
        client
            .execute(
                "UPDATE greengateway.admin_pending_logins \
                 SET verifier_ct = set_byte(verifier_ct, 0, (get_byte(verifier_ct, 0) # 255)) \
                 WHERE state_hash = $1",
                &[&digest],
            )
            .await
            .expect("tamper");
        let error = store
            .take("tampered")
            .await
            .err()
            .unwrap_or_else(|| panic!("a tampered envelope must not open"));
        assert_eq!(error.0.kind(), RepositoryErrorKind::InvalidData);

        assert!(store
            .insert("foreign", pending("192.0.2.9"))
            .await
            .expect("insert"));
        let digest = store.state_digest("foreign");
        client
            .execute(
                "UPDATE greengateway.admin_pending_logins SET key_id = 'someone-elses-key' \
                 WHERE state_hash = $1",
                &[&digest],
            )
            .await
            .expect("relabel");
        let error = store
            .take("foreign")
            .await
            .err()
            .unwrap_or_else(|| panic!("a key this replica does not hold fails closed"));
        assert_eq!(error.0.kind(), RepositoryErrorKind::InvalidData);

        // The associated data binds each envelope to its own row: two
        // validly sealed verifiers swapped between rows both fail to open.
        assert!(store
            .insert("swap-a", pending("192.0.2.9"))
            .await
            .expect("insert"));
        assert!(store
            .insert("swap-b", pending("192.0.2.9"))
            .await
            .expect("insert"));
        let (digest_a, digest_b) = (store.state_digest("swap-a"), store.state_digest("swap-b"));
        client
            .execute(SWAP_SEALED_VERIFIERS, &[&digest_a, &digest_b])
            .await
            .expect("swap");
        for state in ["swap-a", "swap-b"] {
            let error = store
                .take(state)
                .await
                .err()
                .unwrap_or_else(|| panic!("an envelope moved to another row must not open"));
            assert_eq!(error.0.kind(), RepositoryErrorKind::InvalidData);
        }
    }

    const SWAP_SEALED_VERIFIERS: &str = "WITH a AS (SELECT verifier_nonce, verifier_ct FROM greengateway.admin_pending_logins WHERE state_hash = $1), b AS (SELECT verifier_nonce, verifier_ct FROM greengateway.admin_pending_logins WHERE state_hash = $2), swap_a AS (UPDATE greengateway.admin_pending_logins SET verifier_nonce = b.verifier_nonce, verifier_ct = b.verifier_ct FROM b WHERE state_hash = $1) UPDATE greengateway.admin_pending_logins SET verifier_nonce = a.verifier_nonce, verifier_ct = a.verifier_ct FROM a WHERE state_hash = $2";

    /// A revocation given the token's own `exp` stays effective through the
    /// validator's `exp` leeway -- the token is accepted until then -- and
    /// cleanup reclaims it only afterwards.
    #[tokio::test]
    async fn a_revocation_outlives_its_expiry_by_the_validator_leeway() {
        use crate::auth::RevocationStore;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-leeway",
            "https://issuer.example",
        )
        .with_retention_leeway_for_test(2.0);
        let exp = (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(1))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        store
            .revoke("jti-leeway", Some(&exp), &ChangeActor::system("operator"))
            .await
            .expect("revoke");

        // Past `exp`, inside the leeway: the token is still accepted by the
        // validator, so it must still be refused here.
        tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
        assert!(
            store.is_revoked("jti-leeway").await.expect("lookup"),
            "still revoked inside the leeway"
        );
        assert_eq!(
            store.cleanup_expired(100).await.expect("cleanup"),
            0,
            "not reclaimed inside the leeway"
        );

        // Past `exp + leeway`: no validator accepts the token any more.
        tokio::time::sleep(std::time::Duration::from_millis(1900)).await;
        assert!(!store.is_revoked("jti-leeway").await.expect("lookup"));
        assert_eq!(store.cleanup_expired(100).await.expect("cleanup"), 1);
    }

    /// A repeat revoke of a `jti` whose earlier finite row has lapsed
    /// reactivates it; one with a later expiry extends the row; one inside
    /// the effective window with no longer expiry spends nothing.
    #[tokio::test]
    async fn a_repeat_revoke_reactivates_a_lapsed_row_and_extends_a_shorter_one() {
        use crate::auth::RevocationStore;
        use crate::storage::JwtRevocationOutcome;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-reactivate",
            "https://issuer.example",
        )
        .with_retention_leeway_for_test(1.0);
        let in_one_second = || {
            (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(1))
                .format(&time::format_description::well_known::Rfc3339)
                .expect("rfc3339")
        };
        let in_one_minute = (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(60))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");

        // Lapsed row, then an unbounded revoke: reactivated, with a new revision.
        store
            .revoke(
                "jti-lapsed",
                Some(&in_one_second()),
                &ChangeActor::system("operator"),
            )
            .await
            .expect("revoke");
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
        assert!(
            !store.is_revoked("jti-lapsed").await.expect("lookup"),
            "lapsed"
        );
        // A repeat carrying an expiry already in the past would produce a
        // row nothing is refused by; it is the caller's error, and no
        // revision is spent.
        let past = (time::OffsetDateTime::now_utc() - std::time::Duration::from_secs(5))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        let refused = store
            .revoke("jti-lapsed", Some(&past), &ChangeActor::system("operator"))
            .await
            .expect_err("an expiry in the past is refused");
        assert_eq!(refused.invalid_parameter_name(), Some("expires_at"));
        assert!(!store.is_revoked("jti-lapsed").await.expect("lookup"));
        // Only RFC 3339 reaches the database: a PostgreSQL-only spelling is
        // the caller's error, not a server-dependent lifetime.
        for spelling in ["tomorrow", "infinity", "2030-01-01", "2030-01-01 00:00:00"] {
            let refused = store
                .revoke(
                    "jti-grammar",
                    Some(spelling),
                    &ChangeActor::system("operator"),
                )
                .await
                .expect_err("a non-RFC-3339 expiry is refused");
            assert_eq!(
                refused.invalid_parameter_name(),
                Some("expires_at"),
                "{spelling}"
            );
        }
        assert!(!store.is_revoked("jti-grammar").await.expect("lookup"));
        // An empty jti names no token; the validator never asks about one.
        for empty in ["", "   "] {
            let refused = store
                .revoke(empty, None, &ChangeActor::system("operator"))
                .await
                .expect_err("an empty jti is refused");
            assert_eq!(refused.invalid_parameter_name(), Some("jti"));
        }
        let again = store
            .revoke("jti-lapsed", None, &ChangeActor::system("operator"))
            .await
            .expect("repeat revoke");
        assert!(
            matches!(again, JwtRevocationOutcome::Revoked { .. }),
            "a lapsed row is reactivated, not reported as already revoked: {again:?}"
        );
        assert!(store.is_revoked("jti-lapsed").await.expect("lookup"));
        assert_eq!(
            store
                .revoke("jti-lapsed", None, &ChangeActor::system("operator"))
                .await
                .expect("repeat"),
            JwtRevocationOutcome::AlreadyRevoked,
            "an unbounded row already covers any repeat"
        );

        // A shorter row inside its window, then a longer expiry: extended.
        store
            .revoke(
                "jti-short",
                Some(&in_one_second()),
                &ChangeActor::system("operator"),
            )
            .await
            .expect("revoke");
        let extended = store
            .revoke(
                "jti-short",
                Some(&in_one_minute),
                &ChangeActor::system("operator"),
            )
            .await
            .expect("extend");
        assert!(
            matches!(extended, JwtRevocationOutcome::Revoked { .. }),
            "{extended:?}"
        );
        assert_eq!(
            store
                .revoke(
                    "jti-short",
                    Some(&in_one_second()),
                    &ChangeActor::system("operator")
                )
                .await
                .expect("repeat"),
            JwtRevocationOutcome::AlreadyRevoked,
            "a shorter repeat inside the window spends nothing"
        );
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
        assert!(
            store.is_revoked("jti-short").await.expect("lookup"),
            "the extended row outlives the original expiry"
        );
    }

    /// A revocation keyed on a token's own `exp` a few seconds in the past
    /// is still live: the validator accepts the token through its leeway,
    /// so the store accepts (and honours) an expiry inside the retention
    /// window rather than refusing it as "already past".
    #[tokio::test]
    async fn an_expiry_inside_the_leeway_window_is_a_live_revocation() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-leeway",
            "https://issuer-a.example",
        )
        .with_retention_leeway_for_test(30.0);
        let ten_seconds_ago = (time::OffsetDateTime::now_utc()
            - std::time::Duration::from_secs(10))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
        let outcome = store
            .revoke(
                "jti-recent",
                Some(&ten_seconds_ago),
                &ChangeActor::system("operator"),
            )
            .await
            .expect("an expiry inside the leeway window is accepted");
        assert!(matches!(
            outcome,
            crate::storage::JwtRevocationOutcome::Revoked { .. }
        ));
        assert!(
            store.is_revoked("jti-recent").await.expect("lookup"),
            "the revocation is effective for as long as the validator accepts the token"
        );
        assert_eq!(store.cleanup_expired(100).await.expect("cleanup"), 0);
        // Past the window it is refused, as before.
        let a_minute_ago = (time::OffsetDateTime::now_utc() - std::time::Duration::from_secs(60))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        let refused = store
            .revoke(
                "jti-stale",
                Some(&a_minute_ago),
                &ChangeActor::system("operator"),
            )
            .await
            .expect_err("an expiry past the window is refused");
        assert_eq!(refused.invalid_parameter_name(), Some("expires_at"));
    }

    /// `migrate check` is validation only: it reads the deployment binding
    /// and never writes one, so a read-only check role can run it and an
    /// unbound database is not claimed by whichever deployment checked it.
    #[tokio::test]
    async fn migrate_check_reads_the_binding_and_never_writes_it() {
        use crate::storage::migrations::{execute, MigrateError, MigrateOutput};
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let test_dsn_file = write_dsn_file(&database.dsn);
        let config_for = |deployment: &str| {
            let mut config = crate::config::Config::test_defaults();
            config.state_backend = crate::config::StateBackend::Postgres;
            config.deployment_id = Some(deployment.to_owned());
            config.database.url_file = Some(test_dsn_file.path.clone());
            use_test_tls(&mut config.database);
            config
        };
        let bound_rows = || async {
            let client = pool.get().await.expect("client");
            client
                .query_one("SELECT count(*) FROM greengateway.deployment_binding", &[])
                .await
                .expect("count")
                .get::<_, i64>(0)
        };
        assert!(matches!(
            execute(&config_for("deploy-check-a"), true)
                .await
                .expect("check"),
            MigrateOutput::CheckCurrent
        ));
        assert_eq!(
            bound_rows().await,
            0,
            "a check never claims an unbound database"
        );
        crate::storage::postgres::bind_deployment(&pool, "deploy-check-a")
            .await
            .expect("bind");
        assert!(matches!(
            execute(&config_for("deploy-check-a"), true)
                .await
                .expect("check"),
            MigrateOutput::CheckCurrent
        ));
        let refused = execute(&config_for("deploy-check-b"), true)
            .await
            .expect_err("another deployment's database is refused");
        assert!(
            matches!(refused, MigrateError::DeploymentMismatch { ref bound } if bound == "deploy-check-a")
        );
        assert_eq!(bound_rows().await, 1);
    }

    /// An oversized creator ID and a malformed cursor timestamp are the
    /// caller's errors, judged before the insert and the cast that would
    /// otherwise surface them as store failures.
    #[tokio::test]
    async fn oversized_creator_and_malformed_cursor_are_the_callers_errors() {
        use crate::auth::tokens::{
            encode_cursor, CreateTokenRequest, TokenCursor, TokenListFilters,
        };
        use crate::storage::ServiceTokenStore;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, _pool) = migrated_service_token_store(&database).await;

        let refused = store
            .create(
                CreateTokenRequest {
                    name: None,
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "x".repeat(600),
                    expires_at: None,
                },
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("a 600-byte creator exceeds the record bound"));
        assert_eq!(refused.invalid_parameter_name(), Some("created_by"));

        let cursor = encode_cursor(&TokenCursor {
            created_at: "not-a-timestamp".to_owned(),
            id: "tok-cursor".to_owned(),
        })
        .expect("cursor encodes");
        let refused = store
            .list(&TokenListFilters {
                limit: 10,
                cursor: Some(cursor),
            })
            .await
            .expect_err("a cursor whose timestamp does not parse is refused");
        assert_eq!(refused.invalid_parameter_name(), Some("cursor"));
    }

    /// A revoke whose expiry passes the retention cutoff while the
    /// transaction waits for the revision lock is refused under the lock,
    /// spends no revision, and records nothing -- never a `Revoked` that
    /// `is_revoked` immediately contradicts.
    #[tokio::test]
    async fn a_revoke_that_lapses_during_the_lock_wait_is_refused() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-lockwait",
            "https://issuer-a.example",
        )
        .with_retention_leeway_for_test(1.0)
        .with_after_lock_delay_for_test(std::time::Duration::from_millis(1_500));
        let revision_before: i64 = pool
            .get()
            .await
            .expect("client")
            .query_one(
                "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton",
                &[],
            )
            .await
            .expect("revision")
            .get(0);
        let soon = (time::OffsetDateTime::now_utc() + std::time::Duration::from_millis(300))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        let refused = store
            .revoke(
                "jti-lockwait",
                Some(&soon),
                &ChangeActor::system("operator"),
            )
            .await
            .expect_err("an expiry that lapsed during the lock wait is refused");
        assert_eq!(refused.invalid_parameter_name(), Some("expires_at"));
        assert!(!store.is_revoked("jti-lockwait").await.expect("lookup"));
        let revision_after: i64 = pool
            .get()
            .await
            .expect("client")
            .query_one(
                "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton",
                &[],
            )
            .await
            .expect("revision")
            .get(0);
        assert_eq!(
            revision_after, revision_before,
            "the refused revoke spent no revision"
        );
    }

    /// A login admitted after waiting for the admission lock gets its full
    /// TTL from the moment it is written, not from the transaction's start
    /// before the wait.
    #[tokio::test]
    async fn a_pending_login_admitted_after_a_lock_wait_keeps_its_full_ttl() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = pending_store(
            &database,
            PendingLoginLimits {
                ttl: std::time::Duration::from_secs(1),
                max_entries: 10,
                max_per_ip: 10,
            },
        )
        .await;
        let store = store.with_after_lock_delay_for_test(std::time::Duration::from_millis(1_500));
        assert!(store
            .insert("state-lockwait", pending("203.0.113.5"))
            .await
            .expect("insert"));
        let still_valid: bool = pool
            .get()
            .await
            .expect("client")
            .query_one(
                "SELECT bool_and(expires_at > clock_timestamp()) FROM greengateway.admin_pending_logins",
                &[],
            )
            .await
            .expect("query")
            .get(0);
        assert!(
            still_valid,
            "the TTL starts when the login is written, after the lock wait"
        );
        assert!(
            store.take("state-lockwait").await.expect("take").is_some(),
            "the callback still finds the login"
        );
    }

    /// A replica whose keyring cannot open a pending login rolls its
    /// consumption back, so a replica that can still completes it.
    #[tokio::test]
    async fn a_replica_without_the_key_leaves_the_login_for_one_that_has_it() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (with_key, _) = pending_store(&database, PendingLoginLimits::default()).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let without_key = PostgresPendingLoginStore::new(
            pool,
            "deploy-login-contract",
            LocalSecretKeyring::from_material_for_test(
                "login-key-2",
                vec![("login-key-2".to_owned(), [9u8; 32])],
            ),
            PendingLoginLimits::default(),
        );

        assert!(with_key
            .insert("state-k", pending("203.0.113.5"))
            .await
            .expect("insert"));
        let error = without_key
            .take("state-k")
            .await
            .err()
            .unwrap_or_else(|| panic!("a replica without the key must not complete the login"));
        assert_eq!(error.0.kind(), RepositoryErrorKind::InvalidData);
        let consumed = with_key
            .take("state-k")
            .await
            .expect("take")
            .expect("the login survived the failed consumption");
        assert_eq!(consumed.nonce, "nonce-0123456789");
        assert!(
            with_key.take("state-k").await.expect("take").is_none(),
            "consumed once"
        );
    }

    /// A database binds to the first deployment that boots against it
    /// and refuses any other: deployments never share a database.
    #[tokio::test]
    async fn a_database_binds_to_its_first_deployment_and_refuses_another() {
        use crate::storage::postgres::{bind_deployment, DeploymentBindingError};
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        bind_deployment(&pool, "deploy-one")
            .await
            .expect("the first boot binds the database");
        bind_deployment(&pool, "deploy-one")
            .await
            .expect("the same deployment binds again");
        let refused = bind_deployment(&pool, "deploy-two")
            .await
            .expect_err("another deployment is refused");
        assert!(
            matches!(&refused, DeploymentBindingError::Mismatch { bound } if bound == "deploy-one"),
            "{refused}"
        );
    }

    /// The per-client quota key is an HMAC under the login keyring, not a
    /// plain digest a database reader could invert by enumerating
    /// addresses.
    #[tokio::test]
    async fn the_client_quota_key_is_keyed_by_the_login_keyring() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store_a, pool) = pending_store(&database, PendingLoginLimits::default()).await;
        let store_b = PostgresPendingLoginStore::new(
            pool.clone(),
            "deploy-login-contract",
            LocalSecretKeyring::from_material_for_test(
                "login-key-2",
                vec![("login-key-2".to_owned(), [9u8; 32])],
            ),
            PendingLoginLimits::default(),
        );
        assert!(store_a
            .insert("ck-a", pending("203.0.113.77"))
            .await
            .expect("insert"));
        assert!(store_b
            .insert("ck-b", pending("203.0.113.77"))
            .await
            .expect("insert"));
        let client = pool.get().await.expect("client");
        let mut keys = Vec::new();
        for (store, state) in [(&store_a, "ck-a"), (&store_b, "ck-b")] {
            let key: String = client
                .query_one(
                    "SELECT client_key FROM greengateway.admin_pending_logins WHERE state_hash = $1",
                    &[&store.state_digest(state)],
                )
                .await
                .expect("row")
                .get(0);
            keys.push(key);
        }
        assert_ne!(
            keys[0], keys[1],
            "the key depends on the keyring, not only on the address"
        );
        let plain = {
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            hasher.update(b"deploy-login-contract");
            hasher.update([0u8]);
            hasher.update(b"client");
            hasher.update([0u8]);
            hasher.update(b"203.0.113.77");
            hex::encode(hasher.finalize())
        };
        assert!(
            keys.iter().all(|key| key != &plain),
            "neither key is the unkeyed digest of the address"
        );
    }

    #[tokio::test]
    async fn postgres_service_token_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, _pool) = migrated_service_token_store(&database).await;
        super::service_token_store_contract(&*store).await;
    }

    /// Create, revoke, and rotate are committed control-plane mutations:
    /// each advances the shared counter by exactly one, SETS the token
    /// high-water mark to that same value (never a private count), and
    /// writes one outbox row naming the token. Verify is observational
    /// and moves neither.
    #[tokio::test]
    async fn service_token_mutations_advance_the_shared_revision_and_set_the_high_water_mark() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_service_token_store(&database).await;
        const SHARED: &str =
            "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton";

        // Push the shared counter ahead with a resource that is not tokens,
        // so a private increment would be visibly wrong.
        let (policy_store, _) = migrated_policy_store(&database).await;
        PolicyControlPlane::commit(
            &*policy_store,
            commit_request(
                PolicyCommitPrecondition::Initialize,
                &policy_with_role("token-revision", "admin"),
                "seed",
            ),
        )
        .await
        .expect("policy should initialize");
        let before = scalar_i64(&pool, SHARED).await;
        assert!(before >= 1);
        assert_eq!(
            store.state_revision().await.expect("mark"),
            0,
            "no token has ever changed, so the mark is still the seed"
        );

        let created = store
            .create(
                token_request(&["a"]),
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create");
        let after_create = scalar_i64(&pool, SHARED).await;
        assert_eq!(
            after_create,
            before + 1,
            "create advances the shared counter once"
        );
        assert_eq!(
            store.state_revision().await.expect("mark"),
            after_create,
            "the mark is SET to the shared revision, not incremented from 0"
        );

        assert!(matches!(
            store
                .verify(&created.plaintext_token)
                .await
                .expect("verify"),
            TokenVerification::Valid(_)
        ));
        assert_eq!(
            scalar_i64(&pool, SHARED).await,
            after_create,
            "verify is observational and reserves no revision"
        );

        store
            .rotate(
                &created.record.id,
                &ChangeActor::for_test("contract-rotator"),
            )
            .await
            .expect("rotate");
        let after_rotate = scalar_i64(&pool, SHARED).await;
        assert_eq!(after_rotate, after_create + 1);
        assert_eq!(store.state_revision().await.expect("mark"), after_rotate);

        store
            .revoke(
                &created.record.id,
                &ChangeActor::for_test("contract-revoker"),
            )
            .await
            .expect("revoke");
        let after_revoke = scalar_i64(&pool, SHARED).await;
        assert_eq!(after_revoke, after_rotate + 1);
        assert_eq!(store.state_revision().await.expect("mark"), after_revoke);

        // A second revoke is idempotent: no revision, no outbox row.
        store
            .revoke(
                &created.record.id,
                &ChangeActor::for_test("contract-revoker"),
            )
            .await
            .expect("revoke again");
        assert_eq!(scalar_i64(&pool, SHARED).await, after_revoke);

        let outbox_rows = scalar_i64(
            &pool,
            &format!(
                "SELECT COUNT(*) FROM greengateway.security_outbox \
                 WHERE resource_type = 'service_token' AND resource_id = '{}'",
                created.record.id
            ),
        )
        .await;
        assert_eq!(
            outbox_rows, 3,
            "create, rotate, revoke: one outbox row each"
        );
        let chain = {
            let client = pool.get().await.expect("client");
            client
                .query(
                    "SELECT from_version, to_version FROM greengateway.security_outbox \
                     WHERE resource_type = 'service_token' AND resource_id = $1 \
                     ORDER BY revision",
                    &[&created.record.id],
                )
                .await
                .expect("outbox chain")
                .iter()
                .map(|row| (row.get::<_, Option<i64>>(0), row.get::<_, i64>(1)))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            chain,
            vec![(None, 1), (Some(1), 2), (Some(2), 3)],
            "the outbox carries the row revision chain"
        );
    }

    /// Two replicas rotate the same token at once. The row lock serializes
    /// them; both succeed; the documented outcome is that the LATER
    /// rotation's plaintext is the live one and every earlier plaintext --
    /// the original and the first rotation's -- is dead. Exactly two
    /// revisions are spent, and exactly two evidence rows record them after
    /// the issue's: one per replica's actor, chained 1 -> 2 -> 3, the later
    /// one naming the actor whose plaintext is live.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_rotations_serialize_and_leave_exactly_one_live_plaintext() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (replica_a, pool) = migrated_service_token_store(&database).await;
        let (replica_b, _) = migrated_service_token_store(&database).await;
        let created = replica_a
            .create(
                token_request(&["a"]),
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create");
        let id = created.record.id.clone();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let rotate_on = |store: Arc<PostgresServiceTokenStore>, id: String, actor: &'static str| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store.rotate(&id, &ChangeActor::for_test(actor)).await
            })
        };
        let (first, second) = tokio::join!(
            rotate_on(replica_a.clone(), id.clone(), "replica-a-admin"),
            rotate_on(replica_b.clone(), id.clone(), "replica-b-admin")
        );
        let first = first.expect("task").expect("rotate a").expect("exists");
        let second = second.expect("task").expect("rotate b").expect("exists");

        let mut live = Vec::new();
        for (plaintext, actor) in [
            (&created.plaintext_token, "creating-admin"),
            (&first.plaintext_token, "replica-a-admin"),
            (&second.plaintext_token, "replica-b-admin"),
        ] {
            if matches!(
                replica_a.verify(plaintext).await.expect("verify"),
                TokenVerification::Valid(_)
            ) {
                live.push(actor);
            }
        }
        assert_eq!(
            live.len(),
            1,
            "exactly one plaintext survives two rotations"
        );
        assert_eq!(
            replica_a
                .verify(&created.plaintext_token)
                .await
                .expect("verify"),
            TokenVerification::Invalid(TokenVerificationFailure::NotFound),
            "the original plaintext is dead"
        );
        let revision = scalar_i64(
            &pool,
            &format!("SELECT revision FROM greengateway.service_tokens WHERE id = '{id}'"),
        )
        .await;
        assert_eq!(revision, 3, "two committed rotations, two revisions");

        let evidence = token_evidence_rows(&pool).await;
        assert_eq!(
            evidence
                .iter()
                .map(|row| (row.action.as_str(), row.prior_version, row.new_version))
                .collect::<Vec<_>>(),
            [
                ("service_token.issue", None, 1),
                ("service_token.rotate", Some(1), 2),
                ("service_token.rotate", Some(2), 3)
            ],
            "the issue, then one evidence row per committed rotation, chained"
        );
        let mut actors = evidence[1..]
            .iter()
            .map(|row| row.actor_user_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            actors[1], live[0],
            "the later rotation is the one whose plaintext is live"
        );
        actors.sort_unstable();
        assert_eq!(actors, ["replica-a-admin", "replica-b-admin"]);
    }

    /// A revoke and a rotate race on two replicas. The row lock picks a
    /// winner and the loser sees the winner's committed state: revoke-first
    /// makes the rotate a conflict; rotate-first lets the revoke close the
    /// rotated token. Either way NO plaintext -- original or rotated -- is
    /// live afterwards, which is the property that matters: a rotation can
    /// never race a revoke into a live token. The evidence is exactly the
    /// changes that committed after the issue: the revoke alone, or the
    /// rotate then the revoke.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoke_and_rotate_race_never_leaves_a_live_plaintext() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (replica_a, pool) = migrated_service_token_store(&database).await;
        let (replica_b, _) = migrated_service_token_store(&database).await;

        let mut saw_revoke_first = false;
        let mut saw_rotate_first = false;
        for _ in 0..8 {
            let created = replica_a
                .create(
                    token_request(&["a"]),
                    &ChangeActor::for_test("creating-admin"),
                )
                .await
                .expect("create");
            let id = created.record.id.clone();
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let revoke = {
                let store = replica_a.clone();
                let id = id.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    store
                        .revoke(&id, &ChangeActor::for_test("revoking-replica"))
                        .await
                })
            };
            let rotate = {
                let store = replica_b.clone();
                let id = id.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    store
                        .rotate(&id, &ChangeActor::for_test("rotating-replica"))
                        .await
                })
            };
            let (revoke, rotate) = tokio::join!(revoke, rotate);
            let revoked = revoke
                .expect("task")
                .expect("revoke queries")
                .expect("token exists");
            assert!(revoked.revoked_at.is_some(), "the revoke always lands");

            let mut plaintexts = vec![created.plaintext_token.clone()];
            const ISSUED: (&str, &str, Option<i64>, i64) =
                ("service_token.issue", "creating-admin", None, 1);
            let expected: &[(&str, &str, Option<i64>, i64)] = match rotate.expect("task") {
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        RepositoryErrorKind::Conflict,
                        "revoke-first: the rotate is refused as a conflict"
                    );
                    saw_revoke_first = true;
                    &[
                        ISSUED,
                        ("service_token.revoke", "revoking-replica", Some(1), 2),
                    ]
                }
                Ok(Some(rotated)) => {
                    plaintexts.push(rotated.plaintext_token);
                    saw_rotate_first = true;
                    &[
                        ISSUED,
                        ("service_token.rotate", "rotating-replica", Some(1), 2),
                        ("service_token.revoke", "revoking-replica", Some(2), 3),
                    ]
                }
                Ok(None) => panic!("the token exists"),
            };
            for plaintext in &plaintexts {
                assert!(
                    matches!(
                        replica_a.verify(plaintext).await.expect("verify"),
                        TokenVerification::Invalid(_)
                    ),
                    "no plaintext may be live after a revoke, whichever order won"
                );
            }
            let recorded = token_evidence_rows(&pool)
                .await
                .into_iter()
                .filter(|row| row.token_id == id)
                .collect::<Vec<_>>();
            assert_eq!(
                recorded
                    .iter()
                    .map(|row| (
                        row.action.as_str(),
                        row.actor_user_id.as_str(),
                        row.prior_version,
                        row.new_version
                    ))
                    .collect::<Vec<_>>(),
                expected,
                "the evidence is exactly the committed changes, in commit order"
            );
        }
        // Eight rounds through a barrier on two pools reliably produce both
        // orders; if a scheduler ever does not, the property above still
        // held on every round, which is what this test exists to prove.
        eprintln!(
            "orders observed: revoke-first={saw_revoke_first} rotate-first={saw_rotate_first}"
        );
    }

    // ------------------------------------------------------------------
    // Service-token and JWT revocation change evidence (issue #425,
    // PR 2b; migration 18)
    // ------------------------------------------------------------------

    /// One `service_token_change_evidence` row, every column, read as text
    /// where the column is a UUID or timestamp.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TokenEvidenceRow {
        event_id: String,
        operation_id: String,
        actor_user_id: String,
        actor_issuer: Option<String>,
        actor_kind: Option<String>,
        actor_auth_mode: Option<String>,
        action: String,
        token_id: String,
        /// `None` exactly for an issue (migration 27).
        prior_version: Option<i64>,
        new_version: i64,
        security_revision: i64,
        committed_at: String,
    }

    /// The whole token evidence table in commit order.
    async fn token_evidence_rows(pool: &deadpool_postgres::Pool) -> Vec<TokenEvidenceRow> {
        pool.get()
            .await
            .expect("evidence checkout")
            .query(
                r#"
                SELECT event_id::text, operation_id::text, actor_user_id, action, token_id,
                       prior_version, new_version, security_revision, committed_at::text,
                       actor_issuer, actor_kind, actor_auth_mode
                FROM greengateway.service_token_change_evidence
                ORDER BY security_revision, event_id
                "#,
                &[],
            )
            .await
            .expect("evidence rows should read")
            .iter()
            .map(|row| TokenEvidenceRow {
                event_id: row.get(0),
                operation_id: row.get(1),
                actor_user_id: row.get(2),
                actor_issuer: row.get(9),
                actor_kind: row.get(10),
                actor_auth_mode: row.get(11),
                action: row.get(3),
                token_id: row.get(4),
                prior_version: row.get(5),
                new_version: row.get(6),
                security_revision: row.get(7),
                committed_at: row.get(8),
            })
            .collect()
    }

    /// Every row of a table as JSON text, in a stable order.
    async fn table_json(pool: &deadpool_postgres::Pool, table: &str) -> Vec<String> {
        pool.get()
            .await
            .expect("table checkout")
            .query(
                &format!(
                    "SELECT row_to_json(t)::text FROM greengateway.{table} t \
                     ORDER BY row_to_json(t)::text"
                ),
                &[],
            )
            .await
            .expect("table rows should read")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    async fn table_columns(pool: &deadpool_postgres::Pool, table: &str) -> Vec<String> {
        pool.get()
            .await
            .expect("column checkout")
            .query(
                "SELECT column_name::text FROM information_schema.columns \
                 WHERE table_schema = 'greengateway' AND table_name = $1 \
                 ORDER BY ordinal_position",
                &[&table],
            )
            .await
            .expect("columns should read")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    struct PostgresTokenEvidence {
        pool: deadpool_postgres::Pool,
    }

    #[async_trait::async_trait]
    impl super::TokenChangeEvidenceReader for PostgresTokenEvidence {
        async fn rows(&self) -> Vec<super::TokenChangeEvidence> {
            token_evidence_rows(&self.pool)
                .await
                .into_iter()
                .map(|row| super::TokenChangeEvidence {
                    event_id: row.event_id,
                    operation_id: row.operation_id,
                    actor_user_id: row.actor_user_id,
                    actor_issuer: row.actor_issuer,
                    actor_kind: row.actor_kind,
                    actor_auth_mode: row.actor_auth_mode,
                    action: row.action,
                    token_id: row.token_id,
                })
                .collect()
        }

        async fn stored_text(&self) -> Vec<String> {
            table_json(&self.pool, "service_token_change_evidence").await
        }
    }

    #[tokio::test]
    async fn postgres_service_token_change_evidence_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_service_token_store(&database).await;
        super::service_token_change_evidence_contract(&*store, &PostgresTokenEvidence { pool })
            .await;
    }

    /// `greengateway.authority_caller_operation_ids` at schema 36, through
    /// the pooled sessions a keyed change would use.
    struct PostgresCallerOperations {
        pool: deadpool_postgres::Pool,
    }

    impl PostgresCallerOperations {
        async fn reserve_on(
            client: &deadpool_postgres::Object,
            operation: &CallerOperation,
            commit: bool,
        ) -> Result<CallerKeyReservation, RepositoryError> {
            client.batch_execute("BEGIN").await.expect("BEGIN");
            let reserved = crate::storage::postgres_authority_events::reserve_bound_operation(
                client, operation,
            )
            .await;
            let end = if commit && reserved.is_ok() {
                "COMMIT"
            } else {
                "ROLLBACK"
            };
            client
                .batch_execute(end)
                .await
                .expect("the transaction ends");
            reserved
        }
    }

    #[async_trait::async_trait]
    impl super::CallerOperationHarness for PostgresCallerOperations {
        async fn read(
            &self,
            operation: &CallerOperation,
        ) -> Result<CallerKeyState, RepositoryError> {
            let client = self.pool.get().await.expect("checkout");
            crate::storage::postgres_authority_events::read_caller_operation(&client, operation)
                .await
        }

        async fn reserve(
            &self,
            operation: &CallerOperation,
            commit: bool,
        ) -> Result<CallerKeyReservation, RepositoryError> {
            let client = self.pool.get().await.expect("checkout");
            Self::reserve_on(&client, operation, commit).await
        }

        async fn reserve_for_a_keyed_revoke(&self, id: uuid::Uuid) {
            let client = self.pool.get().await.expect("checkout");
            assert!(
                crate::storage::postgres_authority_events::reserve_caller_operation(
                    &client,
                    id,
                    crate::auth::tokens::TOKEN_CHANGE_ACTION_REVOKE,
                )
                .await
                .expect("the reservation inserts")
            );
        }

        async fn race(
            &self,
            first: &CallerOperation,
            second: &CallerOperation,
        ) -> (CallerKeyReservation, CallerKeyReservation) {
            let holder = self.pool.get().await.expect("checkout");
            holder.batch_execute("BEGIN").await.expect("BEGIN");
            let won =
                crate::storage::postgres_authority_events::reserve_bound_operation(&holder, first)
                    .await
                    .expect("the first reservation succeeds");
            let contender = self.pool.get().await.expect("checkout");
            let second = second.clone();
            let loser = tokio::spawn(async move {
                // Waits on the first transaction's uncommitted key.
                Self::reserve_on(&contender, &second, true).await
            });
            // Commit only once the second writer is blocked on the key, so
            // the two genuinely overlap.
            let observer = self.pool.get().await.expect("checkout");
            let mut blocked = false;
            for _ in 0..500 {
                let waiting: i64 = observer
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE datname = current_database() AND wait_event_type = 'Lock'",
                        &[],
                    )
                    .await
                    .expect("the activity reads")
                    .get(0);
                if waiting > 0 {
                    blocked = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(blocked, "the second writer waits for the first");
            holder.batch_execute("COMMIT").await.expect("COMMIT");
            let lost = loser
                .await
                .expect("the second writer finishes")
                .expect("the second reservation answers");
            (won, lost)
        }

        async fn reservations(&self) -> Vec<(String, String, Option<String>)> {
            let client = self.pool.get().await.expect("checkout");
            client
                .query(
                    "SELECT operation_id::text, action, binding_digest \
                     FROM greengateway.authority_caller_operation_ids ORDER BY operation_id",
                    &[],
                )
                .await
                .expect("the reservations read")
                .iter()
                .map(|row| (row.get(0), row.get(1), row.get(2)))
                .collect()
        }
    }

    #[tokio::test]
    async fn postgres_caller_operation_reservation_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_service_token_store(&database).await;
        raise_caller_operation_keys_fence(&pool).await;
        super::caller_operation_reservation_contract(&PostgresCallerOperations { pool }).await;
    }

    #[tokio::test]
    async fn postgres_a_rolled_back_transaction_leaves_no_reservation() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_service_token_store(&database).await;
        raise_caller_operation_keys_fence(&pool).await;
        super::caller_operation_rolled_back_reservation_contract(&PostgresCallerOperations {
            pool,
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_two_transactions_racing_one_key_reserve_it_once() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_service_token_store(&database).await;
        raise_caller_operation_keys_fence(&pool).await;
        super::caller_operation_race_contract(&PostgresCallerOperations { pool }).await;
    }

    /// Raise the contract fence the way the operation gate's first admission
    /// of a keyed change leaves it (`CALLER_OPERATION_KEYS`), so a bound
    /// reservation may be made.
    async fn raise_caller_operation_keys_fence(pool: &deadpool_postgres::Pool) {
        let requirement = &crate::storage::compatibility::CALLER_OPERATION_KEYS;
        raise_fence_directly(
            pool,
            requirement.minimum_schema,
            requirement.capability.as_str(),
        )
        .await;
    }

    /// A bound reservation is the store-side half of the operation gate for
    /// `caller_operation_keys` (issue #425): it is made only in a transaction
    /// that sees the durable contract fence carry the capability at schema 36
    /// or above. Below that -- the open fence migration 20 seeds, a fence
    /// raised only for another operation, or one that names the capability
    /// at an earlier schema -- the key is refused as unavailable and nothing
    /// is reserved, so no key is honoured that a build without the capability
    /// could still be serving beside. Once the gate's first admission has
    /// raised the fence, the same reservation is made.
    #[tokio::test]
    async fn a_bound_reservation_below_the_fence_is_refused() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_service_token_store(&database).await;
        let harness = PostgresCallerOperations { pool: pool.clone() };
        let actor = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
        let create = super::bound_operation(
            test_caller_key(31),
            "connection.create",
            &actor,
            br#"{"name":"fixture"}"#,
        );

        let refused = |outcome: Result<CallerKeyReservation, RepositoryError>, why: &str| {
            let error = outcome.expect_err(why);
            assert_eq!(error.kind(), RepositoryErrorKind::Unavailable, "{why}");
            assert_eq!(
                error.operation(),
                "authority_caller_operation_reserve",
                "{why}"
            );
        };
        refused(
            harness.reserve(&create, true).await,
            "the open fence refuses a bound reservation",
        );
        raise_fence_directly(&pool, 34, "managed_http_mutation_v1").await;
        refused(
            harness.reserve(&create, true).await,
            "a fence raised for another operation refuses it",
        );
        raise_fence_directly(&pool, 35, "caller_operation_keys,managed_http_mutation_v1").await;
        refused(
            harness.reserve(&create, true).await,
            "the capability below schema 36 refuses it",
        );
        assert!(
            harness.reservations().await.is_empty(),
            "a refused reservation reserves nothing"
        );
        // The read-only pre-check is advisory and asks no fence.
        assert_eq!(
            harness.read(&create).await.expect("the key reads"),
            CallerKeyState::Unused
        );

        raise_fence_directly(&pool, 36, "caller_operation_keys,managed_http_mutation_v1").await;
        assert_eq!(
            harness
                .reserve(&create, true)
                .await
                .expect("the raised fence admits it"),
            CallerKeyReservation::Reserved
        );
        assert_eq!(harness.reservations().await.len(), 1);
    }

    /// The caller-key gate end to end (issue #425): the operation gate for
    /// `CALLER_OPERATION_KEYS`, through a real `ClusterMembership`, and the
    /// store's own fence check. While a live member lacks
    /// `caller_operation_keys` the gate refuses and the store refuses the
    /// key; a refusal writes nothing, so it is answered without the fence
    /// row's lock, even while another transaction holds that row. Once that
    /// member is stale, two first admissions that both wait on the fence row
    /// are both admitted and raise the fence once, to schema 36 and the
    /// capability, and the store then reserves. After that an admission
    /// takes no exclusive lock: it is admitted while another admission holds
    /// the fence row and the migrator's lock shared, and admissions running
    /// at the same time admit each other. None of them writes the fence
    /// again or is audited as a refusal.
    #[tokio::test]
    async fn the_caller_key_gate_raises_the_fence_once_and_then_admits_concurrent_keyed_changes() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::GatedWriteRequest;
        use crate::storage::compatibility::{
            OperationAdmission, OperationRefusal, CALLER_OPERATION_KEYS,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()));
        let request = GatedWriteRequest {
            request_id: "request-caller-keys".to_owned(),
            source_ip: "203.0.113.9".to_owned(),
            actor: None,
        };
        let read_fence = || {
            let pool = pool.clone();
            async move {
                crate::storage::read_contract_fence(&pool)
                    .await
                    .expect("the fence reads")
            }
        };
        // Another admission in flight: the migrator's lock held shared and
        // the fence row locked, until the returned client commits. Returns
        // the holding session's backend pid with it.
        let hold_fence_row = || {
            let pool = pool.clone();
            async move {
                let holder = pool.get().await.expect("client");
                holder
                    .batch_execute(&format!(
                        "BEGIN;
                         SELECT pg_advisory_xact_lock_shared({key});
                         SELECT 1 FROM greengateway.contract_fence WHERE singleton FOR UPDATE;",
                        key = migrations::migration_lock_key()
                    ))
                    .await
                    .expect("an admission holds the fence row");
                let pid: i32 = holder
                    .query_one("SELECT pg_backend_pid() AS pid", &[])
                    .await
                    .expect("the holder's pid reads")
                    .get("pid");
                (holder, pid)
            }
        };
        // Wait until exactly `count` sessions are blocked, directly or
        // behind another waiter, by the session holding the fence row. The
        // first waiter waits on the holder's transaction; a later one queues
        // on the row's tuple lock behind the first. Counting by who blocks
        // whom, not by statement text, keeps the check honest if the fence
        // statement is reworded.
        let wait_for_fence_row_waiters = |holder_pid: i32, count: i64| {
            let pool = pool.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                loop {
                    let waiting: i64 = pool
                        .get()
                        .await
                        .expect("client")
                        .query_one(
                            "WITH RECURSIVE blocked(pid) AS (
                                 SELECT pid FROM pg_stat_activity
                                 WHERE $1 = ANY(pg_blocking_pids(pid))
                                 UNION
                                 SELECT activity.pid FROM pg_stat_activity activity
                                 JOIN blocked ON blocked.pid = ANY(pg_blocking_pids(activity.pid))
                             )
                             SELECT count(*) AS waiting FROM blocked",
                            &[&holder_pid],
                        )
                        .await
                        .expect("the activity view reads")
                        .get("waiting");
                    if waiting == count {
                        return;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "{waiting} sessions wait on the fence row, not {count}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let harness = PostgresCallerOperations { pool: pool.clone() };
        let actor = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
        let create = super::bound_operation(
            test_caller_key(41),
            "connection.create",
            &actor,
            br#"{"name":"fixture"}"#,
        );

        let this = Arc::new(ClusterMembership::new(
            member_store(&pool),
            registration('a'),
            heartbeat,
            window,
        ));
        this.register_boot().await.expect("boot");
        let older_store = member_store(&pool);
        let older = ClusterMembership::new(
            older_store.clone(),
            prepared_registration('a'),
            heartbeat,
            window,
        );
        older.register_boot().await.expect("boot");
        let admit_together = |count: usize| {
            let handles: Vec<_> = (0..count)
                .map(|_| {
                    let this = Arc::clone(&this);
                    let audit = audit.clone();
                    let request = request.clone();
                    tokio::spawn(async move {
                        this.admit_operation(&CALLER_OPERATION_KEYS, &audit, &request)
                            .await
                    })
                })
                .collect();
            async move {
                let mut outcomes = Vec::new();
                for handle in handles {
                    outcomes.push(handle.await.expect("join"));
                }
                outcomes
            }
        };

        // A live member without the capability holds every keyed change:
        // the gate refuses and raises nothing, and the store refuses the key.
        assert_eq!(
            this.admit_operation(&CALLER_OPERATION_KEYS, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older_store.instance_id()],
                live: 2
            })
        );
        assert_eq!(read_fence().await.generation, 0);
        let refused = harness
            .reserve(&create, true)
            .await
            .expect_err("no admission raised the fence");
        assert_eq!(refused.kind(), RepositoryErrorKind::Unavailable);

        // A refusal writes nothing, so it is answered from the unlocked
        // read: it does not queue behind a transaction holding the fence row
        // (as every heartbeat would queue behind it in turn).
        let (holder, _) = hold_fence_row().await;
        let refused_while_held = tokio::time::timeout(
            Duration::from_secs(5),
            this.admit_operation(&CALLER_OPERATION_KEYS, &audit, &request),
        )
        .await
        .expect("a refusal does not wait for the fence row");
        assert_eq!(
            refused_while_held,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older_store.instance_id()],
                live: 2
            })
        );
        holder.batch_execute("COMMIT").await.expect("commit");
        drop(holder);

        // Once it is stale, two first admissions race. Both find a raise to
        // make and queue on the fence row while another transaction holds
        // it; once it lets go, both are admitted and the fence is raised
        // once, to the requirement: the second re-reads the raised row.
        backdate_heartbeat(&pool, older_store.instance_id(), 60.0).await;
        let (holder, holder_pid) = hold_fence_row().await;
        let racing = admit_together(2);
        wait_for_fence_row_waiters(holder_pid, 2).await;
        assert_eq!(read_fence().await.generation, 0);
        holder.batch_execute("COMMIT").await.expect("commit");
        drop(holder);
        for outcome in racing.await {
            assert_eq!(outcome, Ok(OperationAdmission { live_members: 1 }));
        }
        let raised = read_fence().await;
        assert_eq!(raised.generation, 1);
        assert_eq!(raised.minimum_schema, CALLER_OPERATION_KEYS.minimum_schema);
        assert_eq!(raised.minimum_schema, 36);
        assert_eq!(raised.capabilities, "caller_operation_keys");
        assert_eq!(
            harness
                .reserve(&create, true)
                .await
                .expect("the raised fence admits the key"),
            CallerKeyReservation::Reserved
        );
        // The member that lacks the capability cannot come back.
        assert_eq!(
            older_store
                .heartbeat(
                    &prepared_registration('a'),
                    MemberRevisions::default(),
                    None
                )
                .await
                .expect("heartbeat"),
            crate::storage::HeartbeatOutcome::Fenced
        );

        // An admission in flight holds the fence row and the migrator's lock
        // shared; a repeat admission neither waits for it nor takes it for a
        // migrator.
        let (in_flight, _) = hold_fence_row().await;
        let admitted = tokio::time::timeout(
            Duration::from_secs(5),
            this.admit_operation(&CALLER_OPERATION_KEYS, &audit, &request),
        )
        .await
        .expect("a repeat admission does not wait for the fence row");
        assert_eq!(admitted, Ok(OperationAdmission { live_members: 1 }));
        in_flight.batch_execute("COMMIT").await.expect("commit");
        drop(in_flight);

        // Keyed changes arriving together admit each other.
        for outcome in admit_together(4).await {
            assert_eq!(outcome, Ok(OperationAdmission { live_members: 1 }));
        }
        assert_eq!(
            read_fence().await.generation,
            1,
            "no admission after the first wrote the fence"
        );

        // One raise and the two refusals were audited, nothing else.
        wait_for_events(&capture, 3).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = capture.events();
        let count = |event_type: &str| {
            events
                .iter()
                .filter(|event| event.event_type == event_type)
                .count()
        };
        assert_eq!(count("cluster.contract_fence_raised"), 1, "{events:?}");
        assert_eq!(count("cluster.operation_refused"), 2, "{events:?}");
    }

    struct PostgresTokenIssueHarness<'a> {
        database: &'a TestDatabase,
        pool: deadpool_postgres::Pool,
        /// The statement that removes the installed fault, while one is.
        restore: std::sync::Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl super::TokenIssueEvidenceHarness for PostgresTokenIssueHarness<'_> {
        async fn fail_evidence_inserts(&self, fail: bool) {
            if fail {
                let restore = fail_inserts_into(&self.pool, "service_token_change_evidence").await;
                *self.restore.lock().expect("restore lock") = Some(restore);
                return;
            }
            let restore = self
                .restore
                .lock()
                .expect("restore lock")
                .take()
                .expect("a fault is installed");
            self.pool
                .get()
                .await
                .expect("failure trigger cleanup checkout")
                .batch_execute(&restore)
                .await
                .expect("failure trigger should drop");
        }

        async fn token_rows(&self) -> i64 {
            scalar_i64(
                &self.pool,
                "SELECT COUNT(*) FROM greengateway.service_tokens",
            )
            .await
        }

        async fn reopen(&self) -> Arc<dyn ServiceTokenStore> {
            let (store, _pool) = migrated_service_token_store(self.database).await;
            store
        }
    }

    #[tokio::test]
    async fn postgres_service_token_issue_evidence_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_service_token_store(&database).await;
        super::service_token_issue_evidence_contract(
            &*store,
            &PostgresTokenEvidence { pool: pool.clone() },
            &PostgresTokenIssueHarness {
                database: &database,
                pool,
                restore: std::sync::Mutex::new(None),
            },
        )
        .await;
    }

    /// The cluster evidence row is bound to the change's outbox row -- the
    /// same shared revision and the same row-revision step, none before an
    /// issue and 1 after it -- carries the database clock's commit time, and
    /// outlives both the token row and the process that wrote it. The
    /// token's issue, rotate and revoke chain its row revisions without a
    /// gap. A repeat revoke spends nothing and records nothing, and a retry
    /// against a removed token records nothing either.
    #[tokio::test]
    async fn service_token_change_evidence_matches_the_outbox_and_survives_deletion_and_restart() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_service_token_store(&database).await;
        assert_eq!(
            table_columns(&pool, "service_token_change_evidence").await,
            [
                "event_id",
                "operation_id",
                "actor_user_id",
                "action",
                "token_id",
                "prior_version",
                "new_version",
                "security_revision",
                "committed_at",
                "actor_kind",
                "actor_auth_mode",
                "actor_issuer"
            ],
            "evidence holds identifiers, revisions and the actor; a new column needs review"
        );

        let created = store
            .create(
                token_request(&["a"]),
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create");
        let id = created.record.id.clone();
        store
            .rotate(&id, &ChangeActor::for_test("rotating-admin"))
            .await
            .expect("rotate")
            .expect("exists");
        store
            .revoke(&id, &ChangeActor::for_test("revoking-admin"))
            .await
            .expect("revoke")
            .expect("exists");
        const SHARED: &str =
            "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton";
        let shared = scalar_i64(&pool, SHARED).await;
        store
            .revoke(&id, &ChangeActor::for_test("second-revoker"))
            .await
            .expect("repeat revoke")
            .expect("exists");
        assert_eq!(scalar_i64(&pool, SHARED).await, shared);

        let outbox = pool
            .get()
            .await
            .expect("outbox checkout")
            .query(
                "SELECT revision, from_version, to_version FROM greengateway.security_outbox \
                 WHERE resource_type = 'service_token' AND resource_id = $1 ORDER BY revision",
                &[&id],
            )
            .await
            .expect("outbox rows")
            .iter()
            .map(|row| {
                (
                    row.get::<_, i64>(0),
                    row.get::<_, Option<i64>>(1),
                    row.get::<_, i64>(2),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(outbox.len(), 3, "create, rotate, revoke: {outbox:?}");
        let evidence = token_evidence_rows(&pool).await;
        assert_eq!(evidence.len(), 3, "{evidence:?}");
        for (row, (revision, from_version, to_version)) in evidence.iter().zip(&outbox) {
            assert_eq!(row.token_id, id);
            assert_eq!(
                row.security_revision, *revision,
                "the outbox row's revision"
            );
            assert_eq!(row.prior_version, *from_version);
            assert_eq!(row.new_version, *to_version);
            assert_ne!(row.event_id, row.operation_id);
        }
        assert_eq!(
            evidence
                .iter()
                .map(|row| (
                    row.action.as_str(),
                    row.actor_user_id.as_str(),
                    row.prior_version,
                    row.new_version
                ))
                .collect::<Vec<_>>(),
            [
                ("service_token.issue", "creating-admin", None, 1),
                ("service_token.rotate", "rotating-admin", Some(1), 2),
                ("service_token.revoke", "revoking-admin", Some(2), 3),
            ]
        );
        for pair in evidence.windows(2) {
            assert_eq!(
                pair[1].prior_version,
                Some(pair[0].new_version),
                "each change starts at the revision the one before it left"
            );
        }
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT COUNT(*) FROM greengateway.service_token_change_evidence \
                 WHERE committed_at <= now() AND committed_at > now() - interval '1 hour'",
            )
            .await,
            3,
            "committed_at is the database clock's"
        );
        let stored = table_json(&pool, "service_token_change_evidence")
            .await
            .join("\n");
        let token_hash = crate::auth::tokens::hash_token(&created.plaintext_token);
        for material in [
            created.plaintext_token.as_str(),
            token_hash.as_str(),
            created.record.token_prefix.as_str(),
            "scopes",
        ] {
            assert!(
                !stored.contains(material),
                "evidence must not carry token material ({material}): {stored}"
            );
        }

        // No gateway path deletes a token row; the evidence does not depend
        // on one existing.
        pool.get()
            .await
            .expect("delete checkout")
            .execute(
                "DELETE FROM greengateway.service_tokens WHERE id = $1",
                &[&id],
            )
            .await
            .expect("the token row should delete");
        assert_eq!(store.get_by_id(&id).await.expect("get"), None);
        assert_eq!(token_evidence_rows(&pool).await, evidence);

        // A restart is a new process over the same authority.
        drop(store);
        drop(pool);
        let (restarted, restarted_pool) = migrated_service_token_store(&database).await;
        assert_eq!(
            token_evidence_rows(&restarted_pool).await,
            evidence,
            "the evidence survives the token row and the restart unchanged"
        );
        assert!(restarted
            .revoke(&id, &ChangeActor::for_test("revoking-admin"))
            .await
            .expect("a retry should answer")
            .is_none());
        assert_eq!(token_evidence_rows(&restarted_pool).await, evidence);
    }

    /// Install a test-only trigger that fails every insert into `table`
    /// with a unique-violation SQLSTATE -- the class that would otherwise
    /// read as a conflict -- and return the statement that removes it.
    /// This follows the existing fault-injection pattern; no production
    /// hook exists for it.
    async fn fail_inserts_into(pool: &deadpool_postgres::Pool, table: &str) -> String {
        pool.get()
            .await
            .expect("failure trigger checkout")
            .batch_execute(&format!(
                r#"
                CREATE FUNCTION greengateway.fail_{table}()
                RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'injected evidence failure' USING ERRCODE = 'unique_violation';
                END;
                $$;
                CREATE TRIGGER fail_{table}
                BEFORE INSERT ON greengateway.{table}
                FOR EACH ROW EXECUTE FUNCTION greengateway.fail_{table}();
                "#
            ))
            .await
            .expect("failure trigger should install");
        format!(
            "DROP TRIGGER fail_{table} ON greengateway.{table}; \
             DROP FUNCTION greengateway.fail_{table}();"
        )
    }

    /// The evidence is required, not best effort: when its insert fails,
    /// the rotate and the revoke each report a store failure -- never the
    /// revoked-token conflict, even though the injected failure carries a
    /// unique-violation code -- and nothing of either commits: token row,
    /// outbox, shared revision, high-water mark. The aborted attempts
    /// consume no revision, and the same revoke commits once evidence can
    /// be written.
    #[tokio::test]
    async fn a_failed_token_evidence_insert_rolls_back_the_rotate_and_the_revoke() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_service_token_store(&database).await;
        let created = store
            .create(
                token_request(&["a"]),
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create");
        let id = created.record.id.clone();
        const SHARED: &str =
            "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton";
        let shared_before = scalar_i64(&pool, SHARED).await;
        let mark_before = store.state_revision().await.expect("mark");
        let outbox_before =
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.security_outbox").await;
        let tokens_before = table_json(&pool, "service_tokens").await;

        let restore = fail_inserts_into(&pool, "service_token_change_evidence").await;
        let rotate_error = match store
            .rotate(&id, &ChangeActor::for_test("faulted-admin"))
            .await
        {
            Ok(_) => panic!("a rotate whose evidence cannot commit must fail"),
            Err(error) => error,
        };
        let revoke_error = store
            .revoke(&id, &ChangeActor::for_test("faulted-admin"))
            .await
            .expect_err("a revoke whose evidence cannot commit must fail");
        for error in [rotate_error, revoke_error] {
            assert_eq!(
                error.kind(),
                RepositoryErrorKind::Internal,
                "an evidence failure is a store failure, never a revoked-token conflict: {error}"
            );
        }
        pool.get()
            .await
            .expect("failure trigger cleanup checkout")
            .batch_execute(&restore)
            .await
            .expect("failure trigger should drop");

        assert_eq!(
            table_json(&pool, "service_tokens").await,
            tokens_before,
            "no hash, prefix, revision or revoked_at change committed"
        );
        assert_eq!(
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.security_outbox").await,
            outbox_before,
            "the outbox rows rolled back with the evidence"
        );
        assert_eq!(scalar_i64(&pool, SHARED).await, shared_before);
        assert_eq!(store.state_revision().await.expect("mark"), mark_before);
        assert_eq!(
            token_evidence_rows(&pool)
                .await
                .iter()
                .map(|row| row.action.as_str())
                .collect::<Vec<_>>(),
            ["service_token.issue"],
            "only the issue's evidence"
        );
        assert!(
            matches!(
                store
                    .verify(&created.plaintext_token)
                    .await
                    .expect("verify"),
                TokenVerification::Valid(_)
            ),
            "the original plaintext is still the live one"
        );

        store
            .revoke(&id, &ChangeActor::for_test("recovered-admin"))
            .await
            .expect("the revoke commits once evidence can be written")
            .expect("exists");
        let evidence = token_evidence_rows(&pool).await;
        assert_eq!(evidence.len(), 2, "{evidence:?}");
        assert_eq!(evidence[1].actor_user_id, "recovered-admin");
        assert_eq!(
            evidence[1].security_revision,
            shared_before + 1,
            "the aborted attempts consumed no revision"
        );
    }

    /// Keyed service-token issue and rotation against PostgreSQL (issue
    /// #425, plan P5): the shared contract, plus what only this store has --
    /// the journal's capacity and the contract fence the reservation
    /// confirms. The verified-TLS shard selects this module by its prefix.
    mod keyed_token_changes {
        use super::*;
        use crate::authority_events::caller_operation::CallerOutcome;

        struct PostgresKeyedTokenDatabase {
            pool: deadpool_postgres::Pool,
            restore: tokio::sync::Mutex<Option<String>>,
        }

        impl PostgresKeyedTokenDatabase {
            fn new(pool: deadpool_postgres::Pool) -> Self {
                Self {
                    pool,
                    restore: tokio::sync::Mutex::new(None),
                }
            }
        }

        #[async_trait::async_trait]
        impl super::super::KeyedTokenDatabase for PostgresKeyedTokenDatabase {
            async fn reservations(&self) -> Vec<(String, String, Option<String>)> {
                self.pool
                    .get()
                    .await
                    .expect("checkout")
                    .query(
                        "SELECT operation_id::text, action, binding_digest \
                         FROM greengateway.authority_caller_operation_ids ORDER BY operation_id",
                        &[],
                    )
                    .await
                    .expect("the reservations read")
                    .iter()
                    .map(|row| (row.get(0), row.get(1), row.get(2)))
                    .collect()
            }

            async fn evidence(&self) -> Vec<super::super::KeyedTokenEvidence> {
                self.pool
                    .get()
                    .await
                    .expect("checkout")
                    .query(
                        "SELECT operation_id::text, action, token_id, prior_version, new_version \
                         FROM greengateway.service_token_change_evidence \
                         ORDER BY security_revision, event_id",
                        &[],
                    )
                    .await
                    .expect("the evidence reads")
                    .iter()
                    .map(|row| super::super::KeyedTokenEvidence {
                        operation_id: row.get(0),
                        action: row.get(1),
                        token_id: row.get(2),
                        prior_version: row.get(3),
                        new_version: Some(row.get(4)),
                    })
                    .collect()
            }

            async fn token_rows(&self) -> i64 {
                scalar_i64(
                    &self.pool,
                    "SELECT count(*) FROM greengateway.service_tokens",
                )
                .await
            }

            async fn evidence_and_token_text(&self) -> String {
                let mut rows = table_json(&self.pool, "service_token_change_evidence").await;
                rows.extend(table_json(&self.pool, "service_tokens").await);
                rows.join("\n")
            }

            async fn fail_evidence_inserts(&self) {
                let restore = fail_inserts_into(&self.pool, "service_token_change_evidence").await;
                *self.restore.lock().await = Some(restore);
            }

            async fn restore_evidence_inserts(&self) {
                let restore = self
                    .restore
                    .lock()
                    .await
                    .take()
                    .expect("a failure trigger is installed");
                self.pool
                    .get()
                    .await
                    .expect("checkout")
                    .batch_execute(&restore)
                    .await
                    .expect("the failure trigger drops");
            }
        }

        /// A migrated database whose contract fence carries
        /// `caller_operation_keys`, as the operation gate's first admission
        /// of a keyed change leaves it.
        async fn fenced_store(
            database: &TestDatabase,
        ) -> (Arc<PostgresServiceTokenStore>, PostgresKeyedTokenDatabase) {
            let (store, pool) = migrated_service_token_store(database).await;
            raise_caller_operation_keys_fence(&pool).await;
            (store, PostgresKeyedTokenDatabase::new(pool))
        }

        #[tokio::test]
        async fn postgres_service_token_caller_operation_contract() {
            let Some(admin_dsn) = locator() else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let _guard = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let (store, tables) = fenced_store(&database).await;
            super::super::service_token_caller_operation_contract(&*store, &tables).await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn postgres_keyed_token_writers_racing_commit_one_change_and_never_leave_a_live_plaintext(
        ) {
            let Some(admin_dsn) = locator() else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let _guard = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let (store, tables) = fenced_store(&database).await;
            super::super::service_token_caller_operation_race_contract(&*store, &*store, &tables)
                .await;
        }

        #[tokio::test]
        async fn postgres_a_failed_evidence_insert_rolls_back_the_keyed_issue_and_rotation_and_their_reservations(
        ) {
            let Some(admin_dsn) = locator() else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let _guard = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let (store, tables) = fenced_store(&database).await;
            super::super::service_token_failed_keyed_evidence_contract(&*store, &tables).await;
        }

        /// I2, I4 and A4: a full journal refuses a keyed issue and a keyed
        /// rotation with `Unavailable` and reserves nothing, so the keys stay
        /// usable once there is room.
        #[tokio::test]
        async fn a_full_journal_refuses_the_keyed_token_change_and_reserves_nothing() {
            use crate::storage::postgres_authority_events::PostgresAuthorityEventStore;
            use crate::storage::RepositoryErrorKind;

            let Some(admin_dsn) = locator() else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let _guard = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let (store, tables) = fenced_store(&database).await;
            let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
            let id = store
                .create(super::super::keyed_token_request(&["read"]), &owner)
                .await
                .expect("an unkeyed issue commits")
                .record
                .id;
            let journal = PostgresAuthorityEventStore::new(tables.pool.clone());
            journal
                .configure_capacity(1)
                .await
                .expect("capacity applies");

            let issue = super::super::token_operation(
                91,
                "service_token.issue",
                &owner,
                "",
                br#"{"expires_at":null,"scopes":["read"]}"#,
            );
            let rotation =
                super::super::token_operation(92, "service_token.rotate", &owner, &id, b"");
            let issue_error = store
                .create_with_operation(
                    super::super::keyed_token_request(&["read"]),
                    &owner,
                    Some(&issue),
                )
                .await
                .expect_err("a full journal refuses the issue");
            let rotate_error = store
                .rotate_with_operation(&id, &owner, Some(&rotation))
                .await
                .expect_err("a full journal refuses the rotation");
            for error in [issue_error, rotate_error] {
                assert_eq!(error.kind(), RepositoryErrorKind::Unavailable, "{error}");
            }
            assert!(tables.reservations().await.is_empty(), "nothing reserved");
            assert_eq!(tables.token_rows().await, 1);
            assert_eq!(tables.evidence().await.len(), 1);

            journal
                .configure_capacity(100)
                .await
                .expect("capacity applies");
            assert!(matches!(
                store
                    .create_with_operation(
                        super::super::keyed_token_request(&["read"]),
                        &owner,
                        Some(&issue)
                    )
                    .await
                    .expect("the issue commits once there is room"),
                CallerOutcome::Committed(_)
            ));
            super::super::assert_token_reservations_match_evidence(&tables).await;
        }

        /// The store's own fence check for this family: below the fence
        /// (`caller_operation_keys` never admitted by the operation gate) a
        /// keyed issue or rotation is refused as unavailable and nothing is
        /// reserved or changed, while the unkeyed forms still commit.
        #[tokio::test]
        async fn a_keyed_token_change_below_the_fence_is_refused_and_changes_nothing() {
            use crate::storage::RepositoryErrorKind;

            let Some(admin_dsn) = locator() else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let _guard = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let (store, pool) = migrated_service_token_store(&database).await;
            let tables = PostgresKeyedTokenDatabase::new(pool);
            let owner = ChangeActor::for_test_with_issuer("operator", "https://one.example.test");
            let id = store
                .create(super::super::keyed_token_request(&["read"]), &owner)
                .await
                .expect("an unkeyed issue commits")
                .record
                .id;
            // The recorder is this thread's, and the test's current-thread
            // runtime runs the store on this thread.
            let recorder = crate::audit::sink::tests::CountingRecorder::default();
            let _recording = ::metrics::set_default_local_recorder(&recorder);
            let evidence_failures =
                || recorder.count(crate::metrics::AUTHORITY_EVENT_EVIDENCE_FAILURES_TOTAL, &[]);
            let issue = super::super::token_operation(
                93,
                "service_token.issue",
                &owner,
                "",
                br#"{"expires_at":null,"scopes":["read"]}"#,
            );
            let rotation =
                super::super::token_operation(94, "service_token.rotate", &owner, &id, b"");
            let issue_error = store
                .create_with_operation(
                    super::super::keyed_token_request(&["read"]),
                    &owner,
                    Some(&issue),
                )
                .await
                .expect_err("below the fence a keyed issue is refused");
            let rotate_error = store
                .rotate_with_operation(&id, &owner, Some(&rotation))
                .await
                .expect_err("below the fence a keyed rotation is refused");
            for error in [issue_error, rotate_error] {
                assert_eq!(error.kind(), RepositoryErrorKind::Unavailable, "{error}");
            }
            assert!(tables.reservations().await.is_empty());
            assert_eq!(tables.token_rows().await, 1);
            assert_eq!(tables.evidence().await.len(), 1);
            // Each reservation that could not be written is counted with the
            // evidence write failures (I2).
            assert_eq!(evidence_failures(), 2);
            store
                .rotate(&id, &owner)
                .await
                .expect("the unkeyed rotation commits")
                .expect("the token exists");
            assert_eq!(evidence_failures(), 2, "an unkeyed change reserves nothing");
        }
    }

    /// One `jwt_revocation_evidence` row. The expiry is read as epoch
    /// seconds so rows can be ordered by it.
    #[derive(Clone, Debug, PartialEq)]
    struct JwtEvidenceRow {
        event_id: String,
        operation_id: String,
        actor_user_id: String,
        /// The acting principal's issuer (migration 24), not the revoked
        /// token's, which is `issuer`.
        actor_issuer: Option<String>,
        actor_kind: Option<String>,
        actor_auth_mode: Option<String>,
        action: String,
        issuer: String,
        jti_hash: String,
        expires_at: Option<f64>,
        security_revision: i64,
        committed_at: String,
    }

    async fn jwt_evidence_rows(pool: &deadpool_postgres::Pool) -> Vec<JwtEvidenceRow> {
        pool.get()
            .await
            .expect("evidence checkout")
            .query(
                r#"
                SELECT event_id::text, operation_id::text, actor_user_id, action, issuer,
                       jti_hash, EXTRACT(EPOCH FROM expires_at)::double precision,
                       security_revision, committed_at::text,
                       actor_issuer, actor_kind, actor_auth_mode
                FROM greengateway.jwt_revocation_evidence
                ORDER BY security_revision, event_id
                "#,
                &[],
            )
            .await
            .expect("evidence rows should read")
            .iter()
            .map(|row| JwtEvidenceRow {
                event_id: row.get(0),
                operation_id: row.get(1),
                actor_user_id: row.get(2),
                actor_issuer: row.get(9),
                actor_kind: row.get(10),
                actor_auth_mode: row.get(11),
                action: row.get(3),
                issuer: row.get(4),
                jti_hash: row.get(5),
                expires_at: row.get(6),
                security_revision: row.get(7),
                committed_at: row.get(8),
            })
            .collect()
    }

    /// Who revoked a JWT, and until when, survives everything the denylist
    /// row does not: an extension by another actor overwrites the row's
    /// actor but adds a second evidence row rather than replacing the
    /// first; a reactivation of a lapsed row is its own row; expiry cleanup
    /// deletes the denylist row and leaves its evidence; and a restart reads
    /// all of it unchanged. Revokes that change nothing, or are refused,
    /// record nothing, and no row carries the raw `jti`.
    #[tokio::test]
    async fn jwt_revocation_evidence_survives_extension_reactivation_and_cleanup() {
        use crate::auth::RevocationStore;
        use crate::storage::JwtRevocationOutcome;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        assert_eq!(
            table_columns(&pool, "jwt_revocation_evidence").await,
            [
                "event_id",
                "operation_id",
                "actor_user_id",
                "action",
                "issuer",
                "jti_hash",
                "expires_at",
                "security_revision",
                "committed_at",
                "actor_kind",
                "actor_auth_mode",
                "actor_issuer"
            ],
            "evidence holds the key, the expiry, the revision and the actor; a new column needs review"
        );
        let issuer = "https://issuer.example";
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-evidence",
            issuer,
        )
        .with_retention_leeway_for_test(1.0);
        let in_seconds = |seconds: u64| {
            (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(seconds))
                .format(&time::format_description::well_known::Rfc3339)
                .expect("rfc3339")
        };
        let revoked = |outcome: JwtRevocationOutcome| match outcome {
            JwtRevocationOutcome::Revoked { security_revision } => security_revision,
            JwtRevocationOutcome::AlreadyRevoked => panic!("the revoke should change the denylist"),
        };

        // An extension by a second actor: the row now names only that
        // actor, and the evidence keeps both. The second is a principal
        // vouched for by its own provider, so the evidence shows the actor's
        // issuer beside, never in place of, the revoked token's.
        let first = revoked(
            store
                .revoke(
                    "jti-extended",
                    Some(&in_seconds(1)),
                    &ChangeActor::system("operator:revoke-jwt"),
                )
                .await
                .expect("revoke"),
        );
        let operator_issuer = "https://operator-idp.example.test";
        let extended = revoked(
            store
                .revoke(
                    "jti-extended",
                    Some(&in_seconds(60)),
                    &ChangeActor::for_test_with_issuer("second-operator", operator_issuer),
                )
                .await
                .expect("extend"),
        );
        assert_eq!(
            store
                .revoke(
                    "jti-extended",
                    Some(&in_seconds(1)),
                    &ChangeActor::system("third-operator")
                )
                .await
                .expect("repeat"),
            JwtRevocationOutcome::AlreadyRevoked
        );
        let extended_digest = store.jti_digest("jti-extended");
        let row_actor: String = pool
            .get()
            .await
            .expect("row checkout")
            .query_one(
                "SELECT actor_user_id FROM greengateway.jwt_revocations WHERE jti_hash = $1",
                &[&extended_digest],
            )
            .await
            .expect("the denylist row")
            .get(0);
        assert_eq!(
            row_actor, "second-operator",
            "the row's actor is overwritten"
        );
        let evidence = jwt_evidence_rows(&pool).await;
        assert_eq!(
            evidence
                .iter()
                .map(|row| (
                    row.actor_user_id.as_str(),
                    row.actor_kind.as_deref(),
                    row.actor_auth_mode.as_deref(),
                    row.actor_issuer.as_deref(),
                    row.security_revision
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "operator:revoke-jwt",
                    Some("system"),
                    Some("system"),
                    None,
                    first
                ),
                (
                    "second-operator",
                    Some("principal"),
                    Some("bearer_token"),
                    Some(operator_issuer),
                    extended
                )
            ],
            "the extension is a second row, and the first actor is kept as system provenance"
        );
        for row in &evidence {
            assert_eq!(row.action, "jwt.revoke");
            assert_eq!(row.issuer, issuer);
            assert_eq!(row.jti_hash, extended_digest);
            assert_ne!(row.event_id, row.operation_id);
        }
        let (Some(first_expiry), Some(extended_expiry)) =
            (evidence[0].expires_at, evidence[1].expires_at)
        else {
            panic!("both revokes carried an expiry: {evidence:?}");
        };
        assert!(
            extended_expiry > first_expiry + 30.0,
            "each row records the expiry the denylist held after its change"
        );
        // Each row is bound to its revoke's outbox row.
        assert_eq!(
            scalar_i64(
                &pool,
                &format!(
                    "SELECT COUNT(*) FROM greengateway.security_outbox \
                     WHERE resource_type = 'jwt_revocation' AND resource_id = '{extended_digest}' \
                       AND revision IN ({first}, {extended})"
                ),
            )
            .await,
            2
        );

        // Refused revokes record nothing.
        let past = (time::OffsetDateTime::now_utc() - std::time::Duration::from_secs(60))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        for (jti, expires_at) in [("jti-stale", Some(past.as_str())), ("  ", None)] {
            store
                .revoke(jti, expires_at, &ChangeActor::system("operator:revoke-jwt"))
                .await
                .expect_err("a refused revoke");
        }
        for actor in [
            ChangeActor::for_test(""),
            ChangeActor::for_test(
                &"a".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_BYTES + 1),
            ),
            ChangeActor::for_test_with_issuer(
                "issuing-operator",
                &"i".repeat(crate::auth::tokens::MAX_TOKEN_CHANGE_ACTOR_ISSUER_BYTES + 1),
            ),
            ChangeActor::service_token_with_issuer_for_test("service-token:token_1", issuer),
        ] {
            let refused = store
                .revoke("jti-unattributed", None, &actor)
                .await
                .expect_err("an unrecordable revoke is refused");
            assert_eq!(refused.kind(), RepositoryErrorKind::InvalidData);
        }
        assert!(!store.is_revoked("jti-unattributed").await.expect("lookup"));
        assert_eq!(jwt_evidence_rows(&pool).await.len(), 2);

        // A row that lapses and is reactivated in place, and one that lapses
        // and is cleaned up: two more rows, and cleanup removes neither.
        let reactivated_first = revoked(
            store
                .revoke(
                    "jti-reactivated",
                    Some(&in_seconds(1)),
                    &ChangeActor::system("operator:revoke-jwt"),
                )
                .await
                .expect("revoke"),
        );
        let cleaned = revoked(
            store
                .revoke(
                    "jti-cleaned",
                    Some(&in_seconds(1)),
                    &ChangeActor::system("operator:revoke-jwt"),
                )
                .await
                .expect("revoke"),
        );
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
        assert!(!store.is_revoked("jti-reactivated").await.expect("lookup"));
        let reactivated = revoked(
            store
                .revoke(
                    "jti-reactivated",
                    None,
                    &ChangeActor::system("reactivating-operator"),
                )
                .await
                .expect("reactivate"),
        );
        assert_eq!(store.cleanup_expired(100).await.expect("cleanup"), 1);
        let cleaned_digest = store.jti_digest("jti-cleaned");
        assert_eq!(
            scalar_i64(
                &pool,
                &format!(
                    "SELECT COUNT(*) FROM greengateway.jwt_revocations \
                     WHERE jti_hash = '{cleaned_digest}'"
                ),
            )
            .await,
            0,
            "cleanup removed the lapsed denylist row"
        );
        let evidence = jwt_evidence_rows(&pool).await;
        let reactivated_digest = store.jti_digest("jti-reactivated");
        assert_eq!(
            evidence
                .iter()
                .map(|row| (
                    row.jti_hash.as_str(),
                    row.actor_user_id.as_str(),
                    row.security_revision,
                    row.expires_at.is_some()
                ))
                .collect::<Vec<_>>(),
            [
                (extended_digest.as_str(), "operator:revoke-jwt", first, true),
                (extended_digest.as_str(), "second-operator", extended, true),
                (
                    reactivated_digest.as_str(),
                    "operator:revoke-jwt",
                    reactivated_first,
                    true
                ),
                (
                    cleaned_digest.as_str(),
                    "operator:revoke-jwt",
                    cleaned,
                    true
                ),
                (
                    reactivated_digest.as_str(),
                    "reactivating-operator",
                    reactivated,
                    false
                ),
            ],
            "every change is a row, the reactivation records its unbounded expiry, \
             and cleanup leaves the evidence of the row it removed"
        );
        let stored = table_json(&pool, "jwt_revocation_evidence")
            .await
            .join("\n");
        for raw in ["jti-extended", "jti-reactivated", "jti-cleaned"] {
            assert!(!stored.contains(raw), "no raw jti in evidence: {stored}");
        }

        // A restart is a new process over the same authority.
        drop(store);
        drop(pool);
        let (_restarted_tokens, restarted_pool) = migrated_service_token_store(&database).await;
        assert_eq!(jwt_evidence_rows(&restarted_pool).await, evidence);
    }

    /// A JWT revoke whose evidence cannot be written fails and leaves
    /// nothing: no denylist row, no outbox row, no revision. It succeeds,
    /// with its one row, once evidence can be written.
    #[tokio::test]
    async fn a_failed_jwt_evidence_insert_rolls_back_the_revoke() {
        use crate::auth::RevocationStore;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-evidence-fault",
            "https://issuer.example",
        );
        const SHARED: &str =
            "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton";
        let shared_before = scalar_i64(&pool, SHARED).await;
        let outbox_before =
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.security_outbox").await;

        let restore = fail_inserts_into(&pool, "jwt_revocation_evidence").await;
        let refused = store
            .revoke(
                "jti-faulted",
                None,
                &ChangeActor::system("operator:revoke-jwt"),
            )
            .await
            .expect_err("a revoke whose evidence cannot commit must fail");
        assert_eq!(refused.kind(), RepositoryErrorKind::Internal, "{refused}");
        pool.get()
            .await
            .expect("failure trigger cleanup checkout")
            .batch_execute(&restore)
            .await
            .expect("failure trigger should drop");

        assert!(!store.is_revoked("jti-faulted").await.expect("lookup"));
        assert_eq!(
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.jwt_revocations").await,
            0
        );
        assert_eq!(
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.security_outbox").await,
            outbox_before
        );
        assert_eq!(scalar_i64(&pool, SHARED).await, shared_before);
        assert!(jwt_evidence_rows(&pool).await.is_empty());

        let outcome = store
            .revoke(
                "jti-faulted",
                None,
                &ChangeActor::system("operator:revoke-jwt"),
            )
            .await
            .expect("the revoke commits once evidence can be written");
        assert_eq!(
            outcome,
            crate::storage::JwtRevocationOutcome::Revoked {
                security_revision: shared_before + 1
            },
            "the aborted attempt consumed no revision"
        );
        let evidence = jwt_evidence_rows(&pool).await;
        assert_eq!(evidence.len(), 1, "{evidence:?}");
        assert_eq!(evidence[0].security_revision, shared_before + 1);
        assert_eq!(evidence[0].expires_at, None);
    }

    /// The JWT revocation's evidence, outbox and journal rows, and the
    /// shared security revision, as the natural-key tests compare them.
    async fn jwt_revocation_footprint(pool: &deadpool_postgres::Pool) -> [i64; 4] {
        [
            scalar_i64(
                pool,
                "SELECT COUNT(*) FROM greengateway.jwt_revocation_evidence",
            )
            .await,
            scalar_i64(
                pool,
                "SELECT COUNT(*) FROM greengateway.security_outbox \
                 WHERE resource_type = 'jwt_revocation'",
            )
            .await,
            scalar_i64(
                pool,
                "SELECT COUNT(*) FROM greengateway.authority_event_journal \
                 WHERE source = 'jwt_revocation_evidence'",
            )
            .await,
            scalar_i64(
                pool,
                "SELECT last_revision FROM greengateway.security_revision_state WHERE singleton",
            )
            .await,
        ]
    }

    /// `gateway revoke-jwt` has no caller key: it is reconciled by its
    /// natural key, the issuer-scoped JTI digest (issue #425). Characterizes
    /// behaviour that predates this test: repeating a revoke that is still
    /// effective -- the same expiry, an earlier one, or any expiry or none
    /// over an unbounded entry -- reports `AlreadyRevoked` and records no
    /// second evidence row, outbox row or journal entry, and spends no
    /// shared security revision.
    #[tokio::test]
    async fn repeating_an_effective_jwt_revoke_records_no_second_evidence_row() {
        use crate::storage::JwtRevocationOutcome;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-repeat",
            "https://issuer.example",
        );
        let actor = ChangeActor::system("operator:revoke-jwt");
        let in_seconds = |seconds: u64| {
            (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(seconds))
                .format(&time::format_description::well_known::Rfc3339)
                .expect("rfc3339")
        };
        let bounded = in_seconds(600);
        let earlier = in_seconds(300);
        for (jti, expires_at) in [
            ("jti-bounded", Some(bounded.as_str())),
            ("jti-unbounded", None),
        ] {
            assert!(
                matches!(
                    store
                        .revoke(jti, expires_at, &actor)
                        .await
                        .expect("the first revoke"),
                    JwtRevocationOutcome::Revoked { .. }
                ),
                "{jti}"
            );
        }
        let after_first = jwt_revocation_footprint(&pool).await;
        assert_eq!(after_first[..3], [2, 2, 2], "one row of each per revoke");

        for (jti, expires_at) in [
            ("jti-bounded", Some(bounded.as_str())),
            ("jti-bounded", Some(earlier.as_str())),
            ("jti-unbounded", None),
            ("jti-unbounded", Some(bounded.as_str())),
        ] {
            assert_eq!(
                store
                    .revoke(jti, expires_at, &ChangeActor::system("another-operator"))
                    .await
                    .expect("the repeat"),
                JwtRevocationOutcome::AlreadyRevoked,
                "{jti} {expires_at:?}"
            );
        }
        assert_eq!(
            jwt_revocation_footprint(&pool).await,
            after_first,
            "a repeat of an effective revoke records nothing and spends no revision"
        );
        assert_eq!(
            jwt_evidence_rows(&pool)
                .await
                .iter()
                .map(|row| row.actor_user_id.as_str())
                .collect::<Vec<_>>(),
            ["operator:revoke-jwt", "operator:revoke-jwt"],
            "the evidence still names only the revokes that changed the denylist"
        );
    }

    /// The other half of the natural-key reconciliation: a repeat that
    /// extends the entry -- a later expiry, then no expiry -- changes the
    /// denylist (`ON CONFLICT ... DO UPDATE`) and records exactly one more
    /// evidence row, outbox row and journal entry each time, at the next
    /// shared security revision. Characterizes behaviour that predates this
    /// test; the reactivation of an expired entry is covered by
    /// `jwt_revocation_evidence_survives_extension_reactivation_and_cleanup`.
    #[tokio::test]
    async fn extending_a_jwt_revocation_records_exactly_one_more_evidence_row() {
        use crate::storage::JwtRevocationOutcome;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_tokens, pool) = migrated_service_token_store(&database).await;
        let store = crate::storage::PostgresJwtRevocationStore::new(
            pool.clone(),
            "deploy-jwt-extend",
            "https://issuer.example",
        );
        let actor = ChangeActor::system("operator:revoke-jwt");
        let in_seconds = |seconds: u64| {
            (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(seconds))
                .format(&time::format_description::well_known::Rfc3339)
                .expect("rfc3339")
        };
        let first = in_seconds(300);
        let later = in_seconds(600);
        let mut expected = None;
        for (step, expires_at) in [Some(first.as_str()), Some(later.as_str()), None]
            .into_iter()
            .enumerate()
        {
            let before = jwt_revocation_footprint(&pool).await;
            let outcome = store
                .revoke("jti-extended", expires_at, &actor)
                .await
                .expect("the revoke or its extension");
            assert_eq!(
                outcome,
                JwtRevocationOutcome::Revoked {
                    security_revision: before[3] + 1
                },
                "step {step}"
            );
            let after = jwt_revocation_footprint(&pool).await;
            assert_eq!(
                after,
                [before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1],
                "step {step}: exactly one more row of each"
            );
            expected = Some(after);
        }
        assert_eq!(
            store
                .revoke("jti-extended", None, &actor)
                .await
                .expect("the repeat"),
            JwtRevocationOutcome::AlreadyRevoked,
            "an unbounded entry cannot be extended further"
        );
        assert_eq!(Some(jwt_revocation_footprint(&pool).await), expected);
        let evidence = jwt_evidence_rows(&pool).await;
        assert_eq!(
            evidence
                .iter()
                .map(|row| row.expires_at.is_some())
                .collect::<Vec<_>>(),
            [true, true, false],
            "each row records the expiry the denylist held after its change"
        );
        assert!(evidence[1].expires_at > evidence[0].expires_at);
        assert_eq!(
            scalar_i64(&pool, "SELECT COUNT(*) FROM greengateway.jwt_revocations").await,
            1,
            "one denylist entry, extended in place"
        );
    }

    /// A verify that lands after a revoke reports Revoked and writes
    /// nothing: last_used_at is exactly what it was before the revoke.
    #[tokio::test]
    async fn a_verify_after_revoke_cannot_touch_the_revoked_row() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, _pool) = migrated_service_token_store(&database).await;
        let created = store
            .create(
                token_request(&["a"]),
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create");
        assert!(matches!(
            store
                .verify(&created.plaintext_token)
                .await
                .expect("verify"),
            TokenVerification::Valid(_)
        ));
        let before = store
            .get_by_id(&created.record.id)
            .await
            .expect("get")
            .expect("exists");
        assert!(before.last_used_at.is_some());
        store
            .revoke(
                &created.record.id,
                &ChangeActor::for_test("contract-revoker"),
            )
            .await
            .expect("revoke");

        assert_eq!(
            store
                .verify(&created.plaintext_token)
                .await
                .expect("verify"),
            TokenVerification::Invalid(TokenVerificationFailure::Revoked)
        );
        let after = store
            .get_by_id(&created.record.id)
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(
            after.last_used_at, before.last_used_at,
            "a revoked row is never written by a verify"
        );
        // And an expired token is judged by the database clock.
        let expired = store
            .create(
                CreateTokenRequest {
                    name: None,
                    expires_at: Some("2000-01-01T00:00:00Z".to_owned()),
                    ..token_request(&["a"])
                },
                &ChangeActor::for_test("creating-admin"),
            )
            .await
            .expect("create expired");
        assert_eq!(
            store
                .verify(&expired.plaintext_token)
                .await
                .expect("verify"),
            TokenVerification::Invalid(TokenVerificationFailure::Expired)
        );
        let touched = store
            .touch_last_used(&expired.record.id)
            .await
            .expect("touch")
            .expect("exists");
        assert!(
            touched.last_used_at.is_none(),
            "touch never writes an expired row"
        );
    }

    static TEST_DIFF_SUMMARY: std::sync::LazyLock<Value> =
        std::sync::LazyLock::new(|| json!({ "action": "test_commit" }));

    fn commit_request<'a>(
        precondition: PolicyCommitPrecondition,
        policy: &'a Policy,
        actor: &'a str,
    ) -> PolicyCommitRequest<'a> {
        PolicyCommitRequest {
            precondition,
            candidate: policy,
            change: crate::storage::DocumentChange::test_policy(actor),
            diff_summary: &TEST_DIFF_SUMMARY,
        }
    }

    fn policy_with_role(id: &str, role: &str) -> Policy {
        contract_policy_variant(id, role)
    }

    fn contract_policy_variant(id: &str, role: &str) -> Policy {
        Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "id": id,
            "default_action": "deny",
            "roles": {
                role: { "permissions": ["data:read"] }
            }
        }))
        .expect("test policy should validate")
    }

    async fn count_rows(pool: &deadpool_postgres::Pool, table: &str) -> i64 {
        let client = pool.get().await.expect("count checkout");
        let row = client
            .query_one(&format!("SELECT count(*) FROM greengateway.{table}"), &[])
            .await
            .expect("count query");
        row.get(0)
    }

    #[tokio::test]
    async fn policy_control_plane_initialize_commits_version_revision_and_outbox_atomically() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;

        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("initial revision read"),
            0
        );
        assert!(
            PolicyControlPlane::active(&*store)
                .await
                .expect("initial active read")
                .is_none(),
            "an unmigrated deployment has no active policy"
        );

        let initial = policy_with_role("policy-a", "reader");
        let active = PolicyControlPlane::commit(
            &*store,
            commit_request(PolicyCommitPrecondition::Initialize, &initial, "op-1"),
        )
        .await
        .expect("initialize should commit");
        assert_eq!(active.security_revision, 1);
        assert_eq!(active.policy, initial);
        assert_eq!(
            PolicyControlPlane::active(&*store)
                .await
                .expect("active read after initialize")
                .map(|active| (active.version, active.security_revision)),
            Some((active.version, 1))
        );
        assert_eq!(
            count_rows(&pool, "policy_documents").await,
            1,
            "one immutable version"
        );
        assert_eq!(count_rows(&pool, "policy_active").await, 1);
        assert_eq!(
            count_rows(&pool, "security_outbox").await,
            1,
            "the outbox row commits with the mutation"
        );

        // A second Initialize loses: exactly one initialization exists.
        let result = PolicyControlPlane::commit(
            &*store,
            commit_request(PolicyCommitPrecondition::Initialize, &initial, "op-2"),
        )
        .await;
        assert_eq!(result.err(), Some(PolicyCommitError::PreconditionFailed));
        assert_eq!(count_rows(&pool, "policy_documents").await, 1);

        // A commit with the wrong expected ETag is a 412-shaped rejection
        // that writes nothing.
        let stale = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: "\"sha256:stale\"".to_owned(),
                },
                &policy_with_role("policy-b", "reader"),
                "op-3",
            ),
        )
        .await;
        assert_eq!(stale.err(), Some(PolicyCommitError::PreconditionFailed));
        assert_eq!(count_rows(&pool, "policy_documents").await, 1);
        assert_eq!(count_rows(&pool, "security_outbox").await, 1);
        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("revision after rejects"),
            1,
            "a rejected precondition must not consume a revision"
        );

        // A correct expected ETag wins: new version, revision 2, outbox 2.
        let second = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected { etag: active.etag },
                &policy_with_role("policy-b", "writer"),
                "op-4",
            ),
        )
        .await
        .expect("second commit should win");
        assert_eq!(second.security_revision, 2);
        assert!(second.version > active.version);
        assert_eq!(count_rows(&pool, "policy_documents").await, 2);
        assert_eq!(count_rows(&pool, "security_outbox").await, 2);

        // The outbox records the revision, resource, and version pair --
        // identifiers and revisions only.
        let entries = store.outbox_after(0, 10).await.expect("outbox should read");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].revision, 1);
        assert_eq!(entries[0].resource_type, "policy");
        assert_eq!(entries[0].from_version, None);
        assert_eq!(entries[0].to_version, active.version);
        assert_eq!(entries[1].revision, 2);
        assert_eq!(entries[1].from_version, Some(active.version));
        assert_eq!(entries[1].to_version, second.version);
    }

    #[tokio::test]
    async fn policy_control_plane_concurrent_same_etag_commits_produce_exactly_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        // Two store instances on separate pools: two writers as two
        // replicas would be, racing the same expected ETag.
        let (store_a, _pool_a) = migrated_policy_store(&database).await;
        let (store_b, pool_b) = migrated_policy_store(&database).await;

        let initial = policy_with_role("race-base", "reader");
        let active = PolicyControlPlane::commit(
            &*store_a,
            commit_request(PolicyCommitPrecondition::Initialize, &initial, "op-1"),
        )
        .await
        .expect("initialize should commit");

        let candidate_a = policy_with_role("race-a", "reader");
        let candidate_b = policy_with_role("race-b", "writer");
        let etag = active.etag.clone();
        let (result_a, result_b) = tokio::join!(
            PolicyControlPlane::commit(
                &*store_a,
                commit_request(
                    PolicyCommitPrecondition::Expected { etag: etag.clone() },
                    &candidate_a,
                    "replica-a"
                )
            ),
            PolicyControlPlane::commit(
                &*store_b,
                commit_request(
                    PolicyCommitPrecondition::Expected { etag: etag.clone() },
                    &candidate_b,
                    "replica-b"
                )
            )
        );
        let winners = [result_a, result_b]
            .into_iter()
            .filter(|result| result.is_ok())
            .count();
        assert_eq!(winners, 1, "exactly one of the racing writers wins");
        // And exactly one new document/revision/outbox row exist: the
        // loser's transaction wrote nothing.
        assert_eq!(count_rows(&pool_b, "policy_documents").await, 2);
        assert_eq!(count_rows(&pool_b, "security_outbox").await, 2);
        assert_eq!(
            store_a
                .revision_source()
                .current()
                .await
                .expect("revision after race"),
            2
        );
    }

    #[tokio::test]
    async fn policy_control_plane_concurrent_initializers_produce_exactly_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store_a, pool) = migrated_policy_store(&database).await;
        let (store_b, _pool_b) = migrated_policy_store(&database).await;

        let candidate_a = policy_with_role("init-a", "reader");
        let candidate_b = policy_with_role("init-b", "writer");
        let (result_a, result_b) = tokio::join!(
            PolicyControlPlane::commit(
                &*store_a,
                commit_request(
                    PolicyCommitPrecondition::Initialize,
                    &candidate_a,
                    "replica-a"
                )
            ),
            PolicyControlPlane::commit(
                &*store_b,
                commit_request(
                    PolicyCommitPrecondition::Initialize,
                    &candidate_b,
                    "replica-b"
                )
            )
        );
        let winners = [result_a, result_b]
            .into_iter()
            .filter(|result| result.is_ok())
            .count();
        assert_eq!(winners, 1, "a deployment is initialized exactly once");
        assert_eq!(count_rows(&pool, "policy_active").await, 1);
        assert_eq!(count_rows(&pool, "policy_documents").await, 1);
        assert_eq!(count_rows(&pool, "security_outbox").await, 1);
    }

    #[tokio::test]
    async fn policy_control_plane_aborted_commit_writes_nothing() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;

        let initial = policy_with_role("abort-base", "reader");
        let active = PolicyControlPlane::commit(
            &*store,
            commit_request(PolicyCommitPrecondition::Initialize, &initial, "op-1"),
        )
        .await
        .expect("initialize should commit");

        // Drive the commit transaction's real statements on a raw
        // connection and roll back: the new immutable document, the
        // reserved revision, the pointer advance, and the outbox row all
        // roll back together, and the revision counter does not consume
        // the aborted reservation.
        let client = pool.get().await.expect("raw checkout");
        client
            .batch_execute("BEGIN")
            .await
            .expect("abort txn should begin");
        client
            .execute(
                "SELECT active_version, document_etag FROM greengateway.policy_active \
                 WHERE singleton FOR UPDATE",
                &[],
            )
            .await
            .expect("abort txn should lock");
        client
            .execute(
                r#"
                INSERT INTO greengateway.policy_documents (
                    actor_user_id, diff_summary, document, document_etag
                )
                VALUES ('abort-op', '{}'::jsonb, '{}'::jsonb, '"sha256:abort"')
                "#,
                &[],
            )
            .await
            .expect("abort document should insert");
        client
            .execute(
                "UPDATE greengateway.security_revision_state \
                 SET last_revision = last_revision + 1 WHERE singleton",
                &[],
            )
            .await
            .expect("abort revision should reserve");
        client
            .batch_execute("ROLLBACK")
            .await
            .expect("abort txn should roll back");
        drop(client);

        assert_eq!(
            count_rows(&pool, "policy_documents").await,
            1,
            "the aborted document must not exist"
        );
        assert_eq!(count_rows(&pool, "security_outbox").await, 1);
        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("revision after abort"),
            active.security_revision,
            "an aborted commit must not consume a revision"
        );
        let still_active = PolicyControlPlane::active(&*store)
            .await
            .expect("active read");
        assert_eq!(
            still_active.expect("active row persists").version,
            active.version
        );
    }

    #[tokio::test]
    async fn policy_control_plane_active_fails_closed_on_a_tampered_etag() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;

        let initial = policy_with_role("tamper-base", "reader");
        PolicyControlPlane::commit(
            &*store,
            commit_request(PolicyCommitPrecondition::Initialize, &initial, "op-1"),
        )
        .await
        .expect("initialize should commit");

        let client = pool.get().await.expect("tamper checkout");
        client
            .execute(
                "UPDATE greengateway.policy_active SET document_etag = '\"sha256:lie\"'",
                &[],
            )
            .await
            .expect("tamper should apply");
        drop(client);

        let error = PolicyControlPlane::active(&*store)
            .await
            .expect_err("a mismatched ETag must fail closed");
        assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
        // The commit path performs the same self-consistency check inside
        // its transaction, so a tampered pointer refuses mutations instead
        // of being silently healed by the next writer (a defect this test
        // caught in review: the first version verified the ETag only on
        // the read path).
        let commit_error = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: "\"sha256:lie\"".to_owned(),
                },
                &policy_with_role("tamper-next", "reader"),
                "op-2",
            ),
        )
        .await
        .expect_err("commit over a tampered pointer must fail closed");
        assert_eq!(
            commit_error,
            PolicyCommitError::Store(RepositoryError::new(
                RepositoryErrorKind::InvalidData,
                "policy_commit"
            )),
            "store errors classify without leaking query values: {commit_error}"
        );
    }

    // ------------------------------------------------------------------
    // Policy change approvals
    // ------------------------------------------------------------------

    struct PostgresApprovalBackdoor {
        pool: deadpool_postgres::Pool,
    }

    #[async_trait::async_trait]
    impl super::PolicyApprovalBackdoor for PostgresApprovalBackdoor {
        async fn expire(&self, approval_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_approvals
                     SET created_at = created_at - interval '2 hours',
                         expires_at = expires_at - interval '2 hours'
                     WHERE approval_id = $1",
                    &[&approval_id],
                )
                .await
                .expect("expire");
            assert_eq!(changed, 1);
        }

        async fn tamper(&self, approval_id: &str) {
            let other = serde_json::to_string(&super::contract_policy("tampered")).expect("JSON");
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_approvals SET candidate_json = $2
                     WHERE approval_id = $1",
                    &[&approval_id, &other],
                )
                .await
                .expect("tamper");
            assert_eq!(changed, 1);
        }
    }

    #[tokio::test]
    async fn postgres_policy_approval_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;
        let approvals = store
            .approval_store()
            .with_limits(super::CONTRACT_APPROVAL_LIMITS);
        super::policy_approval_store_contract(
            &approvals,
            &PostgresApprovalBackdoor { pool: pool.clone() },
        )
        .await;

        // An approval is not authority: nothing above advanced the security
        // revision or wrote the outbox.
        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("revision read"),
            0
        );
        assert_eq!(count_rows(&pool, "security_outbox").await, 0);
    }

    // ------------------------------------------------------------------
    // Policy drafts (issue #243, slice 9)
    // ------------------------------------------------------------------

    struct PostgresDraftBackdoor {
        pool: deadpool_postgres::Pool,
    }

    #[async_trait::async_trait]
    impl super::PolicyDraftBackdoor for PostgresDraftBackdoor {
        async fn expire(&self, draft_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_drafts
                     SET created_at = c.now - interval '2 hours',
                         updated_at = c.now - interval '2 hours',
                         expires_at = c.now - interval '1 second'
                     FROM (SELECT clock_timestamp() AS now) c
                     WHERE draft_id = $1",
                    &[&draft_id],
                )
                .await
                .expect("expire draft");
            assert_eq!(changed, 1);
        }

        async fn tamper(&self, draft_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_drafts
                     SET candidate_etag = '\"sha256:' || repeat('0', 64) || '\"'
                     WHERE draft_id = $1",
                    &[&draft_id],
                )
                .await
                .expect("tamper draft");
            assert_eq!(changed, 1);
        }

        async fn write_without_pin(&self, draft_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_drafts SET revision = revision + 1
                     WHERE draft_id = $1",
                    &[&draft_id],
                )
                .await
                .expect("unpinned write");
            assert_eq!(changed, 1);
        }

        async fn tamper_pin(&self, draft_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_drafts
                     SET resource_snapshot_json = '{\"complete\":true}'
                     WHERE draft_id = $1",
                    &[&draft_id],
                )
                .await
                .expect("tamper pin");
            assert_eq!(changed, 1);
        }
    }

    #[tokio::test]
    async fn postgres_policy_draft_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;
        let drafts = store
            .draft_store()
            .with_limits(super::CONTRACT_DRAFT_LIMITS);

        super::policy_draft_store_contract(&drafts, &PostgresDraftBackdoor { pool: pool.clone() })
            .await;

        // Drafts are workspace, not authority: nothing above advanced the
        // security revision or wrote the outbox.
        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("revision read"),
            0
        );
        assert_eq!(count_rows(&pool, "security_outbox").await, 0);
    }

    /// Migration 22's constraints refuse rows no gateway path writes, so a
    /// store defect or an out-of-band edit cannot plant one.
    #[tokio::test]
    async fn policy_drafts_table_refuses_rows_the_store_never_writes() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_policy_store(&database).await;
        let client = pool.get().await.expect("checkout");
        let etag = format!("\"sha256:{}\"", "a".repeat(64));
        let id = format!("pd_{}", "b".repeat(32));
        let insert = |draft_id: String,
                      subject: String,
                      base_etag: String,
                      candidate_json: String,
                      expires: &'static str| {
            format!(
                "INSERT INTO greengateway.policy_drafts (
                     draft_id, owner_issuer, owner_subject, revision, base_etag,
                     candidate_json, candidate_etag, created_at, updated_at, expires_at
                 ) VALUES (
                     '{draft_id}', '', '{subject}', 1, '{base_etag}', '{candidate_json}',
                     '{etag}', now(), now(), {expires}
                 )"
            )
        };
        let valid = insert(
            id.clone(),
            "operator".to_owned(),
            etag.clone(),
            "{}".to_owned(),
            "now() + interval '1 hour'",
        );
        for refused in [
            insert(
                "pd_NOT-HEX".to_owned(),
                "operator".to_owned(),
                etag.clone(),
                "{}".to_owned(),
                "now() + interval '1 hour'",
            ),
            insert(
                id.clone(),
                String::new(),
                etag.clone(),
                "{}".to_owned(),
                "now() + interval '1 hour'",
            ),
            insert(
                id.clone(),
                "operator".to_owned(),
                "W/\"weak\"".to_owned(),
                "{}".to_owned(),
                "now() + interval '1 hour'",
            ),
            insert(
                id.clone(),
                "operator".to_owned(),
                etag.clone(),
                "x".repeat(1024 * 1024 + 1),
                "now() + interval '1 hour'",
            ),
            insert(
                id.clone(),
                "operator".to_owned(),
                etag.clone(),
                "{}".to_owned(),
                "now()",
            ),
        ] {
            let error = client
                .batch_execute(&refused)
                .await
                .expect_err("the row must be refused");
            assert_eq!(
                error.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
                "{error}"
            );
        }
        client
            .batch_execute(&valid)
            .await
            .expect("a well-formed row is accepted");
    }

    // ------------------------------------------------------------------
    // Policy analysis suppressions (issue #243, slice 15)
    // ------------------------------------------------------------------

    struct PostgresSuppressionBackdoor {
        pool: deadpool_postgres::Pool,
    }

    #[async_trait::async_trait]
    impl super::AnalysisSuppressionBackdoor for PostgresSuppressionBackdoor {
        async fn expire(&self, suppression_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_analysis_suppressions
                     SET created_at = c.now - interval '2 hours',
                         expires_at = c.now - interval '1 second'
                     FROM (SELECT clock_timestamp() AS now) c
                     WHERE suppression_id = $1",
                    &[&suppression_id],
                )
                .await
                .expect("expire suppression");
            assert_eq!(changed, 1);
        }

        async fn tamper(&self, suppression_id: &str) {
            // An ideographic space passes the table's own checks, and is not
            // a reason a gateway path writes.
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_analysis_suppressions
                     SET reason = chr(12288)
                     WHERE suppression_id = $1",
                    &[&suppression_id],
                )
                .await
                .expect("tamper suppression");
            assert_eq!(changed, 1);
        }
    }

    #[tokio::test]
    async fn postgres_analysis_suppression_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;
        let suppressions = store
            .analysis_suppression_store()
            .with_limits(super::CONTRACT_SUPPRESSION_LIMITS);

        super::analysis_suppression_store_contract(
            &suppressions,
            &PostgresSuppressionBackdoor { pool: pool.clone() },
        )
        .await;

        // Suppressions are review state, not authority: nothing above
        // advanced the security revision or wrote the outbox.
        assert_eq!(
            store
                .revision_source()
                .current()
                .await
                .expect("revision read"),
            0
        );
        assert_eq!(count_rows(&pool, "security_outbox").await, 0);
    }

    /// Migration 31's constraints refuse rows no gateway path writes, so a
    /// store defect or an out-of-band edit cannot plant one.
    #[tokio::test]
    async fn policy_analysis_suppressions_table_refuses_rows_the_store_never_writes() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (_store, pool) = migrated_policy_store(&database).await;
        let client = pool.get().await.expect("checkout");
        let digest = format!("sha256:{}", "a".repeat(64));
        let etag = format!("\"{digest}\"");
        let id = format!("pas_{}", "b".repeat(32));
        let row = |column: &str, value: &str| {
            let mut values = vec![
                ("suppression_id", format!("'{id}'")),
                ("revision", "1".to_owned()),
                ("fingerprint", format!("'{digest}'")),
                ("code", "'rule_shadowed'".to_owned()),
                ("reason", "'reviewed'".to_owned()),
                ("actor_issuer", "''".to_owned()),
                ("actor_subject", "'reviewer'".to_owned()),
                ("policy_etag", format!("'{etag}'")),
                ("policy_semantic_digest", "NULL".to_owned()),
                ("resource_snapshot_digest", format!("'{digest}'")),
                ("created_at", "now()".to_owned()),
                ("expires_at", "now() + interval '1 hour'".to_owned()),
                ("withdrawn_at", "NULL".to_owned()),
            ];
            for (name, current) in &mut values {
                if *name == column {
                    *current = value.to_owned();
                }
            }
            format!(
                "INSERT INTO greengateway.policy_analysis_suppressions ({}) VALUES ({})",
                values
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
                    .join(", "),
                values
                    .iter()
                    .map(|(_, value)| value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        for (column, value) in [
            ("suppression_id", "'pas_NOT-HEX'"),
            ("revision", "3"),
            ("revision", "2"),
            ("fingerprint", "'sha256:short'"),
            ("code", "'Rule Shadowed'"),
            ("reason", "''"),
            ("reason", "'   '"),
            ("reason", "chr(10)"),
            ("reason", "repeat('r', 513)"),
            ("actor_subject", "''"),
            ("policy_etag", "'W/\"weak\"'"),
            ("policy_semantic_digest", "'sha256:short'"),
            ("resource_snapshot_digest", "'not-a-digest'"),
            ("expires_at", "now()"),
            ("expires_at", "now() + interval '91 days'"),
            ("withdrawn_at", "now() + interval '2 hours'"),
        ] {
            let error = client
                .batch_execute(&row(column, value))
                .await
                .expect_err("the row must be refused");
            assert_eq!(
                error.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
                "{column} = {value}: {error}"
            );
        }
        client
            .batch_execute(&row("revision", "1"))
            .await
            .expect("a well-formed row is accepted");
    }

    #[tokio::test]
    async fn policy_history_contract_on_postgres_matches_the_standalone_shape() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, _pool) = migrated_policy_store(&database).await;

        // Three commits: the immutable documents double as the history.
        let mut etag = None;
        for index in 0..3 {
            let policy = policy_with_role(&format!("history-{index}"), "reader");
            let precondition = match etag.clone() {
                Some(etag) => PolicyCommitPrecondition::Expected { etag },
                None => PolicyCommitPrecondition::Initialize,
            };
            etag = Some(
                PolicyControlPlane::commit(&*store, commit_request(precondition, &policy, "op"))
                    .await
                    .expect("history commit should win")
                    .etag,
            );
        }

        let history = store.as_ref() as &dyn PolicyHistory;
        let page = history
            .list_versions(&PolicyHistoryListFilters {
                limit: 2,
                cursor: None,
                include_policy: false,
            })
            .await
            .expect("first page");
        assert_eq!(page.versions.len(), 2);
        assert!(page.next_cursor.is_some());
        assert!(
            page.versions.iter().all(|version| version.policy.is_none()),
            "include_policy=false must omit snapshots"
        );
        // Newest-first.
        assert!(page.versions[0].version > page.versions[1].version);
        assert_eq!(page.versions[0].actor_user_id, "op");

        let second = history
            .list_versions(&PolicyHistoryListFilters {
                limit: 2,
                cursor: page.next_cursor.clone(),
                include_policy: true,
            })
            .await
            .expect("second page");
        assert_eq!(second.versions.len(), 1);
        assert!(second.next_cursor.is_none());
        let snapshot = second.versions[0]
            .policy
            .as_ref()
            .expect("include_policy=true returns the snapshot");
        assert_eq!(snapshot.id.as_deref(), Some("history-0"));

        // Detail reads return the exact stored snapshot.
        let detail = history
            .get_version(page.versions[0].version)
            .await
            .expect("detail read")
            .expect("version exists");
        assert_eq!(
            detail.policy.as_ref().and_then(|policy| policy.id.clone()),
            Some("history-2".to_owned()),
            "the newest version is the last committed document"
        );

        // Bad cursors are caller errors, not store failures.
        let bad = history
            .list_versions(&PolicyHistoryListFilters {
                limit: 2,
                cursor: Some("0".to_owned()),
                include_policy: false,
            })
            .await
            .expect_err("non-positive cursor must be rejected");
        assert_eq!(bad.invalid_parameter_name(), Some("cursor"));

        // History appends outside a commit transaction are refused.
        let append = history
            .append_version("op", &json!({}), &policy_with_role("no-append", "reader"))
            .await
            .expect_err("cluster history is transactional only");
        assert_eq!(append.kind(), RepositoryErrorKind::Internal);
    }

    #[tokio::test]
    async fn postgres_audit_overlapping_retries_keep_the_stream_contiguous() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;

        // The at-least-once shape the contract performs on audit_events,
        // asserted here on the STREAM: a batch, then an overlapping retry
        // that carries the committed id plus a new one. The already-
        // streamed id must consume no position (an adversarial review
        // falsified an earlier append that assigned row_number() over all
        // input ids before ON CONFLICT skipped them, gapping the stream
        // permanently at 2).
        store
            .insert_events(&[contract_event("overlap-a", "audit.overlap", json!({}))])
            .await
            .expect("first batch should commit");
        store
            .insert_events(&[
                contract_event("overlap-a", "audit.overlap", json!({})),
                contract_event("overlap-b", "audit.overlap", json!({})),
            ])
            .await
            .expect("overlapping retry should commit");

        let walked = store
            .stream_after(0, 100)
            .await
            .expect("stream should walk");
        assert_eq!(
            walked
                .iter()
                .map(|(position, event)| (*position, event.event_id.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, "overlap-a"), (2, "overlap-b")],
            "an overlapping retry must not consume a position for an already-streamed id"
        );
        assert_eq!(store.stream_head().await.expect("head"), 2);
    }

    #[tokio::test]
    async fn postgres_audit_stream_positions_are_commit_ordered() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;

        // Six concurrent batches of three events. Whatever interleaving the
        // pool allows, the stream must come out contiguous: every position
        // from 1 to 18 exactly once, because position assignment and commit
        // are serialized together by the transaction-scoped advisory lock.
        const BATCHES: usize = 6;
        const PER_BATCH: usize = 3;
        let batches: Vec<Vec<AuditEvent>> = (0..BATCHES)
            .map(|batch| {
                (0..PER_BATCH)
                    .map(|index| {
                        contract_event(
                            &format!("race-{batch}-{index}"),
                            "audit.race",
                            json!({ "status": 200 }),
                        )
                    })
                    .collect()
            })
            .collect();
        let futures: Vec<_> = batches
            .iter()
            .map(|events| store.insert_events(events))
            .collect();
        futures_util::future::try_join_all(futures)
            .await
            .expect("every racing batch should commit");

        let head = store.stream_head().await.expect("head should read");
        assert_eq!(head, (BATCHES * PER_BATCH) as i64);

        let walked = store
            .stream_after(0, 1000)
            .await
            .expect("stream should walk");
        assert_eq!(walked.len(), BATCHES * PER_BATCH);
        let positions: Vec<i64> = walked.iter().map(|(position, _)| *position).collect();
        let expected: Vec<i64> = (1..=(BATCHES * PER_BATCH) as i64).collect();
        assert_eq!(
            positions, expected,
            "commit-ordered positions must be contiguous with no gaps or duplicates"
        );
        // Each event appears exactly once in the stream.
        let mut ids: Vec<&str> = walked
            .iter()
            .map(|(_, event)| event.event_id.as_str())
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), BATCHES * PER_BATCH);
    }

    #[tokio::test]
    async fn postgres_audit_aborted_batch_leaves_no_stream_hole() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;

        // A committed batch first, so the stream has a position.
        store
            .insert_events(&[contract_event("abort-before", "audit.abort", json!({}))])
            .await
            .expect("setup batch should commit");

        // An aborted batch: the exact statements the store's append
        // protocol runs (advisory lock, then the counter-reserving CTE
        // append), driven on a raw connection and rolled back. The
        // rollback must release the reservation leaving no row and, since
        // the counter update rolls back with the transaction, no consumed
        // position -- the next committed batch reuses the number. Driving
        // the real statement (not a hand-rolled approximation) is
        // load-bearing: the PR-6 review noted the earlier hand-rolled
        // version tested the replaced protocol, not this one.
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-audit-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("raw connection should establish");
        let client = foundation.pool().get().await.expect("raw checkout");
        client
            .batch_execute("BEGIN")
            .await
            .expect("abort batch should begin");
        client
            .execute(
                "INSERT INTO greengateway.audit_events (\
                     event_id, event_type, occurred_at, schema_version, request_id, \
                     source_ip, payload_json\
                 ) VALUES ('abort-mid', 'audit.abort', now(), '0.2.0', 'r', 'ip', '{}'::jsonb)",
                &[],
            )
            .await
            .expect("abort batch event insert should run");
        client
            .execute(
                &format!("SELECT pg_advisory_xact_lock({})", *super_db_key()),
                &[],
            )
            .await
            .expect("abort batch lock should be taken");
        // The real reservation CTE: pending anti-join, counter UPDATE with
        // RETURNING, assignment, INSERT -- identical in shape to
        // APPEND_STREAM_SQL so the rollback exercises the reservation.
        client
            .execute(
                r#"
                WITH pending AS (
                    SELECT batch.event_id
                    FROM UNNEST(ARRAY['abort-mid']::text[]) AS batch(event_id)
                    WHERE NOT EXISTS (
                        SELECT 1 FROM greengateway.audit_stream s
                        WHERE s.event_id = batch.event_id
                    )
                ),
                reserved AS (
                    UPDATE greengateway.audit_stream_state
                    SET last_position = last_position + (SELECT count(*) FROM pending)
                    WHERE singleton
                    RETURNING last_position - (SELECT count(*) FROM pending) AS base_position
                ),
                assigned AS (
                    SELECT reserved.base_position
                           + row_number() OVER (ORDER BY pending.event_id) AS position,
                           pending.event_id
                    FROM pending CROSS JOIN reserved
                )
                INSERT INTO greengateway.audit_stream (position, event_id)
                SELECT position, event_id FROM assigned
                ON CONFLICT (event_id) DO NOTHING
                "#,
                &[],
            )
            .await
            .expect("abort batch stream append should run");
        client
            .batch_execute("ROLLBACK")
            .await
            .expect("abort batch should roll back");

        // The counter rolled back with the transaction: reading it must
        // still report the pre-abort head, not the reserved value.
        let counter_row = foundation
            .pool()
            .get()
            .await
            .expect("counter checkout")
            .query_one(
                "SELECT last_position FROM greengateway.audit_stream_state WHERE singleton",
                &[],
            )
            .await
            .expect("counter should read");
        assert_eq!(
            counter_row.get::<_, i64>(0),
            1,
            "the aborted reservation must roll back with the transaction"
        );

        // The next committed batch continues without a hole.
        store
            .insert_events(&[contract_event("abort-after", "audit.abort", json!({}))])
            .await
            .expect("post-abort batch should commit");

        let head = store.stream_head().await.expect("head should read");
        assert_eq!(head, 2, "an aborted append must not consume a position");
        let walked = store
            .stream_after(0, 100)
            .await
            .expect("stream should walk");
        assert_eq!(
            walked
                .iter()
                .map(|(_, event)| event.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["abort-before", "abort-after"],
            "the aborted event must be absent and the survivors contiguous"
        );
    }

    fn super_db_key() -> &'static i64 {
        &crate::storage::postgres_audit::AUDIT_STREAM_LOCK_KEY
    }

    /// A committed append has no transaction left to end, so the connection's
    /// next checkout is spared its check; one the database refused is not.
    #[tokio::test]
    async fn postgres_audit_only_a_committed_batch_spares_the_next_checkout() {
        use crate::storage::postgres_answered::take_answer;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;
        let mut client = store.checkout_for_insert().await.expect("checkout");
        take_answer(&client);

        store
            .insert_events_on(
                &mut client,
                &[contract_event("stored", "audit.spared", json!({}))],
            )
            .await
            .expect("the batch should commit");
        assert!(take_answer(&client));

        client
            .batch_execute("ALTER TABLE greengateway.audit_stream RENAME TO away")
            .await
            .expect("the stream table should rename");
        store
            .insert_events_on(
                &mut client,
                &[contract_event("refused", "audit.spared", json!({}))],
            )
            .await
            .expect_err("the batch should be refused");
        assert!(!take_answer(&client));
    }

    /// A batch whose future is dropped mid-transaction -- the request-path
    /// sink's per-attempt timeout is the caller that does it -- must not
    /// return its connection to the pool inside an open transaction. Open,
    /// it still holds the stream advisory lock, and the pool's `ROLLBACK`
    /// recycle runs only when that connection is next checked out, which
    /// with FIFO checkouts can be behind every other connection in the
    /// pool: until then every writer on every replica queues behind a
    /// session that is idle in transaction. This is the audit-store twin
    /// of the maintenance wedge #359 closed.
    ///
    /// The shape of the wedge is reproduced exactly: a second session holds
    /// `ACCESS EXCLUSIVE` on `audit_stream`, so the batch takes the advisory
    /// lock and then blocks on the append; the caller gives up; the table
    /// lock is released; and a second pool (another replica) must then write
    /// within a bound far below the session `lock_timeout` the wedge would
    /// make it hit. Nothing of the cancelled batch may remain.
    #[tokio::test]
    async fn postgres_audit_a_cancelled_batch_releases_the_stream_lock_and_leaves_no_rows() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let replica_a = migrated_store(&database).await;
        // A second pool, as a second replica has: the leaked connection, if
        // there were one, would sit in replica a's pool where nothing this
        // test does would recycle it.
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-audit-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation_b = PostgresFoundation::establish(&config)
            .await
            .expect("the second pool should establish");
        let replica_b = PostgresAuditEventStore::new(foundation_b.pool().clone(), None);

        // The blocker: a raw session, outside both pools, holding the
        // stream table so the batch wedges AFTER it has the advisory lock.
        let blocker_pool =
            unconnected_pool(&database.dsn).expect("the blocking session's pool should build");
        let blocker = blocker_pool
            .get()
            .await
            .expect("the blocking session should establish");
        blocker
            .batch_execute("BEGIN; LOCK TABLE greengateway.audit_stream IN ACCESS EXCLUSIVE MODE")
            .await
            .expect("the stream table should lock");

        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            replica_a.insert_events(&[
                contract_event("cancelled-1", "audit.cancelled", json!({})),
                contract_event("cancelled-2", "audit.cancelled", json!({})),
            ]),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the batch should have been wedged behind the table lock, not answered: {cancelled:?}"
        );
        blocker
            .batch_execute("ROLLBACK")
            .await
            .expect("the table lock should release");

        // The other replica writes promptly. A leaked lock would hold this
        // for the pooled session's `lock_timeout` (5 s by default) and then
        // fail it; the bound here is well inside that.
        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            replica_b.insert_events(&[contract_event("survivor", "audit.cancelled", json!({}))]),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "replica b's batch waited more than 3 s for the stream lock after replica a's \
                 batch was cancelled: the cancelled transaction was returned to the pool open"
            )
        })
        .expect("replica b's batch should commit");
        let took = started.elapsed();
        eprintln!("replica b's batch committed {took:?} after the cancelled one was abandoned");

        // The abandoned session ended its transaction, so nothing is idle
        // in transaction holding an advisory lock, and the rollback took
        // the cancelled batch's rows with it. The rollback is queued by
        // `Drop` and run by the server, so it is polled for briefly.
        let probe = foundation_b.pool().get().await.expect("probe checkout");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let leaked: i64 = probe
                .query_one(
                    "SELECT count(*)::bigint FROM pg_locks l \
                     JOIN pg_stat_activity a ON a.pid = l.pid \
                     WHERE l.locktype = 'advisory' AND l.granted \
                       AND a.datname = current_database() \
                       AND a.state = 'idle in transaction'",
                    &[],
                )
                .await
                .expect("the lock table should read")
                .get(0);
            if leaked == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{leaked} session(s) still hold an advisory lock while idle in transaction: the \
                 cancelled batch's transaction was never rolled back"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let walked = replica_b
            .stream_after(0, 100)
            .await
            .expect("stream should walk");
        assert_eq!(
            walked
                .iter()
                .map(|(position, event)| (*position, event.event_id.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, "survivor")],
            "the cancelled batch must leave no stream row and consume no position"
        );
        let events: i64 = probe
            .query_one(
                "SELECT count(*)::bigint FROM greengateway.audit_events",
                &[],
            )
            .await
            .expect("events should count")
            .get(0);
        assert_eq!(events, 1, "the cancelled batch must leave no event row");
        drop(blocker);
    }

    /// The audit append's idle bound is transaction-scoped and only ever
    /// tightens: inside the transaction the session's idle-in-transaction
    /// timeout becomes the smaller of the bound and the session's own value
    /// (0 meaning unset), and after COMMIT the session's own value is back.
    /// The 900 ms session value is below the 1 s bound, so it shows the
    /// clamp; the round trips here are local and stay well under it.
    #[tokio::test]
    async fn postgres_audit_the_idle_bound_tightens_and_never_loosens_the_session_setting() {
        use crate::storage::postgres_audit::{AUDIT_APPEND_IDLE_TIMEOUT, BOUND_APPEND_IDLE_SQL};
        use crate::storage::postgres_session::tests::observer;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let observer = observer(&database.dsn).await;
        let bound_ms =
            i64::try_from(AUDIT_APPEND_IDLE_TIMEOUT.as_millis()).expect("the bound fits an i64");
        let bound = observer
            .prepare(BOUND_APPEND_IDLE_SQL)
            .await
            .expect("the bound statement prepares");

        for (session, inside, after) in [
            ("30000", "1s", "30s"),
            ("900", "900ms", "900ms"),
            ("0", "1s", "0"),
        ] {
            observer
                .batch_execute(&format!(
                    "SET idle_in_transaction_session_timeout = {session}"
                ))
                .await
                .expect("the observer sets its session value");
            observer
                .batch_execute("BEGIN")
                .await
                .expect("the transaction opens");
            observer
                .execute(&bound, &[&bound_ms])
                .await
                .expect("the bound applies");
            let shown: String = observer
                .query_one("SHOW idle_in_transaction_session_timeout", &[])
                .await
                .expect("the setting reads inside the transaction")
                .get(0);
            observer
                .batch_execute("COMMIT")
                .await
                .expect("the transaction commits");
            let restored: String = observer
                .query_one("SHOW idle_in_transaction_session_timeout", &[])
                .await
                .expect("the setting reads after the transaction")
                .get(0);
            assert_eq!(
                shown, inside,
                "with a session value of {session} ms the append's transaction must run under \
                 the smaller of it and the bound"
            );
            assert_eq!(
                restored, after,
                "the bound must end with its transaction and leave the session value of \
                 {session} ms in place"
            );
        }
    }

    /// Text PostgreSQL cannot compress, so that an index entry is as long as
    /// the text: a repeated letter would fit whatever its length.
    fn incompressible(length: usize) -> String {
        use sha2::{Digest, Sha256};
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        (0..)
            .flat_map(|block: u32| Sha256::digest(block.to_be_bytes()))
            .map(|byte| char::from(LETTERS[usize::from(byte) % LETTERS.len()]))
            .take(length)
            .collect()
    }

    /// Values a caller chooses, and PostgreSQL refuses, cost no record: a
    /// batch is one statement, so each of them used to lose the whole batch,
    /// other callers' records included. Every event is stored with its
    /// complete payload, and the ordinary one stays findable by its path.
    #[tokio::test]
    async fn postgres_audit_stores_a_batch_whose_values_an_index_or_jsonb_would_refuse() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;

        let long = incompressible(8_000);
        let long_path = format!("/{long}");
        let mut long_actor = contract_event("evt-actor", "audit.hostile", json!({}));
        let actor = long_actor.actor.as_mut().expect("the event has an actor");
        actor.user_id = incompressible(4_096);
        actor.issuer = Some(format!("https://{}", incompressible(4_000)));
        let mut nul_actor = contract_event("evt-nul-actor", "audit.hostile", json!({}));
        nul_actor
            .actor
            .as_mut()
            .expect("the event has an actor")
            .user_id = "al\0ice".to_owned();
        let number: Value =
            serde_json::from_str(r#"{"arguments": {"n": 1e200000}}"#).expect("a JSON number");
        let events = [
            contract_event("evt-path", "audit.hostile", json!({"path": long_path})),
            contract_event("evt-method", "audit.hostile", json!({"method": long})),
            contract_event(
                "evt-rule",
                "audit.hostile",
                json!({"matched_rule_id": long}),
            ),
            long_actor.clone(),
            nul_actor,
            contract_event(
                "evt-nul",
                "audit.hostile",
                json!({"path": "/a\0b", "tool\0": ["x\0"]}),
            ),
            contract_event("evt-number", "audit.hostile", number),
            contract_event("evt-ordinary", "audit.hostile", json!({"path": "/orders"})),
        ];
        store
            .insert_events(&events)
            .await
            .expect("no value a caller chose may fail the batch");

        let page = store
            .query_events(&query_filters(None, 100))
            .await
            .expect("the events read back");
        assert_eq!(page.events.len(), events.len());
        let stored = |id: &str| {
            page.events
                .iter()
                .find(|event| event.event_id == id)
                .unwrap_or_else(|| panic!("{id} was stored"))
        };
        assert_eq!(stored("evt-path").payload["path"], json!(long_path));
        assert_eq!(stored("evt-method").payload["method"], json!(long));
        let kept = stored("evt-actor").actor.as_ref().expect("the actor");
        let sent = long_actor.actor.as_ref().expect("the actor");
        assert_eq!((&kept.user_id, &kept.issuer), (&sent.user_id, &sent.issuer));
        let kept = stored("evt-nul-actor").actor.as_ref().expect("the actor");
        assert_eq!(kept.user_id, "al\u{fffd}ice");
        assert_eq!(
            stored("evt-nul").payload,
            json!({"path": "/a\u{fffd}b", "tool\u{fffd}": ["x\u{fffd}"]})
        );
        assert!(stored("evt-number").payload["arguments"]["n"].is_string());

        let mut by_path = query_filters(None, 100);
        by_path.path = Some("/orders".to_owned());
        let found = store.query_events(&by_path).await.expect("the filter runs");
        assert_eq!(event_ids(&found), ["evt-ordinary"]);
    }

    /// A replica frozen while its audit append holds the stream lock must
    /// not hold it for longer than the append's idle bound: PostgreSQL ends
    /// the frozen session and the lock goes with it, so every other replica
    /// writes again within about a second, not after the session-level idle
    /// timeout (30 s by default; none at all on this test's pool).
    ///
    /// The "frozen client" is the reply gate: the batch's statements are all
    /// cached by a warm batch on the same connection, so each is one
    /// `Bind`/`Execute`/`Sync`, and the third `Sync` after arming is the lock
    /// statement (the bound, the INSERT, the lock). The server grants the
    /// lock and answers; the client never hears it and never sends the
    /// append, exactly as a process stopped between the two would.
    #[tokio::test]
    async fn postgres_audit_a_frozen_append_releases_the_stream_lock_within_the_idle_bound() {
        use crate::storage::postgres_audit::{AUDIT_APPEND_IDLE_TIMEOUT, AUDIT_STREAM_LOCK_KEY};
        use crate::storage::postgres_session::tests::{
            gated_pool, holders, observer, ReplyGate, ANSWER_BUDGET, SYNC,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        // Migrates the schema, and is the other replica's ordinary pool.
        let replica_b = migrated_store(&database).await;
        let observer = observer(&database.dsn).await;
        let key = *AUDIT_STREAM_LOCK_KEY;

        // Replica a's pool sits behind the gate and carries no session idle
        // timeout, so only the append's own bound can end its session.
        let gate = ReplyGate::new();
        let gated = gated_pool(&database.dsn, &gate);
        let replica_a = Arc::new(PostgresAuditEventStore::new(gated.clone(), None));
        let mut held = replica_a
            .checkout_for_insert()
            .await
            .expect("replica a checks out a connection");
        replica_a
            .insert_events_on(
                &mut held,
                &[contract_event("warm", "audit.frozen", json!({}))],
            )
            .await
            .expect("the warm batch commits and fills the statement cache");

        gate.hold_replies_from_nth(SYNC, 3);
        let frozen = tokio::spawn({
            let replica_a = Arc::clone(&replica_a);
            async move {
                let result = replica_a
                    .insert_events_on(
                        &mut held,
                        &[
                            contract_event("frozen-1", "audit.frozen", json!({})),
                            contract_event("frozen-2", "audit.frozen", json!({})),
                        ],
                    )
                    .await;
                (result, held)
            }
        });
        tokio::time::timeout(ANSWER_BUDGET, gate.answered())
            .await
            .expect("the server answers the frozen batch's lock statement");
        let answered = std::time::Instant::now();

        // The gate stopped the batch holding the lock and idle, not
        // anywhere else: a miscounted gate fails here, not vacuously later.
        let held_by = holders(&observer, key).await;
        assert!(
            held_by.len() == 1 && held_by[0].contains("state=idle in transaction"),
            "exactly one backend, idle in transaction, must hold the stream lock once the frozen \
             batch's lock statement is answered; the server says: {held_by:?}"
        );

        // The key is free within 3 s of the answer, asked the way the next
        // writer asks: by waiting for it.
        let budget = Duration::from_secs(3);
        let remaining = budget.saturating_sub(answered.elapsed());
        observer
            .batch_execute(&format!(
                "SET lock_timeout = {}",
                remaining.as_millis().max(1)
            ))
            .await
            .expect("the observer bounds its wait");
        let granted = observer
            .execute("SELECT pg_advisory_lock($1)", &[&key])
            .await;
        let freed = answered.elapsed();
        if let Err(error) = granted {
            let refusal = error.as_db_error().map_or_else(
                || error.to_string(),
                |db| format!("{}: {}", db.code().code(), db.message()),
            );
            let held_by = holders(&observer, key).await;
            panic!(
                "the stream lock was still held {freed:?} after the frozen batch's lock \
                 statement was answered ({refusal}); nothing ended the frozen session within \
                 {budget:?}. The server says: {held_by:?}"
            );
        }
        observer
            .execute("SELECT pg_advisory_unlock($1)", &[&key])
            .await
            .expect("the observer gives the key back");
        observer
            .batch_execute("SET lock_timeout = 0")
            .await
            .expect("the observer drops its bound");
        eprintln!("the frozen batch's stream lock was free {freed:?} after its lock was answered");
        assert!(
            freed <= budget,
            "the stream lock must be free within {budget:?} of the answer, took {freed:?}"
        );
        assert!(
            freed >= AUDIT_APPEND_IDLE_TIMEOUT / 2,
            "the stream lock was free {freed:?} after the answer, sooner than half the idle \
             bound ({AUDIT_APPEND_IDLE_TIMEOUT:?}): something other than the bound ended the session"
        );

        // The other replica writes promptly.
        tokio::time::timeout(
            Duration::from_secs(3),
            replica_b.insert_events(&[contract_event("survivor", "audit.frozen", json!({}))]),
        )
        .await
        .unwrap_or_else(|_| {
            panic!("replica b's batch waited more than 3 s for the stream lock after the freeze")
        })
        .expect("replica b's batch should commit");

        // The frozen client hears everything at last; its session is gone,
        // so its batch fails and leaves nothing behind.
        gate.open();
        let (result, held) = tokio::time::timeout(ANSWER_BUDGET, frozen)
            .await
            .expect("the frozen batch returns once the gate opens")
            .expect("the frozen batch's task");
        assert!(
            result.is_err(),
            "the frozen batch's session was ended, so its batch cannot have committed: {result:?}"
        );
        drop(held);
        let frozen_ids = vec!["frozen-1", "frozen-2"];
        for table in ["audit_events", "audit_stream"] {
            let left: i64 = observer
                .query_one(
                    &format!(
                        "SELECT count(*)::bigint FROM greengateway.{table} \
                         WHERE event_id = ANY($1)"
                    ),
                    &[&frozen_ids],
                )
                .await
                .expect("the table counts")
                .get(0);
            assert_eq!(left, 0, "the frozen batch must leave no row in {table}");
        }
        let walked = replica_b
            .stream_after(0, 100)
            .await
            .expect("stream should walk");
        assert_eq!(
            walked
                .iter()
                .map(|(position, event)| (*position, event.event_id.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, "warm"), (2, "survivor")],
            "the frozen batch must consume no position, and the stream stays contiguous"
        );
    }

    #[tokio::test]
    async fn postgres_audit_positions_survive_retention_restart() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;

        // Batch one occupies positions 1..=2.
        store
            .insert_events(&[
                contract_event("retention-a", "audit.retention", json!({})),
                contract_event("retention-b", "audit.retention", json!({})),
            ])
            .await
            .expect("first batch should commit");
        assert_eq!(store.stream_head().await.expect("head"), 2);

        // Retention removes every stream row. Under PR 5's max(position)
        // assignment this would reset numbering to 1 -- silently stranding
        // every durable cursor at a position that gets renumbered. The
        // persistent counter (migration 3) must keep the number space
        // monotonic.
        {
            let test_dsn_file = write_dsn_file(&database.dsn);
            let mut config = crate::config::Config::test_defaults();
            config.state_backend = crate::config::StateBackend::Postgres;
            config.deployment_id = Some("deploy-audit-contract".to_owned());
            config.database.url_file = Some(test_dsn_file.path.clone());
            use_test_tls(&mut config.database);
            let foundation = PostgresFoundation::establish(&config)
                .await
                .expect("retention connection should establish");
            foundation
                .pool()
                .get()
                .await
                .expect("retention checkout")
                .batch_execute("DELETE FROM greengateway.audit_stream")
                .await
                .expect("retention delete should run");
        }

        // The first-available computation now reports one past the
        // counter, not past any row.
        assert_eq!(
            store.stream_first_available().await.expect("first"),
            3,
            "an emptied stream must report the counter as the boundary"
        );

        // The next batch continues from 3: a client that saw position 2
        // resumes without ever observing renumbering.
        store
            .insert_events(&[contract_event("retention-c", "audit.retention", json!({}))])
            .await
            .expect("post-retention batch should commit");
        let walked = store
            .stream_after(0, 100)
            .await
            .expect("stream should walk");
        assert_eq!(
            walked
                .iter()
                .map(|(position, event)| (*position, event.event_id.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, "retention-c")],
            "numbering must continue from the counter, not restart at 1"
        );
    }

    /// The #11 filtered-query benchmark, against PostgreSQL: seed N events
    /// (default 1,000,000; override with the runtime-keyed locator
    /// GATEWAY_TEST_POSTGRES_BENCHMARK_ROWS), then assert a representative
    /// filtered query answers under 500 ms. `#[ignore]`d because seeding is
    /// expensive: CI and operators run it deliberately.
    #[tokio::test]
    #[ignore = "seeds up to a million rows; run deliberately against a disposable database"]
    async fn postgres_audit_filtered_query_benchmark() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator");
            return;
        };
        let row_key = "GATEWAY_TEST_POSTGRES_BENCHMARK_ROWS".to_owned();
        let rows: usize = std::env::var(&row_key)
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(1_000_000);

        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let store = migrated_store(&database).await;
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-audit-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("benchmark connection should establish");

        let seeded = std::time::Instant::now();
        const BATCH: usize = 500;
        let mut id_base = 0usize;
        while id_base < rows {
            let events: Vec<AuditEvent> = (0..BATCH.min(rows - id_base))
                .map(|index| {
                    let sequence = id_base + index;
                    let status = 200 + sequence.is_multiple_of(4) as i64 * 203;
                    contract_event(
                        &format!("bench-{sequence}"),
                        if sequence.is_multiple_of(10) {
                            "audit.bench.rare"
                        } else {
                            "audit.bench.common"
                        },
                        json!({
                            "status": status,
                            "path": format!("/bench/{}", sequence % 1000),
                            "method": if sequence.is_multiple_of(2) { "GET" } else { "POST" },
                        }),
                    )
                })
                .collect();
            store
                .insert_events(&events)
                .await
                .expect("benchmark seed batch");
            id_base += BATCH;
        }
        eprintln!("seeded {rows} rows in {:?}", seeded.elapsed());

        // The filters deliberately intersect: i % 10 == 0 (rare type) AND
        // i % 1000 == 40 (path) AND i % 4 == 0 (status 403) has solutions
        // (i = 40, 1040, 2040, ...), so the measured query does real work
        // and returns rows -- an empty intersection would make the
        // benchmark vacuous.
        let start = std::time::Instant::now();
        let page = AuditEventStore::query_events(
            &store,
            &AuditQueryFilters {
                event_type: Some("audit.bench.rare".to_owned()),
                path: Some("/bench/40".to_owned()),
                status: Some(403),
                limit: 100,
                ..query_filters(None, 100)
            },
        )
        .await
        .expect("filtered benchmark query should succeed");
        let elapsed = start.elapsed();
        eprintln!(
            "filtered query returned {} events in {:?}",
            page.events.len(),
            elapsed
        );
        assert!(
            !page.events.is_empty(),
            "the benchmark filters must match real rows at {rows} seeded rows"
        );
        assert!(
            elapsed.as_millis() < 500,
            "issue #11's budget: filtered queries under 500 ms at {rows} rows (took {elapsed:?})"
        );
        // The disposable database (millions of seeded rows included) is
        // dropped by `TestDatabase`'s teardown.
        drop(foundation);
        drop(store);
    }

    // ------------------------------------------------------------------
    // Durable observations and the fenced discovery projector
    // (issue #241, PR 11)
    // ------------------------------------------------------------------

    use crate::discovery::{
        aggregator::{AggregatorState, LoadedRows, ObservedRequest, PendingFlush},
        projector::{BatchOutcome, ProjectorConfig, ProjectorTerm},
        signals::{self, NewSignal, SignalDetectorConfig, SignalLifecycleState},
    };
    use crate::storage::postgres_discovery::PostgresDiscoveryStore;
    use tokio_util::sync::CancellationToken;

    async fn migrated_discovery_pool(database: &TestDatabase) -> deadpool_postgres::Pool {
        let test_dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-discovery-contract".to_owned());
        config.database.url_file = Some(test_dsn_file.path.clone());
        use_test_tls(&mut config.database);
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the discovery schema should migrate");
        foundation.pool().clone()
    }

    /// An `http.request_observed` event as the observation middleware
    /// emits it, with a sortable event id: the stream numbers a batch's
    /// events in event-id order, so ids that sort like their index make
    /// stream order the order the test wrote them in.
    fn projector_event(
        index: usize,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
    ) -> AuditEvent {
        let actor = user_id.map(|user_id| Actor {
            user_id: user_id.to_owned(),
            issuer: Some("https://issuer.example/".to_owned()),
            email: None,
            roles: Some(vec!["reader".to_owned()]),
            auth_mode: "bearer_token".to_owned(),
        });
        let mut event = AuditEvent::new(
            "http.request_observed",
            format!("request-{index}"),
            "203.0.113.10",
            actor,
            json!({
                "method": method,
                "path": path,
                "status": status,
                "latency_ms": latency_ms,
                "routing_context_known": true,
                "upstream_origin": "http://upstream.internal:8080",
                "upstream_route_host": "api.example",
                "upstream_route_path_prefix": "/",
            }),
        );
        event.event_id = format!("evt-{index:06}");
        event.timestamp = format!("2024-06-01T12:{:02}:{:02}Z", (index / 60) % 60, index % 60);
        event
    }

    fn projector_config(batch_size: usize, flush_every: usize) -> ProjectorConfig {
        ProjectorConfig {
            payload_capture_enabled: false,
            endpoint_limit: 0,
            signal_detector_config: SignalDetectorConfig::default(),
            poll_interval: Duration::from_millis(10),
            batch_size,
            flush_every,
        }
    }

    fn ingest_identity() -> IngestIdentity {
        IngestIdentity {
            instance_id: uuid::Uuid::new_v4(),
            boot_id: uuid::Uuid::new_v4(),
        }
    }

    async fn ingest(pool: &deadpool_postgres::Pool, events: &[AuditEvent]) {
        PostgresAuditEventStore::new(pool.clone(), Some(ingest_identity()))
            .insert_events(events)
            .await
            .expect("observed events should ingest");
    }

    async fn begin_term(
        pool: &deadpool_postgres::Pool,
        store: &Arc<PostgresDiscoveryStore>,
        config: ProjectorConfig,
        fence: i64,
        sender: Option<crate::audit::AuditEventSender>,
    ) -> ProjectorTerm {
        let holder = uuid::Uuid::new_v4();
        let checkpoint = store
            .claim_leadership(fence, holder)
            .await
            .expect("the fence should be claimable");
        ProjectorTerm::begin(
            Arc::new(PostgresAuditEventStore::new(pool.clone(), None)),
            Arc::clone(store),
            config,
            sender,
            fence,
            checkpoint,
        )
        .await
        .expect("the term should load its state")
    }

    /// The in-memory reference: the same aggregation the SQLite sink runs,
    /// fed the stream in stream order.
    async fn reference_state(pool: &deadpool_postgres::Pool) -> AggregatorState {
        reference_state_with_limit(pool, 0).await
    }

    async fn reference_state_with_limit(
        pool: &deadpool_postgres::Pool,
        endpoint_limit: usize,
    ) -> AggregatorState {
        let audit = PostgresAuditEventStore::new(pool.clone(), None);
        let mut state = AggregatorState::from_rows(
            LoadedRows::default(),
            false,
            endpoint_limit,
            SignalDetectorConfig::default(),
        )
        .expect("an empty state builds");
        for (_, event) in audit.stream_after(0, 10_000).await.expect("stream") {
            if let Some(observation) = ObservedRequest::from_event(&event) {
                state.observe(observation);
            }
        }
        state
    }

    async fn reloaded_state(store: &PostgresDiscoveryStore) -> AggregatorState {
        AggregatorState::from_rows(
            store.load_rows().await.expect("rows should load"),
            false,
            0,
            SignalDetectorConfig::default(),
        )
        .expect("persisted rows should rebuild")
    }

    /// Endpoint-by-endpoint parity between two working sets: counts,
    /// status histogram, principal set with first/last seen, routing
    /// contexts, latency reservoir, and the detector counters/windows.
    fn assert_same_inventory(left: &AggregatorState, right: &AggregatorState) {
        let mut left_keys = left.aggregates().keys().cloned().collect::<Vec<_>>();
        let mut right_keys = right.aggregates().keys().cloned().collect::<Vec<_>>();
        left_keys.sort_by(|a, b| {
            (&a.method, &a.endpoint_template).cmp(&(&b.method, &b.endpoint_template))
        });
        right_keys.sort_by(|a, b| {
            (&a.method, &a.endpoint_template).cmp(&(&b.method, &b.endpoint_template))
        });
        assert_eq!(left_keys, right_keys, "the endpoint sets differ");
        for key in left_keys {
            let l = &left.aggregates()[&key];
            let r = &right.aggregates()[&key];
            let context = format!("{} {}", key.method, key.endpoint_template);
            assert_eq!(l.call_count, r.call_count, "call_count for {context}");
            assert_eq!(l.error_count, r.error_count, "error_count for {context}");
            assert_eq!(
                l.schema_mismatch_count, r.schema_mismatch_count,
                "schema_mismatch_count for {context}"
            );
            assert_eq!(
                l.status_counts, r.status_counts,
                "status_counts for {context}"
            );
            assert_eq!(l.first_seen, r.first_seen, "first_seen for {context}");
            assert_eq!(l.last_seen, r.last_seen, "last_seen for {context}");
            assert_eq!(
                l.latency_count, r.latency_count,
                "latency_count for {context}"
            );
            assert_eq!(
                l.latency_samples, r.latency_samples,
                "latency_samples for {context}"
            );
            let principals = |aggregate: &crate::discovery::aggregator::EndpointAggregate| {
                let mut seen = aggregate
                    .principals
                    .iter()
                    .map(|(identity, seen)| {
                        (
                            identity.user_id.clone(),
                            identity.issuer.clone(),
                            identity.auth_method.clone(),
                            seen.first_seen.clone(),
                            seen.last_seen.clone(),
                        )
                    })
                    .collect::<Vec<_>>();
                seen.sort();
                seen
            };
            assert_eq!(principals(l), principals(r), "principals for {context}");
            let contexts = |aggregate: &crate::discovery::aggregator::EndpointAggregate| {
                let mut contexts = aggregate
                    .routing_contexts
                    .values()
                    .map(|context| {
                        (
                            context.key.route_host.clone(),
                            context.key.route_path_prefix.clone(),
                            context.key.upstream_origin.clone(),
                            context.first_seen.clone(),
                            context.last_seen.clone(),
                            context.call_count,
                            context.principals.len(),
                        )
                    })
                    .collect::<Vec<_>>();
                contexts.sort();
                contexts
            };
            assert_eq!(contexts(l), contexts(r), "routing contexts for {context}");
            assert_eq!(
                l.routing_context_known_since, r.routing_context_known_since,
                "routing_context_known_since for {context}"
            );
            let ls = &l.classified_signal_state;
            let rs = &r.classified_signal_state;
            assert_eq!(
                ls.call_count, rs.call_count,
                "detector call_count for {context}"
            );
            assert_eq!(
                ls.error_count, rs.error_count,
                "detector error_count for {context}"
            );
            assert_eq!(
                ls.principals.len(),
                rs.principals.len(),
                "detector principals for {context}"
            );
            assert_eq!(
                ls.recent_error_window.samples, rs.recent_error_window.samples,
                "recent error window for {context}"
            );
            assert_eq!(
                serde_json::to_value(&ls.volume_window).expect("window"),
                serde_json::to_value(&rs.volume_window).expect("window"),
                "volume window for {context}"
            );
        }
    }

    async fn signal_count(pool: &deadpool_postgres::Pool, signal_type: &str) -> i64 {
        let client = pool.get().await.expect("client");
        client
            .query_one(
                "SELECT count(*) FROM greengateway.discovery_signals WHERE signal_type = $1",
                &[&signal_type],
            )
            .await
            .expect("count")
            .get(0)
    }

    /// One observation whose values together are too long for an index entry
    /// is left out, and the projector goes on. It used to fail the flush,
    /// which is retried for ever, so discovery stopped for the deployment.
    #[tokio::test]
    async fn an_observation_too_long_for_an_index_entry_does_not_stop_the_projector() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        let long_path = format!("/{}", incompressible(2_040));
        let long_user = incompressible(510);
        let mut too_long = projector_event(2, "GET", &long_path, 200, 5, Some(&long_user));
        too_long
            .actor
            .as_mut()
            .expect("the event has an actor")
            .issuer = Some(format!("https://{}.example/", incompressible(200)));
        ingest(
            &pool,
            &[
                projector_event(1, "GET", "/before", 200, 5, Some("alice")),
                too_long,
                projector_event(3, "GET", "/after", 200, 5, Some("alice")),
            ],
        )
        .await;

        let mut term = begin_term(&pool, &store, projector_config(100, 100), 1, None).await;
        let projected = term
            .project_until_caught_up(&CancellationToken::new())
            .await
            .expect("the batch flushes");
        assert_eq!(projected, Some(2));
        let state = reloaded_state(&store).await;
        let mut templates = state
            .aggregates()
            .keys()
            .map(|key| key.endpoint_template.as_str())
            .collect::<Vec<_>>();
        templates.sort_unstable();
        assert_eq!(templates, ["/after", "/before"]);
    }

    /// Contract test 1: N observed events ingested by two replicas project
    /// to exactly the inventory the in-memory aggregator computes over the
    /// same stream; a second pass changes nothing; re-ingesting the same
    /// event ids changes nothing.
    #[tokio::test]
    async fn projector_projects_the_stream_exactly_once() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));

        let paths = ["/orders", "/orders", "/users", "/health"];
        let users = [Some("alice"), Some("bob"), None, Some("alice")];
        let statuses = [200_u16, 201, 404, 500, 200];
        let events = (0..40)
            .map(|index| {
                projector_event(
                    index,
                    if index % 5 == 0 { "POST" } else { "GET" },
                    paths[index % paths.len()],
                    statuses[index % statuses.len()],
                    (index as u64 * 7) % 90 + 1,
                    users[index % users.len()],
                )
            })
            .collect::<Vec<_>>();
        // Two replicas ingest half each, as two ingest identities.
        ingest(&pool, &events[..20]).await;
        ingest(&pool, &events[20..]).await;

        let mut term = begin_term(&pool, &store, projector_config(7, 5), 1, None).await;
        let stop = CancellationToken::new();
        let applied = term
            .project_until_caught_up(&stop)
            .await
            .expect("projection should run")
            .expect("the term should catch up");
        assert_eq!(applied, 40);
        assert_eq!(term.committed_position(), 40);

        let reference = reference_state(&pool).await;
        assert_same_inventory(&reference, &reloaded_state(&store).await);
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 40);
        assert_eq!(checkpoint.projected_events, 40);
        assert_eq!(checkpoint.fence, 1);
        let endpoint_rows = scalar_i64(
            &pool,
            "SELECT count(*) FROM greengateway.discovery_endpoint_aggregates",
        )
        .await;
        assert_eq!(endpoint_rows as usize, reference.aggregates().len());
        assert_eq!(
            signal_count(&pool, signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE).await as usize,
            reference.aggregates().len(),
            "one new_endpoint_seen per endpoint"
        );

        // A second pass has nothing to do and changes nothing.
        let again = term
            .project_until_caught_up(&stop)
            .await
            .expect("second pass")
            .expect("still leading");
        assert_eq!(again, 0);
        assert_same_inventory(&reference, &reloaded_state(&store).await);
        assert_eq!(
            store
                .checkpoint()
                .await
                .expect("checkpoint")
                .projected_events,
            40
        );

        // Replaying the same event ids stores nothing new (the audit
        // store's idempotent ingest) and so projects nothing new.
        ingest(&pool, &events).await;
        let audit = PostgresAuditEventStore::new(pool.clone(), None);
        assert_eq!(audit.stream_head().await.expect("head"), 40);
        let replayed = term
            .project_until_caught_up(&stop)
            .await
            .expect("replay pass")
            .expect("still leading");
        assert_eq!(replayed, 0);
        assert_same_inventory(&reference, &reloaded_state(&store).await);
        let after_replay = store.checkpoint().await.expect("checkpoint");
        assert_eq!(after_replay.checkpoint_position, 40);
        assert_eq!(after_replay.projected_events, 40);
    }

    /// Contract test 2: a flush that fails after the fence check leaves
    /// the checkpoint, the counters, and every table untouched, and the
    /// retry commits the same observations exactly once without re-reading
    /// the stream.
    #[tokio::test]
    async fn a_flush_that_fails_leaves_the_checkpoint_and_counters_untouched() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));

        let events = (0..10)
            .map(|index| projector_event(index, "GET", "/orders", 200, 5, Some("alice")))
            .collect::<Vec<_>>();
        ingest(&pool, &events).await;

        let mut term = begin_term(&pool, &store, projector_config(100, 100), 1, None).await;
        let stop = CancellationToken::new();

        // The flush's aggregate upsert runs after the fence check and
        // after the child-table deletes; failing it there must roll the
        // whole transaction back.
        {
            let client = pool.get().await.expect("client");
            client
                .batch_execute(
                    "ALTER TABLE greengateway.discovery_endpoint_aggregates \
                     RENAME TO discovery_endpoint_aggregates_gone",
                )
                .await
                .expect("rename");
        }
        let error = term
            .project_batch(&stop)
            .await
            .expect_err("the flush must fail while the table is missing");
        assert_ne!(error.kind(), crate::storage::RepositoryErrorKind::Conflict);
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(
            checkpoint.checkpoint_position, 0,
            "the checkpoint must not move"
        );
        assert_eq!(checkpoint.projected_events, 0, "the counter must not move");
        assert_eq!(term.committed_position(), 0);
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT count(*) FROM greengateway.discovery_endpoint_status_counts"
            )
            .await,
            0,
            "no child row from the aborted transaction survives"
        );
        assert_eq!(
            signal_count(&pool, signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE).await,
            0
        );

        {
            let client = pool.get().await.expect("client");
            client
                .batch_execute(
                    "ALTER TABLE greengateway.discovery_endpoint_aggregates_gone \
                     RENAME TO discovery_endpoint_aggregates",
                )
                .await
                .expect("rename back");
        }
        let outcome = term.project_batch(&stop).await.expect("the retry commits");
        assert_eq!(
            outcome,
            BatchOutcome::Projected {
                observed: 10,
                last_position: 10
            }
        );
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 10);
        assert_eq!(checkpoint.projected_events, 10);
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT call_count FROM greengateway.discovery_endpoint_aggregates \
                 WHERE method = 'GET' AND endpoint_template = '/orders'"
            )
            .await,
            10,
            "the retried flush applies the ten observations exactly once"
        );
        assert_eq!(
            term.project_batch(&stop).await.expect("nothing left"),
            BatchOutcome::Empty
        );
    }

    /// Contract test 3: leader A projects part of the stream; B claims a
    /// higher fence, reloads A's committed state (detector windows and
    /// learner groups included) and projects the rest; A's next flush is
    /// refused and applies nothing. An error-rate spike whose 20-sample
    /// window straddles the failover fires exactly once.
    #[tokio::test]
    async fn a_successor_resumes_from_the_committed_checkpoint_and_the_old_leader_is_fenced() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        let spike = signals::ERROR_RATE_SPIKE_SIGNAL_TYPE;

        // 20 successes, then 19 errors: one error short of the spike.
        let events = (0..39)
            .map(|index| {
                let status = if index < 20 { 200 } else { 500 };
                projector_event(index, "GET", "/errors/steady", status, 10, Some("alice"))
            })
            .collect::<Vec<_>>();
        ingest(&pool, &events).await;

        let mut leader_a = begin_term(&pool, &store, projector_config(100, 100), 1, None).await;
        let stop = CancellationToken::new();
        assert_eq!(
            leader_a
                .project_until_caught_up(&stop)
                .await
                .expect("A projects")
                .expect("A leads"),
            39
        );
        assert_eq!(
            signal_count(&pool, spike).await,
            0,
            "the spike needs one more sample"
        );
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT count(*) FROM greengateway.discovery_detector_state"
            )
            .await,
            1,
            "A persisted the endpoint's detector windows"
        );
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT count(*) FROM greengateway.discovery_template_groups"
            )
            .await,
            1,
            "A persisted the learner's groups"
        );

        // The 40th sample arrives; A fails over before projecting it.
        ingest(
            &pool,
            &[projector_event(
                39,
                "GET",
                "/errors/steady",
                500,
                10,
                Some("alice"),
            )],
        )
        .await;

        let mut leader_b = begin_term(&pool, &store, projector_config(100, 100), 2, None).await;
        assert_eq!(
            leader_b.committed_position(),
            39,
            "B resumes from A's checkpoint"
        );
        assert_eq!(
            leader_b
                .project_until_caught_up(&stop)
                .await
                .expect("B projects")
                .expect("B leads"),
            1,
            "B projects exactly the one pending position"
        );
        assert_eq!(
            signal_count(&pool, spike).await,
            1,
            "the restored window completes the spike exactly once"
        );
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 40);
        assert_eq!(checkpoint.projected_events, 40);
        assert_eq!(checkpoint.fence, 2);

        // A stale claim at the old fence is refused.
        let stale = store
            .claim_leadership(1, uuid::Uuid::new_v4())
            .await
            .expect_err("a lower fence cannot claim");
        assert_eq!(stale.kind(), crate::storage::RepositoryErrorKind::Conflict);

        // A wakes up, reads the position it never committed, applies it in
        // memory (queueing the same spike), and is refused at the fence:
        // nothing it holds reaches the tables.
        assert_eq!(
            leader_a
                .project_batch(&stop)
                .await
                .expect("A's flush is refused, not failed"),
            BatchOutcome::Fenced
        );
        assert_eq!(leader_a.committed_position(), 39);
        assert_eq!(signal_count(&pool, spike).await, 1, "A inserted nothing");
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 40);
        assert_eq!(checkpoint.projected_events, 40);
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT call_count FROM greengateway.discovery_endpoint_aggregates \
                 WHERE method = 'GET' AND endpoint_template = '/errors/steady'"
            )
            .await,
            40,
            "the endpoint counted every observation exactly once across the failover"
        );

        // The persisted inventory is what one uninterrupted aggregator
        // would have computed over the same stream.
        assert_same_inventory(&reference_state(&pool).await, &reloaded_state(&store).await);
    }

    /// Contract test 5: a signal identity inserts once cluster-wide. A
    /// second flush carrying the same identity (a different id, as a
    /// successor or a replayed batch would produce) inserts nothing and
    /// reports nothing opened, and a replayed projection announces no
    /// second `signal.opened`.
    #[tokio::test]
    async fn signal_identities_are_unique_cluster_wide() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        store
            .claim_leadership(1, uuid::Uuid::new_v4())
            .await
            .expect("claim");

        let signal = |id: &str| NewSignal {
            id: id.to_owned(),
            signal_type: signals::SCHEMA_MISMATCH_SIGNAL_TYPE.to_owned(),
            target_kind: signals::ENDPOINT_TARGET_KIND.to_owned(),
            target_key: "POST /orders".to_owned(),
            target_identity: json!({"method": "POST", "endpoint_template": "/orders"}),
            explanation: "schema mismatches crossed the threshold".to_owned(),
            evidence: json!({"schema_mismatch_count": 5}),
            state: SignalLifecycleState::Open,
            created_at: "2024-06-01T12:00:00Z".to_owned(),
        };
        let first = PendingFlush {
            pending_signals: vec![signal("signal-1")],
            ..PendingFlush::default()
        };
        let opened = store
            .flush(
                &first,
                &[],
                None,
                // Position 0: these hand-driven flushes must not move the
                // checkpoint past the stream positions ingested below.
                crate::storage::postgres_discovery::FlushCheckpoint {
                    position: 0,
                    fence: 1,
                    projected_events: 0,
                },
                false,
            )
            .await
            .expect("first flush");
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].id, "signal-1");

        let duplicate = PendingFlush {
            pending_signals: vec![signal("signal-2")],
            ..PendingFlush::default()
        };
        let opened = store
            .flush(
                &duplicate,
                &[],
                None,
                crate::storage::postgres_discovery::FlushCheckpoint {
                    position: 0,
                    fence: 1,
                    projected_events: 0,
                },
                false,
            )
            .await
            .expect("duplicate flush commits");
        assert!(opened.is_empty(), "a duplicate identity opens nothing");
        assert_eq!(
            signal_count(&pool, signals::SCHEMA_MISMATCH_SIGNAL_TYPE).await,
            1
        );
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT count(*) FROM greengateway.discovery_signals WHERE id = 'signal-1'"
            )
            .await,
            1,
            "the first row is kept, not replaced"
        );
        assert_eq!(store.checkpoint().await.expect("checkpoint").fence, 1);

        // Through the projector: one endpoint's new_endpoint_seen is
        // announced once; a successor replaying the same positions (the
        // checkpoint wound back, as a restored backup would leave it)
        // neither inserts nor announces it again.
        let (sender, mut opened_events) = tokio::sync::broadcast::channel(64);
        ingest(
            &pool,
            &[projector_event(
                0,
                "GET",
                "/replayed",
                200,
                5,
                Some("alice"),
            )],
        )
        .await;
        let stop = CancellationToken::new();
        let mut first_term = begin_term(
            &pool,
            &store,
            projector_config(10, 10),
            2,
            Some(sender.clone()),
        )
        .await;
        assert_eq!(
            first_term
                .project_until_caught_up(&stop)
                .await
                .expect("projects")
                .expect("leads"),
            1
        );
        assert_eq!(
            signal_count(&pool, signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE).await,
            1
        );
        let announced = opened_events
            .try_recv()
            .expect("one signal.opened is announced");
        assert_eq!(announced.event_type, crate::audit::event::SIGNAL_OPENED);
        assert!(
            opened_events.try_recv().is_err(),
            "exactly one announcement"
        );

        {
            let client = pool.get().await.expect("client");
            client
                .batch_execute(
                    "UPDATE greengateway.discovery_projector_state SET checkpoint_position = 0",
                )
                .await
                .expect("wind the checkpoint back");
        }
        let mut replaying_term =
            begin_term(&pool, &store, projector_config(10, 10), 3, Some(sender)).await;
        assert_eq!(replaying_term.committed_position(), 0);
        assert_eq!(
            replaying_term
                .project_until_caught_up(&stop)
                .await
                .expect("replays")
                .expect("leads"),
            1
        );
        assert_eq!(
            signal_count(&pool, signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE).await,
            1,
            "the replayed crossing inserts no second row"
        );
        assert!(
            opened_events.try_recv().is_err(),
            "a signal that did not insert is not announced"
        );
    }

    /// The endpoint templates the aggregates table holds, sorted.
    async fn resident_templates(pool: &deadpool_postgres::Pool) -> Vec<String> {
        let client = pool.get().await.expect("client");
        client
            .query(
                "SELECT endpoint_template FROM greengateway.discovery_endpoint_aggregates \
                 ORDER BY endpoint_template",
                &[],
            )
            .await
            .expect("resident templates")
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect()
    }

    /// Rows in `table` keyed by an endpoint template outside `resident`:
    /// what an incomplete eviction leaves behind.
    async fn orphan_rows(pool: &deadpool_postgres::Pool, table: &str, resident: &[&str]) -> i64 {
        let client = pool.get().await.expect("client");
        let resident = resident
            .iter()
            .map(|template| (*template).to_owned())
            .collect::<Vec<_>>();
        client
            .query_one(
                &format!(
                    "SELECT count(*) FROM greengateway.{table} \
                     WHERE NOT (endpoint_template = ANY($1::text[]))"
                ),
                &[&resident],
            )
            .await
            .expect("orphan count")
            .get(0)
    }

    /// The target keys of every `new_endpoint_seen` signal, sorted.
    async fn new_endpoint_signal_targets(pool: &deadpool_postgres::Pool) -> Vec<String> {
        let client = pool.get().await.expect("client");
        client
            .query(
                "SELECT target_key FROM greengateway.discovery_signals \
                 WHERE signal_type = $1 ORDER BY target_key",
                &[&signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE],
            )
            .await
            .expect("signal targets")
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect()
    }

    /// Every table keyed by endpoint identity that an eviction must clear.
    const ENDPOINT_KEYED_TABLES: [&str; 9] = [
        "discovery_endpoint_aggregates",
        "discovery_endpoint_status_counts",
        "discovery_endpoint_principals",
        "discovery_endpoint_routing_contexts",
        "discovery_endpoint_routing_principals",
        "discovery_endpoint_routing_classifications",
        "discovery_endpoint_classified_signal_stats",
        "discovery_endpoint_classified_signal_principals",
        "discovery_detector_state",
    ];

    /// Exactly `resident` is persisted: the aggregates table holds those
    /// templates and no other, no endpoint-keyed table has a row outside
    /// them, and the `new_endpoint_seen` signals are theirs alone.
    async fn assert_exactly_resident(pool: &deadpool_postgres::Pool, resident: &[&str]) {
        assert_eq!(
            resident_templates(pool).await,
            resident
                .iter()
                .map(|template| (*template).to_owned())
                .collect::<Vec<_>>(),
            "the aggregates table holds exactly the resident endpoints"
        );
        for table in ENDPOINT_KEYED_TABLES {
            assert_eq!(
                orphan_rows(pool, table, resident).await,
                0,
                "{table} keeps no row of an evicted endpoint"
            );
        }
        assert_eq!(
            new_endpoint_signal_targets(pool).await,
            resident
                .iter()
                .map(|template| signals::endpoint_target_key("GET", template))
                .collect::<Vec<_>>(),
            "an evicted endpoint's signals go with it"
        );
    }

    /// A flush retried with the identical batch and checkpoint -- what the
    /// projector does after a COMMIT the server applied but the client
    /// never heard about -- changes nothing: the aggregates and child rows
    /// are the same, `projected_events` is not counted twice, and the
    /// signals the batch opened (never announced, since the first attempt
    /// errored) are reported again so the retry announces them once.
    #[tokio::test]
    async fn a_retried_flush_of_a_committed_checkpoint_counts_nothing_twice_and_reports_its_signals(
    ) {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        store
            .claim_leadership(1, uuid::Uuid::new_v4())
            .await
            .expect("claim");

        let events = (0..6)
            .map(|index| {
                projector_event(
                    index,
                    "GET",
                    if index % 2 == 0 { "/orders" } else { "/users" },
                    200,
                    5,
                    Some("alice"),
                )
            })
            .collect::<Vec<_>>();
        ingest(&pool, &events).await;
        let mut state = reference_state(&pool).await;
        let batch = state.pending_flush();
        assert_eq!(batch.dirty_aggregates.len(), 2);
        assert_eq!(
            batch.pending_signals.len(),
            2,
            "one new_endpoint_seen per endpoint is queued"
        );
        let detector_states = AggregatorState::detector_states_for(&batch);
        let groups = state.template_groups_json_within(usize::MAX);
        let checkpoint = crate::storage::postgres_discovery::FlushCheckpoint {
            position: 6,
            fence: 1,
            projected_events: 6,
        };

        let opened = store
            .flush(&batch, &detector_states, Some(&groups), checkpoint, false)
            .await
            .expect("first flush");
        let mut opened_ids = opened.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
        opened_ids.sort();
        assert_eq!(opened_ids.len(), 2);
        let committed = store.checkpoint().await.expect("checkpoint");
        assert_eq!(committed.checkpoint_position, 6);
        assert_eq!(committed.projected_events, 6);
        let inventory_after = |pool: deadpool_postgres::Pool| async move {
            (
                scalar_i64(
                    &pool,
                    "SELECT sum(call_count)::bigint FROM greengateway.discovery_endpoint_aggregates",
                )
                .await,
                scalar_i64(
                    &pool,
                    "SELECT count(*) FROM greengateway.discovery_endpoint_principals",
                )
                .await,
                scalar_i64(
                    &pool,
                    "SELECT count(*) FROM greengateway.discovery_endpoint_status_counts",
                )
                .await,
                scalar_i64(&pool, "SELECT count(*) FROM greengateway.discovery_signals").await,
            )
        };
        let first = inventory_after(pool.clone()).await;
        assert_eq!(first, (6, 2, 2, 2));

        // The retry: the same batch, the same checkpoint, the same fence.
        let reopened = store
            .flush(&batch, &detector_states, Some(&groups), checkpoint, false)
            .await
            .expect("the retry commits");
        let mut reopened_ids = reopened.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
        reopened_ids.sort();
        assert_eq!(
            reopened_ids, opened_ids,
            "the retry reports the signals the batch opened, by their ids"
        );
        let retried = store.checkpoint().await.expect("checkpoint");
        assert_eq!(retried.checkpoint_position, 6);
        assert_eq!(
            retried.projected_events, 6,
            "an already-counted checkpoint is not counted again"
        );
        assert_eq!(inventory_after(pool.clone()).await, first);

        // The next real flush still counts: the checkpoint advances.
        ingest(
            &pool,
            &[projector_event(6, "GET", "/orders", 200, 5, Some("bob"))],
        )
        .await;
        let state = reference_state(&pool).await;
        let next = state.pending_flush();
        let next_states = AggregatorState::detector_states_for(&next);
        store
            .flush(
                &next,
                &next_states,
                None,
                crate::storage::postgres_discovery::FlushCheckpoint {
                    position: 7,
                    fence: 1,
                    projected_events: 1,
                },
                false,
            )
            .await
            .expect("the next flush commits");
        let advanced = store.checkpoint().await.expect("checkpoint");
        assert_eq!(advanced.checkpoint_position, 7);
        assert_eq!(advanced.projected_events, 7);
    }

    /// Contract test 4: the endpoint bound is applied by the one leader
    /// over the global stream order, so what is evicted is the least
    /// recently seen endpoint across every replica's traffic, never the
    /// least recent of one replica's. The row count is exactly the limit
    /// after every flush; an evicted endpoint leaves no child row, detector
    /// state, or signal behind; a successor re-seeds the access order from
    /// the persisted `last_seen` and evicts the same endpoint the
    /// uninterrupted aggregator would; and a fenced-out leader's own
    /// eviction decision reaches nothing.
    #[tokio::test]
    async fn the_endpoint_bound_evicts_least_recently_seen_globally() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        const LIMIT: usize = 4;
        // Flush after every observation so each admitted endpoint's signal
        // is committed before a later eviction has to remove it.
        let bounded = || ProjectorConfig {
            endpoint_limit: LIMIT,
            ..projector_config(100, 1)
        };
        let event =
            |index: usize, path: &str| projector_event(index, "GET", path, 200, 5, Some("alice"));

        // Two replicas ingest alternately. The stream orders their batches
        // by commit, so the global order is 0..=6: /alpha is touched again
        // at position 5, which makes /bravo -- replica A's own most recent
        // endpoint at the time -- the least recently seen overall.
        ingest(&pool, &[event(0, "/alpha"), event(1, "/bravo")]).await;
        ingest(&pool, &[event(2, "/charlie"), event(3, "/delta")]).await;
        ingest(&pool, &[event(4, "/alpha"), event(5, "/echo")]).await;
        ingest(&pool, &[event(6, "/foxtrot")]).await;

        let mut leader_a = begin_term(&pool, &store, bounded(), 1, None).await;
        let stop = CancellationToken::new();
        assert_eq!(
            leader_a
                .project_until_caught_up(&stop)
                .await
                .expect("A projects")
                .expect("A leads"),
            7
        );
        // Admitting /echo evicted /bravo; admitting /foxtrot evicted
        // /charlie. /alpha survived because the global order saw it last
        // at position 5.
        assert_exactly_resident(&pool, &["/alpha", "/delta", "/echo", "/foxtrot"]).await;
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 7);
        assert_eq!(checkpoint.projected_events, 7);
        assert_same_inventory(
            &reference_state_with_limit(&pool, LIMIT).await,
            &reloaded_state(&store).await,
        );

        // Failover. The successor rebuilds its access order from the
        // persisted last_seen, so the next admission evicts /delta (last
        // seen at position 4), exactly as the uninterrupted aggregator
        // would.
        ingest(&pool, &[event(7, "/golf")]).await;
        let mut leader_b = begin_term(&pool, &store, bounded(), 2, None).await;
        assert_eq!(leader_b.committed_position(), 7);
        assert_eq!(
            leader_b
                .project_until_caught_up(&stop)
                .await
                .expect("B projects")
                .expect("B leads"),
            1
        );
        assert_exactly_resident(&pool, &["/alpha", "/echo", "/foxtrot", "/golf"]).await;
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 8);
        assert_eq!(checkpoint.projected_events, 8);
        assert_same_inventory(
            &reference_state_with_limit(&pool, LIMIT).await,
            &reloaded_state(&store).await,
        );

        // The old leader wakes, reads position 8, evicts /delta in its own
        // memory and is refused at the fence: the tables are B's alone.
        assert_eq!(
            leader_a
                .project_batch(&stop)
                .await
                .expect("A's flush is refused, not failed"),
            BatchOutcome::Fenced
        );
        assert_exactly_resident(&pool, &["/alpha", "/echo", "/foxtrot", "/golf"]).await;
        assert_eq!(
            store
                .checkpoint()
                .await
                .expect("checkpoint")
                .projected_events,
            8
        );
    }

    /// Contract test 6: the retention predicate. No PostgreSQL audit
    /// retention job exists yet (PR 13 owns it); the boundary it must
    /// honour is `minimum_retained_position()`, one past the committed
    /// checkpoint. A trim of every position below that boundary leaves the
    /// projector's next batch in place, so a successor resuming from the
    /// checkpoint still projects the remainder exactly once.
    #[tokio::test]
    async fn retention_never_passes_the_projector_checkpoint() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));

        let events = (0..40)
            .map(|index| {
                projector_event(
                    index,
                    "GET",
                    "/orders",
                    if index % 4 == 3 { 500 } else { 200 },
                    5,
                    Some(if index % 2 == 0 { "alice" } else { "bob" }),
                )
            })
            .collect::<Vec<_>>();
        ingest(&pool, &events).await;
        // The reference sees the whole stream, before any of it is trimmed.
        let reference = reference_state(&pool).await;

        let mut leader_a = begin_term(&pool, &store, projector_config(20, 20), 1, None).await;
        let stop = CancellationToken::new();
        assert_eq!(
            leader_a.project_batch(&stop).await.expect("A projects"),
            BatchOutcome::Projected {
                observed: 20,
                last_position: 20
            }
        );
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 20);

        // The trim PR 13's job will run: every event whose stream position
        // is below the boundary, read in the same transaction.
        let boundary = store
            .minimum_retained_position()
            .await
            .expect("the boundary reads");
        let trimmed = {
            let client = pool.get().await.expect("client");
            client
                .execute(
                    "DELETE FROM greengateway.audit_events AS e
                     USING greengateway.audit_stream AS s
                     WHERE s.event_id = e.event_id AND s.position < $1",
                    &[&boundary],
                )
                .await
                .expect("the trim runs")
        };
        assert_eq!(
            trimmed, 20,
            "the trim removes exactly the applied positions"
        );
        let audit = PostgresAuditEventStore::new(pool.clone(), None);
        assert_eq!(
            audit.stream_first_available().await.expect("first"),
            checkpoint.checkpoint_position + 1,
            "the first retained position is the first the projector has not applied"
        );

        // A fails over. B resumes from the checkpoint and finds every
        // position it needs still in the stream.
        let mut leader_b = begin_term(&pool, &store, projector_config(20, 20), 2, None).await;
        assert_eq!(leader_b.committed_position(), 20);
        assert_eq!(
            leader_b
                .project_until_caught_up(&stop)
                .await
                .expect("B projects")
                .expect("B leads"),
            20,
            "every position after the checkpoint survived the trim"
        );
        let checkpoint = store.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.checkpoint_position, 40);
        assert_eq!(checkpoint.projected_events, 40);
        assert_eq!(
            scalar_i64(
                &pool,
                "SELECT call_count FROM greengateway.discovery_endpoint_aggregates \
                 WHERE method = 'GET' AND endpoint_template = '/orders'"
            )
            .await,
            40,
            "the trimmed prefix was applied once and the retained suffix once"
        );
        assert_same_inventory(&reference, &reloaded_state(&store).await);

        // The boundary moves with the checkpoint: a trim at the new one
        // removes only what has been applied, and the stream stays readable
        // from the checkpoint.
        let boundary = store
            .minimum_retained_position()
            .await
            .expect("the boundary reads");
        assert_eq!(boundary, checkpoint.checkpoint_position + 1);
        assert_eq!(
            leader_b.project_batch(&stop).await.expect("nothing left"),
            BatchOutcome::Empty
        );
    }

    // ------------------------------------------------------------------
    // Read-store parity: the PostgreSQL read store answers every read of
    // the trait exactly as the SQLite store does over the same events
    // (issue #241, PR 11, contract test 7)
    // ------------------------------------------------------------------

    use crate::audit::AuditSink;
    use crate::discovery::{
        aggregator::{EndpointAggregatorSink, EndpointAggregatorSinkConfig},
        lifecycle::TransitionPrecondition,
        query::{
            DiscoveryQueryError, DiscoveryQueryStore, DiscoveryReadStore, EndpointListFilters,
            EndpointReviewState, EndpointSort, PrincipalPageFilters, DEFAULT_NEW_SINCE_HOURS,
            MAX_NEW_SINCE_HOURS,
        },
        signals::SignalListFilters,
    };
    use crate::storage::postgres_discovery_read::PostgresDiscoveryReadStore;
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};

    /// An observation as the middleware emits it, with the fields the
    /// parity fixture varies: an unrouted request carries no upstream
    /// context and is not classified; a captured shape feeds the inferred
    /// schema.
    #[allow(clippy::too_many_arguments)]
    fn parity_event(
        index: usize,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        user_id: Option<&str>,
        routed: bool,
        payload_shape: Option<Value>,
    ) -> AuditEvent {
        let mut event = projector_event(index, method, path, status, latency_ms, user_id);
        let payload = event.payload.as_object_mut().expect("payload is an object");
        if !routed {
            payload.insert("routing_context_known".to_owned(), json!(false));
            payload.remove("upstream_origin");
            payload.remove("upstream_route_host");
            payload.remove("upstream_route_path_prefix");
        }
        if let Some(shape) = payload_shape {
            payload.insert("payload_shape".to_owned(), shape);
        }
        event
    }

    /// One fixture observation: method, path, status, latency, principal,
    /// routed, captured payload shape.
    type ParitySpec<'a> = (
        &'a str,
        String,
        u16,
        u64,
        Option<&'a str>,
        bool,
        Option<Value>,
    );

    /// 36 observations over six endpoints: two principals sharing one,
    /// captured shapes on another, a learned template, a call-count tie
    /// (to exercise the method/template tiebreak), and two unrouted
    /// endpoints (one anonymous) that never get a routing context.
    fn parity_events() -> Vec<AuditEvent> {
        let order_shape = |with_page: bool| {
            let mut query_params = Vec::new();
            if with_page {
                query_params
                    .push(json!({"name": "page", "redacted": false, "value_type": "number"}));
            }
            json!({
                "query_params": query_params,
                "json_body": {
                    "top_level_keys": [
                        {"name": "sku", "redacted": false},
                        {"name": "quantity", "redacted": false}
                    ]
                }
            })
        };
        let mut specs: Vec<ParitySpec<'_>> = Vec::new();
        for i in 0..12 {
            specs.push((
                "GET",
                "/orders".to_owned(),
                [200, 200, 500, 404][i % 4],
                5 + i as u64,
                Some(["alice", "bob"][i % 2]),
                true,
                None,
            ));
        }
        for i in 0..8 {
            specs.push((
                "POST",
                "/orders".to_owned(),
                201,
                20 + i as u64,
                Some("alice"),
                true,
                Some(order_shape(i % 3 != 0)),
            ));
        }
        for i in 0..6 {
            specs.push((
                "GET",
                format!("/users/{}", 100 + i),
                200,
                3,
                Some("carol"),
                true,
                None,
            ));
        }
        for _ in 0..4 {
            specs.push((
                "DELETE",
                "/orders/42".to_owned(),
                204,
                7,
                Some("bob"),
                true,
                None,
            ));
        }
        for _ in 0..4 {
            specs.push(("GET", "/health".to_owned(), 200, 1, None, false, None));
        }
        for _ in 0..2 {
            specs.push((
                "GET",
                "/legacy/report".to_owned(),
                200,
                9,
                Some("alice"),
                false,
                None,
            ));
        }
        specs
            .into_iter()
            .enumerate()
            .map(
                |(index, (method, path, status, latency, user, routed, shape))| {
                    parity_event(index, method, &path, status, latency, user, routed, shape)
                },
            )
            .collect()
    }

    /// The standalone inventory: the SQLite sink fed the events directly,
    /// flushed, and reopened through the query store.
    fn sqlite_inventory(events: &[AuditEvent], db: &TempDb) -> DiscoveryQueryStore {
        let sink = EndpointAggregatorSink::new(EndpointAggregatorSinkConfig {
            path: db.path.clone(),
            payload_capture_enabled: true,
            endpoint_limit: 0,
            signal_event_sender: None,
            signal_detector_config: SignalDetectorConfig::default(),
        })
        .expect("the SQLite sink should open");
        for event in events {
            sink.emit(event);
        }
        sink.flush().expect("the SQLite sink should flush");
        drop(sink);
        DiscoveryQueryStore::open(&db.path).expect("the SQLite query store should open")
    }

    /// The cluster inventory: the events ingested onto the stream and
    /// projected to completion in small batches (several flushes), then
    /// read through the PostgreSQL read store.
    async fn postgres_inventory(
        pool: &deadpool_postgres::Pool,
        events: &[AuditEvent],
    ) -> PostgresDiscoveryReadStore {
        ingest(pool, events).await;
        let store = Arc::new(PostgresDiscoveryStore::new(pool.clone()));
        let config = ProjectorConfig {
            payload_capture_enabled: true,
            endpoint_limit: 0,
            signal_detector_config: SignalDetectorConfig::default(),
            poll_interval: Duration::from_millis(10),
            batch_size: 7,
            flush_every: 5,
        };
        let mut term = begin_term(pool, &store, config, 1, None).await;
        let projected = term
            .project_until_caught_up(&CancellationToken::new())
            .await
            .expect("the projector should run")
            .expect("the term should catch up");
        assert_eq!(projected, events.len());
        PostgresDiscoveryReadStore::new(pool.clone())
    }

    fn endpoint_filters(sort: EndpointSort, limit: usize) -> EndpointListFilters {
        EndpointListFilters {
            method: None,
            endpoint_template_contains: None,
            endpoint_template_prefix: None,
            first_seen_after: None,
            first_seen_before: None,
            last_seen_after: None,
            last_seen_before: None,
            min_call_count: None,
            new_since_hours: DEFAULT_NEW_SINCE_HOURS,
            is_new: None,
            reviewed: None,
            sort,
            limit,
            cursor: None,
        }
    }

    fn signal_filters(limit: usize) -> SignalListFilters {
        SignalListFilters {
            state: None,
            signal_type: None,
            target_kind: None,
            target_key: None,
            limit,
            cursor: None,
        }
    }

    /// The comparable form of a read. `scrub_keys` are removed from every
    /// object (the ids and write timestamps each backend generates itself);
    /// every RFC 3339 string is re-rendered canonically, because the
    /// durable audit stream renders event times with fixed microseconds
    /// (`...:26.000000Z`) where the standalone sink keeps the event's own
    /// text (`...:26Z`) -- the same instant, which is what every ordering
    /// and filter compares; and page cursors are decoded (they are hex
    /// JSON on both backends) so the timestamps inside them get the same
    /// treatment and the cursor's content, not its bytes, is compared.
    fn comparable<T: serde::Serialize>(value: &T, scrub_keys: &[&str]) -> Value {
        fn canonicalize(value: &mut Value, scrub_keys: &[&str]) {
            match value {
                Value::Object(object) => {
                    for key in scrub_keys {
                        object.remove(*key);
                    }
                    for (key, child) in object.iter_mut() {
                        if key == "next_cursor" {
                            if let Some(decoded) = child
                                .as_str()
                                .and_then(|cursor| hex::decode(cursor).ok())
                                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                            {
                                *child = decoded;
                            }
                        }
                        canonicalize(child, scrub_keys);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        canonicalize(item, scrub_keys);
                    }
                }
                Value::String(text) => {
                    // Token-wise, so a timestamp quoted inside prose (a
                    // signal's explanation) is canonicalized as well.
                    let canonical = text
                        .split(' ')
                        .map(|token| match OffsetDateTime::parse(token, &Rfc3339) {
                            Ok(instant) => instant.format(&Rfc3339).expect("instant formats"),
                            Err(_) => token.to_owned(),
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    *text = canonical;
                }
                _ => {}
            }
        }
        let mut value = serde_json::to_value(value).expect("value serializes");
        canonicalize(&mut value, scrub_keys);
        value
    }

    /// Signals compare as a set: ids are per-backend UUIDs, so an order
    /// that breaks a `created_at` tie on the id is legitimately different.
    fn signal_set(signals: &[signals::Signal]) -> Vec<Value> {
        let mut set = signals
            .iter()
            .map(|signal| comparable(signal, &["id", "updated_at", "transitioned_at"]))
            .collect::<Vec<_>>();
        set.sort_by_key(|signal| signal.to_string());
        set
    }

    async fn all_signal_pages(
        store: &dyn DiscoveryReadStore,
        mut filters: SignalListFilters,
    ) -> Vec<signals::Signal> {
        let mut signals = Vec::new();
        loop {
            let page = store.list_signals(&filters).await.expect("signals page");
            signals.extend(page.signals);
            match page.next_cursor {
                Some(cursor) => filters.cursor = Some(cursor),
                None => return signals,
            }
        }
    }

    /// Walk the endpoint pages of both stores in lockstep and require each
    /// page, cursor included, to be identical.
    async fn assert_same_endpoint_pages(
        sqlite: &dyn DiscoveryReadStore,
        postgres: &dyn DiscoveryReadStore,
        mut filters: EndpointListFilters,
        include_open_signals: bool,
        context: &str,
    ) -> usize {
        let mut listed = 0;
        let mut pages = 0;
        loop {
            let left = sqlite
                .list_endpoints_with_open_signal_summaries(&filters, include_open_signals)
                .await
                .expect("SQLite page");
            let right = postgres
                .list_endpoints_with_open_signal_summaries(&filters, include_open_signals)
                .await
                .expect("PostgreSQL page");
            assert_eq!(
                comparable(&left, &[]),
                comparable(&right, &[]),
                "{context}: page {pages} (cursor {:?}) differs",
                filters.cursor
            );
            listed += left.endpoints.len();
            pages += 1;
            match left.next_cursor {
                Some(cursor) => filters.cursor = Some(cursor),
                None => return listed,
            }
        }
    }

    async fn parity_fixture(
        database: &TestDatabase,
        sqlite_db: &TempDb,
    ) -> (DiscoveryQueryStore, PostgresDiscoveryReadStore) {
        let events = parity_events();
        let pool = migrated_discovery_pool(database).await;
        let postgres = postgres_inventory(&pool, &events).await;
        let sqlite = sqlite_inventory(&events, sqlite_db);
        (sqlite, postgres)
    }

    #[tokio::test]
    async fn read_store_lists_endpoints_and_pages_like_the_sqlite_store() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let sqlite_db = TempDb::new("read-parity-endpoints");
        let (sqlite, postgres) = parity_fixture(&database, &sqlite_db).await;
        let sqlite: &dyn DiscoveryReadStore = &sqlite;
        let postgres: &dyn DiscoveryReadStore = &postgres;

        // The observed inventory, routed and unrouted endpoints alike.
        let observed = sqlite.observed_endpoints().await.expect("SQLite observed");
        assert_eq!(
            comparable(&observed, &[]),
            comparable(
                &postgres
                    .observed_endpoints()
                    .await
                    .expect("PostgreSQL observed"),
                &[]
            )
        );
        assert!(
            observed
                .iter()
                .any(|endpoint| endpoint.upstream_origin.is_none()),
            "the fixture has unrouted endpoints"
        );
        assert!(
            observed
                .iter()
                .any(|endpoint| endpoint.upstream_origin.is_some()),
            "the fixture has routed endpoints"
        );
        let endpoint_count = observed
            .iter()
            .map(|endpoint| (&endpoint.method, &endpoint.endpoint_template))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        assert!(endpoint_count >= 6, "six endpoints were observed");

        // Every sort, paged two at a time, with and without signal
        // summaries: identical pages and identical cursors.
        for sort in [
            EndpointSort::LastSeen,
            EndpointSort::CallCount,
            EndpointSort::FirstSeen,
        ] {
            for include_open_signals in [true, false] {
                let listed = assert_same_endpoint_pages(
                    sqlite,
                    postgres,
                    endpoint_filters(sort, 2),
                    include_open_signals,
                    &format!("sort {sort:?}, open signals {include_open_signals}"),
                )
                .await;
                assert_eq!(listed, endpoint_count, "every endpoint is paged, once");
            }
        }

        // Every filter the list accepts, and a few combinations.
        let mid = "2024-06-01T12:00:20Z".to_owned();
        let filtered = [
            EndpointListFilters {
                method: Some("GET".to_owned()),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                endpoint_template_contains: Some("ORDERS".to_owned()),
                ..endpoint_filters(EndpointSort::CallCount, 10)
            },
            EndpointListFilters {
                endpoint_template_prefix: Some("/users".to_owned()),
                ..endpoint_filters(EndpointSort::FirstSeen, 10)
            },
            EndpointListFilters {
                endpoint_template_contains: Some("%".to_owned()),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                min_call_count: Some(5),
                ..endpoint_filters(EndpointSort::CallCount, 10)
            },
            EndpointListFilters {
                is_new: Some(false),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                is_new: Some(true),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                is_new: Some(true),
                new_since_hours: MAX_NEW_SINCE_HOURS,
                ..endpoint_filters(EndpointSort::FirstSeen, 10)
            },
            EndpointListFilters {
                reviewed: Some(false),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                reviewed: Some(true),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                first_seen_after: Some(mid.clone()),
                ..endpoint_filters(EndpointSort::FirstSeen, 10)
            },
            EndpointListFilters {
                first_seen_before: Some(mid.clone()),
                ..endpoint_filters(EndpointSort::FirstSeen, 10)
            },
            EndpointListFilters {
                last_seen_after: Some(mid.clone()),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                last_seen_before: Some(mid.clone()),
                ..endpoint_filters(EndpointSort::LastSeen, 10)
            },
            EndpointListFilters {
                method: Some("GET".to_owned()),
                endpoint_template_prefix: Some("/".to_owned()),
                min_call_count: Some(4),
                last_seen_after: Some("2024-06-01T12:00:00Z".to_owned()),
                ..endpoint_filters(EndpointSort::CallCount, 1)
            },
        ];
        let mut non_empty = 0;
        for (index, filters) in filtered.into_iter().enumerate() {
            let listed = assert_same_endpoint_pages(
                sqlite,
                postgres,
                filters,
                true,
                &format!("filter set {index}"),
            )
            .await;
            if listed > 0 {
                non_empty += 1;
            }
        }
        assert!(non_empty >= 10, "most filter sets match rows");

        // Detail for every endpoint; `updated_at` is each backend's own
        // write time.
        for endpoint in &observed {
            for include_open_signals in [true, false] {
                let left = sqlite
                    .get_endpoint_with_open_signal_summaries(
                        &endpoint.method,
                        &endpoint.endpoint_template,
                        DEFAULT_NEW_SINCE_HOURS,
                        include_open_signals,
                    )
                    .await
                    .expect("SQLite detail")
                    .expect("the endpoint exists");
                let right = postgres
                    .get_endpoint_with_open_signal_summaries(
                        &endpoint.method,
                        &endpoint.endpoint_template,
                        DEFAULT_NEW_SINCE_HOURS,
                        include_open_signals,
                    )
                    .await
                    .expect("PostgreSQL detail")
                    .expect("the endpoint exists");
                assert_eq!(
                    comparable(&left, &["updated_at"]),
                    comparable(&right, &["updated_at"]),
                    "detail of {} {}",
                    endpoint.method,
                    endpoint.endpoint_template
                );
                assert_eq!(
                    left.open_signals.is_some(),
                    include_open_signals,
                    "the summary follows the permission"
                );
            }
        }
        assert!(sqlite
            .get_endpoint_with_open_signal_summaries("GET", "/nope", 24, true)
            .await
            .expect("SQLite detail")
            .is_none());
        assert!(postgres
            .get_endpoint_with_open_signal_summaries("GET", "/nope", 24, true)
            .await
            .expect("PostgreSQL detail")
            .is_none());

        // The inferred schema over the captured shapes, and none where
        // nothing was captured.
        let left = sqlite
            .inferred_request_schema("POST", "/orders")
            .await
            .expect("SQLite schema")
            .expect("POST /orders has samples");
        let right = postgres
            .inferred_request_schema("POST", "/orders")
            .await
            .expect("PostgreSQL schema")
            .expect("POST /orders has samples");
        assert_eq!(left, right);
        assert_eq!(left.sample_count, 8);
        assert!(left.json_body_keys.iter().any(|key| key.required));
        assert!(sqlite
            .inferred_request_schema("GET", "/orders")
            .await
            .expect("SQLite schema")
            .is_none());
        assert!(postgres
            .inferred_request_schema("GET", "/orders")
            .await
            .expect("PostgreSQL schema")
            .is_none());

        // Cursor validation: garbage, and a cursor minted for another sort.
        let garbage = EndpointListFilters {
            cursor: Some("not-a-cursor".to_owned()),
            ..endpoint_filters(EndpointSort::LastSeen, 2)
        };
        for store in [sqlite, postgres] {
            assert!(matches!(
                store
                    .list_endpoints_with_open_signal_summaries(&garbage, true)
                    .await,
                Err(DiscoveryQueryError::InvalidCursor {
                    parameter: "cursor"
                })
            ));
        }
        let first_page = postgres
            .list_endpoints_with_open_signal_summaries(
                &endpoint_filters(EndpointSort::LastSeen, 1),
                true,
            )
            .await
            .expect("first page");
        let wrong_sort = EndpointListFilters {
            cursor: first_page.next_cursor.clone(),
            ..endpoint_filters(EndpointSort::CallCount, 1)
        };
        for store in [sqlite, postgres] {
            assert!(matches!(
                store
                    .list_endpoints_with_open_signal_summaries(&wrong_sort, true)
                    .await,
                Err(DiscoveryQueryError::InvalidCursor {
                    parameter: "cursor"
                })
            ));
        }
    }

    #[tokio::test]
    async fn read_store_serves_signals_principals_and_reviews_like_the_sqlite_store() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let sqlite_db = TempDb::new("read-parity-signals");
        let (sqlite, postgres) = parity_fixture(&database, &sqlite_db).await;
        let sqlite: &dyn DiscoveryReadStore = &sqlite;
        let postgres: &dyn DiscoveryReadStore = &postgres;

        // Signals, paged three at a time and under every filter.
        let left = all_signal_pages(sqlite, signal_filters(3)).await;
        let right = all_signal_pages(postgres, signal_filters(3)).await;
        assert!(
            left.len() >= 4,
            "each of the four routed endpoints opened a signal (unrouted ones never do)"
        );
        assert_eq!(left.len(), right.len());
        assert_eq!(signal_set(&left), signal_set(&right));
        for filters in [
            SignalListFilters {
                signal_type: Some(signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE.to_owned()),
                ..signal_filters(10)
            },
            SignalListFilters {
                target_kind: Some(signals::PRINCIPAL_ENDPOINT_TARGET_KIND.to_owned()),
                ..signal_filters(10)
            },
            SignalListFilters {
                state: Some(SignalLifecycleState::Open),
                ..signal_filters(10)
            },
            SignalListFilters {
                state: Some(SignalLifecycleState::Dismissed),
                ..signal_filters(10)
            },
            SignalListFilters {
                target_key: Some(signals::endpoint_target_key("GET", "/orders")),
                ..signal_filters(10)
            },
        ] {
            let left = all_signal_pages(sqlite, filters.clone()).await;
            let right = all_signal_pages(postgres, filters).await;
            assert_eq!(signal_set(&left), signal_set(&right));
        }

        // Principals of the shared endpoint, one per page: identical pages
        // and cursors (nothing here is backend-generated).
        let mut principal_filters = PrincipalPageFilters {
            limit: 1,
            cursor: None,
        };
        let mut principals = Vec::new();
        loop {
            let left = sqlite
                .list_principals("GET", "/orders", &principal_filters)
                .await
                .expect("SQLite principals");
            let right = postgres
                .list_principals("GET", "/orders", &principal_filters)
                .await
                .expect("PostgreSQL principals");
            assert_eq!(comparable(&left, &[]), comparable(&right, &[]));
            principals.extend(left.principals);
            match left.next_cursor {
                Some(cursor) => principal_filters.cursor = Some(cursor),
                None => break,
            }
        }
        assert_eq!(principals.len(), 2, "alice and bob");
        let bob = principals
            .iter()
            .find(|principal| principal.user_id == "bob")
            .expect("bob was seen");

        // Bob's principal_new_to_endpoint history (he arrived on GET
        // /orders after alice), by his identity as the aggregator
        // canonicalized it: the issuer without its trailing slash.
        let issuer = bob.issuer.clone().unwrap_or_default();
        assert_eq!(issuer, "https://issuer.example");
        let left = sqlite
            .list_principal_endpoint_signals("bob", &issuer, &bob.auth_method, 10)
            .await
            .expect("SQLite history");
        let right = postgres
            .list_principal_endpoint_signals("bob", &issuer, &bob.auth_method, 10)
            .await
            .expect("PostgreSQL history");
        assert!(!left.is_empty(), "bob is new to at least one endpoint");
        assert_eq!(signal_set(&left), signal_set(&right));
        for store in [sqlite, postgres] {
            assert!(store
                .list_principal_endpoint_signals("bob", &issuer, &bob.auth_method, 0)
                .await
                .expect("history")
                .is_empty());
            assert!(store
                .list_principal_endpoint_signals(
                    "bob",
                    "https://elsewhere.example",
                    &bob.auth_method,
                    10
                )
                .await
                .expect("history")
                .is_empty());
            assert!(
                store
                    .list_principal_endpoint_signals("alice", &issuer, &bob.auth_method, 10)
                    .await
                    .expect("history")
                    .is_empty(),
                "alice was first everywhere, so she is new nowhere"
            );
        }

        // Reviews: set, observe through detail and the reviewed filter,
        // clear, and the unknown endpoint. `reviewed_at` is each backend's
        // own clock.
        let left = sqlite
            .set_endpoint_review("GET", "/orders", true, Some("reviewer"), None)
            .await
            .expect("SQLite review")
            .expect_applied("the endpoint exists");
        let right = postgres
            .set_endpoint_review("GET", "/orders", true, Some("reviewer"), None)
            .await
            .expect("PostgreSQL review")
            .expect_applied("the endpoint exists");
        assert_eq!(
            comparable(&left, &["reviewed_at"]),
            comparable(&right, &["reviewed_at"])
        );
        assert!(left.reviewed && left.reviewed_at.is_some());
        assert_eq!(left.revision, 1);
        for store in [sqlite, postgres] {
            let detail = store
                .get_endpoint_with_open_signal_summaries("GET", "/orders", 24, true)
                .await
                .expect("detail")
                .expect("exists");
            assert!(detail.reviewed);
            assert_eq!(detail.reviewed_by.as_deref(), Some("reviewer"));
            let reviewed = store
                .list_endpoints_with_open_signal_summaries(
                    &EndpointListFilters {
                        reviewed: Some(true),
                        ..endpoint_filters(EndpointSort::LastSeen, 10)
                    },
                    true,
                )
                .await
                .expect("reviewed list");
            assert_eq!(reviewed.endpoints.len(), 1);
            assert_eq!(reviewed.endpoints[0].endpoint_template, "/orders");
            assert_eq!(reviewed.endpoints[0].method, "GET");
            assert_eq!(detail.review_revision, 1);
            let cleared = store
                .set_endpoint_review("GET", "/orders", false, Some("reviewer"), None)
                .await
                .expect("clear review")
                .expect_applied("exists");
            assert!(!cleared.reviewed && cleared.reviewed_at.is_none());
            assert!(store
                .set_endpoint_review("GET", "/nope", true, Some("reviewer"), None)
                .await
                .expect("unknown review")
                .is_not_found());
        }

        // Signal lifecycle: the same logical signal on each side, moved to
        // acknowledged by the same actor.
        let new_endpoint_signal = |store: &'static str, signals: &[signals::Signal]| {
            signals
                .iter()
                .find(|signal| {
                    signal.signal_type == signals::NEW_ENDPOINT_SEEN_SIGNAL_TYPE
                        && signal.target.identity["endpoint_template"] == json!("/orders")
                        && signal.target.identity["method"] == json!("GET")
                })
                .map(|signal| signal.id.clone())
                .unwrap_or_else(|| panic!("{store} opened new_endpoint_seen for GET /orders"))
        };
        let left_id = new_endpoint_signal("SQLite", &left_signals(sqlite).await);
        let right_id = new_endpoint_signal("PostgreSQL", &left_signals(postgres).await);
        let from_open = TransitionPrecondition::from_state(SignalLifecycleState::Open);
        let left = sqlite
            .transition_signal(
                &left_id,
                SignalLifecycleState::Acknowledged,
                Some("reviewer"),
                from_open,
            )
            .await
            .expect("SQLite transition")
            .expect_applied("the signal exists");
        let right = postgres
            .transition_signal(
                &right_id,
                SignalLifecycleState::Acknowledged,
                Some("reviewer"),
                from_open,
            )
            .await
            .expect("PostgreSQL transition")
            .expect_applied("the signal exists");
        assert_eq!(
            signal_set(std::slice::from_ref(&left)),
            signal_set(std::slice::from_ref(&right))
        );
        assert_eq!(left.state, SignalLifecycleState::Acknowledged);
        assert_eq!(left.transitioned_by.as_deref(), Some("reviewer"));
        assert!(left.transitioned_at.is_some());
        assert_eq!(left.revision, 2);
        assert_eq!(right.revision, 2);
        for store in [sqlite, postgres] {
            let acknowledged = all_signal_pages(
                store,
                SignalListFilters {
                    state: Some(SignalLifecycleState::Acknowledged),
                    ..signal_filters(10)
                },
            )
            .await;
            assert_eq!(acknowledged.len(), 1);
            assert!(store
                .transition_signal(
                    "no-such-signal",
                    SignalLifecycleState::Dismissed,
                    None,
                    from_open
                )
                .await
                .expect("unknown transition")
                .is_not_found());
        }

        // Cursor validation on the signal and principal pages.
        for store in [sqlite, postgres] {
            assert!(matches!(
                store
                    .list_signals(&SignalListFilters {
                        cursor: Some("zz".to_owned()),
                        ..signal_filters(3)
                    })
                    .await,
                Err(DiscoveryQueryError::InvalidCursor {
                    parameter: "cursor"
                })
            ));
            assert!(matches!(
                store
                    .list_principals(
                        "GET",
                        "/orders",
                        &PrincipalPageFilters {
                            limit: 1,
                            cursor: Some("zz".to_owned()),
                        }
                    )
                    .await,
                Err(DiscoveryQueryError::InvalidCursor {
                    parameter: "principal_cursor"
                })
            ));
        }
    }

    async fn left_signals(store: &dyn DiscoveryReadStore) -> Vec<signals::Signal> {
        all_signal_pages(store, signal_filters(50)).await
    }

    /// The bulk schema read the cluster conformance refresher uses answers
    /// every requested endpoint in order, exactly as the single-endpoint
    /// read would, in one query; an endpoint whose samples are corrupt is
    /// answered with no schema instead of failing the whole set.
    #[tokio::test]
    async fn read_store_infers_schemas_in_bulk_and_skips_a_corrupt_endpoint() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let postgres = postgres_inventory(&pool, &parity_events()).await;
        let postgres: &dyn DiscoveryReadStore = &postgres;

        {
            let client = pool.get().await.expect("client");
            client
                .execute(
                    "INSERT INTO greengateway.discovery_payload_shape_samples
                         (method, endpoint_template, sample_slot, observed_at, shape_hash,
                          shape_json)
                     VALUES ('PUT', '/corrupt', 0, '2024-06-01T12:00:00Z', 'h', $1)",
                    &[&r#"{"json_body": 5}"#],
                )
                .await
                .expect("a corrupt sample row inserts");
        }

        let requested = [
            ("POST".to_owned(), "/orders".to_owned()),
            ("PUT".to_owned(), "/corrupt".to_owned()),
            ("GET".to_owned(), "/orders".to_owned()),
            ("GET".to_owned(), "/never-observed".to_owned()),
        ];
        let schemas = postgres
            .inferred_request_schemas(&requested)
            .await
            .expect("the bulk read answers");
        assert_eq!(schemas.len(), requested.len());
        let single = postgres
            .inferred_request_schema("POST", "/orders")
            .await
            .expect("single read")
            .expect("POST /orders has samples");
        assert_eq!(schemas[0].as_ref(), Some(&single));
        assert!(
            schemas[1].is_none(),
            "the corrupt endpoint is answered with no schema"
        );
        assert!(schemas[2].is_none(), "GET /orders captured nothing");
        assert!(schemas[3].is_none(), "an unknown endpoint has no schema");
        assert!(
            postgres
                .inferred_request_schema("PUT", "/corrupt")
                .await
                .is_err(),
            "the single-endpoint read still reports the corruption"
        );
        assert!(postgres
            .inferred_request_schemas(&[])
            .await
            .expect("an empty request answers")
            .is_empty());
    }

    // ------------------------------------------------------------------
    // Cluster membership and the maintenance ledger (issue #241, PR 13)
    // ------------------------------------------------------------------

    use crate::cluster_membership::{ClusterMembership, FingerprintAgreement};
    use crate::ha::InstanceIdentity;
    use crate::storage::{
        JobOutcome, MemberRegistration, MemberRevisions, PostgresMembershipStore,
    };

    const MEMBERS_DEPLOYMENT: &str = "deploy-members";

    fn registration(fingerprint_byte: char) -> MemberRegistration {
        MemberRegistration {
            binary_version: env!("CARGO_PKG_VERSION").to_owned(),
            schema_version: migrations::schema_version_range(),
            document_version: crate::cluster_membership::DOCUMENT_VERSION_RANGE,
            fingerprint: std::iter::repeat_n(fingerprint_byte, 64).collect(),
            capabilities: crate::storage::compatibility::BINARY_CAPABILITIES.to_vec(),
        }
    }

    fn member_store(pool: &deadpool_postgres::Pool) -> PostgresMembershipStore {
        PostgresMembershipStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            InstanceIdentity::generate(),
        )
    }

    /// Move a member's heartbeat into the past on the database clock, as
    /// a partitioned or crashed replica's row would look.
    async fn backdate_heartbeat(
        pool: &deadpool_postgres::Pool,
        instance_id: uuid::Uuid,
        seconds: f64,
    ) {
        let client = pool.get().await.expect("client");
        let updated = client
            .execute(
                "UPDATE greengateway.cluster_members
                 SET last_heartbeat_at = now() - make_interval(secs => $2::double precision)
                 WHERE instance_id = $1::text::uuid",
                &[&instance_id.to_string(), &seconds],
            )
            .await
            .expect("backdate");
        assert_eq!(updated, 1, "the member row exists to backdate");
    }

    /// Heartbeats create the row with the registration, refresh it with
    /// the revisions and the carried error code, and the ready/draining
    /// stamps are written once and count as heartbeats. Deployments never
    /// see each other's rows, and a malformed fingerprint is refused
    /// before it reaches the schema's check.
    #[tokio::test]
    async fn heartbeats_appear_update_and_carry_the_lifecycle_stamps() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = member_store(&pool);
        let registration = registration('a');
        let window = Duration::from_secs(30);

        store
            .heartbeat(&registration, MemberRevisions::default(), None)
            .await
            .expect("boot heartbeat");
        let members = store.members(window).await.expect("members");
        assert_eq!(members.len(), 1);
        let first = &members[0];
        assert_eq!(first.instance_id, store.instance_id());
        assert!(first.live);
        assert_eq!(first.fingerprint, registration.fingerprint);
        assert_eq!(first.binary_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            (first.schema_version_min, first.schema_version_max),
            migrations::schema_version_range()
        );
        assert_eq!(
            (first.document_version_min, first.document_version_max),
            (0, 1)
        );
        assert_eq!(first.compiled_security_revision, 0);
        assert_eq!(first.observed_security_revision, 0);
        assert!(first.ready_at.is_none() && first.draining_at.is_none());
        assert!(first.last_error_code.is_none());
        assert!(first.heartbeat_age_secs < 30.0);

        tokio::time::sleep(Duration::from_millis(20)).await;
        store
            .heartbeat(
                &registration,
                MemberRevisions {
                    compiled: 3,
                    observed: 5,
                },
                Some("unavailable"),
            )
            .await
            .expect("second heartbeat");
        let members = store.members(window).await.expect("members");
        assert_eq!(members.len(), 1, "a heartbeat refreshes, never duplicates");
        let second = &members[0];
        assert_eq!(second.started_at, first.started_at, "boot time is kept");
        assert!(
            second.last_heartbeat_at > first.last_heartbeat_at,
            "the heartbeat moved forward: {} -> {}",
            first.last_heartbeat_at,
            second.last_heartbeat_at
        );
        assert_eq!(second.compiled_security_revision, 3);
        assert_eq!(second.observed_security_revision, 5);
        assert_eq!(second.last_error_code.as_deref(), Some("unavailable"));

        store.mark_ready().await.expect("ready stamp");
        let ready_at = store.members(window).await.expect("members")[0]
            .ready_at
            .clone()
            .expect("ready_at is stamped");
        tokio::time::sleep(Duration::from_millis(20)).await;
        store.mark_ready().await.expect("repeat ready stamp");
        store.mark_draining().await.expect("draining stamp");
        let stamped = store.members(window).await.expect("members");
        assert_eq!(
            stamped[0].ready_at.as_deref(),
            Some(ready_at.as_str()),
            "the first ready instant is kept"
        );
        assert!(stamped[0].draining_at.is_some());
        assert!(
            stamped[0].last_heartbeat_at > second.last_heartbeat_at,
            "a stamp counts as a heartbeat"
        );

        let other_deployment = PostgresMembershipStore::new(
            pool.clone(),
            "deploy-elsewhere",
            InstanceIdentity::generate(),
        );
        assert!(
            other_deployment
                .members(window)
                .await
                .expect("members")
                .is_empty(),
            "deployments never see each other's rosters"
        );

        let mut malformed = registration.clone();
        malformed.fingerprint = "not-hex".to_owned();
        let error = store
            .heartbeat(&malformed, MemberRevisions::default(), None)
            .await
            .expect_err("a malformed fingerprint is refused");
        assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
    }

    /// PR 14's cluster status source over a real deployment: it reads the
    /// roster, the singleton's job ledger, the projector's singleton row
    /// (including the two columns PR 14 added to `checkpoint()`) and the
    /// audit stream head through the stores that own them, and reports the
    /// pool it was handed. A section whose read fails is absent rather
    /// than fatal, which is why every field is an `Option`.
    #[tokio::test]
    async fn the_cluster_status_source_reads_the_roster_projector_and_pool() {
        use crate::cluster_status::{ClusterStatusSource, PostgresClusterStatusSource};
        use crate::storage::postgres_discovery::PostgresDiscoveryStore;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;

        let leader = Arc::new(member_store(&pool));
        let follower = member_store(&pool);
        leader
            .heartbeat(
                &registration('a'),
                MemberRevisions {
                    compiled: 5,
                    observed: 5,
                },
                None,
            )
            .await
            .expect("the leader's boot row writes");
        leader.mark_ready().await.expect("the leader stamps ready");
        follower
            .heartbeat(&registration('a'), MemberRevisions::default(), None)
            .await
            .expect("the follower's boot row writes");

        // A claimed projector: the row now names a leader and carries a
        // fence, which is what the status view reports and judges against
        // the roster.
        let discovery = PostgresDiscoveryStore::new(pool.clone());
        discovery
            .claim_leadership(4, leader.instance_id())
            .await
            .expect("the projector claim succeeds");

        let source = PostgresClusterStatusSource::new(
            Arc::clone(&leader),
            Some(Arc::new(PostgresAuditEventStore::new(pool.clone(), None))),
            None,
            pool.clone(),
            Duration::from_secs(30),
        );
        let readout = source.read().await;

        let members = readout.members.expect("the roster reads");
        assert_eq!(members.len(), 2);
        assert!(members.iter().all(|member| member.live));
        assert!(
            members
                .iter()
                .any(|member| member.instance_id == leader.instance_id()
                    && member.ready_at.is_some()),
            "the stamped replica is reported ready"
        );
        assert!(
            members
                .iter()
                .all(|member| member.fingerprint == "a".repeat(64)),
            "the roster's fingerprints reach the readout unchanged; redaction is the API's layer"
        );

        assert_eq!(
            readout.leader_tasks.as_ref().map(Vec::len),
            Some(0),
            "no job has been adopted, which is an empty ledger and not a failed read"
        );

        let projector = readout.projector.expect("the projector row reads");
        assert_eq!(projector.fence, 4);
        assert_eq!(projector.leader_instance, Some(leader.instance_id()));
        assert!(
            (0.0..60.0).contains(&projector.updated_age_secs),
            "a claim taken a moment ago is seconds old, not {}",
            projector.updated_age_secs
        );

        assert_eq!(
            readout.audit_stream_head,
            Some(0),
            "an empty stream has a head of zero, not an unread section"
        );
        assert!(
            !readout.leading,
            "no maintenance runner was supplied, so this replica leads nothing"
        );
        let pool_facts = readout.pool.expect("the pool always reports");
        assert!(pool_facts.size >= 1);
        assert_eq!(pool_facts.waiting, 0);
    }

    /// A member that stops heartbeating is live until the window passes
    /// on the database clock, reported stale after it, and swept only by
    /// the singleton's sweep -- bounded per call, oldest first, and never
    /// touching a live row.
    #[tokio::test]
    async fn stale_members_are_swept_only_after_the_window() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let live = member_store(&pool);
        let silent = member_store(&pool);
        let older = member_store(&pool);
        for store in [&live, &silent, &older] {
            store
                .heartbeat(&registration('a'), MemberRevisions::default(), None)
                .await
                .expect("heartbeat");
        }
        backdate_heartbeat(&pool, silent.instance_id(), 10.0).await;
        backdate_heartbeat(&pool, older.instance_id(), 40.0).await;

        let wide = Duration::from_secs(60);
        let narrow = Duration::from_secs(5);
        let by_id = |members: Vec<crate::storage::ClusterMember>| {
            members
                .into_iter()
                .map(|member| (member.instance_id, member.live))
                .collect::<std::collections::HashMap<_, _>>()
        };
        let within_wide = by_id(live.members(wide).await.expect("members"));
        assert_eq!(within_wide.len(), 3);
        assert!(
            within_wide.values().all(|live| *live),
            "inside the window everyone is live"
        );
        let within_narrow = by_id(live.members(narrow).await.expect("members"));
        assert!(within_narrow[&live.instance_id()]);
        assert!(!within_narrow[&silent.instance_id()]);
        assert!(!within_narrow[&older.instance_id()]);

        assert_eq!(
            live.sweep_stale(wide, 10).await.expect("sweep"),
            0,
            "nothing is stale inside the wide window"
        );
        assert_eq!(
            live.sweep_stale(narrow, 1).await.expect("sweep"),
            1,
            "the sweep is bounded per call"
        );
        let after_one = by_id(live.members(wide).await.expect("members"));
        assert!(
            !after_one.contains_key(&older.instance_id()),
            "the oldest heartbeat goes first"
        );
        assert!(after_one.contains_key(&silent.instance_id()));
        assert_eq!(live.sweep_stale(narrow, 10).await.expect("sweep"), 1);
        let remaining = live.members(wide).await.expect("members");
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].instance_id,
            live.instance_id(),
            "a live row is never swept"
        );
        assert_eq!(live.sweep_stale(narrow, 10).await.expect("sweep"), 0);
    }

    /// Exercise real rate-limit fingerprints through the shared membership
    /// store, including a partial primary-key rotation and equivalent mounts.
    #[tokio::test]
    async fn rate_limit_configuration_drift_refuses_cluster_agreement() {
        use crate::config::Config;
        use crate::connections::local_secret::{LocalSecretKeyConfig, LocalSecretKeyRole};
        use crate::ha::static_config_fingerprint;
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let mut base = Config::test_defaults();
        base.state_backend = crate::config::StateBackend::Postgres;
        base.deployment_id = Some(MEMBERS_DEPLOYMENT.into());
        base.rate_limit_keyring = vec![
            LocalSecretKeyConfig {
                id: "generation-a".into(),
                file: "a.key".into(),
                role: LocalSecretKeyRole::Primary,
            },
            LocalSecretKeyConfig {
                id: "generation-b".into(),
                file: "b.key".into(),
                role: LocalSecretKeyRole::DecryptOnly,
            },
        ];
        let register_config = |config: &Config| {
            let mut value = registration('a');
            value.fingerprint = static_config_fingerprint(config).hex();
            value
        };
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);
        let first_store = member_store(&pool);
        let first_id = first_store.instance_id();
        let first = ClusterMembership::new(first_store, register_config(&base), heartbeat, window);
        assert_eq!(
            first.register_boot().await.unwrap(),
            FingerprintAgreement::Agreed
        );

        let mut rate_drift = base.clone();
        rate_drift.rate_limit_read_rps += 0.25;
        let mut burst_drift = base.clone();
        burst_drift.rate_limit_write_burst += 1;
        let mut generation_drift = base.clone();
        generation_drift.rate_limit_keyring[0].id = "generation-c".into();
        let mut primary_drift = base.clone();
        primary_drift.rate_limit_keyring[0].role = LocalSecretKeyRole::DecryptOnly;
        primary_drift.rate_limit_keyring[1].role = LocalSecretKeyRole::Primary;
        for changed in [rate_drift, burst_drift, generation_drift, primary_drift] {
            let candidate_store = member_store(&pool);
            let candidate = ClusterMembership::new(
                candidate_store.clone(),
                register_config(&changed),
                heartbeat,
                window,
            );
            assert!(
                matches!(candidate.register_boot().await.unwrap(), FingerprintAgreement::Disagreeing(ids) if ids.contains(&first_id))
            );
            assert_eq!(
                candidate.readiness().blocked_reason(),
                Some("config_fingerprint_mismatch")
            );
            assert_eq!(
                first.check_fingerprint_agreement().await.unwrap(),
                FingerprintAgreement::Agreed,
                "a divergent newcomer must not evict the serving incumbent"
            );
            candidate_store.mark_draining().await.unwrap();
        }

        let mut equivalent = base.clone();
        equivalent.rate_limit_keyring.reverse();
        for key in &mut equivalent.rate_limit_keyring {
            key.file = format!("other-replica/{}.key", key.id);
        }
        let same = ClusterMembership::new(
            member_store(&pool),
            register_config(&equivalent),
            heartbeat,
            window,
        );
        assert_eq!(
            same.register_boot().await.unwrap(),
            FingerprintAgreement::Agreed
        );
        assert_eq!(same.readiness().blocked_reason(), None);
    }

    /// The fingerprint gate: a lone replica agrees with itself; a second
    /// replica with another fingerprint is refused readiness while the
    /// first is live and not draining, and admitted once it drains or
    /// goes stale; a replica with the same fingerprint as every live
    /// member is admitted at once; and agreement, once granted, is not
    /// revoked by a later mismatched arrival.
    #[tokio::test]
    async fn readiness_is_refused_on_fingerprint_mismatch_and_granted_on_agreement() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);

        let first_store = member_store(&pool);
        let first_id = first_store.instance_id();
        let first =
            ClusterMembership::new(first_store.clone(), registration('a'), heartbeat, window);
        assert_eq!(
            first.register_boot().await.expect("boot"),
            FingerprintAgreement::Agreed,
            "a lone replica agrees with itself"
        );
        assert_eq!(first.readiness().blocked_reason(), None);

        let second_store = member_store(&pool);
        let second_id = second_store.instance_id();
        let second =
            ClusterMembership::new(second_store.clone(), registration('b'), heartbeat, window);
        assert_eq!(
            second.register_boot().await.expect("boot"),
            FingerprintAgreement::Disagreeing(vec![first_id]),
            "the live member with another fingerprint is named"
        );
        assert_eq!(
            second.readiness().blocked_reason(),
            Some("config_fingerprint_mismatch")
        );
        assert_eq!(
            second.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Disagreeing(vec![first_id]),
            "the refusal holds while the member is live"
        );
        assert_eq!(
            first.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Agreed,
            "agreement is sticky: the serving replica is not taken out by the newcomer"
        );

        let same_store = member_store(&pool);
        let same_id = same_store.instance_id();
        let same = ClusterMembership::new(same_store, registration('a'), heartbeat, window);
        assert_eq!(
            same.register_boot().await.expect("boot"),
            FingerprintAgreement::Disagreeing(vec![second_id]),
            "the mismatched newcomer blocks a later replica on the first's fingerprint too"
        );

        first_store.mark_draining().await.expect("drain");
        assert_eq!(
            second.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Disagreeing(vec![same_id]),
            "a draining member no longer blocks; a live one on the old fingerprint still does"
        );
        backdate_heartbeat(&pool, same_id, 60.0).await;
        assert_eq!(
            second.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Agreed,
            "a stale member no longer blocks"
        );
        assert_eq!(second.readiness().blocked_reason(), None);

        let third_store = member_store(&pool);
        let third = ClusterMembership::new(third_store, registration('c'), heartbeat, window);
        assert_eq!(
            third.register_boot().await.expect("boot"),
            FingerprintAgreement::Disagreeing(vec![second_id]),
            "only the live, non-draining member with another fingerprint blocks"
        );
        backdate_heartbeat(&pool, second_id, 60.0).await;
        assert_eq!(
            third.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Agreed,
            "a stale member no longer blocks"
        );

        let fourth_store = member_store(&pool);
        let fourth = ClusterMembership::new(fourth_store, registration('c'), heartbeat, window);
        assert_eq!(
            fourth.register_boot().await.expect("boot"),
            FingerprintAgreement::Agreed,
            "the same fingerprint as every live member is admitted at once"
        );
    }

    /// A boot whose startup fails after its row is written withdraws the
    /// row (issue #433, PR 3): it is stamped draining at once, never ready,
    /// so a newcomer on another fingerprint is not held at the door by a
    /// replica that will never serve. Withdrawing a boot whose row was
    /// never written writes none.
    #[tokio::test]
    async fn an_unserved_boot_withdraws_its_row_and_stops_holding_agreement() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);

        let unserved_store = member_store(&pool);
        let unserved_id = unserved_store.instance_id();
        let unserved = ClusterMembership::new(unserved_store, registration('a'), heartbeat, window);
        assert_eq!(
            unserved.register_boot().await.expect("boot"),
            FingerprintAgreement::Agreed
        );
        let newcomer =
            ClusterMembership::new(member_store(&pool), registration('b'), heartbeat, window);
        assert_eq!(
            newcomer.register_boot().await.expect("boot"),
            FingerprintAgreement::Disagreeing(vec![unserved_id]),
            "the starting row holds the newcomer at the door"
        );

        unserved.withdraw_unserved_boot().await;
        let members = unserved.store().members(window).await.expect("members");
        let row = members
            .iter()
            .find(|member| member.instance_id == unserved_id)
            .expect("the row stays until the maintenance sweep");
        assert!(row.draining_at.is_some(), "the unserved boot is draining");
        assert!(row.ready_at.is_none(), "and was never ready");
        assert_eq!(
            newcomer.check_fingerprint_agreement().await.expect("check"),
            FingerprintAgreement::Agreed,
            "a withdrawn boot no longer holds agreement"
        );

        let unwritten_store = member_store(&pool);
        let unwritten_id = unwritten_store.instance_id();
        let unwritten =
            ClusterMembership::new(unwritten_store, registration('c'), heartbeat, window);
        unwritten.withdraw_unserved_boot().await;
        assert!(unserved
            .store()
            .members(window)
            .await
            .expect("members")
            .iter()
            .all(|member| member.instance_id != unwritten_id));
    }

    /// The authority-event journal capacity is one row every producer in
    /// the deployment reserves against (issue #425), so a replica writes
    /// its configured value only as part of being admitted. A replica held
    /// at the fingerprint door with a lower capacity -- an old pod
    /// restarting mid-rollout after the fleet raised it, or a misconfigured
    /// one -- leaves the capacity the serving replicas enforce alone, at
    /// boot and on every heartbeat while it is held, and producers keep
    /// committing under it. Only once it is admitted (the serving replica
    /// drained) is its value the deployment's, and applied.
    #[tokio::test]
    async fn a_replica_held_at_the_fingerprint_door_never_rewrites_the_journal_capacity() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::JournalCapacity;
        use crate::storage::postgres_authority_events::{
            append_to_journal, JournalSource, PostgresAuthorityEventStore,
        };
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);
        let audit = AuditLog::new(Arc::new(CaptureSink::new()));
        let lifecycle = crate::lifecycle::GatewayLifecycle::new();
        let journal = Arc::new(PostgresAuthorityEventStore::new(pool.clone()));
        let journal_capacity = |capacity: u64| JournalCapacity {
            store: Arc::clone(&journal),
            capacity,
        };
        let enforced = || async { journal.stats().await.expect("journal stats").capacity };

        let serving_store = member_store(&pool);
        let serving = ClusterMembership::with_journal_capacity(
            serving_store.clone(),
            registration('a'),
            heartbeat,
            window,
            journal_capacity(2),
        );
        assert_eq!(
            serving.register_boot().await.expect("boot"),
            FingerprintAgreement::Agreed
        );
        assert_eq!(
            enforced().await,
            2,
            "an admitted replica applies its capacity before it serves"
        );

        let held_store = member_store(&pool);
        let held = ClusterMembership::with_journal_capacity(
            held_store,
            registration('b'),
            heartbeat,
            window,
            journal_capacity(1),
        );
        assert_eq!(
            held.register_boot().await.expect("boot"),
            FingerprintAgreement::Disagreeing(vec![serving_store.instance_id()])
        );
        assert_eq!(
            enforced().await,
            2,
            "a held replica's boot leaves the serving capacity alone"
        );
        held.tick_once(&lifecycle, None, &audit).await;
        held.tick_once(&lifecycle, None, &audit).await;
        assert_eq!(
            held.readiness().blocked_reason(),
            Some("config_fingerprint_mismatch")
        );
        assert_eq!(
            enforced().await,
            2,
            "so does every heartbeat while it is held"
        );
        // Producers reserve against the serving value: a second event still
        // commits where the held replica's capacity of 1 would refuse it.
        let client = pool.get().await.expect("client");
        for _ in 0..2 {
            append_to_journal(
                &client,
                JournalSource::ServiceTokenChange,
                &uuid::Uuid::new_v4().to_string(),
            )
            .await
            .expect("the serving capacity admits the event");
        }
        drop(client);

        serving_store.mark_draining().await.expect("drain");
        held.tick_once(&lifecycle, None, &audit).await;
        assert_eq!(held.readiness().blocked_reason(), None);
        assert_eq!(
            enforced().await,
            1,
            "admission applies the capacity the deployment now agrees on"
        );
    }

    /// Write a roster row the way a gateway that predates migration 17
    /// does: its heartbeat names no capabilities, so the row advertises
    /// nothing. Returns the row's instance ID.
    async fn insert_pre_protocol_member(pool: &deadpool_postgres::Pool) -> uuid::Uuid {
        let instance = uuid::Uuid::new_v4();
        pool.get()
            .await
            .expect("client")
            .execute(
                "INSERT INTO greengateway.cluster_members
                     (deployment_id, instance_id, boot_id, binary_version,
                      schema_version_min, schema_version_max,
                      document_version_min, document_version_max, fingerprint)
                 VALUES ($1, $2::text::uuid, $3::text::uuid, '1.0.1', 16, 16, 0, 0, repeat('a', 64))",
                &[
                    &MEMBERS_DEPLOYMENT,
                    &instance.to_string(),
                    &uuid::Uuid::new_v4().to_string(),
                ],
            )
            .await
            .expect("a pre-protocol member row inserts");
        instance
    }

    /// The heartbeat persists this binary's capability advertisement on
    /// every refresh, the roster returns it as written, and what a reader
    /// recognizes is decided by the reader: a newer gateway's name grants
    /// nothing here, and a row from a gateway that predates the column
    /// advertises nothing.
    #[tokio::test]
    async fn heartbeats_advertise_this_binarys_capabilities() {
        use crate::storage::compatibility::{Capability, RecognizedCapabilities};

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = member_store(&pool);
        let window = Duration::from_secs(30);
        store
            .heartbeat(&registration('a'), MemberRevisions::default(), None)
            .await
            .expect("boot heartbeat");
        let members = store.members(window).await.expect("members");
        assert_eq!(
            members[0].capabilities,
            "caller_operation_keys,delegated_token_purges,managed_http_mutation_v1,openapi_discovery_catalogs,openapi_repeated_query,openapi_swagger2_catalogs,\
             operation_requirements,policy_document_v1,policy_element_metadata,policy_role_descriptions,\
             policy_rule_case_insensitive,policy_rule_conditions,policy_tool_argument_conditions"
        );
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::OperationRequirements));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::PolicyRoleDescriptions));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::OpenApiSwagger2Catalogs));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::DelegatedTokenPurges));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::OpenApiDiscoveryCatalogs));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::PolicyDocumentV1));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::PolicyRuleConditions));
        assert!(RecognizedCapabilities::parse(&members[0].capabilities)
            .contains(Capability::PolicyToolArgumentConditions));
        assert_eq!(
            (
                members[0].document_version_min,
                members[0].document_version_max
            ),
            (0, 1),
            "this build advertises document formats 0 and 1"
        );

        // A newer gateway on the same instance would write names this one
        // does not know; the next heartbeat writes this binary's own set
        // back, because the advertisement is the running process's.
        pool.get()
            .await
            .expect("client")
            .execute(
                "UPDATE greengateway.cluster_members
                 SET capabilities = 'future_capability,operation_requirements'
                 WHERE instance_id = $1::text::uuid",
                &[&store.instance_id().to_string()],
            )
            .await
            .expect("plant a newer advertisement");
        let planted = store.members(window).await.expect("members");
        let recognized = RecognizedCapabilities::parse(&planted[0].capabilities);
        assert_eq!(recognized.names(), vec!["operation_requirements"]);
        assert_eq!(recognized.unrecognized(), 1);
        store
            .heartbeat(&registration('a'), MemberRevisions::default(), None)
            .await
            .expect("refresh");
        assert_eq!(
            store.members(window).await.expect("members")[0].capabilities,
            "caller_operation_keys,delegated_token_purges,managed_http_mutation_v1,openapi_discovery_catalogs,openapi_repeated_query,openapi_swagger2_catalogs,\
             operation_requirements,policy_document_v1,policy_element_metadata,policy_role_descriptions,\
             policy_rule_case_insensitive,policy_rule_conditions,policy_tool_argument_conditions"
        );

        let older = insert_pre_protocol_member(&pool).await;
        let members = store.members(window).await.expect("members");
        let older = members
            .iter()
            .find(|member| member.instance_id == older)
            .expect("the older member is on the roster");
        assert_eq!(older.capabilities, "");
        assert!(RecognizedCapabilities::parse(&older.capabilities)
            .names()
            .is_empty());
    }

    /// The operation gate over a real roster: a registered operation is
    /// admitted while every live member advertises it; a live member that
    /// does not -- a gateway that predates the protocol, still
    /// heartbeating -- holds it, draining or not, until its row goes stale
    /// on the database clock; every refusal is audited; and an
    /// unregistered requirement, an unreadable roster, or a roster missing
    /// this replica's own row is refused too.
    #[tokio::test]
    async fn a_gated_operation_waits_for_every_live_member_to_advertise_it() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::GatedWriteRequest;
        use crate::storage::compatibility::{
            Activation, Backfill, Capability, OperationAdmission, OperationRefusal,
            OperationRequirement, POLICY_ROLE_DESCRIPTIONS,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);

        let requirement = OperationRequirement {
            operation: "fixture.gated_write",
            minimum_schema: migrations::schema_version_range().0,
            document_format: Some(crate::cluster_membership::DOCUMENT_VERSION_RANGE.0),
            capability: Capability::OperationRequirements,
            backfill: Backfill::NotRequired,
            activation: Activation::LiveMembers,
        };
        let registry = [requirement];
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()));
        let request = GatedWriteRequest {
            request_id: "request-gate".to_owned(),
            source_ip: "203.0.113.9".to_owned(),
            actor: None,
        };

        let first_store = member_store(&pool);
        let first =
            ClusterMembership::new(first_store.clone(), registration('a'), heartbeat, window);
        first.register_boot().await.expect("boot");
        let second =
            ClusterMembership::new(member_store(&pool), registration('a'), heartbeat, window);
        second.register_boot().await.expect("boot");
        assert_eq!(
            first
                .admit_registered(&requirement, &registry, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 2 })
        );

        let older = insert_pre_protocol_member(&pool).await;
        let refused = first
            .admit_registered(&requirement, &registry, &audit, &request)
            .await;
        assert_eq!(
            refused,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older],
                live: 3
            })
        );
        // Every replica answers the same way: the decision is the roster's.
        assert!(matches!(
            second
                .admit_registered(&requirement, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement { .. })
        ));
        // The shipped operation is held by the same member: it advertises
        // nothing, so certainly not role descriptions.
        assert_eq!(
            first
                .admit_operation(&POLICY_ROLE_DESCRIPTIONS, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older],
                live: 3
            })
        );

        // A draining member is still answering what was routed to it.
        pool.get()
            .await
            .expect("client")
            .execute(
                "UPDATE greengateway.cluster_members SET draining_at = now()
                 WHERE instance_id = $1::text::uuid",
                &[&older.to_string()],
            )
            .await
            .expect("drain the older member");
        assert!(matches!(
            first
                .admit_registered(&requirement, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement { .. })
        ));
        backdate_heartbeat(&pool, older, 60.0).await;
        assert_eq!(
            first
                .admit_registered(&requirement, &registry, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 2 }),
            "a stale row no longer holds the operation"
        );
        assert_eq!(
            first
                .admit_operation(&POLICY_ROLE_DESCRIPTIONS, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 2 }),
            "both live members are this build, so the shipped operation is admitted"
        );

        // Only a registered requirement can be admitted.
        let unregistered = OperationRequirement {
            operation: "fixture.unregistered",
            ..requirement
        };
        assert_eq!(
            first
                .admit_registered(&unregistered, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::NotSupportedByThisBinary)
        );
        assert_eq!(
            first.admit_operation(&requirement, &audit, &request).await,
            Err(OperationRefusal::NotSupportedByThisBinary),
            "the shipped registry does not register the fixture"
        );

        // This replica's own row missing: the read cannot be shown to
        // describe the deployment.
        pool.get()
            .await
            .expect("client")
            .execute(
                "DELETE FROM greengateway.cluster_members WHERE instance_id = $1::text::uuid",
                &[&first_store.instance_id().to_string()],
            )
            .await
            .expect("remove this replica's row");
        assert_eq!(
            first
                .admit_registered(&requirement, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::RosterMissingThisReplica)
        );

        // An unreadable roster refuses rather than admits.
        let client = pool.get().await.expect("client");
        client
            .batch_execute(
                "ALTER TABLE greengateway.cluster_members RENAME TO cluster_members_hidden",
            )
            .await
            .expect("hide the roster");
        let unreadable = second
            .admit_registered(&requirement, &registry, &audit, &request)
            .await;
        client
            .batch_execute(
                "ALTER TABLE greengateway.cluster_members_hidden RENAME TO cluster_members",
            )
            .await
            .expect("restore the roster");
        assert_eq!(unreadable, Err(OperationRefusal::RosterUnavailable));

        // Every refusal above left one audit event naming the operation
        // and its reason, and none carries a member identifier.
        let expected_reasons = [
            "capability_not_advertised",
            "capability_not_advertised",
            "capability_not_advertised",
            "capability_not_advertised",
            "operation_not_supported",
            "operation_not_supported",
            "roster_missing_this_replica",
            "roster_unavailable",
        ];
        let started = std::time::Instant::now();
        while capture.len() < expected_reasons.len() && started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let events = capture.events();
        let reasons: Vec<&str> = events
            .iter()
            .map(|event| {
                assert_eq!(event.event_type, "cluster.operation_refused");
                assert_eq!(event.request_id, "request-gate");
                assert_eq!(event.source_ip, "203.0.113.9");
                assert!(!event.payload.to_string().contains(&older.to_string()));
                event.payload["reason"].as_str().expect("a reason")
            })
            .collect();
        assert_eq!(reasons, expected_reasons);
        assert_eq!(events[0].payload["operation"], "fixture.gated_write");
        assert_eq!(events[0].payload["capability"], "operation_requirements");
        assert_eq!(events[0].payload["lacking_members"], 1);
        assert_eq!(events[0].payload["live_members"], 3);
        assert_eq!(events[2].payload["operation"], "policy.role_descriptions");
        assert_eq!(events[2].payload["capability"], "policy_role_descriptions");
        assert_eq!(events[5].payload["operation"], "fixture.gated_write");
    }

    /// Write a roster row the way the build before policy v1 in cluster
    /// mode does: this schema and every capability it implemented, but not
    /// `policy_document_v1`, and document formats `0..=0`. Returns the row's
    /// instance ID.
    async fn insert_pre_v1_member(pool: &deadpool_postgres::Pool) -> uuid::Uuid {
        let instance = uuid::Uuid::new_v4();
        let (schema_min, schema_max) = migrations::schema_version_range();
        pool.get()
            .await
            .expect("client")
            .execute(
                "INSERT INTO greengateway.cluster_members
                     (deployment_id, instance_id, boot_id, binary_version,
                      schema_version_min, schema_version_max,
                      document_version_min, document_version_max, fingerprint,
                      capabilities)
                 VALUES ($1, $2::text::uuid, $3::text::uuid, 'pre-v1', $4, $5, 0, 0,
                         repeat('a', 64),
                         'delegated_token_purges,openapi_discovery_catalogs,'
                         || 'openapi_swagger2_catalogs,operation_requirements,'
                         || 'policy_role_descriptions')",
                &[
                    &MEMBERS_DEPLOYMENT,
                    &instance.to_string(),
                    &uuid::Uuid::new_v4().to_string(),
                    &schema_min,
                    &schema_max,
                ],
            )
            .await
            .expect("a pre-v1 member row inserts");
        instance
    }

    /// A policy v1 document (issue #243) with an id on every element kind.
    fn contract_policy_v1(id: &str) -> Policy {
        Policy::validate_json_value(json!({
            "schema_version": "1.0.0",
            "id": id,
            "default_action": "deny",
            "roles": { "reader": { "permissions": ["data:read"] } },
            "routes": [
                { "id": "data-read", "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" }
            ],
            "rules": [{ "id": "deny-admin", "path": "/admin/**", "action": "deny" }],
            "rate_limits": [{
                "id": "reader-burst",
                "principal": { "roles": ["reader"] },
                "requests_per_second": 2.5,
                "burst": 5
            }]
        }))
        .expect("the v1 fixture should validate")
    }

    /// Policy v1 in the cluster authority, behind the roster capability
    /// (issue #243). While a live member of the build before it is on the
    /// roster -- document formats `0..=0`, no `policy_document_v1` -- the
    /// gate refuses `policy.document_v1`, and so it does for a member that
    /// advertises the capability with a range that stops at 0; every refusal
    /// is audited. Once only members that read format 1 remain it admits, a
    /// v1 document commits, the active read serves it under v1 with its
    /// element ids and its ETag, and history returns it as committed. A 0.x
    /// revision committed after it is served as 0.x, at its own ETag.
    #[tokio::test]
    async fn policy_v1_documents_commit_read_and_serve_once_every_live_member_reads_them() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::GatedWriteRequest;
        use crate::storage::compatibility::{
            OperationAdmission, OperationRefusal, POLICY_DOCUMENT_V1,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()));
        let request = GatedWriteRequest {
            request_id: "request-policy-v1".to_owned(),
            source_ip: "203.0.113.9".to_owned(),
            actor: None,
        };
        let replica = ClusterMembership::new(
            member_store(&pool),
            registration('a'),
            Duration::from_secs(1),
            Duration::from_secs(30),
        );
        replica.register_boot().await.expect("boot");
        assert_eq!(
            replica
                .admit_operation(&POLICY_DOCUMENT_V1, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 1 }),
            "a deployment of this build alone admits v1"
        );

        let older = insert_pre_v1_member(&pool).await;
        assert_eq!(
            replica
                .admit_operation(&POLICY_DOCUMENT_V1, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older],
                live: 2
            })
        );
        assert_eq!(
            replica.check_operation(&POLICY_DOCUMENT_V1).await,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![older],
                live: 2
            }),
            "the read-only check reaches the same decision"
        );
        // The capability alone is not enough: the member must read format 1.
        pool.get()
            .await
            .expect("client")
            .execute(
                "UPDATE greengateway.cluster_members
                 SET capabilities = capabilities || ',policy_document_v1'
                 WHERE instance_id = $1::text::uuid",
                &[&older.to_string()],
            )
            .await
            .expect("advertise the capability without the format");
        assert!(matches!(
            replica
                .admit_operation(&POLICY_DOCUMENT_V1, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement { .. })
        ));
        backdate_heartbeat(&pool, older, 60.0).await;
        assert_eq!(
            replica
                .admit_operation(&POLICY_DOCUMENT_V1, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 1 }),
            "a stale row no longer holds the operation"
        );

        // Commit, read and serve.
        let initial = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Initialize,
                &policy_with_role("v0-base", "reader"),
                "op-1",
            ),
        )
        .await
        .expect("initialize should commit");
        let v1 = contract_policy_v1("v1-active");
        let committed = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: initial.etag.clone(),
                },
                &v1,
                "op-2",
            ),
        )
        .await
        .expect("a v1 document commits in cluster mode");
        assert_eq!(committed.policy, v1);
        let active = PolicyControlPlane::active(&*store)
            .await
            .expect("active read")
            .expect("an active policy");
        assert_eq!(active.policy, v1, "served exactly as committed");
        assert_eq!(active.policy.schema_version, "1.0.0");
        assert_eq!(active.etag, committed.etag);
        assert_eq!(active.version, committed.version);
        assert_eq!(active.policy.routes[0].id.as_deref(), Some("data-read"));
        assert_eq!(
            active.policy.rate_limits[0].id.as_deref(),
            Some("reader-burst")
        );
        let historical = store
            .get_version(committed.version)
            .await
            .expect("history read")
            .expect("the v1 version is in history");
        assert_eq!(historical.policy.as_ref(), Some(&v1));
        let page = store
            .list_versions(&PolicyHistoryListFilters {
                limit: 10,
                cursor: None,
                include_policy: true,
            })
            .await
            .expect("history list");
        assert_eq!(page.versions.len(), 2);
        assert_eq!(page.versions[0].policy.as_ref(), Some(&v1));

        // Back to 0.x: committed and served as 0.x, never as v1.
        let back = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: committed.etag.clone(),
                },
                &initial.policy,
                "op-3",
            ),
        )
        .await
        .expect("a 0.x revision commits after a v1 one");
        assert_eq!(back.etag, initial.etag, "the same document, the same ETag");
        let active = PolicyControlPlane::active(&*store)
            .await
            .expect("active read")
            .expect("an active policy");
        assert_eq!(active.policy, initial.policy);
        assert_eq!(active.policy.schema_version, "0.1.0");

        // Two refusals, each audited with the operation and its format.
        let started = std::time::Instant::now();
        while capture.len() < 2 && started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let events = capture.events();
        assert_eq!(events.len(), 2, "the read-only check audits nothing");
        for event in &events {
            assert_eq!(event.event_type, "cluster.operation_refused");
            assert_eq!(event.payload["operation"], "policy.document_v1");
            assert_eq!(event.payload["capability"], "policy_document_v1");
            assert_eq!(event.payload["document_format"], 1);
            assert_eq!(event.payload["reason"], "capability_not_advertised");
            assert!(!event.payload.to_string().contains(&older.to_string()));
        }
    }

    /// A policy v1 document with identity mappings (issue #243) in the
    /// cluster authority is judged exactly as standalone mode judges it:
    /// this build enforces mappings on every serving lane, so the store
    /// commits the document, keeps the mappings exactly, and serves it back
    /// from the active read and from history as the committed policy at the
    /// committed ETag, in mapped-role mode.
    #[tokio::test]
    async fn a_v1_document_with_identity_mappings_is_served_from_the_cluster_authority() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, _pool) = migrated_policy_store(&database).await;
        let document = json!({
            "schema_version": "1.0.0",
            "id": "mapped-roles",
            "default_action": "deny",
            "roles": {
                "admin": { "permissions": ["admin:policy:write"] },
                "reader": { "permissions": ["data:read"] }
            },
            "identity_mappings": [{
                "id": "idp-readers",
                "issuer": "https://idp.example.test/",
                "organizations": ["acme"],
                "grant_roles": ["reader"]
            }],
            "routes": [
                { "id": "data-read", "methods": ["GET"], "path_prefix": "/data", "permission": "data:read" }
            ]
        });
        let mapped = Policy::validate_json_value(document)
            .expect("this build accepts identity mappings in both modes");
        assert!(mapped.identity_mappings.is_some());

        let initial = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Initialize,
                &policy_with_role("mapped-base", "reader"),
                "op-1",
            ),
        )
        .await
        .expect("initialize should commit");
        let committed = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: initial.etag.clone(),
                },
                &mapped,
                "op-2",
            ),
        )
        .await
        .expect("a v1 document with identity mappings commits in cluster mode");

        let active = PolicyControlPlane::active(&*store)
            .await
            .expect("a document this build enforces is served")
            .expect("an active policy");
        assert_eq!(active.etag, committed.etag);
        assert_eq!(active.policy, mapped, "the mappings are served exactly");
        let historical = store
            .get_version(committed.version)
            .await
            .expect("history read")
            .expect("the version is in history");
        assert_eq!(historical.policy.as_ref(), Some(&mapped));
    }

    /// A policy v1 document whose rules carry conditions (issue #243) in the
    /// cluster authority. The store commits format 1 whatever it carries and
    /// keeps the conditions exactly: the stored document reads back as the
    /// committed policy at the committed ETag, and the active read serves it
    /// with every condition -- request leaves and a tool argument alike --
    /// as standalone mode serves it.
    #[tokio::test]
    async fn a_v1_document_with_rule_conditions_commits_and_is_served_in_cluster_mode() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let (store, pool) = migrated_policy_store(&database).await;
        let document = json!({
            "schema_version": "1.0.0",
            "id": "typed-matchers",
            "default_action": "deny",
            "roles": {
                "admin": { "permissions": ["admin:policy:write"] },
                "reader": { "permissions": ["data:read"] }
            },
            "identity_mappings": [{
                "id": "idp-readers",
                "issuer": "https://idp.example.test/",
                "organizations": ["acme"],
                "grant_roles": ["reader"]
            }],
            "rules": [
                {
                    "id": "internal-reads",
                    "path": "/data/**",
                    "action": "allow",
                    "conditions": { "any": [
                        { "source_network": { "cidrs": ["10.0.0.0/8"] } },
                        { "header": { "name": "x-environment", "in": ["staging"] } }
                    ] }
                },
                {
                    "id": "no-eu-exports",
                    "tool_name": "reports.export",
                    "action": "deny",
                    "conditions": { "tool_argument": { "pointer": "/region", "in": ["eu"] } }
                }
            ]
        });
        let typed = Policy::validate_json_value(document.clone())
            .expect("this build serves every rule condition");

        let initial = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Initialize,
                &policy_with_role("typed-base", "reader"),
                "op-1",
            ),
        )
        .await
        .expect("initialize should commit");
        let committed = PolicyControlPlane::commit(
            &*store,
            commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: initial.etag.clone(),
                },
                &typed,
                "op-2",
            ),
        )
        .await
        .expect("format 1 commits in cluster mode");

        let stored: String = pool
            .get()
            .await
            .expect("client")
            .query_one(
                "SELECT document::text FROM greengateway.policy_documents WHERE version = $1",
                &[&committed.version],
            )
            .await
            .expect("the stored document reads")
            .get(0);
        let stored: Value = serde_json::from_str(&stored).expect("the stored document is JSON");
        let reread = Policy::validate_json_value(stored)
            .expect("the stored document is the committed v1 document");
        assert_eq!(reread, typed, "the matchers are kept exactly");
        assert_eq!(
            crate::policy_etag(&reread).expect("ETag"),
            committed.etag,
            "at the committed ETag"
        );

        let active = PolicyControlPlane::active(&*store)
            .await
            .expect("active read")
            .expect("an active policy");
        assert_eq!(active.etag, committed.etag);
        assert_eq!(active.policy.schema_version, "1.0.0");
        assert!(
            active
                .policy
                .rules
                .iter()
                .all(|rule| rule.conditions.is_some()),
            "every rule is served with its conditions"
        );
    }

    // ------------------------------------------------------------------
    // The durable contract fence and the backfill ledger (issue #426, PR 3)
    // ------------------------------------------------------------------

    /// A registration of this binary that advertises only the protocol: the
    /// shape of the prepared release of issue #426's pair, which serves the
    /// same schema but was built before role descriptions.
    fn prepared_registration(fingerprint_byte: char) -> MemberRegistration {
        MemberRegistration {
            capabilities: vec![crate::storage::compatibility::Capability::OperationRequirements],
            ..registration(fingerprint_byte)
        }
    }

    /// Raise the contract fence the way a newer build's admission leaves
    /// it, writing the row directly: the generation advances and nothing is
    /// lowered, which is all the forward-only trigger admits.
    async fn raise_fence_directly(
        pool: &deadpool_postgres::Pool,
        minimum_schema: i32,
        capabilities: &str,
    ) {
        let updated = pool
            .get()
            .await
            .expect("client")
            .execute(
                "UPDATE greengateway.contract_fence
                 SET generation = generation + 1,
                     minimum_schema = GREATEST(minimum_schema, $1),
                     capabilities = $2,
                     raised_at = now(),
                     raised_by = 'fixture.newer_build'
                 WHERE singleton",
                &[&minimum_schema, &capabilities],
            )
            .await
            .expect("a forward-only raise is accepted");
        assert_eq!(updated, 1, "the fence row exists to raise");
    }

    async fn wait_for_events(capture: &crate::audit::sink::tests::CaptureSink, count: usize) {
        let started = std::time::Instant::now();
        while capture.len() < count && started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The fence decides at every heartbeat: an open fence admits every
    /// build of this schema; a raised one admits exactly the builds that
    /// serve its minimum schema and implement every fenced capability. A
    /// replica paused past the stale window while the deployment moved past
    /// its build resumes into a heartbeat that writes nothing, refuses
    /// readiness for good and audits that once; once swept, it cannot come
    /// back, and a restart of the same build is refused at its boot row.
    #[tokio::test]
    async fn a_build_the_contract_fence_excludes_can_neither_boot_nor_rejoin() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::BootRegistrationError;
        use crate::ha::ClusterReadiness;
        use crate::storage::HeartbeatOutcome;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);
        let serving_max = migrations::schema_version_range().1;
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()));
        let lifecycle = crate::lifecycle::GatewayLifecycle::new();

        // The fence migration 20 seeds admits both builds.
        let running_store = member_store(&pool);
        let running =
            ClusterMembership::new(running_store.clone(), registration('a'), heartbeat, window);
        running
            .register_boot()
            .await
            .expect("an open fence admits this build");
        assert_eq!(running.readiness().blocked_reason(), None);
        let prepared_store = member_store(&pool);
        assert_eq!(
            prepared_store
                .heartbeat(
                    &prepared_registration('a'),
                    MemberRevisions::default(),
                    None
                )
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Written
        );

        // Raised for role descriptions: the full build still writes; the
        // prepared one is refused, and its row is not refreshed.
        backdate_heartbeat(&pool, prepared_store.instance_id(), 60.0).await;
        raise_fence_directly(&pool, 0, "operation_requirements,policy_role_descriptions").await;
        assert_eq!(
            running_store
                .heartbeat(&registration('a'), MemberRevisions::default(), None)
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Written
        );
        assert_eq!(
            prepared_store
                .heartbeat(
                    &prepared_registration('a'),
                    MemberRevisions::default(),
                    None
                )
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Fenced
        );
        let prepared_row = running_store
            .members(window)
            .await
            .expect("members")
            .into_iter()
            .find(|member| member.instance_id == prepared_store.instance_id())
            .expect("the prepared row is still on the roster");
        assert!(!prepared_row.live, "a fenced heartbeat refreshes nothing");
        // Nor do its ready and draining stamps, which also count as
        // heartbeats: a replica stopped before its next heartbeat found out
        // must not reappear live on its way out.
        prepared_store.mark_ready().await.expect("ready stamp");
        prepared_store
            .mark_draining()
            .await
            .expect("draining stamp");
        let prepared_row = running_store
            .members(window)
            .await
            .expect("members")
            .into_iter()
            .find(|member| member.instance_id == prepared_store.instance_id())
            .expect("the prepared row is still on the roster");
        assert!(
            !prepared_row.live && prepared_row.ready_at.is_none(),
            "a fenced stamp refreshes nothing: {prepared_row:?}"
        );
        assert!(prepared_row.draining_at.is_none(), "{prepared_row:?}");
        // The raised fence still admits the full build's stamp.
        running_store.mark_ready().await.expect("ready stamp");
        assert!(running_store
            .members(window)
            .await
            .expect("members")
            .iter()
            .any(|member| member.instance_id == running_store.instance_id()
                && member.live
                && member.ready_at.is_some()));

        // Raised past this build's serving range while it is paused past
        // the stale window. It resumes: the heartbeat lands nowhere.
        backdate_heartbeat(&pool, running_store.instance_id(), 60.0).await;
        raise_fence_directly(
            &pool,
            serving_max + 1,
            "operation_requirements,policy_role_descriptions",
        )
        .await;
        assert_eq!(
            running_store
                .heartbeat(&registration('a'), MemberRevisions::default(), None)
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Fenced
        );
        assert!(running_store
            .members(window)
            .await
            .expect("members")
            .iter()
            .all(|member| !member.live));

        // Its own heartbeat task: refused for good, audited once.
        running.tick_once(&lifecycle, None, &audit).await;
        running.tick_once(&lifecycle, None, &audit).await;
        assert_eq!(
            running.readiness().blocked_reason(),
            Some(ClusterReadiness::CONTRACT_FENCED)
        );
        wait_for_events(&capture, 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let events = capture.events();
        assert_eq!(
            events.len(),
            1,
            "the transition is audited once: {events:?}"
        );
        assert_eq!(events[0].event_type, "cluster.contract_fenced");
        assert_eq!(events[0].payload["reason"], "contract_fenced");
        assert_eq!(events[0].payload["fence_generation"], 2);
        assert_eq!(events[0].payload["minimum_schema"], serving_max + 1);
        assert_eq!(events[0].payload["schema_max"], serving_max);
        assert_eq!(events[0].payload["missing_capabilities"], 0);
        assert!(!events[0]
            .payload
            .to_string()
            .contains(&running_store.instance_id().to_string()));

        // Swept, neither replica can come back.
        assert_eq!(
            running_store.sweep_stale(window, 10).await.expect("sweep"),
            2
        );
        for (store, registration) in [
            (&running_store, registration('a')),
            (&prepared_store, prepared_registration('a')),
        ] {
            assert_eq!(
                store
                    .heartbeat(&registration, MemberRevisions::default(), None)
                    .await
                    .expect("heartbeat"),
                HeartbeatOutcome::Fenced
            );
        }
        assert!(running_store
            .members(window)
            .await
            .expect("members")
            .is_empty());

        // And a restart of this build is refused at its boot row.
        let restarted =
            ClusterMembership::new(member_store(&pool), registration('a'), heartbeat, window);
        assert!(matches!(
            restarted.register_boot().await,
            Err(BootRegistrationError::ContractFenced)
        ));
        assert_eq!(
            restarted.readiness().blocked_reason(),
            Some(ClusterReadiness::CONTRACT_FENCED)
        );
        assert!(running_store
            .members(window)
            .await
            .expect("members")
            .is_empty());
    }

    /// A heartbeat that arrives while a raise holds the fence row waits for
    /// it and is judged against the raised fence: it cannot slip in behind
    /// a raise whose roster read did not see it.
    #[tokio::test]
    async fn a_heartbeat_racing_a_fence_raise_waits_for_it_and_is_refused() {
        use crate::storage::HeartbeatOutcome;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = member_store(&pool);
        assert_eq!(
            store
                .heartbeat(&registration('a'), MemberRevisions::default(), None)
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Written
        );

        let raiser = pool.get().await.expect("client");
        raiser
            .batch_execute(
                "BEGIN;
                 SELECT 1 FROM greengateway.contract_fence WHERE singleton FOR UPDATE;
                 UPDATE greengateway.contract_fence
                 SET generation = generation + 1,
                     capabilities = 'future_capability',
                     raised_at = now(),
                     raised_by = 'fixture.newer_build'
                 WHERE singleton;",
            )
            .await
            .expect("a raise is in flight");
        let racing = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .heartbeat(&registration('a'), MemberRevisions::default(), None)
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !racing.is_finished(),
            "the heartbeat waits behind the raise's row lock"
        );
        raiser.batch_execute("COMMIT").await.expect("commit");
        assert_eq!(
            racing.await.expect("join").expect("heartbeat"),
            HeartbeatOutcome::Fenced,
            "and is judged against the fence the raise committed"
        );
    }

    /// An operation declaring a durable fence is admitted only by raising
    /// the fence, in the transaction that confirms every live member already
    /// meets the raised fence: a live prepared member holds it, a stale one
    /// does not -- and once it is raised, that member cannot rejoin. The
    /// raise is idempotent, audited, refused while a migrator holds the
    /// schema lock or the ledger is not this build's, waits for a backfill
    /// to be recorded verified, and cannot be overtaken by a heartbeat that
    /// was mid-statement when it began.
    #[tokio::test]
    async fn a_durable_fence_operation_raises_the_fence_only_when_every_live_member_meets_it() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::{BootRegistrationError, GatedWriteRequest};
        use crate::storage::compatibility::{
            Activation, Backfill, BackfillState, Capability, OperationAdmission, OperationRefusal,
            OperationRequirement,
        };
        use crate::storage::HeartbeatOutcome;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let heartbeat = Duration::from_secs(1);
        let window = Duration::from_secs(30);
        let serving = migrations::schema_version_range();

        let fenced = OperationRequirement {
            operation: "fixture.fenced_write",
            minimum_schema: serving.0,
            document_format: None,
            capability: Capability::PolicyRoleDescriptions,
            backfill: Backfill::NotRequired,
            activation: Activation::DurableFence,
        };
        let backfilled = OperationRequirement {
            operation: "fixture.backfilled_write",
            backfill: Backfill::Required {
                name: "fixture_backfill",
            },
            ..fenced
        };
        let live_backfilled = OperationRequirement {
            operation: "fixture.live_backfilled_write",
            activation: Activation::LiveMembers,
            ..backfilled
        };
        let registry = [fenced, backfilled, live_backfilled];
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()));
        let request = GatedWriteRequest {
            request_id: "request-fence".to_owned(),
            source_ip: "203.0.113.9".to_owned(),
            actor: None,
        };
        let read_fence = |pool: deadpool_postgres::Pool| async move {
            crate::storage::read_contract_fence(&pool)
                .await
                .expect("the fence reads")
        };

        let successor_store = member_store(&pool);
        let successor = ClusterMembership::new(
            successor_store.clone(),
            registration('a'),
            heartbeat,
            window,
        );
        successor.register_boot().await.expect("boot");
        let prepared_store = member_store(&pool);
        let prepared = ClusterMembership::new(
            prepared_store.clone(),
            prepared_registration('a'),
            heartbeat,
            window,
        );
        prepared.register_boot().await.expect("boot");

        // A live prepared member holds the raise, and nothing is written.
        assert_eq!(
            successor
                .admit_registered(&fenced, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![prepared_store.instance_id()],
                live: 2
            })
        );
        assert_eq!(read_fence(pool.clone()).await.generation, 0);

        // Stopped and stale, it no longer holds it: the fence is raised in
        // the admitting transaction.
        backdate_heartbeat(&pool, prepared_store.instance_id(), 60.0).await;
        assert_eq!(
            successor
                .admit_registered(&fenced, &registry, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 1 })
        );
        let raised = read_fence(pool.clone()).await;
        assert_eq!(raised.generation, 1);
        assert_eq!(raised.minimum_schema, serving.0);
        assert_eq!(raised.capabilities, "policy_role_descriptions");
        let raised_by: String = pool
            .get()
            .await
            .expect("client")
            .query_one(
                "SELECT raised_by FROM greengateway.contract_fence WHERE singleton",
                &[],
            )
            .await
            .expect("the fence reads")
            .get(0);
        assert_eq!(raised_by, "fixture.fenced_write");

        // The stale member's return is refused, and so is a new boot of it.
        assert_eq!(
            prepared_store
                .heartbeat(
                    &prepared_registration('a'),
                    MemberRevisions::default(),
                    None
                )
                .await
                .expect("heartbeat"),
            HeartbeatOutcome::Fenced
        );
        let again = ClusterMembership::new(
            member_store(&pool),
            prepared_registration('a'),
            heartbeat,
            window,
        );
        assert!(matches!(
            again.register_boot().await,
            Err(BootRegistrationError::ContractFenced)
        ));

        // A repeat admission is the same decision and writes nothing.
        assert_eq!(
            successor
                .admit_registered(&fenced, &registry, &audit, &request)
                .await,
            Ok(OperationAdmission { live_members: 1 })
        );
        assert_eq!(read_fence(pool.clone()).await.generation, 1);

        // A migrator holding the schema lock refuses the decision outright.
        let migrator = pool.get().await.expect("client");
        migrator
            .execute(
                "SELECT pg_advisory_lock($1)",
                &[&migrations::migration_lock_key()],
            )
            .await
            .expect("hold the migration lock");
        assert_eq!(
            successor
                .admit_registered(&fenced, &registry, &audit, &request)
                .await,
            Err(OperationRefusal::MigrationInProgress)
        );
        migrator
            .execute(
                "SELECT pg_advisory_unlock($1)",
                &[&migrations::migration_lock_key()],
            )
            .await
            .expect("release the migration lock");
        drop(migrator);

        // A ledger this build does not serve refuses it too.
        let ledger = pool.get().await.expect("client");
        ledger
            .execute(
                "INSERT INTO greengateway.schema_migrations (version, name, checksum)
                 VALUES ($1, 'from_a_newer_gateway', repeat('0', 64))",
                &[&(i64::from(serving.1) + 1)],
            )
            .await
            .expect("plant a newer migration");
        let unserved = successor
            .admit_registered(&fenced, &registry, &audit, &request)
            .await;
        ledger
            .execute(
                "DELETE FROM greengateway.schema_migrations WHERE version = $1",
                &[&(i64::from(serving.1) + 1)],
            )
            .await
            .expect("remove it");
        assert_eq!(unserved, Err(OperationRefusal::SchemaNotServed));

        // A backfill is admitted only once it is recorded verified, on both
        // paths through the gate.
        let set_backfill = |state: Option<&'static str>| {
            let pool = pool.clone();
            async move {
                let client = pool.get().await.expect("client");
                client
                    .execute("DELETE FROM greengateway.schema_backfills", &[])
                    .await
                    .expect("clear the ledger");
                if let Some(state) = state {
                    client
                        .execute(
                            "INSERT INTO greengateway.schema_backfills (name, state, finished_at)
                             VALUES ('fixture_backfill', $1,
                                     CASE WHEN $1 = 'running' THEN NULL ELSE now() END)",
                            &[&state],
                        )
                        .await
                        .expect("record the backfill");
                }
            }
        };
        for (row, state) in [
            (None, BackfillState::Missing),
            (Some("running"), BackfillState::Running),
            (Some("failed"), BackfillState::Failed),
        ] {
            set_backfill(row).await;
            for requirement in [&backfilled, &live_backfilled] {
                assert_eq!(
                    successor
                        .admit_registered(requirement, &registry, &audit, &request)
                        .await,
                    Err(OperationRefusal::BackfillUnverified {
                        backfill: "fixture_backfill",
                        state: Some(state)
                    }),
                    "{}: {state:?}",
                    requirement.operation
                );
            }
        }
        set_backfill(Some("verified")).await;
        for requirement in [&backfilled, &live_backfilled] {
            assert_eq!(
                successor
                    .admit_registered(requirement, &registry, &audit, &request)
                    .await,
                Ok(OperationAdmission { live_members: 1 }),
                "{}",
                requirement.operation
            );
        }

        // A heartbeat mid-statement when the raise begins is not overtaken:
        // the raise waits for it and then counts it. A booting member that
        // lacks the capability holds FOR SHARE as its heartbeat does, writes
        // its row, and commits after the raise has asked for the lock.
        let fresh = create_test_database(&admin_dsn).await;
        let fresh_pool = migrated_limits_pool(&fresh).await;
        let admitting_store = member_store(&fresh_pool);
        let admitting = ClusterMembership::new(
            admitting_store.clone(),
            registration('a'),
            heartbeat,
            window,
        );
        admitting.register_boot().await.expect("boot");
        let booting = uuid::Uuid::new_v4();
        let joiner = fresh_pool.get().await.expect("client");
        joiner
            .batch_execute(&format!(
                "BEGIN;
                 SELECT 1 FROM greengateway.contract_fence WHERE singleton FOR SHARE;
                 INSERT INTO greengateway.cluster_members
                     (deployment_id, instance_id, boot_id, binary_version,
                      schema_version_min, schema_version_max,
                      document_version_min, document_version_max, fingerprint, capabilities)
                 VALUES ('{MEMBERS_DEPLOYMENT}', '{booting}', '{}', '1.0.1', {min}, {max}, 0, 0,
                         repeat('a', 64), 'operation_requirements');",
                uuid::Uuid::new_v4(),
                min = serving.0,
                max = serving.1,
            ))
            .await
            .expect("a heartbeat is mid-statement");
        let admission = tokio::spawn({
            let audit = audit.clone();
            let request = request.clone();
            async move {
                admitting
                    .admit_registered(&fenced, &registry, &audit, &request)
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !admission.is_finished(),
            "the raise waits for the heartbeat's share lock"
        );
        joiner.batch_execute("COMMIT").await.expect("commit");
        assert_eq!(
            admission.await.expect("join"),
            Err(OperationRefusal::MembersLackRequirement {
                lacking: vec![booting],
                live: 2
            }),
            "the raise saw the member that joined before it took the lock"
        );
        assert_eq!(read_fence(fresh_pool.clone()).await.generation, 0);

        // One raise was audited, with the numbers before and after, and
        // every refusal above was audited as one, none naming a member.
        wait_for_events(&capture, 11).await;
        let events = capture.events();
        let raised_events: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == "cluster.contract_fence_raised")
            .collect();
        assert_eq!(raised_events.len(), 1, "{events:?}");
        assert_eq!(raised_events[0].request_id, "request-fence");
        assert_eq!(
            raised_events[0].payload["operation"],
            "fixture.fenced_write"
        );
        assert_eq!(raised_events[0].payload["outcome"], "raised");
        assert_eq!(raised_events[0].payload["previous_generation"], 0);
        assert_eq!(raised_events[0].payload["fence_generation"], 1);
        assert_eq!(raised_events[0].payload["minimum_schema"], serving.0);
        assert_eq!(raised_events[0].payload["live_members"], 1);
        let reasons: Vec<&str> = events
            .iter()
            .filter(|event| event.event_type == "cluster.operation_refused")
            .map(|event| {
                assert!(!event
                    .payload
                    .to_string()
                    .contains(&prepared_store.instance_id().to_string()));
                assert!(!event.payload.to_string().contains(&booting.to_string()));
                event.payload["reason"].as_str().expect("a reason")
            })
            .collect();
        assert_eq!(
            reasons,
            [
                "capability_not_advertised",
                "migration_in_progress",
                "schema_incompatible",
                "backfill_unverified",
                "backfill_unverified",
                "backfill_unverified",
                "backfill_unverified",
                "backfill_unverified",
                "backfill_unverified",
                "capability_not_advertised",
            ]
        );
    }

    /// A fence that cannot be read or raised refuses the operation on both
    /// paths through the gate rather than admitting it on the roster alone.
    #[tokio::test]
    async fn an_unreadable_contract_fence_refuses_every_gated_operation() {
        use crate::audit::{sink::tests::CaptureSink, AuditLog};
        use crate::cluster_membership::GatedWriteRequest;
        use crate::storage::compatibility::{
            Activation, Backfill, Capability, OperationRefusal, OperationRequirement,
        };

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let live = OperationRequirement {
            operation: "fixture.live_write",
            minimum_schema: migrations::schema_version_range().0,
            document_format: None,
            capability: Capability::OperationRequirements,
            backfill: Backfill::NotRequired,
            activation: Activation::LiveMembers,
        };
        let fenced = OperationRequirement {
            operation: "fixture.fenced_write",
            activation: Activation::DurableFence,
            ..live
        };
        let registry = [live, fenced];
        let audit = AuditLog::new(Arc::new(CaptureSink::new()));
        let request = GatedWriteRequest {
            request_id: "request-fence".to_owned(),
            source_ip: "203.0.113.9".to_owned(),
            actor: None,
        };
        let membership = ClusterMembership::new(
            member_store(&pool),
            registration('a'),
            Duration::from_secs(1),
            Duration::from_secs(30),
        );
        membership.register_boot().await.expect("boot");

        let client = pool.get().await.expect("client");
        client
            .batch_execute(
                "ALTER TABLE greengateway.contract_fence RENAME TO contract_fence_hidden",
            )
            .await
            .expect("hide the fence");
        let refusals = [
            membership
                .admit_registered(&live, &registry, &audit, &request)
                .await,
            membership
                .admit_registered(&fenced, &registry, &audit, &request)
                .await,
        ];
        client
            .batch_execute(
                "ALTER TABLE greengateway.contract_fence_hidden RENAME TO contract_fence",
            )
            .await
            .expect("restore the fence");
        for refusal in refusals {
            assert_eq!(refusal, Err(OperationRefusal::ActivationFenceUnavailable));
        }
    }

    /// A swept row comes back as the same boot: a replica partitioned past
    /// the stale window has its row swept by the singleton; when it
    /// reconnects, its next heartbeat re-creates the row with the
    /// `started_at` and `ready_at` the database rendered the first time,
    /// not as a fresh, unready boot -- and the ready stamp stays
    /// idempotent afterwards.
    #[tokio::test]
    async fn a_swept_member_that_reconnects_keeps_its_boot_and_ready_instants() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let window = Duration::from_secs(30);
        let store = member_store(&pool);
        store
            .heartbeat(&registration('a'), MemberRevisions::default(), None)
            .await
            .expect("heartbeat");
        store.mark_ready().await.expect("ready");
        let before = store.members(window).await.expect("members");
        assert_eq!(before.len(), 1);
        let before = before[0].clone();
        assert!(before.ready_at.is_some(), "the ready stamp landed");

        // Partitioned past the window: the singleton sweeps the row.
        backdate_heartbeat(&pool, store.instance_id(), 60.0).await;
        assert_eq!(store.sweep_stale(window, 10).await.expect("sweep"), 1);
        assert!(store.members(window).await.expect("members").is_empty());

        // Reconnected: the next heartbeat is the same boot, still ready.
        store
            .heartbeat(
                &registration('a'),
                MemberRevisions {
                    compiled: 3,
                    observed: 4,
                },
                None,
            )
            .await
            .expect("heartbeat");
        let after = store.members(window).await.expect("members");
        assert_eq!(after.len(), 1);
        let after = &after[0];
        assert!(after.live);
        assert_eq!(after.instance_id, before.instance_id);
        assert_eq!(after.boot_id, before.boot_id);
        assert_eq!(
            after.started_at, before.started_at,
            "the boot instant survives the sweep"
        );
        assert_eq!(
            after.ready_at, before.ready_at,
            "the ready instant survives the sweep"
        );
        assert_eq!(after.compiled_security_revision, 3);
        assert_eq!(after.observed_security_revision, 4);

        // A clone of the store is the same replica and remembers the same
        // instants; a repeat of the ready stamp keeps the first one.
        let clone = store.clone();
        clone.mark_ready().await.expect("ready");
        backdate_heartbeat(&pool, store.instance_id(), 60.0).await;
        assert_eq!(clone.sweep_stale(window, 10).await.expect("sweep"), 1);
        clone
            .heartbeat(&registration('a'), MemberRevisions::default(), None)
            .await
            .expect("heartbeat");
        let again = store.members(window).await.expect("members");
        assert_eq!(again[0].started_at, before.started_at);
        assert_eq!(again[0].ready_at, before.ready_at);
    }

    /// The maintenance ledger's write predicate: a leader adopts the rows
    /// at its lease fence and writes under it while its lease is live; its
    /// writes are refused from the instant the lease lapses -- before any
    /// successor has acquired, and before one that has adopts the rows --
    /// and a successor adopts at a higher fence; the stale leader's late
    /// writes (start, outcome, re-adoption) match no row and change
    /// nothing. A fence no lease carries adopts nothing at all.
    #[tokio::test]
    async fn maintenance_job_writes_are_refused_by_the_fence() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let store = member_store(&pool);
        let jobs = ["alpha", "beta"];
        let ttl = Duration::from_secs(30);
        let leases_a = maintenance_leases(&pool, uuid::Uuid::new_v4(), ttl);
        let leases_b = maintenance_leases(&pool, uuid::Uuid::new_v4(), ttl);
        let acquired = |attempt: LeaseAttempt| match attempt {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("expected the maintenance slot free"),
        };

        assert!(
            !store.adopt_jobs(&jobs, 5).await.expect("adopt"),
            "a fence no live lease carries adopts nothing"
        );
        assert!(store.maintenance_jobs().await.expect("records").is_empty());

        let lease_a = acquired(
            leases_a
                .try_acquire(MAINTENANCE_SCOPE, 1, "a")
                .await
                .expect("acquire"),
        );
        let fence_a = lease_a.fence;
        assert!(store.adopt_jobs(&jobs, fence_a).await.expect("adopt"));
        assert!(store
            .record_job_started("alpha", fence_a)
            .await
            .expect("start"));
        assert!(store
            .record_job_outcome("alpha", fence_a, &JobOutcome::Success { duration_ms: 12 })
            .await
            .expect("outcome"));
        let records = store.maintenance_jobs().await.expect("records");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].job, "alpha");
        assert_eq!(records[0].fence, fence_a);
        assert!(records[0].last_started_at.is_some());
        assert!(records[0].last_success_at.is_some());
        // The age is the database's own arithmetic (PR 14's status view
        // reads it), so a job that just succeeded is seconds old and one
        // that never has carries no age at all.
        assert!(
            records[0]
                .last_success_age_secs
                .is_some_and(|age| (0.0..60.0).contains(&age)),
            "a success recorded a moment ago should be seconds old, not {:?}",
            records[0].last_success_age_secs
        );
        assert_eq!(records[0].last_failure_code, None);
        assert_eq!(records[0].last_duration_ms, Some(12));
        assert_eq!(records[1].job, "beta");
        assert_eq!(records[1].fence, fence_a);
        assert!(records[1].last_started_at.is_none());
        assert_eq!(records[1].last_success_age_secs, None);

        // The holder's lease lapses on the database clock (it stopped
        // renewing) while the rows still carry its fence and nobody has
        // taken the slot: its writes are already refused.
        let client = pool.get().await.expect("client");
        assert_eq!(
            client
                .execute(
                    "UPDATE greengateway.execution_leases
                     SET expires_at = now() - interval '1 second'
                     WHERE fence = $1",
                    &[&fence_a],
                )
                .await
                .expect("lapse"),
            1
        );
        assert!(
            !leases_a.is_current(&lease_a).await.expect("check"),
            "the lease lapsed"
        );
        assert!(
            !store
                .record_job_started("alpha", fence_a)
                .await
                .expect("start"),
            "a lapsed lease refuses the start though the row still carries its fence"
        );
        assert!(
            !store
                .record_job_outcome(
                    "alpha",
                    fence_a,
                    &JobOutcome::Failure {
                        code: "timeout".to_owned(),
                        duration_ms: 99,
                    },
                )
                .await
                .expect("outcome"),
            "a lapsed lease refuses the outcome though the row still carries its fence"
        );
        assert!(
            !store.adopt_jobs(&jobs, fence_a).await.expect("adopt"),
            "a lapsed lease cannot re-adopt at its own fence"
        );
        let held = store.maintenance_jobs().await.expect("records");
        assert_eq!(held[0].fence, fence_a, "the rows are untouched");
        assert_eq!(held[0].last_failure_code, None);
        assert_eq!(held[0].last_started_at, records[0].last_started_at);

        let lease_b = acquired(
            leases_b
                .try_acquire(MAINTENANCE_SCOPE, 1, "b")
                .await
                .expect("acquire"),
        );
        let fence_b = lease_b.fence;
        assert!(fence_b > fence_a);
        assert!(
            !store
                .record_job_started("alpha", fence_a)
                .await
                .expect("start"),
            "still refused once a successor holds the slot but has not adopted"
        );
        assert!(
            !store
                .record_job_started("alpha", fence_b)
                .await
                .expect("start"),
            "a live holder that has not adopted the rows cannot write them either"
        );
        assert!(
            !store
                .record_job_outcome("alpha", fence_b, &JobOutcome::Success { duration_ms: 1 })
                .await
                .expect("outcome"),
            "nor record an outcome on rows it has not adopted"
        );
        assert!(
            store.adopt_jobs(&jobs, fence_b).await.expect("adopt"),
            "a successor adopts at a higher fence"
        );
        assert!(
            !store
                .record_job_started("alpha", fence_a)
                .await
                .expect("start"),
            "the stale leader's start is refused"
        );
        assert!(
            !store
                .record_job_outcome(
                    "alpha",
                    fence_a,
                    &JobOutcome::Failure {
                        code: "timeout".to_owned(),
                        duration_ms: 99,
                    },
                )
                .await
                .expect("outcome"),
            "the stale leader's outcome is refused"
        );
        assert!(
            !store.adopt_jobs(&jobs, fence_a).await.expect("adopt"),
            "the stale leader cannot lower the fence"
        );
        let unchanged = store.maintenance_jobs().await.expect("records");
        assert_eq!(unchanged[0].fence, fence_b);
        assert_eq!(unchanged[0].last_failure_code, None);
        assert_eq!(unchanged[0].last_duration_ms, Some(12));
        assert_eq!(unchanged[0].last_success_at, records[0].last_success_at);

        assert!(store
            .record_job_outcome(
                "beta",
                fence_b,
                &JobOutcome::Failure {
                    code: "unavailable".to_owned(),
                    duration_ms: 3,
                },
            )
            .await
            .expect("outcome"));
        assert!(
            store.adopt_jobs(&["alpha"], fence_b).await.expect("adopt"),
            "the holder re-adopts at its own fence"
        );
        let after = store.maintenance_jobs().await.expect("records");
        assert_eq!(after[1].fence, fence_b);
        assert_eq!(after[1].last_failure_code.as_deref(), Some("unavailable"));
        assert_eq!(after[1].last_success_at, None);
        assert_eq!(after[1].last_duration_ms, Some(3));

        // A row carried past the holder's fence (a later adoption whose
        // lease has since gone) is never pulled back down, even by a live
        // holder: adoption raises fences only.
        assert_eq!(
            client
                .execute(
                    "UPDATE greengateway.maintenance_jobs SET fence = fence + 1000 WHERE job = 'beta'",
                    &[],
                )
                .await
                .expect("advance"),
            1
        );
        assert!(
            !store.adopt_jobs(&jobs, fence_b).await.expect("adopt"),
            "a live holder never lowers a row's fence"
        );
        let raised = store.maintenance_jobs().await.expect("records");
        assert_eq!(
            raised[0].fence, fence_b,
            "alpha re-adopted at the holder's fence"
        );
        assert_eq!(
            raised[1].fence,
            fence_b + 1000,
            "beta kept the higher fence"
        );
        leases_b.release(&lease_b).await.expect("release");
    }

    // ------------------------------------------------------------------
    // The maintenance singleton (issue #241, PR 13, sections 4 and 5)
    // ------------------------------------------------------------------

    use crate::cluster_maintenance::{
        AdminSessionPrune, AuditRetention, AuditRetentionFloor, ExecutionLeaseReaper,
        JwtRevocationCleanup, MaintenanceJob, MaintenanceRunner, OnePassOutcome, PassOutcome,
        PendingLoginPrune, RateLimitIdleSweep, StaleMemberSweep, JOB_ADMIN_SESSION_PRUNE,
        JOB_STEP_LIMIT, MAINTENANCE_LOCK_KEY, MAINTENANCE_SCOPE,
    };
    use crate::storage::postgres_session::tests::{
        assert_released, gated_pool, observer, ReplyGate, ANSWER_BUDGET, BIND, RELEASE_BUDGET,
    };
    use crate::storage::DedicatedSession;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A job that counts its runs and can be told to fail, so a pass is
    /// observable without touching a real table.
    struct CountingJob {
        runs: Arc<AtomicU64>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl MaintenanceJob for CountingJob {
        fn name(&self) -> &'static str {
            "counting"
        }

        async fn run_step(&self, _client: &tokio_postgres::Client) -> Result<u64, RepositoryError> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(RepositoryError::new(
                    RepositoryErrorKind::Unavailable,
                    "counting_job",
                ))
            } else {
                Ok(1)
            }
        }
    }

    /// A job whose step is one long statement on the connection it is
    /// handed, so a test can see which backend runs it and cut it short.
    struct SleepingJob {
        secs: f64,
    }

    #[async_trait::async_trait]
    impl MaintenanceJob for SleepingJob {
        fn name(&self) -> &'static str {
            "sleeping"
        }

        async fn run_step(&self, client: &tokio_postgres::Client) -> Result<u64, RepositoryError> {
            client
                .execute("SELECT pg_sleep($1::double precision)", &[&self.secs])
                .await
                .map(|_| 1)
                .map_err(|_| RepositoryError::new(RepositoryErrorKind::Unavailable, "sleeping_job"))
        }
    }

    /// The real admin session prune, run behind the reply gate the first
    /// time: the step's simple `BEGIN` passes, the logins prune is its
    /// first bound statement and the sessions prune its second, so holding
    /// the replies from that second `Bind` lets the sessions prune run on
    /// the server -- withdrawing, writing expiry evidence and journaling
    /// it, which takes the journal's state row -- while the step never
    /// hears the answer and waits inside its open transaction until its
    /// budget cuts it short.
    struct HeldAdminSessionPrune {
        gate: ReplyGate,
        armed: AtomicBool,
    }

    #[async_trait::async_trait]
    impl MaintenanceJob for HeldAdminSessionPrune {
        fn name(&self) -> &'static str {
            JOB_ADMIN_SESSION_PRUNE
        }

        async fn run_step(&self, client: &tokio_postgres::Client) -> Result<u64, RepositoryError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.gate.hold_replies_from_nth(BIND, 2);
            }
            AdminSessionPrune {
                limit: JOB_STEP_LIMIT,
            }
            .run_step(client)
            .await
        }
    }

    /// Run one job step over a pooled connection, as the runner would over
    /// its session.
    async fn step(job: &dyn MaintenanceJob, pool: &deadpool_postgres::Pool) -> u64 {
        let client = pool.get().await.expect("client");
        job.run_step(&client).await.expect("step")
    }

    struct FixedFloor(Option<i64>);

    #[async_trait::async_trait]
    impl AuditRetentionFloor for FixedFloor {
        async fn durably_consumed_position(&self) -> Result<Option<i64>, RepositoryError> {
            Ok(self.0)
        }
    }

    fn maintenance_leases(
        pool: &deadpool_postgres::Pool,
        holder: uuid::Uuid,
        ttl: Duration,
    ) -> Arc<dyn ExecutionLeaseStore> {
        Arc::new(PostgresExecutionLeaseStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            holder,
            ttl,
        ))
    }

    fn runner_with(
        pool: &deadpool_postgres::Pool,
        ledger: &Arc<PostgresMembershipStore>,
        jobs: Vec<Arc<dyn MaintenanceJob>>,
        interval: Duration,
        ttl: Duration,
    ) -> (Arc<MaintenanceRunner>, Arc<dyn ExecutionLeaseStore>) {
        let holder = uuid::Uuid::new_v4();
        let leases = maintenance_leases(pool, holder, ttl);
        let runner = MaintenanceRunner::new(
            pool.clone(),
            Arc::clone(&leases),
            Arc::clone(ledger),
            jobs,
            interval,
            holder,
        );
        (runner, leases)
    }

    async fn wait_until(deadline: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let started = std::time::Instant::now();
        while started.elapsed() < deadline {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        condition()
    }

    async fn scalar_count(pool: &deadpool_postgres::Pool, sql: &str) -> i64 {
        let client = pool.get().await.expect("client");
        client.query_one(sql, &[]).await.expect("count").get(0)
    }

    /// Exactly one of two runtimes holds the maintenance lease and runs
    /// the jobs under its fence; when the holder dies without releasing,
    /// the other takes over only after the TTL lapses on the database
    /// clock (plus its jittered backoff), adopts the ledger at a higher
    /// fence, and runs; a drained leader releases at once so the slot is
    /// free without waiting for the TTL.
    #[tokio::test]
    async fn the_maintenance_lease_is_held_by_one_runtime_and_fails_over_with_jitter() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        let ttl = Duration::from_millis(900);
        let interval = Duration::from_millis(200);
        let runs_a = Arc::new(AtomicU64::new(0));
        let runs_b = Arc::new(AtomicU64::new(0));
        let job = |runs: &Arc<AtomicU64>| -> Vec<Arc<dyn MaintenanceJob>> {
            vec![Arc::new(CountingJob {
                runs: Arc::clone(runs),
                fail: false,
            })]
        };
        let (runner_a, _leases_a) = runner_with(&pool, &ledger, job(&runs_a), interval, ttl);
        let (runner_b, _leases_b) = runner_with(&pool, &ledger, job(&runs_b), interval, ttl);
        let backoff_b = runner_b.acquisition_backoff();
        assert!(
            backoff_b >= interval / 8 && backoff_b <= interval * 3 / 8,
            "the backoff is jittered inside [interval/8, 3*interval/8]: {backoff_b:?}"
        );

        let cancel_a = CancellationToken::new();
        let task_a = tokio::spawn(Arc::clone(&runner_a).serve(cancel_a.clone()));
        assert!(
            wait_until(Duration::from_secs(5), || runner_a.is_leading()).await,
            "the first runtime takes the free lease"
        );
        let cancel_b = CancellationToken::new();
        let task_b = tokio::spawn(Arc::clone(&runner_b).serve(cancel_b.clone()));
        // Several backoffs' worth of attempts by B: it never gets the slot
        // while A renews, and A keeps running passes on its interval.
        tokio::time::sleep(backoff_b * 4 + interval * 2).await;
        assert!(runner_a.is_leading());
        assert!(!runner_b.is_leading(), "only one runtime leads");
        assert!(
            runner_a.passes_completed() >= 2,
            "the leader runs a pass at once and then every interval: {}",
            runner_a.passes_completed()
        );
        assert_eq!(
            runs_b.load(Ordering::SeqCst),
            0,
            "the follower runs nothing"
        );
        let records = ledger.maintenance_jobs().await.expect("ledger");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].job, "counting");
        let fence_a = records[0].fence;
        assert!(records[0].last_success_at.is_some());
        assert_eq!(records[0].last_failure_code, None);

        // A dies without releasing: its task is aborted, so it stops
        // renewing. B may not take over before the TTL lapses.
        task_a.abort();
        let _ = task_a.await;
        let runs_a_at_death = runs_a.load(Ordering::SeqCst);
        tokio::time::sleep(ttl / 3).await;
        assert!(
            !runner_b.is_leading(),
            "the slot is not free before the TTL lapses on the database clock"
        );
        assert!(
            wait_until(ttl * 3, || runner_b.is_leading()).await,
            "the survivor takes over after the TTL and its backoff"
        );
        assert!(
            wait_until(Duration::from_secs(5), || runner_b.passes_completed() >= 1).await,
            "the new leader runs a pass"
        );
        assert!(runs_b.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            runs_a.load(Ordering::SeqCst),
            runs_a_at_death,
            "the dead leader ran nothing more"
        );
        let records = ledger.maintenance_jobs().await.expect("ledger");
        assert!(
            records[0].fence > fence_a,
            "the successor adopted the ledger at a higher fence: {} > {fence_a}",
            records[0].fence
        );

        // Draining B releases the lease at once: a third acquirer finds
        // the slot free without waiting for the TTL.
        cancel_b.cancel();
        let _ = task_b.await;
        assert!(!runner_b.is_leading());
        let third = maintenance_leases(&pool, uuid::Uuid::new_v4(), ttl);
        assert!(
            matches!(
                third
                    .try_acquire(MAINTENANCE_SCOPE, 1, "test")
                    .await
                    .expect("acquire"),
                LeaseAttempt::Acquired(_)
            ),
            "a drained leader's slot is free at once"
        );
        cancel_a.cancel();
    }

    /// The classic stale-leader test at the pass level: the holder runs a
    /// pass, is paused past its TTL (no renewals), a successor takes the
    /// lease and adopts the ledger at a higher fence, and the resumed
    /// holder's pass is refused by the fence before any job runs -- its
    /// late writes never land. A failing job is recorded with its
    /// classified code and does not block the next job.
    #[tokio::test]
    async fn a_stale_leaders_pass_is_refused_by_the_fence() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        // Only the leader that must lapse gets a short TTL. The
        // successor's lease has to outlive several round trips on a loaded
        // box, and nothing here waits for IT to expire.
        let ttl = Duration::from_millis(500);
        let successor_ttl = Duration::from_secs(60);
        let interval = Duration::from_secs(60);
        let runs_a = Arc::new(AtomicU64::new(0));
        let runs_b = Arc::new(AtomicU64::new(0));
        let (runner_a, leases_a) = runner_with(
            &pool,
            &ledger,
            vec![Arc::new(CountingJob {
                runs: Arc::clone(&runs_a),
                fail: false,
            })],
            interval,
            ttl,
        );
        let (runner_b, leases_b) = runner_with(
            &pool,
            &ledger,
            vec![Arc::new(CountingJob {
                runs: Arc::clone(&runs_b),
                fail: true,
            })],
            interval,
            successor_ttl,
        );
        let acquired = |attempt: LeaseAttempt| match attempt {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("expected the maintenance slot free"),
        };

        let lease_a = acquired(
            leases_a
                .try_acquire(MAINTENANCE_SCOPE, 1, "a")
                .await
                .expect("acquire"),
        );
        assert!(ledger
            .adopt_jobs(&runner_a.job_names(), lease_a.fence)
            .await
            .expect("adopt"));
        assert_eq!(
            runner_a.run_pass(lease_a.fence).await,
            PassOutcome::Completed { failed_jobs: 0 }
        );
        assert_eq!(runs_a.load(Ordering::SeqCst), 1);
        let before = ledger.maintenance_jobs().await.expect("ledger");
        assert_eq!(before[0].fence, lease_a.fence);
        let first_success = before[0].last_success_at.clone().expect("stamped");

        // A pauses past its TTL. Nobody renews.
        tokio::time::sleep(ttl + Duration::from_millis(300)).await;
        assert!(
            !leases_a.is_current(&lease_a).await.expect("check"),
            "the paused holder's lease lapsed"
        );
        // A resumes before anyone has taken the slot: the rows still carry
        // its fence, but the lease behind it is gone, and its pass is
        // refused before any job runs.
        assert!(
            !ledger
                .record_job_started("counting", lease_a.fence)
                .await
                .expect("start"),
            "a lapsed lease refuses the write before any successor exists"
        );
        assert_eq!(
            runner_a.run_pass(lease_a.fence).await,
            PassOutcome::Stale,
            "the lapsed leader's pass is refused before any successor exists"
        );
        assert_eq!(runs_a.load(Ordering::SeqCst), 1);
        let lease_b = acquired(
            leases_b
                .try_acquire(MAINTENANCE_SCOPE, 1, "b")
                .await
                .expect("acquire"),
        );
        assert!(lease_b.fence > lease_a.fence);
        // The successor holds the slot but has not adopted the rows yet:
        // still refused, the window between the two is closed.
        assert_eq!(
            runner_a.run_pass(lease_a.fence).await,
            PassOutcome::Stale,
            "the stale leader's pass is refused while the successor has yet to adopt"
        );
        assert_eq!(runs_a.load(Ordering::SeqCst), 1);
        assert_eq!(
            runner_b.run_pass(lease_b.fence).await,
            PassOutcome::Stale,
            "the successor cannot write rows it has not adopted, live lease or not"
        );
        assert_eq!(runs_b.load(Ordering::SeqCst), 0);
        assert!(ledger
            .adopt_jobs(&runner_b.job_names(), lease_b.fence)
            .await
            .expect("adopt"));

        // A resumes and tries to run under its old fence.
        assert_eq!(
            runner_a.run_pass(lease_a.fence).await,
            PassOutcome::Stale,
            "the stale leader's pass is refused before any job runs"
        );
        assert_eq!(
            runs_a.load(Ordering::SeqCst),
            1,
            "no job ran under the stale fence"
        );
        let unchanged = ledger.maintenance_jobs().await.expect("ledger");
        assert_eq!(unchanged[0].fence, lease_b.fence);
        assert_eq!(
            unchanged[0].last_success_at.as_deref(),
            Some(first_success.as_str())
        );

        // The successor's pass lands, failure code and all.
        assert_eq!(
            runner_b.run_pass(lease_b.fence).await,
            PassOutcome::Completed { failed_jobs: 1 }
        );
        assert_eq!(runs_b.load(Ordering::SeqCst), 1);
        let after = ledger.maintenance_jobs().await.expect("ledger");
        assert_eq!(after[0].fence, lease_b.fence);
        assert_eq!(after[0].last_failure_code.as_deref(), Some("unavailable"));
        assert_eq!(
            after[0].last_success_at.as_deref(),
            Some(first_success.as_str()),
            "a failed run keeps the last success instant"
        );
        assert!(after[0].last_started_at > before[0].last_started_at);

        // And A, trying once more, is still refused.
        assert_eq!(runner_a.run_pass(lease_a.fence).await, PassOutcome::Stale);
        assert_eq!(runs_a.load(Ordering::SeqCst), 1);
    }

    /// `gateway maintenance-run`'s one-shot: with the slot free it takes
    /// the lease, runs one pass under its fence, and releases (the slot is
    /// free again at once, not after the TTL); while a leader holds the
    /// slot it runs nothing and says so; a later one-shot's fence is
    /// higher than the leader's, so the leader's ledger writes are then
    /// refused.
    #[tokio::test]
    async fn a_one_shot_pass_takes_the_lease_and_never_runs_beside_a_leader() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        // Long enough that no assertion here depends on wall-clock speed:
        // nothing in this test waits for a lease to expire (the release is
        // explicit), while the pass between acquisition and the ledger
        // write is several round trips, so a short TTL made the second
        // pass report `Stale` on a loaded box.
        let ttl = Duration::from_secs(60);
        let interval = Duration::from_secs(60);
        let runs = Arc::new(AtomicU64::new(0));
        let (one_shot, one_shot_leases) = runner_with(
            &pool,
            &ledger,
            vec![Arc::new(CountingJob {
                runs: Arc::clone(&runs),
                fail: false,
            })],
            interval,
            ttl,
        );

        // Slot free: the pass runs under the one-shot's fence.
        let first = one_shot.run_once().await.expect("one-shot");
        let OnePassOutcome::Ran {
            fence: first_fence,
            outcome,
        } = first
        else {
            panic!("expected the pass to run, got {first:?}");
        };
        assert_eq!(outcome, PassOutcome::Completed { failed_jobs: 0 });
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        let ledger_rows = ledger.maintenance_jobs().await.expect("ledger");
        assert_eq!(ledger_rows[0].fence, first_fence);
        assert!(ledger_rows[0].last_success_at.is_some());

        // Released at once: a leader can take the slot without waiting
        // for the TTL, at a higher fence.
        let leader_runs = Arc::new(AtomicU64::new(0));
        let (leader, leader_leases) = runner_with(
            &pool,
            &ledger,
            vec![Arc::new(CountingJob {
                runs: Arc::clone(&leader_runs),
                fail: false,
            })],
            interval,
            ttl,
        );
        let leader_lease = match leader_leases
            .try_acquire(MAINTENANCE_SCOPE, 1, "leader")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("the one-shot did not release its lease"),
        };
        assert!(leader_lease.fence > first_fence);
        assert!(ledger
            .adopt_jobs(&leader.job_names(), leader_lease.fence)
            .await
            .expect("adopt"));

        // A live leader: the one-shot runs nothing.
        assert_eq!(
            one_shot.run_once().await.expect("one-shot"),
            OnePassOutcome::LeaseHeld
        );
        assert_eq!(
            runs.load(Ordering::SeqCst),
            1,
            "nothing ran beside the leader"
        );
        assert!(
            leader_leases
                .is_current(&leader_lease)
                .await
                .expect("check"),
            "the refused one-shot left the leader's lease alone"
        );

        // The leader releases; the next one-shot fences it out of the
        // ledger, so a late write under the leader's fence is refused.
        leader_leases.release(&leader_lease).await.expect("release");
        let OnePassOutcome::Ran {
            fence: second_fence,
            outcome,
        } = one_shot.run_once().await.expect("one-shot")
        else {
            panic!("expected the pass to run after the leader released");
        };
        assert!(second_fence > leader_lease.fence);
        assert_eq!(outcome, PassOutcome::Completed { failed_jobs: 0 });
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert_eq!(
            leader.run_pass(leader_lease.fence).await,
            PassOutcome::Stale
        );
        assert_eq!(leader_runs.load(Ordering::SeqCst), 0);
        assert!(
            !one_shot_leases
                .try_acquire(MAINTENANCE_SCOPE, 1, "probe")
                .await
                .map(|attempt| matches!(attempt, LeaseAttempt::Full))
                .expect("acquire"),
            "the one-shot released its lease on the way out"
        );
    }

    /// The dedicated session's advisory lock: a held key refuses a second
    /// session (and a pass finds nothing to do), release frees it, and a
    /// session dropped without release frees it too because the connection
    /// is closed rather than recycled.
    #[tokio::test]
    async fn a_dedicated_session_refuses_a_held_key_and_never_leaks_the_lock() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        let runs = Arc::new(AtomicU64::new(0));
        let (runner, leases) = runner_with(
            &pool,
            &ledger,
            vec![Arc::new(CountingJob {
                runs: Arc::clone(&runs),
                fail: false,
            })],
            Duration::from_secs(60),
            Duration::from_secs(5),
        );
        let lease = match leases
            .try_acquire(MAINTENANCE_SCOPE, 1, "x")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("free slot"),
        };
        assert!(ledger
            .adopt_jobs(&runner.job_names(), lease.fence)
            .await
            .expect("adopt"));

        let mut held = DedicatedSession::acquire(&pool, *MAINTENANCE_LOCK_KEY)
            .await
            .expect("first session takes the key");
        held.probe().await.expect("the connection is alive");
        let refused = match DedicatedSession::acquire(&pool, *MAINTENANCE_LOCK_KEY).await {
            Ok(_) => panic!("a held key must be refused"),
            Err(error) => error,
        };
        assert_eq!(refused.kind(), RepositoryErrorKind::Conflict);
        assert_eq!(
            runner.run_pass(lease.fence).await,
            PassOutcome::Skipped,
            "a pass that cannot take the key runs nothing"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        held.release().await.expect("release");

        let dropped = DedicatedSession::acquire(&pool, *MAINTENANCE_LOCK_KEY)
            .await
            .expect("the released key is free");
        drop(dropped);
        let started = std::time::Instant::now();
        loop {
            let held = scalar_count(
                &pool,
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted",
            )
            .await;
            if held == 0 {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "a dropped session closes its connection and the server releases the lock; {held} still held"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            runner.run_pass(lease.fence).await,
            PassOutcome::Completed { failed_jobs: 0 },
            "the key is free again for a pass"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        leases.release(&lease).await.expect("release");
    }

    /// The belt covers the statement: a job step runs on the connection
    /// holding the maintenance advisory lock, so the key stays held while
    /// the step runs (a second session is refused), and terminating that
    /// backend fails the step at once -- the pass ends `ConnectionLost`
    /// well inside the step's own duration, the next job never runs, no
    /// outcome is recorded for the cut step, and the key is free again
    /// only once the backend is gone.
    #[tokio::test]
    async fn a_lost_session_fails_the_step_in_flight_and_the_lock_covers_it() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        let runs = Arc::new(AtomicU64::new(0));
        let sleep = Duration::from_secs(4);
        let (runner, leases) = runner_with(
            &pool,
            &ledger,
            vec![
                Arc::new(SleepingJob {
                    secs: sleep.as_secs_f64(),
                }),
                Arc::new(CountingJob {
                    runs: Arc::clone(&runs),
                    fail: false,
                }),
            ],
            Duration::from_secs(60),
            Duration::from_secs(30),
        );
        let lease = match leases
            .try_acquire(MAINTENANCE_SCOPE, 1, "x")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("free slot"),
        };
        assert!(ledger
            .adopt_jobs(&runner.job_names(), lease.fence)
            .await
            .expect("adopt"));

        let pass = tokio::spawn({
            let runner = Arc::clone(&runner);
            async move {
                let started = std::time::Instant::now();
                (runner.run_pass(lease.fence).await, started.elapsed())
            }
        });

        // The sleeping statement is in flight on the backend that holds
        // the advisory lock.
        let client = pool.get().await.expect("client");
        let mut holder: Option<i32> = None;
        let started = std::time::Instant::now();
        while holder.is_none() && started.elapsed() < Duration::from_secs(5) {
            holder = client
                .query_opt(
                    "SELECT l.pid FROM pg_locks l
                     JOIN pg_stat_activity a ON a.pid = l.pid
                     WHERE l.locktype = 'advisory' AND l.granted
                       AND a.datname = current_database()
                       AND a.query LIKE '%pg_sleep%'",
                    &[],
                )
                .await
                .expect("locks")
                .map(|row| row.get::<_, i32>(0));
            if holder.is_none() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        let holder = holder.expect("the job step runs on the connection holding the advisory lock");
        let refused = match DedicatedSession::acquire(&pool, *MAINTENANCE_LOCK_KEY).await {
            Ok(_) => panic!("the key is held while the step runs"),
            Err(error) => error,
        };
        assert_eq!(refused.kind(), RepositoryErrorKind::Conflict);

        // The session's backend dies under the step.
        let terminated: bool = client
            .query_one("SELECT pg_terminate_backend($1)", &[&holder])
            .await
            .expect("terminate")
            .get(0);
        assert!(terminated);
        let (outcome, elapsed) = pass.await.expect("pass task");
        assert_eq!(outcome, PassOutcome::ConnectionLost);
        assert!(
            elapsed < sleep,
            "the step failed with its connection rather than sleeping out: {elapsed:?}"
        );
        assert_eq!(
            runs.load(Ordering::SeqCst),
            0,
            "the job after the lost session never ran"
        );
        let records = ledger.maintenance_jobs().await.expect("ledger");
        let sleeping = records
            .iter()
            .find(|record| record.job == "sleeping")
            .expect("sleeping row");
        assert!(sleeping.last_started_at.is_some());
        assert_eq!(
            sleeping.last_duration_ms, None,
            "a step cut by its lost session records no outcome"
        );
        assert_eq!(sleeping.last_failure_code, None);
        let counting = records
            .iter()
            .find(|record| record.job == "counting")
            .expect("counting row");
        assert!(counting.last_started_at.is_none());

        // The key is free again once the backend is gone.
        let started = std::time::Instant::now();
        loop {
            match DedicatedSession::acquire(&pool, *MAINTENANCE_LOCK_KEY).await {
                Ok(session) => {
                    session.release().await.expect("release");
                    break;
                }
                Err(error) => {
                    assert_eq!(error.kind(), RepositoryErrorKind::Conflict);
                    assert!(
                        started.elapsed() < Duration::from_secs(5),
                        "the terminated backend releases the key"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
        leases.release(&lease).await.expect("release");
    }

    /// A step that overruns its budget is cut short wherever it was parked.
    /// For the admin session prune that is inside the transaction it
    /// opened, after the sessions prune has journaled an expiry and so
    /// holds the authority-event journal's state row, which every journaled
    /// change on every replica needs. The runner must close that session:
    /// running the next job on it would run inside the open transaction,
    /// and unlocking it would hand the pool a connection idle in that
    /// transaction, the state row still locked, until something recycled
    /// it. So the step is recorded as `timeout`, the pass ends `TimedOut`
    /// without the job after it, the state row and the advisory key are
    /// free once the server has ended the session, nothing the cut step
    /// wrote was committed, and the pool keeps no connection. The next pass
    /// withdraws the session with its evidence.
    #[tokio::test]
    async fn an_overrun_step_closes_its_session_and_leaves_the_journal_unlocked() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let ledger = Arc::new(member_store(&pool));
        let observer = observer(&database.dsn).await;

        // One expired session for the prune to withdraw; journaling its
        // expiry is what takes the state row.
        pool.get()
            .await
            .expect("client")
            .batch_execute(
                "INSERT INTO greengateway.admin_sessions (session_hash, id, csrf_hash, user_id, \
                     issuer, key_id, token_nonce, token_ct, created_at, last_seen_at, \
                     expires_at, idle_expires_at) \
                 VALUES (repeat('e', 64), gen_random_uuid(), repeat('c', 64), 'operator', NULL, \
                         'k', decode(repeat('00', 24), 'hex'), decode(repeat('00', 17), 'hex'), \
                         now() - interval '2 hours', now() - interval '2 hours', \
                         now() - interval '1 hour', now() - interval '1 hour')",
            )
            .await
            .expect("an expired session");
        let sessions = "SELECT count(*) FROM greengateway.admin_sessions";
        let expiries = "SELECT count(*) FROM greengateway.admin_session_evidence \
                        WHERE reason = 'expired'";
        let journaled = "SELECT count(*) FROM greengateway.authority_event_journal";
        let journaled_before = scalar_count(&pool, journaled).await;

        // The runner's session comes from a pool behind the gate; the
        // ledger and the leases use the ordinary one, so the gate sees the
        // session's messages and nothing else.
        let gate = ReplyGate::new();
        let gated = gated_pool(&database.dsn, &gate);
        let runs = Arc::new(AtomicU64::new(0));
        let holder = uuid::Uuid::new_v4();
        let leases = maintenance_leases(&pool, holder, Duration::from_secs(30));
        let runner = MaintenanceRunner::new(
            gated.clone(),
            Arc::clone(&leases),
            Arc::clone(&ledger),
            vec![
                Arc::new(HeldAdminSessionPrune {
                    gate: gate.clone(),
                    armed: AtomicBool::new(true),
                }),
                Arc::new(CountingJob {
                    runs: Arc::clone(&runs),
                    fail: false,
                }),
            ],
            Duration::from_secs(60),
            holder,
        )
        .with_job_budget_for_test(Duration::from_secs(1));
        let lease = match leases
            .try_acquire(MAINTENANCE_SCOPE, 1, "x")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("free slot"),
        };
        assert!(ledger
            .adopt_jobs(&runner.job_names(), lease.fence)
            .await
            .expect("adopt"));

        let pass = tokio::spawn({
            let runner = Arc::clone(&runner);
            async move { runner.run_pass(lease.fence).await }
        });

        // The sessions prune has run on the server, inside the step's
        // transaction, and holds the state row; the step does not know.
        tokio::time::timeout(ANSWER_BUDGET, gate.answered())
            .await
            .expect("the server answers the sessions prune");
        let locked = observer
            .query_opt(
                "SELECT 1 FROM greengateway.authority_event_state WHERE singleton \
                 FOR UPDATE NOWAIT",
                &[],
            )
            .await;
        assert!(
            locked
                .as_ref()
                .err()
                .and_then(|error| error.code())
                .is_some_and(|code| *code == tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE),
            "the sessions prune journaled an expiry, so its open transaction must hold the state \
             row; the gate stopped the step somewhere other than the window this test covers: \
             {locked:?}"
        );

        // The budget cuts the step short, and the ledger records it.
        let started = std::time::Instant::now();
        loop {
            let records = ledger.maintenance_jobs().await.expect("ledger");
            let prune = records
                .iter()
                .find(|record| record.job == JOB_ADMIN_SESSION_PRUNE)
                .expect("prune row");
            if prune.last_failure_code.as_deref() == Some("timeout") {
                break;
            }
            assert!(
                started.elapsed() < ANSWER_BUDGET,
                "the step never overran its budget"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // The answer was delayed, not lost: let it reach whatever still
        // listens on the cut step's connection, as the network would.
        gate.open();
        let outcome = tokio::time::timeout(ANSWER_BUDGET, pass)
            .await
            .expect("the pass ends")
            .expect("pass task");

        // The state row is free, asked the way the next journaled change
        // would ask: waiting for it, within a bound.
        observer
            .batch_execute(&format!(
                "SET lock_timeout = {}",
                RELEASE_BUDGET.as_millis()
            ))
            .await
            .expect("the observer bounds its wait");
        if let Err(error) = observer
            .query_one(
                "SELECT last_position FROM greengateway.authority_event_state WHERE singleton \
                 FOR UPDATE",
                &[],
            )
            .await
        {
            panic!(
                "the journal's state row was still locked after the overrun step's pass ended \
                 ({error}): the cut step's connection went back to the pool idle inside its \
                 prune transaction, and every journaled change on every replica waits on it"
            );
        }
        assert_eq!(
            outcome,
            PassOutcome::TimedOut,
            "an overrun step ends the pass"
        );
        assert_eq!(
            runs.load(Ordering::SeqCst),
            0,
            "nothing ran on the cut step's connection after it"
        );
        assert_eq!(
            gated.status().size,
            0,
            "the cut step's connection was closed, not returned to the pool"
        );
        assert_released(
            &observer,
            *MAINTENANCE_LOCK_KEY,
            "the overrun step's session was closed",
        )
        .await;
        assert_eq!(
            scalar_count(&pool, sessions).await,
            1,
            "nothing the cut step wrote was committed"
        );
        assert_eq!(scalar_count(&pool, expiries).await, 0);
        assert_eq!(scalar_count(&pool, journaled).await, journaled_before);
        let records = ledger.maintenance_jobs().await.expect("ledger");
        let counting = records
            .iter()
            .find(|record| record.job == "counting")
            .expect("counting row");
        assert!(counting.last_started_at.is_none());

        // The next pass, with nothing withholding its answers, withdraws
        // the session with its evidence and runs the job after it.
        assert_eq!(
            runner.run_pass(lease.fence).await,
            PassOutcome::Completed { failed_jobs: 0 }
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(scalar_count(&pool, sessions).await, 0);
        assert_eq!(scalar_count(&pool, expiries).await, 1);
        assert_eq!(scalar_count(&pool, journaled).await, journaled_before + 1);
        leases.release(&lease).await.expect("release");
    }

    /// Every job's step respects its limit: three candidates, a limit of
    /// two, two removed, then one, then nothing; and no live row is ever
    /// touched.
    #[tokio::test]
    async fn each_maintenance_job_is_bounded_per_step() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let client = pool.get().await.expect("client");

        // JWT revocations: three expired, one live.
        let jwt = PostgresJwtRevocationStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            "https://issuer.example",
        )
        .with_retention_leeway_for_test(0.0);
        let far = (time::OffsetDateTime::now_utc() + std::time::Duration::from_secs(3600))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339");
        for jti in ["jti-1", "jti-2", "jti-3"] {
            jwt.revoke(jti, Some(&far), &ChangeActor::system("operator"))
                .await
                .expect("revoke");
        }
        client
            .execute(
                "UPDATE greengateway.jwt_revocations SET expires_at = now() - interval '1 hour'",
                &[],
            )
            .await
            .expect("backdate");
        jwt.revoke("jti-live", Some(&far), &ChangeActor::system("operator"))
            .await
            .expect("revoke");
        let job = JwtRevocationCleanup {
            store: jwt,
            limit: 2,
        };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
        assert!(job.store.is_revoked("jti-live").await.expect("lookup"));

        // Rate-limit buckets: three idle, one fresh.
        let limits =
            PostgresRateLimitStore::new(pool.clone(), MEMBERS_DEPLOYMENT, limits_keyring(), 100);
        let limit = SharedLimit {
            requests_per_second: 10.0,
            burst: 10,
        };
        for key in ["idle-1", "idle-2", "idle-3"] {
            limits
                .decide(SharedLane::Read, key, limit)
                .await
                .expect("decide");
        }
        client
            .execute(
                "UPDATE greengateway.rate_limit_buckets SET updated_at = now() - interval '1 hour'",
                &[],
            )
            .await
            .expect("backdate");
        limits
            .decide(SharedLane::Read, "fresh", limit)
            .await
            .expect("decide");
        assert_eq!(limits.live_buckets().await.expect("live"), 4);
        let job = RateLimitIdleSweep {
            store: limits,
            idle: Duration::from_secs(60),
            limit: 2,
        };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
        assert_eq!(job.store.live_buckets().await.expect("live"), 1);

        // Pending logins: three expired, one live.
        for (index, offset) in [("1", "-1"), ("2", "-1"), ("3", "-1"), ("4", "+1")] {
            client
                .execute(
                    &format!(
                        "INSERT INTO greengateway.admin_pending_logins \
                         (id, state_hash, client_key, key_id, verifier_nonce, verifier_ct, \
                          nonce_nonce, nonce_ct, expires_at) \
                         VALUES ($1::text::uuid, $2, $3, 'k', $4, $5, $4, $5, \
                                 now() + interval '{offset} hour')"
                    ),
                    &[
                        &uuid::Uuid::new_v4().to_string(),
                        &format!("{:0>64}", index),
                        &"a".repeat(64),
                        &vec![0u8; 24],
                        &vec![0u8; 32],
                    ],
                )
                .await
                .expect("insert pending login");
        }
        let job = PendingLoginPrune { limit: 2 };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
        assert_eq!(
            scalar_count(
                &pool,
                "SELECT count(*) FROM greengateway.admin_pending_logins"
            )
            .await,
            1
        );

        // Members: three stale, one live.
        let live = member_store(&pool);
        let stale = [
            member_store(&pool),
            member_store(&pool),
            member_store(&pool),
        ];
        for store in stale.iter().chain(std::iter::once(&live)) {
            store
                .heartbeat(&registration('a'), MemberRevisions::default(), None)
                .await
                .expect("heartbeat");
        }
        for store in &stale {
            backdate_heartbeat(&pool, store.instance_id(), 3_600.0).await;
        }
        let job = StaleMemberSweep {
            store: Arc::new(live.clone()),
            stale_window: Duration::from_secs(30),
            limit: 2,
        };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
        let remaining = live
            .members(Duration::from_secs(30))
            .await
            .expect("members");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].instance_id, live.instance_id());

        // Audit events: three old, one fresh.
        let audit = Arc::new(PostgresAuditEventStore::new(pool.clone(), None));
        audit
            .insert_events(&[
                contract_event("old-1", "audit.retention", json!({})),
                contract_event("old-2", "audit.retention", json!({})),
                contract_event("old-3", "audit.retention", json!({})),
            ])
            .await
            .expect("insert");
        client
            .execute(
                "UPDATE greengateway.audit_events SET occurred_at = now() - interval '2 days'",
                &[],
            )
            .await
            .expect("backdate");
        audit
            .insert_events(&[contract_event("fresh", "audit.retention", json!({}))])
            .await
            .expect("insert");
        let job = AuditRetention {
            store: Arc::clone(&audit),
            retention: Duration::from_secs(86_400),
            floor: None,
            limit: 2,
        };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
        assert_eq!(
            scalar_count(&pool, "SELECT count(*) FROM greengateway.audit_events").await,
            1
        );
        assert_eq!(audit.stream_first_available().await.expect("first"), 4);

        // Leases: three lapsed, one live -- the reaper test below covers
        // the live-row guarantee in depth; here only the bound.
        let short = PostgresExecutionLeaseStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            uuid::Uuid::new_v4(),
            Duration::from_millis(200),
        );
        for index in 0..3 {
            assert!(matches!(
                short
                    .try_acquire("tool:gone", 3, &format!("req-{index}"))
                    .await
                    .expect("acquire"),
                LeaseAttempt::Acquired(_)
            ));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let job = ExecutionLeaseReaper {
            store: short,
            grace: Duration::ZERO,
            limit: 2,
        };
        assert_eq!(step(&job, &pool).await, 2);
        assert_eq!(step(&job, &pool).await, 1);
        assert_eq!(step(&job, &pool).await, 0);
    }

    /// The work of one retention step is bounded by the step, not by the
    /// backlog: over twenty thousand old streamed events, every scan in
    /// either statement's plan touches at most the step's window of rows
    /// (no scan or sort of the whole table), and the step still deletes
    /// its limit, lowest positions first, never at or past the floor.
    #[tokio::test]
    async fn audit_retention_work_is_bounded_by_the_step_not_the_backlog() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let client = pool.get().await.expect("client");
        let backlog: i64 = 20_000;
        client
            .execute(
                "INSERT INTO greengateway.audit_events
                     (event_id, event_type, occurred_at, schema_version, request_id, source_ip, payload_json)
                 SELECT 'ev-' || g, 'audit.retention',
                        now() - interval '100 days' + (g * interval '1 second'),
                        '1', 'req', '203.0.113.10', '{}'::jsonb
                 FROM generate_series(1, $1::bigint) AS g",
                &[&backlog],
            )
            .await
            .expect("events");
        client
            .batch_execute(
                "INSERT INTO greengateway.audit_stream (position, event_id)
                 SELECT id, event_id FROM greengateway.audit_events;
                 ANALYZE greengateway.audit_events;
                 ANALYZE greengateway.audit_stream",
            )
            .await
            .expect("stream");
        let retention_secs = Duration::from_secs(30 * 86_400).as_secs_f64();
        let limit = 100_u32;
        let window = i64::from(limit) * crate::storage::postgres_audit::RETENTION_SCAN_FACTOR;
        let floor: Option<i64> = None;

        // Rows examined by any scan node of an EXPLAIN ANALYZE plan
        // (actual rows times loops, plus rows a filter removed).
        fn rows_examined(plan: &[String]) -> (i64, String) {
            let number = |line: &str, key: &str| -> i64 {
                line.find(key)
                    .map(|at| {
                        line[at + key.len()..]
                            .chars()
                            .take_while(char::is_ascii_digit)
                            .collect::<String>()
                    })
                    .and_then(|digits| digits.parse().ok())
                    .unwrap_or(0)
            };
            let mut worst = 0_i64;
            let mut current = 0_i64;
            let mut loops = 1_i64;
            for line in plan {
                if line.contains("Scan") && line.contains("(actual") {
                    let actual = &line[line.find("(actual").unwrap_or(0)..];
                    loops = number(actual, "loops=").max(1);
                    current = number(actual, "rows=") * loops;
                    worst = worst.max(current);
                } else if line.contains("Rows Removed by") {
                    current += number(line, ": ") * loops;
                    worst = worst.max(current);
                }
            }
            (worst, plan.join("\n"))
        }
        let explain =
            |sql: &'static str, params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync>>| {
                let client = &client;
                async move {
                    client.batch_execute("BEGIN").await.expect("begin");
                    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                        params.iter().map(|param| param.as_ref()).collect();
                    let rows = client
                        .query(&format!("EXPLAIN (ANALYZE, FORMAT TEXT) {sql}"), &refs)
                        .await
                        .expect("explain");
                    client.batch_execute("ROLLBACK").await.expect("rollback");
                    rows.iter()
                        .map(|row| row.get::<_, String>(0))
                        .collect::<Vec<_>>()
                }
            };
        let streamed = explain(
            crate::storage::postgres_audit::PRUNE_STREAMED_SQL,
            vec![
                Box::new(retention_secs),
                Box::new(floor),
                Box::new(i64::from(limit)),
                Box::new(window),
            ],
        )
        .await;
        // An index walk under a LIMIT reads one row past the window to
        // learn it is done (and an incremental sort a few more), so the
        // bound is a small multiple of the window -- against a backlog
        // twenty times larger.
        let bound = 2 * window;
        let (examined, plan) = rows_examined(&streamed);
        assert!(
            examined <= bound,
            "the streamed step examined {examined} rows over a backlog of {backlog} (window {window}):\n{plan}"
        );
        let unstreamed = explain(
            crate::storage::postgres_audit::PRUNE_UNSTREAMED_SQL,
            vec![
                Box::new(retention_secs),
                Box::new(i64::from(limit)),
                Box::new(window),
            ],
        )
        .await;
        let (examined, plan) = rows_examined(&unstreamed);
        assert!(
            examined <= bound,
            "the unstreamed step examined {examined} rows over a backlog of {backlog} (window {window}):\n{plan}"
        );

        // And the step itself: its limit, lowest positions first, floor
        // respected, the counter untouched.
        let audit = PostgresAuditEventStore::new(pool.clone(), None);
        let retention = Duration::from_secs(30 * 86_400);
        assert_eq!(
            audit
                .prune_older_than(retention, None, limit)
                .await
                .expect("prune"),
            u64::from(limit)
        );
        assert_eq!(audit.stream_first_available().await.expect("first"), 101);
        assert_eq!(
            audit
                .prune_older_than(retention, Some(150), limit)
                .await
                .expect("prune"),
            49,
            "only positions below the floor go"
        );
        assert_eq!(
            audit
                .prune_older_than(retention, Some(150), limit)
                .await
                .expect("prune"),
            0
        );
        assert_eq!(audit.stream_first_available().await.expect("first"), 150);
        assert_eq!(
            scalar_count(&pool, "SELECT count(*) FROM greengateway.audit_events").await,
            backlog - 149
        );
    }

    /// Retention deletes only what is both old enough and at or below the
    /// floor the consumer reports: a consumer that has applied position 2
    /// frees positions 1 and 2, one that has applied nothing frees
    /// nothing, and with no consumer age alone decides. The position
    /// counter survives, so the first available position moves forward
    /// and never restarts.
    #[tokio::test]
    async fn audit_retention_never_passes_the_retention_floor() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let audit = Arc::new(PostgresAuditEventStore::new(pool.clone(), None));
        let events: Vec<AuditEvent> = (1..=5)
            .map(|index| contract_event(&format!("event-{index}"), "audit.retention", json!({})))
            .collect();
        // Sequential inserts so positions follow the names.
        for event in &events {
            audit
                .insert_events(std::slice::from_ref(event))
                .await
                .expect("insert");
        }
        let client = pool.get().await.expect("client");
        client
            .execute(
                "UPDATE greengateway.audit_events SET occurred_at = now() - interval '10 days'",
                &[],
            )
            .await
            .expect("backdate");
        let retention = Duration::from_secs(86_400);
        let remaining = |after: i64| {
            let audit = Arc::clone(&audit);
            async move {
                audit
                    .stream_after(after, 100)
                    .await
                    .expect("stream")
                    .into_iter()
                    .map(|(position, event)| (position, event.event_id))
                    .collect::<Vec<_>>()
            }
        };

        let nothing_consumed = AuditRetention {
            store: Arc::clone(&audit),
            retention,
            floor: Some(Arc::new(FixedFloor(None))),
            limit: 100,
        };
        assert_eq!(
            step(&nothing_consumed, &pool).await,
            0,
            "a consumer that has applied nothing keeps every streamed event"
        );
        assert_eq!(remaining(0).await.len(), 5);

        let consumed_two = AuditRetention {
            store: Arc::clone(&audit),
            retention,
            floor: Some(Arc::new(FixedFloor(Some(2)))),
            limit: 100,
        };
        assert_eq!(step(&consumed_two, &pool).await, 2);
        assert_eq!(
            remaining(0).await,
            vec![
                (3, "event-3".to_owned()),
                (4, "event-4".to_owned()),
                (5, "event-5".to_owned())
            ],
            "only positions at or below the consumed position went"
        );
        assert_eq!(audit.stream_first_available().await.expect("first"), 3);
        assert_eq!(
            step(&consumed_two, &pool).await,
            0,
            "the floor holds however old the rest is"
        );

        // Age bounds too: a floor above everything frees nothing fresh.
        audit
            .insert_events(&[contract_event("event-6", "audit.retention", json!({}))])
            .await
            .expect("insert");
        let far_ahead = AuditRetention {
            store: Arc::clone(&audit),
            retention,
            floor: Some(Arc::new(FixedFloor(Some(100)))),
            limit: 100,
        };
        assert_eq!(
            step(&far_ahead, &pool).await,
            3,
            "old events below the floor go; the fresh one stays"
        );
        assert_eq!(remaining(0).await, vec![(6, "event-6".to_owned())]);

        // No consumer at all: age alone decides, and the counter survives.
        client
            .execute(
                "UPDATE greengateway.audit_events SET occurred_at = now() - interval '10 days'",
                &[],
            )
            .await
            .expect("backdate");
        let unfloored = AuditRetention {
            store: Arc::clone(&audit),
            retention,
            floor: None,
            limit: 100,
        };
        assert_eq!(step(&unfloored, &pool).await, 1);
        assert!(remaining(0).await.is_empty());
        assert_eq!(
            audit.stream_first_available().await.expect("first"),
            7,
            "numbering never restarts after retention empties the stream"
        );
        audit
            .insert_events(&[contract_event("event-7", "audit.retention", json!({}))])
            .await
            .expect("insert");
        assert_eq!(remaining(0).await, vec![(7, "event-7".to_owned())]);
    }

    /// The reaper deletes only rows expired for longer than its grace: a
    /// live lease is never touched (its holder can still renew and its
    /// fence stands), a lapsed one inside the grace is left for
    /// acquisition to take over, and only a lapsed one past the grace goes.
    #[tokio::test]
    async fn the_lease_reaper_never_touches_a_live_lease() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_limits_pool(&database).await;
        let long_lived = PostgresExecutionLeaseStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            uuid::Uuid::new_v4(),
            Duration::from_secs(30),
        );
        let short_lived = PostgresExecutionLeaseStore::new(
            pool.clone(),
            MEMBERS_DEPLOYMENT,
            uuid::Uuid::new_v4(),
            Duration::from_millis(300),
        );
        let acquired = |attempt: LeaseAttempt| match attempt {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("expected a free slot"),
        };
        let live = acquired(
            long_lived
                .try_acquire("global", 1, "live")
                .await
                .expect("acquire"),
        );
        let maintenance = acquired(
            long_lived
                .try_acquire(MAINTENANCE_SCOPE, 1, "leader")
                .await
                .expect("acquire"),
        );
        let lapsed = acquired(
            short_lived
                .try_acquire("tool:gone", 1, "lapsed")
                .await
                .expect("acquire"),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = || scalar_count(&pool, "SELECT count(*) FROM greengateway.execution_leases");
        assert_eq!(rows().await, 3);

        let patient = ExecutionLeaseReaper {
            store: long_lived.clone(),
            grace: Duration::from_secs(30),
            limit: 10,
        };
        assert_eq!(
            step(&patient, &pool).await,
            0,
            "a lapse inside the grace is acquisition's to reclaim, not the reaper's"
        );
        let eager = ExecutionLeaseReaper {
            store: long_lived.clone(),
            grace: Duration::ZERO,
            limit: 10,
        };
        assert_eq!(step(&eager, &pool).await, 1);
        assert_eq!(rows().await, 2);
        assert!(
            long_lived.is_current(&live).await.expect("check"),
            "the live lease stands"
        );
        assert!(
            long_lived.is_current(&maintenance).await.expect("check"),
            "the leader's own lease stands"
        );
        assert!(long_lived.renew(&live).await.expect("renew"));
        assert!(
            !short_lived.is_current(&lapsed).await.expect("check"),
            "the lapsed lease is gone"
        );
        assert!(matches!(
            short_lived
                .try_acquire("tool:gone", 1, "again")
                .await
                .expect("acquire"),
            LeaseAttempt::Acquired(_)
        ));
        assert_eq!(step(&eager, &pool).await, 0);
    }

    // ------------------------------------------------------------------
    // Conditional lifecycle transitions (issue #241, PR 12): two replicas
    // are two stores over two pools, racing for real (`tokio::join!`), and
    // exactly one wins; the loser is handed the winner's row.
    // ------------------------------------------------------------------

    use crate::discovery::{
        lifecycle::{TransitionOutcome, UNREVIEWED_REVISION},
        suggestions::{RuleSuggestionError, RuleSuggestionLifecycleState},
    };
    use crate::storage::postgres_discovery_lifecycle::PostgresDiscoveryLifecycleStore;

    async fn seed_open_signal(pool: &deadpool_postgres::Pool, id: &str, endpoint_template: &str) {
        let client = pool.get().await.expect("client");
        client
            .execute(
                "INSERT INTO greengateway.discovery_signals
                     (id, signal_type, target_kind, target_key, target_identity_json,
                      explanation, evidence_json, state, created_at, updated_at)
                 VALUES ($1, 'new_endpoint_seen', 'endpoint', $2, $3, 'seeded', '{}', 'open',
                         '2024-06-01T00:00:00Z', '2024-06-01T00:00:00Z')",
                &[
                    &id,
                    &signals::endpoint_target_key("GET", endpoint_template),
                    &json!({"method": "GET", "endpoint_template": endpoint_template}).to_string(),
                ],
            )
            .await
            .expect("the open signal seeds");
    }

    async fn seed_open_suggestion(pool: &deadpool_postgres::Pool, id: &str, identity_bound: bool) {
        use crate::rbac::{PrincipalMatcher, Rule, RuleAction, RuleDispatchMatcher};
        let rule = Rule {
            case_insensitive: false,
            id: None,
            metadata: None,
            enabled: true,
            methods: vec!["GET".to_owned()],
            path: format!("/raced/{id}"),
            tool_name: None,
            dispatch: Some(RuleDispatchMatcher::contextless()),
            principal: PrincipalMatcher {
                roles: vec!["reader".to_owned()],
                issuers: if identity_bound {
                    vec!["provider:test".to_owned()]
                } else {
                    Vec::new()
                },
                auth_methods: vec!["bearer_token".to_owned()],
                principal_ids: Vec::new(),
            },
            action: RuleAction::Allow,
            conditions: None,
        };
        let client = pool.get().await.expect("client");
        client
            .execute(
                "INSERT INTO greengateway.discovery_rule_suggestions
                     (id, suggestion_type, method, path_pattern, principal_key,
                      proposed_rule_json, rationale, evidence_json, state, created_at,
                      updated_at)
                 VALUES ($1, 'baseline_allow', 'GET', $2, $3, $4, 'seeded', '{}', 'open',
                         '2024-06-01T00:00:00Z', '2024-06-01T00:00:00Z')",
                &[
                    &id,
                    &rule.path,
                    &format!("seed:{id}"),
                    &serde_json::to_string(&rule).expect("the rule serializes"),
                ],
            )
            .await
            .expect("the open suggestion seeds");
    }

    async fn seed_aggregate(pool: &deadpool_postgres::Pool, method: &str, endpoint_template: &str) {
        let client = pool.get().await.expect("client");
        client
            .execute(
                "INSERT INTO greengateway.discovery_endpoint_aggregates
                     (method, endpoint_template, first_seen, last_seen, call_count,
                      latency_count, latency_p50_ms, latency_p95_ms, latency_p99_ms,
                      latency_samples_json, distinct_principal_count, updated_at)
                 VALUES ($1, $2, '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z', 1, 1, 1, 1, 1,
                         '[]', 0, '2024-06-01T12:00:00Z')",
                &[&method, &endpoint_template],
            )
            .await
            .expect("the aggregate seeds");
    }

    /// Exactly one of two racing outcomes applied; returns
    /// `(winner, loser's view of the current row)`.
    fn exactly_one_winner<T: Clone + std::fmt::Debug>(
        left: TransitionOutcome<T>,
        right: TransitionOutcome<T>,
    ) -> (T, T) {
        match (left, right) {
            (TransitionOutcome::Applied(winner), TransitionOutcome::Refused(refused))
            | (TransitionOutcome::Refused(refused), TransitionOutcome::Applied(winner)) => {
                (winner, refused.current)
            }
            (left, right) => panic!("exactly one replica must win, got {left:?} and {right:?}"),
        }
    }

    #[tokio::test]
    async fn two_replicas_transitioning_one_signal_get_exactly_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool_a = migrated_discovery_pool(&database).await;
        let pool_b = migrated_discovery_pool(&database).await;
        let replica_a = PostgresDiscoveryReadStore::new(pool_a.clone());
        let replica_b = PostgresDiscoveryReadStore::new(pool_b.clone());
        let from_open = TransitionPrecondition::from_state(SignalLifecycleState::Open);

        for (id, target) in [
            ("sig-ack", SignalLifecycleState::Acknowledged),
            ("sig-dismiss", SignalLifecycleState::Dismissed),
        ] {
            seed_open_signal(&pool_a, id, &format!("/{id}")).await;
            let (left, right) = tokio::join!(
                replica_a.transition_signal(id, target, Some("admin-a"), from_open),
                replica_b.transition_signal(id, target, Some("admin-b"), from_open),
            );
            let (winner, seen_by_loser) =
                exactly_one_winner(left.expect("replica a"), right.expect("replica b"));
            assert_eq!(winner.state, target);
            assert_eq!(winner.revision, 2);
            assert_eq!(seen_by_loser.state, target);
            assert_eq!(seen_by_loser.revision, 2);
            assert_eq!(
                seen_by_loser.transitioned_by, winner.transitioned_by,
                "the refusal carries the winner's row; nothing was overwritten"
            );
            let stored = replica_b
                .list_signals(&SignalListFilters {
                    state: Some(target),
                    target_key: Some(signals::endpoint_target_key("GET", &format!("/{id}"))),
                    ..signal_filters(10)
                })
                .await
                .expect("signals list")
                .signals;
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].transitioned_by, winner.transitioned_by);
            assert_eq!(stored[0].revision, 2);

            // The revision predicate alone: stale refused, exact applied.
            let stale = replica_b
                .transition_signal(
                    id,
                    SignalLifecycleState::Dismissed,
                    Some("admin-b"),
                    TransitionPrecondition::from_state(target).with_revision(Some(1)),
                )
                .await
                .expect("stale transition")
                .expect_refused("a stale revision is refused");
            assert_eq!(stale.revision, 2);
            let moved = replica_b
                .transition_signal(
                    id,
                    SignalLifecycleState::Dismissed,
                    Some("admin-b"),
                    TransitionPrecondition::from_state(target).with_revision(Some(2)),
                )
                .await
                .expect("exact transition")
                .expect_applied("the exact revision applies");
            assert_eq!(moved.revision, 3);
            assert_eq!(moved.transitioned_by.as_deref(), Some("admin-b"));
        }
        assert!(replica_a
            .transition_signal(
                "sig-missing",
                SignalLifecycleState::Dismissed,
                None,
                from_open
            )
            .await
            .expect("unknown transition")
            .is_not_found());
    }

    #[tokio::test]
    async fn two_replicas_dismissing_one_suggestion_get_exactly_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool_a = migrated_discovery_pool(&database).await;
        let pool_b = migrated_discovery_pool(&database).await;
        let replica_a = PostgresDiscoveryLifecycleStore::new(pool_a.clone());
        let replica_b = PostgresDiscoveryLifecycleStore::new(pool_b.clone());
        let from_open = TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open);

        seed_open_suggestion(&pool_a, "raced", true).await;
        let seeded = replica_b
            .get_suggestion("raced")
            .await
            .expect("seeded suggestion loads")
            .expect("seeded suggestion exists");
        assert_eq!(seeded.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(seeded.revision, 1);

        let (left, right) = tokio::join!(
            replica_a.transition_suggestion(
                "raced",
                RuleSuggestionLifecycleState::Dismissed,
                Some("admin-a"),
                from_open,
            ),
            replica_b.transition_suggestion(
                "raced",
                RuleSuggestionLifecycleState::Dismissed,
                Some("admin-b"),
                from_open,
            ),
        );
        let (winner, seen_by_loser) =
            exactly_one_winner(left.expect("replica a"), right.expect("replica b"));
        assert_eq!(winner.state, RuleSuggestionLifecycleState::Dismissed);
        assert_eq!(winner.revision, 2);
        assert_eq!(seen_by_loser.state, RuleSuggestionLifecycleState::Dismissed);
        assert_eq!(seen_by_loser.revision, 2);
        assert_eq!(seen_by_loser.transitioned_by, winner.transitioned_by);
        assert_eq!(
            replica_a
                .get_suggestion("raced")
                .await
                .expect("reload")
                .expect("exists")
                .transitioned_by,
            winner.transitioned_by
        );

        // Acceptance: the revision predicate, then the from-state one.
        seed_open_suggestion(&pool_a, "accepted", true).await;
        let stale = replica_b
            .transition_suggestion(
                "accepted",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-b"),
                from_open.with_revision(Some(9)),
            )
            .await
            .expect("stale accept")
            .expect_refused("a stale revision is refused");
        assert_eq!(stale.state, RuleSuggestionLifecycleState::Open);
        let accepted = replica_a
            .transition_suggestion(
                "accepted",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-a"),
                from_open.with_revision(Some(1)),
            )
            .await
            .expect("exact accept")
            .expect_applied("the exact revision applies");
        assert_eq!(accepted.state, RuleSuggestionLifecycleState::Accepted);
        assert_eq!(accepted.revision, 2);
        let too_late = replica_b
            .transition_suggestion(
                "accepted",
                RuleSuggestionLifecycleState::Accepted,
                Some("admin-b"),
                from_open,
            )
            .await
            .expect("late accept")
            .expect_refused("an accepted suggestion is not Open");
        assert_eq!(too_late.transitioned_by.as_deref(), Some("admin-a"));

        // The identity-bound rule fails closed here as it does in SQLite.
        seed_open_suggestion(&pool_a, "unbound", false).await;
        assert!(matches!(
            replica_a
                .transition_suggestion(
                    "unbound",
                    RuleSuggestionLifecycleState::Accepted,
                    Some("admin-a"),
                    from_open,
                )
                .await,
            Err(RuleSuggestionError::UnsafeBaselineSuggestion { ref id }) if id == "unbound"
        ));
        assert_eq!(
            replica_a
                .get_suggestion("unbound")
                .await
                .expect("reload")
                .expect("exists")
                .state,
            RuleSuggestionLifecycleState::Open
        );
        assert!(replica_a
            .transition_suggestion(
                "missing",
                RuleSuggestionLifecycleState::Dismissed,
                None,
                from_open
            )
            .await
            .expect("unknown transition")
            .is_not_found());
    }

    #[tokio::test]
    async fn two_replicas_marking_and_clearing_one_review_get_exactly_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool_a = migrated_discovery_pool(&database).await;
        let pool_b = migrated_discovery_pool(&database).await;
        let replica_a = PostgresDiscoveryReadStore::new(pool_a.clone());
        let replica_b = PostgresDiscoveryReadStore::new(pool_b.clone());
        seed_aggregate(&pool_a, "GET", "/reviewed").await;
        let expect_unreviewed = Some(UNREVIEWED_REVISION);

        // Two first marks, racing: one row, one winner.
        let (left, right) = tokio::join!(
            replica_a.set_endpoint_review(
                "GET",
                "/reviewed",
                true,
                Some("admin-a"),
                expect_unreviewed
            ),
            replica_b.set_endpoint_review(
                "GET",
                "/reviewed",
                true,
                Some("admin-b"),
                expect_unreviewed
            ),
        );
        let (winner, seen_by_loser) =
            exactly_one_winner(left.expect("replica a"), right.expect("replica b"));
        assert!(winner.reviewed);
        assert_eq!(winner.revision, 1);
        assert_eq!(seen_by_loser.reviewed_by, winner.reviewed_by);
        assert_eq!(seen_by_loser.revision, 1);
        let detail = replica_b
            .get_endpoint_with_open_signal_summaries("GET", "/reviewed", 24, false)
            .await
            .expect("detail")
            .expect("exists");
        assert_eq!(detail.reviewed_by, winner.reviewed_by);
        assert_eq!(detail.review_revision, 1);

        // Two clears of revision 1, racing: one clears, the other is
        // refused. The row survives the clear, carrying a HIGHER revision,
        // so an endpoint's review revision never restarts.
        let (left, right) = tokio::join!(
            replica_a.set_endpoint_review("GET", "/reviewed", false, Some("admin-a"), Some(1)),
            replica_b.set_endpoint_review("GET", "/reviewed", false, Some("admin-b"), Some(1)),
        );
        let (cleared, seen_by_loser) =
            exactly_one_winner(left.expect("replica a"), right.expect("replica b"));
        assert!(!cleared.reviewed);
        assert_eq!(cleared.reviewed_at, None);
        assert_eq!(cleared.reviewed_by, None);
        assert_eq!(cleared.revision, 2);
        assert!(!seen_by_loser.reviewed);
        assert_eq!(seen_by_loser.revision, 2);
        assert_eq!(
            scalar_i64(
                &pool_a,
                "SELECT count(*) FROM greengateway.discovery_endpoint_reviews
                 WHERE reviewed_at IS NULL"
            )
            .await,
            1
        );
        let detail = replica_a
            .get_endpoint_with_open_signal_summaries("GET", "/reviewed", 24, false)
            .await
            .expect("detail")
            .expect("exists");
        assert!(!detail.reviewed);
        assert_eq!(detail.reviewed_by, None);
        assert_eq!(detail.review_revision, 2);

        // The generation that mattered: an admin still holding the FIRST
        // review's revision cannot mark or clear the endpoint, and neither
        // can one expecting it never to have been reviewed.
        let aba_mark = replica_b
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-b"), Some(1))
            .await
            .expect("stale-generation mark")
            .expect_refused("a revision from a cleared review is stale, not a match");
        assert_eq!(aba_mark.revision, 2);
        let aba_first_mark = replica_b
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-b"), expect_unreviewed)
            .await
            .expect("first-mark after a clear")
            .expect_refused("the endpoint has a review history, so it is not unreviewed at 0");
        assert_eq!(aba_first_mark.revision, 2);

        // Stale, exact, and unconditional re-marks.
        let remarked = replica_a
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-a"), None)
            .await
            .expect("unconditional mark")
            .expect_applied("unconditional");
        assert_eq!(remarked.revision, 3);
        let stale = replica_b
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-b"), Some(7))
            .await
            .expect("stale mark")
            .expect_refused("stale");
        assert_eq!(stale.reviewed_by.as_deref(), Some("admin-a"));
        let exact = replica_b
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-b"), Some(3))
            .await
            .expect("exact mark")
            .expect_applied("exact");
        assert_eq!(exact.revision, 4);
        assert_eq!(exact.reviewed_by.as_deref(), Some("admin-b"));
        let replaced = replica_a
            .set_endpoint_review("GET", "/reviewed", true, Some("admin-a"), None)
            .await
            .expect("unconditional replace")
            .expect_applied("unconditional");
        assert_eq!(replaced.revision, 5);

        // A clear names a revision too: a stale one clears nothing.
        let stale_clear = replica_b
            .set_endpoint_review("GET", "/reviewed", false, Some("admin-b"), Some(9))
            .await
            .expect("stale clear")
            .expect_refused("a stale clear is refused");
        assert!(stale_clear.reviewed);
        assert_eq!(stale_clear.revision, 5);

        // Clearing an already-unreviewed endpoint at the revision it
        // actually carries is a no-op that applies; an unknown endpoint is
        // not found.
        let cleared = replica_a
            .set_endpoint_review("GET", "/reviewed", false, None, None)
            .await
            .expect("clear")
            .expect_applied("clear");
        assert_eq!(cleared.revision, 6);
        let noop = replica_b
            .set_endpoint_review("GET", "/reviewed", false, None, Some(6))
            .await
            .expect("no-op clear")
            .expect_applied("clearing nothing, expecting exactly that, applies");
        assert!(!noop.reviewed);
        assert_eq!(noop.revision, 6);
        let stale_noop = replica_b
            .set_endpoint_review("GET", "/reviewed", false, None, Some(1))
            .await
            .expect("stale clear of an already-cleared review")
            .expect_refused("a stale expectation is not an idempotent no-op");
        assert!(!stale_noop.reviewed);
        assert_eq!(stale_noop.revision, 6);
        assert!(replica_a
            .set_endpoint_review("GET", "/missing", true, None, None)
            .await
            .expect("unknown endpoint")
            .is_not_found());

        // An endpoint that never had a review is unreviewed at revision 0,
        // and clearing it while expecting exactly that still applies.
        seed_aggregate(&pool_a, "GET", "/never-reviewed").await;
        let never = replica_a
            .set_endpoint_review("GET", "/never-reviewed", false, None, expect_unreviewed)
            .await
            .expect("clear of a never-reviewed endpoint")
            .expect_applied("nothing to clear, and nothing was expected");
        assert_eq!(never, EndpointReviewState::unreviewed());
    }

    // ------------------------------------------------------------------
    // Atomic suggestion acceptance (issue #241, PR 12, design section 3):
    // the policy commit and the suggestion transition share one
    // transaction, so neither ever lands without the other.
    // ------------------------------------------------------------------

    use crate::storage::postgres_discovery_lifecycle::{AcceptRefused, AcceptSuggestionRequest};

    /// The policy-side facts an acceptance must leave untouched when it
    /// does not commit: active version/ETag/revision, history rows,
    /// outbox rows, change-evidence rows (migration 23).
    #[derive(Debug, PartialEq)]
    struct PolicyFootprint {
        active_version: i64,
        active_etag: String,
        security_revision: i64,
        document_rows: i64,
        outbox_rows: i64,
        evidence_rows: i64,
    }

    async fn policy_footprint(
        store: &PostgresPolicyStore,
        pool: &deadpool_postgres::Pool,
    ) -> PolicyFootprint {
        let active = PolicyControlPlane::active(store)
            .await
            .expect("active policy reads")
            .expect("a policy is active");
        PolicyFootprint {
            active_version: active.version,
            active_etag: active.etag,
            security_revision: active.security_revision,
            document_rows: count_rows(pool, "policy_documents").await,
            outbox_rows: count_rows(pool, "security_outbox").await,
            evidence_rows: count_rows(pool, "document_change_evidence").await,
        }
    }

    /// Initialize the policy control plane with `contract_policy_variant
    /// ("accept-initial", "reader")` and return its ETag.
    async fn initialize_policy(store: &PostgresPolicyStore) -> String {
        PolicyControlPlane::commit(
            store,
            commit_request(
                PolicyCommitPrecondition::Initialize,
                &INITIAL_ACCEPT_POLICY,
                "installer",
            ),
        )
        .await
        .expect("the initial policy commits")
        .etag
    }

    static INITIAL_ACCEPT_POLICY: std::sync::LazyLock<Policy> =
        std::sync::LazyLock::new(|| contract_policy_variant("accept-initial", "reader"));

    #[tokio::test]
    async fn accepting_with_a_stale_policy_etag_leaves_suggestion_and_policy_untouched() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool.clone());
        let lifecycle = PostgresDiscoveryLifecycleStore::new(pool.clone());
        let current_etag = initialize_policy(&policy_store).await;
        seed_open_suggestion(&pool, "stale-etag", true).await;
        let before = policy_footprint(&policy_store, &pool).await;
        assert_eq!(before.document_rows, 1);
        assert_eq!(before.outbox_rows, 1);

        let candidate = contract_policy_variant("accept-candidate", "reader");
        let refused = lifecycle
            .accept_suggestion(AcceptSuggestionRequest {
                suggestion_id: "stale-etag",
                expected_revision: Some(1),
                actor: "admin-a",
                policy_commit: commit_request(
                    PolicyCommitPrecondition::Expected {
                        etag: format!("{current_etag}-stale"),
                    },
                    &candidate,
                    "admin-a",
                ),
            })
            .await
            .expect_err("a stale policy ETag refuses the acceptance");
        assert!(
            matches!(
                refused,
                AcceptRefused::Policy(PolicyCommitError::PreconditionFailed)
            ),
            "got {refused:?}"
        );

        // The suggestion did not move and the policy side wrote nothing:
        // no version, no history row, no outbox row, no revision advance.
        let suggestion = lifecycle
            .get_suggestion("stale-etag")
            .await
            .expect("reload")
            .expect("exists");
        assert_eq!(suggestion.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(suggestion.revision, 1);
        assert!(suggestion.transitioned_at.is_none());
        assert_eq!(policy_footprint(&policy_store, &pool).await, before);

        // The other refusals also write nothing: a stale suggestion
        // revision, an unknown id, and an unbound baseline.
        let stale_revision = lifecycle
            .accept_suggestion(AcceptSuggestionRequest {
                suggestion_id: "stale-etag",
                expected_revision: Some(7),
                actor: "admin-a",
                policy_commit: commit_request(
                    PolicyCommitPrecondition::Expected {
                        etag: current_etag.clone(),
                    },
                    &candidate,
                    "admin-a",
                ),
            })
            .await
            .expect_err("a stale suggestion revision refuses");
        match stale_revision {
            AcceptRefused::Suggestion(refused) => {
                assert_eq!(refused.current.revision, 1);
                assert_eq!(refused.current.state, RuleSuggestionLifecycleState::Open);
            }
            other => panic!("expected the current row, got {other:?}"),
        }
        assert!(matches!(
            lifecycle
                .accept_suggestion(AcceptSuggestionRequest {
                    suggestion_id: "missing",
                    expected_revision: None,
                    actor: "admin-a",
                    policy_commit: commit_request(
                        PolicyCommitPrecondition::Expected {
                            etag: current_etag.clone(),
                        },
                        &candidate,
                        "admin-a",
                    ),
                })
                .await,
            Err(AcceptRefused::NotFound)
        ));
        seed_open_suggestion(&pool, "unbound", false).await;
        assert!(matches!(
            lifecycle
                .accept_suggestion(AcceptSuggestionRequest {
                    suggestion_id: "unbound",
                    expected_revision: None,
                    actor: "admin-a",
                    policy_commit: commit_request(
                        PolicyCommitPrecondition::Expected {
                            etag: current_etag.clone(),
                        },
                        &candidate,
                        "admin-a",
                    ),
                })
                .await,
            Err(AcceptRefused::UnsafeBaselineSuggestion { ref id }) if id == "unbound"
        ));
        assert_eq!(policy_footprint(&policy_store, &pool).await, before);

        // With the right ETag the same request commits both halves.
        let accepted = lifecycle
            .accept_suggestion(AcceptSuggestionRequest {
                suggestion_id: "stale-etag",
                expected_revision: Some(1),
                actor: "admin-a",
                policy_commit: commit_request(
                    PolicyCommitPrecondition::Expected {
                        etag: current_etag.clone(),
                    },
                    &candidate,
                    "admin-a",
                ),
            })
            .await
            .expect("the current ETag accepts");
        assert_eq!(
            accepted.suggestion.state,
            RuleSuggestionLifecycleState::Accepted
        );
        assert_eq!(accepted.suggestion.revision, 2);
        assert_eq!(
            accepted.suggestion.transitioned_by.as_deref(),
            Some("admin-a")
        );
        assert_eq!(accepted.policy.version, 2);
        assert_eq!(accepted.policy.policy.id, candidate.id);
        let after = policy_footprint(&policy_store, &pool).await;
        assert_eq!(
            after,
            PolicyFootprint {
                active_version: 2,
                active_etag: accepted.policy.etag.clone(),
                security_revision: before.security_revision + 1,
                document_rows: 2,
                outbox_rows: 2,
                evidence_rows: 2,
            }
        );
        let stored = lifecycle
            .get_suggestion("stale-etag")
            .await
            .expect("reload")
            .expect("exists");
        assert_eq!(stored.state, RuleSuggestionLifecycleState::Accepted);
        assert_eq!(stored.revision, 2);
    }

    #[tokio::test]
    async fn two_replicas_accepting_one_suggestion_commit_exactly_one_policy() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool_a = migrated_discovery_pool(&database).await;
        let pool_b = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool_a.clone());
        let replica_a = PostgresDiscoveryLifecycleStore::new(pool_a.clone());
        let replica_b = PostgresDiscoveryLifecycleStore::new(pool_b.clone());
        let current_etag = initialize_policy(&policy_store).await;
        seed_open_suggestion(&pool_a, "raced-accept", true).await;
        let before = policy_footprint(&policy_store, &pool_a).await;

        // Both replicas read the same suggestion revision and the same
        // policy ETag, and each proposes its own candidate.
        let candidate_a = contract_policy_variant("accepted-by-a", "reader");
        let candidate_b = contract_policy_variant("accepted-by-b", "reader");
        let request_for =
            |candidate: &'static Policy, actor: &'static str| AcceptSuggestionRequest {
                suggestion_id: "raced-accept",
                expected_revision: Some(1),
                actor,
                policy_commit: commit_request(
                    PolicyCommitPrecondition::Expected {
                        etag: current_etag.clone(),
                    },
                    candidate,
                    actor,
                ),
            };
        let candidate_a: &'static Policy = Box::leak(Box::new(candidate_a));
        let candidate_b: &'static Policy = Box::leak(Box::new(candidate_b));
        let (left, right) = tokio::join!(
            replica_a.accept_suggestion(request_for(candidate_a, "admin-a")),
            replica_b.accept_suggestion(request_for(candidate_b, "admin-b")),
        );

        let (winner, loser) = match (left, right) {
            (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
            (left, right) => panic!("exactly one replica must win, got {left:?} and {right:?}"),
        };
        let winner_actor = winner
            .suggestion
            .transitioned_by
            .clone()
            .expect("the winner recorded its actor");
        let winner_candidate = if winner_actor == "admin-a" {
            candidate_a
        } else {
            candidate_b
        };
        assert_eq!(
            winner.suggestion.state,
            RuleSuggestionLifecycleState::Accepted
        );
        assert_eq!(winner.suggestion.revision, 2);
        assert_eq!(winner.policy.policy.id, winner_candidate.id);

        // The loser was refused by the SUGGESTION (it saw the winner's
        // committed row after the lock), not by the policy ETag, and its
        // policy commit never ran: one new version, one outbox row, and
        // the active policy is the winner's candidate.
        match loser {
            AcceptRefused::Suggestion(refused) => {
                assert_eq!(
                    refused.current.state,
                    RuleSuggestionLifecycleState::Accepted
                );
                assert_eq!(refused.current.revision, 2);
                assert_eq!(
                    refused.current.transitioned_by.as_deref(),
                    Some(winner_actor.as_str())
                );
            }
            other => panic!("the loser must be refused by the suggestion, got {other:?}"),
        }
        let after = policy_footprint(&policy_store, &pool_a).await;
        assert_eq!(
            after,
            PolicyFootprint {
                active_version: 2,
                active_etag: winner.policy.etag.clone(),
                security_revision: before.security_revision + 1,
                document_rows: 2,
                outbox_rows: 2,
                evidence_rows: 2,
            }
        );
        assert_eq!(
            PolicyControlPlane::active(&policy_store)
                .await
                .expect("active")
                .expect("exists")
                .policy
                .id,
            winner_candidate.id
        );
        let stored = replica_b
            .get_suggestion("raced-accept")
            .await
            .expect("reload")
            .expect("exists");
        assert_eq!(
            stored.transitioned_by.as_deref(),
            Some(winner_actor.as_str())
        );
        assert_eq!(stored.revision, 2);
    }

    /// The deterministic form of the race above: replica A is mid-acceptance
    /// (an external transaction holds the suggestion row `FOR UPDATE`),
    /// so replica B must block at the lock BEFORE running its policy
    /// commit, and once A's transition commits B is refused by the
    /// suggestion with its (valid-ETag) policy commit never applied.
    /// Without the row lock B would run to completion inside the wait
    /// window and both assertions below would fail.
    #[tokio::test]
    async fn an_acceptance_waiting_on_the_suggestion_lock_never_commits_its_policy() {
        use crate::storage::postgres_discovery_lifecycle::transition_suggestion_with;

        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool_a = migrated_discovery_pool(&database).await;
        let pool_b = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool_a.clone());
        let replica_b = PostgresDiscoveryLifecycleStore::new(pool_b.clone());
        let current_etag = initialize_policy(&policy_store).await;
        seed_open_suggestion(&pool_a, "held", true).await;
        let before = policy_footprint(&policy_store, &pool_a).await;

        // Replica A: mid-acceptance, holding the row lock.
        let replica_a = pool_a.get().await.expect("replica a's connection");
        replica_a.batch_execute("BEGIN").await.expect("begin");
        replica_a
            .query_one(
                "SELECT id FROM greengateway.discovery_rule_suggestions WHERE id = $1 FOR UPDATE",
                &[&"held"],
            )
            .await
            .expect("replica a locks the row");

        // Replica B: the same suggestion revision, a valid policy ETag.
        let candidate_b = contract_policy_variant("accepted-by-b", "reader");
        let pending = replica_b.accept_suggestion(AcceptSuggestionRequest {
            suggestion_id: "held",
            expected_revision: Some(1),
            actor: "admin-b",
            policy_commit: commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: current_etag.clone(),
                },
                &candidate_b,
                "admin-b",
            ),
        });
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut pending)
                .await
                .is_err(),
            "replica b must block on the suggestion row lock"
        );
        assert_eq!(
            policy_footprint(&policy_store, &pool_a).await,
            before,
            "a blocked acceptance has not touched the policy"
        );

        // Replica A finishes: transition, commit.
        transition_suggestion_with(
            &replica_a,
            "held",
            RuleSuggestionLifecycleState::Accepted,
            Some("admin-a"),
            TransitionPrecondition::from_state(RuleSuggestionLifecycleState::Open),
        )
        .await
        .expect("replica a transitions")
        .expect_applied("replica a holds the lock");
        replica_a.batch_execute("COMMIT").await.expect("commit");

        let refused = pending
            .await
            .expect_err("replica b is refused once it sees the committed row");
        match refused {
            AcceptRefused::Suggestion(refused) => {
                assert_eq!(
                    refused.current.state,
                    RuleSuggestionLifecycleState::Accepted
                );
                assert_eq!(refused.current.revision, 2);
                assert_eq!(refused.current.transitioned_by.as_deref(), Some("admin-a"));
            }
            other => panic!("the loser must be refused by the suggestion, got {other:?}"),
        }
        assert_eq!(
            policy_footprint(&policy_store, &pool_a).await,
            before,
            "the loser's policy commit was never applied"
        );
    }

    #[tokio::test]
    async fn a_crash_between_policy_write_and_transition_applies_neither() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool.clone());
        let lifecycle = PostgresDiscoveryLifecycleStore::new(pool.clone());
        let current_etag = initialize_policy(&policy_store).await;
        seed_open_suggestion(&pool, "crashed", true).await;
        let before = policy_footprint(&policy_store, &pool).await;
        let candidate = contract_policy_variant("accept-crashed", "reader");
        let request = || AcceptSuggestionRequest {
            suggestion_id: "crashed",
            expected_revision: Some(1),
            actor: "admin-a",
            policy_commit: commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: current_etag.clone(),
                },
                &candidate,
                "admin-a",
            ),
        };

        // The process dies after the policy's steps ran and before the
        // suggestion transitioned: the connection goes away with the
        // transaction open.
        lifecycle.crash_before_transition_for_tests();
        let crashed = lifecycle
            .accept_suggestion(request())
            .await
            .expect_err("the crash hook fails the acceptance");
        assert!(
            matches!(
                crashed,
                AcceptRefused::Store(RuleSuggestionError::Repository(_))
            ),
            "got {crashed:?}"
        );

        // BOTH halves are unapplied: the policy has no new version,
        // history row, outbox row, or revision, and the suggestion is
        // still Open at revision 1.
        assert_eq!(policy_footprint(&policy_store, &pool).await, before);
        let suggestion = lifecycle
            .get_suggestion("crashed")
            .await
            .expect("reload")
            .expect("exists");
        assert_eq!(suggestion.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(suggestion.revision, 1);

        // The same request, retried after the "restart", commits both.
        let accepted = lifecycle
            .accept_suggestion(request())
            .await
            .expect("the retry accepts");
        assert_eq!(
            accepted.suggestion.state,
            RuleSuggestionLifecycleState::Accepted
        );
        assert_eq!(accepted.suggestion.revision, 2);
        // The aborted transaction consumed identity value 2 (sequences
        // never roll back), so the retry's version is 3 with two rows
        // stored: a gap, never a phantom row. The security revision is a
        // counter row updated inside the transaction, so it has no gap.
        assert_eq!(accepted.policy.version, 3);
        let after = policy_footprint(&policy_store, &pool).await;
        assert_eq!(
            after,
            PolicyFootprint {
                active_version: 3,
                active_etag: accepted.policy.etag.clone(),
                security_revision: before.security_revision + 1,
                document_rows: 2,
                outbox_rows: 2,
                evidence_rows: 2,
            }
        );
    }

    /// An acceptance's change evidence (issue #425, PR 2c) is written by
    /// the policy commit it composes, so it shares the suggestion's
    /// transaction: an accepted suggestion leaves one
    /// `policy.suggestion.accept` row naming the accepting principal, and an
    /// acceptance whose evidence cannot be written transitions nothing and
    /// commits nothing.
    #[tokio::test]
    async fn an_accepted_suggestion_records_its_evidence_in_the_acceptance_transaction() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool.clone());
        let lifecycle = PostgresDiscoveryLifecycleStore::new(pool.clone());
        let current_etag = initialize_policy(&policy_store).await;
        seed_open_suggestion(&pool, "faulted", true).await;
        seed_open_suggestion(&pool, "evidenced", true).await;
        let principal = crate::auth::Principal {
            user_id: "admin-a".to_owned(),
            issuer: Some("https://issuer.example".to_owned()),
            email: None,
            org_id: None,
            roles: vec!["admin".to_owned()],
            session_id: "session-a".to_owned(),
            auth_method: crate::auth::AuthMethod::Cookie,
            scopes: None,
            verified_claims: Vec::new(),
        };
        let candidate = contract_policy_variant("accept-evidenced", "reader");
        let request = |suggestion_id| AcceptSuggestionRequest {
            suggestion_id,
            expected_revision: Some(1),
            actor: "admin-a",
            policy_commit: PolicyCommitRequest {
                precondition: PolicyCommitPrecondition::Expected {
                    etag: current_etag.clone(),
                },
                candidate: &candidate,
                change: crate::storage::DocumentChange::by_principal(
                    crate::storage::DocumentAction::PolicySuggestionAccept,
                    &principal,
                ),
                diff_summary: &TEST_DIFF_SUMMARY,
            },
        };
        let before = policy_footprint(&policy_store, &pool).await;
        assert_eq!(
            before.evidence_rows, 1,
            "the initial policy recorded itself"
        );

        let client = pool.get().await.expect("failure trigger checkout");
        client
            .batch_execute(
                r#"
                CREATE FUNCTION greengateway.fail_document_change_evidence()
                RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'injected evidence failure';
                END;
                $$;
                CREATE TRIGGER fail_document_change_evidence
                BEFORE INSERT ON greengateway.document_change_evidence
                FOR EACH ROW EXECUTE FUNCTION greengateway.fail_document_change_evidence();
                "#,
            )
            .await
            .expect("failure trigger should install");
        let failed = lifecycle
            .accept_suggestion(request("faulted"))
            .await
            .expect_err("an acceptance whose evidence cannot commit fails");
        assert!(
            matches!(failed, AcceptRefused::Policy(PolicyCommitError::Store(_))),
            "got {failed:?}"
        );
        client
            .batch_execute(
                r#"
                DROP TRIGGER fail_document_change_evidence
                    ON greengateway.document_change_evidence;
                DROP FUNCTION greengateway.fail_document_change_evidence();
                "#,
            )
            .await
            .expect("failure trigger should drop");
        drop(client);
        assert_eq!(policy_footprint(&policy_store, &pool).await, before);
        let untouched = lifecycle
            .get_suggestion("faulted")
            .await
            .expect("reload")
            .expect("exists");
        assert_eq!(untouched.state, RuleSuggestionLifecycleState::Open);
        assert_eq!(untouched.revision, 1);

        let accepted = lifecycle
            .accept_suggestion(request("evidenced"))
            .await
            .expect("the acceptance commits with its evidence");
        assert_eq!(
            accepted.suggestion.state,
            RuleSuggestionLifecycleState::Accepted
        );
        let row = pool
            .get()
            .await
            .expect("evidence checkout")
            .query_one(
                "SELECT action, resource_type, actor_kind, actor_user_id, actor_issuer, \
                        actor_auth_mode, prior_version, new_version, security_revision \
                 FROM greengateway.document_change_evidence \
                 WHERE action = 'policy.suggestion.accept'",
                &[],
            )
            .await
            .expect("exactly one acceptance evidence row");
        assert_eq!(row.get::<_, String>(0), "policy.suggestion.accept");
        assert_eq!(row.get::<_, String>(1), "policy");
        assert_eq!(row.get::<_, String>(2), "principal");
        assert_eq!(row.get::<_, String>(3), "admin-a");
        assert_eq!(
            row.get::<_, Option<String>>(4).as_deref(),
            Some("https://issuer.example")
        );
        assert_eq!(row.get::<_, String>(5), "session_cookie");
        assert_eq!(row.get::<_, Option<i64>>(6), Some(before.active_version));
        assert_eq!(row.get::<_, i64>(7), accepted.policy.version);
        assert_eq!(row.get::<_, i64>(8), accepted.policy.security_revision);
        assert_eq!(
            policy_footprint(&policy_store, &pool).await.evidence_rows,
            before.evidence_rows + 1
        );
    }

    // ------------------------------------------------------------------
    // Generation parity (issue #241, PR 12): the PostgreSQL engine and the
    // SQLite engine, fed the SAME audit events and the SAME discovery
    // inventory, produce the same suggestion set and the same run
    // counters; re-running against PostgreSQL changes nothing.
    // ------------------------------------------------------------------

    use crate::discovery::{
        cluster_suggestions::ClusterRuleSuggestionEngine,
        suggestions::{
            RuleSuggestion, RuleSuggestionConfig, RuleSuggestionEngine, RuleSuggestionListFilters,
            RuleSuggestionRun,
        },
    };

    const PARITY_CLASSIFIED_AT: &str = "2024-05-31T00:00:00Z";
    const PARITY_SIGNAL_CREATED_AT: &str = "2024-06-02T00:00:00Z";

    /// The actor of one generation-fixture observation: user, issuer,
    /// roles, and auth mode -- the facets the baseline keys on.
    struct FixtureActor<'a> {
        user_id: &'a str,
        issuer: Option<&'a str>,
        roles: &'a [&'a str],
        auth_mode: &'a str,
    }

    /// One observation as the middleware emits it; the payload carries the
    /// routing flag and the policy decision the matrix filters on.
    fn generation_event(
        index: usize,
        method: &str,
        path: &str,
        status: u16,
        actor: Option<FixtureActor<'_>>,
        policy_decision: &str,
        routing_context_known: bool,
    ) -> AuditEvent {
        let actor = actor.map(|actor| Actor {
            user_id: actor.user_id.to_owned(),
            issuer: actor.issuer.map(str::to_owned),
            email: None,
            roles: Some(actor.roles.iter().map(|role| (*role).to_owned()).collect()),
            auth_mode: actor.auth_mode.to_owned(),
        });
        let mut event = AuditEvent::new(
            "http.request_observed",
            format!("generation-request-{index}"),
            "203.0.113.10",
            actor,
            json!({
                "method": method,
                "path": path,
                "status": status,
                "latency_ms": 5,
                "policy_decision": policy_decision,
                "routing_context_known": routing_context_known,
            }),
        );
        event.event_id = format!("generation-{index:03}");
        event.timestamp = format!("2024-06-01T12:00:{:02}Z", index % 60);
        event
    }

    /// The fixture: two observed endpoints, and observations that exercise
    /// every matrix branch -- counted (two roles on one call, an error
    /// response, a service token without an issuer), and each skip reason
    /// (denied, unauthenticated, no roles, no issuer, unsupported auth
    /// method, unknown routing context, an endpoint never observed).
    fn generation_events() -> Vec<AuditEvent> {
        let bearer = "bearer_token";
        let issuer = Some("provider:test");
        let actor = |user_id, issuer, roles, auth_mode| {
            Some(FixtureActor {
                user_id,
                issuer,
                roles,
                auth_mode,
            })
        };
        let reader: &[&str] = &["billing-reader"];
        vec![
            generation_event(
                1,
                "GET",
                "/invoices/123",
                200,
                actor("alice", issuer, reader, bearer),
                "allowed",
                true,
            ),
            generation_event(
                2,
                "GET",
                "/invoices/456",
                500,
                actor("bob", issuer, reader, bearer),
                "allowed",
                true,
            ),
            generation_event(
                3,
                "POST",
                "/refunds",
                201,
                actor("carol", issuer, &["billing-writer", "auditor"], bearer),
                "allowed",
                true,
            ),
            generation_event(
                4,
                "GET",
                "/invoices/789",
                403,
                actor("dave", issuer, reader, bearer),
                "denied",
                true,
            ),
            generation_event(5, "GET", "/invoices/1", 401, None, "allowed", true),
            generation_event(
                6,
                "GET",
                "/invoices/2",
                200,
                actor("erin", issuer, &[], bearer),
                "allowed",
                true,
            ),
            generation_event(
                7,
                "GET",
                "/invoices/3",
                200,
                actor("frank", None, reader, bearer),
                "allowed",
                true,
            ),
            generation_event(
                8,
                "POST",
                "/refunds",
                200,
                actor("svc-batch", None, &["batch"], "service_token"),
                "allowed",
                true,
            ),
            generation_event(
                9,
                "GET",
                "/invoices/4",
                200,
                actor("grace", issuer, reader, "mtls"),
                "allowed",
                true,
            ),
            generation_event(
                10,
                "GET",
                "/unobserved/1",
                200,
                actor("alice", issuer, reader, bearer),
                "allowed",
                true,
            ),
            generation_event(
                11,
                "GET",
                "/invoices/5",
                200,
                actor("alice", issuer, reader, bearer),
                "allowed",
                false,
            ),
        ]
    }

    const PARITY_ENDPOINTS: [(&str, &str); 2] = [("GET", "/invoices/{id}"), ("POST", "/refunds")];

    /// The SQLite half of the fixture: the aggregator's tables as the sink
    /// leaves them, plus one open signal.
    fn seed_sqlite_discovery_fixture(path: &PathBuf) {
        DiscoveryQueryStore::open(path).expect("the SQLite discovery schema creates");
        let connection = rusqlite::Connection::open(path).expect("the discovery file opens");
        connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS discovery_endpoint_aggregates (
                    method TEXT NOT NULL,
                    endpoint_template TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    call_count INTEGER NOT NULL,
                    schema_mismatch_count INTEGER NOT NULL DEFAULT 0,
                    latency_count INTEGER NOT NULL,
                    latency_p50_ms INTEGER NOT NULL,
                    latency_p95_ms INTEGER NOT NULL,
                    latency_p99_ms INTEGER NOT NULL,
                    latency_samples_json TEXT NOT NULL,
                    distinct_principal_count INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (method, endpoint_template)
                );
                "#,
            )
            .expect("the aggregate table creates");
        for (method, endpoint_template) in PARITY_ENDPOINTS {
            connection
                .execute(
                    "INSERT INTO discovery_endpoint_aggregates (
                         method, endpoint_template, first_seen, last_seen, call_count,
                         schema_mismatch_count, latency_count, latency_p50_ms, latency_p95_ms,
                         latency_p99_ms, latency_samples_json, distinct_principal_count, updated_at
                     ) VALUES (?1, ?2, '2024-06-01T12:00:00Z', '2024-06-01T12:00:00Z', 1, 0, 1, 1,
                               1, 1, '[]', 0, '2024-06-01T12:00:00Z')",
                    rusqlite::params![method, endpoint_template],
                )
                .expect("the aggregate seeds");
            connection
                .execute(
                    "INSERT INTO discovery_endpoint_routing_classifications
                         (method, endpoint_template, first_classified_at)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![method, endpoint_template, PARITY_CLASSIFIED_AT],
                )
                .expect("the classification seeds");
        }
        connection
            .execute(
                "INSERT INTO discovery_signals
                     (id, signal_type, target_kind, target_key, target_identity_json,
                      explanation, evidence_json, state, created_at, updated_at)
                 VALUES (?1, 'new_endpoint_seen', 'endpoint', ?2, ?3, 'seeded', '{}', 'open',
                         ?4, ?4)",
                rusqlite::params![
                    "sig-parity",
                    signals::endpoint_target_key("GET", "/invoices/{id}"),
                    json!({"method": "GET", "endpoint_template": "/invoices/{id}"}).to_string(),
                    PARITY_SIGNAL_CREATED_AT,
                ],
            )
            .expect("the signal seeds");
    }

    /// The PostgreSQL half: the projector's tables with the same rows.
    async fn seed_postgres_discovery_fixture(pool: &deadpool_postgres::Pool) {
        let client = pool.get().await.expect("client");
        for (method, endpoint_template) in PARITY_ENDPOINTS {
            seed_aggregate(pool, method, endpoint_template).await;
            client
                .execute(
                    "INSERT INTO greengateway.discovery_endpoint_routing_classifications
                         (method, endpoint_template, first_classified_at)
                     VALUES ($1, $2, $3)",
                    &[&method, &endpoint_template, &PARITY_CLASSIFIED_AT],
                )
                .await
                .expect("the classification seeds");
        }
        client
            .execute(
                "INSERT INTO greengateway.discovery_signals
                     (id, signal_type, target_kind, target_key, target_identity_json,
                      explanation, evidence_json, state, created_at, updated_at)
                 VALUES ($1, 'new_endpoint_seen', 'endpoint', $2, $3, 'seeded', '{}', 'open',
                         $4, $4)",
                &[
                    &"sig-parity",
                    &signals::endpoint_target_key("GET", "/invoices/{id}"),
                    &json!({"method": "GET", "endpoint_template": "/invoices/{id}"}).to_string(),
                    &PARITY_SIGNAL_CREATED_AT,
                ],
            )
            .await
            .expect("the signal seeds");
    }

    /// A suggestion reduced to what parity means: everything except the
    /// generated id, the run's own timestamps (`created_at`, the window
    /// bounds), and the backend's name in `evidence.source`. The audit
    /// timestamps in the evidence compare as instants, because the durable
    /// stream renders them with fixed microseconds and SQLite keeps the
    /// event's own text.
    fn comparable_suggestion(suggestion: &RuleSuggestion) -> Value {
        let mut evidence = suggestion.evidence.clone();
        if let Some(object) = evidence.as_object_mut() {
            for volatile in ["source", "from", "to"] {
                object.remove(volatile);
            }
            for instant in ["first_seen", "last_seen"] {
                if let Some(text) = object.get(instant).and_then(Value::as_str) {
                    let parsed = OffsetDateTime::parse(text, &Rfc3339)
                        .unwrap_or_else(|_| panic!("{instant} is RFC 3339: {text}"));
                    object.insert(instant.to_owned(), json!(parsed.unix_timestamp_nanos()));
                }
            }
        }
        json!({
            "suggestion_type": suggestion.suggestion_type,
            "method": suggestion.method,
            "path_pattern": suggestion.path_pattern,
            "principal_key": suggestion.principal_key,
            "proposed_rule": suggestion.proposed_rule,
            "rationale": suggestion.rationale,
            "evidence": evidence,
            "state": suggestion.state,
            "source_signal_id": suggestion.source_signal_id,
            "revision": suggestion.revision,
        })
    }

    fn comparable_suggestion_set(suggestions: &[RuleSuggestion]) -> Vec<Value> {
        let mut set = suggestions
            .iter()
            .map(comparable_suggestion)
            .collect::<Vec<_>>();
        set.sort_by_key(|value| value.to_string());
        set
    }

    #[tokio::test]
    async fn postgres_generation_matches_sqlite_for_the_same_fixture_and_is_idempotent() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let events = generation_events();
        let policy = contract_policy("parity");
        let config = RuleSuggestionConfig {
            baseline_window_hours: 876_000,
        };

        // Standalone: the SQLite audit adapter and the SQLite discovery file.
        let audit_db = TempDb::new("parity-audit");
        let discovery_db = TempDb::new("parity-discovery");
        SqliteAuditEventStore::open(&audit_db.path)
            .expect("the SQLite audit store opens")
            .insert_events(&events)
            .await
            .expect("the SQLite audit store ingests");
        seed_sqlite_discovery_fixture(&discovery_db.path);
        let sqlite_engine =
            RuleSuggestionEngine::open(&discovery_db.path, Some(&audit_db.path), config)
                .expect("the SQLite engine opens");
        let sqlite_run = sqlite_engine
            .generate(&policy)
            .expect("the SQLite engine generates");
        let sqlite_suggestions = sqlite_engine
            .list_suggestions()
            .expect("the SQLite suggestions list");

        // Cluster: the same events through the durable audit store, the
        // same inventory in the projector's tables.
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let audit_store = Arc::new(PostgresAuditEventStore::new(
            pool.clone(),
            Some(ingest_identity()),
        ));
        audit_store
            .insert_events(&events)
            .await
            .expect("the PostgreSQL audit store ingests");
        seed_postgres_discovery_fixture(&pool).await;
        let postgres_engine = ClusterRuleSuggestionEngine::new(
            Arc::new(PostgresDiscoveryReadStore::new(pool.clone())),
            audit_store,
            PostgresDiscoveryLifecycleStore::new(pool.clone()),
            config,
        );
        let postgres_run = postgres_engine
            .generate(&policy)
            .await
            .expect("the PostgreSQL engine generates");
        let postgres_suggestions = postgres_engine
            .list_suggestions()
            .await
            .expect("the PostgreSQL suggestions list");

        // The fixture is not trivial: four baseline candidates (two roles
        // on one call, the reader with one error, the service token
        // without an issuer) and the signal's shadow candidate.
        assert_eq!(sqlite_run.inserted_count, 5, "{sqlite_run:?}");
        assert_eq!(sqlite_run.baseline.observed_role_endpoint_count, 4);
        assert_eq!(sqlite_run.baseline.scanned_event_count, events.len() as u64);
        assert_eq!(sqlite_run.baseline.skipped_denied_observations, 1);
        assert_eq!(sqlite_run.baseline.skipped_unauthenticated_observations, 1);
        assert_eq!(sqlite_run.baseline.skipped_without_roles_observations, 1);
        assert_eq!(sqlite_run.baseline.skipped_without_issuer_observations, 1);
        assert_eq!(
            sqlite_run
                .baseline
                .skipped_unsupported_auth_method_observations,
            1
        );
        assert_eq!(
            sqlite_run
                .baseline
                .skipped_unknown_routing_context_observations,
            1
        );
        assert_eq!(sqlite_run.anomaly.open_signal_count, 1);

        // Parity: the run counters and the suggestion set are the same.
        assert_eq!(postgres_run, sqlite_run);
        assert_eq!(
            comparable_suggestion_set(&postgres_suggestions),
            comparable_suggestion_set(&sqlite_suggestions)
        );
        assert!(postgres_suggestions
            .iter()
            .all(|suggestion| suggestion.evidence["source"] != json!("audit_sqlite")));
        let reader = postgres_suggestions
            .iter()
            .find(|suggestion| {
                suggestion.method == "GET"
                    && suggestion.proposed_rule.principal.roles == vec!["billing-reader".to_owned()]
            })
            .expect("the reader baseline exists");
        assert_eq!(reader.evidence["observation_count"], json!(2));
        assert_eq!(reader.evidence["error_count"], json!(1));

        // Idempotent: a second run inserts nothing and changes nothing,
        // exactly as the SQLite engine's second run does.
        let second = postgres_engine
            .generate(&policy)
            .await
            .expect("the second PostgreSQL run generates");
        assert_eq!(
            second,
            RuleSuggestionRun {
                inserted_count: 0,
                ..postgres_run.clone()
            }
        );
        let after = postgres_engine
            .list_suggestions()
            .await
            .expect("the PostgreSQL suggestions list again");
        assert_eq!(after, postgres_suggestions);
        assert_eq!(
            sqlite_engine
                .generate(&policy)
                .expect("the second SQLite run generates")
                .inserted_count,
            0
        );

        // Paging walks the same set one row at a time through the shared
        // cursor format, newest first.
        let mut paged = Vec::new();
        let mut cursor = None;
        loop {
            let page = postgres_engine
                .list_suggestion_page(&RuleSuggestionListFilters {
                    state: None,
                    suggestion_type: None,
                    limit: 2,
                    cursor,
                })
                .await
                .expect("a page lists");
            paged.extend(page.suggestions);
            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = Some(next);
        }
        assert_eq!(paged, postgres_suggestions);
    }

    /// A generation context against the policy ETag `"sha256:<c x 64>"`.
    fn binding_context(
        etag_digit: char,
    ) -> crate::discovery::suggestion_binding::SuggestionGenerationContext {
        crate::discovery::suggestion_binding::SuggestionGenerationContext::new(
            format!("\"sha256:{}\"", etag_digit.to_string().repeat(64)),
            None,
            Some(format!("sha256:{}", "d".repeat(64))),
            true,
            &json!({
                "gateway_build": "1.0.0",
                "evaluator": {},
                "configuration": "sha256:configuration",
                "egress": "sha256:egress",
                "tools": "sha256:tools",
                "connections": "\"connections:0\"",
            }),
        )
        .expect("the context is canonical")
    }

    /// Generation rebinds an open row by one conditional upsert (issue
    /// #243, item 19): a run against the same inputs writes nothing, a run
    /// against a changed policy rebinds every open row once, two replicas
    /// running that at once rebind each row exactly once between them
    /// (the batch is identity-sorted, so they cannot deadlock), a
    /// transition that read the revision before the rebind loses to it, and
    /// a present but malformed binding is repaired by an unchanged run.
    #[tokio::test]
    async fn postgres_regeneration_rebinds_open_suggestions_by_compare_and_set() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let events = generation_events();
        let policy = contract_policy("rebind");
        let config = RuleSuggestionConfig {
            baseline_window_hours: 876_000,
        };
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let audit_store = Arc::new(PostgresAuditEventStore::new(
            pool.clone(),
            Some(ingest_identity()),
        ));
        audit_store
            .insert_events(&events)
            .await
            .expect("the PostgreSQL audit store ingests");
        seed_postgres_discovery_fixture(&pool).await;
        let engine = |audit_store: Arc<PostgresAuditEventStore>| {
            ClusterRuleSuggestionEngine::new(
                Arc::new(PostgresDiscoveryReadStore::new(pool.clone())),
                audit_store,
                PostgresDiscoveryLifecycleStore::new(pool.clone()),
                config,
            )
        };
        let replica_a = engine(Arc::clone(&audit_store));
        let replica_b = engine(audit_store);

        let first = replica_a
            .generate_bound(&policy, &binding_context('a'))
            .await
            .expect("the first run generates");
        assert_eq!(first.inserted_count, 5, "{first:?}");
        let generated = replica_a
            .list_suggestions()
            .await
            .expect("suggestions list");
        assert!(generated.iter().all(|suggestion| suggestion
            .generation
            .as_ref()
            .is_some_and(|binding| binding.policy_etag == binding_context('a').policy_etag)));

        let unchanged = replica_b
            .generate_bound(&policy, &binding_context('a'))
            .await
            .expect("an unchanged run generates");
        assert_eq!((unchanged.inserted_count, unchanged.rebound_count), (0, 0));
        assert_eq!(
            replica_a
                .list_suggestions()
                .await
                .expect("suggestions list"),
            generated
        );

        // One row leaves `open`; it is never rebound.
        let dismissed_id = generated[0].id.clone();
        let from_open = crate::discovery::lifecycle::TransitionPrecondition::from_state(
            crate::discovery::suggestions::RuleSuggestionLifecycleState::Open,
        );
        replica_a
            .transition_suggestion(
                &dismissed_id,
                crate::discovery::suggestions::RuleSuggestionLifecycleState::Dismissed,
                Some("admin"),
                from_open,
            )
            .await
            .expect("the dismissal applies");
        let dismissed_before = replica_a
            .get_suggestion(&dismissed_id)
            .await
            .expect("the row reads")
            .expect("the row exists");

        let context_b = binding_context('b');
        let (left, right) = tokio::join!(
            replica_a.generate_bound(&policy, &context_b),
            replica_b.generate_bound(&policy, &context_b),
        );
        let left = left.expect("replica a regenerates");
        let right = right.expect("replica b regenerates");
        assert_eq!(left.inserted_count + right.inserted_count, 0);
        assert_eq!(
            left.rebound_count + right.rebound_count,
            4,
            "each open row is rebound exactly once: {left:?} {right:?}"
        );
        let after = replica_a
            .list_suggestions()
            .await
            .expect("suggestions list");
        for suggestion in &after {
            if suggestion.id == dismissed_id {
                assert_eq!(suggestion, &dismissed_before);
                continue;
            }
            assert_eq!(suggestion.revision, 2, "{suggestion:?}");
            assert_eq!(
                suggestion
                    .generation
                    .as_ref()
                    .map(|binding| binding.policy_etag.as_str()),
                Some(context_b.policy_etag.as_str())
            );
        }

        // A transition that read revision 1 loses to the rebind.
        let rebound_id = after
            .iter()
            .find(|suggestion| suggestion.id != dismissed_id)
            .map(|suggestion| suggestion.id.clone())
            .expect("an open row");
        match replica_b
            .transition_suggestion(
                &rebound_id,
                crate::discovery::suggestions::RuleSuggestionLifecycleState::Dismissed,
                Some("admin"),
                from_open.with_revision(Some(1)),
            )
            .await
            .expect("the transition answers")
        {
            crate::discovery::lifecycle::TransitionOutcome::Refused(refused) => {
                assert_eq!(refused.current.revision, 2);
            }
            other => panic!("the stale revision must be refused: {other:?}"),
        }

        // A binding that is present but malformed in a column no comparison
        // sees (a cutoff the CHECK accepts but that is not RFC 3339) reads
        // as unbound, and the next run against the same inputs repairs it.
        let client = pool.get().await.expect("client checkout");
        client
            .execute(
                "UPDATE greengateway.discovery_rule_suggestions
                 SET evidence_cutoff = 'yesterday' WHERE id = $1",
                &[&rebound_id],
            )
            .await
            .expect("the binding is damaged");
        let damaged = replica_a
            .get_suggestion(&rebound_id)
            .await
            .expect("the row reads")
            .expect("the row exists");
        assert!(damaged.generation.is_none(), "{damaged:?}");
        let repaired_run = replica_b
            .generate_bound(&policy, &context_b)
            .await
            .expect("the repairing run generates");
        assert_eq!(
            (repaired_run.inserted_count, repaired_run.rebound_count),
            (0, 1),
            "only the damaged row is rebound: {repaired_run:?}"
        );
        let repaired = replica_a
            .get_suggestion(&rebound_id)
            .await
            .expect("the row reads")
            .expect("the row exists");
        assert_eq!(repaired.revision, 3);
        assert!(repaired.generation.is_some(), "{repaired:?}");
    }

    /// A regeneration rebind and an acceptance through the real cluster
    /// acceptance transaction (issue #243, item 19): an acceptance that read
    /// the revision before a rebind is refused with the row at its new
    /// revision and nothing written on the policy side, and a rebind racing
    /// an acceptance at the current revision leaves exactly one outcome --
    /// either the rule committed and the row is accepted (and no rebind
    /// touched it), or the row was rebound and nothing was committed.
    #[tokio::test]
    async fn postgres_a_rebind_and_an_acceptance_race_have_one_winner() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let events = generation_events();
        let policy = contract_policy("rebind-accept");
        let config = RuleSuggestionConfig {
            baseline_window_hours: 876_000,
        };
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_discovery_pool(&database).await;
        let policy_store = PostgresPolicyStore::new(pool.clone());
        let current_etag = initialize_policy(&policy_store).await;
        let audit_store = Arc::new(PostgresAuditEventStore::new(
            pool.clone(),
            Some(ingest_identity()),
        ));
        audit_store
            .insert_events(&events)
            .await
            .expect("the PostgreSQL audit store ingests");
        seed_postgres_discovery_fixture(&pool).await;
        let engine = ClusterRuleSuggestionEngine::new(
            Arc::new(PostgresDiscoveryReadStore::new(pool.clone())),
            audit_store,
            PostgresDiscoveryLifecycleStore::new(pool.clone()),
            config,
        );
        let lifecycle = PostgresDiscoveryLifecycleStore::new(pool.clone());

        engine
            .generate_bound(&policy, &binding_context('a'))
            .await
            .expect("the first run generates");
        let read = engine
            .list_suggestions()
            .await
            .expect("suggestions list")
            .into_iter()
            .find(|suggestion| {
                suggestion.state == RuleSuggestionLifecycleState::Open
                    && suggestion.is_identity_bound_for_acceptance()
            })
            .expect("an acceptable open suggestion was generated");
        assert_eq!(read.revision, 1);

        // The policy moved and a run rebinds the row the caller read.
        let rebound = engine
            .generate_bound(&policy, &binding_context('b'))
            .await
            .expect("the regeneration runs");
        assert!(rebound.rebound_count >= 1, "{rebound:?}");
        let before = policy_footprint(&policy_store, &pool).await;

        let candidate = contract_policy_variant("rebind-accept-candidate", "reader");
        let request = |expected_revision| AcceptSuggestionRequest {
            suggestion_id: &read.id,
            expected_revision: Some(expected_revision),
            actor: "admin-a",
            policy_commit: commit_request(
                PolicyCommitPrecondition::Expected {
                    etag: current_etag.clone(),
                },
                &candidate,
                "admin-a",
            ),
        };
        match lifecycle
            .accept_suggestion(request(1))
            .await
            .expect_err("an acceptance of the pre-rebind revision is refused")
        {
            AcceptRefused::Suggestion(refused) => {
                assert_eq!(refused.current.state, RuleSuggestionLifecycleState::Open);
                assert_eq!(refused.current.revision, 2);
            }
            other => panic!("expected the rebound row, got {other:?}"),
        }
        // No policy version, history row, outbox row or evidence row.
        assert_eq!(policy_footprint(&policy_store, &pool).await, before);

        // A rebind and an acceptance of the current revision at once.
        let context_c = binding_context('c');
        let (rebind, accepted) = tokio::join!(
            engine.generate_bound(&policy, &context_c),
            lifecycle.accept_suggestion(request(2)),
        );
        rebind.expect("the racing regeneration runs");
        let after = policy_footprint(&policy_store, &pool).await;
        let row = lifecycle
            .get_suggestion(&read.id)
            .await
            .expect("the row reads")
            .expect("the row exists");
        match accepted {
            Ok(accepted) => {
                assert_eq!(
                    accepted.suggestion.state,
                    RuleSuggestionLifecycleState::Accepted
                );
                assert_eq!(
                    row, accepted.suggestion,
                    "no rebind touched the accepted row"
                );
                assert_eq!(row.revision, 3);
                assert_eq!(after.active_version, before.active_version + 1);
                assert_eq!(after.document_rows, before.document_rows + 1);
                assert_eq!(after.outbox_rows, before.outbox_rows + 1);
            }
            Err(AcceptRefused::Suggestion(refused)) => {
                assert_eq!(refused.current.state, RuleSuggestionLifecycleState::Open);
                assert_eq!(refused.current.revision, 3);
                assert_eq!(row.state, RuleSuggestionLifecycleState::Open);
                assert_eq!(row.revision, 3);
                assert_eq!(after, before, "the refused acceptance wrote nothing");
            }
            Err(other) => panic!("the acceptance must commit or lose to the rebind: {other:?}"),
        }
    }
}

fn contract_policy(id: &str) -> Policy {
    Policy::validate_json_value(json!({
        "schema_version": "0.1.0",
        "id": id,
        "default_action": "deny",
        "roles": {
            "contract-reader": { "permissions": ["data:read"] }
        }
    }))
    .expect("contract policy should validate")
}

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(test_name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "greengateway-storage-contract-{test_name}-{}.sqlite",
            uuid::Uuid::new_v4()
        ));

        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let path = PathBuf::from(format!("{}{}", self.path.display(), suffix));
            let _ = fs::remove_file(path);
        }
    }
}
