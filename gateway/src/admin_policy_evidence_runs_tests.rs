//! The stored-run steps of `POST /v1{ADMIN_PREFIX}/policy/evidence` (issue
//! #243, item 20) over a hand-built policy state, so a test can bound the
//! run store or script its answers, and the expiry sweeper. The package
//! itself is covered through the whole application in
//! `admin_policy_evidence_tests`.
use super::*;

use storage::policy_evidence_runs::{
    EvidenceRunAtCap, EvidenceRunCandidate, EvidenceRunSections, NewPolicyEvidenceRun,
    PolicyEvidenceRunCounts, PolicyEvidenceRunInserted, PolicyEvidenceRunLimits,
    PolicyEvidenceRunOwner, PolicyEvidenceRunRecord, PolicyEvidenceRunSummary,
    MAX_POLICY_EVIDENCE_RUNS_PER_OWNER,
};
use storage::PolicyEvidenceRunStore;

fn run_policy() -> Value {
    json!({
        "schema_version": "0.1.0",
        "id": "policy-evidence-runs",
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": {
            "admin": {
                "permissions": [
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_POLICY_EVIDENCE_READ_PERMISSION
                ]
            },
            "simulator": {
                "permissions": [
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_POLICY_EVIDENCE_READ_PERMISSION,
                    ADMIN_POLICY_SIMULATE_PERMISSION
                ]
            }
        },
        "rules": [
            { "id": "public", "methods": ["GET"], "path": "/public/**", "action": "allow" }
        ],
        "routes": []
    })
}

fn run_request() -> String {
    json!({
        "schema_version": "policy-evidence-request.v1",
        "publication": { "version": 1 }
    })
    .to_string()
}

fn caller(subject: &str) -> auth::Principal {
    caller_as(subject, &["admin"])
}

fn caller_as(subject: &str, roles: &[&str]) -> auth::Principal {
    let mut principal = test_principal(roles);
    principal.user_id = subject.to_owned();
    principal.email = None;
    principal
}

/// A refusal never names a run: neither its id nor its expiry.
fn assert_no_run_released(response: &Response) {
    for name in [
        POLICY_EVIDENCE_RUN_ID_HEADER,
        POLICY_EVIDENCE_RUN_EXPIRES_AT_HEADER,
    ] {
        assert!(response.headers().get(name).is_none(), "{name}");
    }
}

struct RunsHarness {
    router: Router,
    capture: audit::sink::tests::CaptureSink,
    _policy: TempPolicyFile,
    _history: TempDb,
}

/// The evidence route over `store`, a policy file authority and a history
/// whose version 1 is the live policy. No drafts, suite or replay.
async fn runs_harness(store: Arc<dyn storage::PolicyEvidenceRunStore>) -> RunsHarness {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let source = run_policy().to_string();
    let policy = TempPolicyFile::new(&source);
    let live_policy = parse_policy_body(source.as_bytes()).expect("policy should parse");
    let history_db = TempDb::new("policy-evidence-runs-history");
    let history = rbac::PolicyHistoryStore::open(history_db.path.clone())
        .expect("the history database should open");
    storage::PolicyHistory::append_version(
        &history,
        "evidence-runs-seed",
        &json!({}),
        &live_policy,
    )
    .await
    .expect("version 1 should be recorded");
    let rbac_state =
        middleware::rbac::RbacState::new(live_policy, Vec::new(), false, audit_log.clone());
    let policy_state = PolicyAdminState {
        policy_file: Some(policy.path.clone()),
        rbac_state: Some(rbac_state),
        history_store: Some(Arc::new(history) as Arc<dyn storage::PolicyHistory>),
        draft_store: None,
        evidence_run_store: Some(store),
        test_suite_store: None,
        analysis_suppression_store: None,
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
    let router = Router::new()
        .route(
            POLICY_EVIDENCE_ADMIN_ROUTE,
            post(policy_evidence_endpoint)
                .layer::<_, Infallible>(Extension(Arc::new(PolicyEvaluationLimiter::new(
                    MAX_CONCURRENT_POLICY_EVIDENCE,
                ))))
                .layer(Extension(Arc::new(PolicyReplayJobs::new()))),
        )
        .route(
            POLICY_EVIDENCE_RUN_ADMIN_ROUTE,
            get(policy_evidence_run_get_endpoint),
        )
        .with_state(policy_state);
    RunsHarness {
        router,
        capture,
        _policy: policy,
        _history: history_db,
    }
}

async fn post_evidence(router: &Router, subject: &str) -> Response {
    router
        .clone()
        .oneshot(policy_admin_request(
            Method::POST,
            POLICY_EVIDENCE_ADMIN_ROUTE,
            Some(caller(subject)),
            Some(run_request()),
            None,
        ))
        .await
        .expect("request should complete")
}

async fn get_run(router: &Router, subject: &str, run_id: &str) -> Response {
    get_run_as(router, caller(subject), run_id).await
}

async fn get_run_as(router: &Router, principal: auth::Principal, run_id: &str) -> Response {
    router
        .clone()
        .oneshot(policy_admin_request(
            Method::GET,
            &format!("{POLICY_EVIDENCE_ADMIN_ROUTE}/{run_id}"),
            Some(principal),
            None,
            None,
        ))
        .await
        .expect("request should complete")
}

fn exports(capture: &audit::sink::tests::CaptureSink) -> Vec<audit::AuditEvent> {
    capture
        .events()
        .into_iter()
        .filter(|event| event.event_type == audit::event::POLICY_EVIDENCE_EXPORTED)
        .collect()
}

/// Audit delivery is asynchronous: wait, bounded, for `count` exports.
async fn wait_for_exports(
    capture: &audit::sink::tests::CaptureSink,
    count: usize,
) -> Vec<audit::AuditEvent> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let events = exports(capture);
            if events.len() >= count {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the export records should be delivered")
}

fn owner_of(subject: &str) -> PolicyEvidenceRunOwner {
    policy_evidence_run_owner(&caller(subject))
}

/// Expire a stored run on the store's own clock without waiting: the
/// statement the store's contract tests use, which no admin test can reach.
pub(super) fn expire_run(database: &std::path::Path, run_id: &str) {
    let connection = rusqlite::Connection::open(database).expect("the database should open");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let changed = connection
        .execute(
            "UPDATE policy_evidence_runs SET created_at = ?1 - 7200, expires_at = ?1 - 1 \
             WHERE run_id = ?2",
            rusqlite::params![now, run_id],
        )
        .expect("the run should update");
    assert_eq!(changed, 1, "{run_id} should be stored");
}

#[tokio::test]
async fn the_owner_and_deployment_caps_refuse_before_any_evaluation() {
    let db = TempDb::new("policy-evidence-runs-caps");
    let store = storage::SqlitePolicyEvidenceRunStore::open(&db.path)
        .expect("the run store should open")
        .with_limits(PolicyEvidenceRunLimits {
            max_per_owner: 2,
            max_total: 3,
            ..PolicyEvidenceRunLimits::default()
        });
    let harness = runs_harness(Arc::new(store)).await;
    let router = &harness.router;

    for _ in 0..2 {
        let response = post_evidence(router, "evidence-runs-first").await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = post_evidence(router, "evidence-runs-first").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_no_run_released(&response);
    let body = json_body(response).await;
    assert_eq!(body["reason"], "policy_evidence_run_owner_quota_exceeded");
    assert_eq!(
        body["error"],
        "this principal already holds the maximum number of policy evidence runs"
    );
    assert_eq!(body["max_evidence_runs_per_owner"], 2);
    assert!(body.get("report").is_none(), "no package was released");

    let response = post_evidence(router, "evidence-runs-second").await;
    assert_eq!(response.status(), StatusCode::OK);
    // Three packages were exported; the refused request emitted nothing.
    assert_eq!(wait_for_exports(&harness.capture, 3).await.len(), 3);

    let response = post_evidence(router, "evidence-runs-third").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_no_run_released(&response);
    let body = json_body(response).await;
    assert_eq!(
        body["reason"],
        "policy_evidence_run_deployment_quota_exceeded"
    );
    assert_eq!(
        body["error"],
        "the deployment already holds the maximum number of policy evidence runs"
    );
    assert_eq!(body["max_evidence_runs"], 3);
    assert!(body.get("report").is_none(), "no package was released");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(exports(&harness.capture).len(), 3);
}

/// A store that is never full when counted and answers each insert with the
/// next scripted outcome. Reads go to a real store that holds nothing.
struct ScriptedRunStore {
    reads: storage::SqlitePolicyEvidenceRunStore,
    /// How many times a run was read by id.
    gets: std::sync::atomic::AtomicUsize,
    inserts: std::sync::Mutex<
        std::collections::VecDeque<Result<PolicyEvidenceRunInserted, storage::RepositoryError>>,
    >,
}

#[async_trait::async_trait]
impl storage::PolicyEvidenceRunStore for ScriptedRunStore {
    fn limits(&self) -> PolicyEvidenceRunLimits {
        PolicyEvidenceRunLimits::default()
    }

    async fn insert(
        &self,
        _run: NewPolicyEvidenceRun<'_>,
        _at_cap: EvidenceRunAtCap,
    ) -> Result<PolicyEvidenceRunInserted, storage::RepositoryError> {
        self.inserts
            .lock()
            .expect("the script is not poisoned")
            .pop_front()
            .expect("every insert is scripted")
    }

    async fn get(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<Option<PolicyEvidenceRunRecord>, storage::RepositoryError> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.reads.get(owner, run_id).await
    }

    async fn find_by_idempotency_key(
        &self,
        owner: &PolicyEvidenceRunOwner,
        key: &str,
    ) -> Result<Option<PolicyEvidenceRunSummary>, storage::RepositoryError> {
        self.reads.find_by_idempotency_key(owner, key).await
    }

    async fn list(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Vec<PolicyEvidenceRunSummary>, storage::RepositoryError> {
        self.reads.list(owner).await
    }

    async fn counts(
        &self,
        _owner: &PolicyEvidenceRunOwner,
    ) -> Result<PolicyEvidenceRunCounts, storage::RepositoryError> {
        Ok(PolicyEvidenceRunCounts {
            owner: 0,
            deployment: 0,
        })
    }

    async fn oldest(
        &self,
        owner: &PolicyEvidenceRunOwner,
    ) -> Result<Option<PolicyEvidenceRunSummary>, storage::RepositoryError> {
        self.reads.oldest(owner).await
    }

    async fn delete(
        &self,
        owner: &PolicyEvidenceRunOwner,
        run_id: &str,
    ) -> Result<bool, storage::RepositoryError> {
        self.reads.delete(owner, run_id).await
    }

    async fn delete_expired(&self, limit: u32) -> Result<u64, storage::RepositoryError> {
        self.reads.delete_expired(limit).await
    }
}

#[tokio::test]
async fn a_store_refusal_after_the_audit_event_withholds_the_package() {
    let db = TempDb::new("policy-evidence-runs-scripted");
    let store = Arc::new(ScriptedRunStore {
        reads: storage::SqlitePolicyEvidenceRunStore::open(&db.path)
            .expect("the run store should open"),
        gets: std::sync::atomic::AtomicUsize::new(0),
        inserts: std::sync::Mutex::new(
            [
                Ok(PolicyEvidenceRunInserted::OwnerCapReached),
                Err(storage::RepositoryError::invalid_parameter(
                    "policy_evidence_run_insert",
                    "package",
                )),
            ]
            .into(),
        ),
    });
    let harness = runs_harness(store.clone()).await;
    let subject = "evidence-runs-scripted";

    // A cap reached between the count and the insert: the cap refusal.
    let response = post_evidence(&harness.router, subject).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_no_run_released(&response);
    let body = json_body(response).await;
    assert_eq!(body["reason"], "policy_evidence_run_owner_quota_exceeded");
    assert_eq!(
        body["max_evidence_runs_per_owner"],
        MAX_POLICY_EVIDENCE_RUNS_PER_OWNER
    );
    assert!(body.get("report").is_none(), "no package was released");

    // An insert that fails: unavailable, and still no package.
    let response = post_evidence(&harness.router, subject).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_no_run_released(&response);
    let body = json_body(response).await;
    assert_eq!(body["reason"], "policy_evidence_runs_unavailable");
    assert_eq!(
        body["error"],
        "the evidence run could not be stored; no package was released"
    );
    assert!(body.get("report").is_none(), "no package was released");

    // Each export was recorded before the insert and names a run that was
    // never stored.
    let events = wait_for_exports(&harness.capture, 2).await;
    assert_eq!(events.len(), 2);
    for event in events {
        let run_id = event.payload["run_id"]
            .as_str()
            .expect("the export names its run")
            .to_owned();
        assert!(
            storage::policy_evidence_runs::is_policy_evidence_run_id(&run_id),
            "{run_id}"
        );
        assert!(store
            .get(&owner_of(subject), &run_id)
            .await
            .expect("the store should read")
            .is_none());
        let fetched = get_run(&harness.router, subject, &run_id).await;
        assert_eq!(fetched.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            json_body(fetched).await["reason"],
            "policy_evidence_run_not_found"
        );
    }
}

#[tokio::test]
async fn an_expired_run_is_gone_and_never_served() {
    let db = TempDb::new("policy-evidence-runs-expired");
    let store = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let harness = runs_harness(store.clone()).await;
    let subject = "evidence-runs-expired";
    let response = post_evidence(&harness.router, subject).await;
    assert_eq!(response.status(), StatusCode::OK);
    let run_id = response.headers()[POLICY_EVIDENCE_RUN_ID_HEADER]
        .to_str()
        .expect("a text header")
        .to_owned();

    // Expired, not yet deleted: the owner is told it is gone, and nothing is
    // served or recorded.
    expire_run(&db.path, &run_id);
    let gone = get_run(&harness.router, subject, &run_id).await;
    assert_eq!(gone.status(), StatusCode::GONE);
    assert_eq!(gone.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(gone).await,
        json!({
            "error": "policy evidence run has expired",
            "reason": "policy_evidence_run_expired"
        })
    );

    // Once deleted it is not found, like any run nobody holds.
    assert_eq!(
        store
            .delete_expired(64)
            .await
            .expect("expired runs should delete"),
        1
    );
    let deleted = get_run(&harness.router, subject, &run_id).await;
    assert_eq!(deleted.status(), StatusCode::NOT_FOUND);
    assert_eq!(deleted.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(deleted).await["reason"],
        "policy_evidence_run_not_found"
    );
    wait_for_exports(&harness.capture, 1).await;
    assert!(!harness
        .capture
        .events()
        .iter()
        .any(|event| event.event_type == audit::event::POLICY_EVIDENCE_RETRIEVED));
}

fn etag_of(byte: char) -> String {
    format!("\"sha256:{}\"", byte.to_string().repeat(64))
}

fn digest_of(byte: char) -> String {
    format!("sha256:{}", byte.to_string().repeat(64))
}

#[tokio::test]
async fn an_owner_the_store_cannot_hold_is_not_found_without_reading_the_store() {
    let db = TempDb::new("policy-evidence-runs-unstorable-fetch");
    let store = Arc::new(ScriptedRunStore {
        reads: storage::SqlitePolicyEvidenceRunStore::open(&db.path)
            .expect("the run store should open"),
        gets: std::sync::atomic::AtomicUsize::new(0),
        inserts: std::sync::Mutex::new(std::collections::VecDeque::new()),
    });
    let harness = runs_harness(store.clone()).await;
    let run_id = storage::policy_evidence_runs::new_policy_evidence_run_id().expect("an id");

    // The answer a storable owner gets for a run nobody holds.
    let expected = get_run(&harness.router, "evidence-runs-storable", &run_id).await;
    assert_eq!(expected.status(), StatusCode::NOT_FOUND);
    let expected = json_body(expected).await;
    assert_eq!(store.gets.load(std::sync::atomic::Ordering::SeqCst), 1);

    // An empty or NUL-bearing subject can never own a run: the same 404 on
    // every backend, and the store is never asked (PostgreSQL would reject
    // the NUL with an error).
    for subject in ["", "evidence\0runs"] {
        let response = get_run(&harness.router, subject, &run_id).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{subject:?}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(json_body(response).await, expected, "{subject:?}");
    }
    assert_eq!(store.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_fetch_of_a_stored_replay_requires_audit_read() {
    let db = TempDb::new("policy-evidence-runs-replay-fetch");
    let store = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let harness = runs_harness(store.clone()).await;
    let subject = "evidence-runs-replay";
    let run_id = store_run_with(
        store.as_ref(),
        &owner_of(subject),
        EvidenceRunSections {
            replay: true,
            ..EvidenceRunSections::default()
        },
    )
    .await;

    // A stored replay needs `admin:policy:simulate` and `admin:audit:read`,
    // as exporting one does; the owner holding only the first is refused
    // with the second named, and nothing is served or recorded.
    for (roles, missing) in [
        (&["admin"][..], ADMIN_POLICY_SIMULATE_PERMISSION),
        (&["simulator"][..], ADMIN_AUDIT_READ_PERMISSION),
    ] {
        let refused = get_run_as(&harness.router, caller_as(subject, roles), &run_id).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{roles:?}");
        assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            refused
                .extensions()
                .get::<middleware::decision::PolicyDecision>()
                .and_then(|decision| decision.permission.clone())
                .as_deref(),
            Some(missing),
            "{roles:?}"
        );
        assert!(json_body(refused).await.get("report").is_none());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!harness
        .capture
        .events()
        .iter()
        .any(|event| event.event_type == audit::event::POLICY_EVIDENCE_RETRIEVED));
}

/// Store a small run for `owner` directly; its id.
async fn store_run(
    store: &dyn storage::PolicyEvidenceRunStore,
    owner: &PolicyEvidenceRunOwner,
) -> String {
    store_run_with(store, owner, EvidenceRunSections::default()).await
}

/// Store a small run for `owner` holding `sections`; its id.
async fn store_run_with(
    store: &dyn storage::PolicyEvidenceRunStore,
    owner: &PolicyEvidenceRunOwner,
    sections: EvidenceRunSections,
) -> String {
    let run_id = storage::policy_evidence_runs::new_policy_evidence_run_id().expect("an id");
    let etag = etag_of('a');
    let digest = digest_of('b');
    let inserted = store
        .insert(
            NewPolicyEvidenceRun {
                run_id: &run_id,
                owner,
                idempotency_key: None,
                candidate: EvidenceRunCandidate::Publication { version: 1 },
                policy_etag: &etag,
                request_digest: &digest,
                report_digest: &digest,
                complete: true,
                sections,
                package_schema_version: "policy-evidence.v1",
                package: b"{}",
            },
            EvidenceRunAtCap::Refuse,
        )
        .await
        .expect("the run should insert");
    assert!(matches!(
        inserted,
        PolicyEvidenceRunInserted::Inserted { .. }
    ));
    run_id
}

/// Wait, bounded, for `done`.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test]
async fn the_sweeper_deletes_expired_runs_and_stops_with_the_lifecycle() {
    let db = TempDb::new("policy-evidence-runs-sweeper");
    let owner = owner_of("evidence-runs-sweeper");
    let store: Arc<dyn storage::PolicyEvidenceRunStore> = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let expired = store_run(store.as_ref(), &owner).await;
    let kept = store_run(store.as_ref(), &owner).await;
    expire_run(&db.path, &expired);

    let lifecycle = GatewayLifecycle::default();
    let task =
        spawn_policy_evidence_run_sweeper_every(&store, &lifecycle, Duration::from_millis(10))
            .expect("a runtime is running");
    assert_eq!(lifecycle.background_task_count(), 1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while store
            .get(&owner, &expired)
            .await
            .expect("the store should read")
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the sweeper should delete the expired run");
    let remaining = store
        .get(&owner, &kept)
        .await
        .expect("the store should read")
        .expect("an unexpired run is kept");
    assert!(!remaining.summary.expired);

    // Shutdown cancels it.
    tokio::time::timeout(
        Duration::from_secs(5),
        lifecycle.shutdown_background_tasks(),
    )
    .await
    .expect("the sweeper should stop at shutdown");
    assert!(task.is_finished());

    // Dropping the store ends it too: the sweeper holds it only weakly.
    let lifecycle = GatewayLifecycle::default();
    let task =
        spawn_policy_evidence_run_sweeper_every(&store, &lifecycle, Duration::from_millis(10))
            .expect("a runtime is running");
    drop(store);
    eventually("the sweeper should stop once its store is dropped", || {
        task.is_finished()
    })
    .await;

    // Without a runtime there is no task, and no panic.
    let lifecycle = GatewayLifecycle::default();
    let store: Arc<dyn storage::PolicyEvidenceRunStore> = Arc::new(
        storage::SqlitePolicyEvidenceRunStore::open(&db.path).expect("the run store should open"),
    );
    let spawned = std::thread::spawn({
        let lifecycle = lifecycle.clone();
        move || {
            spawn_policy_evidence_run_sweeper(&store, &lifecycle);
            spawn_policy_evidence_run_sweeper_every(&store, &lifecycle, Duration::from_millis(10))
                .is_some()
        }
    })
    .join()
    .expect("spawning outside a runtime should not panic");
    assert!(!spawned);
    assert_eq!(lifecycle.background_task_count(), 0);
}
