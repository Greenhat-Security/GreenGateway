//! Simulations, policy test runs and analyses (issue #243, checklist item 10;
//! ledger rows V-ISO-01 and V-ISO-02) under an in-process isolation harness
//! in standalone mode. While an operation runs, the gateway's egress resolver
//! refuses and records every lookup and a capture upstream records every
//! request that reaches it. Before and after, the harness compares the live
//! policy's ETag and file bytes, every row of every table in the history and
//! discovery SQLite databases, and the audit stream; afterwards it probes one
//! `/limited/**` policy bucket for one principal on the live path.
//!
//! What this does not observe: only work through the gateway's egress clients
//! reaches the resolver seam. The policy evaluation handlers and engines get
//! `PolicyAdminState`, which holds no egress client, so a direct DNS lookup or
//! socket there would not be seen.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const SIMULATIONS: &str = POLICY_SIMULATIONS_ADMIN_ROUTE;
const ISOLATION_ADMIN: &str = "isolation-admin";
const SUGGESTION_ID: &str = "sug-isolation";
const SUGGESTIONS_TABLE: &str = "discovery_rule_suggestions";

/// An egress resolver that records every lookup and, while `denying`, refuses
/// it. Otherwise it answers loopback, where the capture upstream listens.
struct DenyingDnsResolver {
    denying: AtomicBool,
    lookups: Mutex<Vec<(String, u16)>>,
}

impl DenyingDnsResolver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            denying: AtomicBool::new(false),
            lookups: Mutex::new(Vec::new()),
        })
    }

    fn deny(&self, denying: bool) {
        self.denying.store(denying, Ordering::SeqCst);
    }

    fn lookups(&self) -> Vec<(String, u16)> {
        self.lookups
            .lock()
            .expect("lookup record should lock")
            .clone()
    }
}

#[async_trait::async_trait]
impl egress::DnsResolver for DenyingDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
        self.lookups
            .lock()
            .expect("lookup record should lock")
            .push((host.to_owned(), port));
        if self.denying.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "network denied by isolation harness",
            ));
        }
        Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
    }
}

/// The simulation test policy (`admin_policy_simulations_tests`), plus an
/// unlimited `GET /open/**` rule for the self-test's network probes and the
/// `isolation-admin` role every operation runs as.
fn isolation_policy_document(id: &str) -> Value {
    json!({
        "schema_version": "0.1.0",
        "id": id,
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": {
            "admin": {
                "permissions": [
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_POLICY_WRITE_PERMISSION,
                    ADMIN_POLICY_SIMULATE_PERMISSION
                ]
            },
            "isolation-admin": {
                "permissions": [
                    ADMIN_POLICY_READ_PERMISSION,
                    ADMIN_POLICY_WRITE_PERMISSION,
                    ADMIN_POLICY_SIMULATE_PERMISSION,
                    ADMIN_POLICY_ANALYZE_PERMISSION,
                    ADMIN_SUGGESTIONS_READ_PERMISSION,
                    ADMIN_SUGGESTIONS_WRITE_PERMISSION
                ]
            },
            // `bind_seeded_suggestions` reads the live policy as this role.
            "policy-reader": { "permissions": [ADMIN_POLICY_READ_PERMISSION] },
            "caller": { "permissions": ["orders:read"] }
        },
        "rules": [
            { "id": "limited-allow", "methods": ["GET"], "path": "/limited/**", "action": "allow" },
            { "id": "open-allow", "methods": ["GET"], "path": "/open/**", "action": "allow" },
            { "id": "orders-watch", "methods": ["GET"], "path": "/orders/watched", "action": "shadow" },
            { "id": "search-tool", "tool_name": "search", "action": "allow" }
        ],
        "routes": [
            { "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" }
        ],
        "rate_limits": [
            { "path": "/limited/**", "requests_per_second": 0.001, "burst": 1 }
        ],
        "tools": {
            "search": { "enabled": true }
        }
    })
}

/// The live control's identity (`test_principal(&["caller"])`), so a run
/// that charged a bucket would charge the key the live control probes.
fn caller() -> Value {
    json!({ "subject": "user-123", "roles": ["caller"], "auth_method": "bearer_token" })
}

/// The cases of `a_simulation_has_no_side_effect_but_its_own_audit_record`:
/// each would, if it were live, spend the one-request bucket, record a
/// would-deny, admit a tool, resolve a name or dispatch upstream.
fn simulation_cases(upstream_origin: &str, upstream_port: u16) -> Value {
    let mut cases = Vec::new();
    for index in 0..4 {
        cases.push(json!({
            "id": format!("limited-{index}"),
            "kind": "http",
            "request": { "method": "GET", "path": "/limited/a" },
            "principal": caller()
        }));
        cases.push(json!({
            "id": format!("limited-rate-{index}"),
            "kind": "rate",
            "request": { "method": "GET", "path": "/limited/a" },
            "principal": caller()
        }));
    }
    let upstream = json!({ "scheme": "http", "host": "127.0.0.1", "port": upstream_port });
    cases.extend([
        json!({
            "id": "watched-dispatch",
            "kind": "http",
            "request": {
                "method": "GET",
                "path": "/orders/watched",
                "target": { "kind": "proxy_dispatch", "upstream_origin": upstream_origin }
            },
            "principal": caller()
        }),
        json!({
            "id": "search-invocation",
            "kind": "tool",
            "tool": { "name": "search" },
            "principal": caller()
        }),
        json!({
            "id": "search-rendered",
            "kind": "tool_http",
            "tool": { "name": "search" },
            "request": { "method": "GET", "path": "/orders/watched" },
            "principal": caller()
        }),
        json!({
            "id": "limited-sequence",
            "kind": "rate",
            "request": { "method": "GET", "path": "/limited/a" },
            "principal": caller(),
            "sequence": { "at_ms": [0, 0, 0] }
        }),
        // The original test's `anonymous-sequence`, as the live control's
        // identity: an anonymous principal is keyed apart from the probed
        // bucket, so a charge for it would go unseen.
        json!({
            "id": "caller-pair-sequence",
            "kind": "rate",
            "request": { "method": "GET", "path": "/limited/a" },
            "principal": caller(),
            "sequence": { "at_ms": [0, 0] }
        }),
        json!({
            "id": "upstream-egress-hypothetical",
            "kind": "egress",
            "destination": upstream,
            "resolution": {
                "hypothetical_addresses": [format!("127.0.0.1:{upstream_port}")]
            }
        }),
        json!({
            "id": "upstream-egress-unresolved",
            "kind": "egress",
            "destination": upstream
        }),
        json!({
            "id": "named-egress-unresolved",
            "kind": "egress",
            "destination": { "scheme": "https", "host": "resolver-canary.example.test" }
        }),
    ]);
    Value::Array(cases)
}

/// The `policy-tests.v1` suite the test run sends inline and the harness
/// stores: one case of each kind that, live, would dispatch, admit a tool,
/// spend the bucket or resolve a name.
fn isolation_suite(upstream_origin: &str, upstream_port: u16) -> Value {
    let upstream = json!({ "scheme": "http", "host": "127.0.0.1", "port": upstream_port });
    json!({
        "schema_version": "policy-tests.v1",
        "cases": [
            {
                "id": "watched-dispatch",
                "kind": "http",
                "request": {
                    "method": "GET",
                    "path": "/orders/watched",
                    "target": { "kind": "proxy_dispatch", "upstream_origin": upstream_origin }
                },
                "principal": caller(),
                // The shadow rule observes, so the request is logically denied.
                "expect": { "logical": "deny", "effect": "observe" }
            },
            {
                "id": "search-invocation",
                "kind": "tool",
                "tool": { "name": "search" },
                "principal": caller(),
                "expect": { "logical": "allow" }
            },
            {
                "id": "search-rendered",
                "kind": "tool_http",
                "tool": { "name": "search" },
                "request": { "method": "GET", "path": "/orders/watched" },
                "principal": caller(),
                "expect": { "logical": "deny", "effect": "observe" }
            },
            {
                "id": "limited-sequence",
                "kind": "rate",
                "request": { "method": "GET", "path": "/limited/a" },
                "principal": caller(),
                "sequence": { "at_ms": [0, 0, 0] },
                "expect": { "rate_override": 0, "steps": ["allowed", "limited", "limited"] }
            },
            {
                "id": "upstream-egress-hypothetical",
                "kind": "egress",
                "destination": upstream,
                "resolution": {
                    "hypothetical_addresses": [format!("127.0.0.1:{upstream_port}")]
                },
                "expect": { "logical": "allow" }
            },
            {
                // With no resolution evidence the run must not resolve the
                // name itself, so it reports this case incomplete; with the
                // evidence it would allow, as the case above does.
                "id": "upstream-egress-unresolved",
                "kind": "egress",
                "destination": upstream,
                "expect": { "logical": "allow" }
            },
            {
                "id": "named-egress-unresolved",
                "kind": "egress",
                "destination": { "scheme": "https", "host": "resolver-canary.example.test" },
                "expect": { "logical": "deny", "reason": "host_not_allowed" }
            }
        ]
    })
}

fn simulation(base_etag: &str, candidate: Value, cases: Value) -> Value {
    json!({
        "schema_version": "policy-simulation.v1",
        "base_etag": base_etag,
        "candidate": candidate,
        "trace": "full",
        "projections": ["as_authored", "enforce_all_shadow"],
        "cases": cases
    })
}

fn lockdown_edits() -> Value {
    json!({ "source": "edits", "edits": [{
        "op": "insert", "section": "rules", "position": 0,
        "value": { "id": "lockdown", "methods": ["GET"], "path": "/orders/**", "action": "deny" }
    }] })
}

fn draft_source(draft_id: &str, draft_etag: &str) -> Value {
    json!({ "source": "draft", "draft_id": draft_id, "draft_etag": draft_etag })
}

fn revision_source(version: i64) -> Value {
    json!({ "source": "revision", "version": version })
}

/// One gateway per test, so no test inherits another's bucket, circuit,
/// database or capture state. The fixtures are in place before any baseline:
/// a bound suggestion, a recorded policy version, a stored suite, an analysis
/// suppression, a different live policy and, last, a draft.
struct IsolationHarness {
    router: Router,
    capture: audit::sink::tests::CaptureSink,
    resolver: Arc<DenyingDnsResolver>,
    upstream: tokio::sync::mpsc::Receiver<CapturedRequest>,
    upstream_port: u16,
    upstream_origin: String,
    /// The draft `isolation-admin` owns: its id and strong ETag.
    draft_id: String,
    draft_etag: String,
    /// The history version the first fixture `PUT` recorded. A later `PUT`
    /// replaces it, so it is not the live policy and activating it would move
    /// the live ETag.
    revision: i64,
    /// The fingerprint of the finding the fixture suppression names. The
    /// suppression binds the revision.
    suppressed_fingerprint: String,
    policy: TempPolicyFile,
    history: TempDb,
    discovery: TempDb,
}

fn isolation_admin() -> Option<auth::Principal> {
    Some(test_principal(&[ISOLATION_ADMIN]))
}

fn admin_request(
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&'static str, &str)],
) -> Request<Body> {
    let mut request = policy_admin_request(
        method,
        uri,
        isolation_admin(),
        body.map(|body| body.to_string()),
        None,
    );
    for (name, value) in headers {
        request
            .headers_mut()
            .insert(*name, HeaderValue::from_str(value).expect("header value"));
    }
    request
}

async fn send(harness: &IsolationHarness, request: Request<Body>) -> Response {
    harness
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("request should complete")
}

/// A live data-plane `GET` as the live control's identity.
async fn live_get(harness: &IsolationHarness, path: &str) -> Response {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Body::empty())
        .expect("request should build");
    request.extensions_mut().insert(test_principal(&["caller"]));
    send(harness, request).await
}

async fn isolation_harness() -> IsolationHarness {
    let (upstream_addr, upstream) = spawn_capture_upstream().await;
    let resolver = DenyingDnsResolver::new();
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let policy = TempPolicyFile::new(
        &serde_json::to_string_pretty(&isolation_policy_document("policy-isolation"))
            .expect("policy serializes"),
    );
    let history = TempDb::new("isolation-history");
    let discovery = TempDb::new("isolation-discovery");
    create_rule_suggestion_schema(&discovery.path);
    insert_rule_suggestion(
        &discovery.path,
        RuleSuggestionSeed {
            id: SUGGESTION_ID,
            suggestion_type: "baseline_allow",
            method: "GET",
            path_pattern: "/isolation/{id}",
            role: Some("caller"),
            action: "allow",
            rationale: "Observed caller calls.",
            evidence: json!({ "observation_count": 3 }),
            state: "open",
            created_at: "2024-06-01T00:00:00Z",
            transitioned_at: None,
            transitioned_by: None,
            source_signal_id: None,
        },
    );

    let mut config = proxy_config(upstream_addr);
    config.policy_file = Some(policy.path.to_string_lossy().into_owned());
    config.policy_history_sqlite_path = Some(history.path.to_string_lossy().into_owned());
    config.discovery_sqlite_path = Some(discovery.path.to_string_lossy().into_owned());
    config.rule_suggestion_baseline_window_hours = 876_000;
    config.rate_limit_write_burst = 1_000;
    config.rbac_exempt_paths.extend([
        POLICY_ADMIN_ROUTE.to_owned(),
        POLICY_HISTORY_ADMIN_ROUTE.to_owned(),
        "/v1/admin/suggestions".to_owned(),
    ]);
    let recorder = PrometheusBuilder::new().build_recorder();
    // No background upstream health probe: it would reach the capture
    // upstream and the resolver on its own schedule.
    let app = gateway_app_with_process_started_at_and_overrides(
        config,
        recorder.handle(),
        audit_log,
        test_audit_event_sender(),
        Instant::now(),
        GatewayAppBuildOverrides {
            disable_proxy_health_checks: true,
            egress_resolver: Some(Arc::clone(&resolver) as Arc<dyn egress::DnsResolver>),
            ..GatewayAppBuildOverrides::default()
        },
    )
    .expect("app should build");
    let GatewayApp::Unified(router) = app.http else {
        panic!("the isolation test app should be unified");
    };
    bind_seeded_suggestions(&router, &discovery.path).await;

    let mut harness = IsolationHarness {
        router,
        capture,
        resolver,
        upstream,
        upstream_port: upstream_addr.port(),
        upstream_origin: format!("http://127.0.0.1:{}", upstream_addr.port()),
        draft_id: String::new(),
        draft_etag: String::new(),
        revision: 0,
        suppressed_fingerprint: String::new(),
        policy,
        history,
        discovery,
    };

    // A recorded policy version for the revision runs. It is live only until
    // the fixture suppression binds it.
    let (etag, _) = current_policy(&harness.router).await;
    let replaced = send(
        &harness,
        admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            Some(isolation_policy_document("policy-isolation-revision")),
            &[("if-match", &etag)],
        ),
    )
    .await;
    assert_eq!(replaced.status(), StatusCode::OK);
    let etag = policy_etag_header(&replaced);
    harness.revision = policy_history_entries(&harness.router, None)
        .await
        .iter()
        .find(|entry| entry["policy"]["id"] == json!("policy-isolation-revision"))
        .and_then(|entry| entry["version"].as_i64())
        .expect("the history holds the replaced policy");

    // A stored suite, the one the inline test run sends.
    let stored = send(
        &harness,
        admin_request(
            Method::PUT,
            POLICY_TESTS_ADMIN_ROUTE,
            Some(isolation_suite(
                &harness.upstream_origin,
                harness.upstream_port,
            )),
            &[("if-none-match", "*")],
        ),
    )
    .await;
    assert_eq!(stored.status(), StatusCode::CREATED);

    // An analysis suppression, so an analysis reads a non-empty set.
    let analysis = send(
        &harness,
        admin_request(
            Method::POST,
            POLICY_ANALYSES_ADMIN_ROUTE,
            Some(json!({
                "schema_version": "policy-analysis.v1",
                "base_etag": etag,
                "candidate": { "source": "active" },
                "format": "json",
            })),
            &[],
        ),
    )
    .await;
    assert_eq!(analysis.status(), StatusCode::OK);
    let report = json_body(analysis).await;
    assert!(
        report["findings"][0]["fingerprint"].is_string(),
        "the isolation policy should have a finding to suppress"
    );
    let expires_at = (OffsetDateTime::now_utc() + time::Duration::days(7))
        .format(&Rfc3339)
        .expect("formats");
    let suppressed = send(
        &harness,
        admin_request(
            Method::POST,
            POLICY_ANALYSIS_SUPPRESSIONS_ADMIN_ROUTE,
            Some(json!({
                "fingerprint": report["findings"][0]["fingerprint"],
                "code": report["findings"][0]["code"],
                "reason": "isolation fixture",
                "expires_at": expires_at,
                "resource_snapshot_digest": report["resource_snapshot"]["digest"],
            })),
            &[("if-match", &etag)],
        ),
    )
    .await;
    assert_eq!(suppressed.status(), StatusCode::CREATED);
    harness.suppressed_fingerprint = report["findings"][0]["fingerprint"]
        .as_str()
        .expect("a finding names its fingerprint")
        .to_owned();

    // A different live policy, so the revision the runs name is a historical
    // version: a run that activated it would move the live ETag.
    let replaced = send(
        &harness,
        admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            Some(isolation_policy_document("policy-isolation-live")),
            &[("if-match", &etag)],
        ),
    )
    .await;
    assert_eq!(replaced.status(), StatusCode::OK);
    let revision_etag = etag;
    let etag = policy_etag_header(&replaced);
    assert_ne!(
        etag, revision_etag,
        "the live policy should not be the revision"
    );

    // Last: a draft. The run window's baseline waits for this request's
    // access record, so every earlier fixture record is delivered by then.
    let drafted = send(
        &harness,
        admin_request(
            Method::POST,
            POLICY_DRAFTS_ADMIN_ROUTE,
            Some(json!({ "policy": isolation_policy_document("policy-isolation-draft") })),
            &[("if-match", &etag)],
        ),
    )
    .await;
    assert_eq!(drafted.status(), StatusCode::CREATED);
    harness.draft_etag = policy_etag_header(&drafted);
    harness.draft_id = json_body(drafted).await["draft_id"]
        .as_str()
        .expect("a created draft names its id")
        .to_owned();
    harness
}

/// Every table of one SQLite database: each row, every column rendered to
/// its `Debug` string.
type Tables = BTreeMap<String, Vec<Vec<String>>>;

/// What an operation must leave unchanged.
#[derive(PartialEq)]
struct Snapshot {
    etag: String,
    policy_bytes: Vec<u8>,
    history: Tables,
    discovery: Tables,
}

impl Snapshot {
    /// The names of the tables that differ from `other`, as `db.table`.
    fn changed_tables(&self, other: &Snapshot) -> Vec<String> {
        let mut changed = Vec::new();
        for (db, mine, theirs) in [
            ("history", &self.history, &other.history),
            ("discovery", &self.discovery, &other.discovery),
        ] {
            let names: BTreeSet<&String> = mine.keys().chain(theirs.keys()).collect();
            for name in names {
                if mine.get(name) != theirs.get(name) {
                    changed.push(format!("{db}.{name}"));
                }
            }
        }
        changed
    }

    /// What differs from `other`, naming only tables and row counts: rows
    /// can hold policy bodies and identities, which no message may print.
    fn differences(&self, other: &Snapshot) -> Vec<String> {
        let mut differences = Vec::new();
        if self.etag != other.etag {
            differences.push("the live policy ETag".to_owned());
        }
        if self.policy_bytes != other.policy_bytes {
            differences.push("the policy file bytes".to_owned());
        }
        for (db, mine, theirs) in [
            ("history", &self.history, &other.history),
            ("discovery", &self.discovery, &other.discovery),
        ] {
            let names: BTreeSet<&String> = mine.keys().chain(theirs.keys()).collect();
            for name in names {
                let (before, after) = (mine.get(name), theirs.get(name));
                if before != after {
                    differences.push(format!(
                        "{db}.{name}: {} -> {} rows",
                        before.map_or(0, Vec::len),
                        after.map_or(0, Vec::len)
                    ));
                }
            }
        }
        differences
    }
}

fn read_rows(connection: &Connection, sql: &str) -> rusqlite::Result<Vec<Vec<String>>> {
    let mut statement = connection.prepare(sql)?;
    let columns = statement.column_count();
    let rows = statement.query_map([], |row| {
        (0..columns)
            .map(|index| row.get_ref(index).map(|value| format!("{value:?}")))
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    rows.collect()
}

/// Every table `sqlite_master` names, read through a fresh connection.
fn sqlite_tables(path: &PathBuf) -> Tables {
    let connection = Connection::open(path).expect("isolation database should open");
    let names: Vec<String> = {
        let mut statement = connection
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .expect("table names should prepare");
        let names = statement
            .query_map([], |row| row.get(0))
            .expect("table names should read");
        names
            .collect::<rusqlite::Result<_>>()
            .expect("table names should decode")
    };
    let mut tables = Tables::new();
    for name in names {
        let quoted = name.replace('"', "\"\"");
        let rows = read_rows(
            &connection,
            &format!("SELECT * FROM \"{quoted}\" ORDER BY rowid"),
        )
        .unwrap_or_else(|_| {
            // A `WITHOUT ROWID` table: its rows, in a stable order.
            let mut rows = read_rows(&connection, &format!("SELECT * FROM \"{quoted}\""))
                .expect("table rows should read");
            rows.sort();
            rows
        });
        tables.insert(name, rows);
    }
    tables
}

async fn snapshot(harness: &IsolationHarness) -> Snapshot {
    let (etag, _) = current_policy(&harness.router).await;
    let snapshot = Snapshot {
        etag,
        policy_bytes: fs::read(&harness.policy.path).expect("policy file should read"),
        history: sqlite_tables(&harness.history.path),
        discovery: sqlite_tables(&harness.discovery.path),
    };
    for table in [
        "policy_versions",
        "policy_drafts",
        "policy_test_suite_versions",
        "policy_analysis_suppressions",
    ] {
        assert!(
            snapshot
                .history
                .get(table)
                .is_some_and(|rows| !rows.is_empty()),
            "history.{table} should hold a fixture row"
        );
    }
    assert!(
        snapshot
            .discovery
            .get(SUGGESTIONS_TABLE)
            .is_some_and(|rows| !rows.is_empty()),
        "discovery.{SUGGESTIONS_TABLE} should hold a fixture row"
    );
    snapshot
}

fn is_access_record(event: &audit::AuditEvent, method: &str, path: &str) -> bool {
    event.event_type == "http.request_observed"
        && event.payload["method"] == json!(method)
        && event.payload["path"] == json!(path)
}

/// Block until the capture holds `count` access records for `method` `path`.
/// The audit writer drains one FIFO queue on its own thread and a request's
/// access record is the last record it emits, so once that record is in the
/// capture every earlier one is too.
fn wait_for_access_records(harness: &IsolationHarness, method: &str, path: &str, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let delivered = harness
            .capture
            .events()
            .iter()
            .filter(|event| is_access_record(event, method, path))
            .count();
        if delivered >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the audit writer should deliver {count} access record(s) for {method} {path}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// How many policy reads the capture holds.
fn policy_reads(harness: &IsolationHarness) -> usize {
    harness
        .capture
        .events()
        .iter()
        .filter(|event| is_access_record(event, "GET", POLICY_ADMIN_ROUTE))
        .count()
}

/// The baseline of a run window, taken once every fixture record is in.
struct Window {
    before: Snapshot,
    events_before: usize,
    lookups_before: Vec<(String, u16)>,
}

/// Open a run window: wait for the last fixture's access record (the draft
/// `POST`), take the baseline, then refuse every lookup.
fn open_window(runtime: &tokio::runtime::Runtime, harness: &IsolationHarness) -> Window {
    wait_for_access_records(harness, "POST", POLICY_DRAFTS_ADMIN_ROUTE, 1);
    let reads = policy_reads(harness);
    let before = runtime.block_on(snapshot(harness));
    // The snapshot reads the policy; its access record is not the run's.
    wait_for_access_records(harness, "GET", POLICY_ADMIN_ROUTE, reads + 1);
    let window = Window {
        before,
        events_before: harness.capture.events().len(),
        lookups_before: harness.resolver.lookups(),
    };
    harness.resolver.deny(true);
    window
}

/// Close a run window after `runs` requests to `route`, each of which should
/// have written one `event_type` record: no lookup, no upstream request, no
/// stored change, and no audit record but the runs' own. Lookups stay
/// refused until every check is done.
fn close_window(
    runtime: &tokio::runtime::Runtime,
    harness: &mut IsolationHarness,
    window: Window,
    route: &str,
    event_type: &str,
    runs: usize,
) {
    let lookups = harness.resolver.lookups();
    assert_eq!(
        lookups, window.lookups_before,
        "a run looked up a name through the egress resolver"
    );
    assert!(
        harness.upstream.try_recv().is_err(),
        "a run reached the upstream"
    );

    let before = harness.capture.events()[..window.events_before]
        .iter()
        .filter(|event| is_access_record(event, "POST", route))
        .count();
    wait_for_access_records(harness, "POST", route, before + runs);
    let mut access_records = 0;
    let records: Vec<String> = harness.capture.events()[window.events_before..]
        .iter()
        .filter(|event| {
            let own_access_record = is_access_record(event, "POST", route);
            if own_access_record {
                access_records += 1;
            }
            !own_access_record
        })
        .map(|event| event.event_type.clone())
        .collect();
    assert_eq!(access_records, runs, "one access record per run");
    assert_eq!(records, vec![event_type.to_owned(); runs]);

    // The snapshot drives the runtime again, so work a run spawned and left
    // running gets its turn there; the checks after it catch what it did.
    let events_checked = harness.capture.events().len();
    let reads = policy_reads(harness);
    let after = runtime.block_on(snapshot(harness));
    assert!(
        after == window.before,
        "a run changed stored state: {:?}",
        window.before.differences(&after)
    );

    assert_eq!(
        harness.resolver.lookups(),
        window.lookups_before,
        "a lookup arrived while the window was checked"
    );
    assert!(
        harness.upstream.try_recv().is_err(),
        "a run reached the upstream after returning"
    );
    // The snapshot's own policy read is the only record since the check.
    wait_for_access_records(harness, "GET", POLICY_ADMIN_ROUTE, reads + 1);
    let late: Vec<String> = harness.capture.events()[events_checked..]
        .iter()
        .filter(|event| !is_access_record(event, "GET", POLICY_ADMIN_ROUTE))
        .map(|event| event.event_type.clone())
        .collect();
    assert!(
        late.is_empty(),
        "a run wrote audit records after returning: {late:?}"
    );
    harness.resolver.deny(false);
}

/// The live control after a window: the `/limited/**` bucket of the live
/// control's identity still holds its one token, and a live request reaches
/// the upstream through one lookup, so the window's "none"s were not vacuous.
fn live_control(runtime: &tokio::runtime::Runtime, harness: &mut IsolationHarness) {
    let lookups_before = harness.resolver.lookups().len();
    let first = runtime.block_on(live_get(harness, "/limited/a"));
    assert_ne!(
        first.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a run charged the live bucket"
    );
    let received = runtime
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), harness.upstream.recv()).await
        })
        .expect("the live request should reach the upstream")
        .expect("the capture upstream should stay open");
    assert_eq!(received.method, Method::GET);
    assert_eq!(received.path_and_query, "/limited/a");
    assert!(
        harness.upstream.try_recv().is_err(),
        "the upstream should hold exactly the live request"
    );
    assert_eq!(
        harness.resolver.lookups().len(),
        lookups_before + 1,
        "the live request resolves its upstream once through the same resolver"
    );
    let second = runtime.block_on(live_get(harness, "/limited/a"));
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
}

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should build")
}

/// Each observer sees live network work and live state changes, so none of
/// the per-operation checks can pass vacuously.
#[test]
fn the_isolation_harness_sees_live_network_work_and_live_state_changes() {
    let runtime = current_thread_runtime();
    let mut harness = runtime.block_on(isolation_harness());
    wait_for_access_records(&harness, "POST", POLICY_DRAFTS_ADMIN_ROUTE, 1);

    // Refused: the lookup is recorded and nothing reaches the upstream.
    harness.resolver.deny(true);
    let lookups = harness.resolver.lookups().len();
    let refused = runtime.block_on(live_get(&harness, "/open/a"));
    assert!(
        !refused.status().is_success(),
        "a refused lookup should fail the live request"
    );
    assert_eq!(
        harness.resolver.lookups().len(),
        lookups + 1,
        "the refused lookup should be recorded"
    );
    assert!(
        harness.upstream.try_recv().is_err(),
        "a refused lookup should keep the request from the upstream"
    );

    // Allowed: the same request resolves through the resolver and arrives.
    harness.resolver.deny(false);
    let allowed = runtime.block_on(live_get(&harness, "/open/a"));
    assert!(allowed.status().is_success());
    let received = runtime
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), harness.upstream.recv()).await
        })
        .expect("the live request should reach the upstream")
        .expect("the capture upstream should stay open");
    assert_eq!(received.path_and_query, "/open/a");
    assert_eq!(
        harness.resolver.lookups().len(),
        lookups + 2,
        "the allowed lookup should be recorded"
    );

    // The probed bucket holds one token.
    let first = runtime.block_on(live_get(&harness, "/limited/a"));
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    let second = runtime.block_on(live_get(&harness, "/limited/a"));
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

    // A draft edit changes the drafts table.
    let before = runtime.block_on(snapshot(&harness));
    let patched = runtime.block_on(send(
        &harness,
        admin_request(
            Method::PATCH,
            &format!("{POLICY_DRAFTS_ADMIN_ROUTE}/{}", harness.draft_id),
            Some(json!({ "policy": isolation_policy_document("policy-isolation-edited") })),
            &[("if-match", &harness.draft_etag)],
        ),
    ));
    assert_eq!(patched.status(), StatusCode::OK);
    let after = runtime.block_on(snapshot(&harness));
    assert!(before
        .changed_tables(&after)
        .contains(&"history.policy_drafts".to_owned()));

    // A dismissal changes the suggestion table.
    let before = after;
    let dismissed = runtime.block_on(send(
        &harness,
        admin_request(
            Method::POST,
            &format!("{SUGGESTIONS_ADMIN_ROUTE}/{SUGGESTION_ID}/dismiss"),
            None,
            &[],
        ),
    ));
    assert!(dismissed.status().is_success());
    let after = runtime.block_on(snapshot(&harness));
    assert!(before
        .changed_tables(&after)
        .contains(&format!("discovery.{SUGGESTIONS_TABLE}")));

    // A policy write changes the ETag, the file and the recorded versions.
    let before = after;
    let replaced = runtime.block_on(send(
        &harness,
        admin_request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            Some(isolation_policy_document("policy-isolation-changed")),
            &[("if-match", &before.etag)],
        ),
    ));
    assert_eq!(replaced.status(), StatusCode::OK);
    let after = runtime.block_on(snapshot(&harness));
    assert_ne!(after.etag, before.etag, "the ETag should change");
    assert!(
        after.policy_bytes != before.policy_bytes,
        "the policy file should change"
    );
    assert!(before
        .changed_tables(&after)
        .contains(&"history.policy_versions".to_owned()));
}

/// A simulation with an edited, a draft and a revision candidate, under
/// network deny: no egress lookup, no upstream request, no stored change, no
/// bucket charge and no audit record but each run's own.
#[test]
fn a_simulation_under_network_deny_changes_nothing_but_its_own_audit_record() {
    let runtime = current_thread_runtime();
    let mut harness = runtime.block_on(isolation_harness());
    let cases = simulation_cases(&harness.upstream_origin, harness.upstream_port);
    let window = open_window(&runtime, &harness);
    let etag = window.before.etag.clone();
    let candidates = [
        lockdown_edits(),
        draft_source(&harness.draft_id, &harness.draft_etag),
        revision_source(harness.revision),
    ];
    for candidate in &candidates {
        let response = runtime.block_on(send(
            &harness,
            admin_request(
                Method::POST,
                SIMULATIONS,
                Some(simulation(&etag, candidate.clone(), cases.clone())),
                &[],
            ),
        ));
        assert_eq!(response.status(), StatusCode::OK);
        let report = runtime.block_on(json_body(response));
        let steps = report["cases"]
            .as_array()
            .and_then(|cases| {
                cases
                    .iter()
                    .find(|case| case["id"] == json!("limited-sequence"))
            })
            .map(|case| case["results"][0]["candidate"]["sequence"]["steps"].clone());
        // The synthetic bucket ran out; the live one, probed below, did not.
        assert_eq!(steps, Some(json!(["allowed", "limited", "limited"])));
        // The unresolved upstream destination is reported as missing its
        // resolution evidence in every projection, not looked up.
        let unresolved: Vec<(Value, Value)> = report["cases"]
            .as_array()
            .and_then(|cases| {
                cases
                    .iter()
                    .find(|case| case["id"] == json!("upstream-egress-unresolved"))
            })
            .and_then(|case| case["results"].as_array())
            .map(|results| {
                results
                    .iter()
                    .map(|result| {
                        (
                            result["candidate"]["limitation"].clone(),
                            result["candidate"]["resolution"].clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            unresolved,
            vec![(json!("missing_resolution_evidence"), json!("none")); 2],
            "the unresolved upstream destination should stay undecided"
        );
    }
    close_window(
        &runtime,
        &mut harness,
        window,
        SIMULATIONS,
        audit::event::POLICY_SIMULATION_RUN,
        candidates.len(),
    );
    live_control(&runtime, &mut harness);
}

/// A policy test run of the isolation suite against an inline, a draft and a
/// revision candidate, and of the stored suite against the live policy, under
/// network deny: no egress lookup, no upstream request, no stored change, no
/// bucket charge and no audit record but each run's own.
#[test]
fn a_test_run_under_network_deny_changes_nothing_but_its_own_audit_record() {
    let runtime = current_thread_runtime();
    let mut harness = runtime.block_on(isolation_harness());
    let suite = isolation_suite(&harness.upstream_origin, harness.upstream_port);
    let window = open_window(&runtime, &harness);
    // Each run with the policy source its report names.
    let runs = [
        (
            "inline_candidate",
            json!({
                "suite": suite,
                "policy": isolation_policy_document("policy-isolation-inline")
            }),
        ),
        (
            "draft",
            json!({
                "suite": suite,
                "candidate": draft_source(&harness.draft_id, &harness.draft_etag)
            }),
        ),
        (
            "revision",
            json!({ "suite": suite, "candidate": revision_source(harness.revision) }),
        ),
        ("active", json!({ "suite": { "source": "stored" } })),
    ];
    for (index, (source, run)) in runs.iter().enumerate() {
        let response = runtime.block_on(send(
            &harness,
            admin_request(
                Method::POST,
                POLICY_TEST_RUNS_ADMIN_ROUTE,
                Some(run.clone()),
                &[],
            ),
        ));
        assert_eq!(response.status(), StatusCode::OK, "test run {index}");
        let report = runtime.block_on(json_body(response));
        assert_eq!(
            report["policy"]["source"],
            json!(source),
            "test run {index}"
        );
        // Each decided case's `expect` is the decision the run reports. The
        // one undecided case is the unresolved upstream destination: the run
        // reports the missing resolution evidence rather than looking the name
        // up, so the run as a whole is incomplete.
        assert_eq!(
            report["summary"],
            json!({ "errors": 0, "failed": 0, "incomplete": 1, "passed": 6, "total": 7 }),
            "test run {index}"
        );
        let undecided: Vec<(Value, Value)> = report["cases"]
            .as_array()
            .map(|cases| {
                cases
                    .iter()
                    .filter(|case| case["status"] != json!("passed"))
                    .map(|case| (case["id"].clone(), case["actual"]["limitation"].clone()))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            undecided,
            vec![(
                json!("upstream-egress-unresolved"),
                json!("missing_resolution_evidence")
            )],
            "test run {index}"
        );
        assert_eq!(report["status"], json!("incomplete"), "test run {index}");
    }
    close_window(
        &runtime,
        &mut harness,
        window,
        POLICY_TEST_RUNS_ADMIN_ROUTE,
        audit::event::POLICY_TESTS_RUN,
        runs.len(),
    );
    live_control(&runtime, &mut harness);
}

/// An analysis of an edited, a draft and a revision candidate under network
/// deny: no egress lookup, no upstream request, no stored change, no bucket
/// charge and no audit record but each run's own.
#[test]
fn an_analysis_under_network_deny_changes_nothing_but_its_own_audit_record() {
    let runtime = current_thread_runtime();
    let mut harness = runtime.block_on(isolation_harness());
    let window = open_window(&runtime, &harness);
    let etag = window.before.etag.clone();
    let candidates = [
        lockdown_edits(),
        draft_source(&harness.draft_id, &harness.draft_etag),
        revision_source(harness.revision),
    ];
    let fingerprint = json!(harness.suppressed_fingerprint);
    for (index, candidate) in candidates.iter().enumerate() {
        let response = runtime.block_on(send(
            &harness,
            admin_request(
                Method::POST,
                POLICY_ANALYSES_ADMIN_ROUTE,
                Some(json!({
                    "schema_version": "policy-analysis.v1",
                    "base_etag": etag,
                    "candidate": candidate,
                    "format": "json",
                })),
                &[],
            ),
        ));
        assert_eq!(response.status(), StatusCode::OK, "analysis {index}");
        let report = runtime.block_on(json_body(response));
        // The stored suppression was read: an unreadable store would
        // suppress nothing and still answer 200.
        assert_eq!(
            report["suppressions"],
            json!({ "available": true, "records": 1 }),
            "analysis {index}"
        );
        assert_eq!(report["complete"], json!(true), "analysis {index}");
        if candidate["source"] == json!("revision") {
            // The revision is the policy the suppression binds, so its
            // analysis reports the fixture finding suppressed.
            let state = report["findings"]
                .as_array()
                .and_then(|findings| {
                    findings
                        .iter()
                        .find(|finding| finding["fingerprint"] == fingerprint)
                })
                .map(|finding| finding["suppression"]["state"].clone());
            assert_eq!(state, Some(json!("suppressed")), "analysis {index}");
        }
    }
    close_window(
        &runtime,
        &mut harness,
        window,
        POLICY_ANALYSES_ADMIN_ROUTE,
        audit::event::POLICY_ANALYSIS_RUN,
        candidates.len(),
    );
    live_control(&runtime, &mut harness);
}
