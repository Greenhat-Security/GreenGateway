//! The stored policy evidence runs' repository contract (issue #243, item
//! 20), against the standalone SQLite adapter everywhere and the cluster
//! PostgreSQL adapter when the test harness names a database (CI does; a
//! checkout without one skips those tests).

use std::path::PathBuf;

use super::*;

/// What a contract test needs from an adapter beyond the trait: a way to
/// move time and a way to corrupt a row, each on the adapter's own storage,
/// so expiry and tamper refusal are tested without waiting and without a
/// store method that could do either in production.
#[async_trait::async_trait]
pub(crate) trait PolicyEvidenceRunBackdoor: Sync {
    /// Move the run's expiry (and its creation) into the past on the
    /// adapter's clock.
    async fn expire(&self, run_id: &str);
    /// Replace the stored package so it no longer reproduces its digest.
    async fn tamper(&self, run_id: &str);
}

/// The bounds the contract runs under: small enough to fill.
pub(crate) const CONTRACT_EVIDENCE_RUN_LIMITS: PolicyEvidenceRunLimits = PolicyEvidenceRunLimits {
    ttl_secs: 3_600,
    max_per_owner: 2,
    max_total: 3,
};

const ETAG: &str = "\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"";
const REQUEST: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DRAFT_ID: &str = "pd_cccccccccccccccccccccccccccccccc";
const SCHEMA: &str = "policy-evidence.v1";

fn owner(subject: &str) -> PolicyEvidenceRunOwner {
    PolicyEvidenceRunOwner {
        issuer: "https://issuer.example.test".to_owned(),
        subject: subject.to_owned(),
    }
}

/// One run's owned values. Run ids ascend with `n`, so insertion order and
/// id order agree in both stores.
struct Spec {
    run_id: String,
    report_digest: String,
    package: Vec<u8>,
}

fn spec(n: u128) -> Spec {
    Spec {
        run_id: format!("evr_{n:032x}"),
        report_digest: format!("sha256:{n:064x}"),
        package: format!("{{\"schema_version\":\"{SCHEMA}\",\"run\":{n}}}").into_bytes(),
    }
}

impl Spec {
    fn run<'a>(
        &'a self,
        owner: &'a PolicyEvidenceRunOwner,
        key: Option<&'a str>,
    ) -> NewPolicyEvidenceRun<'a> {
        NewPolicyEvidenceRun {
            run_id: &self.run_id,
            owner,
            idempotency_key: key,
            candidate: EvidenceRunCandidate::Publication { version: 3 },
            policy_etag: ETAG,
            request_digest: REQUEST,
            report_digest: &self.report_digest,
            complete: true,
            sections: EvidenceRunSections::default(),
            package_schema_version: SCHEMA,
            resource_snapshot_digest: None,
            resource_snapshot_complete: None,
            package: &self.package,
        }
    }
}

fn inserted(
    outcome: PolicyEvidenceRunInserted,
) -> (PolicyEvidenceRunSummary, Vec<EvictedEvidenceRun>) {
    match outcome {
        PolicyEvidenceRunInserted::Inserted { summary, evicted } => (summary, evicted),
        other => panic!("expected an insert, got {other:?}"),
    }
}

fn ids(summaries: &[PolicyEvidenceRunSummary]) -> Vec<&str> {
    summaries
        .iter()
        .map(|summary| summary.run_id.as_str())
        .collect()
}

fn counts(owner: u64, deployment: u64) -> PolicyEvidenceRunCounts {
    PolicyEvidenceRunCounts { owner, deployment }
}

/// The resource-snapshot pin round trip: every pair migration 38's check
/// accepts is written by an insert and returned unchanged by the insert's
/// summary, `get` and `list`. Each run is deleted before the next, so the
/// contract stays inside [`CONTRACT_EVIDENCE_RUN_LIMITS`].
pub(crate) async fn policy_evidence_run_snapshot_pin_contract(store: &dyn PolicyEvidenceRunStore) {
    let alice = owner("alice");
    let pairs = [
        (None, None),
        (None, Some(false)),
        (Some(REQUEST), Some(false)),
        (Some(REQUEST), Some(true)),
    ];
    for (n, (digest, complete)) in (1_u128..).zip(pairs) {
        let s = spec(n);
        let run = NewPolicyEvidenceRun {
            resource_snapshot_digest: digest,
            resource_snapshot_complete: complete,
            ..s.run(&alice, None)
        };
        let expected = (digest.map(str::to_owned), complete);
        let pin = |summary: &PolicyEvidenceRunSummary| {
            (
                summary.resource_snapshot_digest.clone(),
                summary.resource_snapshot_complete,
            )
        };
        let (summary, _) = inserted(
            store
                .insert(run, EvidenceRunAtCap::Refuse)
                .await
                .expect("insert a pinned run"),
        );
        assert_eq!(pin(&summary), expected, "insert {n}");
        let record = store
            .get(&alice, &s.run_id)
            .await
            .expect("get a pinned run")
            .expect("the pinned run exists");
        assert_eq!(pin(&record.summary), expected, "get {n}");
        assert_eq!(record.summary, summary, "get {n}");
        let listed = store.list(&alice).await.expect("list pinned runs");
        assert_eq!(ids(&listed), [s.run_id.as_str()], "list {n}");
        assert_eq!(pin(&listed[0]), expected, "list {n}");
        assert!(
            store
                .delete(&alice, &s.run_id)
                .await
                .expect("delete a pinned run"),
            "delete {n}"
        );
    }
}

pub(crate) async fn policy_evidence_run_store_contract(
    store: &dyn PolicyEvidenceRunStore,
    backdoor: &dyn PolicyEvidenceRunBackdoor,
) {
    use EvidenceRunAtCap::{EvictOldest, Refuse};
    assert_eq!(store.limits(), CONTRACT_EVIDENCE_RUN_LIMITS);
    let (alice, bob, carol) = (owner("alice"), owner("bob"), owner("carol"));

    // The round trip keeps the exact bytes, kind, identity, key, flags and
    // digests; the store computes the package digest itself.
    let s1 = spec(1);
    let sections = EvidenceRunSections {
        tests: true,
        simulation: false,
        analysis: true,
        replay: false,
    };
    let first = NewPolicyEvidenceRun {
        candidate: EvidenceRunCandidate::Draft {
            draft_id: DRAFT_ID,
            revision: 2,
        },
        complete: false,
        sections,
        ..s1.run(&alice, Some("retry-1"))
    };
    let (summary1, evicted) = inserted(store.insert(first, Refuse).await.expect("insert 1"));
    assert!(evicted.is_empty());
    assert_eq!(summary1.run_id, s1.run_id);
    assert_eq!(summary1.idempotency_key.as_deref(), Some("retry-1"));
    assert_eq!(summary1.candidate_kind, "draft");
    assert_eq!(summary1.publication_version, None);
    assert_eq!(summary1.draft_id.as_deref(), Some(DRAFT_ID));
    assert_eq!(summary1.draft_revision, Some(2));
    assert_eq!(summary1.policy_etag, ETAG);
    assert_eq!(summary1.request_digest, REQUEST);
    assert_eq!(summary1.report_digest, s1.report_digest);
    assert!(!summary1.complete);
    assert_eq!(summary1.sections, sections);
    assert_eq!(summary1.package_schema_version, SCHEMA);
    assert_eq!(
        summary1.package_digest,
        format!("sha256:{}", hex::encode(Sha256::digest(&s1.package)))
    );
    assert_eq!(summary1.package_bytes, s1.package.len() as i64);
    assert_eq!(
        summary1.expires_at - summary1.created_at,
        CONTRACT_EVIDENCE_RUN_LIMITS.ttl_secs
    );
    assert!(!summary1.expired);
    let record = store
        .get(&alice, &s1.run_id)
        .await
        .expect("get 1")
        .expect("run 1 is stored");
    assert_eq!(record.package, s1.package);
    assert_eq!(record.summary, summary1);

    // Another owner's id and key name nothing.
    assert_eq!(store.get(&bob, &s1.run_id).await.expect("get as bob"), None);
    assert!(!store.delete(&bob, &s1.run_id).await.expect("delete as bob"));
    assert!(store.list(&bob).await.expect("list bob").is_empty());
    assert_eq!(
        store
            .find_by_idempotency_key(&bob, "retry-1")
            .await
            .expect("find as bob"),
        None
    );
    assert_eq!(
        store
            .find_by_idempotency_key(&alice, "retry-1")
            .await
            .expect("find as alice"),
        Some(summary1.clone())
    );
    // The owner is the issuer and the subject together: the same subject
    // from another issuer is another owner.
    let alice_elsewhere = PolicyEvidenceRunOwner {
        issuer: "https://other.example.test".to_owned(),
        subject: "alice".to_owned(),
    };
    assert_eq!(
        store
            .get(&alice_elsewhere, &s1.run_id)
            .await
            .expect("get as alice elsewhere"),
        None
    );
    assert_eq!(
        store
            .find_by_idempotency_key(&alice_elsewhere, "retry-1")
            .await
            .expect("find as alice elsewhere"),
        None
    );
    assert!(store
        .list(&alice_elsewhere)
        .await
        .expect("list alice elsewhere")
        .is_empty());
    assert_eq!(
        store
            .counts(&alice_elsewhere)
            .await
            .expect("counts alice elsewhere"),
        counts(0, 1)
    );
    assert_eq!(
        store
            .oldest(&alice_elsewhere)
            .await
            .expect("oldest alice elsewhere"),
        None
    );
    assert!(!store
        .delete(&alice_elsewhere, &s1.run_id)
        .await
        .expect("delete as alice elsewhere"));
    assert_eq!(
        store.counts(&alice).await.expect("counts alice"),
        counts(1, 1)
    );
    // A malformed id and a missing one are both absent.
    assert_eq!(
        store.get(&alice, "not-a-run").await.expect("malformed"),
        None
    );
    assert_eq!(
        store.get(&alice, &spec(999).run_id).await.expect("missing"),
        None
    );

    // The same owner and key is the first run, and writes nothing; the same
    // key for another owner inserts.
    let s2 = spec(2);
    match store
        .insert(s2.run(&alice, Some("retry-1")), Refuse)
        .await
        .expect("insert 2")
    {
        PolicyEvidenceRunInserted::KeyExists { existing } => assert_eq!(existing, summary1),
        other => panic!("expected the existing run, got {other:?}"),
    }
    assert_eq!(store.get(&alice, &s2.run_id).await.expect("get 2"), None);
    assert_eq!(store.counts(&alice).await.expect("counts"), counts(1, 1));
    let s3 = spec(3);
    inserted(
        store
            .insert(s3.run(&bob, Some("retry-1")), Refuse)
            .await
            .expect("insert 3"),
    );
    assert_eq!(store.counts(&bob).await.expect("counts"), counts(1, 2));

    // Oldest follows insertion order; the list is newest first.
    let s4 = spec(4);
    inserted(
        store
            .insert(s4.run(&alice, Some("retry-4")), Refuse)
            .await
            .expect("insert 4"),
    );
    let oldest = store.oldest(&alice).await.expect("oldest").expect("a run");
    assert_eq!(oldest.run_id, s1.run_id);
    assert_eq!(
        ids(&store.list(&alice).await.expect("list")),
        [s4.run_id.as_str(), s1.run_id.as_str()]
    );

    // Refuse: alice is at the owner cap, carol meets the deployment cap.
    let s5 = spec(5);
    assert_eq!(
        store.insert(s5.run(&alice, None), Refuse).await.expect("5"),
        PolicyEvidenceRunInserted::OwnerCapReached
    );
    let s6 = spec(6);
    assert_eq!(
        store.insert(s6.run(&carol, None), Refuse).await.expect("6"),
        PolicyEvidenceRunInserted::DeploymentCapReached
    );
    assert_eq!(store.get(&alice, &s5.run_id).await.expect("get 5"), None);
    assert_eq!(store.get(&carol, &s6.run_id).await.expect("get 6"), None);
    assert_eq!(store.counts(&alice).await.expect("counts"), counts(2, 3));

    // EvictOldest: the owner's oldest at the owner cap, then the
    // deployment's oldest, whoever owns it, at the deployment cap.
    let s7 = spec(7);
    let (_, evicted) = inserted(
        store
            .insert(s7.run(&alice, None), EvictOldest)
            .await
            .expect("insert 7"),
    );
    assert_eq!(
        evicted,
        [EvictedEvidenceRun {
            run_id: s1.run_id.clone(),
            owner: alice.clone(),
            report_digest: s1.report_digest.clone(),
        }]
    );
    let s8 = spec(8);
    let (_, evicted) = inserted(
        store
            .insert(s8.run(&carol, None), EvictOldest)
            .await
            .expect("insert 8"),
    );
    assert_eq!(
        evicted,
        [EvictedEvidenceRun {
            run_id: s3.run_id.clone(),
            owner: bob.clone(),
            report_digest: s3.report_digest.clone(),
        }]
    );
    assert_eq!(store.get(&alice, &s1.run_id).await.expect("get 1"), None);
    assert_eq!(store.get(&bob, &s3.run_id).await.expect("get 3"), None);
    assert_eq!(store.counts(&bob).await.expect("counts"), counts(0, 3));

    // An expired run reads as expired but is not listed, counted or found
    // by its key, and its key is free again.
    backdoor.expire(&s4.run_id).await;
    let expired = store
        .get(&alice, &s4.run_id)
        .await
        .expect("get expired")
        .expect("an expired run is still readable");
    assert!(expired.summary.expired);
    assert_eq!(expired.package, s4.package);
    assert_eq!(
        ids(&store.list(&alice).await.expect("list")),
        [s7.run_id.as_str()]
    );
    assert_eq!(store.counts(&alice).await.expect("counts"), counts(1, 2));
    assert_eq!(
        store
            .oldest(&alice)
            .await
            .expect("oldest")
            .map(|run| run.run_id),
        Some(s7.run_id.clone())
    );
    assert_eq!(
        store
            .find_by_idempotency_key(&alice, "retry-4")
            .await
            .expect("find expired key"),
        None
    );
    let s9 = spec(9);
    inserted(
        store
            .insert(s9.run(&alice, Some("retry-4")), Refuse)
            .await
            .expect("insert 9"),
    );

    // Delete right after insert leaves the counts as before.
    assert!(store.delete(&alice, &s9.run_id).await.expect("delete 9"));
    let before = store.counts(&alice).await.expect("counts");
    let s10 = spec(10);
    inserted(
        store
            .insert(s10.run(&alice, None), Refuse)
            .await
            .expect("10"),
    );
    assert!(store.delete(&alice, &s10.run_id).await.expect("delete 10"));
    assert!(!store
        .delete(&alice, &s10.run_id)
        .await
        .expect("delete again"));
    assert_eq!(store.counts(&alice).await.expect("counts"), before);

    // An expired run can still be deleted by its owner.
    let s11 = spec(11);
    inserted(
        store
            .insert(s11.run(&alice, None), Refuse)
            .await
            .expect("11"),
    );
    backdoor.expire(&s11.run_id).await;
    assert!(store.delete(&alice, &s11.run_id).await.expect("delete 11"));

    // delete_expired takes at most its limit.
    backdoor.expire(&s7.run_id).await;
    backdoor.expire(&s8.run_id).await;
    assert_eq!(store.delete_expired(1).await.expect("sweep 1"), 1);
    assert_eq!(store.delete_expired(10).await.expect("sweep 2"), 1);
    assert_eq!(store.delete_expired(10).await.expect("sweep 3"), 0);
    assert_eq!(store.counts(&carol).await.expect("counts"), counts(0, 0));

    // A duplicate id is a conflict and changes nothing, whoever sends it.
    let s12 = spec(12);
    let (summary12, _) = inserted(
        store
            .insert(s12.run(&alice, None), Refuse)
            .await
            .expect("12"),
    );
    for sender in [&alice, &bob] {
        let error = store
            .insert(s12.run(sender, None), Refuse)
            .await
            .expect_err("a duplicate id must not insert");
        assert_eq!(error.kind(), RepositoryErrorKind::Conflict);
    }
    assert_eq!(
        store
            .get(&alice, &s12.run_id)
            .await
            .expect("get 12")
            .map(|record| record.summary),
        Some(summary12)
    );
    assert_eq!(store.counts(&bob).await.expect("counts"), counts(0, 1));

    // A tampered package is never served.
    backdoor.tamper(&s12.run_id).await;
    let error = store
        .get(&alice, &s12.run_id)
        .await
        .expect_err("a tampered package must not be served");
    assert_eq!(error.kind(), RepositoryErrorKind::InvalidData);
    assert_eq!(error.invalid_parameter_name(), None);

    // Malformed runs are refused before any write.
    let s13 = spec(13);
    let oversized = vec![b'x'; MAX_POLICY_EVIDENCE_RUN_PACKAGE_BYTES + 1];
    let long_key = "k".repeat(MAX_POLICY_EVIDENCE_RUN_KEY_BYTES + 1);
    // NUL is refused in every text value so both stores refuse the same
    // input: SQLite would store it, PostgreSQL would fail on encoding.
    let nul_issuer = PolicyEvidenceRunOwner {
        issuer: "https://issuer.example.test\0".to_owned(),
        subject: "alice".to_owned(),
    };
    let nul_subject = owner("ali\0ce");
    let empty_subject = owner("");
    let long_subject = owner(&"s".repeat(MAX_OWNER_BYTES + 1));
    let base = s13.run(&alice, None);
    let refused = [
        (
            "package",
            NewPolicyEvidenceRun {
                package: &oversized,
                ..base
            },
        ),
        (
            "package",
            NewPolicyEvidenceRun {
                package: b"",
                ..base
            },
        ),
        (
            "draft_revision",
            NewPolicyEvidenceRun {
                candidate: EvidenceRunCandidate::Draft {
                    draft_id: DRAFT_ID,
                    revision: 0,
                },
                ..base
            },
        ),
        (
            "draft_id",
            NewPolicyEvidenceRun {
                candidate: EvidenceRunCandidate::Draft {
                    draft_id: "pd_NOT-HEX",
                    revision: 1,
                },
                ..base
            },
        ),
        (
            "publication_version",
            NewPolicyEvidenceRun {
                candidate: EvidenceRunCandidate::Publication { version: 0 },
                ..base
            },
        ),
        (
            "idempotency_key",
            NewPolicyEvidenceRun {
                idempotency_key: Some(&long_key),
                ..base
            },
        ),
        (
            "report_digest",
            NewPolicyEvidenceRun {
                report_digest: "sha256:not-a-digest",
                ..base
            },
        ),
        (
            "run_id",
            NewPolicyEvidenceRun {
                run_id: "evr_short",
                ..base
            },
        ),
        (
            "owner",
            NewPolicyEvidenceRun {
                owner: &nul_issuer,
                ..base
            },
        ),
        (
            "owner",
            NewPolicyEvidenceRun {
                owner: &nul_subject,
                ..base
            },
        ),
        (
            "owner",
            NewPolicyEvidenceRun {
                owner: &empty_subject,
                ..base
            },
        ),
        (
            "owner",
            NewPolicyEvidenceRun {
                owner: &long_subject,
                ..base
            },
        ),
        (
            "idempotency_key",
            NewPolicyEvidenceRun {
                idempotency_key: Some("retry\0"),
                ..base
            },
        ),
        (
            "idempotency_key",
            NewPolicyEvidenceRun {
                idempotency_key: Some(""),
                ..base
            },
        ),
        (
            "package_schema_version",
            NewPolicyEvidenceRun {
                package_schema_version: "policy-evidence.v1\0",
                ..base
            },
        ),
        (
            "package_schema_version",
            NewPolicyEvidenceRun {
                package_schema_version: "",
                ..base
            },
        ),
        (
            "policy_etag",
            NewPolicyEvidenceRun {
                policy_etag: REQUEST,
                ..base
            },
        ),
        (
            "request_digest",
            NewPolicyEvidenceRun {
                request_digest: ETAG,
                ..base
            },
        ),
        (
            "resource_snapshot_digest",
            NewPolicyEvidenceRun {
                resource_snapshot_digest: Some(ETAG),
                resource_snapshot_complete: Some(false),
                ..base
            },
        ),
        (
            "resource_snapshot_complete",
            NewPolicyEvidenceRun {
                resource_snapshot_digest: None,
                resource_snapshot_complete: Some(true),
                ..base
            },
        ),
        (
            "resource_snapshot_complete",
            NewPolicyEvidenceRun {
                resource_snapshot_digest: Some(REQUEST),
                resource_snapshot_complete: None,
                ..base
            },
        ),
    ];
    for (parameter, run) in refused {
        let error = store
            .insert(run, EvictOldest)
            .await
            .expect_err("a malformed run must be refused");
        assert_eq!(
            error.kind(),
            RepositoryErrorKind::InvalidData,
            "{parameter}"
        );
        assert_eq!(error.invalid_parameter_name(), Some(parameter));
    }
    assert_eq!(store.get(&alice, &s13.run_id).await.expect("get 13"), None);
    assert_eq!(store.counts(&alice).await.expect("counts"), counts(1, 1));
    // Reads and deletes treat a malformed key or id as naming nothing.
    for key in ["", long_key.as_str(), "retry\0"] {
        assert_eq!(
            store
                .find_by_idempotency_key(&alice, key)
                .await
                .expect("find a malformed key"),
            None,
            "{key:?}"
        );
    }
    assert!(!store
        .delete(&alice, "not-a-run")
        .await
        .expect("delete a malformed id"));
    assert_eq!(store.counts(&alice).await.expect("counts"), counts(1, 1));
}

/// A database file under the temp directory, removed when dropped.
struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(name: &str) -> Self {
        Self {
            path: std::env::temp_dir().join(format!(
                "greengateway-evidence-runs-{name}-{}.sqlite",
                uuid::Uuid::new_v4()
            )),
        }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SqliteBackdoor {
    path: PathBuf,
}

impl SqliteBackdoor {
    fn connection(&self) -> Connection {
        Connection::open(&self.path).expect("backdoor connection")
    }
}

#[async_trait::async_trait]
impl PolicyEvidenceRunBackdoor for SqliteBackdoor {
    async fn expire(&self, run_id: &str) {
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_evidence_runs
                 SET created_at = ?1 - 7200, expires_at = ?1 - 1
                 WHERE run_id = ?2",
                params![now_unix(), run_id],
            )
            .expect("expire run");
        assert_eq!(changed, 1);
    }

    async fn tamper(&self, run_id: &str) {
        let changed = self
            .connection()
            .execute(
                "UPDATE policy_evidence_runs SET package = x'7b7d' WHERE run_id = ?1",
                params![run_id],
            )
            .expect("tamper run");
        assert_eq!(changed, 1);
    }
}

#[tokio::test]
async fn sqlite_policy_evidence_run_store_satisfies_the_contract() {
    let db = TempPath::new("contract");
    let store = SqlitePolicyEvidenceRunStore::open(&db.path)
        .expect("evidence run store should open")
        .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS);
    policy_evidence_run_store_contract(
        &store,
        &SqliteBackdoor {
            path: db.path.clone(),
        },
    )
    .await;
}

#[tokio::test]
async fn sqlite_policy_evidence_runs_record_the_resource_snapshot_pin() {
    let db = TempPath::new("snapshot-pin");
    let store = SqlitePolicyEvidenceRunStore::open(&db.path)
        .expect("evidence run store should open")
        .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS);
    policy_evidence_run_snapshot_pin_contract(&store).await;
}

#[tokio::test]
async fn sqlite_policy_evidence_runs_share_the_history_database_and_reopen() {
    let db = TempPath::new("history");
    // The draft store creates its table in the history file first, with a
    // row the evidence store must leave alone.
    drop(super::super::SqlitePolicyDraftStore::open(&db.path).expect("draft store opens"));
    let draft_row = "SELECT draft_id, candidate_json, expires_at FROM policy_drafts";
    {
        let connection = Connection::open(&db.path).expect("open");
        connection
            .execute(
                "INSERT INTO policy_drafts (
                     draft_id, owner_issuer, owner_subject, revision, base_etag,
                     candidate_json, candidate_etag, published_etag,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, '', 'operator', 1, ?2, '{}', ?2, NULL, 10, 10, 20)",
                params![DRAFT_ID, ETAG],
            )
            .expect("seed draft");
    }
    let read_draft = || -> (String, String, i64) {
        Connection::open(&db.path)
            .expect("open")
            .query_row(draft_row, [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .expect("the draft row is still there")
    };
    let seeded = read_draft();

    let alice = owner("alice");
    let s1 = spec(1);
    {
        let first = SqlitePolicyEvidenceRunStore::open(&db.path).expect("first open");
        // Opening again over an existing table is idempotent.
        let second = SqlitePolicyEvidenceRunStore::open(&db.path).expect("second open");
        inserted(
            first
                .insert(s1.run(&alice, None), EvidenceRunAtCap::Refuse)
                .await
                .expect("insert"),
        );
        assert_eq!(second.counts(&alice).await.expect("counts"), counts(1, 1));
    }
    let reopened = SqlitePolicyEvidenceRunStore::open(&db.path).expect("reopen");
    let record = reopened
        .get(&alice, &s1.run_id)
        .await
        .expect("get")
        .expect("the run survives a reopen");
    assert_eq!(record.package, s1.package);
    assert_eq!(read_draft(), seeded);
}

/// Literal column values for a direct-SQL insert, so each dialect's checks
/// are probed with the same rows.
struct Dialect {
    table: &'static str,
    yes: &'static str,
    no: &'static str,
    small_package: &'static str,
    empty_package: &'static str,
    oversized_package: &'static str,
    created_at: &'static str,
    expires_at: &'static str,
}

const SQLITE_DIALECT: Dialect = Dialect {
    table: "policy_evidence_runs",
    yes: "1",
    no: "0",
    small_package: "x'7b7d'",
    empty_package: "x''",
    oversized_package: "zeroblob(4194305)",
    created_at: "1000",
    expires_at: "4600",
};

/// A row the checks accept, with `overrides` replacing named columns.
fn direct_insert(dialect: &Dialect, run: u32, overrides: &[(&str, &str)]) -> String {
    let run_id = format!("'evr_{run:032x}'");
    let etag = format!("'{ETAG}'");
    let digest = format!("'{REQUEST}'");
    let schema = format!("'{SCHEMA}'");
    let mut columns: Vec<(&str, &str)> = vec![
        ("run_id", run_id.as_str()),
        ("owner_issuer", "''"),
        ("owner_subject", "'operator'"),
        ("idempotency_key", "NULL"),
        ("candidate_kind", "'publication'"),
        ("publication_version", "1"),
        ("draft_id", "NULL"),
        ("draft_revision", "NULL"),
        ("policy_etag", etag.as_str()),
        ("request_digest", digest.as_str()),
        ("report_digest", digest.as_str()),
        ("complete", dialect.yes),
        ("tests_included", dialect.no),
        ("simulation_included", dialect.no),
        ("analysis_included", dialect.no),
        ("replay_included", dialect.no),
        ("package_schema_version", schema.as_str()),
        ("package_digest", digest.as_str()),
        ("resource_snapshot_digest", "NULL"),
        ("resource_snapshot_complete", "NULL"),
        ("created_at", dialect.created_at),
        ("expires_at", dialect.expires_at),
        ("package", dialect.small_package),
    ];
    for &(name, value) in overrides {
        let column = columns
            .iter_mut()
            .find(|column| column.0 == name)
            .unwrap_or_else(|| panic!("unknown column {name}"));
        column.1 = value;
    }
    let names: Vec<&str> = columns.iter().map(|(name, _)| *name).collect();
    let values: Vec<&str> = columns.iter().map(|(_, value)| *value).collect();
    format!(
        "INSERT INTO {} ({}) VALUES ({})",
        dialect.table,
        names.join(", "),
        values.join(", ")
    )
}

/// The rows the checks must refuse, each with its own run id so none fails
/// on the primary key instead.
fn forbidden_rows(dialect: &Dialect) -> Vec<(&'static str, String)> {
    let digest = format!("'{REQUEST}'");
    vec![
        (
            "an inline candidate",
            direct_insert(
                dialect,
                2,
                &[
                    ("candidate_kind", "'inline'"),
                    ("publication_version", "NULL"),
                ],
            ),
        ),
        (
            "a draft kind with a publication identity",
            direct_insert(dialect, 3, &[("candidate_kind", "'draft'")]),
        ),
        (
            "a draft id without a revision",
            direct_insert(
                dialect,
                4,
                &[
                    ("candidate_kind", "'draft'"),
                    ("publication_version", "NULL"),
                    ("draft_id", "'pd_cccccccccccccccccccccccccccccccc'"),
                ],
            ),
        ),
        (
            "a flag of 2",
            direct_insert(dialect, 5, &[("tests_included", "2")]),
        ),
        (
            "an empty package",
            direct_insert(dialect, 6, &[("package", dialect.empty_package)]),
        ),
        (
            "an oversized package",
            direct_insert(dialect, 7, &[("package", dialect.oversized_package)]),
        ),
        (
            "an expiry at creation",
            direct_insert(dialect, 8, &[("expires_at", dialect.created_at)]),
        ),
        (
            "a short snapshot digest",
            direct_insert(
                dialect,
                9,
                &[
                    ("resource_snapshot_digest", "'sha256:abc'"),
                    ("resource_snapshot_complete", dialect.no),
                ],
            ),
        ),
        (
            "an uppercase snapshot digest",
            direct_insert(
                dialect,
                10,
                &[
                    (
                        "resource_snapshot_digest",
                        "'sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
                    ),
                    ("resource_snapshot_complete", dialect.no),
                ],
            ),
        ),
        (
            "a complete snapshot without a digest",
            direct_insert(dialect, 12, &[("resource_snapshot_complete", dialect.yes)]),
        ),
        (
            "a snapshot digest without completeness",
            direct_insert(
                dialect,
                13,
                &[("resource_snapshot_digest", digest.as_str())],
            ),
        ),
    ]
}

/// The snapshot states the checks accept besides the base row's (NULL,
/// NULL), which the store now writes from the package's
/// `validation.resource_snapshot`: no digest and incomplete, a well-formed
/// digest and incomplete, and a well-formed digest and complete.
fn snapshot_pinned_rows(dialect: &Dialect) -> Vec<(&'static str, String)> {
    let digest = format!("'{REQUEST}'");
    vec![
        (
            "an incomplete snapshot without a digest",
            direct_insert(dialect, 14, &[("resource_snapshot_complete", dialect.no)]),
        ),
        (
            "an incomplete snapshot with a digest",
            direct_insert(
                dialect,
                15,
                &[
                    ("resource_snapshot_digest", digest.as_str()),
                    ("resource_snapshot_complete", dialect.no),
                ],
            ),
        ),
        (
            "a complete snapshot with a digest",
            direct_insert(
                dialect,
                11,
                &[
                    ("resource_snapshot_digest", digest.as_str()),
                    ("resource_snapshot_complete", dialect.yes),
                ],
            ),
        ),
    ]
}

#[test]
fn sqlite_insert_reads_its_clock_once_it_holds_the_write_lock() {
    let db = TempPath::new("clock");
    let store = SqlitePolicyEvidenceRunStore::open(&db.path).expect("open");
    // Another connection to the file holds the write lock across a second
    // boundary; the insert waits for it (within the busy timeout).
    let holder = Connection::open(&db.path).expect("holder");
    holder
        .execute_batch("BEGIN IMMEDIATE")
        .expect("hold the lock");
    let started = now_unix();
    let waiting = std::thread::spawn(move || {
        let run = spec(1);
        let alice = owner("alice");
        store.insert_blocking(&run.run(&alice, None), EvidenceRunAtCap::Refuse)
    });
    while now_unix() < started + 2 {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !waiting.is_finished(),
        "the insert must wait for the write lock"
    );
    let released = now_unix();
    holder.execute_batch("COMMIT").expect("release");
    let (summary, _) = inserted(waiting.join().expect("join").expect("insert after release"));
    assert!(
        summary.created_at >= released,
        "created_at {} was read before the lock was granted at {released}",
        summary.created_at
    );
    assert_eq!(
        summary.expires_at - summary.created_at,
        PolicyEvidenceRunLimits::default().ttl_secs
    );
}

#[test]
fn sqlite_rejects_rows_the_checks_forbid() {
    let db = TempPath::new("checks");
    drop(SqlitePolicyEvidenceRunStore::open(&db.path).expect("open"));
    let connection = Connection::open(&db.path).expect("open");
    connection
        .execute(&direct_insert(&SQLITE_DIALECT, 1, &[]), [])
        .expect("the base row is valid");
    for (case, sql) in forbidden_rows(&SQLITE_DIALECT) {
        // A CHECK refuses each row, not a type or syntax error.
        match connection.execute(&sql, []) {
            Err(rusqlite::Error::SqliteFailure(error, _)) => assert_eq!(
                error.extended_code.get(),
                rusqlite::ffi::SQLITE_CONSTRAINT_CHECK,
                "{case} must be refused by a CHECK: {error}"
            ),
            other => panic!("{case} must be refused by a CHECK, got {other:?}"),
        }
    }
    for (case, sql) in snapshot_pinned_rows(&SQLITE_DIALECT) {
        connection
            .execute(&sql, [])
            .unwrap_or_else(|error| panic!("{case} must be accepted: {error}"));
    }
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM policy_evidence_runs", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(rows, 4);
}

/// The selected columns of a summary constant, split on top-level commas.
fn selected_columns(constant: &str) -> Vec<String> {
    let mut columns = Vec::new();
    let (mut depth, mut current) = (0_i32, String::new());
    for character in constant.chars() {
        match character {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                columns.push(current.trim().to_owned());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    columns.push(current.trim().to_owned());
    columns
}

#[test]
fn evidence_run_summary_columns_never_read_the_package() {
    // A summary may read the package's stored size, never its bytes.
    #[cfg(feature = "postgres")]
    let constants = [
        SELECT_SUMMARY_COLUMNS,
        super::super::postgres_policy_evidence_runs::SUMMARY_COLUMNS,
    ];
    #[cfg(not(feature = "postgres"))]
    let constants = [SELECT_SUMMARY_COLUMNS];
    for constant in constants {
        let columns = selected_columns(constant);
        assert!(
            columns
                .iter()
                .all(|column| column != "package" && column != "r.package"),
            "{columns:?}"
        );
        let bare = constant
            .replace("length(package)", "")
            .replace("octet_length(r.package)", "");
        assert!(
            !bare
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|word| word == "package"),
            "{constant}"
        );
    }
}

#[test]
fn the_evidence_run_package_bound_is_the_package_bound() {
    assert_eq!(
        MAX_POLICY_EVIDENCE_RUN_PACKAGE_BYTES,
        crate::policy_evidence::MAX_PACKAGE_BYTES
    );
    assert_eq!(MAX_POLICY_EVIDENCE_RUN_PACKAGE_BYTES, 4_194_304);
}

#[test]
fn new_run_ids_have_the_checked_shape() {
    let id = new_policy_evidence_run_id().expect("the OS supplies randomness");
    assert!(is_policy_evidence_run_id(&id), "{id}");
    assert_ne!(Some(id), new_policy_evidence_run_id());
    assert!(!is_policy_evidence_run_id(
        "evr_ABCDEFABCDEFABCDEFABCDEFABCDEFAB"
    ));
    assert!(!is_policy_evidence_run_id(
        "pd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ));
}

// ---- PostgreSQL -------------------------------------------------------------------

#[cfg(feature = "postgres")]
mod postgres {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::storage::contract_tests::postgres_audit_tests::{
        create_test_database, locator, write_dsn_file, TestDatabase, DATABASE,
    };
    use crate::storage::{
        migrations,
        postgres::PostgresFoundation,
        postgres_policy_evidence_runs::{
            PostgresPolicyEvidenceRunStore, POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY,
        },
        PostgresPolicyStore,
    };

    const POSTGRES_DIALECT: Dialect = Dialect {
        table: "greengateway.policy_evidence_runs",
        yes: "true",
        no: "false",
        small_package: "decode('7b7d', 'hex')",
        empty_package: "''::bytea",
        oversized_package: "convert_to(repeat('x', 4194305), 'UTF8')",
        created_at: "'2026-01-01 00:00:00+00'",
        expires_at: "'2026-01-01 01:00:00+00'",
    };

    /// Rows that are unexpired when they are written.
    const LIVE_POSTGRES_DIALECT: Dialect = Dialect {
        created_at: "clock_timestamp()",
        expires_at: "clock_timestamp() + interval '1 hour'",
        ..POSTGRES_DIALECT
    };

    async fn migrated_pool(
        database: &TestDatabase,
        lock_timeout_ms: Option<u64>,
    ) -> deadpool_postgres::Pool {
        let dsn_file = write_dsn_file(&database.dsn);
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-evidence-runs".to_owned());
        config.database.url_file = Some(dsn_file.path.clone());
        config.database.tls_mode = crate::config::DatabaseTlsMode::LoopbackDev;
        if let Some(lock_timeout_ms) = lock_timeout_ms {
            config.database.lock_timeout_ms = lock_timeout_ms;
        }
        let foundation = PostgresFoundation::establish(&config)
            .await
            .expect("the test database should establish");
        migrations::apply_missing_for_startup(foundation.pool(), &config.database)
            .await
            .expect("the schema should migrate");
        foundation.pool().clone()
    }

    async fn count(pool: &deadpool_postgres::Pool, sql: &str) -> i64 {
        pool.get()
            .await
            .expect("checkout")
            .query_one(sql, &[])
            .await
            .expect("count")
            .get(0)
    }

    struct PostgresBackdoor {
        pool: deadpool_postgres::Pool,
    }

    #[async_trait::async_trait]
    impl PolicyEvidenceRunBackdoor for PostgresBackdoor {
        async fn expire(&self, run_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_evidence_runs
                     SET created_at = c.now - interval '2 hours',
                         expires_at = c.now - interval '1 second'
                     FROM (SELECT clock_timestamp() AS now) c
                     WHERE run_id = $1",
                    &[&run_id],
                )
                .await
                .expect("expire run");
            assert_eq!(changed, 1);
        }

        async fn tamper(&self, run_id: &str) {
            let changed = self
                .pool
                .get()
                .await
                .expect("backdoor checkout")
                .execute(
                    "UPDATE greengateway.policy_evidence_runs
                     SET package = decode('7b7d', 'hex')
                     WHERE run_id = $1",
                    &[&run_id],
                )
                .await
                .expect("tamper run");
            assert_eq!(changed, 1);
        }
    }

    #[tokio::test]
    async fn postgres_policy_evidence_run_store_satisfies_the_contract() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_pool(&database, None).await;
        let policy = PostgresPolicyStore::new(pool.clone());
        let runs = policy
            .evidence_run_store()
            .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS);

        policy_evidence_run_store_contract(&runs, &PostgresBackdoor { pool: pool.clone() }).await;

        // Evidence runs are not authority: nothing above advanced the
        // security revision or wrote the outbox.
        assert_eq!(
            policy
                .revision_source()
                .current()
                .await
                .expect("revision read"),
            0
        );
        assert_eq!(
            count(&pool, "SELECT count(*) FROM greengateway.security_outbox").await,
            0
        );
    }

    #[tokio::test]
    async fn postgres_policy_evidence_runs_record_the_resource_snapshot_pin() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_pool(&database, None).await;
        let runs = PostgresPolicyStore::new(pool)
            .evidence_run_store()
            .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS);
        policy_evidence_run_snapshot_pin_contract(&runs).await;
    }

    #[tokio::test]
    async fn postgres_rejects_rows_the_checks_forbid() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_pool(&database, None).await;
        let dialect = POSTGRES_DIALECT;
        let client = pool.get().await.expect("checkout");
        client
            .batch_execute(&direct_insert(&dialect, 1, &[]))
            .await
            .expect("the base row is valid");
        for (case, sql) in forbidden_rows(&dialect) {
            let error = client
                .batch_execute(&sql)
                .await
                .expect_err("a forbidden row must be refused");
            // A boolean column cannot hold 2, so the type refuses that row
            // before any CHECK; every other row is a CHECK violation.
            let expected = if case == "a flag of 2" {
                &tokio_postgres::error::SqlState::DATATYPE_MISMATCH
            } else {
                &tokio_postgres::error::SqlState::CHECK_VIOLATION
            };
            assert_eq!(error.code(), Some(expected), "{case}: {error}");
        }
        for (case, sql) in snapshot_pinned_rows(&dialect) {
            client
                .batch_execute(&sql)
                .await
                .unwrap_or_else(|error| panic!("{case} must be accepted: {error}"));
        }
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM greengateway.policy_evidence_runs"
            )
            .await,
            4
        );
    }

    /// An owned run for a spawned insert.
    async fn insert_owned(
        store: Arc<PostgresPolicyEvidenceRunStore>,
        n: u128,
        subject: String,
    ) -> Result<PolicyEvidenceRunInserted, RepositoryError> {
        let run = spec(n);
        let owner = owner(&subject);
        store
            .insert(run.run(&owner, None), EvidenceRunAtCap::Refuse)
            .await
    }

    #[tokio::test]
    async fn postgres_an_evidence_run_insert_waits_for_the_lock() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let pool = migrated_pool(&database, None).await;
        let store = Arc::new(
            PostgresPolicyEvidenceRunStore::new(pool.clone())
                .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS),
        );

        // Another session holds the insert lock: the insert waits for it,
        // and reads the counts only once it has the lock. While it waits,
        // the holder fills the deployment and commits; an insert that had
        // counted before the lock would still see room.
        let holder = pool.get().await.expect("holder checkout");
        holder.batch_execute("BEGIN").await.expect("begin");
        holder
            .execute(
                "SELECT pg_advisory_xact_lock($1)",
                &[&*POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY],
            )
            .await
            .expect("hold the lock");
        let waiting = tokio::spawn(insert_owned(store.clone(), 1, "alice".to_owned()));
        tokio::time::sleep(Duration::from_millis(750)).await;
        assert!(
            !waiting.is_finished(),
            "an insert must wait while another session holds the lock"
        );
        for run in 101..=103 {
            holder
                .batch_execute(&direct_insert(&LIVE_POSTGRES_DIALECT, run, &[]))
                .await
                .expect("fill the deployment while holding the lock");
        }
        holder.batch_execute("COMMIT").await.expect("release");
        let outcome = waiting.await.expect("join").expect("insert after release");
        assert!(
            matches!(outcome, PolicyEvidenceRunInserted::DeploymentCapReached),
            "the insert must count the rows committed before it got the lock, got {outcome:?}"
        );

        // The key check also waits for the lock: a run stored under the
        // same owner and key while the insert waits is the one it finds.
        holder.batch_execute("BEGIN").await.expect("begin");
        holder
            .execute(
                "SELECT pg_advisory_xact_lock($1)",
                &[&*POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY],
            )
            .await
            .expect("hold the lock for the key check");
        let keyed_store = store.clone();
        let keyed = tokio::spawn(async move {
            let run = spec(4);
            let operator = PolicyEvidenceRunOwner {
                issuer: String::new(),
                subject: "operator".to_owned(),
            };
            keyed_store
                .insert(
                    run.run(&operator, Some("retry-k")),
                    EvidenceRunAtCap::Refuse,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(750)).await;
        assert!(
            !keyed.is_finished(),
            "a keyed insert must wait while another session holds the lock"
        );
        holder
            .batch_execute(&direct_insert(
                &LIVE_POSTGRES_DIALECT,
                104,
                &[("idempotency_key", "'retry-k'")],
            ))
            .await
            .expect("store a keyed run while holding the lock");
        holder.batch_execute("COMMIT").await.expect("release");
        match keyed
            .await
            .expect("join")
            .expect("keyed insert after release")
        {
            PolicyEvidenceRunInserted::KeyExists { existing } => {
                assert_eq!(existing.run_id, format!("evr_{:032x}", 104));
            }
            other => panic!("expected the key to exist, got {other:?}"),
        }

        // Under a short lock timeout the wait fails closed as a timeout.
        let short_pool = migrated_pool(&database, Some(200)).await;
        let short = PostgresPolicyEvidenceRunStore::new(short_pool)
            .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS);
        holder.batch_execute("BEGIN").await.expect("begin");
        holder
            .execute(
                "SELECT pg_advisory_xact_lock($1)",
                &[&*POLICY_EVIDENCE_RUN_INSERT_LOCK_KEY],
            )
            .await
            .expect("hold the lock again");
        let run = spec(2);
        let bob = owner("bob");
        let error = short
            .insert(run.run(&bob, None), EvidenceRunAtCap::Refuse)
            .await
            .expect_err("an insert that cannot take the lock must fail");
        assert_eq!(error.kind(), RepositoryErrorKind::Timeout);
        holder.batch_execute("COMMIT").await.expect("release");
        // Only the four rows the holder wrote are stored.
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM greengateway.policy_evidence_runs"
            )
            .await,
            4
        );
    }

    #[tokio::test]
    async fn postgres_racing_inserts_never_exceed_the_caps() {
        let Some(admin_dsn) = locator() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = DATABASE.lock().await;
        let database = create_test_database(&admin_dsn).await;
        let left = Arc::new(
            PostgresPolicyEvidenceRunStore::new(migrated_pool(&database, None).await)
                .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS),
        );
        let right_pool = migrated_pool(&database, None).await;
        let right = Arc::new(
            PostgresPolicyEvidenceRunStore::new(right_pool.clone())
                .with_limits(CONTRACT_EVIDENCE_RUN_LIMITS),
        );
        let mut racers = tokio::task::JoinSet::new();
        for n in 1..=8_u128 {
            let store = if n % 2 == 0 {
                left.clone()
            } else {
                right.clone()
            };
            racers.spawn(insert_owned(store, n, format!("owner-{n}")));
        }
        let (mut stored, mut refused) = (0, 0);
        while let Some(outcome) = racers.join_next().await {
            match outcome.expect("join").expect("insert") {
                PolicyEvidenceRunInserted::Inserted { .. } => stored += 1,
                PolicyEvidenceRunInserted::DeploymentCapReached => refused += 1,
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        assert_eq!((stored, refused), (3, 5));
        assert_eq!(
            count(
                &right_pool,
                "SELECT count(*) FROM greengateway.policy_evidence_runs"
            )
            .await,
            3
        );
    }
}
