use serde_json::json;

use super::*;

fn policy(default_action: &str) -> Policy {
    Policy::validate_json_value(json!({
        "schema_version": "0.1.0",
        "default_action": default_action,
        "roles": {},
    }))
    .expect("the test policy is valid")
}

/// A directory of this test's own, removed when the test ends.
struct TestDir(std::path::PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "greengateway-policy-history-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("a temporary directory");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store(dir: &TestDir) -> PolicyHistoryStore {
    PolicyHistoryStore::open(dir.0.join("history.sqlite")).expect("the store opens")
}

fn last_page(store: &PolicyHistoryStore, include_policy: bool) -> PolicyHistoryPage {
    store
        .list_versions(&PolicyHistoryListFilters {
            limit: 10,
            cursor: None,
            include_policy,
        })
        .expect("the history lists")
}

#[test]
fn a_new_history_keeps_the_starting_policy_once_and_it_is_not_a_version() {
    let dir = TestDir::new("keeps");
    let store = store(&dir);

    assert!(store.record_baseline_if_empty(&policy("deny")).unwrap());
    // A later start, even with another policy, does not replace it.
    assert!(!store.record_baseline_if_empty(&policy("allow")).unwrap());

    let page = last_page(&store, true);
    assert!(page.versions.is_empty());
    let baseline = page.baseline.expect("the last page carries the baseline");
    assert_eq!(baseline.policy, Some(policy("deny")));

    // Without `include_policy` the page says only that one was kept.
    let summary = last_page(&store, false).baseline.expect("the baseline");
    assert_eq!(summary.policy, None);

    // The first change is still version 1.
    let version = store
        .append_version(
            "someone",
            &json!({"action": "policy_replaced"}),
            &policy("allow"),
        )
        .unwrap();
    assert_eq!(version.version, 1);
    assert_eq!(last_page(&store, false).versions.len(), 1);
}

#[test]
fn a_history_that_already_has_versions_gets_no_baseline() {
    let dir = TestDir::new("existing");
    let store = store(&dir);
    store
        .append_version(
            "someone",
            &json!({"action": "policy_replaced"}),
            &policy("allow"),
        )
        .unwrap();

    // What the policy was before that version is no longer known.
    assert!(!store.record_baseline_if_empty(&policy("deny")).unwrap());
    assert_eq!(last_page(&store, true).baseline, None);
}

#[test]
fn only_the_page_that_ends_the_history_carries_the_baseline() {
    let dir = TestDir::new("paging");
    let store = store(&dir);
    store.record_baseline_if_empty(&policy("deny")).unwrap();
    for _ in 0..3 {
        store
            .append_version(
                "someone",
                &json!({"action": "policy_replaced"}),
                &policy("allow"),
            )
            .unwrap();
    }

    let first = store
        .list_versions(&PolicyHistoryListFilters {
            limit: 2,
            cursor: None,
            include_policy: false,
        })
        .unwrap();
    assert!(first.next_cursor.is_some());
    assert_eq!(first.baseline, None);

    let last = store
        .list_versions(&PolicyHistoryListFilters {
            limit: 2,
            cursor: first.next_cursor,
            include_policy: false,
        })
        .unwrap();
    assert!(last.next_cursor.is_none());
    assert!(last.baseline.is_some());
}
