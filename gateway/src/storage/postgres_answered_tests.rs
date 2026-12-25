use super::*;
use crate::storage::{
    postgres::test_support::{locator, unconnected_pool},
    postgres_outage::DatabaseOutage,
};

/// A pool these tests use one connection of at a time, or `None` to skip.
fn pool() -> Option<Pool> {
    let Some(dsn) = locator() else {
        eprintln!("skipping: no test database locator; CI runs this test");
        return None;
    };
    Some(unconnected_pool(&dsn).expect("the test pool should build"))
}

/// One autocommit call running `sql`.
async fn call(client: &ClientWrapper, sql: &str) -> Result<(), RepositoryError> {
    autocommit_operation("answered_test", client, async {
        client
            .query_one(sql, &[])
            .await
            .map(drop)
            .map_err(|_| RepositoryError::new(RepositoryErrorKind::Internal, "answered_test"))
    })
    .await
}

#[tokio::test]
async fn only_a_call_that_was_answered_spares_the_next_check_and_only_one() {
    let Some(pool) = pool() else { return };
    let client = pool.get().await.expect("checkout");
    assert!(!take_answer(&client), "a new connection has no note");

    call(&client, "SELECT 1").await.expect("the call answers");
    assert!(take_answer(&client));
    assert!(!take_answer(&client), "a note is used once");

    call(&client, "SELECT 1").await.expect("the call answers");
    assert!(call(&client, "SELECT 1/0").await.is_err());
    assert!(!take_answer(&client), "a failed call leaves none");

    call(&client, "SELECT 1").await.expect("the call answers");
    let dropped = tokio::time::timeout(
        Duration::from_millis(50),
        call(&client, "SELECT pg_sleep(0.3)::text"),
    );
    assert!(dropped.await.is_err());
    assert!(!take_answer(&client), "a dropped call leaves none");

    call(&client, "SELECT 1").await.expect("the call answers");
    connections()
        .get_mut(&key(&client))
        .expect("the connection is known")
        .answered = Instant::now().checked_sub(ANSWER_STAYS_FRESH);
    assert!(!take_answer(&client), "an old answer vouches for nothing");
}

/// The note lets one checkout through unchecked, and that borrower may be one
/// that opens a transaction and is dropped inside it.
#[tokio::test]
async fn a_transaction_abandoned_after_an_unchecked_checkout_is_still_ended() {
    let Some(pool) = pool() else { return };
    let client = pool.get().await.expect("checkout");
    call(&client, "SELECT 1").await.expect("the call answers");
    drop(client);

    let abandoned = pool.get().await.expect("the unchecked checkout");
    abandoned
        .batch_execute("BEGIN; CREATE TEMPORARY TABLE left_open (id int)")
        .await
        .expect("the transaction opens");
    drop(abandoned);

    let next = pool.get().await.expect("the next checkout");
    let row = next
        .query_one("SELECT to_regclass('pg_temp.left_open') IS NULL", &[])
        .await
        .expect("the next borrower's statement runs");
    assert!(row.get::<_, bool>(0), "the abandoned work is gone");
    assert_eq!(pool.status().size, 1, "one connection served all three");
}

#[tokio::test]
async fn a_call_the_server_does_not_answer_ends_as_a_timeout() {
    let Some(pool) = pool() else { return };
    let client = pool.get().await.expect("checkout");
    register(&client, Duration::from_millis(50));

    let error = call(&client, "SELECT pg_sleep(5)::text")
        .await
        .expect_err("the call must not outlast its limit");
    assert_eq!(error.kind(), RepositoryErrorKind::Timeout);
    assert!(!take_answer(&client));
}

/// A restart drops every connection, those that answered a moment ago too. A
/// wait for the database must end with connections that work.
#[tokio::test]
async fn an_outage_leaves_no_dead_connection_that_is_handed_out_unchecked() {
    let Some(pool) = pool() else { return };
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(pool.get().await.expect("checkout"));
    }
    let mut pids = Vec::new();
    for client in &clients {
        let row = client.query_one("SELECT pg_backend_pid()", &[]).await;
        pids.push(row.expect("the backend id").get::<_, i32>(0));
        call(client, "SELECT 1").await.expect("the call answers");
    }
    let admin = pool.get().await.expect("checkout");
    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM unnest($1::int[]) AS pid",
            &[&pids],
        )
        .await
        .expect("the backends end");
    // Back to the pool before this process has noticed, as in a restart.
    drop(clients);

    let outage = DatabaseOutage::new(pool.clone(), Duration::from_secs(10));
    assert!(outage.wait_for_request().await);

    let mut after = Vec::new();
    for _ in 0..3 {
        let client = pool.get().await.expect("checkout after the outage");
        call(&client, "SELECT 1")
            .await
            .expect("a connection handed out after the outage works");
        after.push(client);
    }
}
