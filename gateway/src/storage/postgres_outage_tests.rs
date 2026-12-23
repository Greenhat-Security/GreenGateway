use super::*;
use deadpool_postgres::{Manager, Runtime};

/// A pool whose database refuses every connection.
fn unreachable_pool() -> Pool {
    let mut config = tokio_postgres::Config::new();
    config.host("127.0.0.1").port(1).dbname("none").user("none");
    Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .runtime(Runtime::Tokio1)
        .build()
        .expect("the test pool should build")
}

fn failed(kind: RepositoryErrorKind) -> Result<(), RepositoryError> {
    Err(RepositoryError::new(kind, "outage_test"))
}

#[tokio::test]
async fn an_outage_is_refused_once_its_window_has_passed_and_at_once_after_that() {
    let window = Duration::from_millis(300);
    let outage = DatabaseOutage::new(unreachable_pool(), window);

    let began = Instant::now();
    assert!(!outage.wait_for_request().await);
    assert!(began.elapsed() >= window, "refused before the window ended");

    // The window belongs to the outage: a later caller does not get its own.
    let later = Instant::now();
    assert!(!outage.wait_for_request().await);
    assert!(later.elapsed() < window, "a second window was waited out");
    assert!(outage.is_out());

    // Only an answer starts a new one.
    outage.answered();
    assert!(!outage.is_out());
    let next = Instant::now();
    assert!(!outage.wait_for_request().await);
    assert!(next.elapsed() >= window, "a new outage had no window");
}

#[tokio::test]
async fn everyone_waiting_is_released_by_one_answer() {
    let outage = DatabaseOutage::new(unreachable_pool(), Duration::from_secs(30));
    let waiters: Vec<_> = (0..50)
        .map(|_| {
            let outage = Arc::clone(&outage);
            tokio::spawn(async move { outage.wait_for_request().await })
        })
        .collect();
    while outage.waiting.load(Ordering::Acquire) < waiters.len() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    outage.answered();

    for waiter in waiters {
        assert!(waiter.await.expect("a waiter should finish"));
    }
    assert_eq!(outage.waiting.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn no_window_never_waits() {
    let outage = DatabaseOutage::new(unreachable_pool(), Duration::ZERO);
    assert!(!outage.wait_for_request().await);
    assert!(
        !outage.is_out(),
        "an outage nobody waits for is not tracked"
    );
}

#[tokio::test]
async fn a_request_past_the_bound_is_refused_and_a_dropped_one_gives_up_its_place() {
    let outage = DatabaseOutage::new(unreachable_pool(), Duration::from_secs(30));
    outage.waiting.store(MAX_WAITING, Ordering::Release);
    assert!(!outage.wait_for_request().await);

    outage.waiting.store(MAX_WAITING - 1, Ordering::Release);
    let hung_up = tokio::time::timeout(Duration::from_millis(50), outage.wait_for_request()).await;
    assert!(hung_up.is_err(), "the last place should have waited");
    assert_eq!(outage.waiting.load(Ordering::Acquire), MAX_WAITING - 1);
}

#[tokio::test]
async fn only_an_unavailable_database_is_waited_for() {
    let outage = DatabaseOutage::new(unreachable_pool(), Duration::from_secs(30));
    let mut retry = OutageRetry::new(Some(&outage));
    for kind in RepositoryErrorKind::KNOWN {
        if kind != RepositoryErrorKind::Unavailable {
            assert!(!retry.again(&failed(kind)).await, "{kind:?} was repeated");
        }
    }
    assert!(!outage.is_out());
    assert!(
        !retry.again(&Ok(())).await,
        "a call that worked was repeated"
    );

    let mut without_outage = OutageRetry::new(None);
    assert!(
        !without_outage
            .again(&failed(RepositoryErrorKind::Unavailable))
            .await
    );
}

#[tokio::test]
async fn a_call_that_keeps_failing_is_not_repeated_for_ever() {
    let outage = DatabaseOutage::new(unreachable_pool(), Duration::from_secs(30));
    let mut retry = OutageRetry::new(Some(&outage));
    let mut repeats = 0;
    loop {
        // The database answers each time, and the call fails all the same.
        let answers = async {
            while !outage.is_out() {
                tokio::task::yield_now().await;
            }
            outage.answered();
        };
        let failure = failed(RepositoryErrorKind::Unavailable);
        if repeats == MAX_WAITS_PER_CALL {
            assert!(!retry.again(&failure).await);
            break;
        }
        let (again, ()) = tokio::join!(retry.again(&failure), answers);
        assert!(again);
        repeats += 1;
    }
}
