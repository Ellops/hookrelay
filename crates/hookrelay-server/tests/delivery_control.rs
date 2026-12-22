//! Delivery behaviour under rate limits and endpoint changes.
//!
//! Each test runs its server in its own runtime on a separate thread and waits with a
//! deadline, so a server that hangs fails the test instead of blocking `cargo test`.

use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use hookrelay_core::backoff::BackoffPolicy;
use hookrelay_server::db::Store;
use hookrelay_server::dispatcher::{Dispatcher, DispatcherConfig};
use hookrelay_server::metrics::Metrics;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Runs `body` on a fresh two-thread runtime and fails if it has not finished within `secs`.
fn run_with_deadline<F, Fut>(secs: u64, body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(body());
        let _ = done_tx.send(());
    });
    match done_rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(()) => {}
        Err(RecvTimeoutError::Timeout) => panic!("no result within {secs} s: the server hung"),
        Err(RecvTimeoutError::Disconnected) => panic!("test body panicked (see above)"),
    }
}

/// A local receiver that counts POSTs and answers with `status`.
async fn receiver(status: StatusCode) -> (String, Arc<AtomicU32>) {
    let hits = Arc::new(AtomicU32::new(0));
    let app = Router::new()
        .route(
            "/hook",
            post(move |State(hits): State<Arc<AtomicU32>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                status
            }),
        )
        .with_state(hits.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, hits)
}

fn start(store: &Store, allow_private_targets: bool) -> watch::Sender<bool> {
    let dispatcher = Dispatcher::new(
        store.clone(),
        Arc::new(Metrics::new()),
        DispatcherConfig {
            concurrency: 8,
            poll_interval: Duration::from_millis(10),
            backoff: BackoffPolicy {
                base_delay_secs: 1,
                max_delay_secs: 2,
                max_attempts: 50,
            },
            allow_private_targets,
            ..DispatcherConfig::default()
        },
    )
    .unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { dispatcher.run(rx).await });
    tx
}

async fn wait_for(hits: &AtomicU32, want: u32, within: Duration) -> u32 {
    let deadline = Instant::now() + within;
    while hits.load(Ordering::SeqCst) < want && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    hits.load(Ordering::SeqCst)
}

#[test]
fn a_burst_above_the_rate_limit_is_delivered_without_hanging() {
    run_with_deadline(30, || async {
        let tmp = tempfile::tempdir().unwrap();
        let db = format!("sqlite://{}", tmp.path().join("burst.sqlite").display());
        let store = Store::connect(&db, 4).await.unwrap();
        let (url, hits) = receiver(StatusCode::OK).await;
        store
            .create_endpoint(&url, None, &["t".to_string()], "whsec_test", 20.0)
            .await
            .unwrap();
        let _stop = start(&store, true);

        // 60 events at 20 per second: 20 go at once, the rest are deferred and retried.
        for i in 0..60 {
            store
                .ingest_event("t", &format!("{{\"i\":{i}}}"), None)
                .await
                .unwrap();
        }
        let got = wait_for(&hits, 60, Duration::from_secs(15)).await;
        assert_eq!(
            got, 60,
            "every event should be delivered once the rate allows it"
        );
    });
}

#[test]
fn names_that_resolve_to_private_addresses_are_not_contacted() {
    run_with_deadline(30, || async {
        let mut dispatchers = Vec::new();
        for allow_private in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let db = format!("sqlite://{}", tmp.path().join("dns.sqlite").display());
            let store = Store::connect(&db, 4).await.unwrap();
            let (url, hits) = receiver(StatusCode::OK).await;
            // As if the name had pointed at a public address when the endpoint was registered.
            let url = url.replace("127.0.0.1", "localhost");
            let ep = store
                .create_endpoint(&url, None, &["t".to_string()], "whsec_test", 20.0)
                .await
                .unwrap();
            dispatchers.push(start(&store, allow_private));
            store.ingest_event("t", "{}", None).await.unwrap();

            if allow_private {
                let got = wait_for(&hits, 1, Duration::from_secs(10)).await;
                assert_eq!(
                    got, 1,
                    "control: with private targets allowed, localhost is reached"
                );
                continue;
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            let delivery = loop {
                let list = store.list_deliveries(None, Some(ep.id), 10).await.unwrap();
                if let Some(d) = list.into_iter().find(|d| d.attempts > 0) {
                    break d;
                }
                assert!(
                    Instant::now() < deadline,
                    "no delivery attempt was recorded"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            assert_eq!(
                hits.load(Ordering::SeqCst),
                0,
                "127.0.0.1 must not be contacted"
            );
            let err = delivery.last_error.unwrap_or_default();
            assert!(err.contains("blocked by SSRF policy"), "last_error: {err}");
        }
    });
}

#[test]
fn disabling_an_endpoint_pauses_its_retries_until_it_is_enabled_again() {
    run_with_deadline(30, || async {
        let tmp = tempfile::tempdir().unwrap();
        let db = format!("sqlite://{}", tmp.path().join("pause.sqlite").display());
        let store = Store::connect(&db, 4).await.unwrap();
        let (url, hits) = receiver(StatusCode::INTERNAL_SERVER_ERROR).await;
        let ep = store
            .create_endpoint(&url, None, &["t".to_string()], "whsec_test", 20.0)
            .await
            .unwrap();
        let _stop = start(&store, true);
        store.ingest_event("t", "{}", None).await.unwrap();
        assert_eq!(wait_for(&hits, 1, Duration::from_secs(10)).await, 1);

        // Retries come about 1 s and then 2 s apart; none may arrive while disabled.
        store
            .update_endpoint(ep.id, None, None, Some(false), None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(3500)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a disabled endpoint got a retry"
        );

        store
            .update_endpoint(ep.id, None, None, Some(true), None)
            .await
            .unwrap();
        let got = wait_for(&hits, 2, Duration::from_secs(5)).await;
        assert_eq!(
            got, 2,
            "the paused retry should resume once the endpoint is enabled"
        );
    });
}

#[test]
fn a_new_rate_limit_applies_without_a_restart() {
    run_with_deadline(30, || async {
        let tmp = tempfile::tempdir().unwrap();
        let db = format!("sqlite://{}", tmp.path().join("rate.sqlite").display());
        let store = Store::connect(&db, 4).await.unwrap();
        let (url, hits) = receiver(StatusCode::OK).await;
        let ep = store
            .create_endpoint(&url, None, &["t".to_string()], "whsec_test", 1.0)
            .await
            .unwrap();
        let _stop = start(&store, true);
        store.ingest_event("t", "{}", None).await.unwrap();
        assert_eq!(wait_for(&hits, 1, Duration::from_secs(10)).await, 1);

        // At the old 1 per second, 20 more would need about 20 s.
        store
            .update_endpoint(ep.id, None, None, None, Some(1000.0))
            .await
            .unwrap();
        for i in 0..20 {
            store
                .ingest_event("t", &format!("{{\"i\":{i}}}"), None)
                .await
                .unwrap();
        }
        let got = wait_for(&hits, 21, Duration::from_secs(4)).await;
        assert_eq!(
            got, 21,
            "the raised limit should apply to the next deliveries"
        );
    });
}
