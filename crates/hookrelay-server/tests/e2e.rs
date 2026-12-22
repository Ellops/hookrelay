use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use hookrelay_core::backoff::BackoffPolicy;
use hookrelay_core::circuit::CircuitConfig;
use hookrelay_core::models::DeliveryStatus;
use hookrelay_core::signing::{verify_header, SIGNATURE_HEADER};
use hookrelay_server::api::{router, AppState};
use hookrelay_server::db::Store;
use hookrelay_server::dispatcher::{Dispatcher, DispatcherConfig};
use hookrelay_server::metrics::Metrics;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};

#[tokio::test]
async fn ssrf_guard_blocks_loopback_when_private_targets_disabled() {
    let tmp = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite://{}", tmp.path().join("ssrf.sqlite").display());
    let store = Store::connect(&db_url, 2).await.unwrap();
    let metrics = Arc::new(Metrics::new());
    let app = router(AppState {
        store,
        metrics,
        allow_private_targets: false,
        api_key: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let res = client
        .post(format!("http://{addr}/v1/endpoints"))
        .json(&serde_json::json!({
            "url": "http://169.254.169.254/latest/meta-data/",
            "event_types": ["*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    srv.abort();
}

#[derive(Clone)]
struct FlakyState {
    calls: Arc<AtomicU32>,
    last_sig_ok: Arc<Mutex<bool>>,
    secret: String,
}

async fn flaky_handler(
    State(st): State<FlakyState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap) {
    let n = st.calls.fetch_add(1, Ordering::SeqCst) + 1;
    let sig = headers
        .get(SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ok = verify_header(
        st.secret.as_bytes(),
        sig,
        &body,
        Utc::now().timestamp(),
        300,
    )
    .is_ok();
    *st.last_sig_ok.lock().await = ok;

    let mut resp_headers = HeaderMap::new();
    if n == 1 {
        resp_headers.insert("retry-after", "1".parse().unwrap());
        (StatusCode::SERVICE_UNAVAILABLE, resp_headers)
    } else {
        (StatusCode::OK, resp_headers)
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn retry_after_idempotency_dlq_replay_and_metrics_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite://{}", tmp.path().join("e2e.sqlite").display());
    let store = Store::connect(&db_url, 4).await.unwrap();
    let metrics = Arc::new(Metrics::new());

    // 1. Start mock receiver: 1st call returns 503 + Retry-After: 1, 2nd returns 200.
    let recv_state = FlakyState {
        calls: Arc::new(AtomicU32::new(0)),
        last_sig_ok: Arc::new(Mutex::new(false)),
        secret: String::new(),
    };
    let app = router(AppState {
        store: store.clone(),
        metrics: metrics.clone(),
        allow_private_targets: true,
        api_key: Some("test-token".into()),
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_srv = tokio::spawn(async move {
        let _ = axum::serve(api_listener, app).await;
    });

    let client = reqwest::Client::new();
    // Unauthenticated request rejected.
    let unauth = client
        .get(format!("http://{api_addr}/v1/endpoints"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let recv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = recv_listener.local_addr().unwrap();

    // Register endpoint via API and capture its generated secret.
    let ep_resp: serde_json::Value = client
        .post(format!("http://{api_addr}/v1/endpoints"))
        .bearer_auth("test-token")
        .json(&serde_json::json!({
            "url": format!("http://{recv_addr}/flaky"),
            "event_types": ["payment.failed"],
            "rate_limit_rps": 100.0
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = ep_resp["signing_secret"].as_str().unwrap().to_string();

    let st = FlakyState {
        secret,
        ..recv_state
    };
    let recv_app = Router::new()
        .route("/flaky", post(flaky_handler))
        .route("/ok", get(|| async { StatusCode::OK }))
        .with_state(st.clone());
    let recv_srv = tokio::spawn(async move {
        let _ = axum::serve(recv_listener, recv_app).await;
    });

    // Submit the same event twice with the same Idempotency-Key.
    let ev1: serde_json::Value = client
        .post(format!("http://{api_addr}/v1/events"))
        .bearer_auth("test-token")
        .header("Idempotency-Key", "idem-123")
        .json(&serde_json::json!({
            "event_type": "payment.failed",
            "payload": { "invoice": "inv_1" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev1["deliveries_queued"], 1);
    assert_eq!(ev1["deduplicated"], false);

    let ev2: serde_json::Value = client
        .post(format!("http://{api_addr}/v1/events"))
        .bearer_auth("test-token")
        .header("Idempotency-Key", "idem-123")
        .json(&serde_json::json!({
            "event_type": "payment.failed",
            "payload": { "invoice": "inv_1" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ev2["deduplicated"], true);
    assert_eq!(ev1["event_id"], ev2["event_id"]);

    let dispatcher = Dispatcher::new(
        store.clone(),
        metrics.clone(),
        DispatcherConfig {
            allow_private_targets: true,
            concurrency: 4,
            poll_interval: Duration::from_millis(20),
            backoff: BackoffPolicy {
                base_delay_secs: 1,
                max_delay_secs: 10,
                max_attempts: 3,
            },
            circuit: CircuitConfig {
                failure_threshold: 5,
                cooldown: Duration::from_secs(1),
            },
            ..DispatcherConfig::default()
        },
    )
    .unwrap();
    let (tx, rx) = watch::channel(false);
    let disp_task = tokio::spawn(async move { dispatcher.run(rx).await });

    // Wait up to 4 seconds for attempt 1 (503) + Retry-After (1s) + attempt 2 (200).
    let mut delivered = false;
    for _ in 0..80 {
        let rows = store
            .list_deliveries(Some(DeliveryStatus::Delivered), None, 10)
            .await
            .unwrap();
        if rows.len() == 1 {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(delivered, "expected delivery to succeed on retry");
    assert_eq!(st.calls.load(Ordering::SeqCst), 2);
    assert!(*st.last_sig_ok.lock().await);

    let prom = client
        .get(format!("http://{api_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("hookrelay_deliveries_total{outcome=\"ok\"} 1"));
    assert!(prom.contains("hookrelay_deliveries_total{outcome=\"retry\"} 1"));
    assert!(prom.contains("hookrelay_idempotent_hits_total 1"));

    let _ = tx.send(true);
    let _ = disp_task.await;
    api_srv.abort();
    recv_srv.abort();
}

#[tokio::test]
async fn permanent_failure_routes_to_dlq_and_replay_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite://{}", tmp.path().join("dlq.sqlite").display());
    let store = Store::connect(&db_url, 4).await.unwrap();
    let metrics = Arc::new(Metrics::new());

    let mode = Arc::new(AtomicU32::new(0)); // 0 = fail with 500, 1 = succeed with 200
    let mode_clone = mode.clone();
    let recv_app = Router::new().route(
        "/target",
        post(move || {
            let m = mode_clone.clone();
            async move {
                if m.load(Ordering::SeqCst) == 0 {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    StatusCode::OK
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recv_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, recv_app).await;
    });

    let ep = store
        .create_endpoint(
            &format!("http://{addr}/target"),
            Some("dlq-test"),
            &["*".into()],
            "whsec_dlq_test",
            100.0,
        )
        .await
        .unwrap();
    store
        .ingest_event("job.failed", r#"{"job":99}"#, None)
        .await
        .unwrap();

    let dispatcher = Dispatcher::new(
        store.clone(),
        metrics.clone(),
        DispatcherConfig {
            allow_private_targets: true,
            concurrency: 2,
            poll_interval: Duration::from_millis(20),
            backoff: BackoffPolicy {
                base_delay_secs: 0,
                max_delay_secs: 1,
                max_attempts: 2,
            },
            circuit: CircuitConfig {
                failure_threshold: 10,
                cooldown: Duration::from_secs(1),
            },
            ..DispatcherConfig::default()
        },
    )
    .unwrap();
    let (tx, rx) = watch::channel(false);
    let disp_task = tokio::spawn(async move { dispatcher.run(rx).await });

    let mut dlq_count = 0;
    for _ in 0..80 {
        let rows = store
            .list_deliveries(Some(DeliveryStatus::DeadLetter), Some(ep.id), 10)
            .await
            .unwrap();
        if !rows.is_empty() {
            dlq_count = rows.len();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(dlq_count, 1, "expected failed delivery in DLQ");

    // Receiver recovers -> bulk replay DLQ.
    mode.store(1, Ordering::SeqCst);
    let replayed = store.replay_endpoint_dlq(ep.id).await.unwrap();
    assert_eq!(replayed, 1);

    let mut ok_count = 0;
    for _ in 0..80 {
        let rows = store
            .list_deliveries(Some(DeliveryStatus::Delivered), Some(ep.id), 10)
            .await
            .unwrap();
        if !rows.is_empty() {
            ok_count = rows.len();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ok_count, 1, "expected replayed delivery to succeed");

    let _ = tx.send(true);
    let _ = disp_task.await;
    recv_srv.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dual_secret_rotation_verifies_with_old_and_new_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite://{}", tmp.path().join("rotate.sqlite").display());
    let store = Store::connect(&db_url, 4).await.unwrap();
    let metrics = Arc::new(Metrics::new());

    let captured_sig = Arc::new(Mutex::new(String::new()));
    let captured_body = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sig_c = captured_sig.clone();
    let body_c = captured_body.clone();
    let recv_app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let s = sig_c.clone();
            let b = body_c.clone();
            async move {
                *s.lock().await = headers
                    .get(SIGNATURE_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *b.lock().await = body.to_vec();
                StatusCode::OK
            }
        }),
    );
    let recv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = recv_listener.local_addr().unwrap();
    let recv_srv = tokio::spawn(async move {
        let _ = axum::serve(recv_listener, recv_app).await;
    });

    let app = router(AppState {
        store: store.clone(),
        metrics: metrics.clone(),
        allow_private_targets: true,
        api_key: None,
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_srv = tokio::spawn(async move {
        let _ = axum::serve(api_listener, app).await;
    });

    let client = reqwest::Client::new();
    let created: serde_json::Value = client
        .post(format!("http://{api_addr}/v1/endpoints"))
        .json(&serde_json::json!({
            "url": format!("http://{recv_addr}/hook"),
            "event_types": ["*"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ep_id = created["id"].as_str().unwrap().to_string();
    let old_secret = created["signing_secret"].as_str().unwrap().to_string();

    let rotated: serde_json::Value = client
        .post(format!(
            "http://{api_addr}/v1/endpoints/{ep_id}/rotate-secret"
        ))
        .json(&serde_json::json!({ "keep_previous": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_secret = rotated["signing_secret"].as_str().unwrap().to_string();
    assert_ne!(old_secret, new_secret);
    assert_eq!(rotated["rotation_active"], true);

    store
        .ingest_event("user.created", r#"{"user":"ewerton"}"#, None)
        .await
        .unwrap();
    let dispatcher = Dispatcher::new(
        store.clone(),
        metrics,
        DispatcherConfig {
            allow_private_targets: true,
            concurrency: 2,
            poll_interval: Duration::from_millis(20),
            ..DispatcherConfig::default()
        },
    )
    .unwrap();
    let (tx, rx) = watch::channel(false);
    let disp_task = tokio::spawn(async move { dispatcher.run(rx).await });

    for _ in 0..80 {
        if !captured_sig.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let sig = captured_sig.lock().await.clone();
    let body = captured_body.lock().await.clone();
    let now = Utc::now().timestamp();
    assert!(verify_header(old_secret.as_bytes(), &sig, &body, now, 300).is_ok());
    assert!(verify_header(new_secret.as_bytes(), &sig, &body, now, 300).is_ok());

    let _ = tx.send(true);
    let _ = disp_task.await;
    api_srv.abort();
    recv_srv.abort();
}
