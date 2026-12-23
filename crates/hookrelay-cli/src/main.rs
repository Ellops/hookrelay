#![forbid(unsafe_code)]
//! `hookrelay` command-line entrypoint: `serve`, `verify-sig`, and `bench`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use chrono::Utc;
use clap::{Parser, Subcommand};
use hookrelay_core::backoff::BackoffPolicy;
use hookrelay_core::circuit::CircuitConfig;
use hookrelay_core::signing::{verify_header, DEFAULT_TOLERANCE_SECS, SIGNATURE_HEADER};
use hookrelay_server::api::{router, AppState};
use hookrelay_server::db::Store;
use hookrelay_server::dispatcher::{Dispatcher, DispatcherConfig};
use hookrelay_server::metrics::Metrics;
use hookrelay_server::retention::{run_retention, RetentionConfig};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};

#[derive(Parser)]
#[command(
    name = "hookrelay",
    version,
    about = "Async Rust webhook & event delivery engine with HMAC rotation, retries, circuit breaker and DLQ"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP API and background webhook dispatcher.
    Serve {
        /// Address to bind the HTTP server.
        #[arg(long, env = "HOOKRELAY_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        /// SQLite database URL (file created automatically).
        #[arg(
            long,
            env = "HOOKRELAY_DATABASE_URL",
            default_value = "sqlite://hookrelay.sqlite"
        )]
        database_url: String,
        /// Bearer token required on `/v1/*` routes. Optional only on a loopback address.
        #[arg(long, env = "HOOKRELAY_API_KEY", hide_env_values = true)]
        api_key: Option<String>,
        /// Allow loopback/private webhook target URLs (for local development only).
        /// The variable takes 1/0, true/false, yes/no or on/off.
        #[arg(
            long,
            env = "HOOKRELAY_ALLOW_PRIVATE_TARGETS",
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        allow_private_targets: bool,
        /// Maximum concurrent outbound webhook deliveries.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
        /// Max attempts before routing a delivery to the dead-letter queue.
        #[arg(long, default_value_t = 6)]
        max_attempts: u32,
        /// Days to keep an event after all its deliveries succeeded; 0 keeps everything.
        /// Events with a waiting or dead-letter delivery are always kept.
        #[arg(long, env = "HOOKRELAY_RETENTION_DAYS", default_value_t = 30)]
        retention_days: u16,
    },
    /// Verify an `X-HookRelay-Signature` header locally against a payload file or string.
    VerifySig {
        /// Signing secret string.
        #[arg(long)]
        secret: String,
        /// Header value (`t=...,v1=...`).
        #[arg(long)]
        header: String,
        /// Payload file path.
        #[arg(long)]
        payload_file: PathBuf,
        /// Allowed clock skew in seconds (set `-1` to skip timestamp check).
        #[arg(long, default_value_t = DEFAULT_TOLERANCE_SECS)]
        tolerance: i64,
    },
    /// Run a self-contained loopback benchmark delivering and verifying signed webhooks end-to-end.
    Bench {
        /// Total events to ingest and deliver.
        #[arg(long, default_value_t = 1000)]
        events: usize,
        /// Concurrent outbound dispatcher workers.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
    },
}

/// Refuses settings that would leave the API open to other machines.
///
/// Anyone who can call `/v1/*` can read payloads and make the server send requests, so
/// running without a key is accepted only on loopback. A blank key is refused everywhere:
/// it usually means that a variable was not filled in.
fn check_api_key(bind: SocketAddr, api_key: Option<&str>) -> Result<()> {
    match api_key {
        Some(key) if key.trim().is_empty() => {
            bail!("the API key is empty: set HOOKRELAY_API_KEY (or --api-key) to a secret value")
        }
        None if !bind.ip().is_loopback() => bail!(
            "refusing to listen on {bind} without an API key: set HOOKRELAY_API_KEY \
             (or --api-key), or bind to 127.0.0.1"
        ),
        _ => Ok(()),
    }
}

/// Waits for Ctrl+C or, on Unix, for the SIGTERM that `docker stop`, systemd and
/// Kubernetes send. As process 1 in a container, an unhandled SIGTERM would be ignored.
async fn shutdown_signal() {
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            bind,
            database_url,
            api_key,
            allow_private_targets,
            concurrency,
            max_attempts,
            retention_days,
        } => {
            check_api_key(bind, api_key.as_deref())?;
            let store = Store::connect(&database_url, 8)
                .await
                .context("connect SQLite store")?;
            let metrics = Arc::new(Metrics::new());
            let dispatcher = Dispatcher::new(
                store.clone(),
                metrics.clone(),
                DispatcherConfig {
                    concurrency,
                    backoff: BackoffPolicy {
                        max_attempts,
                        ..BackoffPolicy::default()
                    },
                    allow_private_targets,
                    ..DispatcherConfig::default()
                },
            )?;
            let app = router(AppState {
                store: store.clone(),
                metrics: metrics.clone(),
                allow_private_targets,
                api_key,
            });
            let (tx, rx) = watch::channel(false);
            let cleanup = if retention_days == 0 {
                tracing::info!("retention is off: events are kept forever");
                None
            } else {
                tracing::info!(
                    retention_days,
                    "finished events are deleted after this time"
                );
                let cfg = RetentionConfig::days(retention_days);
                Some(tokio::spawn(run_retention(store, metrics, cfg, rx.clone())))
            };
            let worker = tokio::spawn(async move { dispatcher.run(rx).await });

            let listener = TcpListener::bind(bind).await?;
            tracing::info!(%bind, "hookrelay listening");
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    shutdown_signal().await;
                    tracing::info!("shutdown signal received, draining in-flight deliveries");
                    let _ = tx.send(true);
                })
                .await?;
            let _ = worker.await;
            if let Some(cleanup) = cleanup {
                let _ = cleanup.await;
            }
            Ok(())
        }
        Commands::VerifySig {
            secret,
            header,
            payload_file,
            tolerance,
        } => {
            let payload = std::fs::read(&payload_file)
                .with_context(|| format!("read {}", payload_file.display()))?;
            let ts = verify_header(
                secret.as_bytes(),
                &header,
                &payload,
                Utc::now().timestamp(),
                tolerance,
            )
            .context("signature verification failed")?;
            println!("VALID (signed timestamp={ts})");
            Ok(())
        }
        Commands::Bench {
            events,
            concurrency,
        } => run_bench(events, concurrency).await,
    }
}

#[derive(Clone)]
struct BenchRecvState {
    secret: String,
    received: Arc<AtomicUsize>,
    verified: Arc<AtomicUsize>,
    started_map: Arc<Mutex<std::collections::HashMap<String, Instant>>>,
    latencies_ms: Arc<Mutex<Vec<f64>>>,
}

async fn bench_receiver(
    State(st): State<BenchRecvState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let sig = headers
        .get(SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    st.received.fetch_add(1, Ordering::Relaxed);
    if verify_header(
        st.secret.as_bytes(),
        sig,
        &body,
        Utc::now().timestamp(),
        300,
    )
    .is_ok()
    {
        st.verified.fetch_add(1, Ordering::Relaxed);
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
        if let Some(key) = val.get("seq").and_then(serde_json::Value::as_u64) {
            let k = key.to_string();
            let sent = st.started_map.lock().await.remove(&k);
            if let Some(t0) = sent {
                st.latencies_ms
                    .lock()
                    .await
                    .push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    StatusCode::OK
}

#[allow(clippy::too_many_lines)]
async fn run_bench(events: usize, concurrency: usize) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("bench.sqlite");
    let db_url = format!("sqlite://{}", db_path.display());
    let store = Store::connect(&db_url, 8).await?;
    let metrics = Arc::new(Metrics::new());

    let secret = "whsec_bench_secret_key_0001".to_string();
    let recv_state = BenchRecvState {
        secret: secret.clone(),
        received: Arc::new(AtomicUsize::new(0)),
        verified: Arc::new(AtomicUsize::new(0)),
        started_map: Arc::new(Mutex::new(std::collections::HashMap::with_capacity(events))),
        latencies_ms: Arc::new(Mutex::new(Vec::with_capacity(events))),
    };

    let recv_app = Router::new()
        .route("/hook", post(bench_receiver))
        .with_state(recv_state.clone());
    let recv_listener = TcpListener::bind("127.0.0.1:0").await?;
    let recv_addr = recv_listener.local_addr()?;
    let recv_task = tokio::spawn(async move {
        let _ = axum::serve(recv_listener, recv_app).await;
    });

    store
        .create_endpoint(
            &format!("http://{recv_addr}/hook"),
            Some("bench"),
            &["order.created".to_string()],
            &secret,
            100_000.0,
        )
        .await?;

    let dispatcher = Dispatcher::new(
        store.clone(),
        metrics.clone(),
        DispatcherConfig {
            concurrency,
            batch_size: concurrency.max(64),
            poll_interval: Duration::from_millis(5),
            request_timeout: Duration::from_secs(5),
            // The benchmark receiver listens on loopback.
            allow_private_targets: true,
            circuit: CircuitConfig {
                failure_threshold: 100,
                cooldown: Duration::from_secs(1),
            },
            ..DispatcherConfig::default()
        },
    )?;
    let (tx, rx) = watch::channel(false);
    let disp_task = tokio::spawn(async move { dispatcher.run(rx).await });

    let t_start = Instant::now();
    for seq in 0..events {
        let payload = serde_json::json!({ "seq": seq, "ok": true }).to_string();
        recv_state
            .started_map
            .lock()
            .await
            .insert(seq.to_string(), Instant::now());
        store.ingest_event("order.created", &payload, None).await?;
    }
    let ingest_elapsed = t_start.elapsed();

    while recv_state.received.load(Ordering::Relaxed) < events {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let total_elapsed = t_start.elapsed();

    let _ = tx.send(true);
    let _ = disp_task.await;
    recv_task.abort();

    let received = recv_state.received.load(Ordering::Relaxed);
    let verified = recv_state.verified.load(Ordering::Relaxed);
    let mut lats = recv_state.latencies_ms.lock().await;
    lats.sort_by(f64::total_cmp);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let pct = |p: f64| -> f64 {
        if lats.is_empty() {
            return 0.0;
        }
        let idx = ((lats.len() - 1) as f64 * p).round() as usize;
        lats[idx]
    };

    #[allow(clippy::cast_precision_loss)]
    let events_f = events as f64;
    println!("events:            {events}");
    println!("concurrency:       {concurrency}");
    println!("received:          {received}");
    println!("hmac_verified:     {verified}");
    println!(
        "ingest_ms:         {:.1}",
        ingest_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "total_ms:          {:.1}",
        total_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "deliveries_per_s:  {:.1}",
        events_f / total_elapsed.as_secs_f64()
    );
    println!("p50_ms:            {:.2}", pct(0.50));
    println!("p95_ms:            {:.2}", pct(0.95));
    println!("p99_ms:            {:.2}", pct(0.99));
    println!("max_ms:            {:.2}", pct(1.00));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{check_api_key, Cli, Commands};
    use clap::Parser;

    #[test]
    fn an_api_key_is_required_beyond_loopback() {
        for bind in ["127.0.0.1:8080", "[::1]:8080"] {
            let addr = bind.parse().unwrap();
            assert!(check_api_key(addr, None).is_ok(), "{bind} without a key");
            assert!(check_api_key(addr, Some("k")).is_ok(), "{bind} with a key");
        }
        for bind in ["0.0.0.0:8080", "[::]:8080", "192.168.0.10:8080"] {
            let addr = bind.parse().unwrap();
            assert!(check_api_key(addr, None).is_err(), "{bind} without a key");
            assert!(check_api_key(addr, Some("k")).is_ok(), "{bind} with a key");
        }
        for bind in ["127.0.0.1:8080", "0.0.0.0:8080"] {
            for blank in ["", "  "] {
                let addr = bind.parse().unwrap();
                assert!(
                    check_api_key(addr, Some(blank)).is_err(),
                    "{bind} {blank:?}"
                );
            }
        }
    }

    #[test]
    fn allow_private_targets_reads_1_and_0_from_the_environment() {
        // The only test that touches this variable, so setting it cannot race another test.
        for (value, want) in [
            ("1", true),
            ("true", true),
            ("yes", true),
            ("0", false),
            ("false", false),
        ] {
            std::env::set_var("HOOKRELAY_ALLOW_PRIVATE_TARGETS", value);
            let parsed = Cli::try_parse_from(["hookrelay", "serve"]);
            std::env::remove_var("HOOKRELAY_ALLOW_PRIVATE_TARGETS");
            let cli =
                parsed.unwrap_or_else(|e| panic!("HOOKRELAY_ALLOW_PRIVATE_TARGETS={value}: {e}"));
            let Commands::Serve {
                allow_private_targets,
                ..
            } = cli.command
            else {
                panic!("expected the serve command");
            };
            assert_eq!(
                allow_private_targets, want,
                "HOOKRELAY_ALLOW_PRIVATE_TARGETS={value}"
            );
        }
    }
}
