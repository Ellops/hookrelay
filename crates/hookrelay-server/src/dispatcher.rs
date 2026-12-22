//! Async Tokio delivery worker pool with circuit breakers, token-bucket rate limiting,
//! `Retry-After` handling, dead-letter routing, and graceful shutdown.

use std::error::Error as _;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use hookrelay_core::backoff::{parse_retry_after, BackoffPolicy};
use hookrelay_core::circuit::{CircuitBreaker, CircuitConfig, TokenBucket};
use hookrelay_core::models::DeliveryStatus;
use hookrelay_core::signing::{sign_header, SIGNATURE_HEADER};
use hookrelay_core::ssrf::is_blocked_ip;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::db::{ClaimedDelivery, Store};
use crate::metrics::Metrics;

/// Runtime tuning for [`Dispatcher`].
#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    /// Maximum concurrent outbound HTTP deliveries.
    pub concurrency: usize,
    /// Maximum batch leased per poll tick.
    pub batch_size: usize,
    /// Lease duration in seconds while a delivery is in flight.
    pub lease_secs: i64,
    /// Poll interval when queue is idle.
    pub poll_interval: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// Retry schedule and max attempts.
    pub backoff: BackoffPolicy,
    /// Circuit breaker settings per endpoint.
    pub circuit: CircuitConfig,
    /// Connect to loopback and private addresses (local development and tests only).
    /// When `false`, every address a webhook host resolves to is checked before connecting.
    pub allow_private_targets: bool,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            concurrency: 16,
            batch_size: 64,
            lease_secs: 30,
            poll_interval: Duration::from_millis(25),
            request_timeout: Duration::from_secs(10),
            backoff: BackoffPolicy::default(),
            circuit: CircuitConfig::default(),
            allow_private_targets: false,
        }
    }
}

/// Resolves webhook hosts and drops loopback, private, link-local and metadata addresses.
///
/// The URL check at registration only sees the name. A public name can point at
/// `127.0.0.1` or `169.254.169.254`, or be changed to do so later, so the addresses are
/// checked again here, at the moment of connecting.
#[derive(Debug, Clone, Copy, Default)]
pub struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let public: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| !is_blocked_ip(addr.ip()))
                .collect();
            if public.is_empty() {
                return Err(
                    format!("`{host}` resolves only to addresses blocked by SSRF policy").into(),
                );
            }
            let addrs: Addrs = Box::new(public.into_iter());
            Ok(addrs)
        })
    }
}

/// `err` and its sources, so a blocked address shows up in `last_error`.
fn error_chain(err: &reqwest::Error) -> String {
    let mut msg = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        msg.push_str(": ");
        msg.push_str(&cause.to_string());
        source = cause.source();
    }
    msg
}

/// Coordinates leased webhook deliveries with per-endpoint reliability controls.
#[derive(Clone)]
pub struct Dispatcher {
    store: Store,
    client: reqwest::Client,
    metrics: Arc<Metrics>,
    cfg: DispatcherConfig,
    breakers: Arc<DashMap<Uuid, CircuitBreaker>>,
    buckets: Arc<DashMap<Uuid, TokenBucket>>,
}

impl Dispatcher {
    /// Constructs a new [`Dispatcher`].
    ///
    /// # Errors
    /// Returns an error if the HTTP client fails to initialize.
    pub fn new(
        store: Store,
        metrics: Arc<Metrics>,
        cfg: DispatcherConfig,
    ) -> Result<Self, reqwest::Error> {
        let mut builder = reqwest::Client::builder()
            .timeout(cfg.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("hookrelay/", env!("CARGO_PKG_VERSION")));
        if !cfg.allow_private_targets {
            builder = builder.dns_resolver(Arc::new(PublicOnlyResolver));
        }
        let client = builder.build()?;
        Ok(Self {
            store,
            client,
            metrics,
            cfg,
            breakers: Arc::new(DashMap::new()),
            buckets: Arc::new(DashMap::new()),
        })
    }

    /// Runs the poll-and-dispatch loop until `shutdown` flips to `true`, then drains in-flight tasks.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let sem = Arc::new(Semaphore::new(self.cfg.concurrency.max(1)));
        let mut in_flight: JoinSet<()> = JoinSet::new();

        loop {
            // Reap finished background delivery tasks.
            while let Some(res) = in_flight.try_join_next() {
                if let Err(err) = res {
                    tracing::warn!(error = %err, "delivery worker task panicked");
                }
            }

            if *shutdown.borrow() {
                break;
            }

            let available = sem.available_permits();
            if available == 0 {
                tokio::select! {
                    () = tokio::time::sleep(self.cfg.poll_interval) => {}
                    _ = shutdown.changed() => {}
                }
                continue;
            }

            let take = available.min(self.cfg.batch_size);
            match self
                .store
                .claim_due_deliveries(take, self.cfg.lease_secs, Utc::now())
                .await
            {
                Ok(batch) if batch.is_empty() => {
                    tokio::select! {
                        () = tokio::time::sleep(self.cfg.poll_interval) => {}
                        _ = shutdown.changed() => {}
                    }
                }
                Ok(batch) => {
                    for job in batch {
                        let Ok(permit) = sem.clone().acquire_owned().await else {
                            break;
                        };
                        let disp = self.clone();
                        in_flight.spawn(async move {
                            let _permit = permit;
                            disp.execute_one(job).await;
                        });
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to claim due deliveries");
                    tokio::select! {
                        () = tokio::time::sleep(self.cfg.poll_interval) => {}
                        _ = shutdown.changed() => {}
                    }
                }
            }
        }

        // Graceful drain of in-flight HTTP attempts.
        while let Some(res) = in_flight.join_next().await {
            if let Err(err) = res {
                tracing::warn!(error = %err, "delivery worker task failed during shutdown drain");
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_one(&self, job: ClaimedDelivery) {
        let now_instant = Instant::now();

        // Each check holds a lock on its map entry only for the length of its statement.
        // Holding one across the `.await` below would block every other delivery to the
        // same endpoint on a worker thread, and once all workers block, the server stops.
        let circuit_allows = self
            .breakers
            .entry(job.endpoint_id)
            .or_insert_with(|| CircuitBreaker::new(self.cfg.circuit))
            .allow(now_instant);
        if !circuit_allows {
            let defer_secs = i64::try_from(self.cfg.circuit.cooldown.as_secs().max(1)).unwrap_or(1);
            let _ = self
                .store
                .defer_delivery(
                    job.id,
                    Utc::now() + ChronoDuration::seconds(defer_secs),
                    "circuit open",
                )
                .await;
            return;
        }

        let rate_allows = {
            let mut bucket = self.buckets.entry(job.endpoint_id).or_insert_with(|| {
                TokenBucket::new(job.rate_limit_rps, job.rate_limit_rps.max(1.0), now_instant)
            });
            // The limit can change with PATCH, so use the one read with this delivery.
            bucket.set_rate(job.rate_limit_rps, job.rate_limit_rps.max(1.0));
            bucket.try_acquire(now_instant)
        };
        if !rate_allows {
            self.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            let _ = self
                .store
                .defer_delivery(
                    job.id,
                    Utc::now() + ChronoDuration::milliseconds(200),
                    "rate limited",
                )
                .await;
            return;
        }

        let attempt_no = job.attempts_done.saturating_add(1);
        let ts = Utc::now().timestamp();
        let sig = sign_header(
            job.primary_secret.as_bytes(),
            job.secondary_secret.as_deref().map(str::as_bytes),
            ts,
            job.payload_json.as_bytes(),
        );

        let started = Instant::now();
        let resp = self
            .client
            .post(&job.url)
            .header("content-type", "application/json")
            .header(SIGNATURE_HEADER, sig)
            .header("x-hookrelay-event", &job.event_type)
            .header("x-hookrelay-event-id", job.event_id.to_string())
            .header("x-hookrelay-delivery-id", job.id.to_string())
            .header("x-hookrelay-attempt", attempt_no.to_string())
            .body(job.payload_json.clone())
            .send()
            .await;

        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.metrics.observe_latency_ms(latency_ms);

        let now = Utc::now();
        match resp {
            Ok(r) if r.status().is_success() => {
                let code = r.status().as_u16();
                if let Some(mut cb) = self.breakers.get_mut(&job.endpoint_id) {
                    cb.record_success();
                }
                self.metrics.deliveries_ok.fetch_add(1, Ordering::Relaxed);
                if let Err(err) = self
                    .store
                    .record_attempt(
                        job.id,
                        attempt_no,
                        Some(code),
                        latency_ms,
                        None,
                        DeliveryStatus::Delivered,
                        now,
                    )
                    .await
                {
                    tracing::error!(delivery = %job.id, error = %err, "failed to persist delivery success");
                }
            }
            Ok(r) => {
                let code = r.status().as_u16();
                let retry_after = r
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| parse_retry_after(s, now));
                let msg = format!("HTTP {code}");
                self.handle_failure(&job, attempt_no, Some(code), latency_ms, &msg, retry_after)
                    .await;
            }
            Err(err) => {
                let msg = error_chain(&err);
                self.handle_failure(&job, attempt_no, None, latency_ms, &msg, None)
                    .await;
            }
        }
    }

    async fn handle_failure(
        &self,
        job: &ClaimedDelivery,
        attempt_no: u32,
        status_code: Option<u16>,
        latency_ms: u64,
        error_msg: &str,
        retry_after_secs: Option<u64>,
    ) {
        if let Some(mut cb) = self.breakers.get_mut(&job.endpoint_id) {
            if cb.record_failure(Instant::now()) {
                self.metrics.circuit_opens.fetch_add(1, Ordering::Relaxed);
            }
        }

        let now = Utc::now();
        let (next_status, next_attempt_at) = if self.cfg.backoff.should_dead_letter(attempt_no) {
            self.metrics.deliveries_dlq.fetch_add(1, Ordering::Relaxed);
            (DeliveryStatus::DeadLetter, now)
        } else {
            self.metrics
                .deliveries_retried
                .fetch_add(1, Ordering::Relaxed);
            let (hi, lo) = job.id.as_u64_pair();
            let seed = hi ^ lo;
            let delay = self
                .cfg
                .backoff
                .delay_secs(attempt_no, seed, retry_after_secs);
            let delay_i64 = i64::try_from(delay).unwrap_or(60);
            (
                DeliveryStatus::Pending,
                now + ChronoDuration::seconds(delay_i64),
            )
        };

        if let Err(err) = self
            .store
            .record_attempt(
                job.id,
                attempt_no,
                status_code,
                latency_ms,
                Some(error_msg),
                next_status,
                next_attempt_at,
            )
            .await
        {
            tracing::error!(delivery = %job.id, error = %err, "failed to persist delivery failure");
        }
    }
}
