//! Lock-free Prometheus / `OpenMetrics` text exporter for `hookrelay`.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

/// Upper bounds in milliseconds for the delivery latency histogram.
pub const LATENCY_BUCKETS_MS: [u64; 9] = [5, 10, 25, 50, 100, 250, 500, 1000, 5000];

/// Process-wide counters and delivery latency histogram.
#[derive(Debug)]
pub struct Metrics {
    /// Total events ingested (excluding duplicate idempotency keys).
    pub events_ingested: AtomicU64,
    /// Duplicate idempotent event submissions collapsed.
    pub idempotent_hits: AtomicU64,
    /// Successful 2xx webhook deliveries.
    pub deliveries_ok: AtomicU64,
    /// Failed delivery attempts scheduled for retry.
    pub deliveries_retried: AtomicU64,
    /// Deliveries routed to the dead-letter queue.
    pub deliveries_dlq: AtomicU64,
    /// Times an endpoint circuit breaker transitioned to `Open`.
    pub circuit_opens: AtomicU64,
    /// Deliveries throttled by a token bucket.
    pub rate_limited: AtomicU64,
    /// Events deleted after the retention period.
    pub events_purged: AtomicU64,
    latency_buckets: [AtomicU64; 9],
    latency_count: AtomicU64,
    latency_sum_ms: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Initializes zeroed counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events_ingested: AtomicU64::new(0),
            idempotent_hits: AtomicU64::new(0),
            deliveries_ok: AtomicU64::new(0),
            deliveries_retried: AtomicU64::new(0),
            deliveries_dlq: AtomicU64::new(0),
            circuit_opens: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            events_purged: AtomicU64::new(0),
            latency_buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            latency_count: AtomicU64::new(0),
            latency_sum_ms: AtomicU64::new(0),
        }
    }

    /// Records one completed delivery latency sample in milliseconds.
    pub fn observe_latency_ms(&self, ms: u64) {
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_sum_ms.fetch_add(ms, Ordering::Relaxed);
        for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= bound {
                self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Formats metrics in Prometheus exposition text format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP hookrelay_events_ingested_total Unique events accepted for fan-out."
        );
        let _ = writeln!(out, "# TYPE hookrelay_events_ingested_total counter");
        let _ = writeln!(
            out,
            "hookrelay_events_ingested_total {}",
            self.events_ingested.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_idempotent_hits_total Duplicate event submissions deduplicated."
        );
        let _ = writeln!(out, "# TYPE hookrelay_idempotent_hits_total counter");
        let _ = writeln!(
            out,
            "hookrelay_idempotent_hits_total {}",
            self.idempotent_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_deliveries_total Webhook delivery outcomes."
        );
        let _ = writeln!(out, "# TYPE hookrelay_deliveries_total counter");
        let _ = writeln!(
            out,
            "hookrelay_deliveries_total{{outcome=\"ok\"}} {}",
            self.deliveries_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hookrelay_deliveries_total{{outcome=\"retry\"}} {}",
            self.deliveries_retried.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hookrelay_deliveries_total{{outcome=\"dlq\"}} {}",
            self.deliveries_dlq.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_circuit_open_total Circuit breaker open transitions."
        );
        let _ = writeln!(out, "# TYPE hookrelay_circuit_open_total counter");
        let _ = writeln!(
            out,
            "hookrelay_circuit_open_total {}",
            self.circuit_opens.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_rate_limited_total Deliveries delayed by per-endpoint rate limits."
        );
        let _ = writeln!(out, "# TYPE hookrelay_rate_limited_total counter");
        let _ = writeln!(
            out,
            "hookrelay_rate_limited_total {}",
            self.rate_limited.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_events_purged_total Events deleted after the retention period."
        );
        let _ = writeln!(out, "# TYPE hookrelay_events_purged_total counter");
        let _ = writeln!(
            out,
            "hookrelay_events_purged_total {}",
            self.events_purged.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hookrelay_delivery_duration_ms Outbound webhook HTTP round-trip latency."
        );
        let _ = writeln!(out, "# TYPE hookrelay_delivery_duration_ms histogram");
        for (idx, &bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "hookrelay_delivery_duration_ms_bucket{{le=\"{bound}\"}} {}",
                self.latency_buckets[idx].load(Ordering::Relaxed)
            );
        }
        let total = self.latency_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "hookrelay_delivery_duration_ms_bucket{{le=\"+Inf\"}} {total}"
        );
        let _ = writeln!(
            out,
            "hookrelay_delivery_duration_ms_sum {}",
            self.latency_sum_ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "hookrelay_delivery_duration_ms_count {total}");
        out
    }
}
