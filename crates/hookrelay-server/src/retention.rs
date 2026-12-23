//! Deletes finished events after a retention period, so the database does not grow forever.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::watch;

use crate::db::{Store, StoreError};
use crate::metrics::Metrics;

/// Settings for [`run_retention`].
#[derive(Debug, Clone, Copy)]
pub struct RetentionConfig {
    /// How long finished events are kept.
    pub max_age: ChronoDuration,
    /// Time between two cleanups. The first one runs at start-up.
    pub interval: Duration,
    /// Events deleted per transaction. Other writes can run between two batches.
    pub batch_size: u32,
}

impl RetentionConfig {
    /// Keeps finished events for `days` days and cleans up once an hour.
    #[must_use]
    pub fn days(days: u16) -> Self {
        Self {
            max_age: ChronoDuration::days(i64::from(days)),
            interval: Duration::from_secs(60 * 60),
            batch_size: 100,
        }
    }
}

/// Deletes every event that is past its retention period and returns how many.
///
/// # Errors
/// Returns [`StoreError`] on database failures. Batches already deleted stay deleted.
pub async fn purge_expired(
    store: &Store,
    metrics: &Metrics,
    cfg: &RetentionConfig,
) -> Result<u64, StoreError> {
    let cutoff = Utc::now() - cfg.max_age;
    let batch_size = cfg.batch_size.max(1);
    let mut total = 0;
    loop {
        let deleted = store.purge_finished_events(cutoff, batch_size).await?;
        metrics.events_purged.fetch_add(deleted, Ordering::Relaxed);
        total += deleted;
        if deleted < u64::from(batch_size) {
            return Ok(total);
        }
    }
}

/// Cleans up now and then every `cfg.interval`, until `shutdown` changes or its sender is gone.
pub async fn run_retention(
    store: Store,
    metrics: Arc<Metrics>,
    cfg: RetentionConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let cleanups = async {
        loop {
            match purge_expired(&store, &metrics, &cfg).await {
                Ok(0) => {}
                Ok(deleted) => tracing::info!(deleted, "deleted events past the retention period"),
                Err(err) => tracing::error!(error = %err, "could not delete old events"),
            }
            tokio::time::sleep(cfg.interval).await;
        }
    };
    tokio::select! {
        () = cleanups => {}
        _ = shutdown.wait_for(|stop| *stop) => {}
    }
}
