//! SQLite WAL persistence layer with atomic lease-based delivery claiming.

use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hookrelay_core::models::{DeliveryAttemptView, DeliveryStatus, DeliveryView, EndpointView};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Storage errors returned by [`Store`].
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying SQLite/SQLx error.
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    /// Embedded migration error.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// JSON serialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Referenced record does not exist.
    #[error("not found: {0}")]
    NotFound(String),
}

/// Internal endpoint record including signing secrets (never serialized directly in API views).
#[derive(Debug, Clone)]
pub struct EndpointRecord {
    /// Endpoint ID.
    pub id: Uuid,
    /// Target URL.
    pub url: String,
    /// Primary HMAC secret bytes string.
    pub primary_secret: String,
    /// Optional secondary HMAC secret kept during zero-downtime rotation.
    pub secondary_secret: Option<String>,
    /// Allowed events/sec.
    pub rate_limit_rps: f64,
}

/// A leased delivery ready for HTTP dispatch.
#[derive(Debug, Clone)]
pub struct ClaimedDelivery {
    /// Delivery ID.
    pub id: Uuid,
    /// Event ID.
    pub event_id: Uuid,
    /// Endpoint ID.
    pub endpoint_id: Uuid,
    /// Target URL.
    pub url: String,
    /// Event type name.
    pub event_type: String,
    /// Raw JSON body string.
    pub payload_json: String,
    /// Active signing secret.
    pub primary_secret: String,
    /// Optional secondary signing secret.
    pub secondary_secret: Option<String>,
    /// Per-endpoint rate limit (requests/sec).
    pub rate_limit_rps: f64,
    /// Number of attempts already finished before this claim.
    pub attempts_done: u32,
}

/// SQLite-backed store supporting atomic event fan-out and multi-worker lease claiming.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
    /// Serializes in-process write transactions so SQLite `DEFERRED` upgrades never hit `SQLITE_BUSY`.
    write_guard: Arc<Mutex<()>>,
}

impl Store {
    /// Opens a SQLite database in WAL mode with foreign keys enabled and runs migrations.
    ///
    /// # Errors
    /// Returns [`StoreError`] if connection or migration fails.
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let opts = SqliteConnectOptions::from_str(database_url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(10));
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect_with(opts)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self {
            pool,
            write_guard: Arc::new(Mutex::new(())),
        })
    }

    /// Creates a new webhook endpoint and returns `(view, generated_secret)`.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn create_endpoint(
        &self,
        url: &str,
        description: Option<&str>,
        event_types: &[String],
        primary_secret: &str,
        rate_limit_rps: f64,
    ) -> Result<EndpointView, StoreError> {
        let _guard = self.write_guard.lock().await;
        let id = Uuid::new_v4();
        let now = Utc::now();
        let event_types_json = serde_json::to_string(event_types)?;
        sqlx::query(
            "INSERT INTO endpoints (id, url, description, event_types_json, primary_secret, secondary_secret, enabled, rate_limit_rps, created_at)
             VALUES (?, ?, ?, ?, ?, NULL, 1, ?, ?)",
        )
        .bind(id.to_string())
        .bind(url)
        .bind(description)
        .bind(&event_types_json)
        .bind(primary_secret)
        .bind(rate_limit_rps)
        .bind(now.to_rfc3339())
        .execute(&self.pool)
        .await?;

        Ok(EndpointView {
            id,
            url: url.to_string(),
            description: description.map(str::to_string),
            event_types: event_types.to_vec(),
            enabled: true,
            rotation_active: false,
            rate_limit_rps,
            created_at: now,
        })
    }

    /// Lists all registered endpoints.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn list_endpoints(&self) -> Result<Vec<EndpointView>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, url, description, event_types_json, secondary_secret, enabled, rate_limit_rps, created_at
             FROM endpoints ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| parse_endpoint_row(&r)).collect()
    }

    /// Fetches one endpoint by ID.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn get_endpoint(&self, id: Uuid) -> Result<EndpointView, StoreError> {
        let row = sqlx::query(
            "SELECT id, url, description, event_types_json, secondary_secret, enabled, rate_limit_rps, created_at
             FROM endpoints WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("endpoint {id}")))?;
        parse_endpoint_row(&row)
    }

    /// Updates mutable endpoint fields.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn update_endpoint(
        &self,
        id: Uuid,
        description: Option<String>,
        event_types: Option<Vec<String>>,
        enabled: Option<bool>,
        rate_limit_rps: Option<f64>,
    ) -> Result<EndpointView, StoreError> {
        let _guard = self.write_guard.lock().await;
        let existing = self.get_endpoint(id).await?;
        let new_desc = description.or(existing.description);
        let new_types = event_types.unwrap_or(existing.event_types);
        let new_enabled = enabled.unwrap_or(existing.enabled);
        let new_rps = rate_limit_rps.unwrap_or(existing.rate_limit_rps);
        let types_json = serde_json::to_string(&new_types)?;

        sqlx::query(
            "UPDATE endpoints SET description = ?, event_types_json = ?, enabled = ?, rate_limit_rps = ? WHERE id = ?",
        )
        .bind(new_desc.as_deref())
        .bind(&types_json)
        .bind(i64::from(new_enabled))
        .bind(new_rps)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;

        self.get_endpoint(id).await
    }

    /// Rotates an endpoint's secret by moving the current primary to secondary (or clearing it).
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn rotate_secret(
        &self,
        id: Uuid,
        new_secret: &str,
        keep_previous: bool,
    ) -> Result<EndpointView, StoreError> {
        let _guard = self.write_guard.lock().await;
        let row = sqlx::query("SELECT primary_secret FROM endpoints WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("endpoint {id}")))?;
        let prev: String = row.get("primary_secret");
        let secondary = if keep_previous { Some(prev) } else { None };
        sqlx::query("UPDATE endpoints SET primary_secret = ?, secondary_secret = ? WHERE id = ?")
            .bind(new_secret)
            .bind(secondary)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        self.get_endpoint(id).await
    }

    /// Deletes an endpoint and cascades its deliveries.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn delete_endpoint(&self, id: Uuid) -> Result<(), StoreError> {
        let _guard = self.write_guard.lock().await;
        let res = sqlx::query("DELETE FROM endpoints WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound(format!("endpoint {id}")));
        }
        Ok(())
    }

    /// Persists an event and fans out delivery rows to all matching active endpoints atomically.
    ///
    /// Returns `(event_id, created_delivery_count, was_duplicate)`.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn ingest_event(
        &self,
        event_type: &str,
        payload_json: &str,
        idempotency_key: Option<&str>,
    ) -> Result<(Uuid, usize, bool), StoreError> {
        let _guard = self.write_guard.lock().await;
        let mut tx = self.pool.begin().await?;
        if let Some(key) = idempotency_key {
            if let Some(row) = sqlx::query("SELECT id FROM events WHERE idempotency_key = ?")
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?
            {
                let id_str: String = row.get("id");
                let existing_id = Uuid::parse_str(&id_str).unwrap_or_default();
                return Ok((existing_id, 0, true));
            }
        }

        let event_id = Uuid::new_v4();
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO events (id, event_type, payload_json, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(event_id.to_string())
        .bind(event_type)
        .bind(payload_json)
        .bind(idempotency_key)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        let ep_rows = sqlx::query("SELECT id, event_types_json FROM endpoints WHERE enabled = 1")
            .fetch_all(&mut *tx)
            .await?;
        let mut fanout = 0usize;
        for row in ep_rows {
            let types_json: String = row.get("event_types_json");
            let types: Vec<String> = serde_json::from_str(&types_json)?;
            if !types.iter().any(|t| t == "*" || t == event_type) {
                continue;
            }
            let ep_id: String = row.get("id");
            let deliv_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO deliveries (id, event_id, endpoint_id, status, attempts, next_attempt_at, lease_until, last_error, created_at, updated_at)
                 VALUES (?, ?, ?, 'pending', 0, ?, NULL, NULL, ?, ?)",
            )
            .bind(deliv_id.to_string())
            .bind(event_id.to_string())
            .bind(&ep_id)
            .bind(&now)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            fanout += 1;
        }

        tx.commit().await?;
        Ok((event_id, fanout, false))
    }

    /// Atomically leases up to `limit` due deliveries so concurrent workers never double-claim.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn claim_due_deliveries(
        &self,
        limit: usize,
        lease_secs: i64,
        now: DateTime<Utc>,
    ) -> Result<Vec<ClaimedDelivery>, StoreError> {
        let _guard = self.write_guard.lock().await;
        let now_str = now.to_rfc3339();
        let lease_until = (now + Duration::seconds(lease_secs)).to_rfc3339();
        let mut tx = self.pool.begin().await?;

        // Reclaim expired leases from crashed workers alongside due pending rows.
        // Deliveries to a disabled endpoint wait until it is enabled again.
        let ids: Vec<String> = sqlx::query(
            "SELECT d.id FROM deliveries d
             JOIN endpoints ep ON ep.id = d.endpoint_id
             WHERE ep.enabled = 1
               AND ((d.status = 'pending' AND d.next_attempt_at <= ?)
                 OR (d.status = 'in_flight' AND d.lease_until IS NOT NULL AND d.lease_until <= ?))
             ORDER BY d.next_attempt_at ASC
             LIMIT ?",
        )
        .bind(&now_str)
        .bind(&now_str)
        .bind(i64::try_from(limit).unwrap_or(32))
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|r| r.get("id"))
        .collect();

        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut claimed = Vec::with_capacity(ids.len());
        for deliv_id in ids {
            let updated = sqlx::query(
                "UPDATE deliveries SET status = 'in_flight', lease_until = ?, updated_at = ?
                 WHERE id = ? AND (status = 'pending' OR (status = 'in_flight' AND lease_until <= ?))",
            )
            .bind(&lease_until)
            .bind(&now_str)
            .bind(&deliv_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() == 0 {
                continue;
            }
            let row = sqlx::query(
                "SELECT d.id, d.event_id, d.endpoint_id, d.attempts,
                        e.event_type, e.payload_json,
                        ep.url, ep.primary_secret, ep.secondary_secret, ep.rate_limit_rps
                 FROM deliveries d
                 JOIN events e ON e.id = d.event_id
                 JOIN endpoints ep ON ep.id = d.endpoint_id
                 WHERE d.id = ?",
            )
            .bind(&deliv_id)
            .fetch_one(&mut *tx)
            .await?;
            let attempts_i64: i64 = row.get("attempts");
            claimed.push(ClaimedDelivery {
                id: parse_uuid(&row.get::<String, _>("id")),
                event_id: parse_uuid(&row.get::<String, _>("event_id")),
                endpoint_id: parse_uuid(&row.get::<String, _>("endpoint_id")),
                url: row.get("url"),
                event_type: row.get("event_type"),
                payload_json: row.get("payload_json"),
                primary_secret: row.get("primary_secret"),
                secondary_secret: row.get("secondary_secret"),
                rate_limit_rps: row.get("rate_limit_rps"),
                attempts_done: u32::try_from(attempts_i64.max(0)).unwrap_or(0),
            });
        }
        tx.commit().await?;
        Ok(claimed)
    }

    /// Marks a delivery attempt outcome and records the audit row in `delivery_attempts`.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_attempt(
        &self,
        delivery_id: Uuid,
        attempt_no: u32,
        status_code: Option<u16>,
        latency_ms: u64,
        error: Option<&str>,
        next_status: DeliveryStatus,
        next_attempt_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let _guard = self.write_guard.lock().await;
        let now = Utc::now().to_rfc3339();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO delivery_attempts (delivery_id, attempt_no, status_code, latency_ms, error, attempted_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(delivery_id.to_string())
        .bind(i64::from(attempt_no))
        .bind(status_code.map(i64::from))
        .bind(i64::try_from(latency_ms).unwrap_or(i64::MAX))
        .bind(error)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE deliveries
             SET status = ?, attempts = ?, next_attempt_at = ?, lease_until = NULL, last_error = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(next_status.as_str())
        .bind(i64::from(attempt_no))
        .bind(next_attempt_at.to_rfc3339())
        .bind(error)
        .bind(&now)
        .bind(delivery_id.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reschedules a delivery without consuming an attempt (used by circuit breakers / rate limits).
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn defer_delivery(
        &self,
        delivery_id: Uuid,
        next_attempt_at: DateTime<Utc>,
        reason: &str,
    ) -> Result<(), StoreError> {
        let _guard = self.write_guard.lock().await;
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE deliveries
             SET status = 'pending', next_attempt_at = ?, lease_until = NULL, last_error = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(next_attempt_at.to_rfc3339())
        .bind(reason)
        .bind(&now)
        .bind(delivery_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Lists deliveries filtered optionally by status and endpoint ID.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn list_deliveries(
        &self,
        status: Option<DeliveryStatus>,
        endpoint_id: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<DeliveryView>, StoreError> {
        let status_filter = status.map(|s| s.as_str().to_string());
        let ep_filter = endpoint_id.map(|id| id.to_string());
        let rows = sqlx::query(
            "SELECT d.id, d.event_id, d.endpoint_id, e.event_type, d.status, d.attempts,
                    d.next_attempt_at, d.last_error, d.created_at, d.updated_at
             FROM deliveries d
             JOIN events e ON e.id = d.event_id
             WHERE (? IS NULL OR d.status = ?)
               AND (? IS NULL OR d.endpoint_id = ?)
             ORDER BY d.created_at DESC
             LIMIT ?",
        )
        .bind(status_filter.as_deref())
        .bind(status_filter.as_deref())
        .bind(ep_filter.as_deref())
        .bind(ep_filter.as_deref())
        .bind(i64::try_from(limit).unwrap_or(50))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|r| parse_delivery_row(&r)).collect())
    }

    /// Returns one delivery and its ordered attempt history.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn get_delivery_detail(
        &self,
        id: Uuid,
    ) -> Result<(DeliveryView, Vec<DeliveryAttemptView>), StoreError> {
        let row = sqlx::query(
            "SELECT d.id, d.event_id, d.endpoint_id, e.event_type, d.status, d.attempts,
                    d.next_attempt_at, d.last_error, d.created_at, d.updated_at
             FROM deliveries d
             JOIN events e ON e.id = d.event_id
             WHERE d.id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("delivery {id}")))?;
        let view = parse_delivery_row(&row);

        let attempt_rows = sqlx::query(
            "SELECT attempt_no, status_code, latency_ms, error, attempted_at
             FROM delivery_attempts WHERE delivery_id = ? ORDER BY attempt_no ASC",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let attempts = attempt_rows
            .into_iter()
            .map(|r| DeliveryAttemptView {
                attempt_no: r.get("attempt_no"),
                status_code: r.get("status_code"),
                latency_ms: r.get("latency_ms"),
                error: r.get("error"),
                attempted_at: parse_dt(&r.get::<String, _>("attempted_at")),
            })
            .collect();
        Ok((view, attempts))
    }

    /// Re-queues a delivery (typically from the DLQ) for immediate dispatch.
    ///
    /// # Errors
    /// Returns [`StoreError::NotFound`] if absent.
    pub async fn replay_delivery(&self, id: Uuid) -> Result<(), StoreError> {
        let _guard = self.write_guard.lock().await;
        let now = Utc::now().to_rfc3339();
        let res = sqlx::query(
            "UPDATE deliveries
             SET status = 'pending', attempts = 0, next_attempt_at = ?, lease_until = NULL, updated_at = ?
             WHERE id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound(format!("delivery {id}")));
        }
        Ok(())
    }

    /// Bulk replays all dead-letter deliveries for one endpoint.
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn replay_endpoint_dlq(&self, endpoint_id: Uuid) -> Result<u64, StoreError> {
        let _guard = self.write_guard.lock().await;
        let now = Utc::now().to_rfc3339();
        let res = sqlx::query(
            "UPDATE deliveries
             SET status = 'pending', attempts = 0, next_attempt_at = ?, lease_until = NULL, updated_at = ?
             WHERE endpoint_id = ? AND status = 'dead_letter'",
        )
        .bind(&now)
        .bind(&now)
        .bind(endpoint_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Deletes up to `limit` finished events older than `cutoff`, oldest first, with their
    /// deliveries and attempts. Returns how many events were deleted.
    ///
    /// An event is finished when each of its deliveries succeeded, or when it has none.
    /// It stays while a delivery is waiting, in flight or in the dead-letter queue, and
    /// while a delivery finished after `cutoff` (for example, a replay of an old event).
    ///
    /// # Errors
    /// Returns [`StoreError`] on database failures.
    pub async fn purge_finished_events(
        &self,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let _guard = self.write_guard.lock().await;
        let cutoff = cutoff.to_rfc3339();
        let res = sqlx::query(
            "DELETE FROM events WHERE id IN (
                 SELECT e.id FROM events e
                 WHERE e.created_at < ?
                   AND NOT EXISTS (
                       SELECT 1 FROM deliveries d
                       WHERE d.event_id = e.id
                         AND (d.status <> 'delivered' OR d.updated_at >= ?))
                 ORDER BY e.created_at
                 LIMIT ?)",
        )
        .bind(&cutoff)
        .bind(&cutoff)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}

fn parse_endpoint_row(row: &sqlx::sqlite::SqliteRow) -> Result<EndpointView, StoreError> {
    let types_json: String = row.get("event_types_json");
    let event_types: Vec<String> = serde_json::from_str(&types_json)?;
    let secondary: Option<String> = row.get("secondary_secret");
    let enabled_int: i64 = row.get("enabled");
    Ok(EndpointView {
        id: parse_uuid(&row.get::<String, _>("id")),
        url: row.get("url"),
        description: row.get("description"),
        event_types,
        enabled: enabled_int != 0,
        rotation_active: secondary.is_some(),
        rate_limit_rps: row.get("rate_limit_rps"),
        created_at: parse_dt(&row.get::<String, _>("created_at")),
    })
}

fn parse_delivery_row(row: &sqlx::sqlite::SqliteRow) -> DeliveryView {
    let status_str: String = row.get("status");
    DeliveryView {
        id: parse_uuid(&row.get::<String, _>("id")),
        event_id: parse_uuid(&row.get::<String, _>("event_id")),
        endpoint_id: parse_uuid(&row.get::<String, _>("endpoint_id")),
        event_type: row.get("event_type"),
        status: DeliveryStatus::from_db(&status_str),
        attempts: row.get("attempts"),
        next_attempt_at: parse_dt(&row.get::<String, _>("next_attempt_at")),
        last_error: row.get("last_error"),
        created_at: parse_dt(&row.get::<String, _>("created_at")),
        updated_at: parse_dt(&row.get::<String, _>("updated_at")),
    }
}

fn parse_uuid(s: &str) -> Uuid {
    Uuid::parse_str(s).unwrap_or_default()
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).map_or_else(|_| Utc::now(), |d| d.with_timezone(&Utc))
}
