//! What the retention cleanup deletes and, more importantly, what it keeps.

use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use hookrelay_core::models::DeliveryStatus;
use hookrelay_server::db::Store;
use hookrelay_server::metrics::Metrics;
use hookrelay_server::retention::{purge_expired, run_retention, RetentionConfig};
use sqlx::SqlitePool;
use tokio::sync::watch;
use uuid::Uuid;

struct Db {
    store: Store,
    /// Second connection to the same file, to change dates and count rows.
    raw: SqlitePool,
    _dir: tempfile::TempDir,
}

async fn open() -> Db {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", dir.path().join("retention.sqlite").display());
    let store = Store::connect(&url, 2).await.unwrap();
    let raw = SqlitePool::connect(&url).await.unwrap();
    Db {
        store,
        raw,
        _dir: dir,
    }
}

impl Db {
    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(&self.raw)
            .await
            .unwrap()
    }

    /// Ingests an event of type `kind` and returns it with its delivery, if it has one.
    async fn event(&self, kind: &str) -> (Uuid, Option<Uuid>) {
        let (event, _, _) = self.store.ingest_event(kind, "{}", None).await.unwrap();
        let list = self.store.list_deliveries(None, None, 500).await.unwrap();
        let delivery = list.iter().find(|d| d.event_id == event).map(|d| d.id);
        (event, delivery)
    }

    async fn finish(&self, delivery: Uuid, status: DeliveryStatus) {
        self.store
            .record_attempt(delivery, 1, Some(200), 5, None, status, Utc::now())
            .await
            .unwrap();
    }

    /// Moves an event and its deliveries `days` into the past.
    async fn age(&self, event: Uuid, days: i64) {
        let then = (Utc::now() - ChronoDuration::days(days)).to_rfc3339();
        for sql in [
            "UPDATE events SET created_at = ? WHERE id = ?",
            "UPDATE deliveries SET updated_at = ? WHERE event_id = ?",
        ] {
            sqlx::query(sql)
                .bind(&then)
                .bind(event.to_string())
                .execute(&self.raw)
                .await
                .unwrap();
        }
    }

    async fn events_left(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT id FROM events")
            .fetch_all(&self.raw)
            .await
            .unwrap()
    }
}

async fn endpoint(store: &Store, kinds: &[&str]) {
    let kinds: Vec<String> = kinds.iter().map(ToString::to_string).collect();
    store
        .create_endpoint("https://example.com/hook", None, &kinds, "whsec_test", 25.0)
        .await
        .unwrap();
}

#[tokio::test]
async fn only_old_events_with_nothing_left_to_do_are_deleted() {
    let db = open().await;
    endpoint(&db.store, &["t", "two"]).await;
    endpoint(&db.store, &["two"]).await;

    let (old_done, d) = db.event("t").await;
    db.finish(d.unwrap(), DeliveryStatus::Delivered).await;
    db.age(old_done, 31).await;
    let (old_unsubscribed, none) = db.event("nobody.listens").await;
    assert!(none.is_none());
    db.age(old_unsubscribed, 31).await;

    let (recent_done, d) = db.event("t").await;
    db.finish(d.unwrap(), DeliveryStatus::Delivered).await;
    db.age(recent_done, 29).await;
    let (old_waiting, _) = db.event("t").await;
    db.age(old_waiting, 31).await;
    let (old_dead, d) = db.event("t").await;
    db.finish(d.unwrap(), DeliveryStatus::DeadLetter).await;
    db.age(old_dead, 31).await;
    // One of its two deliveries succeeded; the other is still waiting.
    let (old_half_done, d) = db.event("two").await;
    db.finish(d.unwrap(), DeliveryStatus::Delivered).await;
    db.age(old_half_done, 31).await;
    // An old event that was replayed and delivered again just now.
    let (old_replayed, d) = db.event("t").await;
    db.age(old_replayed, 31).await;
    db.finish(d.unwrap(), DeliveryStatus::Delivered).await;

    let metrics = Metrics::new();
    let deleted = purge_expired(&db.store, &metrics, &RetentionConfig::days(30))
        .await
        .unwrap();

    let left = db.events_left().await;
    for (name, id) in [
        ("delivered 29 days ago", recent_done),
        ("still waiting", old_waiting),
        ("dead-lettered", old_dead),
        ("delivered to one of two endpoints", old_half_done),
        ("replayed just now", old_replayed),
    ] {
        assert!(left.contains(&id.to_string()), "deleted an event {name}");
    }
    assert_eq!(left.len(), 5, "an old finished event was kept");
    assert_eq!(deleted, 2);
    // The deleted event's delivery and attempt went with it.
    assert_eq!(db.count("deliveries").await, 6);
    assert_eq!(db.count("delivery_attempts").await, 4);
}

#[tokio::test]
async fn a_purged_idempotency_key_can_be_used_again() {
    let db = open().await;
    let (first, _, _) = db.store.ingest_event("t", "{}", Some("k")).await.unwrap();
    let (_, _, duplicate) = db.store.ingest_event("t", "{}", Some("k")).await.unwrap();
    assert!(duplicate);

    db.age(first, 31).await;
    purge_expired(&db.store, &Metrics::new(), &RetentionConfig::days(30))
        .await
        .unwrap();
    let (second, _, duplicate) = db.store.ingest_event("t", "{}", Some("k")).await.unwrap();
    assert!(!duplicate);
    assert_ne!(first, second);
}

#[tokio::test]
async fn the_cleanup_repeats_works_in_batches_and_stops_on_shutdown() {
    let db = open().await;
    let metrics = Arc::new(Metrics::new());
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(run_retention(
        db.store.clone(),
        metrics.clone(),
        RetentionConfig {
            interval: Duration::from_millis(50),
            batch_size: 10,
            ..RetentionConfig::days(30)
        },
        rx,
    ));
    for round in 1..=2 {
        for _ in 0..25 {
            let (id, _) = db.event("nobody.listens").await;
            db.age(id, 31).await;
        }
        for _ in 0..200 {
            if db.count("events").await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(db.count("events").await, 0, "round {round}");
    }
    let text = metrics.render_prometheus();
    assert!(
        text.contains("\nhookrelay_events_purged_total 50\n"),
        "{text}"
    );

    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the cleanup did not stop")
        .unwrap();
}
