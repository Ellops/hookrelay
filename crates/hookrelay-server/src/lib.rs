#![forbid(unsafe_code)]
//! `hookrelay-server`: Axum REST API, SQLite WAL lease store, async Tokio dispatcher,
//! and Prometheus metrics exporter.

pub mod api;
pub mod db;
pub mod dispatcher;
pub mod metrics;
pub mod retention;
