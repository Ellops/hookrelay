//! Shared domain types for `hookrelay`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Lifecycle state of an outbound webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Waiting to be claimed by a worker after `next_attempt_at`.
    Pending,
    /// Currently leased by a worker performing the HTTP request.
    InFlight,
    /// Successfully accepted with a 2xx HTTP response.
    Delivered,
    /// Exhausted retry budget; requires explicit replay.
    DeadLetter,
}

impl DeliveryStatus {
    /// Canonical lowercase database string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Delivered => "delivered",
            Self::DeadLetter => "dead_letter",
        }
    }

    /// Parses a status value loaded from storage.
    #[must_use]
    pub fn from_db(s: &str) -> Self {
        match s {
            "in_flight" => Self::InFlight,
            "delivered" => Self::Delivered,
            "dead_letter" => Self::DeadLetter,
            _ => Self::Pending,
        }
    }
}

/// Public representation of a registered webhook endpoint (secrets are never returned).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointView {
    /// Endpoint identifier.
    pub id: Uuid,
    /// Target HTTP(S) URL.
    pub url: String,
    /// Optional human-readable label.
    pub description: Option<String>,
    /// Event type filters (`["*"]` subscribes to all events).
    pub event_types: Vec<String>,
    /// Whether this endpoint receives new event fan-outs.
    pub enabled: bool,
    /// Whether a secondary secret is active during key rotation.
    pub rotation_active: bool,
    /// Maximum tokens/sec delivered to this endpoint.
    pub rate_limit_rps: f64,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// One recorded HTTP delivery attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryAttemptView {
    /// Monotonic 1-based attempt number.
    pub attempt_no: i64,
    /// HTTP status code if a response arrived.
    pub status_code: Option<i64>,
    /// Round-trip duration in milliseconds.
    pub latency_ms: i64,
    /// Short error description on failure.
    pub error: Option<String>,
    /// Timestamp when the attempt finished.
    pub attempted_at: DateTime<Utc>,
}

/// Public view of a delivery and its state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryView {
    /// Delivery identifier.
    pub id: Uuid,
    /// Event identifier.
    pub event_id: Uuid,
    /// Endpoint identifier.
    pub endpoint_id: Uuid,
    /// Event type string.
    pub event_type: String,
    /// Current state.
    pub status: DeliveryStatus,
    /// Attempts completed so far.
    pub attempts: i64,
    /// Next scheduled attempt timestamp.
    pub next_attempt_at: DateTime<Utc>,
    /// Last HTTP status or error message.
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}
