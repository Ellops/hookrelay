//! Axum 0.8 REST API for `hookrelay`: endpoints, secret rotation, idempotent event fan-out,
//! delivery inspection, DLQ replay, health check, and Prometheus metrics.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hookrelay_core::models::{DeliveryAttemptView, DeliveryStatus, DeliveryView, EndpointView};
use hookrelay_core::ssrf::validate_target_url;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::db::{Store, StoreError};
use crate::metrics::Metrics;

/// Shared application state wired into Axum handlers.
#[derive(Clone)]
pub struct AppState {
    /// Persistence layer.
    pub store: Store,
    /// Prometheus counters & latency histogram.
    pub metrics: Arc<Metrics>,
    /// Allow localhost/private endpoint URLs (strictly for local dev / automated tests).
    pub allow_private_targets: bool,
    /// Optional Bearer API key protecting `/v1/*` routes.
    pub api_key: Option<String>,
}

/// Builds the full `hookrelay` Axum router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/endpoints", post(create_endpoint).get(list_endpoints))
        .route(
            "/v1/endpoints/{id}",
            get(get_endpoint)
                .patch(update_endpoint)
                .delete(delete_endpoint),
        )
        .route("/v1/endpoints/{id}/rotate-secret", post(rotate_secret))
        .route("/v1/endpoints/{id}/replay-dlq", post(replay_dlq))
        .route("/v1/events", post(ingest_event))
        .route("/v1/deliveries", get(list_deliveries))
        .route("/v1/deliveries/{id}", get(get_delivery))
        .route("/v1/deliveries/{id}/replay", post(replay_delivery))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(m) => Self::new(StatusCode::NOT_FOUND, m),
            other => Self::new(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

/// `true` if `authorization` is `Bearer <expected>`, compared in constant time so the
/// response time does not reveal how much of a guessed key was right.
fn bearer_matches(expected: &str, authorization: Option<&str>) -> bool {
    authorization
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|supplied| bool::from(supplied.as_bytes().ct_eq(expected.as_bytes())))
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = state.api_key.as_deref() else {
        return Ok(());
    };
    let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
    if bearer_matches(expected, authorization) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token",
        ))
    }
}

fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("whsec_{}", hex::encode(bytes))
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
}

#[derive(Debug, Deserialize)]
struct CreateEndpointReq {
    url: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_event_types")]
    event_types: Vec<String>,
    #[serde(default = "default_rate_limit")]
    rate_limit_rps: f64,
}

fn default_event_types() -> Vec<String> {
    vec!["*".to_string()]
}

const fn default_rate_limit() -> f64 {
    25.0
}

#[derive(Debug, Serialize)]
struct CreateEndpointResp {
    #[serde(flatten)]
    endpoint: EndpointView,
    signing_secret: String,
}

async fn create_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateEndpointReq>,
) -> Result<(StatusCode, Json<CreateEndpointResp>), ApiError> {
    check_auth(&state, &headers)?;
    validate_target_url(&req.url, state.allow_private_targets)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    if req.event_types.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "event_types must contain at least one pattern",
        ));
    }
    if !(req.rate_limit_rps.is_finite() && req.rate_limit_rps >= 0.1) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "rate_limit_rps must be >= 0.1",
        ));
    }
    let secret = generate_secret();
    let endpoint = state
        .store
        .create_endpoint(
            &req.url,
            req.description.as_deref(),
            &req.event_types,
            &secret,
            req.rate_limit_rps,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateEndpointResp {
            endpoint,
            signing_secret: secret,
        }),
    ))
}

async fn list_endpoints(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<EndpointView>>, ApiError> {
    check_auth(&state, &headers)?;
    Ok(Json(state.store.list_endpoints().await?))
}

async fn get_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<EndpointView>, ApiError> {
    check_auth(&state, &headers)?;
    Ok(Json(state.store.get_endpoint(id).await?))
}

#[derive(Debug, Deserialize)]
struct UpdateEndpointReq {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    event_types: Option<Vec<String>>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    rate_limit_rps: Option<f64>,
}

async fn update_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateEndpointReq>,
) -> Result<Json<EndpointView>, ApiError> {
    check_auth(&state, &headers)?;
    let updated = state
        .store
        .update_endpoint(
            id,
            req.description,
            req.event_types,
            req.enabled,
            req.rate_limit_rps,
        )
        .await?;
    Ok(Json(updated))
}

async fn delete_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    check_auth(&state, &headers)?;
    state.store.delete_endpoint(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
struct RotateSecretReq {
    #[serde(default = "default_true")]
    keep_previous: bool,
}

const fn default_true() -> bool {
    true
}

async fn rotate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<RotateSecretReq>>,
) -> Result<Json<CreateEndpointResp>, ApiError> {
    check_auth(&state, &headers)?;
    let keep = body.is_none_or(|Json(b)| b.keep_previous);
    let new_secret = generate_secret();
    let endpoint = state.store.rotate_secret(id, &new_secret, keep).await?;
    Ok(Json(CreateEndpointResp {
        endpoint,
        signing_secret: new_secret,
    }))
}

#[derive(Debug, Deserialize)]
struct IngestEventReq {
    event_type: String,
    payload: Value,
}

#[derive(Debug, Serialize)]
struct IngestEventResp {
    event_id: Uuid,
    deliveries_queued: usize,
    deduplicated: bool,
}

async fn ingest_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IngestEventReq>,
) -> Result<(StatusCode, Json<IngestEventResp>), ApiError> {
    check_auth(&state, &headers)?;
    if req.event_type.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "event_type must not be empty",
        ));
    }
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let payload_json = serde_json::to_string(&req.payload)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;

    let (event_id, queued, deduplicated) = state
        .store
        .ingest_event(req.event_type.trim(), &payload_json, idem_key)
        .await?;
    if deduplicated {
        state
            .metrics
            .idempotent_hits
            .fetch_add(1, Ordering::Relaxed);
    } else {
        state
            .metrics
            .events_ingested
            .fetch_add(1, Ordering::Relaxed);
    }
    let status = if deduplicated {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((
        status,
        Json(IngestEventResp {
            event_id,
            deliveries_queued: queued,
            deduplicated,
        }),
    ))
}

#[derive(Debug, Deserialize)]
struct ListDeliveriesQuery {
    status: Option<String>,
    endpoint_id: Option<Uuid>,
    #[serde(default = "default_limit")]
    limit: usize,
}

const fn default_limit() -> usize {
    50
}

async fn list_deliveries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListDeliveriesQuery>,
) -> Result<Json<Vec<DeliveryView>>, ApiError> {
    check_auth(&state, &headers)?;
    let status = q.status.as_deref().map(DeliveryStatus::from_db);
    let clamped = q.limit.clamp(1, 500);
    Ok(Json(
        state
            .store
            .list_deliveries(status, q.endpoint_id, clamped)
            .await?,
    ))
}

#[derive(Debug, Serialize)]
struct DeliveryDetailResp {
    #[serde(flatten)]
    delivery: DeliveryView,
    attempts_history: Vec<DeliveryAttemptView>,
}

async fn get_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<DeliveryDetailResp>, ApiError> {
    check_auth(&state, &headers)?;
    let (delivery, attempts_history) = state.store.get_delivery_detail(id).await?;
    Ok(Json(DeliveryDetailResp {
        delivery,
        attempts_history,
    }))
}

async fn replay_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    check_auth(&state, &headers)?;
    state.store.replay_delivery(id).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn replay_dlq(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_auth(&state, &headers)?;
    let replayed = state.store.replay_endpoint_dlq(id).await?;
    Ok(Json(serde_json::json!({ "replayed": replayed })))
}

#[cfg(test)]
mod tests {
    use super::bearer_matches;

    #[test]
    fn bearer_token_must_match_exactly() {
        assert!(bearer_matches("dev-secret", Some("Bearer dev-secret")));
        for header in [
            None,
            Some(""),
            Some("dev-secret"),
            Some("Bearer "),
            Some("Bearer dev-secre"),
            Some("Bearer dev-secret2"),
            Some("Bearer Dev-secret"),
            Some("bearer dev-secret"),
        ] {
            assert!(
                !bearer_matches("dev-secret", header),
                "{header:?} was accepted"
            );
        }
    }
}
