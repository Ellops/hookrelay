# hookrelay

An async Rust webhook and event delivery engine built with **Axum 0.8**, **Tokio**, **SQLx (SQLite WAL)**, and **rustls**. It handles fan-out, idempotent ingestion, Stripe-style HMAC-SHA256 signing with dual-secret rotation, exponential backoff with jitter, HTTP `Retry-After`, per-endpoint circuit breakers and token-bucket rate limits, SSRF filtering, dead-letter queues (DLQ), replay, and Prometheus `/metrics`.

`#![forbid(unsafe_code)]` across all three crates.

![hookrelay before and after SQLite write_guard fix showing 561.7 deliveries/s and 3.89 ms p50 latency](docs/bench.png)

*Regenerate the chart with `python bench/plot.py`.*

## Architecture

```mermaid
flowchart LR
    APP["Producer Service"] -->|"POST /v1/events<br/>(Idempotency-Key)"| API["Axum 0.8 REST API"]
    API -->|"Atomic fan-out tx"| DB[("SQLite WAL<br/>(events, deliveries, attempts)")]
    DB -->|"Lease claim (write_guard)"| DISP["Tokio Dispatcher Pool<br/>(Bounded Semaphore)"]
    DISP -->|"Check state"| CB["Circuit Breaker &<br/>Token Bucket"]
    CB -->|"POST + X-HookRelay-Signature<br/>(t=...,v1=...,v1=...)"| TARGET["Subscriber Webhook"]
    TARGET -->|"2xx OK / 5xx + Retry-After"| DB
    DISP -->|"Max attempts exceeded"| DLQ["Dead-Letter Queue<br/>(POST /replay-dlq)"]
    API -->|"GET /metrics"| PROM["Prometheus / OpenMetrics"]
```

## Quickstart

```bash
cargo build --release -j 2 --bin hookrelay

# Start the server (set HOOKRELAY_ALLOW_PRIVATE_TARGETS=1 only for local dev)
HOOKRELAY_API_KEY=dev-secret HOOKRELAY_ALLOW_PRIVATE_TARGETS=1 \
  hookrelay serve --bind 127.0.0.1:8080 --database-url sqlite://hookrelay.sqlite
```

Register an endpoint, ingest an event with an idempotency key, and inspect deliveries:

```bash
# 1. Create a webhook endpoint (returns its signing_secret once)
curl -s -X POST http://127.0.0.1:8080/v1/endpoints \
  -H "Authorization: Bearer dev-secret" -H "Content-Type: application/json" \
  -d '{"url":"http://127.0.0.1:9999/hook","event_types":["order.paid"]}'

# 2. Ingest an event (repeating Idempotency-Key deduplicates atomically)
curl -s -X POST http://127.0.0.1:8080/v1/events \
  -H "Authorization: Bearer dev-secret" -H "Idempotency-Key: ord-1001" \
  -H "Content-Type: application/json" \
  -d '{"event_type":"order.paid","payload":{"order_id":"ord-1001","cents":4900}}'

# 3. Rotate the signing secret with zero downtime (emits both v1= signatures)
curl -s -X POST http://127.0.0.1:8080/v1/endpoints/<id>/rotate-secret \
  -H "Authorization: Bearer dev-secret" -H "Content-Type: application/json" \
  -d '{"keep_previous":true}'

# 4. Verify a received signature locally
hookrelay verify-sig --secret whsec_... --header "t=...,v1=..." --payload-file body.json
```

## REST API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness check (`status`, `version`). |
| `GET` | `/metrics` | Prometheus text exposition (`hookrelay_events_ingested_total`, `hookrelay_deliveries_total`, `hookrelay_circuit_open_total`, `hookrelay_rate_limited_total`, latency histogram). |
| `POST` / `GET` | `/v1/endpoints` | Register or list endpoints (secrets never returned on `GET`). |
| `GET` / `PATCH` / `DELETE` | `/v1/endpoints/{id}` | Inspect, update (`description`, `event_types`, `enabled`, `rate_limit_rps`), or delete. Disabling pauses the endpoint's deliveries, retries included; they resume when it is enabled again. |
| `POST` | `/v1/endpoints/{id}/rotate-secret` | Rotate signing secret (`keep_previous` emits dual `v1=` tags). |
| `POST` | `/v1/endpoints/{id}/replay-dlq` | Bulk re-queue all `dead_letter` deliveries for an endpoint. |
| `POST` | `/v1/events` | Ingest and fan out an event atomically (`Idempotency-Key` supported). |
| `GET` | `/v1/deliveries` | Filter deliveries by `?status=` and `?endpoint_id=`. |
| `GET` | `/v1/deliveries/{id}` | Delivery status plus ordered `attempts_history`. |
| `POST` | `/v1/deliveries/{id}/replay` | Re-queue one delivery immediately. |

## Measured Performance

Measured on Windows 11 (AMD64) using `hookrelay bench` over loopback HTTP with SQLite WAL persistence and 100% HMAC-SHA256 verification on the receiver side. Full before/after analysis is in [`bench/results.md`](bench/results.md).

| Events | Concurrency | HMAC Verified | Total Time | Deliveries/s | p50 | p95 | p99 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16 | 1,000 / 1,000 | 1,771.8 ms | **564.4/s** | **3.88 ms** | 11.38 ms | 15.79 ms | 26.97 ms |
| 2,000 | 32 | 2,000 / 2,000 | 3,560.4 ms | **561.7/s** | **3.89 ms** | 10.25 ms | 14.58 ms | 33.83 ms |

Serializing SQLite writes via an in-process `write_guard` eliminated `SQLITE_BUSY` upgrade deadlocks discovered during the initial benchmark run, lifting throughput from `329.4/s` to `561.7/s` and cutting `p50` end-to-end latency from `2,113.94 ms` to `3.89 ms`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Covers unit tests, `proptest` signature tamper & backoff bounds properties, SSRF blocking, `Retry-After` retries, dual-secret rotation, idempotent event deduplication, DLQ routing & bulk replay, and Prometheus metric output.

## Limits

- **Single-node SQLite backend:** `write_guard` prevents `SQLITE_BUSY` inside one process. Multi-replica horizontal scaling would require migrating the store trait to PostgreSQL (`FOR UPDATE SKIP LOCKED`).
- **SSRF checks and proxies:** registration rejects private, loopback and metadata IP literals and `localhost`/`.local`/`.internal` names, and the dispatcher checks every address a host resolves to before connecting, so a public name that points (or is later pointed) at `127.0.0.1` or `169.254.169.254` is refused. If outbound traffic goes through an HTTP proxy (`HTTP_PROXY`/`HTTPS_PROXY`), the proxy resolves the names instead, and the check has to happen there.
- **Exact event-type matching:** Subscriptions support exact names and `"*"` (wildcard prefix patterns like `order.*` are not yet expanded).
- **Plaintext secrets at rest:** Signing secrets are stored in SQLite so the server can compute HMAC tags; encrypt the DB volume or back secrets with KMS in regulated deployments.
- **At-least-once delivery:** If the process crashes after an HTTP 2xx response arrives and before the SQLite commit completes, the expired lease will re-deliver the event. Receivers should deduplicate using `X-HookRelay-Delivery-Id`.

## License

[MIT](LICENSE)
