# hookrelay

An async Rust webhook and event delivery engine built with **Axum 0.8**, **Tokio**, **SQLx (SQLite WAL)**, and **rustls**. It handles fan-out, idempotent ingestion, Stripe-style HMAC-SHA256 signing with dual-secret rotation, exponential backoff with jitter, HTTP `Retry-After`, per-endpoint circuit breakers and token-bucket rate limits, SSRF filtering, dead-letter queues (DLQ), replay, and Prometheus `/metrics`.

`#![forbid(unsafe_code)]` across all three crates.

![hookrelay before and after the SQLite write_guard fix: 331.8 vs 550.4 deliveries/s, p50 1,640 ms vs 3.93 ms](docs/bench.png)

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

## Run with Docker

```bash
docker build -t hookrelay .

# Keep this key: every /v1/* request needs it.
export HOOKRELAY_API_KEY=$(openssl rand -hex 32)
echo "$HOOKRELAY_API_KEY"
docker run -d --name hookrelay -p 127.0.0.1:8080:8080 -v hookrelay-data:/data \
  -e HOOKRELAY_API_KEY hookrelay

curl -s http://127.0.0.1:8080/v1/endpoints -H "Authorization: Bearer $HOOKRELAY_API_KEY"
```

The container runs as an ordinary user (uid 10001), keeps its database in `/data`, and does not start without an API key. `docker stop` lets deliveries in progress finish; a delivery can take up to 10 s, so add `-t 15` if you want to wait for all of them. If you mount a host folder instead of a volume, it must be writable by uid 10001. CI builds this image and runs [`scripts/docker-smoke.sh`](scripts/docker-smoke.sh) on it.

To accept connections from other machines, put a TLS proxy in front: hookrelay speaks plain HTTP, so the key would cross the network unencrypted. `/health` and `/metrics` do not ask for the key.

## Receive webhooks

[`examples/receivers`](examples/receivers) has a small receiver for Python ([`receiver.py`](examples/receivers/receiver.py)) and one for Node ([`receiver.mjs`](examples/receivers/receiver.mjs)). Each uses only the standard library, and the `verify` function can be copied into your own service. Three details matter in any language:

- Check the signature over the **raw bytes** of the body. Parsing the JSON and writing it out again breaks it.
- Accept the request if **any** `v1=` value matches. There are two while a secret is being rotated.
- Refuse timestamps more than 5 minutes away from now, and compare signatures in constant time.

Both receivers and the Rust code are tested against the same 20 headers in [`vectors.json`](examples/receivers/vectors.json).

## Settings

| Flag | Variable | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `--bind` | `HOOKRELAY_BIND` | `127.0.0.1:8080` | Address to listen on. |
| `--database-url` | `HOOKRELAY_DATABASE_URL` | `sqlite://hookrelay.sqlite` | SQLite file, created if missing. |
| `--api-key` | `HOOKRELAY_API_KEY` | none | Bearer token for `/v1/*`. Required unless `--bind` is a loopback address. |
| `--retention-days` | `HOOKRELAY_RETENTION_DAYS` | `30` | Days to keep an event after all its deliveries succeeded. `0` keeps everything. |
| `--allow-private-targets` | `HOOKRELAY_ALLOW_PRIVATE_TARGETS` | off | Allow webhook URLs on loopback and private addresses (development only). |
| `--concurrency` | | `16` | Deliveries in progress at the same time. |
| `--max-attempts` | | `6` | Attempts before a delivery goes to the dead-letter queue. |

## REST API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness check (`status`, `version`). |
| `GET` | `/metrics` | Prometheus text exposition (`hookrelay_events_ingested_total`, `hookrelay_deliveries_total`, `hookrelay_circuit_open_total`, `hookrelay_rate_limited_total`, `hookrelay_events_purged_total`, latency histogram). |
| `POST` / `GET` | `/v1/endpoints` | Register or list endpoints (secrets never returned on `GET`). |
| `GET` / `PATCH` / `DELETE` | `/v1/endpoints/{id}` | Inspect, update (`description`, `event_types`, `enabled`, `rate_limit_rps`), or delete. Disabling pauses the endpoint's deliveries, retries included; they resume when it is enabled again. |
| `POST` | `/v1/endpoints/{id}/rotate-secret` | Rotate signing secret (`keep_previous` emits dual `v1=` tags). |
| `POST` | `/v1/endpoints/{id}/replay-dlq` | Bulk re-queue all `dead_letter` deliveries for an endpoint. |
| `POST` | `/v1/events` | Ingest and fan out an event atomically (`Idempotency-Key` supported). |
| `GET` | `/v1/deliveries` | Filter deliveries by `?status=` and `?endpoint_id=`. |
| `GET` | `/v1/deliveries/{id}` | Delivery status plus ordered `attempts_history`. |
| `POST` | `/v1/deliveries/{id}/replay` | Re-queue one delivery immediately. |

## Measured Performance

Measured on Windows 11 (AMD64), Ryzen 3 3200G, on 2026-12-23 with `hookrelay bench`: loopback HTTP, SQLite WAL persistence, and every signature verified by the receiver. Each figure is the median of 7 runs. The bench ingests events one at a time and sets the endpoint's rate limit to 100,000/s, so the rate is set by SQLite commits (about 2 ms each), not by the dispatcher, and latency runs from ingest to receipt. Other load on the PC moves the rate a lot: on 2026-12-22, single runs ranged from about 380/s to 570/s. Full before/after analysis is in [`bench/results.md`](bench/results.md).

| Events | Concurrency | HMAC Verified | Total Time | Deliveries/s | p50 | p95 | p99 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16 | 1,000 / 1,000 | 1,981.3 ms | **504.7/s** | **4.35 ms** | 11.46 ms | 15.02 ms | 31.49 ms |
| 2,000 | 32 | 2,000 / 2,000 | 4,054.8 ms | **493.2/s** | **4.37 ms** | 7.35 ms | 14.95 ms | 27.75 ms |

The two indexes behind the retention cleanup cost about 5% of this rate: the version without them gave `533.3/s` and `519.6/s` in the same session.

Serializing SQLite writes with an in-process `write_guard` removed the `SQLITE_BUSY` errors found in the first benchmark run (414 "database is locked" errors in one 2,000-event run of the prototype). Measured against that prototype on 2026-12-22 (the chart above), throughput went from `331.8/s` to `550.4/s` and `p50` latency from `1,639.67 ms` to `3.93 ms`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Covers unit tests, `proptest` signature tamper & backoff bounds properties, SSRF blocking (including names that resolve to private addresses), `Retry-After` retries, dual-secret rotation, idempotent event deduplication, DLQ routing & bulk replay, Prometheus metric output, a burst above an endpoint's rate limit, a rate limit changed with `PATCH`, pausing a disabled endpoint, what the retention cleanup deletes and keeps, a clean stop on SIGTERM (Unix), and the signature vectors shared with the example receivers. The delivery tests run the server with a deadline, so a hang fails the test instead of blocking `cargo test`.

## Limits

- **Single-node SQLite backend:** `write_guard` prevents `SQLITE_BUSY` inside one process. Multi-replica horizontal scaling would require migrating the store trait to PostgreSQL (`FOR UPDATE SKIP LOCKED`).
- **SSRF checks and proxies:** registration rejects private, loopback and metadata IP literals and `localhost`/`.local`/`.internal` names, and the dispatcher checks every address a host resolves to before connecting, so a public name that points (or is later pointed) at `127.0.0.1` or `169.254.169.254` is refused. If outbound traffic goes through an HTTP proxy (`HTTP_PROXY`/`HTTPS_PROXY`), the proxy resolves the names instead, and the check has to happen there.
- **Retention:** a cleanup runs at start-up and every hour. It deletes events older than `--retention-days` whose deliveries all succeeded (or that had no subscriber), together with their attempts and idempotency key, so a key sent again after that counts as a new event. Events with a waiting or dead-letter delivery are kept until you replay them or delete the endpoint. SQLite reuses the freed space but does not shrink the file; `VACUUM` does.
- **Exact event-type matching:** Subscriptions support exact names and `"*"` (wildcard prefix patterns like `order.*` are not yet expanded).
- **Plaintext secrets at rest:** Signing secrets are stored in SQLite so the server can compute HMAC tags; encrypt the DB volume or back secrets with KMS in regulated deployments.
- **At-least-once delivery:** If the process crashes after an HTTP 2xx response arrives and before the SQLite commit completes, the expired lease will re-deliver the event. Receivers should deduplicate using `X-HookRelay-Delivery-Id`.

## License

[MIT](LICENSE)
