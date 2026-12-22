# Measured Benchmarks — `hookrelay`

Measured on Windows 11 (AMD64), Ryzen 3 3200G, on 2026-12-22, with release builds of `hookrelay bench`: end-to-end over loopback HTTP, SQLite WAL persistence, and HMAC-SHA256 signing plus verification on every delivery. Each figure is the median of 5 runs, with the builds being compared run alternately.

## What the bench measures

The bench ingests events one at a time, each in its own SQLite transaction, while the dispatcher delivers them to a local receiver. Ingestion takes about 99.7% of the wall time (about 1.8 ms per event here), so "deliveries per second" is bounded by SQLite commits, not by the dispatcher: 99% of deliveries land within about 15 ms of their event (the slowest within 29 ms). The bench sets the endpoint's rate limit to 100,000/s, so rate limiting is not exercised here; the server tests cover it.

Other load on the PC moves these numbers a lot. Single 2,000-event runs on the same day ranged from about 380/s to 570/s.

## Current code

| Events | Concurrency | Received | HMAC Verified | Total Time | Deliveries/s | p50 | p95 | p99 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16 | 1,000 | 1,000 (100%) | 1,783.7 ms | **560.6/s** | **3.89 ms** | 11.43 ms | 22.79 ms | 37.98 ms |
| 2,000 | 32 | 2,000 | 2,000 (100%) | 3,633.5 ms | **550.4/s** | **3.93 ms** | 9.81 ms | 15.13 ms | 28.94 ms |

The fixes since 0.1.0 (lock handling, the address check, disabled endpoints, rate-limit changes) cost nothing measurable: the 0.1.0 build gave 549.7/s and 552.7/s for the same two rows in the same session.

## Why the write_guard fix mattered (`2,000 @ 32`)

The first prototype let several SQLite connections start `DEFERRED` transactions and upgrade them to writes at the same time, which fails with `SQLITE_BUSY` ("database is locked", code 5). Serializing writes in the process with `write_guard`, plus `synchronous=NORMAL`, fixed it. Both sides re-measured on 2026-12-22 (the prototype is the commit before the fix):

| Metric (`2,000 @ 32`) | Before fix | After fix |
| :--- | ---: | ---: |
| Deliveries/s | 331.8/s | **550.4/s** |
| p50 end-to-end latency | 1,639.67 ms | **3.93 ms** |
| p95 end-to-end latency | 2,833.33 ms | **9.81 ms** |
| p99 end-to-end latency | 2,844.68 ms | **15.13 ms** |
| "database is locked" errors logged (one run) | 414 | **0** |

Reproduce with:

```bash
cargo build --release -j 2 --bin hookrelay
hookrelay bench --events 1000 --concurrency 16
hookrelay bench --events 2000 --concurrency 32
```
