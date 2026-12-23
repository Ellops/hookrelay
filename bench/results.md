# Measured Benchmarks — `hookrelay`

Measured on Windows 11 (AMD64), Ryzen 3 3200G, with release builds of `hookrelay bench`: end-to-end over loopback HTTP, SQLite WAL persistence, and HMAC-SHA256 signing plus verification on every delivery. Each figure is a median, with the builds being compared run alternately: 7 runs on 2026-12-23 for the current code, 5 runs on 2026-12-22 for the write_guard comparison.

## What the bench measures

The bench ingests events one at a time, each in its own SQLite transaction, while the dispatcher delivers them to a local receiver. Ingestion takes about 99.7% of the wall time (about 2 ms per event here), so "deliveries per second" is bounded by SQLite commits, not by the dispatcher: 99% of deliveries land within about 15 ms of their event (the slowest within 29 ms). The bench sets the endpoint's rate limit to 100,000/s, so rate limiting is not exercised here; the server tests cover it.

Other load on the PC moves these numbers a lot. Single 2,000-event runs on 2026-12-22 ranged from about 380/s to 570/s.

## Current code

| Events | Concurrency | Received | HMAC Verified | Total Time | Deliveries/s | p50 | p95 | p99 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16 | 1,000 | 1,000 (100%) | 1,981.3 ms | **504.7/s** | **4.35 ms** | 11.46 ms | 15.02 ms | 31.49 ms |
| 2,000 | 32 | 2,000 | 2,000 (100%) | 4,054.8 ms | **493.2/s** | **4.37 ms** | 7.35 ms | 14.95 ms | 27.75 ms |

The two indexes that the retention cleanup needs cost about 5%: the commit before the API key and retention changes (`6823817`) gave 533.3/s and 519.6/s for the same two rows in the same session. The earlier fixes (lock handling, the address check, disabled endpoints, rate-limit changes) cost nothing measurable on 2026-12-22.

## Retention cleanup

One run on 2026-12-23 with a 51 MB database holding 50,000 delivered events older than 30 days, and one client sending new events one after another:

| | New events accepted | p50 | p95 | Max |
| :--- | ---: | ---: | ---: | ---: |
| During the first cleanup (16.9 s, all 50,000 deleted) | 490 | 18.5 ms | 79.2 ms | 218.5 ms |
| After it | 300 | 0.8 ms | 1.0 ms | 12.1 ms |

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
