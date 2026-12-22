# Measured Benchmarks — `hookrelay`

Measured on Windows 11 (AMD64), release build (`hookrelay bench`), end-to-end over loopback HTTP with SQLite WAL persistence and full HMAC-SHA256 signing + verification on every delivery.

## After serializing SQLite write transactions (`write_guard` + `synchronous=NORMAL`)

| Events | Concurrency | Received | HMAC Verified | Ingest Time | Total Time | Deliveries/s | p50 | p95 | p99 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16 | 1,000 | 1,000 (100%) | 1,757.7 ms | 1,771.8 ms | **564.4/s** | **3.88 ms** | 11.38 ms | 15.79 ms | 26.97 ms |
| 2,000 | 32 | 2,000 | 2,000 (100%) | 3,546.5 ms | 3,560.4 ms | **561.7/s** | **3.89 ms** | 10.25 ms | 14.58 ms | 33.83 ms |

Notice that ingestion accounts for ~99.6% of total wall time (`~1.77 ms` per individual SQLite WAL write transaction on Windows NTFS); all deliveries finish within ~14 ms after the final event is committed.

## Why the fix mattered (real before/after from `2,000 @ 32`)

The initial benchmark run hit SQLite `DEFERRED` transaction upgrade deadlocks (`SQLITE_BUSY`, code 5 / 517) across concurrent worker connections:

| Metric (`2,000 @ 32`) | Before fix | After fix |
| :--- | ---: | ---: |
| Deliveries/s | 329.4/s | **561.7/s** |
| p50 end-to-end latency | 2,113.94 ms | **3.89 ms** |
| p95 end-to-end latency | 2,855.86 ms | **10.25 ms** |
| p99 end-to-end latency | 2,904.68 ms | **14.58 ms** |
| `SQLITE_BUSY` errors | frequent | **0** |

Reproduce with:

```bash
cargo build --release -j 2 --bin hookrelay
hookrelay bench --events 1000 --concurrency 16
hookrelay bench --events 2000 --concurrency 32
```
