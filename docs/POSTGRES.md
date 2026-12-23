# Postgres / AlloyDB shadow proxy

This document covers the pgwire path. For the MySQL / StarRocks path see the top-level [README](../README.md).

## What it does

A pgwire-aware TCP proxy that:

- Accepts client connections on `:5432`.
- Opens a TCP connection to a single primary AlloyDB / Postgres backend.
- Forwards the startup/auth handshake transparently — no auth termination.
- Inspects each frontend message (`Query`, `Parse`, `Bind`, `Execute`, …), times the request/response round-trip, and emits per-query Prometheus metrics + an optional GCS log entry.
- Mirrors each frontend frame asynchronously to a configured shadow backend (`PgShadowWorker`), with the same filter / sampling controls as the MySQL path. Per-query duration, errors, and bytes are recorded under `target="shadow"`. Duration and bytes compare directly against `target="primary"`; errors do not, because a primary SQL error is relayed and not counted. An ErrorResponse from the shadow counts as one shadow error per ReadyForQuery cycle and is logged with `success=false`, its SQLSTATE and message; the shadow connection is kept.
- Falls back to plain bidirectional `io.Copy` if the connection enters COPY mode (`CopyInResponse` / `CopyOutResponse`), sacrificing per-query timing for that connection.

### TLS

Listener-side and backend-side TLS are **independent** and env-gated:

- **Listener-side TLS termination** (`TLS_ENABLED=true`) — the proxy replies `'S'` to a client `SSLRequest` and wraps the connection in `tls.Server` using the configured cert + key.
- **Backend-side TLS initiation** (`PRIMARY_TLS_ENABLED=true`) — before forwarding any pgwire framing, the proxy sends its own `SSLRequest` to the primary and wraps the connection in `tls.Client`. Required against AlloyDB, whose `pg_hba` refuses plaintext.

A common AlloyDB production posture is `TLS_ENABLED=false` (pgbouncer → proxy stays plaintext within the VPC) and `PRIMARY_TLS_ENABLED=true` (proxy → AlloyDB is TLS). Local development against `docker-compose.pg-tls.yaml` sets both to true to mirror a future cert-fronted deploy.

### Not in scope

- **HA**: single replica only. Fine for staging at our QPS; needs multi-replica + connection-aware LB before customer traffic.

## Environment variables

Selecting the protocol:

| Var | Default | Description |
|---|---|---|
| `PROTOCOL` | `mysql` | Set to `postgres` (or `pg` / `postgresql`) to use the pgwire path. |

Backend / listener (shared with the MySQL path; defaults differ when `PROTOCOL=postgres`):

| Var | Postgres default | Description |
|---|---|---|
| `LISTEN_ADDR` | `:5432` | Where the proxy listens for client connections. |
| `PRIMARY_HOST` | _(required)_ | Primary backend host. |
| `PRIMARY_PORT` | `5432` | Primary backend port. |
| `PRIMARY_USER` | `root` | Currently informational — auth is forwarded transparently. |
| `PRIMARY_PASSWORD` | `""` | Same. Inject from Vault in production deployments. |
| `SHADOW_HOST` | `""` | Shadow backend host. Empty disables shadow mirroring. |
| `SHADOW_PORT` | `5432` | Shadow backend port. |
| `SHADOW_USER` | `root` | Currently informational — auth is forwarded transparently. |
| `SHADOW_PASSWORD` | `""` | Inject from Vault in production deployments. |
| `METRICS_PORT` | `:9090` | HTTP server for `/metrics`, `/health`, `/ready`. |
| `QUERY_LOG_GCS_BUCKET` | `""` | GCS bucket for JSONL query logs. Empty = disabled. |
| `QUERY_LOG_GCS_PREFIX` | `query-logs` | Path prefix within bucket. |
| `QUERY_LOG_FLUSH_INTERVAL_SECONDS` | `120` | Flush interval (or when batch is full). |
| `QUERY_LOG_BATCH_SIZE` | `1000` | Max entries before forced flush. |
| `QUERY_LOG_BUFFER_SIZE` | `10000` | In-memory channel buffer size. |
| `DEBUG_LOG` | `false` | Verbose per-connection traces. Off by default. |
| `SHUTDOWN_DRAIN_TIMEOUT_MS` | `25000` | After SIGTERM/SIGINT, time for open clients to reach ReadyForQuery before they are force-closed. A connection is never closed inside a Parse...Sync pipeline. See the README's [Shutdown](../README.md#shutdown) section. |

Shadow worker tunables (also used by the MySQL path):

| Var | Default | Description |
|---|---|---|
| `SHADOW_QUEUE_SIZE` | `10000` | Bounded queue per client connection. Frames are dropped when full. |
| `SHADOW_READ_TIMEOUT_SECONDS` | `30` | Timeout waiting for the shadow backend to respond. |
| `SHADOW_DRAIN_TIMEOUT_MS` | `60000` | Time allowed to drain pending frames on client disconnect. |

TLS:

| Var | Default | Description |
|---|---|---|
| `TLS_ENABLED` | `false` | Listener-side TLS termination. When true, the proxy presents `TLS_CERT_FILE` to clients. |
| `TLS_CERT_FILE` | `/certs/tls.crt` | Server cert for listener TLS. |
| `TLS_KEY_FILE` | `/certs/tls.key` | Server key for listener TLS. Must be 0600. |
| `PRIMARY_TLS_ENABLED` | `false` | Backend-side TLS initiation. Required against AlloyDB. |
| `PRIMARY_TLS_CA_FILE` | `""` | PEM bundle for verifying the backend cert. Empty = system roots. |
| `PRIMARY_TLS_INSECURE_SKIP_VERIFY` | `false` | Dev only (self-signed). Must be `false` in production. |
| `SHADOW_TLS_ENABLED` | `false` | TLS for the shadow hop (proxy → shadow backend). |
| `SHADOW_TLS_INSECURE` | `false` | Skip cert verification on the shadow hop. Dev/staging only — startup logs a `WARNING` when set to `true`. |
| `SHADOW_TLS_CA_FILE`, `SHADOW_TLS_SERVER_NAME` | `""` | MySQL mode only. No effect in pgwire mode (the shadow cert is verified against `SHADOW_HOST` with system roots); startup logs a `WARNING` when either is set. |

Vault integration for secrets is a deployment concern — the proxy reads plain env vars. Wire `PRIMARY_PASSWORD` / `SHADOW_PASSWORD` from a Vault Agent sidecar or a Kubernetes secret synced from Vault.

## Local testing

```bash
./test-pg-local.sh           # full cycle, tears down on exit
./test-pg-local.sh --keep    # leaves the stack running
./test-pg-local-tls.sh       # both TLS hops enabled
```

The script uses `docker-compose.pg.yaml`, which starts `postgres:15` (primary) and `postgres:18` (shadow) plus the proxy. The proxy listens on `127.0.0.1:5432`; primary and shadow are exposed on `15432` / `25432` so you can `psql` either side directly for comparison.

The compose file uses vanilla `postgres:*` images so you don't need GCP credentials for local testing. To exercise AlloyDB-specific behavior (ColumnarEngine, IndexAdvisor, etc.), swap them for `gcr.io/alloydb-omni/alloydb-omni:*` tags. Wire-protocol behavior is identical between vanilla Postgres and AlloyDB Omni.

## Metrics

pgwire-specific counters:

| Metric | Type | Labels | Notes |
|---|---|---|---|
| `shadow_proxy_pg_commands_total` | counter | `target`, `command` (`Query`, `Parse`, `Bind`, `Execute`, …) | |
| `shadow_proxy_pg_packets_total` | counter | `target` | |
| `shadow_proxy_pg_sticky_stmt_map_resets_total` | counter | _(none)_ | Increments when the sticky-statement filter map is reset out-of-band. **Any non-zero rate indicates a session-coherence anomaly and is worth alerting on.** |

The shared `shadow_proxy_query_duration_seconds`, `shadow_proxy_queries_total`, `shadow_proxy_query_errors_total`, `shadow_proxy_bytes_total{direction}`, and `shadow_proxy_shadow_dropped_total{reason}` metrics are reused for the pgwire path with `target="primary"` and `target="shadow"`. See the README's Metrics section for the full shared list.

## Design decisions worth re-litigating

- **Single-goroutine request/response loop**: simpler and gives accurate per-query timing, but breaks pgwire pipelining (Parse+Bind+Execute+Sync as a single batch is fine because we wait for `ReadyForQuery`; concurrent queries on one connection are not supported but pg drivers don't do that). If we hit a pipelining-heavy workload, revisit with a duplex parser.
- **Hand-rolled wire parser**: ~150 LOC, no `pgproto3` dependency. If the parser grows complex (e.g. when adding SCRAM auth termination), switch to `github.com/jackc/pgx/v5/pgproto3`.
- **COPY fallback**: we lose timing for COPY connections rather than implementing CopyData state-machine handling. cobalt does not use COPY, so this is acceptable for the upgrade-validation use case. Document and revisit if a COPY-heavy caller appears.
- **No auth termination**: keeps the proxy stateless and lets it work with any auth scheme the backend supports (cleartext, MD5, SCRAM, IAM tokens via `cloud-sql-proxy`-injected creds). The cost is that shadow auth needs to be configurable separately — typically shadow-side Vault creds.

## Shadow query filtering and sampling

The shadow worker honors the same `SHADOW_FILTER_MODE` / `SHADOW_FILTER_SQL_OPERATIONS` / `SHADOW_FILTER_PATTERNS` / `SHADOW_SAMPLE_RATE` env vars as the MySQL path, with two pgwire-specific differences:

- **`SHADOW_SAMPLE_RATE` is evaluated once per client connection** (in `PgProxy.startShadowWorker`), not per frame. A per-frame roll under the extended query protocol could drop a `Parse` while letting its matching `Bind`/`Execute` (which carry no `QueryText`) ship to the shadow, breaking the session with `prepared statement S_N does not exist`. One roll per connection sidesteps that entirely. A losing roll increments `shadow_proxy_shadow_filtered_total{reason="sampling"}` once at connection start; the connection then runs primary-only.
- **SQL-operation and pattern filters are sticky by statement name.** When a `Parse` is filtered out, its statement name is recorded for the connection; subsequent `Bind`/`Execute`/`Describe`/`Close` referencing that name are also filtered with `reason="sticky_stmt"`. A `Close('S', name)` clears the sticky entry so a fresh `Parse` with the same name starts cleanly.

| Var | Default | Description |
|---|---|---|
| `SHADOW_FILTER_MODE` | `""` | `include` mirrors only matching queries; `exclude` mirrors everything except matches. Empty disables filtering. |
| `SHADOW_FILTER_SQL_OPERATIONS` | _(empty)_ | Comma-separated operation classes (`SELECT`, `INSERT`, …) — pg's `Query`/`Parse` are matched by their statement text, with comments skipped as on the MySQL path (see the README). Text with a dollar-quoted string (`$$`, `$tag$`) or a nested block comment is split without comment handling; `$1` parameters are unaffected. |
| `SHADOW_FILTER_PATTERNS` | _(empty)_ | Comma-separated regex patterns matched against the full query text. |
| `SHADOW_SAMPLE_RATE` | `1.0` | Fraction of client connections to mirror to the shadow. `0.0` skips all; `1.0` mirrors all. |

Filtered frames are counted under `shadow_proxy_shadow_filtered_total{reason="sql_operation"|"pattern"|"sampling"|"sticky_stmt"}` and (when GCS query logging is enabled) emitted as `target="shadow",filtered=true` log rows so the BigQuery primary↔shadow join stays one-to-one.

## Performance — TLS read path dominates CPU at high concurrency

The cross-cluster bench (3-replica proxy at 2 vCPU each, `pgbench -M extended` sweep 1/8/32/64/128 concurrent clients, both hops TLS-terminated against staging AlloyDB read pools) shows proxy overhead growing with concurrency: roughly **+2 ms at 1c, +20 ms at 32c, +135 ms at 128c** (b−a in the PR write-up). The whole latency distribution shifts together — p50, p90, and p99 grow at the same rate, so it's not a long-tail effect.

A 30 s CPU profile during the 128c run (`/debug/pprof/profile?seconds=30`) attributes ~62% of CPU to the TLS read path:

```
flat  flat%   sum%        cum   cum%
0.75s 20.72% 20.72%      0.75s 20.72%  internal/runtime/syscall/linux.Syscall6
0.70s 19.34% 40.06%      1.48s 40.88%  io.ReadAtLeast
0.62s 17.13% 57.18%      0.78s 21.55%  crypto/tls.(*Conn).Read
0.29s  8.01% 65.19%      1.01s 27.90%  crypto/tls.(*Conn).Write
0.18s  4.97% 70.17%      1.46s 40.33%  main.(*PgProxy).forwardResponseUntilReady
```

This is **not** a hot spot we can micro-optimize away in our code:

- **Not query hashing.** `crypto/md5.Sum` is well below 1% of CPU; the per-message hashing the proxy does for log correlation is in the noise.
- **Not TLS handshakes.** `tls.handshakeContext` is 0.29 s cum (8%). Handshakes amortize across the lifetime of a long-lived client connection — at 128 concurrent connections held open by `pgbench`, there's effectively one handshake per connection over the whole 30 s window.
- **Not the shadow worker.** `PgShadowWorker.processFrame` is 1.7% cumulative; mirroring overhead is sub-noise on the primary path.

It **is** fundamental to Go's `crypto/tls` read path under many concurrent connections: epoll syscalls + the TLS record-layer decrypt loop in `(*Conn).Read`. Real options if this becomes a bottleneck:

- Larger TLS read buffers, or batched reads across goroutines.
- Kernel TLS (`KTLS`) — Linux can offload the record layer to the kernel and remove the userspace `crypto/tls.(*Conn).Read` hop entirely.
- An entirely different transport (`quic-go` etc.) once the workload is settled.

None of these are worth doing speculatively — record the finding here, run the longer-duration replay (≥30 min/cell) before any production-bound decision.
