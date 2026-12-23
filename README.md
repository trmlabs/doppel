# doppel

[![CI](https://github.com/trmlabs/doppel/actions/workflows/ci.yml/badge.svg)](https://github.com/trmlabs/doppel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/trmlabs/doppel)](go.mod)

A wire-protocol-aware proxy that mirrors database traffic from a primary backend to a shadow backend, for upgrade validation, performance comparison, and migration testing.

| Wire protocol | Backends | Default port | Docs |
|---|---|---|---|
| MySQL | StarRocks, MySQL | `3306` | [docs/STARROCKS.md](docs/STARROCKS.md) |
| pgwire | Postgres, AlloyDB | `5432` | [docs/POSTGRES.md](docs/POSTGRES.md) |

Pick the protocol with `PROTOCOL=mysql` (default) or `PROTOCOL=postgres` (aliases: `pg`, `postgresql`).

## Why

Upgrading or migrating a database — StarRocks 3.1 → 3.3, Postgres 15 → 18, an AlloyDB minor — is risky without observing real production traffic against the candidate. Doppel lets you:

- **Compare performance** between versions before cutting over
- **Validate configuration or schema changes** on a shadow cluster with real traffic
- **Catch regressions** by collecting P50/P90/P99 latency on both primary and shadow
- **Record per-query traces** to GCS for offline analysis in BigQuery

The proxy is transparent to clients — they connect to it exactly as they would to the primary. Queries hit the primary synchronously (zero added latency on the critical path) and are mirrored asynchronously to the shadow.

## Quick start

**MySQL / StarRocks** — full deep dive in [docs/STARROCKS.md](docs/STARROCKS.md):

```bash
docker compose -f docker-compose.local.yaml up --build
mysql -h 127.0.0.1 -P 3306 -u root -e "SELECT 1"
```

**Postgres / AlloyDB** — full deep dive in [docs/POSTGRES.md](docs/POSTGRES.md):

```bash
docker compose -f docker-compose.pg.yaml up --build
PGPASSWORD=trmlabs psql "host=127.0.0.1 port=5432 user=postgres dbname=trm" -c "SELECT 1"
```

## Features

- **Wire-protocol aware**: MySQL (StarRocks, MySQL) and pgwire (Postgres, AlloyDB)
- **TLS termination**: MySQL SSL upgrade (STARTTLS) and pgwire SSLRequest, with independent listener-side and backend-side TLS
- **Zero-latency mirroring**: forwards queries to primary synchronously, mirrors to shadow asynchronously
- **1:1 shadow workers** per client with bounded queue (10K frames) and graceful drain
- **Selective shadow mirroring**: include/exclude filters by SQL operation, regex pattern, or per-connection sampling
- **Prometheus metrics**: P50/P90/P95/P99 latency histograms, query counts, error rates, queue depth
- **Query logging**: optional per-query JSONL log to GCS with Hive-style partitioning for BigQuery analysis
- **Transparent to clients**: connect as you would to the primary directly

## Metrics

All metrics use the `shadow_proxy_` prefix. The tables below cover the shared counters; protocol-specific metrics (`shadow_proxy_mysql_*`, `shadow_proxy_pg_*`) are documented in [docs/STARROCKS.md](docs/STARROCKS.md#mysql-specific-metrics) and [docs/POSTGRES.md](docs/POSTGRES.md#metrics).

### Core

| Metric | Description |
|--------|-------------|
| `shadow_proxy_query_duration_seconds` | Query latency histogram (labels: `target=primary\|shadow`) |
| `shadow_proxy_queries_total` | Total query count (labels: `target=primary\|shadow`) |
| `shadow_proxy_query_errors_total` | Total error count (labels: `target=primary\|shadow`). MySQL shadow: write failures and SQL errors (ERR packet) for the commands counted in `shadow_proxy_queries_total`, once per command; read errors and timeouts are logged with `success=false` but not counted here (timeouts are in `shadow_proxy_read_timeouts_total`). pgwire shadow: write failures, read errors and ErrorResponse (once per ReadyForQuery cycle). Primary: I/O errors only; a SQL error from the primary is relayed to the client and not counted |
| `shadow_proxy_active_connections` | Current active connections |
| `shadow_proxy_connections_total` | Total connections accepted |

### Connection & auth

| Metric | Description |
|--------|-------------|
| `shadow_proxy_connection_failures_total` | Connection failures (labels: `target=primary\|shadow`) |
| `shadow_proxy_auth_failures_total` | Authentication failures (labels: `target=shadow`) |
| `shadow_proxy_connections_with_shadow_total` | Connections successfully mirroring to shadow |
| `shadow_proxy_connections_without_shadow_total` | Connections that fell back to primary-only |

### Shadow I/O

| Metric | Description |
|--------|-------------|
| `shadow_proxy_read_timeouts_total` | Shadow read timeouts |
| `shadow_proxy_drain_timeouts_total` | Shadow drain timeouts |
| `shadow_proxy_write_errors_total` | Shadow write errors |
| `shadow_proxy_bytes_total` | Bytes transferred (labels: `target`, `direction=sent\|received`) |

### TLS, health, worker

| Metric | Description |
|--------|-------------|
| `shadow_proxy_tls_upgrades_total` | Successful TLS upgrades |
| `shadow_proxy_tls_failures_total` | TLS handshake failures |
| `shadow_proxy_shadow_tls_verify_failures_total` | (mysql) Shadow TLS handshakes rejected by certificate verification (shadow off for that client) |
| `shadow_proxy_primary_up` | Primary cluster reachable (1=up, 0=down) |
| `shadow_proxy_shadow_up` | Shadow cluster reachable (1=up, 0=down) |
| `shadow_proxy_queue_drops_total` | Queries dropped due to full shadow queue |
| `shadow_proxy_queue_depth` | Current queue depth (sum across all workers) |
| `shadow_proxy_shadow_dropped_total` | Queries dropped before reaching the shadow (labels: `reason=conn_dead\|init_failed\|...`) |

## Query logging (GCS → BigQuery)

The proxy can log per-query execution details to GCS for later analysis in BigQuery. This enables per-query latency comparison, query-pattern analysis, and historical trend analysis across primary and shadow. The logger is shared between both protocols.

### How it works

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                              Shadow Proxy                                     │
│                                                                               │
│  Query arrives ──> Generate UUID ──> Forward to Primary ──> Log primary time │
│                         │                                                     │
│                         └──> Queue for Shadow ──> Process async ──> Log shadow│
│                                                                    time       │
│                                     │                                         │
│                           [In-memory buffer]                                  │
│                           (channel, 10K entries)                              │
│                                     │                                         │
│                           Every 2 min OR 1000 entries                         │
│                                     │                                         │
│                                     ▼                                         │
│                           Flush to GCS as JSONL                               │
└──────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  GCS Bucket (Hive-style partitioning)                                        │
│                                                                               │
│  gs://bucket/query-logs/                                                      │
│    └── year=2026/                                                             │
│        └── month=02/                                                          │
│            └── day=05/                                                        │
│                └── hour=14/                                                   │
│                    ├── 20260205_140000_a3f2b8c9.jsonl                        │
│                    └── ...                                                    │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Log entry schema

| Field | Type | Description |
|-------|------|-------------|
| `ts` | string | ISO8601 timestamp |
| `query_id` | string | UUID for correlating primary ↔ shadow entries |
| `target` | string | `"primary"` or `"shadow"` |
| `command` | string | MySQL command (`COM_QUERY`, `COM_PING`, …) on the MySQL path; pgwire frame name (`Query`, `Parse`, `Bind`, `Execute`, …) on the pgwire path |
| `query_text` | string | Full SQL query text (only for `COM_QUERY` / `Query` / `Parse`) |
| `duration_ms` | float | Execution time in milliseconds |
| `bytes_sent` | int | Bytes sent to target |
| `bytes_recv` | int | Bytes received from target |
| `success` | bool | Whether execution succeeded. Shadow rows are also `false` when the shadow returns a SQL error; primary rows only on I/O errors |
| `error` | string | Error message if failed; for a shadow SQL error, the server's code, SQLSTATE and message (message cut to at most 512 bytes) |
| `client_addr` | string | Client IP address |
| `filtered` | bool | True when the row represents a query filtered out of the shadow path |
| `filter_reason` | string | Reason the query was filtered (`sql_operation`, `pattern`, `sampling`, `sticky_stmt`) |

Both primary and shadow entries share the **same `query_id`** for join-based latency comparison.

### BigQuery setup

```sql
CREATE EXTERNAL TABLE `project.dataset.query_logs`
(
  ts TIMESTAMP, query_id STRING, target STRING, command STRING,
  query_text STRING, duration_ms FLOAT64, bytes_sent INT64, bytes_recv INT64,
  success BOOL, error STRING, client_addr STRING, query_hash STRING,
  filtered BOOL, filter_reason STRING
)
WITH PARTITION COLUMNS (year STRING, month STRING, day STRING, hour STRING)
OPTIONS (
  format = 'JSON',
  uris = ['gs://your-bucket/query-logs/*'],
  hive_partition_uri_prefix = 'gs://your-bucket/query-logs/'
);
```

See [docs/usage-patterns.md](docs/usage-patterns.md) for example queries (slowdown detection, error-rate comparison, filtered-query analysis).

### Enabling

```bash
QUERY_LOG_GCS_BUCKET=your-bucket-name
QUERY_LOG_GCS_PREFIX=query-logs               # optional
QUERY_LOG_FLUSH_INTERVAL_SECONDS=120          # optional
QUERY_LOG_BATCH_SIZE=1000                     # optional
```

## Environment variables

The variables below apply to both protocols, except where labeled. Defaults can differ when `PROTOCOL=postgres` — for instance `LISTEN_ADDR` defaults to `:5432` and `PRIMARY_PORT` to `5432`. For protocol-specific TLS variables and behavioral notes, see [docs/STARROCKS.md](docs/STARROCKS.md) and [docs/POSTGRES.md](docs/POSTGRES.md).

### Protocol selection

| Variable | Description | Default |
|----------|-------------|---------|
| `PROTOCOL` | `mysql` (default) or `postgres` / `pg` / `postgresql` | `mysql` |

### Connection

| Variable | Description | Default |
|----------|-------------|---------|
| `PRIMARY_HOST` | Primary backend host | (required) |
| `PRIMARY_PORT` | Primary backend port | `9030` (mysql) / `5432` (pg) |
| `PRIMARY_USER` | Primary cluster username | `root` |
| `PRIMARY_PASSWORD` | Primary cluster password | (required for mysql) |
| `SHADOW_HOST` | Shadow backend host (empty disables shadow on pg path) | (required for mysql) |
| `SHADOW_PORT` | Shadow backend port | `9030` (mysql) / `5432` (pg) |
| `SHADOW_USER` | Shadow cluster username | `root` |
| `SHADOW_PASSWORD` | Shadow cluster password | (required for mysql) |
| `LISTEN_ADDR` | Proxy listen address | `:3306` (mysql) / `:5432` (pg) |
| `METRICS_PORT` | Prometheus metrics port | `:9090` |

### TLS

| Variable | Description | Default |
|----------|-------------|---------|
| `TLS_ENABLED` | Enable TLS termination for client connections | `false` |
| `TLS_CERT_FILE` | Path to TLS certificate | `/certs/tls.crt` |
| `TLS_KEY_FILE` | Path to TLS private key | `/certs/tls.key` |
| `PRIMARY_TLS_ENABLED` | (pgwire) Backend-side TLS initiation. Required against AlloyDB. | `false` |
| `MYSQL_PRIMARY_TLS_ENABLED` | (mysql) Upgrade the primary connection with an SSLRequest and verify its cert. Fails closed: no plaintext fallback. | `false` |
| `MYSQL_HANDSHAKE_TIMEOUT_MS` | (mysql) Deadline for the MySQL connection phase (greeting, TLS, auth) on the client and primary connections, starting once the TCP connection to the primary is open (the dial keeps its fixed 10 s timeout); cleared after login. `0` disables; negative fails startup. | `10000` |
| `PRIMARY_TLS_CA_FILE` | PEM bundle for verifying the primary cert (both protocols). Empty = system roots. | `""` |
| `PRIMARY_TLS_SERVER_NAME` | Name verified against the primary cert (both protocols). Empty = `PRIMARY_HOST`. | `""` |
| `PRIMARY_TLS_INSECURE_SKIP_VERIFY` | Skip primary cert verification (dev only, both protocols). | `false` |
| `SHADOW_TLS_ENABLED` | Enable TLS for shadow connections | `false` |
| `SHADOW_TLS_INSECURE` | Skip cert verification (dev only — logs WARNING on startup). Verification is on unless this is `true`. In MySQL mode it cannot be combined with `SHADOW_TLS_CA_FILE` / `SHADOW_TLS_SERVER_NAME` (startup fails). | `false` |
| `SHADOW_TLS_CA_FILE` | (mysql) PEM bundle for verifying the shadow cert. Empty = system roots. | `""` |
| `SHADOW_TLS_SERVER_NAME` | (mysql) Name verified against the shadow cert. Empty = `SHADOW_HOST`. | `""` |

### Shadow queue & worker

| Variable | Description | Default |
|----------|-------------|---------|
| `SHADOW_QUEUE_SIZE` | Buffer size for shadow queue per worker | `10000` |
| `SHADOW_READ_TIMEOUT_SECONDS` | Timeout waiting for shadow response | `30` |
| `SHADOW_DRAIN_TIMEOUT_MS` | Timeout for draining queue on client disconnect | `60000` |
| `SHADOW_RESPONSE_DRAIN_TIMEOUT_MS` | Per-read timeout when draining shadow response | `100` |
| `SHADOW_HANDSHAKE_TIMEOUT_MS` | (mysql) Deadline for the shadow dial + TLS + auth, which runs in the background so the client never waits for it (it also replaces the dial's former fixed 10 s timeout). Commands issued meanwhile queue up to `SHADOW_QUEUE_SIZE`. On expiry that client continues without shadow. `0` uses the default (unlike `MYSQL_HANDSHAKE_TIMEOUT_MS`, it cannot be disabled); negative fails startup. | `5000` |

### Shutdown

| Variable | Description | Default |
|----------|-------------|---------|
| `SHUTDOWN_DRAIN_TIMEOUT_MS` | After SIGTERM/SIGINT, how long open client connections get to finish their current command before they are force-closed. Not related to `SHADOW_DRAIN_TIMEOUT_MS`. `0` closes idle connections and force-closes the rest at once. A negative value, or one larger than the largest Go duration (about 292 years), fails startup; a non-numeric value, or one too large for an int, logs a warning and uses the default, as for every other integer variable. | `25000` |

On SIGTERM or SIGINT the proxy:

1. Stops accepting connections and answers `/ready` with 503 (`/health` stays 200).
2. Lets each command the proxy has started to read finish: the rest of the command is read and sent to the primary, and the full response is relayed. It then closes that client connection at its next idle point between commands. Idle connections are closed at once. On the pgwire path a connection is idle only after a ReadyForQuery, so an extended-protocol pipeline (Parse ... Sync) is never cut. A connection that falls back to a raw copy (pgwire `COPY`) has no idle point and runs until the timeout.
3. Force-closes the connections still open after `SHUTDOWN_DRAIN_TIMEOUT_MS` and logs `Shutdown drain complete: ...` with how many connections closed between commands and how many were force-closed. Queued shadow commands are not waited for: those not yet sent when the process exits are dropped. The shadow never delays the drain.
4. Flushes the query log, when query logging is on, and exits.

A second SIGTERM or SIGINT during the drain ends the process at once.

Known edges:

- A command is waited for once its first byte has been read by the proxy (with client TLS, once its first TLS record has been read in full). Bytes still in the kernel's receive buffer when the drain begins are not read, because Go checks the read deadline before it reads the socket: that command is not waited for, and its connection is closed as idle.
- Commands sent ahead are not waited for. A client that sends a later command or batch before the earlier reply arrives (MySQL send-ahead, pgwire pipeline mode with several Syncs) gets the earlier replies. At the next idle point the proxy then discards the later command, including any part of it already read, and closes the connection. The client may see EOF or a connection reset (Linux sends a reset when unread bytes remain). The later command never reaches the primary.
- A connection still in its login phase when shutdown begins finishes the login and is then closed at its first idle point. A client that stalls during login holds the drain: on MySQL until `MYSQL_HANDSHAKE_TIMEOUT_MS` expires (or, when it is `0`, until the drain timeout); on pgwire, where startup and authentication have no deadline, until the drain timeout.
- A query cancel that needs a new connection is refused during the drain, because the listener is closed: a pgwire CancelRequest, or a MySQL `KILL QUERY` sent through the proxy on a second connection. The query runs on, and its client connection stays open until the query finishes or the drain timeout force-closes it.
- An open transaction is not waited for: a client between two statements of a transaction is closed like any idle client, and the primary rolls the transaction back.
- The drained count in the log line includes connections that closed during the drain for other reasons, such as a client disconnecting. With `SHUTDOWN_DRAIN_TIMEOUT_MS=0` both counts are approximate: idle connections that are already closing can be counted as force-closed.
- MySQL `LOAD DATA LOCAL INFILE` is not relayed correctly (an existing limitation, see [StarRocks known edges](docs/STARROCKS.md#known-edges)): the proxy reads the file upload as new commands, so a drain can close such a session mid-upload or hold it until the timeout.

In Kubernetes, `terminationGracePeriodSeconds` counts from the start of the pod's termination and includes any `preStop` hook. Set it to at least the `preStop` duration plus `SHUTDOWN_DRAIN_TIMEOUT_MS` plus the final query-log flush (when query logging is on) plus a few seconds; otherwise the kubelet kills the process mid-drain or mid-flush. For example, a 10 s `preStop` sleep with the default 25 s drain needs about 40 s, plus the flush time.

### Query logging

| Variable | Description | Default |
|----------|-------------|---------|
| `QUERY_LOG_GCS_BUCKET` | GCS bucket for query logs (empty = disabled) | (disabled) |
| `QUERY_LOG_GCS_PREFIX` | Path prefix within bucket | `query-logs` |
| `QUERY_LOG_FLUSH_INTERVAL_SECONDS` | Flush interval (or when batch is full) | `120` |
| `QUERY_LOG_BATCH_SIZE` | Max entries before forced flush | `1000` |
| `QUERY_LOG_BUFFER_SIZE` | In-memory channel buffer size | `10000` |

### Shadow query filtering (selective mirroring)

By default, every query is mirrored. Selective control via include/exclude rules, optional regex on full SQL text, and optional random sampling.

| Variable | Description | Default |
|----------|-------------|---------|
| `SHADOW_FILTER_MODE` | `include` or `exclude`. Unset = disabled (mirror all). | (disabled) |
| `SHADOW_FILTER_SQL_OPERATIONS` | Comma-separated SQL operations. StarRocks-aware: `SELECT`, `INSERT_OVERWRITE`, `SUBMIT_TASK`, `CREATE_MATERIALIZED_VIEW`, etc. | (empty) |
| `SHADOW_FILTER_PATTERNS` | Comma-separated Go regex patterns matched against full query text. | (empty) |
| `SHADOW_SAMPLE_RATE` | Fraction of queries (mysql) / connections (pgwire) to shadow. `0.0`–`1.0`. | `1.0` |

**Filter logic**:
- **Include mode**: query must match ALL configured criteria (operations AND patterns). Within each, OR logic applies.
- **Exclude mode**: query is blocked if it matches ANY criterion.
- **Sampling** is applied last. On the pgwire path, the roll is evaluated once per client connection (not per frame) to avoid breaking prepared-statement sessions.
- **Comments** are skipped when splitting a query into statements and reading its SQL operation, so a `;` or a quote inside a comment no longer hides a read from the include filter. Only comments that MySQL, StarRocks and PostgreSQL all skip count: `--` followed by a space or control character, up to the next LF, and `/* ... */` (hints included). `#` is not a comment. Where the dialects disagree, the query is split as before, without comment handling: a MySQL executable comment (`/*!`, `/*M!`), a `/*` inside a block comment, a `$$` or `$tag$` (PostgreSQL dollar quoting), an unterminated `/*`, or a CR not followed by LF inside a `--` comment (StarRocks and PostgreSQL end the comment there, MySQL only at LF). Patterns still match the full text, comments included.

**Examples**:

```bash
# Only shadow SELECT queries
SHADOW_FILTER_MODE=include
SHADOW_FILTER_SQL_OPERATIONS=SELECT

# Shadow everything except heavy ETL writes
SHADOW_FILTER_MODE=exclude
SHADOW_FILTER_SQL_OPERATIONS=INSERT_OVERWRITE,SUBMIT_TASK

# Shadow 10% of all queries (load testing)
SHADOW_SAMPLE_RATE=0.1
```

**Metrics**: `shadow_proxy_shadow_filtered_total{reason="sql_operation|pattern|sampling|sticky_stmt"}`.

**GCS logging**: when query logging is enabled, filtered queries are logged with `target=shadow`, `filtered=true`, and `filter_reason`, so a primary entry for a command that was accepted for, or filtered from, the shadow usually has a matching shadow entry for BigQuery correlation analysis. Pairing is best effort; expect unmatched rows in these cases:

- Commands dropped before reaching the shadow (queue full, or the client's shadow setup failed: `shadow_proxy_queue_drops_total`, `shadow_proxy_shadow_dropped_total`) have primary entries only.
- When the shadow drain times out, the forced close abandons commands still queued, which then have no shadow entry.
- The query logger drops entries when its buffer is full (`shadow_proxy_query_logger_entries_total{status="dropped"}`), on either side.
- With filtering enabled, filtered commands are logged as `target=shadow`, `filtered=true` before the shadow availability check, so a client whose shadow setup failed still produces those filtered shadow rows alongside primary-only rows for its other commands.

## Development

### Project structure

The source is a single `package main` split into focused files:

| File | Purpose |
|---|---|
| `main.go` | Entry point — config, health checks, HTTP server, signal handling |
| `config.go` | `Config` struct, env var loading |
| `metrics.go` | Prometheus metric declarations, registry, worker registry |
| `mysql_protocol.go` | MySQL constants, command helpers, `MySQLPacketReader` |
| `mysql_auth.go` | SSL/TLS detection, handshake modification, scramble extraction |
| `shadow_worker.go` | `ShadowWorker` — per-client queue, async mirroring (MySQL) |
| `proxy.go` | `TCPProxy` — connection handling, SSL upgrade, auth (MySQL) |
| `pg_main.go` | pgwire entry point — wired from `main.go` when `PROTOCOL=postgres` |
| `pg_protocol.go` | pgwire constants, frame reader |
| `pg_tls.go` | Listener-side and backend-side TLS handshake helpers |
| `pg_proxy.go` | `PgProxy` — pgwire connection handling, request/response loop, COPY fallback |
| `pg_shadow_worker.go` | `PgShadowWorker` — async mirroring for pgwire |
| `pg_shadow_filter.go` | pgwire shadow filter (sticky-by-statement-name) |
| `query_filter.go` | Protocol-agnostic filter API (StarRocks-aware SQL parsing) |
| `query_logger.go` | Async batched query logging to GCS (JSONL, Hive-partitioned) |

Test files mirror source files (e.g. `proxy.go` → `proxy_test.go`).

### Build & test

```bash
make build           # local binary
make test-unit       # fast unit tests (skips integration)
make test            # all tests with race detection
make test-coverage   # with coverage report
make docker-build    # Docker image
```

### Local testing

For protocol-specific local-testing recipes, see:
- MySQL / StarRocks: [docs/STARROCKS.md#local-testing](docs/STARROCKS.md#local-testing)
- Postgres / AlloyDB: [docs/POSTGRES.md#local-testing](docs/POSTGRES.md#local-testing)

## Deployment

### Docker

```bash
# MySQL / StarRocks
docker run -d \
  -e PRIMARY_HOST=primary-starrocks-fe \
  -e PRIMARY_PASSWORD=secret \
  -e SHADOW_HOST=shadow-starrocks-fe \
  -e SHADOW_PASSWORD=secret \
  -p 3306:3306 \
  -p 9090:9090 \
  ghcr.io/trmlabs/doppel:latest

# Postgres / AlloyDB
docker run -d \
  -e PROTOCOL=postgres \
  -e PRIMARY_HOST=primary-db.example.com \
  -e PRIMARY_TLS_ENABLED=true \
  -e SHADOW_HOST=shadow-db.example.com \
  -e SHADOW_TLS_ENABLED=true \
  -p 5432:5432 \
  -p 9090:9090 \
  ghcr.io/trmlabs/doppel:latest
```

### Kubernetes

A full minikube example for the MySQL/StarRocks path (operator-based StarRocks clusters, proxy with TLS, Prometheus + Grafana) is documented in [docs/STARROCKS.md#kubernetes-minikube-example](docs/STARROCKS.md#kubernetes-minikube-example).

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
