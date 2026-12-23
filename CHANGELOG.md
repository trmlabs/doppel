# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (both protocols)

- Graceful drain on SIGTERM/SIGINT. The proxy stops accepting, `/ready` answers 503
  (`/health` is unchanged), commands the proxy has started to read finish and their
  responses reach the client, and each client connection is closed at its next idle
  point between commands (pgwire: after a ReadyForQuery, never inside a
  Parse...Sync pipeline). Connections still open after
  `SHUTDOWN_DRAIN_TIMEOUT_MS` (default 25000) are force-closed. A negative value,
  or one larger than the largest Go duration, fails startup; a non-numeric value,
  or one too large for an int, logs a warning and uses the default, as for every
  other integer variable. The counts are logged, the query log is flushed, and the
  process exits, so the termination grace period must cover the drain and the
  flush. A second signal during the drain ends the process at once. Queued shadow
  commands are not waited for: those not yet sent are dropped at exit. Commands
  sent ahead of an earlier reply, a client stalled in login, and query cancels
  sent on a new connection are known edges (see the README's Shutdown section).
  Previously the process exited at once, cutting every open client connection and
  in-flight query.

### Changed (pgwire path)

- When a session ends, the client and primary connections are closed before the
  shadow worker drains its queue (`SHADOW_DRAIN_TIMEOUT_MS`), as on the MySQL path.
  Previously the client connection stayed open until the shadow drain finished.

### Added (MySQL path)

- `MYSQL_PRIMARY_TLS_ENABLED`: TLS from the proxy to the primary, negotiated with an
  SSLRequest during the handshake and verified with `PRIMARY_TLS_CA_FILE` and the new
  `PRIMARY_TLS_SERVER_NAME` (shared with the pgwire path). Fails closed: the client
  gets an ERR packet and no credentials reach the primary.
- `MYSQL_HANDSHAKE_TIMEOUT_MS`: one deadline over the MySQL connection phase
  (greeting, TLS, auth) on both the client and primary connections, starting once the
  TCP connection to the primary is open and cleared after login. The TCP dial keeps
  its fixed 10 s timeout. On by default; see Changed. A negative value fails startup.
- Startup warning when `PRIMARY_TLS_ENABLED` is set in MySQL mode without
  `MYSQL_PRIMARY_TLS_ENABLED`.
- `SHADOW_HANDSHAKE_TIMEOUT_MS` (default 5000): one deadline over the shadow dial,
  TLS upgrade and auth. `0` uses the default; a negative value fails startup.
- `shadow_proxy_shadow_dropped_total{reason="init_failed"}`: commands dropped
  because the client's shadow connection could not be set up.
- `SHADOW_TLS_CA_FILE`: PEM bundle the shadow certificate is verified against
  (empty = system roots).
- `SHADOW_TLS_SERVER_NAME`: name verified against the shadow certificate
  (empty = `SHADOW_HOST`).
- `shadow_proxy_shadow_tls_verify_failures_total` (per connection) and an `ERROR` log
  line, at most one per minute with a count of the suppressed ones, when the shadow
  certificate fails verification. Only this line is rate-limited; the per-connection
  "setup failed" line and the counter still record every failure.

### Fixed (both protocols)

- `SHADOW_FILTER_SQL_OPERATIONS` misread reads whose comments held a `;` or a
  quote: the read was split into fragments with unknown operations, which include
  mode filtered, so these reads were never mirrored. The statement splitter now
  skips `-- ` and `/* */` comments (hints included), so these reads are mirrored.
- Only comments that MySQL, StarRocks and PostgreSQL all skip are skipped: `--`
  needs a following space or control character and runs to the next LF, and `#`
  is not a comment. Where the dialects disagree (a MySQL executable comment `/*!`
  or `/*M!`, a `/*` inside a block comment, a possible PostgreSQL dollar-quoted
  string `$$` or `$tag$`, an unterminated `/*`, or a CR not followed by LF inside
  a `--` comment, where StarRocks and PostgreSQL end the comment and MySQL does
  not), the query is split as before, without comment handling.
- A line comment between keywords no longer changes the operation:
  `INSERT -- x` + newline + `OVERWRITE t ...` is now `INSERT_OVERWRITE`, as without
  the comment (it was `INSERT`). This can change what exclude mode matches.

### Fixed (MySQL path)

- Auth switch requests on the client-TLS path were forwarded with the wrong sequence
  number and the client's reply was never relayed. The connection phase is now one
  loop for all TLS combinations, also handling AuthMoreData.
- A TLS listener serving a non-TLS client no longer forwards `CLIENT_DEPRECATE_EOF`
  to the primary.
- A plain listener clears `CLIENT_SSL` in the server greeting.
- `CLIENT_DEPRECATE_EOF` is cleared in the greeting as well as stripped from the
  client's auth packet, so client and primary agree on EOF markers.
- A primary that is unreachable, fails, times out or sends a malformed packet during
  the connection phase now gets the client an ERR (1043, SQLSTATE 08S01) at the
  correct sequence number instead of a bare disconnect, including when the
  auth-round cap is reached.
- An ERR greeting from the primary is relayed to the client; a greeting that is not
  protocol version 10, or is too short to carry the capability flags, is refused with
  an ERR.
- `isSSLRequest` no longer logs on every connection, and only treats a packet of
  exactly the SSLRequest length (32-byte payload) as an SSLRequest.
- A text result set that ends in an ERR after its rows (a query that fails during
  execution, also in a later result set of a multi-statement query) no longer stalls
  the session: the ERR ends the response on both the primary and the shadow side.
  Previously the proxy kept waiting for an EOF and never read the client's next
  command. Rows of 16 MiB or more, which arrive split across wire packets, are
  relayed whole: a continuation packet is never read as an ERR or EOF, even when
  its first byte is 0xFF or 0xFE.
- Shadow TLS with verification enabled (`SHADOW_TLS_INSECURE=false`) never worked:
  the TLS config had no server name, so every handshake failed (logged per
  connection as a shadow connection failure) and the proxy ran without a shadow.
  Verification now uses `SHADOW_TLS_SERVER_NAME` (default `SHADOW_HOST`) and the new
  `SHADOW_TLS_CA_FILE` (default system roots). Deployments with
  `SHADOW_TLS_ENABLED=true` and `SHADOW_TLS_INSECURE` unset or `false` start
  mirroring after the upgrade once the shadow certificate verifies: expect new load
  on the shadow. Deployments with `SHADOW_TLS_INSECURE=true` are unchanged, unless
  they also set `SHADOW_TLS_CA_FILE` or `SHADOW_TLS_SERVER_NAME`, which now fails
  startup.

### Known edges (MySQL path)

Before upgrading, check for clients that use server-side prepared statements,
`LOAD DATA LOCAL INFILE` or `COM_CHANGE_USER`: through the proxy their sessions can
stall, and from this release that also happens while the shadow is unavailable.

- Server-side prepared statements (`COM_STMT_PREPARE` responses), `LOAD DATA LOCAL
  INFILE` uploads and `COM_CHANGE_USER` when the server switches auth plugin are not
  relayed correctly through the proxy: only the first packet of a prepare response
  is forwarded, file data is read as commands, and an auth switch request after
  `COM_CHANGE_USER` is read as the end of the response, so the session stalls or
  desyncs. This already applied to sessions with a healthy shadow; with this release
  it also applies to sessions whose shadow is unavailable, which were previously
  relayed by a raw byte copy. Text-protocol `COM_QUERY` traffic (result sets, OK and
  ERR responses, including multi-statement queries, an ERR after rows and rows split
  across wire packets) is relayed correctly.
- The 16 MiB continuation handling covers row packets only; column-definition
  packets of 16 MiB or more are not handled.
- Query-log pairing of primary and shadow entries is best effort: commands dropped
  before the shadow, commands abandoned by a forced close after a drain timeout, and
  entries the logger drops when its buffer is full have no matching row; with
  filtering enabled, a client whose shadow setup failed still logs
  `target=shadow, filtered=true` rows for its filtered commands.
- pgwire shadow setup is still synchronous, bounded by its 10 s connect timeout.

### Changed

- **Breaking (MySQL path)**: when the client leg and the primary leg differ in TLS,
  transport-bound auth exchanges are refused with an ERR instead of relayed:
  `mysql_clear_password`, `sha256_password`, `caching_sha2_password` full auth (cold
  server cache), and a client auth packet whose plugin name is missing or not
  NUL-terminated. This keeps a password sent over TLS from crossing to a plaintext
  primary. Remedy: use TLS on both legs (or on neither) for users of these plugins.
- **Breaking (MySQL path)**: the MySQL connection phase (after the TCP dial) now has
  a 10 s deadline by default (`MYSQL_HANDSHAKE_TIMEOUT_MS=10000`); previously a
  stalled peer could hold the connection open indefinitely. Logins slower than 10 s
  are cut off. Remedy: raise the value, or set `MYSQL_HANDSHAKE_TIMEOUT_MS=0` to
  disable the deadline.
- MySQL path: the shadow connection is set up in the background instead of before
  the client's first command, so a slow, hung or unreachable shadow no longer delays
  or stalls the client.
  - Commands issued while setup is pending queue in order, bounded by
    `SHADOW_QUEUE_SIZE`. If the queue overflows during setup, early session
    commands (`USE`, `SET`, `COM_STMT_PREPARE`) can be dropped and the shadow then
    runs later commands in a different session state.
  - The shadow dial now shares the `SHADOW_HANDSHAKE_TIMEOUT_MS` deadline (default
    5 s) instead of its own fixed 10 s timeout.
  - A client whose shadow setup fails is now proxied through the same packet-aware
    loop as mirrored clients instead of a raw byte copy. Its commands produce
    primary query-log rows with no matching shadow rows, update the per-command
    metrics and pay the per-packet parse cost.
  - Commands discarded because a forced close (drain timeout) cancelled a pending
    setup are counted as `init_failed`, the same as a failed setup.
- **Renamed**: project, binary, GHCR image, and Go module from
  `starrocks-shadow-proxy` to `doppel`. The proxy is no longer StarRocks-specific:
  it now supports both MySQL/StarRocks and pgwire (Postgres/AlloyDB) wire
  protocols with shared infrastructure. GitHub redirects keep old URLs working;
  the GHCR image `ghcr.io/trmlabs/starrocks-shadow-proxy` continues to exist for
  existing deployments, and the next tag will publish to `ghcr.io/trmlabs/doppel`.
- Docs refreshed for the multi-protocol scope (README, `docs/POSTGRES.md`).

### Fixed

- Shadow SQL errors were recorded as successes. A MySQL ERR packet (as the whole
  response, after rows, or in a later result set of a multi-statement query) or a
  pgwire ErrorResponse on the shadow now increments
  `shadow_proxy_query_errors_total{target="shadow"}` once per command and writes a
  query-log row with `success=false` and the server's code, SQLSTATE and message
  (message cut to at most 512 bytes). On the MySQL path only the commands counted
  in `shadow_proxy_queries_total` (`COM_QUERY`, `COM_STMT_PREPARE`,
  `COM_STMT_EXECUTE`) are counted; an ERR to another command (e.g. `COM_INIT_DB`)
  is logged but not counted, and MySQL shadow read errors and timeouts are still
  logged but not counted. A pgwire FATAL ErrorResponse followed by a close is
  logged with the server's error rather than EOF, and the severity is taken from
  the non-localized `V` field when present. The shadow connection is kept after an
  ERR or ErrorResponse. The primary path is unchanged. Expect the shadow error
  rate to rise after the upgrade wherever the shadow rejects queries the primary
  accepts.

### Added

- Postgres / pgwire proxy mode (`PROTOCOL=postgres`).
  - Hand-rolled pgwire v3 packet reader (no new external dependencies).
  - Per-query timing via ReadyForQuery correlation; falls back to bidirectional
    `io.Copy` for COPY connections.
  - Async shadow mirroring via `PgShadowWorker` honoring the same
    `SHADOW_FILTER_*` env vars as the MySQL path, plus a pgwire-specific
    sticky-by-statement-name filter for extended-query-protocol coherence.
  - Listener-side TLS termination (`TLS_ENABLED=true`) and independent
    backend-side TLS initiation (`PRIMARY_TLS_ENABLED=true`). Backend TLS
    is required against AlloyDB.
  - Per-connection sample rate (`SHADOW_SAMPLE_RATE` evaluated once at
    connection start, not per frame) to avoid breaking prepared-statement
    sessions when filtering.
  - New Prometheus metrics: `shadow_proxy_pg_commands_total`,
    `shadow_proxy_pg_packets_total`,
    `shadow_proxy_pg_sticky_stmt_map_resets_total`. Existing
    query-duration / query-error / bytes metrics are reused with
    `target="primary"` and `target="shadow"`.
  - `docker-compose.pg.yaml` for local testing against `postgres:15` (primary)
    and `postgres:18` (shadow) — wire-compatible with AlloyDB Omni.
  - `docker-compose.pg-tls.yaml` + `test-pg-local-tls.sh` for testing both
    TLS hops end-to-end.
  - `test-pg-local.sh` smoke test exercising simple + extended-protocol queries.
  - Docs: `docs/POSTGRES.md` describing behavior, env vars, design tradeoffs,
    shadow filtering semantics, and a TLS-path CPU-profile breakdown.
- Startup warning in pgwire mode when `SHADOW_TLS_CA_FILE` or `SHADOW_TLS_SERVER_NAME`
  is set: they have no effect there.

## [1.0.0] - 2026-03-23

Initial open-source release.

### Features

- MySQL wire-protocol proxy with packet-level forwarding (no TCP fragmentation on shadow)
- 1:1 shadow worker per client connection with bounded queue (10K packets) and backpressure
- TLS termination for client connections (MySQL protocol SSL upgrade / STARTTLS)
- Optional TLS for shadow connections (proxy as TLS client)
- Protocol-aware response parsing for accurate latency measurement
- Graceful drain on client disconnect (configurable timeout, default 60s)
- Prometheus metrics: latency histograms, query counts, error rates, connection stats, queue depth
- Optional per-query logging to GCS as JSONL with Hive-style partitioning (for BigQuery or other analytics)
- Health and readiness endpoints (`/health`, `/ready`, `/status`)
- Docker Compose environments for local testing (with and without TLS)
- Minikube setup for Kubernetes testing with StarRocks Operator
- Grafana dashboard for monitoring
