# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- **Renamed**: project, binary, GHCR image, and Go module from
  `starrocks-shadow-proxy` to `doppel`. The proxy is no longer StarRocks-specific:
  it now supports both MySQL/StarRocks and pgwire (Postgres/AlloyDB) wire
  protocols with shared infrastructure. GitHub redirects keep old URLs working;
  the GHCR image `ghcr.io/trmlabs/starrocks-shadow-proxy` continues to exist for
  existing deployments, and the next tag will publish to `ghcr.io/trmlabs/doppel`.
- Docs refreshed for the multi-protocol scope (README, `docs/POSTGRES.md`).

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
