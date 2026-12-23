# MySQL / StarRocks shadow proxy

This document covers the MySQL wire-protocol path. For the pgwire / Postgres / AlloyDB path see [POSTGRES.md](POSTGRES.md). For the high-level overview, see the [README](../README.md).

## Quick start

```bash
# Start two local StarRocks clusters + the proxy + Prometheus + Grafana
docker compose -f docker-compose.local.yaml up --build

# Connect through the proxy (queries hit both clusters)
mysql -h 127.0.0.1 -P 3306 -u root -e "SELECT 1"

# View metrics
# Prometheus: http://localhost:9090/metrics
# Grafana:    http://localhost:3000 (admin/admin)
```

## Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                                                                        │
│  Client ════[TLS]════> Shadow Proxy ────[MySQL Packets]────> Primary FE Service       │
│                        (terminates TLS)       │              (sync, latency-sensitive) │
│                              │                │                                        │
│                              │     ┌──────────┴──────────┐                            │
│                              │     │ MySQL Packet Reader │                            │
│                              │     │ (buffered, handles  │                            │
│                              │     │  TCP fragmentation) │                            │
│                              │     └──────────┬──────────┘                            │
│                              │                │                                        │
│                              │                └───> Primary response ───> Client       │
│                              │                                                         │
│                              └────[MySQL Packets]────> Shadow Worker                   │
│                                  1:1 per client         (async mirroring)              │
│                                  Bounded queue          Complete packets only          │
│                                  (10K packets)          Protocol-aware drain           │
│                                                                                        │
│  Legend:                                                                               │
│    ════  Encrypted (TLS, proxy as server)                                              │
│    ────  MySQL protocol packets (proxy parses and forwards complete packets)           │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

## MySQL packet-based forwarding

The proxy reads and forwards **complete MySQL packets** rather than raw TCP streams. This ensures:

- **No packet fragmentation**: Each shadow connection receives complete, valid MySQL packets
- **Accurate query counting**: Counts actual MySQL commands (`COM_QUERY`, `COM_STMT_EXECUTE`), not TCP operations
- **Protocol correctness**: Handles TCP fragmentation transparently via buffered reading
- **Multi-packet support**: Properly handles large queries (>16MB) that span multiple MySQL packets

**Supported MySQL commands tracked**:

| Command | Hex | Counted as Query |
|---------|-----|------------------|
| `COM_QUERY` | 0x03 | Yes |
| `COM_STMT_PREPARE` | 0x16 | Yes |
| `COM_STMT_EXECUTE` | 0x17 | Yes |
| `COM_PING` | 0x0E | No |
| `COM_QUIT` | 0x01 | No |
| `COM_INIT_DB` | 0x02 | No |
| Other admin commands | - | No |

## Shadow worker (1:1 per client)

Each client connection gets exactly **one** dedicated shadow worker:

- **1:1 Mapping**: One shadow connection per client connection (N clients = N shadow connections)
- **Bounded Queue**: Each worker has a bounded queue (default: 10,000 packets) for backpressure
- **Non-blocking Send**: Packets are queued asynchronously; if queue is full, packets are dropped (metric tracked)
- **SSL Support**: Optional TLS for shadow connections (proxy acts as TLS client via STARTTLS)
- **Complete Packets**: Shadow connection receives only complete MySQL packets (no fragmentation)
- **Protocol-Aware Drain**: Uses MySQL protocol parsing to read complete responses (no timeout-based detection)

### Graceful shutdown

When a client disconnects, the shadow worker performs a graceful drain to ensure all queued queries are processed:

1. **Stop accepting new queries**: Worker is marked as closed
2. **Signal worker to drain**: Worker receives a drain signal
3. **Process pending queries**: Worker processes all remaining packets in its queue
4. **Wait for completion**: System waits up to 60 seconds (configurable) for draining to complete
5. **Close connection**: Only after draining (or timeout) is the connection closed

This ensures accurate query counting — every query sent to primary is also sent to shadow, with no queries lost due to connection cleanup races.

This drain is per client connection. When the proxy process itself shuts down (SIGTERM/SIGINT), client connections are drained as described in the README's [Shutdown](../README.md#shutdown) section, and shadow commands still queued at exit are dropped.

## How TLS works

The proxy implements MySQL protocol SSL upgrade following the same pattern as StarRocks FE:

1. **Handshake**: Proxy reads handshake from primary FE, modifies it to advertise SSL support, sends to client
2. **SSL Request Detection**: Client sends capabilities with `CLIENT_SSL` flag (32-byte packet)
3. **TLS Upgrade**: Proxy performs TLS handshake with client using configured certificate
4. **Decrypted Proxying**: All subsequent traffic is decrypted, forwarded to backends over plain TCP

This allows clients to connect with `--ssl-mode=REQUIRED` while backend connections remain plain TCP.

On a plain listener (`TLS_ENABLED=false`) the proxy clears `CLIENT_SSL` in the greeting it forwards, so clients do not attempt an upgrade the proxy cannot serve. It always clears `CLIENT_DEPRECATE_EOF` in the greeting, because the response parser needs traditional EOF markers.

The MySQL connection phase (greeting, both TLS upgrades and the auth exchange) runs under one deadline on the client and primary connections, `MYSQL_HANDSHAKE_TIMEOUT_MS` (default 10000, `0` disables, negative fails startup). The deadline starts once the TCP connection to the primary is open; the TCP dial itself keeps its fixed 10 s timeout. It is cleared once the primary accepts the login, so idle sessions are unaffected. If the primary times out or fails during this phase, the client receives an ERR (1043, SQLSTATE 08S01) before the disconnect.

### TLS to the primary

When the primary requires TLS on every login, set `MYSQL_PRIMARY_TLS_ENABLED=true`. After the client's auth packet arrives, the proxy sends its own SSLRequest to the primary (reusing the client's capabilities), completes a verified TLS handshake, then forwards the auth packet over TLS. Client-side and primary-side TLS are independent; sequence numbers are renumbered on each leg.

- Verification uses `PRIMARY_TLS_CA_FILE` (empty = system roots) and `PRIMARY_TLS_SERVER_NAME` (empty = `PRIMARY_HOST`). Set the server name when `PRIMARY_HOST` is an IP or a name the cert does not cover.
- Fails closed: if the primary does not advertise `CLIENT_SSL`, or the handshake or verification fails, the client receives an ERR packet (1043, SQLSTATE 08S01) and is disconnected; no credentials are sent. `shadow_proxy_tls_failures_total` counts these.
- When the client leg and the primary leg differ in TLS, auth exchanges whose password form depends on the transport cannot be relayed: `caching_sha2_password` full authentication (AuthMoreData `0x04`, a cold server cache), `sha256_password`, `mysql_clear_password`, and a client auth packet whose plugin name is missing or not NUL-terminated. The proxy refuses them with an ERR and counts them in `shadow_proxy_tls_failures_total`. Fast auth (`0x03`) and `mysql_native_password` work on any combination. Connect the client with TLS when the primary leg uses TLS (and vice versa) if the primary uses these plugins.
- `PRIMARY_TLS_ENABLED` is the pgwire flag and does not affect this path.

### TLS to the shadow

With `SHADOW_TLS_ENABLED=true` the proxy upgrades each shadow connection with an SSLRequest and verifies the shadow certificate:

- Trust: `SHADOW_TLS_CA_FILE` (PEM bundle, needed for a private CA), else system roots.
- Name: `SHADOW_TLS_SERVER_NAME`, else `SHADOW_HOST`. Set it when `SHADOW_HOST` is an IP or a name the cert does not cover.
- A verification failure is logged at `ERROR` (at most one line per minute, with a count of the suppressed ones), counted per connection in `shadow_proxy_shadow_tls_verify_failures_total` (and `shadow_proxy_tls_failures_total`), and that client continues against the primary only (`shadow_proxy_connections_without_shadow_total`). Only the `ERROR` line is rate-limited: the per-connection "setup failed" line still appears once per affected connection, and the counters count every failure. No credentials are sent to an unverified shadow.
- A `SHADOW_TLS_CA_FILE` that cannot be read or holds no PEM certificate (including an empty file) fails startup.
- `SHADOW_TLS_INSECURE=true` skips verification (dev only). Setting it together with `SHADOW_TLS_CA_FILE` or `SHADOW_TLS_SERVER_NAME` fails startup.

### Shadow connection setup

The shadow connection is dialed and authenticated in the background once the client's login completes; the client's commands go to the primary straight away. Commands mirrored before the shadow is ready wait in the per-client queue (`SHADOW_QUEUE_SIZE`) and reach the shadow in order once it is; commands that do not fit are dropped (`shadow_proxy_queue_drops_total`). If early session commands (`USE`, `SET`, `COM_STMT_PREPARE`) are dropped this way, the shadow runs later commands in a different session state, which shows up as false differences.

- `SHADOW_HANDSHAKE_TIMEOUT_MS` (default 5000) bounds the dial, the TLS upgrade and the auth exchange; the dial no longer has its own 10 s timeout. `0` uses the default rather than disabling the deadline, because an unbounded setup would hold a goroutine, a socket and a full queue per client; negative fails startup. This differs from `MYSQL_HANDSHAKE_TIMEOUT_MS`, where `0` disables the deadline.
- If setup fails or times out, the client continues against the primary only (`shadow_proxy_connections_without_shadow_total`, `shadow_proxy_connection_failures_total{target="shadow"}`). Queued and later commands for that client are dropped and counted in `shadow_proxy_shadow_dropped_total{reason="init_failed"}`. The client still goes through the packet-aware proxy loop, so its commands produce primary query-log rows without matching shadow rows and update the per-command metrics.
- When the client disconnects, the primary and client connections are closed first; the shadow drain (`SHADOW_DRAIN_TIMEOUT_MS`) then includes waiting for a pending setup, so a short session is still mirrored if the shadow comes up in time. When the drain times out, setup is cancelled: the connection is counted in `shadow_proxy_connections_without_shadow_total` (not in `shadow_proxy_connection_failures_total`), and the commands discarded that way are counted as `init_failed`.

### Known edges

Before upgrading, check for clients that use server-side prepared statements, `LOAD DATA LOCAL INFILE` or `COM_CHANGE_USER`.

- Server-side prepared statements (`COM_STMT_PREPARE` responses), `LOAD DATA LOCAL INFILE` uploads and `COM_CHANGE_USER` when the server switches auth plugin are not relayed correctly through the proxy in MySQL mode: only the first packet of a prepare response is forwarded, file data is read as commands, and an auth switch request after `COM_CHANGE_USER` is read as the end of the response, so the session stalls or desyncs. This already applied to sessions with a healthy shadow; it also applies to sessions whose shadow is unavailable (there is no raw byte-copy fallback). A shutdown drain can close a `LOAD DATA LOCAL INFILE` session mid-upload, or hold it until `SHUTDOWN_DRAIN_TIMEOUT_MS`.
- Text-protocol `COM_QUERY` traffic is relayed correctly: result sets, OK and ERR responses, multi-statement queries, a result set that ends in an ERR after its rows, and rows of 16 MiB or more split across wire packets.
- The 16 MiB continuation handling covers row packets only. Column-definition packets of 16 MiB or more are not handled.
- The pgwire path still sets up its shadow connection synchronously, bounded by its 10 s connect timeout.

## MySQL packet handling internals

The proxy uses a **buffered MySQL packet reader** to ensure complete packets are forwarded:

1. **Buffered Reading**: TCP data is buffered until a complete MySQL packet is available
2. **Packet Parsing**: MySQL packet header (4 bytes) is parsed to determine payload length
3. **Complete Forwarding**: Only complete packets are forwarded to primary and shadow
4. **Command Detection**: The command byte is extracted to track query types accurately

**Why this matters for shadow mirroring**: without packet-aware handling, TCP fragmentation could cause partial packets on the shadow connection, leading to protocol errors. With packet-aware handling, shadow workers receive complete valid packets, no protocol corruption occurs, and query counting tracks actual `COM_QUERY` commands rather than TCP reads.

```
Before (raw TCP):
  Client → [TCP seg 1] → Proxy → Shadow (partial packet - protocol error)
  Client → [TCP seg 2] → Proxy → Shadow (orphaned data - protocol error)

After (MySQL packets):
  Client → [TCP seg 1+2] → Proxy → [Complete Packet] → Shadow (valid query)
```

### Protocol-aware response parsing

The shadow worker uses MySQL protocol parsing to read complete responses without timeout-based detection:

1. **Response Type Detection**: First packet's payload byte indicates response type:
   - `0x00`: OK packet (single packet, done)
   - `0xFF`: ERR packet (single packet, done)
   - `0xFE`: EOF packet (single packet, done)
   - Other: Result set (column count follows)

2. **Result Set Parsing**: For result sets:
   - Read column definition packets (count from first packet)
   - Read EOF packet after column definitions
   - Read row packets until EOF/OK marker

This eliminates the need for timeout-based response detection, ensuring accurate latency measurements.

## MySQL-specific metrics

| Metric | Description |
|--------|-------------|
| `shadow_proxy_mysql_commands_total` | MySQL commands by type (labels: `target`, `command=COM_QUERY\|COM_STMT_EXECUTE\|...`) |
| `shadow_proxy_mysql_packets_total` | Total MySQL packets processed (labels: `target=primary\|shadow`) |

These metrics provide accurate query counting by tracking actual MySQL protocol commands rather than TCP operations. The shared `shadow_proxy_*` metrics (query duration, errors, bytes, etc.) documented in the [README](../README.md#metrics) apply to the MySQL path with `target="primary"` and `target="shadow"`. An ERR packet from the shadow (as the whole response, after rows, or in a later result set) counts as one shadow error for `COM_QUERY`, `COM_STMT_PREPARE` and `COM_STMT_EXECUTE`, and is logged with `success=false`, its error code, SQLSTATE and message for every command; the shadow connection is kept.

## Local testing

### Without TLS

```bash
docker compose -f docker-compose.local.yaml up --build

# Run basic connectivity tests
./test-local.sh

# Run filter integration tests (4 phases: baseline, operation, pattern, include)
./test-filter-integration.sh
# or:
make test-filter
```

### With TLS

```bash
# Generate test certificates
./certs/generate-certs.sh

# Start with TLS
TLS_ENABLED=true docker compose -f docker-compose.local.yaml up --build

# Connect with SSL
mysql -h 127.0.0.1 -P 3306 -u root --ssl-mode=REQUIRED --ssl-ca=certs/ca.crt
```

## Kubernetes (minikube example)

The `minikube/` directory contains a complete working example with:

- Primary and shadow StarRocks clusters (via the StarRocks Operator)
- Shadow proxy deployment with TLS
- Prometheus and Grafana monitoring

See [`minikube/README.md`](../minikube/README.md) for setup instructions. Adapt the manifests for your production cluster.

**Typical production setup**:

1. **Create credentials secret**:

```bash
kubectl create secret generic shadow-proxy-credentials -n starrocks \
  --from-literal=PRIMARY_USER=root \
  --from-literal=PRIMARY_PASSWORD='<primary-password>' \
  --from-literal=SHADOW_USER=root \
  --from-literal=SHADOW_PASSWORD='<shadow-password>'
```

2. **Deploy the proxy** (adapt from `minikube/primary/shadow-proxy.yaml`)

3. **Connect through the proxy**:

```bash
LB_IP=$(kubectl get svc shadow-proxy-lb -n starrocks -o jsonpath='{.status.loadBalancer.ingress[0].ip}')
mysql -h $LB_IP -P 9030 -u root --ssl-mode=REQUIRED
```

### TLS certificates

For TLS termination, mount PEM-format certificate and key files and set:

```bash
TLS_ENABLED=true
TLS_CERT_FILE=/certs/tls.crt
TLS_KEY_FILE=/certs/tls.key
```

Generate self-signed certificates for testing with `./certs/generate-certs.sh`.
