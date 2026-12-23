// metrics.go — Prometheus metric declarations, registration, and the worker
// registry used for accurate queue-depth tracking across shadow connections.
package main

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics for Prometheus
var (
	queryDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "shadow_proxy_query_duration_seconds",
			Help:    "Query duration in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60},
		},
		[]string{"target"},
	)
	queryTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_queries_total",
			Help: "Total number of queries",
		},
		[]string{"target"},
	)
	queryErrors = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_query_errors_total",
			Help: "Total number of query errors",
		},
		[]string{"target"},
	)
	activeConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "shadow_proxy_active_connections",
			Help: "Number of active connections",
		},
	)
	tlsUpgrades = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_tls_upgrades_total",
			Help: "Total number of successful TLS upgrades",
		},
	)
	tlsFailures = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_tls_failures_total",
			Help: "Total number of TLS handshake failures",
		},
	)
	shadowTLSVerifyFailures = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_shadow_tls_verify_failures_total",
			Help: "Shadow TLS handshakes rejected by certificate verification (shadow disabled for that client)",
		},
	)
	primaryUp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "shadow_proxy_primary_up",
			Help: "Whether primary cluster is reachable (1=up, 0=down)",
		},
	)
	shadowUp = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "shadow_proxy_shadow_up",
			Help: "Whether shadow cluster is reachable (1=up, 0=down)",
		},
	)
	shadowQueueDrops = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_queue_drops_total",
			Help: "Total number of queries dropped due to full shadow queue",
		},
	)
	connectionFailures = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_connection_failures_total",
			Help: "Total number of connection failures",
		},
		[]string{"target"},
	)
	authFailures = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_auth_failures_total",
			Help: "Total number of authentication failures",
		},
		[]string{"target"},
	)
	connectionsWithoutShadow = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_connections_without_shadow_total",
			Help: "Total number of connections that fell back to primary-only mode",
		},
	)
	bytesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_bytes_total",
			Help: "Total bytes transferred",
		},
		[]string{"target", "direction"}, // direction: sent, received
	)
	shadowReadTimeouts = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_read_timeouts_total",
			Help: "Total number of shadow read timeouts",
		},
	)
	shadowDrainTimeouts = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_drain_timeouts_total",
			Help: "Total number of shadow drain timeouts (response not fully read)",
		},
	)
	shadowWriteErrors = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_write_errors_total",
			Help: "Total number of shadow write errors",
		},
	)
	// shadowDropped counts commands discarded before reaching the shadow, by reason:
	//   - conn_dead (pgwire): the worker latched its dead flag after a write/read
	//     I/O error and drops the rest of the session instead of retrying on a
	//     poisoned socket.
	//   - init_failed (MySQL): the background shadow setup failed, timed out or
	//     was cancelled by a forced close; queued and later commands for that
	//     client are discarded.
	//
	// Kept separate from shadow_proxy_queue_drops so the noise-floor distinction
	// between "queue full" and "backend gone" stays usable during the cutover.
	shadowDropped = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_shadow_dropped_total",
			Help: "Total number of shadow commands discarded before reaching the shadow",
		},
		[]string{"reason"}, // "conn_dead", "init_failed"
	)
	totalConnections = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_connections_total",
			Help: "Total number of connections accepted",
		},
	)
	connectionsWithShadow = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_connections_with_shadow_total",
			Help: "Total number of connections successfully mirroring to shadow",
		},
	)
	// shutdownConnections counts client connections closed by the shutdown drain:
	// "drained" closed between commands, "forced" still open at SHUTDOWN_DRAIN_TIMEOUT_MS.
	shutdownConnections = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_shutdown_connections_total",
			Help: "Client connections closed during the shutdown drain, by result",
		},
		[]string{"result"}, // "drained", "forced"
	)
	// Shadow filter metrics
	shadowFilteredTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_shadow_filtered_total",
			Help: "Total number of queries filtered from shadow mirroring",
		},
		[]string{"reason"}, // "sql_operation", "pattern", "sampling"
	)
	// MySQL command metrics for accurate query counting
	mysqlCommands = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_mysql_commands_total",
			Help: "Total number of MySQL commands by type and target",
		},
		[]string{"target", "command"},
	)
	mysqlPackets = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_mysql_packets_total",
			Help: "Total number of MySQL packets processed (including multi-packet sequences)",
		},
		[]string{"target"},
	)
	// Postgres frontend message metrics (analog of mysqlCommands for the pgwire path).
	pgCommands = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_pg_commands_total",
			Help: "Total number of pgwire frontend messages by type and target",
		},
		[]string{"target", "command"},
	)
	pgPackets = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "shadow_proxy_pg_packets_total",
			Help: "Total number of pgwire messages processed",
		},
		[]string{"target"},
	)
	// pgStickyStmtMapResets counts how many times a per-connection sticky-stmt
	// map hit pgStickyStmtMapCap and was cleared to bound memory growth. Each
	// reset loses sticky tracking for currently-tracked Parses (Bind/Execute
	// for those names will leak to the shadow until a new Parse re-stickies).
	// Alerting threshold: any non-zero rate suggests a client driver isn't
	// issuing Close('S', …) and is likely creating unique stmt names per
	// invocation (e.g. PREPARE … without DEALLOCATE).
	pgStickyStmtMapResets = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "shadow_proxy_pg_sticky_stmt_map_resets_total",
			Help: "Total times the per-connection sticky-stmt-name map was cleared after hitting its bound.",
		},
	)
)

// Worker registry for accurate queue depth tracking
var (
	workerRegistryMu sync.RWMutex
	workerRegistry   = make(map[*ShadowWorker]struct{})
)

// getQueueDepth computes total queue depth by summing active worker queues.
// This eliminates race conditions that can occur with atomic counters when
// Send() and Close() execute concurrently.
func getQueueDepth() int64 {
	workerRegistryMu.RLock()
	defer workerRegistryMu.RUnlock()
	var total int64
	for w := range workerRegistry {
		total += int64(len(w.queue))
	}
	return total
}

func init() {
	prometheus.MustRegister(queryDuration)
	prometheus.MustRegister(queryTotal)
	prometheus.MustRegister(queryErrors)
	prometheus.MustRegister(activeConnections)
	prometheus.MustRegister(tlsUpgrades)
	prometheus.MustRegister(tlsFailures)
	prometheus.MustRegister(shadowTLSVerifyFailures)
	prometheus.MustRegister(primaryUp)
	prometheus.MustRegister(shadowUp)
	prometheus.MustRegister(shadowQueueDrops)
	// Queue depth computed on-demand from worker registry to avoid race conditions
	prometheus.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "shadow_proxy_queue_depth",
			Help: "Current depth of the shadow queue (sum across all connections)",
		},
		func() float64 {
			return float64(getQueueDepth() + getPgShadowQueueDepth())
		},
	))
	prometheus.MustRegister(connectionFailures)
	prometheus.MustRegister(authFailures)
	prometheus.MustRegister(connectionsWithoutShadow)
	prometheus.MustRegister(bytesTotal)
	prometheus.MustRegister(shadowReadTimeouts)
	prometheus.MustRegister(shadowDrainTimeouts)
	prometheus.MustRegister(shadowWriteErrors)
	prometheus.MustRegister(shadowDropped)
	prometheus.MustRegister(totalConnections)
	prometheus.MustRegister(connectionsWithShadow)
	prometheus.MustRegister(shutdownConnections)
	// Shadow filter metrics
	prometheus.MustRegister(shadowFilteredTotal)
	// MySQL command metrics
	prometheus.MustRegister(mysqlCommands)
	prometheus.MustRegister(mysqlPackets)
	// Postgres command metrics
	prometheus.MustRegister(pgCommands)
	prometheus.MustRegister(pgPackets)
	prometheus.MustRegister(pgStickyStmtMapResets)
}
