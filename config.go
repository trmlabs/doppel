// config.go — Proxy configuration struct, environment variable loading,
// and helpers for reading typed values from env vars with defaults.
package main

import (
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the proxy configuration
type Config struct {
	// Protocol selects the wire protocol the proxy speaks.
	// Supported values: "mysql" (default, StarRocks/MySQL-compatible),
	// "postgres" (alias: "pg", "postgresql") for AlloyDB / Postgres.
	Protocol        string
	ListenAddr      string
	PrimaryHost     string
	PrimaryPort     string
	PrimaryUser     string
	PrimaryPassword string
	ShadowHost      string
	ShadowPort      string
	ShadowUser      string
	ShadowPassword  string
	MetricsPort     string
	// Listener-side TLS (proxy as server)
	TLSEnabled  bool
	TLSCertFile string
	TLSKeyFile  string
	// Backend-side TLS (proxy as client). Required against AlloyDB.
	PrimaryTLSEnabled            bool // pgwire path only
	PrimaryTLSCAFile             string
	PrimaryTLSInsecureSkipVerify bool
	PrimaryTLSServerName         string // Name verified against the primary cert (empty = PrimaryHost)
	MySQLPrimaryTLSEnabled       bool   // MySQL path: upgrade the primary connection with an SSLRequest
	// MySQL path: deadline for the connection phase (greeting, TLS, auth), from TCP connect to login, on
	// both the client and primary connections. 0 disables it; negative is rejected.
	MySQLHandshakeTimeout time.Duration
	// Shadow queue and timeout configuration
	ShadowQueueSize            int
	ShadowReadTimeout          time.Duration
	ShadowDrainTimeout         time.Duration // Timeout for draining queue on connection close
	ShadowResponseDrainTimeout time.Duration // Timeout for draining response after each query (should be short)
	ShadowHandshakeTimeout     time.Duration // Deadline for background shadow dial + auth (MySQL). 0 uses the default; negative is rejected
	// Shadow TLS configuration (proxy as client)
	ShadowTLSEnabled    bool   // Enable TLS for shadow connections
	ShadowTLSInsecure   bool   // Skip certificate verification (explicit opt-in; verification is the default)
	ShadowTLSCAFile     string // PEM bundle for verifying the shadow cert (empty = system roots)
	ShadowTLSServerName string // Name verified against the shadow cert (empty = ShadowHost)
	// Query logging configuration (writes to GCS for BigQuery analysis)
	QueryLogGCSBucket     string        // GCS bucket for query logs (empty = disabled)
	QueryLogGCSPrefix     string        // Path prefix within bucket
	QueryLogFlushInterval time.Duration // How often to flush logs to GCS
	QueryLogBatchSize     int           // Max entries before forced flush
	QueryLogBufferSize    int           // In-memory buffer size
	// Shadow query filtering (selective mirroring)
	ShadowFilterMode          string   // "include" or "exclude" (empty = disabled, shadow everything)
	ShadowFilterSQLOperations []string // SQL operation types to filter: SELECT, INSERT_OVERWRITE, SUBMIT_TASK, etc.
	ShadowFilterPatterns      []string // Regex patterns matched against full query text
	ShadowSampleRate          float64  // 0.0 to 1.0 — fraction of queries to shadow (1.0 = all)
	// Shutdown: SHUTDOWN_DRAIN_TIMEOUT_MS as read. main validates it with
	// shutdownDrainTimeout into ShutdownDrainTimeout: how long open client
	// connections get to reach an idle point after SIGTERM/SIGINT before they are
	// force-closed.
	ShutdownDrainTimeoutMS int
	ShutdownDrainTimeout   time.Duration
	// Debug logging
	DebugLog bool // Enable verbose per-connection trace logging (DEBUG_LOG=true)
}

// debugf logs a message only when debug logging is enabled.
// Use this for per-connection trace logs that are too verbose for production.
func debugf(config *Config, format string, args ...any) {
	if config.DebugLog {
		log.Printf(format, args...)
	}
}

// isPostgresProtocol reports whether the configured protocol value selects the
// pgwire path. Accepts "postgres", "postgresql", and "pg" (case-insensitive).
func isPostgresProtocol(protocol string) bool {
	switch strings.ToLower(protocol) {
	case "postgres", "postgresql", "pg":
		return true
	}
	return false
}

func loadConfig() *Config {
	tlsEnabled := getEnv("TLS_ENABLED", "false") == "true"
	shadowTLSEnabled := getEnv("SHADOW_TLS_ENABLED", "false") == "true"
	// Default false so prod fails loud on a misconfigured cert rather than silently skipping verification.
	shadowTLSInsecure := getEnv("SHADOW_TLS_INSECURE", "false") == "true"
	if shadowTLSInsecure {
		log.Printf("WARNING: SHADOW_TLS_INSECURE=true — backend cert verification disabled. Dev/staging only.")
	}

	// Protocol-aware port defaults: postgres listens on 5432, mysql on 3306.
	protocol := strings.ToLower(getEnv("PROTOCOL", "mysql"))
	defaultListen := ":3306"
	defaultBackendPort := "9030"
	if isPostgresProtocol(protocol) {
		defaultListen = ":5432"
		defaultBackendPort = "5432"
	}

	return &Config{
		Protocol:                     protocol,
		ListenAddr:                   getEnv("LISTEN_ADDR", defaultListen),
		PrimaryHost:                  getEnv("PRIMARY_HOST", ""),
		PrimaryPort:                  getEnv("PRIMARY_PORT", defaultBackendPort),
		PrimaryUser:                  getEnv("PRIMARY_USER", "root"),
		PrimaryPassword:              getEnv("PRIMARY_PASSWORD", ""),
		ShadowHost:                   getEnv("SHADOW_HOST", ""),
		ShadowPort:                   getEnv("SHADOW_PORT", defaultBackendPort),
		ShadowUser:                   getEnv("SHADOW_USER", "root"),
		ShadowPassword:               getEnv("SHADOW_PASSWORD", ""),
		MetricsPort:                  getEnv("METRICS_PORT", ":9090"),
		TLSEnabled:                   tlsEnabled,
		TLSCertFile:                  getEnv("TLS_CERT_FILE", "/certs/tls.crt"),
		TLSKeyFile:                   getEnv("TLS_KEY_FILE", "/certs/tls.key"),
		PrimaryTLSEnabled:            getEnv("PRIMARY_TLS_ENABLED", "false") == "true",
		PrimaryTLSCAFile:             getEnv("PRIMARY_TLS_CA_FILE", ""),
		PrimaryTLSInsecureSkipVerify: getEnv("PRIMARY_TLS_INSECURE_SKIP_VERIFY", "false") == "true",
		PrimaryTLSServerName:         getEnv("PRIMARY_TLS_SERVER_NAME", ""),
		MySQLPrimaryTLSEnabled:       getEnv("MYSQL_PRIMARY_TLS_ENABLED", "false") == "true",
		MySQLHandshakeTimeout:        time.Duration(getEnvInt("MYSQL_HANDSHAKE_TIMEOUT_MS", 10000)) * time.Millisecond,
		// Shadow queue and timeout configuration (with sensible defaults)
		ShadowQueueSize:            getEnvInt("SHADOW_QUEUE_SIZE", 10000),
		ShadowReadTimeout:          time.Duration(getEnvInt("SHADOW_READ_TIMEOUT_SECONDS", 30)) * time.Second,
		ShadowDrainTimeout:         time.Duration(getEnvInt("SHADOW_DRAIN_TIMEOUT_MS", 60000)) * time.Millisecond,        // 60s for connection close drain
		ShadowResponseDrainTimeout: time.Duration(getEnvInt("SHADOW_RESPONSE_DRAIN_TIMEOUT_MS", 100)) * time.Millisecond, // 100ms for per-query response drain
		ShadowHandshakeTimeout:     time.Duration(getEnvInt("SHADOW_HANDSHAKE_TIMEOUT_MS", 5000)) * time.Millisecond,
		// Shadow TLS configuration (proxy as client to shadow)
		ShadowTLSEnabled:    shadowTLSEnabled,
		ShadowTLSInsecure:   shadowTLSInsecure,
		ShadowTLSCAFile:     getEnv("SHADOW_TLS_CA_FILE", ""),
		ShadowTLSServerName: getEnv("SHADOW_TLS_SERVER_NAME", ""),
		// Query logging configuration (writes to GCS for BigQuery analysis)
		// Query logging uses Hive-style partitioning for efficient BigQuery queries
		QueryLogGCSBucket:     getEnv("QUERY_LOG_GCS_BUCKET", ""), // Empty = disabled
		QueryLogGCSPrefix:     getEnv("QUERY_LOG_GCS_PREFIX", "query-logs"),
		QueryLogFlushInterval: time.Duration(getEnvInt("QUERY_LOG_FLUSH_INTERVAL_SECONDS", 120)) * time.Second, // 2 min default
		QueryLogBatchSize:     getEnvInt("QUERY_LOG_BATCH_SIZE", 1000),                                         // Larger batches = fewer files
		QueryLogBufferSize:    getEnvInt("QUERY_LOG_BUFFER_SIZE", 10000),
		// Shadow query filtering (selective mirroring)
		ShadowFilterMode:          getEnv("SHADOW_FILTER_MODE", ""),
		ShadowFilterSQLOperations: getEnvList("SHADOW_FILTER_SQL_OPERATIONS", nil),
		ShadowFilterPatterns:      getEnvList("SHADOW_FILTER_PATTERNS", nil),
		ShadowSampleRate:          getEnvFloat("SHADOW_SAMPLE_RATE", 1.0),
		ShutdownDrainTimeoutMS:    getEnvInt("SHUTDOWN_DRAIN_TIMEOUT_MS", 25000),
		// Debug logging (off by default; enable with DEBUG_LOG=true for per-connection traces)
		DebugLog: getEnv("DEBUG_LOG", "false") == "true",
	}
}

// shutdownDrainTimeout converts SHUTDOWN_DRAIN_TIMEOUT_MS to a duration. It
// rejects a negative value, and checks the range before multiplying so a value
// too large for a time.Duration fails instead of wrapping around.
func shutdownDrainTimeout(ms int) (time.Duration, error) {
	const maxMS = math.MaxInt64 / int64(time.Millisecond)
	if ms < 0 || int64(ms) > maxMS {
		return 0, fmt.Errorf("SHUTDOWN_DRAIN_TIMEOUT_MS must be between 0 and %d, got %d", maxMS, ms)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intVal, err := strconv.Atoi(value); err == nil {
			return intVal
		}
		log.Printf("Warning: invalid integer value for %s: %s, using default %d", key, value, defaultValue)
	}
	return defaultValue
}

func getEnvFloat(key string, defaultValue float64) float64 {
	if value := os.Getenv(key); value != "" {
		if floatVal, err := strconv.ParseFloat(value, 64); err == nil {
			return floatVal
		}
		log.Printf("Warning: invalid float value for %s: %s, using default %f", key, value, defaultValue)
	}
	return defaultValue
}

// getEnvList reads a comma-separated environment variable into a string slice.
// Returns defaultValue if the variable is not set or empty.
func getEnvList(key string, defaultValue []string) []string {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	parts := strings.Split(value, ",")
	var result []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	if len(result) == 0 {
		return defaultValue
	}
	return result
}
