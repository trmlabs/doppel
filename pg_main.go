// pg_main.go — Bootstrap path for the pgwire shadow proxy.
//
// Mirrors main()'s MySQL bootstrap: starts the metrics server, the health checker,
// the optional GCS query logger, and the PgProxy. Kept in a separate file so the
// existing MySQL bootstrap (main.go) remains unchanged and easy to diff.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// runPostgresProxy is the entry point when PROTOCOL=postgres. It owns process
// lifecycle (signal handling, listener startup, graceful shutdown).
//
// Differences vs. the MySQL path (main.go):
//   - SHADOW_HOST is optional. When unset, the proxy runs primary-only and the
//     health checker skips the shadow probe.
//   - PgProxy is constructed instead of TCPProxy.
func runPostgresProxy(config *Config) {
	log.Printf("Configuration (postgres):")
	log.Printf("  Protocol:           %s", config.Protocol)
	log.Printf("  Listen Addr:        %s", config.ListenAddr)
	log.Printf("  Primary:            %s:%s", config.PrimaryHost, config.PrimaryPort)
	log.Printf("  Listener TLS:       %v", config.TLSEnabled)
	log.Printf("  Backend TLS:        %v (insecure_skip_verify=%v)", config.PrimaryTLSEnabled, config.PrimaryTLSInsecureSkipVerify)
	if config.ShadowHost != "" {
		log.Printf("  Shadow:             %s:%s (tls=%v)", config.ShadowHost, config.ShadowPort, config.ShadowTLSEnabled)
	}
	if msg := pgShadowTLSSettingsWarning(config); msg != "" {
		log.Print(msg)
	}
	log.Printf("  Shutdown Drain Timeout: %v", config.ShutdownDrainTimeout)
	log.Printf("  Query Log GCS Bucket: %s", config.QueryLogGCSBucket)
	if config.QueryLogGCSBucket != "" {
		log.Printf("  Query Log GCS Prefix:   %s", config.QueryLogGCSPrefix)
		log.Printf("  Query Log Flush Interval: %v", config.QueryLogFlushInterval)
		log.Printf("  Query Log Batch Size:   %d", config.QueryLogBatchSize)
	}

	listenerTLSConfig, err := loadListenerTLSConfig(config)
	if err != nil {
		log.Fatalf("Listener TLS config: %v", err)
	}
	backendTLSConfig, err := loadBackendTLSConfig(config)
	if err != nil {
		log.Fatalf("Backend TLS config: %v", err)
	}

	primaryAddr := net.JoinHostPort(config.PrimaryHost, config.PrimaryPort)
	var shadowAddr string
	if config.ShadowHost != "" {
		shadowAddr = net.JoinHostPort(config.ShadowHost, config.ShadowPort)
	}

	// Shared with the proxy so /ready reports not-ready once shutdown begins.
	drainer := newClientDrainer()

	// 10s health probes feed primary_up / shadow_up gauges for alerting.
	var (
		healthMu       sync.RWMutex
		primaryHealthy bool
		shadowHealthy  bool
	)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		check := func() {
			conn, err := net.DialTimeout("tcp", primaryAddr, 3*time.Second)
			healthMu.Lock()
			if err != nil {
				primaryHealthy = false
				primaryUp.Set(0)
			} else {
				primaryHealthy = true
				primaryUp.Set(1)
				conn.Close()
			}
			healthMu.Unlock()

			if shadowAddr == "" {
				return
			}
			conn, err = net.DialTimeout("tcp", shadowAddr, 3*time.Second)
			healthMu.Lock()
			if err != nil {
				shadowHealthy = false
				shadowUp.Set(0)
			} else {
				shadowHealthy = true
				shadowUp.Set(1)
				conn.Close()
			}
			healthMu.Unlock()
		}
		check()
		for range ticker.C {
			check()
		}
	}()

	// Metrics + health HTTP server.
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.Handler())
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		})
		mux.HandleFunc("/ready", notReadyWhileDraining(drainer, func(w http.ResponseWriter, r *http.Request) {
			healthMu.RLock()
			ok := primaryHealthy
			healthMu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = fmt.Fprintf(w, `{"primary": false}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"primary": true}`)
		}))
		mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
			healthMu.RLock()
			primaryOK := primaryHealthy
			shadowOK := shadowHealthy
			healthMu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			if shadowAddr == "" {
				_, _ = fmt.Fprintf(w, `{"primary": {"address": "%s", "healthy": %v}}`, primaryAddr, primaryOK)
				return
			}
			_, _ = fmt.Fprintf(w,
				`{"primary": {"address": "%s", "healthy": %v}, "shadow": {"address": "%s", "healthy": %v}}`,
				primaryAddr, primaryOK, shadowAddr, shadowOK)
		})
		// pprof handlers on the same mux as /metrics, not DefaultServeMux.
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
		server := &http.Server{
			Addr:         config.MetricsPort,
			Handler:      mux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  60 * time.Second,
		}
		log.Printf("Metrics server listening on %s", config.MetricsPort)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("Metrics server error: %v", err)
		}
	}()

	// Selective shadow mirroring (SHADOW_FILTER_MODE / SHADOW_FILTER_SQL_OPERATIONS /
	// SHADOW_FILTER_PATTERNS / SHADOW_SAMPLE_RATE). Done BEFORE the GCS query
	// logger so a filter-construction failure exits cleanly (no defer-leak).
	queryFilter, err := NewQueryFilter(config)
	if err != nil {
		log.Fatalf("Failed to create query filter: %v", err)
	}
	if queryFilter != nil {
		log.Printf("  Shadow Query Filter: %s", queryFilter)
	} else {
		log.Printf("  Shadow Query Filter: disabled (mirroring all SQL-carrying frames)")
	}

	// Optional GCS query logger.
	var queryLogger *QueryLogger
	if config.QueryLogGCSBucket != "" {
		ql, err := NewQueryLogger(QueryLoggerConfig{
			GCSBucket:     config.QueryLogGCSBucket,
			GCSPrefix:     config.QueryLogGCSPrefix,
			FlushInterval: config.QueryLogFlushInterval,
			BatchSize:     config.QueryLogBatchSize,
			BufferSize:    config.QueryLogBufferSize,
		})
		if err != nil {
			log.Printf("Warning: failed to initialize query logger, continuing without: %v", err)
		} else {
			ql.Start()
			defer ql.Close()
			queryLogger = ql
			log.Printf("Query logger initialized (bucket=%s, prefix=%s)",
				config.QueryLogGCSBucket, config.QueryLogGCSPrefix)
		}
	}

	proxy := NewPgProxy(config, listenerTLSConfig, backendTLSConfig)
	proxy.queryFilter = queryFilter
	proxy.drainer = drainer

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("Shutting down...")
		cancel()
	}()

	if err := proxy.Start(ctx, queryLogger); err != nil {
		cancel()
		log.Fatal(err) //nolint:gocritic // cancel() called explicitly above
	}
}

// pgShadowTLSSettingsWarning returns a startup warning when MySQL-only shadow TLS
// settings are set in pgwire mode, or "" when there is nothing to warn about.
func pgShadowTLSSettingsWarning(config *Config) string {
	if config.ShadowTLSCAFile == "" && config.ShadowTLSServerName == "" {
		return ""
	}
	return "WARNING: SHADOW_TLS_CA_FILE and SHADOW_TLS_SERVER_NAME have no effect in pgwire mode; " +
		"the pgwire shadow connection does not use them"
}
