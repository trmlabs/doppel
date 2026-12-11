// shadow_tls.go — TLS client configuration for the shadow hop on the MySQL path,
// and classification of shadow TLS handshake failures.
package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// buildShadowTLSConfig returns nil when shadow TLS is disabled. Certificates are
// verified by default against SHADOW_TLS_CA_FILE (or system roots) and
// SHADOW_TLS_SERVER_NAME (or SHADOW_HOST). SHADOW_TLS_INSECURE=true is the only
// way to skip verification, and it cannot be combined with the verification
// settings.
func buildShadowTLSConfig(config *Config) (*tls.Config, error) {
	if !config.ShadowTLSEnabled {
		return nil, nil
	}
	if config.ShadowTLSInsecure {
		if config.ShadowTLSCAFile != "" || config.ShadowTLSServerName != "" {
			return nil, errors.New("SHADOW_TLS_INSECURE=true cannot be combined with SHADOW_TLS_CA_FILE or " +
				"SHADOW_TLS_SERVER_NAME: unset SHADOW_TLS_INSECURE to verify the shadow certificate, " +
				"or unset SHADOW_TLS_CA_FILE and SHADOW_TLS_SERVER_NAME")
		}
		// The SHADOW_TLS_INSECURE warning is logged once by loadConfig.
		log.Printf("TLS enabled for shadow connections (insecure)")
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // explicit SHADOW_TLS_INSECURE opt-in
		}, nil
	}

	serverName := config.ShadowTLSServerName
	if serverName == "" {
		serverName = config.ShadowHost
	}
	conf, err := buildClientTLSConfig("shadow", serverName, config.ShadowTLSCAFile, false)
	if err != nil {
		return nil, err
	}
	log.Printf("TLS enabled for shadow connections (verified)")
	return conf, nil
}

// isCertVerificationError reports whether a TLS handshake error came from
// certificate verification (untrusted chain, wrong name, expired) rather than
// from the network or protocol.
func isCertVerificationError(err error) bool {
	var verifyErr *tls.CertificateVerificationError
	return errors.As(err, &verifyErr)
}

// rateLimitedLogger logs the first message, then at most one per interval; the
// next logged line carries the number of messages suppressed since the last
// logged line and that line's time.
type rateLimitedLogger struct {
	interval time.Duration
	now      func() time.Time
	logf     func(format string, args ...any)

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func (l *rateLimitedLogger) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.last.IsZero() && now.Sub(l.last) < l.interval {
		l.suppressed++
		return
	}
	msg := fmt.Sprintf(format, args...)
	if l.suppressed > 0 {
		msg = fmt.Sprintf("%s (%d similar messages suppressed since the last report at %s)", msg, l.suppressed, l.last.UTC().Format(time.RFC3339))
	}
	l.last = now
	l.suppressed = 0
	l.logf("%s", msg)
}

// shadowTLSVerifyLog rate-limits the per-connection verification ERROR: with a
// bad certificate every client connection fails the same way.
var shadowTLSVerifyLog = &rateLimitedLogger{interval: time.Minute, now: time.Now, logf: log.Printf}

// recordShadowTLSHandshakeError counts a failed shadow TLS handshake. Verification
// failures are counted separately (per connection) and logged at ERROR, rate
// limited: they mean mirroring is off for every client until the certificate or
// configuration is fixed.
func recordShadowTLSHandshakeError(err error, serverName string) {
	tlsFailures.Inc()
	if isCertVerificationError(err) {
		shadowTLSVerifyFailures.Inc()
		shadowTLSVerifyLog.Printf("ERROR: shadow TLS certificate verification failed (server_name=%q): %v; "+
			"shadow disabled for this client, primary traffic unaffected. Check SHADOW_TLS_CA_FILE / SHADOW_TLS_SERVER_NAME.",
			serverName, err)
	}
}
