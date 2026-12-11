package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// shadowTestPKI is a CA plus a leaf cert valid only for dnsName (no IP SANs).
type shadowTestPKI struct {
	caFile string
	leaf   tls.Certificate
}

func newShadowTestPKI(t *testing.T, dnsName string) *shadowTestPKI {
	t.Helper()
	return newShadowTestPKIWithLeafValidity(t, dnsName, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

// newShadowTestPKIWithLeafValidity is newShadowTestPKI with the leaf's validity
// window set by the caller (e.g. an already expired leaf).
func newShadowTestPKIWithLeafValidity(t *testing.T, dnsName string, notBefore, notAfter time.Time) *shadowTestPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "shadow-test-ca"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &shadowTestPKI{
		caFile: caFile,
		leaf:   tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
	}
}

// tlsMySQLShadow is a fake MySQL shadow that requires TLS before auth. It does
// not check the password; it records whether auth arrived and what was mirrored.
type tlsMySQLShadow struct {
	ln       net.Listener
	tlsConf  *tls.Config
	mu       sync.Mutex
	authSeen bool
	commands int
	// handshakeFailed is closed when a server-side TLS handshake first fails
	// (e.g. the proxy rejected the certificate and aborted).
	handshakeFailed     chan struct{}
	handshakeFailedOnce sync.Once
}

func newTLSMySQLShadow(t *testing.T, cert tls.Certificate) *tlsMySQLShadow {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tlsMySQLShadow{ln: ln, tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		handshakeFailed: make(chan struct{})}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

func (s *tlsMySQLShadow) handle(conn net.Conn) {
	defer conn.Close()
	payload := []byte{10}
	payload = append(payload, []byte("5.7.0-shadow")...)
	payload = append(payload, 0, 1, 0, 0, 0)
	payload = append(payload, []byte("abcdefgh")...)
	payload = append(payload, 0)
	payload = binary.LittleEndian.AppendUint16(payload, 0x8200|clientSSL)
	payload = append(payload, 33, 0x02, 0x00, 0x00, 0x00, 21)
	payload = append(payload, make([]byte, 10)...)
	payload = append(payload, []byte("ijklmnopqrst")...)
	payload = append(payload, 0)
	if _, err := conn.Write(buildMySQLPacket(payload, 0)); err != nil {
		return
	}
	if _, err := readMySQLPacket(conn); err != nil { // SSLRequest
		return
	}
	tlsConn := tls.Server(conn, s.tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		s.handshakeFailedOnce.Do(func() { close(s.handshakeFailed) })
		return
	}
	auth, err := readMySQLPacket(tlsConn)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.authSeen = true
	s.mu.Unlock()
	if _, err := tlsConn.Write(buildMySQLOKPacket(auth[3] + 1)); err != nil {
		return
	}
	for {
		if _, err := readMySQLPacket(tlsConn); err != nil {
			return
		}
		s.mu.Lock()
		s.commands++
		s.mu.Unlock()
		if _, err := tlsConn.Write(buildMySQLOKPacket(1)); err != nil {
			return
		}
	}
}

// waitForCommands polls until the shadow has seen n mirrored commands or 2s pass.
func (s *tlsMySQLShadow) waitForCommands(n int) (bool, int) {
	for i := 0; i < 100; i++ {
		if authSeen, cmds := s.state(); cmds >= n {
			return authSeen, cmds
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s.state()
}

func (s *tlsMySQLShadow) state() (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authSeen, s.commands
}

// runOneQueryThroughProxy logs in through the proxy, runs one COM_QUERY and
// returns the response packet. Fails the test if the primary path breaks.
func runOneQueryThroughProxy(t *testing.T, proxy *TCPProxy) []byte {
	t.Helper()
	conn := loginMockThroughProxy(t, proxy)
	defer conn.Close()
	return queryThroughProxy(t, conn, "SELECT 1")
}

// loginMockThroughProxy logs in through the proxy and returns the open client conn.
func loginMockThroughProxy(t *testing.T, proxy *TCPProxy) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.handleConnection(conn, nil)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	greeting, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if _, err := conn.Write(buildTestAuthPacket("root", "primarypass", greeting)); err != nil {
		t.Fatal(err)
	}
	if resp, err := readMySQLPacket(conn); err != nil || resp[4] != 0x00 {
		t.Fatalf("primary auth through proxy failed: %v %v", resp, err)
	}
	return conn
}

// queryThroughProxy sends one COM_QUERY on an open client conn and returns the
// response packet.
func queryThroughProxy(t *testing.T, conn net.Conn, sql string) []byte {
	t.Helper()
	if _, err := conn.Write(buildMySQLQueryPacket(sql, 0)); err != nil {
		t.Fatal(err)
	}
	resp, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("query %q through proxy failed: %v", sql, err)
	}
	return resp
}

func shadowTLSTestConfig(t *testing.T, primary *MockMySQLServer, shadow *tlsMySQLShadow) *Config {
	t.Helper()
	ph, pp, _ := net.SplitHostPort(primary.Addr())
	sh, sp, _ := net.SplitHostPort(shadow.ln.Addr().String())
	return &Config{
		PrimaryHost:        ph,
		PrimaryPort:        pp,
		ShadowHost:         sh,
		ShadowPort:         sp,
		ShadowUser:         "shadowuser",
		ShadowPassword:     "shadowpass",
		ShadowQueueSize:    10,
		ShadowReadTimeout:  time.Second,
		ShadowDrainTimeout: time.Second,
		ShadowTLSEnabled:   true,
	}
}

func TestBuildShadowTLSConfig(t *testing.T) {
	pki := newShadowTestPKI(t, "shadow.test")
	dir := t.TempDir()
	emptyPEM := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(emptyPEM, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	notPEM := filepath.Join(dir, "not-pem.pem")
	if err := os.WriteFile(notPEM, []byte("not a cert\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if c, err := buildShadowTLSConfig(&Config{}); c != nil || err != nil {
		t.Errorf("disabled: got %v, %v; want nil, nil", c, err)
	}

	c, err := buildShadowTLSConfig(&Config{ShadowTLSEnabled: true, ShadowHost: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if c.InsecureSkipVerify || c.ServerName != "10.0.0.2" || c.RootCAs != nil {
		t.Errorf("default: insecure=%v server_name=%q custom_roots=%v; want verify against SHADOW_HOST with system roots",
			c.InsecureSkipVerify, c.ServerName, c.RootCAs != nil)
	}
	if c.MinVersion != tls.VersionTLS12 {
		t.Errorf("default: MinVersion=%#x, want TLS 1.2", c.MinVersion)
	}

	c, err = buildShadowTLSConfig(&Config{ShadowTLSEnabled: true, ShadowHost: "10.0.0.2",
		ShadowTLSServerName: "shadow.test", ShadowTLSCAFile: pki.caFile})
	if err != nil {
		t.Fatal(err)
	}
	if c.InsecureSkipVerify || c.ServerName != "shadow.test" || c.RootCAs == nil {
		t.Error("CA file and server name override not applied")
	}

	c, err = buildShadowTLSConfig(&Config{ShadowTLSEnabled: true, ShadowTLSInsecure: true, ShadowHost: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.InsecureSkipVerify {
		t.Error("SHADOW_TLS_INSECURE=true must skip verification")
	}
	if c.MinVersion != tls.VersionTLS12 {
		t.Errorf("insecure: MinVersion=%#x, want TLS 1.2", c.MinVersion)
	}

	for name, cfg := range map[string]*Config{
		"insecure + CA file":     {ShadowTLSEnabled: true, ShadowTLSInsecure: true, ShadowTLSCAFile: pki.caFile},
		"insecure + server name": {ShadowTLSEnabled: true, ShadowTLSInsecure: true, ShadowTLSServerName: "shadow.test"},
	} {
		_, err := buildShadowTLSConfig(cfg)
		if err == nil {
			t.Errorf("%s: expected a startup error", name)
			continue
		}
		for _, v := range []string{"SHADOW_TLS_INSECURE", "SHADOW_TLS_CA_FILE", "SHADOW_TLS_SERVER_NAME"} {
			if !strings.Contains(err.Error(), v) {
				t.Errorf("%s: error %q does not name %s", name, err, v)
			}
		}
	}

	for _, bad := range []string{"/nonexistent/ca.pem", emptyPEM, notPEM} {
		if _, err := buildShadowTLSConfig(&Config{ShadowTLSEnabled: true, ShadowTLSCAFile: bad}); err == nil {
			t.Errorf("expected an error for CA file %s", bad)
		}
	}
}

func TestNewTCPProxyShadowTLSBadCAFile(t *testing.T) {
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2",
		ShadowTLSEnabled: true, ShadowTLSCAFile: "/nonexistent/ca.pem"}
	if _, err := NewTCPProxy(cfg); err == nil {
		t.Fatal("expected startup error for an unreadable shadow CA file")
	}
}

func TestIsCertVerificationError(t *testing.T) {
	pki := newShadowTestPKI(t, "shadow.test")
	other := newShadowTestPKI(t, "shadow.test")
	handshakeErr := func(serverCert tls.Certificate, clientConf *tls.Config) error {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{serverCert}}).Handshake()
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return tls.Client(c, clientConf).Handshake()
	}
	pool := func(p *shadowTestPKI) *x509.CertPool {
		pemBytes, _ := os.ReadFile(p.caFile)
		cp := x509.NewCertPool()
		cp.AppendCertsFromPEM(pemBytes)
		return cp
	}

	if err := handshakeErr(pki.leaf, &tls.Config{ServerName: "shadow.test", RootCAs: pool(other)}); !isCertVerificationError(err) {
		t.Errorf("untrusted CA: %v not classified as verification error", err)
	}
	if err := handshakeErr(pki.leaf, &tls.Config{ServerName: "wrong.test", RootCAs: pool(pki)}); !isCertVerificationError(err) {
		t.Errorf("hostname mismatch: %v not classified as verification error", err)
	}
	expired := newShadowTestPKIWithLeafValidity(t, "shadow.test", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if err := handshakeErr(expired.leaf, &tls.Config{ServerName: "shadow.test", RootCAs: pool(expired)}); !isCertVerificationError(err) {
		t.Errorf("expired leaf: %v not classified as verification error", err)
	}
	if isCertVerificationError(io.EOF) {
		t.Error("io.EOF must not be classified as a verification error")
	}
}

func TestShadowTLSVerifiedMirrorsQueries(t *testing.T) {
	pki := newShadowTestPKI(t, "shadow.test")
	primary, err := NewMockMySQLServer("root", "primarypass", buildMySQLOKPacket(1))
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	shadow := newTLSMySQLShadow(t, pki.leaf)

	cfg := shadowTLSTestConfig(t, primary, shadow)
	cfg.ShadowTLSCAFile = pki.caFile
	cfg.ShadowTLSServerName = "shadow.test" // SHADOW_HOST is 127.0.0.1, not in the cert
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := counterValue(t, shadowTLSVerifyFailures)

	if resp := runOneQueryThroughProxy(t, proxy); resp[4] != 0x00 {
		t.Fatalf("query response 0x%02X, want OK", resp[4])
	}
	if authSeen, cmds := shadow.waitForCommands(1); !authSeen || cmds != 1 {
		t.Errorf("shadow auth=%v commands=%d, want verified TLS session with 1 mirrored query", authSeen, cmds)
	}
	if got := counterValue(t, shadowTLSVerifyFailures) - before; got != 0 {
		t.Errorf("verify failures increased by %v, want 0", got)
	}
}

func TestShadowTLSVerifyFailurePrimaryUnaffected(t *testing.T) {
	pki := newShadowTestPKI(t, "shadow.test")
	other := newShadowTestPKI(t, "shadow.test")
	expired := newShadowTestPKIWithLeafValidity(t, "shadow.test", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))

	cases := []struct {
		name       string
		shadowPKI  *shadowTestPKI
		caFile     string
		serverName string
	}{
		{"untrusted CA", pki, other.caFile, "shadow.test"},
		{"server name mismatch", pki, pki.caFile, "wrong.test"},
		{"default server name is SHADOW_HOST (IP not in cert)", pki, pki.caFile, ""},
		{"system roots do not trust a private CA", pki, "", "shadow.test"},
		{"expired shadow certificate", expired, expired.caFile, "shadow.test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary, err := NewMockMySQLServer("root", "primarypass", buildMySQLOKPacket(1))
			if err != nil {
				t.Fatal(err)
			}
			defer primary.Close()
			shadow := newTLSMySQLShadow(t, tc.shadowPKI.leaf)

			cfg := shadowTLSTestConfig(t, primary, shadow)
			cfg.ShadowTLSCAFile = tc.caFile
			cfg.ShadowTLSServerName = tc.serverName
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			beforeVerify := counterValue(t, shadowTLSVerifyFailures)
			beforeWithout := counterValue(t, connectionsWithoutShadow)
			beforeFailures := counterValue(t, connectionFailures.WithLabelValues("shadow"))
			beforeInitFailed := counterValue(t, shadowDropped.WithLabelValues("init_failed"))

			conn := loginMockThroughProxy(t, proxy)
			defer conn.Close()
			if resp := queryThroughProxy(t, conn, "SELECT 1"); resp[4] != 0x00 {
				t.Fatalf("query response 0x%02X, want OK from primary", resp[4])
			}
			// Shadow setup runs in the background. The fake shadow sees the proxy
			// abort the handshake first; the proxy then counts the failure.
			select {
			case <-shadow.handshakeFailed:
			case <-time.After(5 * time.Second):
				t.Fatal("the shadow never saw the proxy abort the TLS handshake")
			}
			waitFor(t, 5*time.Second, "the verify failure to be counted", func() bool {
				return counterValue(t, shadowTLSVerifyFailures)-beforeVerify >= 1 &&
					counterValue(t, connectionsWithoutShadow)-beforeWithout >= 1
			})

			// The same client connection keeps working on the primary.
			if resp := queryThroughProxy(t, conn, "SELECT 2"); resp[4] != 0x00 {
				t.Fatalf("second query response 0x%02X, want OK from primary after the shadow failed", resp[4])
			}
			if got := len(primary.Received()); got != 2 {
				t.Errorf("primary received %d commands, want 2", got)
			}
			if authSeen, _ := shadow.state(); authSeen {
				t.Error("shadow received credentials over an unverified TLS session")
			}
			if got := counterValue(t, shadowTLSVerifyFailures) - beforeVerify; got != 1 {
				t.Errorf("shadow_tls_verify_failures increased by %v, want 1", got)
			}
			if got := counterValue(t, connectionsWithoutShadow) - beforeWithout; got != 1 {
				t.Errorf("connections_without_shadow increased by %v, want 1", got)
			}
			if got := counterValue(t, connectionFailures.WithLabelValues("shadow")) - beforeFailures; got != 1 {
				t.Errorf("connection_failures{shadow} increased by %v, want 1", got)
			}
			waitFor(t, 5*time.Second, "both mirrored queries to be dropped as init_failed", func() bool {
				return counterValue(t, shadowDropped.WithLabelValues("init_failed"))-beforeInitFailed >= 2
			})
		})
	}
}

// Failures that are not certificate verification (a stalled TLS handshake, a
// refused dial) disable the shadow for the client but must not be counted as
// verify failures.
func TestShadowTLSNonVerifyFailuresNotCounted(t *testing.T) {
	const timeout = 300 * time.Millisecond
	pki := newShadowTestPKI(t, "shadow.test")

	cases := []struct {
		name   string
		shadow func(t *testing.T) (host, port string, sslRequested func() bool)
	}{
		{"shadow stalls the TLS handshake", func(t *testing.T) (string, string, func() bool) {
			b := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.advertiseSSL = true
				b.stallAfterSSLRequest = true
			})
			return b.host(), b.port(), func() bool { ssl, _, _ := b.snapshot(); return ssl }
		}},
		{"shadow refuses the dial", func(t *testing.T) (string, string, func() bool) {
			h, p := closedAddr(t)
			return h, p, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, nil)
			sh, sp, sslRequested := tc.shadow(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.ShadowTLSEnabled = true
			cfg.ShadowTLSCAFile = pki.caFile
			cfg.ShadowTLSServerName = "shadow.test"
			cfg.ShadowHandshakeTimeout = timeout
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			beforeVerify := counterValue(t, shadowTLSVerifyFailures)
			before := readShadowCounters()

			conn, done := startProxyDone(t, proxy)
			conn, _, _ = clientLogin(t, conn, false)
			start := time.Now()
			queryOK(t, conn, "SELECT 1")
			waitFor(t, 5*time.Second, "shadow setup to fail", func() bool {
				return readShadowCounters().delta(before).without == 1
			})
			if elapsed := time.Since(start); elapsed > timeout+2*time.Second {
				t.Errorf("shadow setup gave up after %v, want about the %v handshake timeout", elapsed, timeout)
			}
			queryOK(t, conn, "SELECT 2")
			if sslRequested != nil && !sslRequested() {
				t.Error("the shadow never received an SSLRequest; the TLS upgrade was not exercised")
			}
			if d := readShadowCounters().delta(before); d.failures != 1 || d.with != 0 {
				t.Errorf("connection_failures{shadow}/with_shadow deltas = %v/%v, want 1/0", d.failures, d.with)
			}
			if got := counterValue(t, shadowTLSVerifyFailures) - beforeVerify; got != 0 {
				t.Errorf("shadow_tls_verify_failures increased by %v, want 0", got)
			}
			conn.Close()
			waitHandled(t, done, primary)
		})
	}
}

func TestRateLimitedLogger(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var lines []string
	l := &rateLimitedLogger{
		interval: time.Minute,
		now:      func() time.Time { return now },
		logf:     func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	}
	l.Printf("fail %d", 1) // logged
	now = now.Add(10 * time.Second)
	l.Printf("fail %d", 2) // suppressed
	now = now.Add(40 * time.Second)
	l.Printf("fail %d", 3) // suppressed (50s since last)
	now = now.Add(10 * time.Second)
	l.Printf("fail %d", 4) // logged with count 2
	now = now.Add(2 * time.Minute)
	l.Printf("fail %d", 5) // logged, nothing suppressed

	want := []string{
		"fail 1",
		"fail 4 (2 similar messages suppressed since the last report at 2026-01-01T00:00:00Z)",
		"fail 5",
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines %q, want %q", len(lines), lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestRecordShadowTLSHandshakeErrorCountsEveryFailureLogsRateLimited(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var lines []string
	orig := shadowTLSVerifyLog
	shadowTLSVerifyLog = &rateLimitedLogger{
		interval: time.Minute,
		now:      func() time.Time { return now },
		logf:     func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	}
	t.Cleanup(func() { shadowTLSVerifyLog = orig })

	verifyErr := &tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}
	beforeVerify := counterValue(t, shadowTLSVerifyFailures)
	beforeTLS := counterValue(t, tlsFailures)
	for i := 0; i < 5; i++ {
		recordShadowTLSHandshakeError(verifyErr, "shadow.test")
		now = now.Add(time.Second)
	}
	recordShadowTLSHandshakeError(io.EOF, "shadow.test") // not a verify failure: counted only as a TLS failure

	if got := counterValue(t, shadowTLSVerifyFailures) - beforeVerify; got != 5 {
		t.Errorf("shadow_tls_verify_failures increased by %v, want 5 (one per connection)", got)
	}
	if got := counterValue(t, tlsFailures) - beforeTLS; got != 6 {
		t.Errorf("tls_failures increased by %v, want 6", got)
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "ERROR: shadow TLS certificate verification failed") {
		t.Errorf("logged %q, want exactly one ERROR line within the interval", lines)
	}
}

func TestPgShadowTLSSettingsWarning(t *testing.T) {
	if msg := pgShadowTLSSettingsWarning(&Config{ShadowTLSEnabled: true}); msg != "" {
		t.Errorf("no CA file or server name: got warning %q, want none", msg)
	}
	for name, cfg := range map[string]*Config{
		"CA file":     {ShadowTLSCAFile: "/etc/ca.pem"},
		"server name": {ShadowTLSServerName: "shadow.test"},
	} {
		if msg := pgShadowTLSSettingsWarning(cfg); !strings.HasPrefix(msg, "WARNING:") || !strings.Contains(msg, "pgwire") {
			t.Errorf("%s: got %q, want a pgwire WARNING", name, msg)
		}
	}
}

func TestShadowTLSInsecureOptInSkipsVerification(t *testing.T) {
	pki := newShadowTestPKI(t, "shadow.test")
	primary, err := NewMockMySQLServer("root", "primarypass", buildMySQLOKPacket(1))
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	shadow := newTLSMySQLShadow(t, pki.leaf)

	cfg := shadowTLSTestConfig(t, primary, shadow)
	cfg.ShadowTLSInsecure = true // no CA, IP host: would fail verification
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp := runOneQueryThroughProxy(t, proxy); resp[4] != 0x00 {
		t.Fatalf("query response 0x%02X, want OK", resp[4])
	}
	if authSeen, cmds := shadow.waitForCommands(1); !authSeen || cmds != 1 {
		t.Errorf("shadow auth=%v commands=%d, want mirroring with verification skipped", authSeen, cmds)
	}
}

func TestShadowTLSConfigFromEnv(t *testing.T) {
	// Empty means unset to getEnv, so the defaults apply whatever the caller's env holds.
	t.Setenv("SHADOW_TLS_ENABLED", "")
	t.Setenv("SHADOW_TLS_INSECURE", "")
	t.Setenv("SHADOW_TLS_CA_FILE", "/etc/shadow-ca.pem")
	t.Setenv("SHADOW_TLS_SERVER_NAME", "shadow.example.test")
	cfg := loadConfig()
	if cfg.ShadowTLSCAFile != "/etc/shadow-ca.pem" || cfg.ShadowTLSServerName != "shadow.example.test" {
		t.Errorf("got CA=%q server_name=%q", cfg.ShadowTLSCAFile, cfg.ShadowTLSServerName)
	}
	if cfg.ShadowTLSInsecure {
		t.Error("SHADOW_TLS_INSECURE must default to false (verify)")
	}
}
