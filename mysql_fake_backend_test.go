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
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// --- Test PKI ---

type testPKI struct {
	caFile   string
	certFile string
	keyFile  string
	leaf     tls.Certificate
}

// newTestPKI creates a CA and a leaf certificate valid for dnsName only (no IP
// SANs), written as PEM files under t.TempDir().
func newTestPKI(t *testing.T, dnsName string) *testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	p := &testPKI{
		caFile:   filepath.Join(dir, "ca.crt"),
		certFile: filepath.Join(dir, "tls.crt"),
		keyFile:  filepath.Join(dir, "tls.key"),
	}
	writePEM(t, p.caFile, "CERTIFICATE", caDER)
	writePEM(t, p.certFile, "CERTIFICATE", leafDER)
	writePEM(t, p.keyFile, "EC PRIVATE KEY", leafKeyDER)
	p.leaf, err = tls.LoadX509KeyPair(p.certFile, p.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// --- Scriptable fake MySQL backend ---

// fakeMySQLBackend is a minimal MySQL server for connection-phase tests. It does
// not verify passwords: the proxy forwards the client's auth bytes unchanged.
type fakeMySQLBackend struct {
	ln                   net.Listener
	advertiseSSL         bool
	tlsConfig            *tls.Config // non-nil: accept an SSLRequest and upgrade
	authSwitch           bool        // answer the first auth packet with an AuthSwitchRequest
	switchPlugin         string      // plugin named in the AuthSwitchRequest (default mysql_native_password)
	authMoreData         byte        // non-zero: answer auth with AuthMoreData 0x01 <authMoreData> (0x03 fast, 0x04 full)
	authErr              bool        // answer auth with an ERR packet
	endlessAuth          bool        // answer every auth packet with another AuthSwitchRequest
	stallAfterSSLRequest bool        // read the SSLRequest, then never answer
	stallAfterAuth       bool        // read the auth packet, then never answer
	silentGreeting       bool        // accept the connection, never send a greeting
	authDelay            time.Duration
	authGate             <-chan struct{} // non-nil: hold the auth reply until closed
	greetGate            <-chan struct{} // non-nil: hold the greeting until closed
	authSteps            []authStep      // scripted replies to the auth packet, sent before the OK
	deprecateEOF         bool            // advertise CLIENT_DEPRECATE_EOF in the greeting
	greetingOverride     []byte
	onCommand            func(conn net.Conn, pkt []byte) bool

	mu           sync.Mutex
	active       int // connections still being handled
	sslRequested bool
	authPackets  [][]byte // auth packet and any auth continuation packets, as received
	commands     [][]byte
}

func newFakeMySQLBackend(t *testing.T, configure func(*fakeMySQLBackend)) *fakeMySQLBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeMySQLBackend{ln: ln}
	if configure != nil {
		configure(b)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.active++
			b.mu.Unlock()
			go func() {
				defer func() {
					b.mu.Lock()
					b.active--
					b.mu.Unlock()
				}()
				b.handle(conn)
			}()
		}
	}()
	return b
}

func (b *fakeMySQLBackend) host() string {
	h, _, _ := net.SplitHostPort(b.ln.Addr().String())
	return h
}
func (b *fakeMySQLBackend) port() string {
	_, p, _ := net.SplitHostPort(b.ln.Addr().String())
	return p
}

func (b *fakeMySQLBackend) greeting() []byte {
	payload := []byte{10}
	payload = append(payload, []byte("5.7.0-fake")...)
	payload = append(payload, 0)
	payload = append(payload, 7, 0, 0, 0)            // connection id
	payload = append(payload, []byte("abcdefgh")...) // scramble part 1
	payload = append(payload, 0)                     // filler
	capLow := uint16(0x8200)                         // PROTOCOL_41 | SECURE_CONNECTION
	if b.advertiseSSL {
		capLow |= clientSSL
	}
	payload = binary.LittleEndian.AppendUint16(payload, capLow)
	capHigh := uint16(0)
	if b.deprecateEOF {
		capHigh |= uint16(clientDeprecateEOF >> 16)
	}
	payload = append(payload, 33, 0x02, 0x00) // charset, status
	payload = binary.LittleEndian.AppendUint16(payload, capHigh)
	payload = append(payload, 21) // auth data len
	payload = append(payload, make([]byte, 10)...)
	payload = append(payload, []byte("ijklmnopqrst")...)
	payload = append(payload, 0)
	return buildMySQLPacket(payload, 0)
}

// authStep is one scripted server packet in the auth exchange; with answer set
// the backend reads and records the client's reply before the next step.
type authStep struct {
	payload []byte
	answer  bool
}

func (b *fakeMySQLBackend) handle(conn net.Conn) {
	defer conn.Close()
	if b.silentGreeting {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	if b.greetGate != nil {
		<-b.greetGate
	}
	greeting := b.greeting()
	if b.greetingOverride != nil {
		greeting = b.greetingOverride
	}
	if _, err := conn.Write(greeting); err != nil {
		return
	}
	pkt, err := readMySQLPacket(conn)
	if err != nil {
		return
	}
	if isSSLRequest(pkt) && (b.tlsConfig != nil || b.stallAfterSSLRequest) {
		b.mu.Lock()
		b.sslRequested = true
		b.mu.Unlock()
		if b.stallAfterSSLRequest {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		tlsConn := tls.Server(conn, b.tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
		if pkt, err = readMySQLPacket(conn); err != nil {
			return
		}
	}
	b.recordAuth(pkt)
	seq := pkt[3]
	if b.stallAfterAuth {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	if b.authGate != nil {
		<-b.authGate
	}
	time.Sleep(b.authDelay)

	// reply sends payload and, if wantAnswer, records the client's answer.
	reply := func(payload []byte, wantAnswer bool) bool {
		if _, err := conn.Write(buildMySQLPacket(payload, seq+1)); err != nil {
			return false
		}
		seq++
		if !wantAnswer {
			return true
		}
		resp, err := readMySQLPacket(conn)
		if err != nil {
			return false
		}
		b.recordAuth(resp)
		seq = resp[3]
		return true
	}

	for _, step := range b.authSteps {
		if !reply(step.payload, step.answer) {
			return
		}
	}
	switch {
	case b.authErr:
		_, _ = conn.Write(buildMySQLErrPacket(seq+1, 1045, "28000", "Access denied"))
		return
	case b.endlessAuth:
		for reply(b.authSwitchPayload(), true) {
		}
		return
	case b.authMoreData == 0x03:
		if !reply([]byte{0x01, 0x03}, false) {
			return
		}
	case b.authMoreData != 0:
		if !reply([]byte{0x01, b.authMoreData}, true) {
			return
		}
	case b.authSwitch:
		if !reply(b.authSwitchPayload(), true) {
			return
		}
	}
	if _, err := conn.Write(buildMySQLOKPacket(seq + 1)); err != nil {
		return
	}

	for {
		cmd, err := readMySQLPacket(conn)
		if err != nil {
			return
		}
		b.mu.Lock()
		b.commands = append(b.commands, cmd)
		b.mu.Unlock()
		if b.onCommand != nil && b.onCommand(conn, cmd) {
			continue
		}
		if len(cmd) > 4 && cmd[4] == comQuit {
			return
		}
		if _, err := conn.Write(buildMySQLOKPacket(1)); err != nil {
			return
		}
	}
}

func (b *fakeMySQLBackend) authSwitchPayload() []byte {
	plugin := b.switchPlugin
	if plugin == "" {
		plugin = "mysql_native_password"
	}
	sw := append([]byte{0xFE}, plugin...)
	sw = append(sw, 0)
	sw = append(sw, "abcdefghijklmnopqrst"...)
	return append(sw, 0)
}

func (b *fakeMySQLBackend) recordAuth(pkt []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.authPackets = append(b.authPackets, append([]byte(nil), pkt...))
}

func (b *fakeMySQLBackend) snapshot() (sslRequested bool, auth, cmds [][]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sslRequested, append([][]byte(nil), b.authPackets...), append([][]byte(nil), b.commands...)
}

// waitIdle waits until every connection the backend accepted has been handled,
// so assertions on what it received cannot race the handler.
func (b *fakeMySQLBackend) waitIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		active := b.active
		b.mu.Unlock()
		if active == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fake backend handlers did not finish")
}

// closedAddr returns a host and port with nothing listening (shadow down).
func closedAddr(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	h, p, _ := net.SplitHostPort(addr)
	return h, p
}

// startProxy serves one client connection through proxy and returns the client side.
func startProxy(t *testing.T, proxy *TCPProxy) net.Conn {
	t.Helper()
	conn, _ := startProxyDone(t, proxy)
	return conn
}

// startProxyDone is startProxy plus a channel closed when handleConnection returns.
func startProxyDone(t *testing.T, proxy *TCPProxy) (net.Conn, <-chan struct{}) {
	t.Helper()
	done := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		defer close(done)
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
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn, done
}

// waitHandled waits for the proxy handler to return and then for the backends
// to finish handling what it sent them.
func waitHandled(t *testing.T, done <-chan struct{}, backends ...*fakeMySQLBackend) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy handler did not return")
	}
	for _, b := range backends {
		b.waitIdle(t)
	}
}

func baseMySQLConfig(primary *fakeMySQLBackend, shadowHost, shadowPort string) *Config {
	return &Config{
		ListenAddr:         "127.0.0.1:0",
		PrimaryHost:        primary.host(),
		PrimaryPort:        primary.port(),
		ShadowHost:         shadowHost,
		ShadowPort:         shadowPort,
		ShadowUser:         "shadowuser",
		ShadowPassword:     "shadowpass",
		ShadowQueueSize:    100,
		ShadowReadTimeout:  time.Second,
		ShadowDrainTimeout: 200 * time.Millisecond,
	}
}

// clientLogin performs the client side of the connection phase through the
// proxy. With useTLS it sends an SSLRequest first. It answers an auth switch or
// AuthMoreData (other than fast-auth success) with a 20-byte continuation. Returns the (possibly TLS) conn and the auth result packets.
func clientLogin(t *testing.T, conn net.Conn, useTLS bool) (net.Conn, []byte, [][]byte) {
	t.Helper()
	greeting, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	auth := buildTestAuthPacket("root", "pw", greeting)
	if useTLS {
		ssl, err := buildSSLRequestFromAuth(auth, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(ssl); err != nil {
			t.Fatal(err)
		}
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test client
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("client TLS handshake: %v", err)
		}
		conn = tlsConn
		auth = setClientSSL(auth)
		auth[3] = 2
	}
	if _, err := conn.Write(auth); err != nil {
		t.Fatal(err)
	}
	var responses [][]byte
	for i := 0; i < maxAuthRounds; i++ {
		resp, err := readMySQLPacket(conn)
		if err != nil {
			t.Fatalf("read auth response: %v", err)
		}
		responses = append(responses, resp)
		if resp[4] == 0x01 && len(resp) > 5 && resp[5] == 0x03 {
			continue // fast auth: the OK follows
		}
		if resp[4] != 0xFE && resp[4] != 0x01 {
			break
		}
		switchResp := buildMySQLPacket(make([]byte, 20), resp[3]+1)
		if _, err := conn.Write(switchResp); err != nil {
			t.Fatal(err)
		}
	}
	return conn, greeting, responses
}

func runQuery(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	if _, err := conn.Write(buildMySQLQueryPacket("SELECT 1", 0)); err != nil {
		t.Fatalf("write query: %v", err)
	}
	resp, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("read query response: %v", err)
	}
	return resp
}

func authCaps(pkt []byte) uint32 { return binary.LittleEndian.Uint32(pkt[4:8]) }

func (b *fakeMySQLBackend) authSwitchPayloadPacket() []byte {
	return buildMySQLPacket(b.authSwitchPayload(), 2)
}
