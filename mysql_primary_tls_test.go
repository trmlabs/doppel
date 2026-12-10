package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// --- Primary TLS ---

func TestMySQLPrimaryTLSVerifiedWithCAAndServerName(t *testing.T) {
	pki := newTestPKI(t, "mysql-primary.test")
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
		b.advertiseSSL = true
		b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{pki.leaf}, MinVersion: tls.VersionTLS12}
	})
	sh, sp := closedAddr(t)
	cfg := baseMySQLConfig(primary, sh, sp)
	cfg.MySQLPrimaryTLSEnabled = true
	cfg.PrimaryTLSCAFile = pki.caFile
	cfg.PrimaryTLSServerName = "mysql-primary.test" // PrimaryHost is 127.0.0.1, not in the cert

	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatalf("NewTCPProxy: %v", err)
	}
	conn, greeting, responses := clientLogin(t, startProxy(t, proxy), false)

	if handshakeAdvertisesSSL(greeting) {
		t.Error("plain listener must not advertise CLIENT_SSL to the client")
	}
	if got := responses[len(responses)-1]; got[4] != 0x00 || got[3] != 2 {
		t.Fatalf("client auth result: type=0x%02X seq=%d, want OK seq=2", got[4], got[3])
	}
	if resp := runQuery(t, conn); resp[4] != 0x00 {
		t.Fatalf("query response type 0x%02X, want OK", resp[4])
	}

	sslRequested, auth, cmds := primary.snapshot()
	if !sslRequested {
		t.Error("primary did not receive an SSLRequest")
	}
	if len(auth) != 1 || auth[0][3] != 2 {
		t.Fatalf("primary auth packets = %d (seq %v), want 1 with seq 2", len(auth), auth)
	}
	if authCaps(auth[0])&clientSSL == 0 {
		t.Error("auth packet sent over primary TLS must set CLIENT_SSL")
	}
	if authCaps(auth[0])&clientDeprecateEOF != 0 {
		t.Error("CLIENT_DEPRECATE_EOF must be stripped from the primary auth packet")
	}
	if len(cmds) != 1 || cmds[0][4] != comQuery {
		t.Errorf("primary commands = %d, want the one COM_QUERY", len(cmds))
	}
}

// Each case must send the client an ERR and disconnect it without the primary
// ever seeing the client's auth packet (no credentials over plaintext or an
// unverified peer).
func TestMySQLPrimaryTLSFailsClosed(t *testing.T) {
	pki := newTestPKI(t, "mysql-primary.test")
	otherPKI := newTestPKI(t, "mysql-primary.test")
	serverTLS := &tls.Config{Certificates: []tls.Certificate{pki.leaf}, MinVersion: tls.VersionTLS12}

	cases := []struct {
		name       string
		advertise  bool
		serverTLS  *tls.Config
		caFile     string
		serverName string
	}{
		{"primary does not advertise SSL", false, nil, pki.caFile, "mysql-primary.test"},
		{"cert from untrusted CA", true, serverTLS, otherPKI.caFile, "mysql-primary.test"},
		{"server name mismatch", true, serverTLS, pki.caFile, "other.test"},
		{"default server name is PrimaryHost (IP not in cert)", true, serverTLS, pki.caFile, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.advertiseSSL = tc.advertise
				b.tlsConfig = tc.serverTLS
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.MySQLPrimaryTLSEnabled = true
			cfg.PrimaryTLSCAFile = tc.caFile
			cfg.PrimaryTLSServerName = tc.serverName
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatalf("NewTCPProxy: %v", err)
			}
			conn, done := startProxyDone(t, proxy)

			// With no SSL advertised the proxy answers with ERR instead of a greeting.
			wantSeq := byte(0)
			pkt, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatalf("read greeting: %v", err)
			}
			if pkt[4] == 0x0a {
				if _, err := conn.Write(buildTestAuthPacket("root", "pw", pkt)); err != nil {
					t.Fatal(err)
				}
				wantSeq = 2
				if pkt, err = readMySQLPacket(conn); err != nil {
					t.Fatalf("expected an ERR packet, got %v", err)
				}
			}
			if pkt[4] != 0xFF || pkt[3] != wantSeq {
				t.Fatalf("client got type=0x%02X seq=%d, want ERR seq=%d", pkt[4], pkt[3], wantSeq)
			}
			if code := binary.LittleEndian.Uint16(pkt[5:7]); code != erHandshakeError {
				t.Errorf("ERR code = %d, want %d", code, erHandshakeError)
			}
			if _, err := readMySQLPacket(conn); err == nil {
				t.Fatal("expected the client to be disconnected after the ERR")
			}
			waitHandled(t, done, primary)
			if _, auth, _ := primary.snapshot(); len(auth) != 0 {
				t.Fatalf("primary received %d auth packet(s); credentials must not be sent", len(auth))
			}
		})
	}
}

func TestNewTCPProxyMySQLPrimaryTLSBadCAFile(t *testing.T) {
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2",
		MySQLPrimaryTLSEnabled: true, PrimaryTLSCAFile: "/nonexistent/ca.pem"}
	if _, err := NewTCPProxy(cfg); err == nil {
		t.Fatal("expected startup error for an unreadable primary CA file")
	}
}

func TestNewTCPProxyPrimaryTLSOnlyWhenMySQLFlagSet(t *testing.T) {
	// PRIMARY_TLS_ENABLED is the pgwire flag; it must not change the MySQL path.
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2", PrimaryTLSEnabled: true}
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.primaryTLSConfig != nil {
		t.Error("primaryTLSConfig must stay nil unless MySQLPrimaryTLSEnabled is set")
	}
}

func TestBuildPrimaryTLSConfigServerName(t *testing.T) {
	cfg := &Config{PrimaryHost: "10.0.0.1"}
	c, err := buildPrimaryTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerName != "10.0.0.1" {
		t.Errorf("default ServerName = %q, want PrimaryHost", c.ServerName)
	}
	cfg.PrimaryTLSServerName = "db.example.test"
	if c, _ = buildPrimaryTLSConfig(cfg); c.ServerName != "db.example.test" {
		t.Errorf("ServerName = %q, want override", c.ServerName)
	}
}

// --- Plain listener greeting ---

func TestPlainListenerClearsClientSSLInGreeting(t *testing.T) {
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.advertiseSSL = true })
	sh, sp := closedAddr(t)
	proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
	if err != nil {
		t.Fatal(err)
	}
	conn, greeting, responses := clientLogin(t, startProxy(t, proxy), false)
	if handshakeAdvertisesSSL(greeting) {
		t.Fatal("plain listener forwarded CLIENT_SSL; clients would attempt TLS the proxy cannot serve")
	}
	if responses[0][4] != 0x00 {
		t.Fatalf("auth result 0x%02X, want OK", responses[0][4])
	}
	if resp := runQuery(t, conn); resp[4] != 0x00 {
		t.Fatalf("query response 0x%02X, want OK", resp[4])
	}
}

// --- Auth switch ---

func TestAuthSwitchSequenceNumbers(t *testing.T) {
	listenerPKI := newTestPKI(t, "proxy.test")
	primaryPKI := newTestPKI(t, "mysql-primary.test")

	cases := []struct {
		name       string
		clientTLS  bool
		primaryTLS bool
		// sequence numbers: auth as seen by primary, switch response as seen by
		// primary, and client-visible switch request / final OK.
		primaryAuthSeq, primarySwitchRespSeq, clientSwitchSeq, clientOKSeq byte
	}{
		{"plain both legs", false, false, 1, 3, 2, 4},
		{"client TLS only", true, false, 1, 3, 3, 5},
		{"primary TLS only", false, true, 2, 4, 2, 4},
		{"TLS both legs", true, true, 2, 4, 3, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.authSwitch = true
				b.advertiseSSL = tc.primaryTLS
				if tc.primaryTLS {
					b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
				}
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			if tc.clientTLS {
				cfg.TLSEnabled = true
				cfg.TLSCertFile = listenerPKI.certFile
				cfg.TLSKeyFile = listenerPKI.keyFile
			}
			if tc.primaryTLS {
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			conn, _, responses := clientLogin(t, startProxy(t, proxy), tc.clientTLS)
			if len(responses) != 2 {
				t.Fatalf("client saw %d auth responses, want switch + OK", len(responses))
			}
			if responses[0][4] != 0xFE || responses[0][3] != tc.clientSwitchSeq {
				t.Errorf("switch request: type=0x%02X seq=%d, want 0xFE seq=%d", responses[0][4], responses[0][3], tc.clientSwitchSeq)
			}
			if responses[1][4] != 0x00 || responses[1][3] != tc.clientOKSeq {
				t.Errorf("final: type=0x%02X seq=%d, want OK seq=%d", responses[1][4], responses[1][3], tc.clientOKSeq)
			}
			_, auth, _ := primary.snapshot()
			if len(auth) != 2 {
				t.Fatalf("primary auth packets = %d, want 2", len(auth))
			}
			if auth[0][3] != tc.primaryAuthSeq || auth[1][3] != tc.primarySwitchRespSeq {
				t.Errorf("primary seqs = %d,%d, want %d,%d", auth[0][3], auth[1][3], tc.primaryAuthSeq, tc.primarySwitchRespSeq)
			}
			if resp := runQuery(t, conn); resp[4] != 0x00 {
				t.Fatalf("query after auth switch: 0x%02X, want OK", resp[4])
			}
		})
	}
}

func TestClientTLSListenerPlainClientStripsDeprecateEOF(t *testing.T) {
	listenerPKI := newTestPKI(t, "proxy.test")
	primary := newFakeMySQLBackend(t, nil)
	sh, sp := closedAddr(t)
	cfg := baseMySQLConfig(primary, sh, sp)
	cfg.TLSEnabled = true
	cfg.TLSCertFile = listenerPKI.certFile
	cfg.TLSKeyFile = listenerPKI.keyFile
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn := startProxy(t, proxy)
	greeting, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	auth := buildTestAuthPacket("root", "pw", greeting)
	binary.LittleEndian.PutUint32(auth[4:8], authCaps(auth)|clientDeprecateEOF)
	if _, err := conn.Write(auth); err != nil {
		t.Fatal(err)
	}
	if resp, err := readMySQLPacket(conn); err != nil || resp[4] != 0x00 {
		t.Fatalf("auth result: %v %v", resp, err)
	}
	_, got, _ := primary.snapshot()
	if authCaps(got[0])&clientDeprecateEOF != 0 {
		t.Error("CLIENT_DEPRECATE_EOF must be stripped when a TLS listener serves a plain client")
	}
}

// --- Connection-phase deadline ---

func TestMySQLHandshakeDeadline(t *testing.T) {
	primaryPKI := newTestPKI(t, "mysql-primary.test")
	listenerPKI := newTestPKI(t, "proxy.test")
	const timedOut = "proxy: timed out waiting for upstream server"
	cases := []struct {
		name      string
		configure func(*fakeMySQLBackend)
		// primaryTLS enables MYSQL_PRIMARY_TLS_ENABLED; clientTLS a TLS listener.
		primaryTLS, clientTLS bool
		// client: "auth" sends the auth packet, "silent" sends nothing after the
		// greeting, "ssl-stall" sends an SSLRequest and never starts TLS.
		client  string
		wantErr string // expected ERR message; "" = disconnect without an ERR
		wantSeq byte
		greeted bool
	}{
		{"primary sends no greeting", func(b *fakeMySQLBackend) { b.silentGreeting = true }, false, false, "", timedOut, 0, false},
		{"primary stalls after SSLRequest", func(b *fakeMySQLBackend) { b.advertiseSSL = true; b.stallAfterSSLRequest = true }, true, false, "auth", timedOut, 2, true},
		{"primary stalls mid-auth", func(b *fakeMySQLBackend) { b.stallAfterAuth = true }, false, false, "auth", timedOut, 2, true},
		{"client stalls before auth", nil, false, false, "silent", "", 0, true},
		{"client stalls in its TLS handshake", nil, false, true, "ssl-stall", "", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, tc.configure)
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.MySQLHandshakeTimeout = 300 * time.Millisecond
			if tc.primaryTLS {
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			if tc.clientTLS {
				cfg.TLSEnabled = true
				cfg.TLSCertFile = listenerPKI.certFile
				cfg.TLSKeyFile = listenerPKI.keyFile
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			conn, done := startProxyDone(t, proxy)
			start := time.Now()
			if tc.greeted {
				greeting, err := readMySQLPacket(conn)
				if err != nil {
					t.Fatalf("read greeting: %v", err)
				}
				auth := buildTestAuthPacket("root", "pw", greeting)
				switch tc.client {
				case "auth":
					_, err = conn.Write(auth)
				case "ssl-stall":
					var ssl []byte
					if ssl, err = buildSSLRequestFromAuth(auth, 1); err == nil {
						_, err = conn.Write(ssl)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			pkt, err := readMySQLPacket(conn)
			if tc.wantErr == "" {
				if err == nil {
					t.Fatalf("got packet type 0x%02X, want a disconnect without an ERR", pkt[4])
				}
			} else {
				if err != nil {
					t.Fatalf("want ERR %q, got %v", tc.wantErr, err)
				}
				if pkt[4] != 0xFF || pkt[3] != tc.wantSeq || mysqlErrMessage(pkt) != tc.wantErr {
					t.Fatalf("client got type=0x%02X seq=%d %q, want ERR seq %d %q", pkt[4], pkt[3], mysqlErrMessage(pkt), tc.wantSeq, tc.wantErr)
				}
				if _, err := readMySQLPacket(conn); err == nil {
					t.Fatal("expected the client to be disconnected after the ERR")
				}
			}
			waitHandled(t, done)
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("handler returned after %v, want about the 300ms deadline", elapsed)
			}
		})
	}
}

// MYSQL_HANDSHAKE_TIMEOUT_MS=0 applies no deadline: a login slower than a short
// deadline completes with 0 and is cut off with the short deadline.
func TestMySQLHandshakeDeadlineDisabled(t *testing.T) {
	const authDelay = 150 * time.Millisecond
	for _, tc := range []struct {
		timeout time.Duration
		wantOK  bool
	}{{0, true}, {50 * time.Millisecond, false}} {
		t.Run(tc.timeout.String(), func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.authDelay = authDelay })
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.MySQLHandshakeTimeout = tc.timeout
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, _, responses := clientLogin(t, startProxy(t, proxy), false)
			last := responses[len(responses)-1]
			if tc.wantOK && last[4] != 0x00 {
				t.Fatalf("login with the deadline disabled: 0x%02X %q, want OK", last[4], mysqlErrMessage(last))
			}
			if !tc.wantOK && (last[4] != 0xFF || !strings.Contains(mysqlErrMessage(last), "timed out")) {
				t.Fatalf("login slower than the deadline: 0x%02X %q, want the timeout ERR", last[4], mysqlErrMessage(last))
			}
		})
	}
}

func TestNewTCPProxyRejectsNegativeHandshakeTimeout(t *testing.T) {
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2", MySQLHandshakeTimeout: -time.Millisecond}
	if _, err := NewTCPProxy(cfg); err == nil || !strings.Contains(err.Error(), "MYSQL_HANDSHAKE_TIMEOUT_MS") {
		t.Fatalf("want an error naming MYSQL_HANDSHAKE_TIMEOUT_MS, got %v", err)
	}
}

func TestMySQLHandshakeDeadlineClearedAfterLogin(t *testing.T) {
	primaryPKI := newTestPKI(t, "mysql-primary.test")
	for _, primaryTLS := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain primary", true: "TLS primary"}[primaryTLS], func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.advertiseSSL = primaryTLS
				if primaryTLS {
					b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
				}
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.MySQLHandshakeTimeout = 200 * time.Millisecond
			if primaryTLS {
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			conn, _, responses := clientLogin(t, startProxy(t, proxy), false)
			if responses[len(responses)-1][4] != 0x00 {
				t.Fatal("login failed")
			}
			time.Sleep(600 * time.Millisecond) // idle well past the handshake deadline
			if resp := runQuery(t, conn); resp[4] != 0x00 {
				t.Fatalf("query after idle: 0x%02X, want OK", resp[4])
			}
		})
	}
}

// --- AuthMoreData and transport-bound auth across legs ---

func TestAuthExchangeAcrossTLSLegs(t *testing.T) {
	listenerPKI := newTestPKI(t, "proxy.test")
	primaryPKI := newTestPKI(t, "mysql-primary.test")

	cases := []struct {
		name                  string
		clientTLS, primaryTLS bool
		configure             func(*fakeMySQLBackend)
		wantRefused           bool
		wantPrimaryAuthPkts   int
	}{
		{"fast auth, plain both", false, false, func(b *fakeMySQLBackend) { b.authMoreData = 0x03 }, false, 1},
		{"full auth, plain both", false, false, func(b *fakeMySQLBackend) { b.authMoreData = 0x04 }, false, 2},
		{"fast auth, TLS both", true, true, func(b *fakeMySQLBackend) { b.authMoreData = 0x03 }, false, 1},
		{"full auth, TLS both", true, true, func(b *fakeMySQLBackend) { b.authMoreData = 0x04 }, false, 2},
		{"fast auth, client TLS only", true, false, func(b *fakeMySQLBackend) { b.authMoreData = 0x03 }, false, 1},
		{"fast auth, primary TLS only", false, true, func(b *fakeMySQLBackend) { b.authMoreData = 0x03 }, false, 1},
		{"full auth, client TLS only", true, false, func(b *fakeMySQLBackend) { b.authMoreData = 0x04 }, true, 1},
		{"full auth, primary TLS only", false, true, func(b *fakeMySQLBackend) { b.authMoreData = 0x04 }, true, 1},
		{"switch to clear password, plain both", false, false, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginClear }, false, 2},
		{"switch to clear password, client TLS only", true, false, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginClear }, true, 1},
		{"switch to sha256_password, primary TLS only", false, true, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginSHA256 }, true, 1},
		{"switch to sha256_password, client TLS only", true, false, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginSHA256 }, true, 1},
		{"switch to clear password, primary TLS only", false, true, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginClear }, true, 1},
		{"switch to sha256_password, plain both", false, false, func(b *fakeMySQLBackend) { b.authSwitch = true; b.switchPlugin = authPluginSHA256 }, false, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				tc.configure(b)
				b.advertiseSSL = tc.primaryTLS
				if tc.primaryTLS {
					b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
				}
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			if tc.clientTLS {
				cfg.TLSEnabled = true
				cfg.TLSCertFile = listenerPKI.certFile
				cfg.TLSKeyFile = listenerPKI.keyFile
			}
			if tc.primaryTLS {
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			tlsBefore := counterValue(t, tlsFailures)
			rawConn, done := startProxyDone(t, proxy)
			conn, _, responses := clientLogin(t, rawConn, tc.clientTLS)
			last := responses[len(responses)-1]

			if tc.wantRefused {
				if last[4] != 0xFF || !strings.Contains(mysqlErrMessage(last), "same TLS mode") {
					t.Fatalf("client got type=0x%02X %q, want the mixed-transport ERR", last[4], mysqlErrMessage(last))
				}
				if got := counterValue(t, tlsFailures) - tlsBefore; got != 1 {
					t.Errorf("tlsFailures delta = %v, want 1", got)
				}
				// The backend records every auth packet before it replies, so only a
				// refused login needs to wait for the handlers.
				waitHandled(t, done, primary)
			} else {
				if last[4] != 0x00 {
					t.Fatalf("client got type=0x%02X, want OK", last[4])
				}
				if resp := runQuery(t, conn); resp[4] != 0x00 {
					t.Fatalf("query: 0x%02X, want OK", resp[4])
				}
			}
			if _, auth, _ := primary.snapshot(); len(auth) != tc.wantPrimaryAuthPkts {
				t.Errorf("primary auth packets = %d, want %d", len(auth), tc.wantPrimaryAuthPkts)
			}
		})
	}
}

// The client names its auth plugin up front. Across legs with different TLS, a
// transport-bound plugin, or a plugin name that cannot be parsed, is refused
// before anything reaches the primary; on the same transport it passes through.
func TestClientAuthPluginAcrossTLSLegs(t *testing.T) {
	listenerPKI := newTestPKI(t, "proxy.test")
	primaryPKI := newTestPKI(t, "mysql-primary.test")
	unparsable := func(auth []byte) []byte {
		// CLIENT_PLUGIN_AUTH | CLIENT_CONNECT_WITH_DB with no database field.
		out := append([]byte(nil), auth...)
		binary.LittleEndian.PutUint32(out[4:8], authCaps(out)|0x00080008)
		return out
	}
	plugin := func(name string) func([]byte) []byte {
		return func(auth []byte) []byte { return withAuthPlugin(auth, name) }
	}
	missingPlugin := func(auth []byte) []byte {
		out := append([]byte(nil), auth...)
		binary.LittleEndian.PutUint32(out[4:8], authCaps(out)|0x00080000)
		return out
	}
	unterminatedPlugin := func(auth []byte) []byte {
		out := withAuthPlugin(auth, "mysql_native_password")
		return buildMySQLPacket(out[4:len(out)-1], out[3])
	}
	cases := []struct {
		name                  string
		clientTLS, primaryTLS bool
		modify                func([]byte) []byte
		wantRefused           bool
	}{
		{"sha256_password, client TLS only", true, false, plugin(authPluginSHA256), true},
		{"mysql_clear_password, client TLS only", true, false, plugin(authPluginClear), true},
		{"sha256_password, primary TLS only", false, true, plugin(authPluginSHA256), true},
		{"mysql_clear_password, primary TLS only", false, true, plugin(authPluginClear), true},
		{"unparsable plugin, client TLS only", true, false, unparsable, true},
		{"unparsable plugin, primary TLS only", false, true, unparsable, true},
		{"missing plugin name, client TLS only", true, false, missingPlugin, true},
		{"missing plugin name, primary TLS only", false, true, missingPlugin, true},
		{"unterminated plugin name, client TLS only", true, false, unterminatedPlugin, true},
		{"unterminated plugin name, primary TLS only", false, true, unterminatedPlugin, true},
		{"sha256_password, plain both", false, false, plugin(authPluginSHA256), false},
		{"sha256_password, TLS both", true, true, plugin(authPluginSHA256), false},
		{"mysql_clear_password, TLS both", true, true, plugin(authPluginClear), false},
		{"unparsable plugin, plain both", false, false, unparsable, false},
		{"unterminated plugin name, plain both", false, false, unterminatedPlugin, false},
		{"unterminated plugin name, TLS both", true, true, unterminatedPlugin, false},
		{"mysql_native_password, client TLS only", true, false, plugin("mysql_native_password"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.advertiseSSL = tc.primaryTLS
				if tc.primaryTLS {
					b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
				}
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			if tc.clientTLS {
				cfg.TLSEnabled = true
				cfg.TLSCertFile = listenerPKI.certFile
				cfg.TLSKeyFile = listenerPKI.keyFile
			}
			if tc.primaryTLS {
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			conn, done := startProxyDone(t, proxy)
			greeting, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
			auth := tc.modify(buildTestAuthPacket("root", "pw", greeting))
			wantSeq := byte(2)
			if tc.clientTLS {
				ssl, err := buildSSLRequestFromAuth(auth, 1)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(ssl); err != nil {
					t.Fatal(err)
				}
				conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test client
				auth = setClientSSL(auth)
				auth[3] = 2
				wantSeq = 3
			}
			if _, err := conn.Write(auth); err != nil {
				t.Fatal(err)
			}
			resp, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatalf("read auth result: %v", err)
			}
			if !tc.wantRefused {
				if resp[4] != 0x00 || resp[3] != wantSeq {
					t.Fatalf("client got type=0x%02X seq=%d, want OK seq=%d", resp[4], resp[3], wantSeq)
				}
				if _, got, _ := primary.snapshot(); len(got) != 1 {
					t.Fatalf("primary auth packets = %d, want 1", len(got))
				}
				return
			}
			if resp[4] != 0xFF || resp[3] != wantSeq || !strings.Contains(mysqlErrMessage(resp), "same TLS mode") {
				t.Fatalf("client got type=0x%02X seq=%d %q, want the mixed-transport ERR at seq %d", resp[4], resp[3], mysqlErrMessage(resp), wantSeq)
			}
			if _, err := readMySQLPacket(conn); err == nil {
				t.Fatal("expected the client to be disconnected after the ERR")
			}
			waitHandled(t, done, primary)
			if sslRequested, got, _ := primary.snapshot(); len(got) != 0 || sslRequested {
				t.Fatalf("primary received %d auth packet(s), SSLRequest=%v; nothing may be forwarded", len(got), sslRequested)
			}
		})
	}
}

// withAuthPlugin returns auth with CLIENT_PLUGIN_AUTH set and plugin appended.
func withAuthPlugin(auth []byte, plugin string) []byte {
	payload := append([]byte(nil), auth[4:]...)
	binary.LittleEndian.PutUint32(payload[0:4], binary.LittleEndian.Uint32(payload[0:4])|0x00080000)
	payload = append(payload, plugin...)
	payload = append(payload, 0)
	return buildMySQLPacket(payload, auth[3])
}

func TestAuthRoundCap(t *testing.T) {
	fast := authStep{payload: []byte{0x01, 0x03}}
	sw := authStep{payload: (&fakeMySQLBackend{}).authSwitchPayload(), answer: true}
	var mixed []authStep
	for i := 0; i < maxAuthRounds+2; i++ {
		mixed = append(mixed, sw, fast) // the cap is reached on a fast-auth packet
	}
	cases := []struct {
		name      string
		configure func(*fakeMySQLBackend)
	}{
		{"auth switches", func(b *fakeMySQLBackend) { b.endlessAuth = true }},
		{"auth switches and fast-auth packets", func(b *fakeMySQLBackend) { b.authSteps = mixed }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, tc.configure)
			sh, sp := closedAddr(t)
			proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
			if err != nil {
				t.Fatal(err)
			}
			conn := startProxy(t, proxy)
			greeting, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(buildTestAuthPacket("root", "pw", greeting)); err != nil {
				t.Fatal(err)
			}
			relayed := 0
			nextSeq := byte(2) // next sequence number the client expects
			var errPkt []byte
			for errPkt == nil {
				resp, err := readMySQLPacket(conn)
				if err != nil {
					t.Fatalf("disconnected without an ERR after %d packets: %v", relayed, err)
				}
				switch {
				case resp[4] == 0xFF:
					errPkt = resp
					continue
				case resp[3] != nextSeq:
					t.Fatalf("relayed packet seq %d, want %d", resp[3], nextSeq)
				}
				relayed++
				if relayed > maxAuthRounds {
					t.Fatal("proxy relayed more auth rounds than maxAuthRounds")
				}
				nextSeq = resp[3] + 1
				if resp[4] == 0x01 && len(resp) > 5 && resp[5] == 0x03 {
					continue // fast auth: no client answer
				}
				if resp[4] != 0xFE {
					t.Fatalf("unexpected packet type 0x%02X", resp[4])
				}
				if _, err := conn.Write(buildMySQLPacket(make([]byte, 20), nextSeq)); err != nil {
					t.Fatal(err)
				}
				nextSeq++
			}
			if relayed != maxAuthRounds {
				t.Errorf("packets relayed = %d, want %d", relayed, maxAuthRounds)
			}
			if errPkt[3] != nextSeq || mysqlErrMessage(errPkt) != "proxy: authentication did not complete" {
				t.Errorf("round-cap ERR seq=%d %q, want seq %d", errPkt[3], mysqlErrMessage(errPkt), nextSeq)
			}
			if _, err := readMySQLPacket(conn); err == nil {
				t.Fatal("expected the client to be disconnected after the ERR")
			}
		})
	}
}

// A caching_sha2_password full auth on a plain transport where the client asks
// for the server's RSA public key: two AuthMoreData rounds pass through.
func TestCachingSHA2PublicKeyRoundTrip(t *testing.T) {
	pem := []byte("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n")
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
		b.authSteps = []authStep{
			{payload: []byte{0x01, 0x04}, answer: true},
			{payload: append([]byte{0x01}, pem...), answer: true},
		}
	})
	sh, sp := closedAddr(t)
	proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
	if err != nil {
		t.Fatal(err)
	}
	conn := startProxy(t, proxy)
	greeting, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buildTestAuthPacket("root", "pw", greeting)); err != nil {
		t.Fatal(err)
	}
	expect := func(seq byte, payload []byte) {
		t.Helper()
		resp, err := readMySQLPacket(conn)
		if err != nil {
			t.Fatal(err)
		}
		if resp[3] != seq || !bytes.Equal(resp[4:], payload) {
			t.Fatalf("client got seq=%d %q, want seq=%d %q", resp[3], resp[4:], seq, payload)
		}
	}
	expect(2, []byte{0x01, 0x04})
	if _, err := conn.Write(buildMySQLPacket([]byte{0x02}, 3)); err != nil { // request public key
		t.Fatal(err)
	}
	expect(4, append([]byte{0x01}, pem...))
	encrypted := bytes.Repeat([]byte{0xA5}, 256)
	if _, err := conn.Write(buildMySQLPacket(encrypted, 5)); err != nil {
		t.Fatal(err)
	}
	ok, err := readMySQLPacket(conn)
	if err != nil || ok[4] != 0x00 || ok[3] != 6 {
		t.Fatalf("want OK seq 6, got %v %v", ok, err)
	}
	_, auth, _ := primary.snapshot()
	if len(auth) != 3 || !bytes.Equal(auth[1][4:], []byte{0x02}) || auth[1][3] != 3 || !bytes.Equal(auth[2][4:], encrypted) || auth[2][3] != 5 {
		t.Fatalf("primary auth packets = %d, want the auth packet, the 0x02 request (seq 3) and the encrypted password (seq 5)", len(auth))
	}
}

// Malformed or unexpected primary auth responses are not relayed: the client's
// first and only packet after its auth is an ERR at the next sequence number.
func TestUnexpectedPrimaryAuthResponse(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		wantMsg string
	}{
		{"empty payload", []byte{}, "proxy: upstream server connection failed"},
		{"unknown packet type", []byte{0x42, 0x00}, "proxy: unexpected response from upstream server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.authSteps = []authStep{{payload: tc.payload, answer: true}}
			})
			sh, sp := closedAddr(t)
			proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
			if err != nil {
				t.Fatal(err)
			}
			conn := startProxy(t, proxy)
			greeting, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(buildTestAuthPacket("root", "pw", greeting)); err != nil {
				t.Fatal(err)
			}
			pkt, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
			if pkt[4] != 0xFF || pkt[3] != 2 || mysqlErrMessage(pkt) != tc.wantMsg {
				t.Fatalf("client got type=0x%02X seq=%d %q, want ERR seq 2 %q as the first packet", pkt[4], pkt[3], mysqlErrMessage(pkt), tc.wantMsg)
			}
			if _, err := readMySQLPacket(conn); err == nil {
				t.Fatal("expected the client to be disconnected after the ERR")
			}
		})
	}
}

func TestPrimaryAuthErrRelayed(t *testing.T) {
	listenerPKI := newTestPKI(t, "proxy.test")
	primaryPKI := newTestPKI(t, "mysql-primary.test")
	for _, tlsBoth := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain both", true: "TLS both"}[tlsBoth], func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
				b.authErr = true
				b.advertiseSSL = tlsBoth
				if tlsBoth {
					b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
				}
			})
			sh, sp := closedAddr(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			if tlsBoth {
				cfg.TLSEnabled = true
				cfg.TLSCertFile = listenerPKI.certFile
				cfg.TLSKeyFile = listenerPKI.keyFile
				cfg.MySQLPrimaryTLSEnabled = true
				cfg.PrimaryTLSCAFile = primaryPKI.caFile
				cfg.PrimaryTLSServerName = "mysql-primary.test"
			}
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			before := counterValue(t, authFailures.WithLabelValues("primary"))
			conn, done := startProxyDone(t, proxy)
			_, _, responses := clientLogin(t, conn, tlsBoth)
			wantSeq := byte(2)
			if tlsBoth {
				wantSeq = 3
			}
			last := responses[len(responses)-1]
			if last[4] != 0xFF || last[3] != wantSeq || mysqlErrMessage(last) != "Access denied" {
				t.Fatalf("client got type=0x%02X seq=%d %q, want the primary's ERR at seq %d", last[4], last[3], mysqlErrMessage(last), wantSeq)
			}
			waitHandled(t, done)
			if got := counterValue(t, authFailures.WithLabelValues("primary")) - before; got != 1 {
				t.Errorf("authFailures{primary} delta = %v, want 1", got)
			}
		})
	}
}

func TestPrimaryDialFailureSendsErr(t *testing.T) {
	ph, pp := closedAddr(t)
	sh, sp := closedAddr(t)
	cfg := &Config{
		ListenAddr:         "127.0.0.1:0",
		PrimaryHost:        ph,
		PrimaryPort:        pp,
		ShadowHost:         sh,
		ShadowPort:         sp,
		ShadowQueueSize:    100,
		ShadowReadTimeout:  time.Second,
		ShadowDrainTimeout: 200 * time.Millisecond,
	}
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := counterValue(t, connectionFailures.WithLabelValues("primary"))
	conn, done := startProxyDone(t, proxy)
	expectHandshakeRefusal(t, conn, done)
	if got := counterValue(t, connectionFailures.WithLabelValues("primary")) - before; got != 1 {
		t.Errorf("connectionFailures{primary} delta = %v, want 1", got)
	}
}

func TestPrimaryTruncatedGreetingRefused(t *testing.T) {
	// Protocol 10, server version and connection id, cut off before the capability flags.
	greeting := buildMySQLPacket([]byte{10, '8', '.', '0', 0, 7, 0, 0, 0}, 0)
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.greetingOverride = greeting })
	sh, sp := closedAddr(t)
	proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
	if err != nil {
		t.Fatal(err)
	}
	conn, done := startProxyDone(t, proxy)
	expectHandshakeRefusal(t, conn, done)
}

// expectHandshakeRefusal requires an ERR 1043 (SQLSTATE 08S01) at sequence 0,
// then EOF, then the proxy handler to return.
func expectHandshakeRefusal(t *testing.T, conn net.Conn, done <-chan struct{}) {
	t.Helper()
	pkt, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("read ERR: %v", err)
	}
	if len(pkt) < 13 || pkt[4] != 0xFF || pkt[3] != 0 || binary.LittleEndian.Uint16(pkt[5:7]) != erHandshakeError || string(pkt[8:13]) != "08S01" {
		t.Fatalf("client got %v (%q), want ERR 1043 08S01 at seq 0", pkt, mysqlErrMessage(pkt))
	}
	if _, err := readMySQLPacket(conn); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after the ERR, got %v", err)
	}
	waitHandled(t, done)
}

func TestPrimaryTLSWithLiveShadow(t *testing.T) {
	primaryPKI := newTestPKI(t, "mysql-primary.test")
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
		b.advertiseSSL = true
		b.tlsConfig = &tls.Config{Certificates: []tls.Certificate{primaryPKI.leaf}, MinVersion: tls.VersionTLS12}
	})
	shadow := newFakeMySQLBackend(t, nil)
	cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
	cfg.MySQLPrimaryTLSEnabled = true
	cfg.PrimaryTLSCAFile = primaryPKI.caFile
	cfg.PrimaryTLSServerName = "mysql-primary.test"
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, _, responses := clientLogin(t, startProxy(t, proxy), false)
	if responses[len(responses)-1][4] != 0x00 {
		t.Fatal("login failed")
	}
	if resp := runQuery(t, conn); resp[4] != 0x00 {
		t.Fatalf("query: 0x%02X, want OK", resp[4])
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, cmds := shadow.snapshot(); len(cmds) == 1 && cmds[0][4] == comQuery {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("shadow did not receive the mirrored COM_QUERY")
}

// --- Greeting handling ---

func TestGreetingClearsDeprecateEOF(t *testing.T) {
	primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.deprecateEOF = true })
	sh, sp := closedAddr(t)
	proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
	if err != nil {
		t.Fatal(err)
	}
	conn, greeting, responses := clientLogin(t, startProxy(t, proxy), false)
	if handshakeAdvertisesDeprecateEOF(greeting) {
		t.Fatal("greeting must not advertise CLIENT_DEPRECATE_EOF; the proxy strips it from the auth packet")
	}
	if responses[0][4] != 0x00 {
		t.Fatalf("auth result 0x%02X, want OK", responses[0][4])
	}
	if resp := runQuery(t, conn); resp[4] != 0x00 {
		t.Fatalf("query: 0x%02X, want OK", resp[4])
	}
}

func TestPrimaryGreetingErrors(t *testing.T) {
	cases := []struct {
		name     string
		greeting []byte
		wantCode uint16
		wantMsg  string
	}{
		{"ERR greeting is relayed", buildMySQLErrPacket(0, 1040, "08004", "Too many connections"), 1040, "Too many connections"},
		{"non-v10 greeting is refused", buildMySQLPacket([]byte{9, 'x', 0}, 0), erHandshakeError, "proxy: unsupported handshake from upstream server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.greetingOverride = tc.greeting })
			sh, sp := closedAddr(t)
			proxy, err := NewTCPProxy(baseMySQLConfig(primary, sh, sp))
			if err != nil {
				t.Fatal(err)
			}
			conn := startProxy(t, proxy)
			pkt, err := readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
			if pkt[4] != 0xFF || pkt[3] != 0 || binary.LittleEndian.Uint16(pkt[5:7]) != tc.wantCode || mysqlErrMessage(pkt) != tc.wantMsg {
				t.Fatalf("client got %v (%q), want ERR %d %q", pkt[:7], mysqlErrMessage(pkt), tc.wantCode, tc.wantMsg)
			}
			if _, err := readMySQLPacket(conn); err == nil {
				t.Fatal("expected the client to be disconnected")
			}
		})
	}
}

func TestNewTCPProxyWarnsOnPgwirePrimaryTLSFlag(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2", PrimaryTLSEnabled: true}
	if _, err := NewTCPProxy(cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "MYSQL_PRIMARY_TLS_ENABLED") {
		t.Errorf("expected a startup warning naming MYSQL_PRIMARY_TLS_ENABLED, got %q", buf.String())
	}
}
