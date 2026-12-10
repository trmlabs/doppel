package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// --- Background shadow setup: the primary path never waits for the shadow ---
//
// Ordering is proven with gates (the shadow's auth reply is held until the test
// opens it), not wall-clock bounds. Timeouts below only catch hangs.

// gate holds a fake backend's auth reply until opened. It is opened at cleanup
// if the test has not opened it, so no handler goroutine is left blocked.
type gate struct {
	ch   chan struct{}
	once sync.Once
}

func newGate(t *testing.T) *gate {
	g := &gate{ch: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

func (g *gate) open() { g.once.Do(func() { close(g.ch) }) }

// gatedShadow is a healthy fake shadow whose auth reply waits for g.
func gatedShadow(t *testing.T, g *gate) *fakeMySQLBackend {
	return newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.authGate = g.ch })
}

// waitFor polls cond until it holds or timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, what)
}

// waitDone waits for the proxy handler to return.
func waitDone(t *testing.T, done <-chan struct{}, timeout time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("proxy handler did not return within %v", timeout)
	}
}

func queryOK(t *testing.T, conn net.Conn, sql string) {
	t.Helper()
	if _, err := conn.Write(buildMySQLQueryPacket(sql, 0)); err != nil {
		t.Fatalf("write %s: %v", sql, err)
	}
	resp, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("read %s response: %v", sql, err)
	}
	if resp[4] != 0x00 {
		t.Fatalf("%s: response 0x%02X, want OK", sql, resp[4])
	}
}

func sendQuit(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write(buildMySQLPacket([]byte{comQuit}, 0)); err != nil {
		t.Fatal(err)
	}
}

// shadowCounters snapshots the counters shadow setup moves.
type shadowCounters struct{ with, without, failures, initFailed, queueDrops float64 }

func readShadowCounters() shadowCounters {
	return shadowCounters{
		with:       testutil.ToFloat64(connectionsWithShadow),
		without:    testutil.ToFloat64(connectionsWithoutShadow),
		failures:   testutil.ToFloat64(connectionFailures.WithLabelValues("shadow")),
		initFailed: testutil.ToFloat64(shadowDropped.WithLabelValues("init_failed")),
		queueDrops: testutil.ToFloat64(shadowQueueDrops),
	}
}

func (c shadowCounters) delta(before shadowCounters) shadowCounters {
	return shadowCounters{c.with - before.with, c.without - before.without, c.failures - before.failures,
		c.initFailed - before.initFailed, c.queueDrops - before.queueDrops}
}

func TestSlowShadowDoesNotDelayFirstQuery(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	g := newGate(t)
	shadow := gatedShadow(t, g)
	cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
	cfg.ShadowHandshakeTimeout = 10 * time.Second
	cfg.ShadowDrainTimeout = 10 * time.Second
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := readShadowCounters()

	conn, done := startProxyDone(t, proxy)
	conn, _, _ = clientLogin(t, conn, false)
	// The shadow is held at auth: both queries are answered by the primary
	// while shadow setup is still pending.
	queryOK(t, conn, "SELECT 1")
	queryOK(t, conn, "SELECT 2")
	if _, _, cmds := shadow.snapshot(); len(cmds) != 0 {
		t.Fatalf("shadow received %d commands before its auth completed", len(cmds))
	}

	g.open()
	waitFor(t, 5*time.Second, "shadow to receive both queries", func() bool {
		_, _, cmds := shadow.snapshot()
		return len(cmds) == 2
	})
	_, _, primaryCmds := primary.snapshot()
	_, _, shadowCmds := shadow.snapshot()
	for i := range shadowCmds {
		if !bytes.Equal(shadowCmds[i], primaryCmds[i]) {
			t.Errorf("shadow command %d = %q, want %q (client order)", i, shadowCmds[i][5:], primaryCmds[i][5:])
		}
	}
	if d := readShadowCounters().delta(before); d.with != 1 || d.without != 0 {
		t.Errorf("with/without shadow deltas = %v/%v, want 1/0", d.with, d.without)
	}
	conn.Close()
	waitHandled(t, done)
}

func TestUnavailableShadowPrimaryUnaffected(t *testing.T) {
	cases := []struct {
		name   string
		shadow func(t *testing.T) (string, string)
	}{
		{"shadow down", closedAddr},
		{"shadow accepts TCP but never greets", func(t *testing.T) (string, string) {
			b := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.silentGreeting = true })
			return b.host(), b.port()
		}},
		{"shadow greets but never answers auth", func(t *testing.T) (string, string) {
			b := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.stallAfterAuth = true })
			return b.host(), b.port()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, nil)
			sh, sp := tc.shadow(t)
			cfg := baseMySQLConfig(primary, sh, sp)
			cfg.ShadowHandshakeTimeout = 300 * time.Millisecond
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			before := readShadowCounters()

			conn, done := startProxyDone(t, proxy)
			conn, _, _ = clientLogin(t, conn, false)
			queryOK(t, conn, "SELECT 1") // ordering vs a pending setup: TestHungShadowDoesNotDelayFirstQuery

			waitFor(t, 5*time.Second, "shadow setup to fail", func() bool {
				return readShadowCounters().delta(before).without == 1
			})
			queryOK(t, conn, "SELECT 2")
			conn.Close()
			waitHandled(t, done, primary)
			// Read after the handler returns: without_shadow is counted before
			// markDead finishes draining the queue.
			d := readShadowCounters().delta(before)
			if d.failures != 1 || d.with != 0 {
				t.Errorf("connection_failures{shadow}/with_shadow deltas = %v/%v, want 1/0", d.failures, d.with)
			}
			// SELECT 1 is discarded at failure (or refused if setup already failed);
			// SELECT 2 is refused before its packet is copied.
			if d.initFailed != 2 {
				t.Errorf("shadow_dropped{init_failed} delta = %v, want 2", d.initFailed)
			}
			if _, _, cmds := primary.snapshot(); len(cmds) != 2 {
				t.Errorf("primary received %d commands, want 2", len(cmds))
			}
		})
	}
}

func TestHungShadowDoesNotDelayFirstQuery(t *testing.T) {
	cases := []struct {
		name  string
		setup func(b *fakeMySQLBackend, g *gate)
	}{
		{"shadow holds its greeting", func(b *fakeMySQLBackend, g *gate) { b.greetGate = g.ch }},
		{"shadow holds its auth reply", func(b *fakeMySQLBackend, g *gate) { b.authGate = g.ch }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, nil)
			g := newGate(t)
			shadow := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { tc.setup(b, g) })
			cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
			cfg.ShadowHandshakeTimeout = time.Minute
			cfg.ShadowDrainTimeout = time.Minute
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			before := readShadowCounters()
			conn, done := startProxyDone(t, proxy)
			conn, _, _ = clientLogin(t, conn, false)
			// The shadow is held by the gate, so setup is pending throughout.
			queryOK(t, conn, "SELECT 1")
			queryOK(t, conn, "SELECT 2")
			if d := readShadowCounters().delta(before); d.with != 0 || d.without != 0 {
				t.Fatalf("setup finished while the shadow was held: with/without deltas = %v/%v", d.with, d.without)
			}
			g.open()
			conn.Close()
			waitHandled(t, done, primary, shadow)
			if _, _, cmds := shadow.snapshot(); len(cmds) != 2 {
				t.Errorf("shadow received %d commands once released, want 2", len(cmds))
			}
		})
	}
}

func TestPrimaryReleasedBeforeShadowDrain(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	g := newGate(t)
	shadow := gatedShadow(t, g)
	cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
	cfg.ShadowHandshakeTimeout = time.Minute
	cfg.ShadowDrainTimeout = time.Minute
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, done := startProxyDone(t, proxy)
	conn, _, _ = clientLogin(t, conn, false)
	queryOK(t, conn, "SELECT 1")
	conn.Close() // client EOF, no COM_QUIT: the primary only sees the socket close

	// Shadow auth is held, so the drain cannot finish until the gate opens.
	waitFor(t, 5*time.Second, "primary to see its connection closed", func() bool {
		primary.mu.Lock()
		defer primary.mu.Unlock()
		return primary.active == 0
	})
	select {
	case <-done:
		t.Fatal("handler returned while shadow setup was held")
	default:
	}
	g.open()
	waitHandled(t, done, shadow)
}

func TestClientQuitDuringShadowSetup(t *testing.T) {
	cases := []struct {
		name             string
		handshakeTimeout time.Duration
		drainTimeout     time.Duration
		want             shadowCounters // deltas
	}{
		// The drain gives up first and cancels the setup: not a shadow failure.
		{"drain timeout cancels setup", time.Minute, 200 * time.Millisecond, shadowCounters{without: 1, initFailed: 1}},
		// Setup times out first; nothing is left to drain.
		{"setup times out within drain", 300 * time.Millisecond, time.Minute, shadowCounters{without: 1, failures: 1, initFailed: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFakeMySQLBackend(t, nil)
			shadow := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.silentGreeting = true })
			cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
			cfg.ShadowHandshakeTimeout = tc.handshakeTimeout
			cfg.ShadowDrainTimeout = tc.drainTimeout
			proxy, err := NewTCPProxy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			before := readShadowCounters()
			conn, done := startProxyDone(t, proxy)
			conn, _, _ = clientLogin(t, conn, false)
			queryOK(t, conn, "SELECT 1")
			sendQuit(t, conn)
			// Both bounds are far below the other timeout (one minute), so a
			// return proves the shorter one ended the wait.
			waitDone(t, done, 10*time.Second)
			if d := readShadowCounters().delta(before); d != tc.want {
				t.Errorf("counter deltas = %+v, want %+v", d, tc.want)
			}
		})
	}
}

func TestShortSessionMirroredWhenShadowReadyDuringDrain(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	g := newGate(t)
	shadow := gatedShadow(t, g)
	cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
	cfg.ShadowHandshakeTimeout = 10 * time.Second
	cfg.ShadowDrainTimeout = 10 * time.Second
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, done := startProxyDone(t, proxy)
	conn, _, _ = clientLogin(t, conn, false)
	queryOK(t, conn, "SELECT 1")
	sendQuit(t, conn)
	waitFor(t, 5*time.Second, "primary to see COM_QUIT", func() bool {
		_, _, cmds := primary.snapshot()
		return len(cmds) == 2
	})
	select {
	case <-done:
		t.Fatal("handler returned before shadow setup completed; the drain must wait for it")
	default:
	}
	g.open()
	waitHandled(t, done)
	if _, _, cmds := shadow.snapshot(); len(cmds) != 1 || !strings.Contains(string(cmds[0]), "SELECT 1") {
		t.Fatalf("shadow commands = %q, want the one query (COM_QUIT is not mirrored)", cmds)
	}
}

func TestShadowQueueFullBeforeReady(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	g := newGate(t)
	shadow := gatedShadow(t, g)
	cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
	cfg.ShadowQueueSize = 2
	cfg.ShadowHandshakeTimeout = 10 * time.Second
	cfg.ShadowDrainTimeout = 10 * time.Second
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := readShadowCounters()

	conn, done := startProxyDone(t, proxy)
	conn, _, _ = clientLogin(t, conn, false)
	for i := 0; i < 5; i++ {
		queryOK(t, conn, "SELECT 1")
	}
	if d := readShadowCounters().delta(before); d.queueDrops != 3 {
		t.Errorf("queue_drops delta = %v, want 3", d.queueDrops)
	}
	g.open()
	conn.Close()
	waitHandled(t, done, primary, shadow)
	if _, _, cmds := primary.snapshot(); len(cmds) != 5 {
		t.Errorf("primary received %d commands, want 5", len(cmds))
	}
	if _, _, cmds := shadow.snapshot(); len(cmds) != 2 {
		t.Errorf("shadow received %d commands, want the 2 queued before it was ready", len(cmds))
	}
}

// --- ShadowWorker.connect ---

func TestShadowWorkerConnectHonorsHandshakeTimeout(t *testing.T) {
	const timeout = 150 * time.Millisecond
	shadow := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.silentGreeting = true })
	cfg := &Config{ShadowQueueSize: 1, ShadowHandshakeTimeout: timeout, ShadowUser: "u", ShadowPassword: "p"}
	proxy := &TCPProxy{config: cfg}
	w := NewShadowWorker(cfg, shadow.ln.Addr().String(), nil, proxy.authenticateWithShadow, nil)
	start := time.Now()
	conn, err := w.connect(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		conn.Close()
		t.Fatal("expected connect to fail against a silent shadow")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("error %q is not a deadline expiry", err)
	}
	if elapsed < timeout || elapsed > 5*time.Second {
		t.Errorf("connect took %v, want at least the %v handshake timeout (and no hang)", elapsed, timeout)
	}
}

func TestShadowWorkerConnectCancelled(t *testing.T) {
	shadow := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) { b.silentGreeting = true })
	cfg := &Config{ShadowQueueSize: 1, ShadowHandshakeTimeout: time.Minute, ShadowUser: "u", ShadowPassword: "p"}
	proxy := &TCPProxy{config: cfg}
	w := NewShadowWorker(cfg, shadow.ln.Addr().String(), nil, proxy.authenticateWithShadow, nil)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	result := make(chan error, 1)
	go func() {
		conn, err := w.connect(ctx)
		if conn != nil {
			conn.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("expected connect to fail when cancelled")
		}
	case <-time.After(10 * time.Second): // far below the one-minute handshake timeout
		t.Fatal("connect did not return after cancel")
	}
}

func TestShadowWorkerConnectDefaultTimeout(t *testing.T) {
	w := NewShadowWorker(&Config{ShadowQueueSize: 1}, "", nil, nil, nil)
	if got := w.handshakeTimeout(); got != defaultShadowHandshakeTimeout {
		t.Errorf("handshakeTimeout with 0 configured = %v, want %v", got, defaultShadowHandshakeTimeout)
	}
}

func TestShadowWorkerClearsDeadlineAfterAuth(t *testing.T) {
	const handshake = time.Second // generous for setup on a slow runner
	shadow, err := NewMockMySQLServer("u", "p", buildMySQLOKPacket(1))
	if err != nil {
		t.Fatal(err)
	}
	defer shadow.Close()
	cfg := &Config{ShadowQueueSize: 1, ShadowHandshakeTimeout: handshake,
		ShadowUser: "u", ShadowPassword: "p", ShadowReadTimeout: 5 * time.Second, ShadowDrainTimeout: 5 * time.Second}
	proxy := &TCPProxy{config: cfg}
	w := NewShadowWorker(cfg, shadow.Addr(), nil, proxy.authenticateWithShadow, nil)
	start := time.Now()
	w.Start()
	defer w.Close()
	var dead bool
	waitFor(t, 5*time.Second, "shadow setup to complete", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		dead = w.dead
		return w.conn != nil || w.dead
	})
	if dead {
		t.Fatal("shadow setup failed")
	}
	time.Sleep(time.Until(start.Add(handshake + 200*time.Millisecond))) // past the handshake deadline

	received := testutil.ToFloat64(bytesTotal.WithLabelValues("shadow", "received"))
	readTimeouts := testutil.ToFloat64(shadowReadTimeouts)
	shadowErrors := testutil.ToFloat64(queryErrors.WithLabelValues("shadow"))
	if !w.Send(NewQueryRequest(buildMySQLQueryPacket("SELECT 1", 0), "test")) {
		t.Fatal("Send failed")
	}
	waitFor(t, 5*time.Second, "a successful shadow response (handshake deadline left on the connection?)", func() bool {
		return testutil.ToFloat64(bytesTotal.WithLabelValues("shadow", "received")) > received
	})
	if testutil.ToFloat64(shadowReadTimeouts) != readTimeouts || testutil.ToFloat64(queryErrors.WithLabelValues("shadow")) != shadowErrors {
		t.Error("shadow query after the handshake deadline recorded a read timeout or error")
	}
}

func TestDropIfUnavailable(t *testing.T) {
	w := NewShadowWorker(&Config{ShadowQueueSize: 1, ShadowDrainTimeout: time.Second}, "", nil, nil, nil)
	if w.dropIfUnavailable() {
		t.Fatal("a worker still setting up must accept requests")
	}
	dropped := testutil.ToFloat64(shadowDropped.WithLabelValues("init_failed"))
	w.markDead()
	if !w.dropIfUnavailable() || w.Send(NewQueryRequest(buildMySQLQueryPacket("SELECT 1", 0), "test")) {
		t.Fatal("a dead worker must reject requests")
	}
	if got := testutil.ToFloat64(shadowDropped.WithLabelValues("init_failed")) - dropped; got != 2 {
		t.Errorf("shadow_dropped{init_failed} delta = %v, want 2 (one per rejected request)", got)
	}
}

func TestNewTCPProxyRejectsNegativeShadowHandshakeTimeout(t *testing.T) {
	cfg := &Config{PrimaryHost: "h", PrimaryPort: "1", ShadowHost: "h", ShadowPort: "2", ShadowHandshakeTimeout: -time.Millisecond}
	if _, err := NewTCPProxy(cfg); err == nil || !strings.Contains(err.Error(), "SHADOW_HANDSHAKE_TIMEOUT_MS") {
		t.Fatalf("want an error naming SHADOW_HANDSHAKE_TIMEOUT_MS, got %v", err)
	}
}

func TestShadowTLSUpgradeBoundedByHandshakeTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	newStallingTLSShadow := func(t *testing.T) *fakeMySQLBackend {
		// Advertises SSL, reads the SSLRequest, then never answers the TLS ClientHello.
		return newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
			b.advertiseSSL = true
			b.stallAfterSSLRequest = true
		})
	}

	t.Run("connect", func(t *testing.T) {
		shadow := newStallingTLSShadow(t)
		cfg := &Config{ShadowQueueSize: 1, ShadowHandshakeTimeout: timeout, ShadowUser: "u", ShadowPassword: "p"}
		proxy := &TCPProxy{config: cfg, shadowTLSConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test shadow
		w := NewShadowWorker(cfg, shadow.ln.Addr().String(), proxy.shadowTLSConfig, proxy.authenticateWithShadow, nil)
		start := time.Now()
		conn, err := w.connect(context.Background())
		elapsed := time.Since(start)
		if err == nil {
			conn.Close()
			t.Fatal("expected connect to fail against a shadow that stalls the TLS handshake")
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("error %q is not a deadline expiry", err)
		}
		if elapsed < timeout || elapsed > 5*time.Second {
			t.Errorf("connect took %v, want at least the %v handshake timeout (and no hang)", elapsed, timeout)
		}
		if sslRequested, _, _ := shadow.snapshot(); !sslRequested {
			t.Error("the shadow never received an SSLRequest; the TLS upgrade was not exercised")
		}
	})

	t.Run("primary unaffected", func(t *testing.T) {
		primary := newFakeMySQLBackend(t, nil)
		shadow := newStallingTLSShadow(t)
		cfg := baseMySQLConfig(primary, shadow.host(), shadow.port())
		cfg.ShadowTLSEnabled = true
		cfg.ShadowTLSInsecure = true
		cfg.ShadowHandshakeTimeout = timeout
		proxy, err := NewTCPProxy(cfg)
		if err != nil {
			t.Fatal(err)
		}
		before := readShadowCounters()
		conn, done := startProxyDone(t, proxy)
		conn, _, _ = clientLogin(t, conn, false)
		queryOK(t, conn, "SELECT 1")
		waitFor(t, 5*time.Second, "shadow setup to fail", func() bool {
			return readShadowCounters().delta(before).without == 1
		})
		queryOK(t, conn, "SELECT 2")
		if d := readShadowCounters().delta(before); d.failures != 1 || d.with != 0 {
			t.Errorf("connection_failures{shadow}/with_shadow deltas = %v/%v, want 1/0", d.failures, d.with)
		}
		conn.Close()
		waitHandled(t, done, primary)
	})
}

// failingWorker returns a started worker whose setup is held by a gate and
// fails (auth error) once the gate opens, plus the gate.
func failingWorker(t *testing.T, queueSize int) (*ShadowWorker, *gate) {
	t.Helper()
	g := newGate(t)
	shadow := newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
		b.authGate = g.ch
		b.authErr = true
	})
	cfg := &Config{ShadowQueueSize: queueSize, ShadowHandshakeTimeout: time.Minute, ShadowDrainTimeout: 5 * time.Second,
		ShadowUser: "u", ShadowPassword: "p"}
	proxy := &TCPProxy{config: cfg}
	w := NewShadowWorker(cfg, shadow.ln.Addr().String(), nil, proxy.authenticateWithShadow, nil)
	w.Start()
	t.Cleanup(w.Close)
	return w, g
}

func testRequest() QueryRequest { return NewQueryRequest(buildMySQLQueryPacket("SELECT 1", 0), "test") }

// seedQueue fills the queue while setup is held, so failure has work to discard.
// waitWorkerDone waits for the worker goroutine to exit, so counters it
// updates while discarding queued requests are final before they are read.
func waitWorkerDone(t *testing.T, w *ShadowWorker) {
	t.Helper()
	select {
	case <-w.doneCh:
	case <-time.After(10 * time.Second):
		t.Fatal("worker goroutine did not exit")
	}
}

func seedQueue(t *testing.T, w *ShadowWorker, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if !w.Send(testRequest()) {
			t.Fatalf("seed request %d was not queued while setup was pending", i)
		}
	}
}

// TestShadowWorkerConcurrentSendFailClose runs Send and dropIfUnavailable from
// several goroutines while setup fails (markDead), with queued work seeded
// first. Every request is counted at most once and every queued request
// exactly once.
func TestShadowWorkerConcurrentSendFailClose(t *testing.T) {
	const queueSize = 4
	before := readShadowCounters()
	w, g := failingWorker(t, queueSize)
	seedQueue(t, w, queueSize)
	isDead := func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.dead
	}

	// Nothing closes the worker in this phase, so every refused request is
	// counted (queue full or init_failed).
	var mu sync.Mutex
	nQueued, nSendRefused, nDropped := queueSize, 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for extra := 0; extra < 50; {
				if isDead() {
					extra++
				}
				var q, r, d int
				// Even goroutines check dropIfUnavailable first, as the proxy loop does.
				switch {
				case i%2 == 0 && w.dropIfUnavailable():
					d = 1
				case w.Send(testRequest()):
					q = 1
				default:
					r = 1
				}
				mu.Lock()
				nQueued, nSendRefused, nDropped = nQueued+q, nSendRefused+r, nDropped+d
				mu.Unlock()
			}
		}(i)
	}
	g.open()
	wg.Wait()
	waitWorkerDone(t, w)

	d := readShadowCounters().delta(before)
	if d.with != 0 || d.without != 1 || d.failures != 1 {
		t.Errorf("with/without/failures deltas = %v/%v/%v, want 0/1/1", d.with, d.without, d.failures)
	}
	if d.initFailed < queueSize {
		t.Errorf("init_failed delta = %v, want at least the %d seeded requests discarded at failure", d.initFailed, queueSize)
	}
	if want := float64(nQueued + nSendRefused + nDropped); d.initFailed+d.queueDrops != want {
		t.Errorf("init_failed + queue_drops = %v, want %v (queued %d, refused %d, dropped %d): a request was counted twice or not at all",
			d.initFailed+d.queueDrops, want, nQueued, nSendRefused, nDropped)
	}
	if w.Send(testRequest()) || !w.dropIfUnavailable() {
		t.Error("a worker whose setup failed must refuse requests")
	}
}

// TestShadowWorkerCloseOverlapsFailure closes the worker from several
// goroutines while its setup fails and requests are still being sent.
func TestShadowWorkerCloseOverlapsFailure(t *testing.T) {
	const queueSize = 4
	before := readShadowCounters()
	w, g := failingWorker(t, queueSize)
	seedQueue(t, w, queueSize)

	const senders, perSender = 4, 100
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; w.Close() }()
	}
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < perSender; j++ {
				if !w.dropIfUnavailable() {
					w.Send(testRequest())
				}
			}
		}()
	}
	close(start)
	g.open()
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("Close overlapping setup failure did not return")
	}
	waitWorkerDone(t, w)

	d := readShadowCounters().delta(before)
	if d.without != 1 || d.with != 0 {
		t.Errorf("with/without deltas = %v/%v, want 0/1", d.with, d.without)
	}
	// The seeded requests are discarded at failure whether or not Close came
	// first; requests refused after Close are not counted.
	if d.initFailed < queueSize || d.initFailed+d.queueDrops > float64(queueSize+senders*perSender) {
		t.Errorf("init_failed = %v, queue_drops = %v: want init_failed >= %d and at most one count per request",
			d.initFailed, d.queueDrops, queueSize)
	}
	if w.Send(testRequest()) || !w.dropIfUnavailable() {
		t.Error("a closed worker must refuse requests")
	}
}

func TestShadowWorkerConnectRejectsAuthFinishedAfterDeadline(t *testing.T) {
	const timeout = 100 * time.Millisecond
	shadow := newFakeMySQLBackend(t, nil)
	cfg := &Config{ShadowQueueSize: 1, ShadowHandshakeTimeout: timeout}
	// An auth step that does no I/O cannot be cut short by the socket deadline:
	// it reports success only after the deadline has passed.
	slowAuth := func(c net.Conn) (net.Conn, error) {
		time.Sleep(timeout + 100*time.Millisecond)
		return c, nil
	}
	w := NewShadowWorker(cfg, shadow.ln.Addr().String(), nil, slowAuth, nil)
	conn, err := w.connect(context.Background())
	if err == nil {
		conn.Close()
		t.Fatal("connect accepted an auth that finished after the handshake deadline")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %q, want the handshake deadline", err)
	}
}
