package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

// --- Harness ---

// drainHarness runs serveClients on a loopback listener.
type drainHarness struct {
	addr    string
	d       *clientDrainer
	cancel  context.CancelFunc
	done    chan struct{} // closed when serveClients returns
	handled chan struct{} // one send per connection handler that returned
}

func startDrainHarness(t *testing.T, d *clientDrainer, timeout time.Duration, handle func(net.Conn)) *drainHarness {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &drainHarness{addr: ln.Addr().String(), d: d, cancel: cancel, done: make(chan struct{}), handled: make(chan struct{}, 16)}
	serve := func(c net.Conn) {
		defer func() { h.handled <- struct{}{} }()
		handle(c)
	}
	go func() {
		defer close(h.done)
		if err := serveClients(ctx, ln, d, timeout, serve); err != nil {
			t.Errorf("serveClients: %v", err)
		}
	}()
	return h
}

func (h *drainHarness) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// waitServed waits for serveClients to return and reports how long that took.
func (h *drainHarness) waitServed(t *testing.T, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-h.done:
		return time.Since(start)
	case <-time.After(within):
		t.Fatalf("serveClients did not return within %v", within)
		return 0
	}
}

// waitHandlers waits for n connection handlers to return, including their
// deferred shadow cleanup, so the shadow counters they update land in this test
// and not in a later one.
func (h *drainHarness) waitHandlers(t *testing.T, n int, within time.Duration) {
	t.Helper()
	deadline := time.After(within)
	for i := 0; i < n; i++ {
		select {
		case <-h.handled:
		case <-deadline:
			t.Fatalf("%d of %d connection handler(s) still running after %v", n-i, n, within)
		}
	}
}

// silentServer accepts TCP connections and never writes, like a shadow that
// never sends its greeting. closeConns ends them, so a pending handshake fails
// at once instead of at its timeout.
type silentServer struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func newSilentServer(t *testing.T) *silentServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &silentServer{ln: ln}
	t.Cleanup(func() { ln.Close(); s.closeConns() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *silentServer) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
}

// assertServing fails if serveClients has already returned.
func (h *drainHarness) assertServing(t *testing.T, what string) {
	t.Helper()
	select {
	case <-h.done:
		t.Fatalf("serveClients returned %s", what)
	case <-time.After(200 * time.Millisecond):
	}
}

// assertDrainCounts checks the counts the drain-complete log line reports. Call
// it after waitServed.
func (h *drainHarness) assertDrainCounts(t *testing.T, wantDrained, wantForced int) {
	t.Helper()
	h.d.mu.Lock()
	drained, forced := h.d.drained, h.d.forced
	h.d.mu.Unlock()
	if drained != wantDrained {
		t.Errorf("drained connections = %d, want %d", drained, wantDrained)
	}
	if forced != wantForced {
		t.Errorf("force-closed connections = %d, want %d", forced, wantForced)
	}
}

// waitConnState waits until d tracks exactly one connection and it is idle
// (waiting for the client's next command) or busy, as idle says.
func waitConnState(t *testing.T, d *clientDrainer, idle bool) {
	t.Helper()
	what := "the connection to be busy"
	if idle {
		what = "the connection to be idle"
	}
	waitFor(t, 5*time.Second, what, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.conns) != 1 {
			return false
		}
		for c := range d.conns {
			if c.waiting != idle {
				return false
			}
		}
		return true
	})
}

// expectClosed asserts that the peer closed conn cleanly (FIN, not a timeout).
func expectClosed(t *testing.T, conn net.Conn, within time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(within))
	_, err := conn.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected the proxy to close the connection (EOF) within %v, got %v", within, err)
	}
}

// --- MySQL helpers ---

// mysqlTextResultSet is a one-column, one-row text result set (5 packets).
func mysqlTextResultSet() []byte {
	var out []byte
	out = append(out, buildMySQLPacket([]byte{0x01}, 1)...)                           // column count
	out = append(out, buildMySQLPacket([]byte("\x03def\x00\x00\x00\x01a\x00"), 2)...) // column definition
	out = append(out, buildMySQLPacket([]byte{0xFE, 0, 0, 0x02, 0}, 3)...)            // EOF
	out = append(out, buildMySQLPacket([]byte{0x01, '1'}, 4)...)                      // row
	out = append(out, buildMySQLPacket([]byte{0xFE, 0, 0, 0x02, 0}, 5)...)            // EOF
	return out
}

// gatedMySQLPrimary answers COM_QUERY with mysqlTextResultSet once g opens.
func gatedMySQLPrimary(t *testing.T, g *gate) *fakeMySQLBackend {
	return newFakeMySQLBackend(t, func(b *fakeMySQLBackend) {
		b.onCommand = func(conn net.Conn, pkt []byte) bool {
			if len(pkt) < 5 || pkt[4] != comQuery {
				return false
			}
			<-g.ch
			_, _ = conn.Write(mysqlTextResultSet())
			return true
		}
	})
}

func mysqlDrainProxy(t *testing.T, primary *fakeMySQLBackend, shadowHost, shadowPort string, timeout time.Duration) (*TCPProxy, *drainHarness) {
	t.Helper()
	cfg := baseMySQLConfig(primary, shadowHost, shadowPort)
	cfg.ShadowDrainTimeout = 10 * time.Second
	cfg.ShadowHandshakeTimeout = 10 * time.Second
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := startDrainHarness(t, proxy.drainer, timeout, func(c net.Conn) { proxy.handleConnection(c, nil) })
	return proxy, h
}

// startInFlightMySQLQuery logs in, sends a query and waits until the primary has it.
func startInFlightMySQLQuery(t *testing.T, h *drainHarness, primary *fakeMySQLBackend) (net.Conn, []byte) {
	t.Helper()
	conn, _, _ := clientLogin(t, h.dial(t), false)
	query := buildMySQLQueryPacket("SELECT 1", 0)
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the primary to receive the query", func() bool {
		_, _, cmds := primary.snapshot()
		return len(cmds) == 1
	})
	return conn, query
}

func readFullResultSet(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	want := mysqlTextResultSet()
	got := make([]byte, len(want))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read result set: %v", err)
	}
	return got
}

// --- Readiness and listener ---

func TestNotReadyWhileDraining(t *testing.T) {
	d := newClientDrainer()
	ready := notReadyWhileDraining(d, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"primary": true}`))
	})
	probe := func() (int, string) {
		rec := httptest.NewRecorder()
		ready(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
		return rec.Code, rec.Body.String()
	}

	if code, _ := probe(); code != http.StatusOK {
		t.Fatalf("before shutdown: /ready = %d, want 200", code)
	}
	d.begin()
	code, body := probe()
	if code != http.StatusServiceUnavailable || body != `{"draining": true}` {
		t.Fatalf("during shutdown: /ready = %d %q, want 503 {\"draining\": true}", code, body)
	}

	var nilDrainer *clientDrainer
	if nilDrainer.Draining() {
		t.Fatal("a nil drainer must report not draining")
	}
}

func TestShutdownClosesListenerAndFlipsReadiness(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	shadowHost, shadowPort := closedAddr(t)
	proxy, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

	if proxy.drainer.Draining() {
		t.Fatal("draining before shutdown")
	}
	h.cancel()
	if elapsed := h.waitServed(t, 2*time.Second); elapsed > time.Second {
		t.Errorf("shutdown with no clients took %v", elapsed)
	}
	if !proxy.drainer.Draining() {
		t.Fatal("drainer not draining after shutdown: /ready would still report ready")
	}
	if conn, err := net.DialTimeout("tcp", h.addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("listener still accepting after shutdown")
	}
	if _, ok := proxy.drainer.track(nil); ok {
		t.Fatal("a connection accepted after shutdown began must be refused")
	}
}

// A drain that begins after an idle read returned, but before busy, must not
// leave its past read deadline on the connection: the command may still read
// from the client.
func TestBusyClearsDrainDeadlineSetAfterRead(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	d := newClientDrainer()
	dc, ok := d.track(server)
	if !ok {
		t.Fatal("track refused before shutdown")
	}
	if !dc.idle() {
		t.Fatal("idle reported shutdown before begin")
	}
	d.begin() // sets a past read deadline on the idle connection
	dc.busy()

	go func() { _, _ = client.Write([]byte{1}) }()
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatalf("read after busy: %v (the drain deadline was not cleared)", err)
	}
	dc.release()
}

// After the first SIGTERM starts the drain, a second one must end the process at
// once. The test runs itself again as a child process whose drain never
// finishes, and signals it twice.
func TestSecondSignalExitsDuringDrain(t *testing.T) {
	if os.Getenv("DOPPEL_TEST_SIGNAL_CHILD") == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		cancelOnSignal(cancel)
		fmt.Println("ready")
		<-ctx.Done()
		fmt.Println("draining")
		time.Sleep(time.Minute) // a drain that does not finish in time
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSecondSignalExitsDuringDrain$")
	cmd.Env = append(os.Environ(), "DOPPEL_TEST_SIGNAL_CHILD=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	awaitLine := func(want string) {
		t.Helper()
		timeout := time.After(10 * time.Second)
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("child exited before printing %q", want)
				}
				if line == want {
					return
				}
			case <-timeout:
				t.Fatalf("child did not print %q", want)
			}
		}
	}

	awaitLine("ready")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	awaitLine("draining")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{}) // closed when the child's stdout reaches EOF
	go func() {
		for range lines {
		}
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("child still running 5 s after the second SIGTERM")
	}
	_ = cmd.Wait()
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("child ended with %v, want it killed by the second SIGTERM", cmd.ProcessState)
	}
}

// --- MySQL path ---

func TestShutdownClosesIdleMySQLConnection(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	shadowHost, shadowPort := closedAddr(t)
	_, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

	conn, _, _ := clientLogin(t, h.dial(t), false)
	if resp := runQuery(t, conn); resp[4] != 0x00 {
		t.Fatalf("query before shutdown: got 0x%02X, want OK", resp[4])
	}

	h.cancel()
	expectClosed(t, conn, time.Second)
	if elapsed := h.waitServed(t, 2*time.Second); elapsed > time.Second {
		t.Errorf("drain of an idle connection took %v", elapsed)
	}
	h.assertDrainCounts(t, 1, 0)
	h.waitHandlers(t, 1, 5*time.Second)
}

func TestShutdownLetsInFlightMySQLQueryFinish(t *testing.T) {
	g := newGate(t)
	primary := gatedMySQLPrimary(t, g)
	shadowHost, shadowPort := closedAddr(t)
	_, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

	conn, _ := startInFlightMySQLQuery(t, h, primary)
	h.cancel()
	waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
	h.assertServing(t, "while a query was in flight")

	g.open()
	if got := readFullResultSet(t, conn); !bytes.Equal(got, mysqlTextResultSet()) {
		t.Fatalf("result set relayed during drain differs:\n got %x\nwant %x", got, mysqlTextResultSet())
	}
	expectClosed(t, conn, time.Second)
	h.waitServed(t, 2*time.Second)
	h.assertDrainCounts(t, 1, 0)
	h.waitHandlers(t, 1, 5*time.Second)
}

// A command whose first bytes the proxy read before shutdown began is not cut:
// the drain waits for the rest, the primary gets the whole command and the
// client its reply.
func TestShutdownWaitsForMySQLCommandStillArriving(t *testing.T) {
	primary := newFakeMySQLBackend(t, nil)
	shadowHost, shadowPort := closedAddr(t)
	proxy, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

	conn, _, _ := clientLogin(t, h.dial(t), false)
	waitConnState(t, proxy.drainer, true)
	query := buildMySQLQueryPacket("SELECT 1", 0)
	if _, err := conn.Write(query[:6]); err != nil {
		t.Fatal(err)
	}
	waitConnState(t, proxy.drainer, false)

	h.cancel()
	waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
	h.assertServing(t, "while a command was still arriving")
	if _, err := conn.Write(query[6:]); err != nil {
		t.Fatalf("write the rest of the command during drain: %v", err)
	}
	resp, err := readMySQLPacket(conn)
	if err != nil || resp[4] != 0x00 {
		t.Fatalf("reply to the command: %x, %v; want OK", resp, err)
	}
	expectClosed(t, conn, time.Second)
	h.waitServed(t, 2*time.Second)
	if _, _, cmds := primary.snapshot(); len(cmds) != 1 || !bytes.Equal(cmds[0], query) {
		t.Errorf("primary received %x, want exactly the client's command %x", cmds, query)
	}
	h.assertDrainCounts(t, 1, 0)
	h.waitHandlers(t, 1, 5*time.Second)
}

// With client TLS the drain sets its read deadline on the accepted socket under
// the TLS connection. An idle TLS client must still be closed at once, and a TLS
// client with a query in flight must get the full result set before the close.
func TestShutdownDrainsMySQLTLSClients(t *testing.T) {
	pki := newTestPKI(t, "proxy.test")
	g := newGate(t)
	primary := gatedMySQLPrimary(t, g)
	shadowHost, shadowPort := closedAddr(t)
	cfg := baseMySQLConfig(primary, shadowHost, shadowPort)
	cfg.TLSEnabled = true
	cfg.TLSCertFile = pki.certFile
	cfg.TLSKeyFile = pki.keyFile
	proxy, err := NewTCPProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := startDrainHarness(t, proxy.drainer, 10*time.Second, func(c net.Conn) { proxy.handleConnection(c, nil) })

	idle, _, _ := clientLogin(t, h.dial(t), true)
	waitConnState(t, proxy.drainer, true) // the idle client's TLS read is pending
	busy, _, _ := clientLogin(t, h.dial(t), true)
	if _, err := busy.Write(buildMySQLQueryPacket("SELECT 1", 0)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the primary to receive the query", func() bool {
		_, _, cmds := primary.snapshot()
		return len(cmds) == 1
	})

	h.cancel()
	expectClosed(t, idle, time.Second)
	h.assertServing(t, "while a TLS query was in flight")
	g.open()
	if got := readFullResultSet(t, busy); !bytes.Equal(got, mysqlTextResultSet()) {
		t.Fatalf("result set relayed over TLS during drain differs:\n got %x\nwant %x", got, mysqlTextResultSet())
	}
	expectClosed(t, busy, time.Second)
	h.waitServed(t, 2*time.Second)
	h.assertDrainCounts(t, 2, 0)
	h.waitHandlers(t, 2, 5*time.Second)
}

func TestShutdownForceClosesAfterDrainTimeout(t *testing.T) {
	g := newGate(t) // the primary does not answer until the end of the test
	primary := gatedMySQLPrimary(t, g)
	shadowHost, shadowPort := closedAddr(t)
	const timeout = 300 * time.Millisecond
	_, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, timeout)

	conn, _ := startInFlightMySQLQuery(t, h, primary)
	h.cancel()
	elapsed := h.waitServed(t, 3*time.Second)
	if elapsed < timeout-50*time.Millisecond {
		t.Errorf("drain returned after %v, before the %v timeout", elapsed, timeout)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("connection still open after the forced close: %v", err)
	}
	h.assertDrainCounts(t, 0, 1)
	g.open() // the handler is still waiting for the primary's reply
	h.waitHandlers(t, 1, 5*time.Second)
}

// The shadow must never delay the primary or the drain: with the shadow down or
// hung (accepting TCP, never greeting), the in-flight query's response is
// relayed unchanged and the drain finishes long before the shadow timeouts.
func TestShutdownMySQLPrimaryUnchangedWhenShadowDownOrSlow(t *testing.T) {
	for _, tc := range []struct {
		name string
		slow bool
	}{
		{"shadow down", false},
		{"shadow slow", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate(t)
			primary := gatedMySQLPrimary(t, g)
			shadowHost, shadowPort := closedAddr(t)
			var slowShadow *silentServer
			if tc.slow {
				slowShadow = newSilentServer(t)
				shadowHost, shadowPort, _ = net.SplitHostPort(slowShadow.ln.Addr().String())
			}
			_, h := mysqlDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

			conn, query := startInFlightMySQLQuery(t, h, primary)
			h.cancel()
			waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
			g.open()
			if got := readFullResultSet(t, conn); !bytes.Equal(got, mysqlTextResultSet()) {
				t.Fatalf("result set differs:\n got %x\nwant %x", got, mysqlTextResultSet())
			}
			expectClosed(t, conn, time.Second)
			if elapsed := h.waitServed(t, 3*time.Second); elapsed > 2*time.Second {
				t.Errorf("drain took %v; the shadow must not delay it", elapsed)
			}
			_, _, cmds := primary.snapshot()
			if len(cmds) != 1 || !bytes.Equal(cmds[0], query) {
				t.Errorf("primary received %x, want exactly the client's query %x", cmds, query)
			}
			h.assertDrainCounts(t, 1, 0)
			if slowShadow != nil {
				slowShadow.closeConns() // end the pending shadow handshake now, not at its 10 s timeout
			}
			h.waitHandlers(t, 1, 5*time.Second)
		})
	}
}

// --- pgwire path ---

// fakePgBackend is a minimal trust-auth Postgres server. It answers Query with
// pgQueryResponse (held until gate opens, if set) and Sync with the responses
// to a Parse/Bind/Execute pipeline. With stall it never answers after startup.
type fakePgBackend struct {
	ln    net.Listener
	gate  <-chan struct{}
	stall bool

	mu     sync.Mutex
	frames []byte // frontend message types received after startup
	conns  []net.Conn
}

func newFakePgBackend(t *testing.T, configure func(*fakePgBackend)) *fakePgBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &fakePgBackend{ln: ln}
	if configure != nil {
		configure(b)
	}
	t.Cleanup(func() { ln.Close(); b.closeConns() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.conns = append(b.conns, conn)
			b.mu.Unlock()
			go b.handle(conn)
		}
	}()
	return b
}

func (b *fakePgBackend) host() string { h, _, _ := net.SplitHostPort(b.ln.Addr().String()); return h }
func (b *fakePgBackend) port() string { _, p, _ := net.SplitHostPort(b.ln.Addr().String()); return p }

func (b *fakePgBackend) closeConns() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		c.Close()
	}
}

func (b *fakePgBackend) received() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.frames...)
}

func (b *fakePgBackend) handle(conn net.Conn) {
	defer conn.Close()
	startup, err := ReadStartupMessage(conn)
	if err != nil {
		return
	}
	if IsSSLRequest(startup) {
		if _, err := conn.Write([]byte{'N'}); err != nil {
			return
		}
		if _, err := ReadStartupMessage(conn); err != nil {
			return
		}
	}
	authOK := buildPgBackendMessage('R', []byte{0, 0, 0, 0})
	if _, err := conn.Write(append(authOK, pgReadyForQuery()...)); err != nil {
		return
	}
	for {
		msg, err := ReadMessage(conn)
		if err != nil {
			return
		}
		b.mu.Lock()
		b.frames = append(b.frames, msg.Type)
		b.mu.Unlock()
		if b.stall {
			continue
		}
		var resp []byte
		switch msg.Type {
		case pgMsgQuery:
			if b.gate != nil {
				<-b.gate
			}
			resp = pgQueryResponse()
		case pgMsgSync:
			resp = pgPipelineResponse()
		case pgMsgTerminate:
			return
		default:
			continue
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func pgReadyForQuery() []byte { return buildPgBackendMessage('Z', []byte{'I'}) }

// pgQueryResponse is RowDescription, DataRow, CommandComplete, ReadyForQuery.
func pgQueryResponse() []byte {
	field := append([]byte("a\x00"), make([]byte, 18)...) // table oid, attnum, type oid, typlen, typmod, format
	binary.BigEndian.PutUint32(field[8:], 23)             // int4
	rowDesc := append([]byte{0, 1}, field...)
	dataRow := []byte{0, 1, 0, 0, 0, 1, '1'}
	var out []byte
	out = append(out, buildPgBackendMessage('T', rowDesc)...)
	out = append(out, buildPgBackendMessage('D', dataRow)...)
	out = append(out, buildPgBackendMessage('C', []byte("SELECT 1\x00"))...)
	return append(out, pgReadyForQuery()...)
}

// pgPipelineResponse answers Parse, Bind, Execute, Sync.
func pgPipelineResponse() []byte {
	var out []byte
	out = append(out, buildPgBackendMessage('1', nil)...)
	out = append(out, buildPgBackendMessage('2', nil)...)
	out = append(out, buildPgBackendMessage('C', []byte("SELECT 1\x00"))...)
	return append(out, pgReadyForQuery()...)
}

func pgDrainProxy(t *testing.T, primary *fakePgBackend, shadowHost, shadowPort string, timeout time.Duration) *drainHarness {
	t.Helper()
	cfg := &Config{
		Protocol:           "postgres",
		PrimaryHost:        primary.host(),
		PrimaryPort:        primary.port(),
		ShadowHost:         shadowHost,
		ShadowPort:         shadowPort,
		ShadowUser:         "shadowuser",
		ShadowQueueSize:    100,
		ShadowReadTimeout:  10 * time.Second,
		ShadowDrainTimeout: 10 * time.Second,
	}
	proxy := NewPgProxy(cfg, nil, nil)
	return startDrainHarness(t, proxy.drainer, timeout, func(c net.Conn) { proxy.handleConnection(c, nil) })
}

// readPgUntilReady reads backend messages up to and including ReadyForQuery.
func readPgUntilReady(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []byte
	for {
		msg, err := ReadMessage(conn)
		if err != nil {
			t.Fatalf("read backend message: %v", err)
		}
		out = append(out, msg.Bytes()...)
		if msg.Type == pgBackendReadyForQuery {
			return out
		}
	}
}

func pgClientLogin(t *testing.T, h *drainHarness) net.Conn {
	t.Helper()
	conn := h.dial(t)
	if _, err := conn.Write(buildStartupMsg(map[string]string{"user": "u", "database": "db"})); err != nil {
		t.Fatal(err)
	}
	readPgUntilReady(t, conn)
	return conn
}

func TestShutdownLetsInFlightPgQueryFinishThenClosesIdle(t *testing.T) {
	g := newGate(t)
	primary := newFakePgBackend(t, func(b *fakePgBackend) { b.gate = g.ch })
	h := pgDrainProxy(t, primary, "", "", 10*time.Second)

	conn := pgClientLogin(t, h)
	if _, err := conn.Write(buildMessage(pgMsgQuery, []byte("SELECT 1\x00"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the primary to receive the query", func() bool { return len(primary.received()) == 1 })

	h.cancel()
	waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
	h.assertServing(t, "while a query was in flight")
	g.open()
	if got := readPgUntilReady(t, conn); !bytes.Equal(got, pgQueryResponse()) {
		t.Fatalf("response relayed during drain differs:\n got %x\nwant %x", got, pgQueryResponse())
	}
	expectClosed(t, conn, time.Second)
	h.waitServed(t, 2*time.Second)
	h.assertDrainCounts(t, 1, 0)
}

// Inside an extended-protocol pipeline (Parse/Bind/Execute sent, Sync not yet)
// the connection is not idle: the drain waits for the Sync's ReadyForQuery.
func TestShutdownWaitsForPgPipelineSync(t *testing.T) {
	primary := newFakePgBackend(t, nil)
	h := pgDrainProxy(t, primary, "", "", 10*time.Second)

	conn := pgClientLogin(t, h)
	var pipeline []byte
	pipeline = append(pipeline, buildMessage(pgMsgParse, []byte("\x00SELECT 1\x00\x00\x00"))...)
	pipeline = append(pipeline, buildMessage(pgMsgBind, []byte("\x00\x00\x00\x00\x00\x00\x00\x00"))...)
	pipeline = append(pipeline, buildMessage(pgMsgExecute, []byte("\x00\x00\x00\x00\x00"))...)
	if _, err := conn.Write(pipeline); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the primary to receive the pipeline", func() bool { return len(primary.received()) == 3 })

	h.cancel()
	waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
	h.assertServing(t, "inside an extended-protocol pipeline")
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("connection closed mid-pipeline: %v", err)
	}

	if _, err := conn.Write(buildMessage(pgMsgSync, nil)); err != nil {
		t.Fatalf("write Sync during drain: %v", err)
	}
	if got := readPgUntilReady(t, conn); !bytes.Equal(got, pgPipelineResponse()) {
		t.Fatalf("pipeline response differs:\n got %x\nwant %x", got, pgPipelineResponse())
	}
	expectClosed(t, conn, time.Second)
	h.waitServed(t, 2*time.Second)
	h.assertDrainCounts(t, 1, 0)
}

// As on the MySQL path: a message whose first byte the proxy read before
// shutdown began is read in full, relayed and answered before the close.
func TestShutdownWaitsForPgMessageStillArriving(t *testing.T) {
	primary := newFakePgBackend(t, nil)
	h := pgDrainProxy(t, primary, "", "", 10*time.Second)

	conn := pgClientLogin(t, h)
	waitConnState(t, h.d, true)
	query := buildMessage(pgMsgQuery, []byte("SELECT 1\x00"))
	if _, err := conn.Write(query[:3]); err != nil {
		t.Fatal(err)
	}
	waitConnState(t, h.d, false)

	h.cancel()
	waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
	h.assertServing(t, "while a message was still arriving")
	if _, err := conn.Write(query[3:]); err != nil {
		t.Fatalf("write the rest of the message during drain: %v", err)
	}
	if got := readPgUntilReady(t, conn); !bytes.Equal(got, pgQueryResponse()) {
		t.Fatalf("response differs:\n got %x\nwant %x", got, pgQueryResponse())
	}
	expectClosed(t, conn, time.Second)
	h.waitServed(t, 2*time.Second)
	if got := primary.received(); !bytes.Equal(got, []byte{pgMsgQuery}) {
		t.Errorf("primary received frame types %q, want exactly one Query", got)
	}
	h.assertDrainCounts(t, 1, 0)
	h.waitHandlers(t, 1, 5*time.Second)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// As on the MySQL path: a down shadow, or one that authenticated and then
// stopped answering, must not change the primary response or delay the drain.
func TestShutdownPgPrimaryUnchangedWhenShadowDownOrSlow(t *testing.T) {
	for _, tc := range []struct {
		name string
		slow bool
	}{
		{"shadow down", false},
		{"shadow slow", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate(t)
			primary := newFakePgBackend(t, func(b *fakePgBackend) { b.gate = g.ch })
			var slowShadow *fakePgBackend
			shadowHost, shadowPort := closedAddr(t)
			if tc.slow {
				slowShadow = newFakePgBackend(t, func(b *fakePgBackend) { b.stall = true })
				shadowHost, shadowPort = slowShadow.host(), slowShadow.port()
			}
			h := pgDrainProxy(t, primary, shadowHost, shadowPort, 10*time.Second)

			conn := pgClientLogin(t, h)
			if _, err := conn.Write(buildMessage(pgMsgQuery, []byte("SELECT 1\x00"))); err != nil {
				t.Fatal(err)
			}
			waitFor(t, 5*time.Second, "the primary to receive the query", func() bool { return len(primary.received()) == 1 })
			if slowShadow != nil {
				// The query is mirrored and the shadow never answers it.
				waitFor(t, 5*time.Second, "the shadow to receive the query", func() bool { return len(slowShadow.received()) == 1 })
			}

			h.cancel()
			waitFor(t, 5*time.Second, "the drain to begin", h.d.Draining)
			g.open()
			if got := readPgUntilReady(t, conn); !bytes.Equal(got, pgQueryResponse()) {
				t.Fatalf("response differs:\n got %x\nwant %x", got, pgQueryResponse())
			}
			expectClosed(t, conn, time.Second)
			if elapsed := h.waitServed(t, 3*time.Second); elapsed > 2*time.Second {
				t.Errorf("drain took %v; the shadow must not delay it", elapsed)
			}
			if got := primary.received(); !bytes.Equal(got, []byte{pgMsgQuery}) {
				t.Errorf("primary received frame types %q, want exactly one Query", got)
			}
			h.assertDrainCounts(t, 1, 0)
			if slowShadow != nil {
				slowShadow.closeConns() // end the stalled shadow read now, not at its 10 s timeout
			}
			h.waitHandlers(t, 1, 5*time.Second)
		})
	}
}
