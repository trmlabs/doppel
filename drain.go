// drain.go — Graceful shutdown for client connections. On SIGTERM/SIGINT the
// proxy stops accepting, /ready answers 503, commands that have started to
// arrive finish and their responses reach the client, and each client is
// closed at its next idle point between commands. Connections still open after
// SHUTDOWN_DRAIN_TIMEOUT_MS are force-closed. Queued shadow work is not waited
// for: it is dropped when the process exits.
package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// clientDrainer tracks open client connections so shutdown can close each one
// between commands instead of mid-response.
type clientDrainer struct {
	mu       sync.Mutex
	draining bool
	conns    map[*drainConn]struct{}
	drained  int           // connections closed since the drain began, other than by the timeout
	forced   int           // connections force-closed at the drain timeout
	allDone  chan struct{} // closed once draining and no tracked connection is left
}

// drainConn is one tracked client connection.
type drainConn struct {
	d       *clientDrainer
	conn    net.Conn // the accepted socket; a TLS wrapper reads through it
	waiting bool     // idle, waiting for the client's next command
	forced  bool     // closed by the drain timeout
}

func newClientDrainer() *clientDrainer {
	return &clientDrainer{conns: make(map[*drainConn]struct{}), allDone: make(chan struct{})}
}

// Draining reports whether shutdown has begun. Safe on a nil drainer.
func (d *clientDrainer) Draining() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.draining
}

// track registers an accepted client connection. It returns ok=false once
// shutdown has begun (the caller closes the connection), and a nil drainConn,
// whose methods are no-ops, when d is nil.
func (d *clientDrainer) track(conn net.Conn) (*drainConn, bool) {
	if d == nil {
		return nil, true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.draining {
		return nil, false
	}
	c := &drainConn{d: d, conn: conn}
	d.conns[c] = struct{}{}
	return c, true
}

// idle marks the connection as waiting for the client's next command. It
// returns false once shutdown has begun: the caller closes the connection now,
// between commands. While idle, a drain interrupts the pending read.
func (c *drainConn) idle() bool {
	if c == nil {
		return true
	}
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if c.d.draining {
		return false
	}
	c.waiting = true
	return true
}

// busy marks that the first byte of a command has arrived; a drain lets the
// command arrive in full and finish. A drain that began after that byte was read
// has already set a past read deadline; clear it, since the rest of the command
// is still to be read.
func (c *drainConn) busy() {
	if c == nil {
		return
	}
	c.d.mu.Lock()
	interrupted := c.waiting && c.d.draining
	c.waiting = false
	c.d.mu.Unlock()
	if interrupted {
		_ = c.conn.SetReadDeadline(time.Time{})
	}
}

// draining reports whether shutdown has begun, so the caller can skip logging
// the read error caused by the drain interrupting an idle connection.
func (c *drainConn) draining() bool {
	return c != nil && c.d.Draining()
}

// release stops tracking the connection; call it once the client connection is
// closed. Idempotent.
func (c *drainConn) release() {
	if c == nil {
		return
	}
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.conns[c]; !ok {
		return
	}
	delete(d.conns, c)
	if !d.draining {
		return
	}
	if !c.forced {
		d.drained++
	}
	if len(d.conns) == 0 {
		close(d.allDone)
	}
}

// begin starts the drain: new connections are refused, Draining reports true,
// and the pending read of every idle connection is interrupted. It returns the
// number of open connections. Only the first call has an effect.
func (d *clientDrainer) begin() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.draining {
		return len(d.conns)
	}
	d.draining = true
	for c := range d.conns {
		if c.waiting {
			_ = c.conn.SetReadDeadline(time.Now())
		}
	}
	if len(d.conns) == 0 {
		close(d.allDone)
	}
	return len(d.conns)
}

// wait blocks until every tracked connection is released or timeout passes,
// then force-closes what is left. Call it after begin. Returns how many
// connections closed between commands and how many were force-closed.
func (d *clientDrainer) wait(timeout time.Duration) (drained, forced int) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-d.allDone:
	case <-timer.C:
		d.mu.Lock()
		for c := range d.conns {
			c.forced = true
			_ = c.conn.Close()
		}
		d.forced = len(d.conns)
		d.mu.Unlock()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.drained, d.forced
}

// cancelOnSignal calls cancel on the first SIGINT or SIGTERM, which starts the
// drain. It then stops catching them, so a second signal ends the process at
// once.
func cancelOnSignal(cancel context.CancelFunc) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		signal.Stop(sigCh)
		log.Println("Shutting down...")
		cancel()
	}()
}

// serveClients accepts client connections and runs handle for each until ctx
// is cancelled. It then closes the listener, drains the open connections for up
// to timeout and returns.
func serveClients(ctx context.Context, listener net.Listener, d *clientDrainer, timeout time.Duration, handle func(net.Conn)) error {
	defer listener.Close()

	go func() {
		<-ctx.Done()
		open := d.begin()
		log.Printf("Shutting down: not ready, no longer accepting; draining %d client connection(s), timeout %v", open, timeout)
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				d.begin()
				drained, forced := d.wait(timeout)
				log.Printf("Shutdown drain complete: %d client connection(s) closed between commands, %d force-closed after %v; %d queued shadow command(s) dropped",
					drained, forced, timeout, getQueueDepth()+getPgShadowQueueDepth())
				return nil
			default:
				log.Printf("Accept error: %v", err)
				continue
			}
		}
		go handle(conn)
	}
}

// notReadyWhileDraining wraps a readiness handler so it answers 503 once
// shutdown has begun, telling the load balancer to stop sending new connections.
// Liveness (/health) is not wrapped.
func notReadyWhileDraining(d *clientDrainer, ready http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Draining() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"draining": true}`))
			return
		}
		ready(w, r)
	}
}
