// proxy.go — TCPProxy handles TCP proxying with optional MySQL SSL termination.
// It manages client connections, authenticates with primary and shadow backends,
// and orchestrates mirrored query forwarding through ShadowWorkers.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

// TCPProxy handles TCP proxying with optional MySQL SSL termination
type TCPProxy struct {
	config           *Config
	primaryAddr      string
	shadowAddr       string
	tlsConfig        *tls.Config
	primaryTLSConfig *tls.Config  // TLS config for the primary connection (proxy as client); nil = plain TCP
	shadowTLSConfig  *tls.Config  // TLS config for shadow connections (proxy as client)
	queryFilter      *QueryFilter // Optional filter for selective shadow mirroring (nil = mirror all)
	drainer          *clientDrainer
}

// NewTCPProxy creates a TCP-level proxy with optional TLS support
func NewTCPProxy(config *Config) (*TCPProxy, error) {
	if config.MySQLHandshakeTimeout < 0 {
		return nil, fmt.Errorf("MYSQL_HANDSHAKE_TIMEOUT_MS must be >= 0 (0 disables the deadline), got %d", config.MySQLHandshakeTimeout.Milliseconds())
	}
	if config.ShadowHandshakeTimeout < 0 {
		return nil, fmt.Errorf("SHADOW_HANDSHAKE_TIMEOUT_MS must be >= 0 (0 uses the default), got %d", config.ShadowHandshakeTimeout.Milliseconds())
	}
	proxy := &TCPProxy{
		config:      config,
		primaryAddr: fmt.Sprintf("%s:%s", config.PrimaryHost, config.PrimaryPort),
		shadowAddr:  fmt.Sprintf("%s:%s", config.ShadowHost, config.ShadowPort),
		drainer:     newClientDrainer(),
	}

	// Load TLS config for client connections (proxy as server)
	if config.TLSEnabled {
		cert, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS certificates: %w", err)
		}
		proxy.tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		log.Printf("TLS enabled for client connections with cert: %s", config.TLSCertFile)
	}

	// Configure TLS for the primary connection (proxy as client). Fails startup on
	// an unreadable CA bundle rather than falling back to plain TCP.
	if config.PrimaryTLSEnabled && !config.MySQLPrimaryTLSEnabled {
		log.Printf("WARNING: PRIMARY_TLS_ENABLED applies to the pgwire path only; set MYSQL_PRIMARY_TLS_ENABLED=true for TLS to a MySQL primary. Primary connections use plain TCP.")
	}
	if config.MySQLPrimaryTLSEnabled {
		primaryTLS, err := buildPrimaryTLSConfig(config)
		if err != nil {
			return nil, fmt.Errorf("failed to build primary TLS config: %w", err)
		}
		proxy.primaryTLSConfig = primaryTLS
		log.Printf("TLS enabled for primary connections (server_name=%s, custom_ca=%v, insecure_skip_verify=%v)",
			primaryTLS.ServerName, config.PrimaryTLSCAFile != "", config.PrimaryTLSInsecureSkipVerify)
	}

	// Configure TLS for shadow connections (proxy as client)
	shadowTLS, err := buildShadowTLSConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to build shadow TLS config: %w", err)
	}
	proxy.shadowTLSConfig = shadowTLS

	return proxy, nil
}

// dialBackend connects to a backend using plain TCP
func (p *TCPProxy) dialBackend(addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return dialer.Dial("tcp", addr)
}

// dialShadow connects to shadow with optional TLS.
// Currently unused — shadow connections are established during authentication
// in authenticateWithShadow. Retained for potential future use.
//
//nolint:unused
func (p *TCPProxy) dialShadow() (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if p.shadowTLSConfig != nil {
		return tls.DialWithDialer(dialer, "tcp", p.shadowAddr, p.shadowTLSConfig)
	}
	return dialer.Dial("tcp", p.shadowAddr)
}

// handleConnection proxies a single client connection with optional TLS
func (p *TCPProxy) handleConnection(clientConn net.Conn, logger *QueryLogger) {
	debugf(p.config, "handleConnection: new connection from %s, TLS=%v", clientConn.RemoteAddr(), p.tlsConfig != nil)
	defer clientConn.Close()
	dc, ok := p.drainer.track(clientConn)
	if !ok {
		return // accepted just as shutdown began
	}
	defer dc.release()
	activeConnections.Inc()
	totalConnections.Inc()
	defer activeConnections.Dec()

	// Connect to primary backend. TCP first; TLS (if enabled) is negotiated in-band
	// during the MySQL handshake.
	rawPrimary, err := p.dialBackend(p.primaryAddr)
	if err != nil {
		log.Printf("Failed to connect to primary: %v", err)
		connectionFailures.WithLabelValues("primary").Inc()
		p.refuseClient(clientConn, 0, upstreamFailureMessage(err))
		return
	}
	defer rawPrimary.Close()
	debugf(p.config, "handleConnection: connected to primary")

	clientConn, primaryConn, err := p.establishPrimarySession(clientConn, rawPrimary)
	if err != nil {
		log.Printf("MySQL handshake failed: %v", err)
		return
	}
	defer primaryConn.Close()
	debugf(p.config, "handleConnection: handshake complete")

	// One shadow worker per client. Its connection is set up in the background so a
	// slow or unreachable shadow never delays the client; commands queue until the
	// shadow is ready and are dropped if setup fails.
	shadowWorker := NewShadowWorker(p.config, p.shadowAddr, p.shadowTLSConfig, p.authenticateWithShadow, logger)
	shadowWorker.Start()
	defer shadowWorker.Close()

	p.proxyWithMirrorWorker(clientConn, primaryConn, shadowWorker, logger, dc)
	debugf(p.config, "handleConnection: proxy session ended")

	// Release the primary and client before the deferred shadow drain, which can
	// wait for shadow setup and queued commands, so the shadow never holds up a
	// client or the shutdown drain. The deferred Closes and release are no-ops.
	_ = primaryConn.Close()
	_ = clientConn.Close()
	dc.release()
}

// maxAuthRounds bounds the auth exchange (auth switch, auth-more-data) so a
// misbehaving server cannot keep the handshake loop alive forever.
const maxAuthRounds = 8

// establishPrimarySession runs the MySQL connection phase between the client and
// the primary and returns the connections to use for the command phase. Either
// may be upgraded to TLS:
//   - client side, when the listener terminates TLS and the client sends an SSLRequest;
//   - primary side, when MYSQL_PRIMARY_TLS_ENABLED is set. This fails closed: if the
//     primary does not advertise SSL or the TLS handshake fails, the client gets an
//     ERR packet and is disconnected rather than proxied over plaintext.
//
// Each TLS upgrade consumes one sequence number on its own leg, so packets are
// renumbered by the difference between the two legs. The whole phase runs under
// one deadline on both connections, cleared once the primary accepts the login.
func (p *TCPProxy) establishPrimarySession(clientConn, primaryConn net.Conn) (net.Conn, net.Conn, error) {
	if timeout := p.config.MySQLHandshakeTimeout; timeout > 0 {
		deadline := time.Now().Add(timeout)
		_ = clientConn.SetDeadline(deadline)
		_ = primaryConn.SetDeadline(deadline)
	}

	handshake, err := readMySQLPacket(primaryConn)
	if err != nil {
		p.refuseClient(clientConn, 0, upstreamFailureMessage(err))
		return nil, nil, fmt.Errorf("failed to read handshake from primary: %w", err)
	}
	debugf(p.config, "establishPrimarySession: got handshake from primary (%d bytes)", len(handshake))

	switch {
	case len(handshake) > 4 && handshake[4] == 0xFF:
		_, _ = clientConn.Write(handshake)
		return nil, nil, fmt.Errorf("primary refused the connection: %s", mysqlErrMessage(handshake))
	case len(handshake) < 5 || handshake[4] != 0x0a:
		p.refuseClient(clientConn, 0, "unsupported handshake from upstream server")
		return nil, nil, fmt.Errorf("primary sent an unsupported handshake (protocol version byte not 10)")
	case handshakeCapHighOffset(handshake) < 0:
		p.refuseClient(clientConn, 0, "unsupported handshake from upstream server")
		return nil, nil, fmt.Errorf("primary sent a truncated handshake (%d bytes, no capability flags)", len(handshake))
	}

	if p.primaryTLSConfig != nil && !handshakeAdvertisesSSL(handshake) {
		tlsFailures.Inc()
		p.refuseClient(clientConn, 0, "upstream server does not support TLS")
		return nil, nil, fmt.Errorf("primary does not advertise CLIENT_SSL; MYSQL_PRIMARY_TLS_ENABLED is set, refusing plaintext")
	}

	// Advertise SSL to the client only when this proxy can terminate it.
	if p.tlsConfig != nil {
		handshake = modifyHandshakeForSSL(handshake)
	} else {
		handshake = clearHandshakeSSL(handshake)
	}
	handshake = clearHandshakeDeprecateEOF(handshake)
	if _, err := clientConn.Write(handshake); err != nil {
		return nil, nil, fmt.Errorf("failed to send handshake to client: %w", err)
	}

	authPacket, err := readMySQLPacket(clientConn)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read auth from client: %w", err)
	}

	clientTLS := false
	var clientSeqShift byte // sequence numbers consumed by the client-side TLS upgrade
	if p.tlsConfig != nil && isSSLRequest(authPacket) {
		tlsConn := tls.Server(clientConn, p.tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			tlsFailures.Inc()
			return nil, nil, fmt.Errorf("client TLS handshake failed: %w", err)
		}
		tlsUpgrades.Inc()
		clientConn = tlsConn
		clientTLS = true
		clientSeqShift = 1
		authPacket, err = readMySQLPacket(clientConn)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read auth packet after TLS upgrade: %w", err)
		}
		debugf(p.config, "establishPrimarySession: client TLS established")
	}
	clientNextSeq := authPacket[3] + 1 // next sequence number the client expects
	// refuseUpstream answers a failed primary read or write with an ERR at the
	// sequence number the client expects next.
	refuseUpstream := func(err error) (net.Conn, net.Conn, error) {
		p.refuseClient(clientConn, clientNextSeq, upstreamFailureMessage(err))
		return nil, nil, err
	}

	// The response parser needs traditional EOF markers, and the primary leg's TLS
	// is decided by this proxy, not the client.
	authPacket = removeUnsupportedCapabilities(authPacket)

	primaryTLS := p.primaryTLSConfig != nil
	mixedTransport := clientTLS != primaryTLS
	if mixedTransport {
		plugin, ok := authPacketPluginName(authPacket)
		if !ok || pluginNeedsSameTransport(plugin) {
			tlsFailures.Inc()
			p.refuseClient(clientConn, clientNextSeq, mixedTransportAuthMessage)
			if !ok {
				return nil, nil, fmt.Errorf("client auth packet plugin cannot be parsed; refusing to relay it between legs with different TLS")
			}
			return nil, nil, fmt.Errorf("client auth plugin %q cannot be relayed between legs with different TLS", plugin)
		}
	}

	var primarySeqShift byte // sequence numbers consumed by the primary-side TLS upgrade
	if primaryTLS {
		sslRequest, err := buildSSLRequestFromAuth(authPacket, 1)
		if err != nil {
			p.refuseClient(clientConn, clientNextSeq, "client protocol not supported")
			return nil, nil, err
		}
		if _, err := primaryConn.Write(sslRequest); err != nil {
			return refuseUpstream(fmt.Errorf("failed to send SSLRequest to primary: %w", err))
		}
		tlsConn := tls.Client(primaryConn, p.primaryTLSConfig)
		if err := tlsConn.Handshake(); err != nil {
			tlsFailures.Inc()
			msg := "TLS to upstream server failed"
			if errors.Is(err, os.ErrDeadlineExceeded) {
				msg = upstreamFailureMessage(err)
			}
			p.refuseClient(clientConn, clientNextSeq, msg)
			return nil, nil, fmt.Errorf("primary TLS handshake failed: %w", err)
		}
		primaryConn = tlsConn
		primarySeqShift = 1
		authPacket = setClientSSL(authPacket)
		debugf(p.config, "establishPrimarySession: primary TLS established")
	}

	// Renumber client->primary packets by (primary shift - client shift); the
	// reverse direction by the opposite amount. Byte arithmetic wraps like the protocol.
	toPrimary := func(pkt []byte) { pkt[3] = pkt[3] - clientSeqShift + primarySeqShift }
	toClient := func(pkt []byte) { pkt[3] = pkt[3] - primarySeqShift + clientSeqShift }

	toPrimary(authPacket)
	if _, err := primaryConn.Write(authPacket); err != nil {
		return refuseUpstream(fmt.Errorf("failed to forward auth to primary: %w", err))
	}

	for round := 0; round < maxAuthRounds; round++ {
		resp, err := readMySQLPacket(primaryConn)
		if err != nil {
			return refuseUpstream(fmt.Errorf("failed to read auth response from primary: %w", err))
		}
		if len(resp) < 5 {
			return refuseUpstream(fmt.Errorf("auth response from primary too short (%d bytes)", len(resp)))
		}
		toClient(resp)

		switch resp[4] {
		case 0x00, 0xFF, 0x01, 0xFE:
		default:
			p.refuseClient(clientConn, clientNextSeq, "unexpected response from upstream server")
			return nil, nil, fmt.Errorf("unexpected auth response type 0x%02X from primary", resp[4])
		}

		// Full auth sends the password in a form tied to the primary leg's
		// transport (cleartext over TLS, RSA otherwise); never relay it across legs.
		fullAuth := resp[4] == 0x01 && len(resp) > 5 && resp[5] == 0x04
		switchesToTransportBound := resp[4] == 0xFE && pluginNeedsSameTransport(authSwitchPluginName(resp))
		if mixedTransport && (fullAuth || switchesToTransportBound) {
			tlsFailures.Inc()
			p.refuseClient(clientConn, resp[3], mixedTransportAuthMessage)
			return nil, nil, fmt.Errorf("primary requested a transport-bound auth exchange; client and primary TLS differ")
		}

		if _, err := clientConn.Write(resp); err != nil {
			return nil, nil, fmt.Errorf("failed to forward auth response to client: %w", err)
		}
		clientNextSeq = resp[3] + 1

		switch resp[4] {
		case 0x00: // OK
			debugf(p.config, "establishPrimarySession: primary auth successful")
			_ = clientConn.SetDeadline(time.Time{})
			_ = primaryConn.SetDeadline(time.Time{})
			return clientConn, primaryConn, nil
		case 0xFF: // ERR
			authFailures.WithLabelValues("primary").Inc()
			return nil, nil, fmt.Errorf("primary authentication failed: %s", mysqlErrMessage(resp))
		case 0x01: // AuthMoreData: 0x03 = fast auth success (server sends OK next); else the client answers
			if len(resp) > 5 && resp[5] == 0x03 {
				continue
			}
		case 0xFE: // AuthSwitchRequest: the client answers with the new plugin's response
		}

		clientResp, err := readMySQLPacket(clientConn)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read auth continuation from client: %w", err)
		}
		clientNextSeq = clientResp[3] + 1
		toPrimary(clientResp)
		if _, err := primaryConn.Write(clientResp); err != nil {
			return refuseUpstream(fmt.Errorf("failed to forward auth continuation to primary: %w", err))
		}
	}
	p.refuseClient(clientConn, clientNextSeq, "authentication did not complete")
	return nil, nil, fmt.Errorf("primary auth did not complete after %d rounds", maxAuthRounds)
}

const mixedTransportAuthMessage = "authentication method requires the same TLS mode on the client and upstream connections"

// upstreamFailureMessage is the client-facing ERR message for a failed read or
// write on the primary connection during the connection phase.
func upstreamFailureMessage(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "timed out waiting for upstream server"
	}
	return "upstream server connection failed"
}

// refuseClient sends the client a generic ERR packet before the proxy closes the
// connection, so it fails with a message rather than a bare disconnect. The
// write gets its own short deadline because the handshake deadline may have expired.
func (p *TCPProxy) refuseClient(clientConn net.Conn, seq byte, message string) {
	_ = clientConn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := clientConn.Write(buildMySQLErrPacket(seq, erHandshakeError, "08S01", "proxy: "+message)); err != nil {
		debugf(p.config, "refuseClient: failed to send ERR: %v", err)
	}
}

// mysqlErrMessage returns the human-readable message of an ERR packet.
func mysqlErrMessage(pkt []byte) string {
	const headerAndCode = 4 + 1 + 2
	if len(pkt) <= headerAndCode {
		return "(no message)"
	}
	msg := pkt[headerAndCode:]
	if len(msg) >= 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return string(msg)
}

// authenticateWithShadow performs MySQL authentication with the shadow cluster
// This is needed because shadow is a fresh connection that expects the MySQL handshake flow
// If TLS is enabled, this function handles the MySQL STARTTLS upgrade and returns the TLS connection
func (p *TCPProxy) authenticateWithShadow(shadowConn net.Conn) (net.Conn, error) {
	// Step 1: Read handshake from shadow
	handshake, err := readMySQLPacket(shadowConn)
	if err != nil {
		return nil, fmt.Errorf("failed to read handshake from shadow: %w", err)
	}
	debugf(p.config, "authenticateWithShadow: got handshake from shadow (%d bytes)", len(handshake))

	// Extract scramble (auth plugin data) from handshake
	scramble := extractScrambleFromHandshake(handshake)
	if scramble == nil {
		return nil, fmt.Errorf("failed to extract scramble from handshake")
	}
	debugf(p.config, "authenticateWithShadow: extracted scramble (%d bytes)", len(scramble))

	// The connection we'll use for auth (may be upgraded to TLS)
	authConn := shadowConn
	seqNum := byte(1) // sequence number 1 (after handshake which was 0)

	// Step 2: If TLS is enabled, send SSL request and upgrade connection
	if p.shadowTLSConfig != nil {
		debugf(p.config, "authenticateWithShadow: TLS enabled, sending SSL request to shadow")

		// Build SSL request packet (minimal packet with CLIENT_SSL flag)
		// Format: 4-byte capabilities + 4-byte max_packet + 1-byte charset + 23-byte reserved = 32 bytes
		sslRequest := make([]byte, 32)

		// Capabilities: CLIENT_PROTOCOL_41 (0x200) | CLIENT_SECURE_CONNECTION (0x8000) | CLIENT_SSL (0x800)
		caps := uint32(0x00008A00) // 0x8000 | 0x0800 | 0x0200
		sslRequest[0] = byte(caps)
		sslRequest[1] = byte(caps >> 8)
		sslRequest[2] = byte(caps >> 16)
		sslRequest[3] = byte(caps >> 24)

		// Max packet size (16MB)
		sslRequest[4] = 0x00
		sslRequest[5] = 0x00
		sslRequest[6] = 0x00
		sslRequest[7] = 0x01

		// Charset: utf8 (33)
		sslRequest[8] = 33

		// Reserved: 23 zero bytes (already zero from make)

		// Build the full packet with header
		fullSSLPacket := make([]byte, 4+len(sslRequest))
		fullSSLPacket[0] = byte(len(sslRequest))
		fullSSLPacket[1] = byte(len(sslRequest) >> 8)
		fullSSLPacket[2] = byte(len(sslRequest) >> 16)
		fullSSLPacket[3] = seqNum
		copy(fullSSLPacket[4:], sslRequest)

		// Send SSL request
		if _, err := shadowConn.Write(fullSSLPacket); err != nil {
			return nil, fmt.Errorf("failed to send SSL request to shadow: %w", err)
		}
		debugf(p.config, "authenticateWithShadow: sent SSL request packet to shadow")

		// Upgrade to TLS (proxy is the client here)
		tlsConn := tls.Client(shadowConn, p.shadowTLSConfig)
		if err := tlsConn.Handshake(); err != nil {
			recordShadowTLSHandshakeError(err, p.shadowTLSConfig.ServerName)
			return nil, fmt.Errorf("TLS handshake with shadow failed: %w", err)
		}
		debugf(p.config, "authenticateWithShadow: TLS handshake with shadow successful")

		authConn = tlsConn
		seqNum = 2 // sequence number 2 (after SSL request which was 1)
	}

	// Step 3: Build auth packet with actual credentials
	username := p.config.ShadowUser
	password := p.config.ShadowPassword

	authPacket := make([]byte, 0, 128)

	// Capabilities: CLIENT_PROTOCOL_41 (0x200) | CLIENT_SECURE_CONNECTION (0x8000)
	// Add CLIENT_SSL if we upgraded
	caps := uint32(0x00008200)
	if p.shadowTLSConfig != nil {
		caps |= clientSSL
	}
	authPacket = append(authPacket, byte(caps), byte(caps>>8), byte(caps>>16), byte(caps>>24))

	// Max packet size
	authPacket = append(authPacket, 0x00, 0x00, 0x00, 0x01) // 16MB

	// Charset: utf8 (33)
	authPacket = append(authPacket, 33)

	// Reserved: 23 zero bytes
	authPacket = append(authPacket, make([]byte, 23)...)

	// Username + null terminator
	authPacket = append(authPacket, []byte(username)...)
	authPacket = append(authPacket, 0)

	// Auth response (password hash)
	if password == "" {
		// No password
		authPacket = append(authPacket, 0)
	} else {
		// MySQL native password: SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))
		authResponse := mysqlNativePassword(password, scramble)
		authPacket = append(authPacket, byte(len(authResponse)))
		authPacket = append(authPacket, authResponse...)
	}

	// Build the full packet with header
	packetLen := len(authPacket)
	fullPacket := make([]byte, 4+packetLen)
	fullPacket[0] = byte(packetLen)
	fullPacket[1] = byte(packetLen >> 8)
	fullPacket[2] = byte(packetLen >> 16)
	fullPacket[3] = seqNum
	copy(fullPacket[4:], authPacket)

	// Step 4: Send auth packet to shadow
	if _, err := authConn.Write(fullPacket); err != nil {
		return nil, fmt.Errorf("failed to send auth to shadow: %w", err)
	}
	debugf(p.config, "authenticateWithShadow: sent auth packet to shadow (user=%s, hasPassword=%v, tls=%v)", username, password != "", p.shadowTLSConfig != nil)

	// Step 5: Read auth response from shadow
	response, err := readMySQLPacket(authConn)
	if err != nil {
		return nil, fmt.Errorf("failed to read auth response from shadow: %w", err)
	}

	// Check response type (offset 4 is the packet type)
	if len(response) > 4 {
		respType := response[4]
		switch respType {
		case 0xFF:
			errMsg := "unknown error"
			if len(response) > 13 {
				errMsg = string(response[13:])
			}
			authFailures.WithLabelValues("shadow").Inc()
			return nil, fmt.Errorf("shadow auth failed: %s", errMsg)
		case 0x00:
			debugf(p.config, "authenticateWithShadow: shadow auth successful (OK packet, tls=%v)", p.shadowTLSConfig != nil)
		case 0xFE:
			authFailures.WithLabelValues("shadow").Inc()
			return nil, fmt.Errorf("shadow requested auth switch, not supported")
		}
	}

	return authConn, nil
}

// proxyWithMirrorWorker proxies to primary and mirrors to shadow using a ShadowWorker.
// Each client gets exactly one shadow connection with a bounded queue for backpressure.
// IMPORTANT: This function reads complete MySQL packets and uses protocol-aware response
// reading to measure accurate per-query timing for the primary cluster.
//
// Between commands the connection is marked idle on dc; once shutdown begins the
// loop returns there, after the previous response was fully relayed.
func (p *TCPProxy) proxyWithMirrorWorker(client, primary net.Conn, shadowWorker *ShadowWorker, logger *QueryLogger, dc *drainConn) {
	clientReader := NewMySQLPacketReader(client)
	primaryReader := NewMySQLPacketReader(primary)
	clientAddr := client.RemoteAddr().String()

	// Single goroutine handles the full request-response cycle for accurate timing.
	// MySQL is strictly request-response over a single connection, so this is safe.
	for {
		if !dc.idle() {
			return // shutting down: close between commands
		}
		// Wait for the first byte of the next command while idle, then mark the
		// connection busy, so a drain that begins while the rest of the command
		// is arriving lets it finish.
		err := clientReader.ensureBytes(1)
		dc.busy()
		var packet []byte
		if err == nil {
			// Read a complete MySQL packet from client (handles TCP fragmentation)
			packet, err = clientReader.ReadMultiPacket()
		}
		if err != nil {
			if err != io.EOF && !dc.draining() {
				log.Printf("Client read error: %v", err)
			}
			return
		}

		// Create QueryRequest with correlation metadata
		req := NewQueryRequest(packet, clientAddr)

		// Track packet count
		mysqlPackets.WithLabelValues("primary").Inc()

		// Extract command and track it
		var isQuery bool
		if cmd, ok := getMySQLCommand(packet); ok {
			cmdName := getMySQLCommandName(cmd)
			mysqlCommands.WithLabelValues("primary", cmdName).Inc()
			isQuery = isCountableCommand(cmd)
			if isQuery {
				queryTotal.WithLabelValues("primary").Inc()
			}
		}

		// Start timing before sending to primary
		primaryStart := time.Now()

		// Send complete packet to primary
		nWritten, err := primary.Write(packet)
		if err != nil {
			log.Printf("Primary write error: %v", err)
			queryErrors.WithLabelValues("primary").Inc()
			// Log the failure
			p.logPrimaryExecution(logger, req, int64(nWritten), 0, time.Since(primaryStart), err)
			return
		}
		bytesTotal.WithLabelValues("primary", "sent").Add(float64(nWritten))

		// Determine command type for dispatch decisions
		cmd, _ := getMySQLCommand(packet)

		// Send QueryRequest to shadow worker IMMEDIATELY after writing to primary.
		// This ensures shadow executes in parallel with primary (not sequentially
		// after primary completes). The shadow worker processes the queue
		// asynchronously on its own goroutine and connection.
		//
		// Skip only COM_QUIT: the shadow worker manages its own connection lifecycle
		// and sending COM_QUIT would kill the shadow connection prematurely while
		// other packets may still be queued.
		//
		// COM_STMT_CLOSE and COM_STMT_SEND_LONG_DATA MUST still be mirrored to keep
		// prepared statement lifecycle in sync. Without COM_STMT_SEND_LONG_DATA the
		// shadow lacks parameter data for the subsequent COM_STMT_EXECUTE; without
		// COM_STMT_CLOSE the shadow leaks open statements. The shadow worker already
		// handles these correctly (writes the packet, skips reading a response).
		if cmd != comQuit {
			// Check if the query filter allows this request to be shadowed.
			// The filter only applies to COM_QUERY; other commands (COM_INIT_DB,
			// COM_STMT_PREPARE, etc.) always pass through to keep shadow in sync.
			allowed, filterReason := true, ""
			if p.queryFilter != nil {
				allowed, filterReason = p.queryFilter.Allow(req)
			}
			switch {
			case !allowed:
				shadowFilteredTotal.WithLabelValues(filterReason).Inc()
				debugf(p.config, "Query filtered from shadow (%s): %s %s", filterReason, req.Command, extractQueryPreview(packet, 100))
				p.logFilteredShadow(logger, req, filterReason)
			case shadowWorker.dropIfUnavailable():
				debugf(p.config, "Shadow unavailable (setup failed or worker closed), dropping mirrored command: %s", getMySQLCommandName(cmd))
			default:
				shadowReq := QueryRequest{
					ID:         req.ID, // Same ID for correlation!
					Packet:     make([]byte, len(packet)),
					QueryText:  req.QueryText,
					QueryHash:  req.QueryHash,
					Command:    req.Command,
					ClientAddr: req.ClientAddr,
					ReceivedAt: req.ReceivedAt,
				}
				copy(shadowReq.Packet, packet)

				if !shadowWorker.Send(shadowReq) {
					debugf(p.config, "Shadow worker did not accept mirrored command (queue full, setup failed or closed): %s", getMySQLCommandName(cmd))
				}
			}
		}

		// No-response commands (COM_QUIT, COM_STMT_CLOSE, COM_STMT_SEND_LONG_DATA)
		// do not produce a server response. Skip the read and log immediately.
		if isNoResponseCommand(cmd) {
			primaryDuration := time.Since(primaryStart)
			p.logPrimaryExecution(logger, req, int64(nWritten), 0, primaryDuration, nil)
			// COM_QUIT means the client is disconnecting — exit the loop.
			if cmd == comQuit {
				return
			}
			continue
		}

		// Read response from primary and forward to client.
		// Use command-aware dispatch: simple commands (COM_INIT_DB, COM_PING) always
		// return a single OK/ERR packet, so we bypass the full result-set parser to
		// avoid hangs when the server sets unexpected status flags.
		var bytesRecv int64
		var readErr error
		if isSimpleResponseCommand(cmd) {
			bytesRecv, readErr = primaryReader.ReadAndForwardSimpleResponse(client)
		} else {
			bytesRecv, readErr = primaryReader.ReadAndForwardResponse(client)
		}
		primaryDuration := time.Since(primaryStart)

		if readErr != nil {
			log.Printf("Primary read/forward error: %v", readErr)
			queryErrors.WithLabelValues("primary").Inc()
			p.logPrimaryExecution(logger, req, int64(nWritten), bytesRecv, primaryDuration, readErr)
			return
		}

		bytesTotal.WithLabelValues("primary", "received").Add(float64(bytesRecv))
		queryDuration.WithLabelValues("primary").Observe(primaryDuration.Seconds())

		// Log successful primary execution
		p.logPrimaryExecution(logger, req, int64(nWritten), bytesRecv, primaryDuration, nil)
	}
}

// logPrimaryExecution logs a primary query execution to the QueryLogger if configured
func (p *TCPProxy) logPrimaryExecution(logger *QueryLogger, req QueryRequest, bytesSent, bytesRecv int64, duration time.Duration, err error) {
	if logger == nil {
		return
	}

	logger.Log(QueryLogEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		QueryID:    req.ID,
		Target:     "primary",
		Command:    req.Command,
		QueryText:  req.QueryText,
		QueryHash:  req.QueryHash,
		DurationMs: float64(duration.Nanoseconds()) / 1e6, // Convert to milliseconds with precision
		BytesSent:  bytesSent,
		BytesRecv:  bytesRecv,
		Success:    err == nil,
		Error:      errorString(err),
		ClientAddr: req.ClientAddr,
	})
}

// logFilteredShadow logs a shadow entry for a query that was filtered (not mirrored).
// Best effort: it lets most primary entries pair with a shadow entry in GCS
// (see README "GCS logging" for the unmatched cases).
func (p *TCPProxy) logFilteredShadow(logger *QueryLogger, req QueryRequest, filterReason string) {
	if logger == nil {
		return
	}

	logger.Log(QueryLogEntry{
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		QueryID:      req.ID,
		Target:       "shadow",
		Command:      req.Command,
		QueryText:    req.QueryText,
		QueryHash:    req.QueryHash,
		DurationMs:   0,
		BytesSent:    0,
		BytesRecv:    0,
		Success:      true,
		ClientAddr:   req.ClientAddr,
		Filtered:     true,
		FilterReason: filterReason,
	})
}

// Start starts the TCP proxy server. It returns once ctx is cancelled and the
// client connections are drained (see serveClients).
func (p *TCPProxy) Start(ctx context.Context, logger *QueryLogger) error {
	listener, err := net.Listen("tcp", p.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("failed to start listener: %w", err)
	}

	if p.tlsConfig != nil {
		log.Printf("Shadow proxy listening on %s (TLS termination enabled)", p.config.ListenAddr)
	} else {
		log.Printf("Shadow proxy listening on %s (plain TCP)", p.config.ListenAddr)
	}
	log.Printf("Primary: %s, Shadow: %s", p.primaryAddr, p.shadowAddr)
	if logger != nil {
		log.Printf("Query logging enabled (GCS bucket: %s)", logger.bucket)
	}

	return serveClients(ctx, listener, p.drainer, p.config.ShutdownDrainTimeout, func(conn net.Conn) {
		p.handleConnection(conn, logger)
	})
}
