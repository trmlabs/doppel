package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// buildPgBackendMessage frames a backend message as [type][length][body].
func buildPgBackendMessage(msgType byte, body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = msgType
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(body)))
	copy(out[5:], body)
	return out
}

func buildPgErrorResponse(severity, code, msg string) []byte {
	var body []byte
	for _, f := range []struct {
		t byte
		v string
	}{{'S', severity}, {'C', code}, {'M', msg}} {
		body = append(body, f.t)
		body = append(body, f.v...)
		body = append(body, 0)
	}
	body = append(body, 0)
	return buildPgBackendMessage(pgBackendErrorResponse, body)
}

func newTestQueryLogger() *QueryLogger {
	return &QueryLogger{entries: make(chan QueryLogEntry, 16)}
}

func nextLogEntry(t *testing.T, l *QueryLogger) QueryLogEntry {
	t.Helper()
	select {
	case e := <-l.entries:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no query log entry")
		return QueryLogEntry{}
	}
}

// =============================================================================
// MySQL
// =============================================================================

func TestParseMySQLErrPacket(t *testing.T) {
	tests := []struct {
		name   string
		packet []byte
		want   MySQLServerError
		text   string
	}{
		{
			name:   "with_sql_state",
			packet: buildMySQLErrPacket(1, 1064, "42000", "You have an error in your SQL syntax"),
			want:   MySQLServerError{Code: 1064, SQLState: "42000", Message: "You have an error in your SQL syntax"},
			text:   "server error 1064 (42000): You have an error in your SQL syntax",
		},
		{
			name:   "without_sql_state",
			packet: buildMySQLPacket(append([]byte{0xFF, 0x15, 0x04}, "Access denied"...), 1),
			want:   MySQLServerError{Code: 1045, Message: "Access denied"},
			text:   "server error 1045: Access denied",
		},
		{
			name:   "truncated",
			packet: buildMySQLPacket([]byte{0xFF}, 1),
			want:   MySQLServerError{},
			text:   "server error 0: ",
		},
		{
			name:   "header_only",
			packet: []byte{0, 0, 0, 1},
			want:   MySQLServerError{},
			text:   "server error 0: ",
		},
		{
			name:   "half_code",
			packet: buildMySQLPacket([]byte{0xFF, 0x15}, 1),
			want:   MySQLServerError{},
			text:   "server error 0: ",
		},
		{
			name:   "code_only",
			packet: buildMySQLPacket([]byte{0xFF, 0x15, 0x04}, 1),
			want:   MySQLServerError{Code: 1045},
			text:   "server error 1045: ",
		},
		{
			// Too short for '#' + 5-byte SQL state: kept as message text.
			name:   "short_sql_state",
			packet: buildMySQLPacket([]byte{0xFF, 0x15, 0x04, '#', '4', '2'}, 1),
			want:   MySQLServerError{Code: 1045, Message: "#42"},
			text:   "server error 1045: #42",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseMySQLErrPacket(tt.packet)
			if *got != tt.want {
				t.Errorf("parseMySQLErrPacket = %+v, want %+v", *got, tt.want)
			}
			if got.Error() != tt.text {
				t.Errorf("Error() = %q, want %q", got.Error(), tt.text)
			}
		})
	}
}

// readResponseFrom writes data to one end of a pipe and runs read on the other.
func readResponseFrom(t *testing.T, data []byte, read func(*MySQLPacketReader) (int64, error)) (int64, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _, _ = server.Write(data) }()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	return read(NewMySQLPacketReader(client))
}

func TestReadFullResponse_ErrPacket(t *testing.T) {
	errPkt := buildMySQLErrPacket(1, 1146, "42S02", "Table 'db.t' doesn't exist")
	tests := []struct {
		name string
		data []byte
	}{
		{"single_err", errPkt},
		// Multi-statement: first statement OK with SERVER_MORE_RESULTS_EXISTS, second fails.
		{"err_after_ok_more_results", append(buildMySQLOKPacketWithFlags(1, serverMoreResultsExist), buildMySQLErrPacket(2, 1146, "42S02", "Table 'db.t' doesn't exist")...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := readResponseFrom(t, tt.data, (*MySQLPacketReader).ReadFullResponse)
			var serverErr *MySQLServerError
			if !errors.As(err, &serverErr) {
				t.Fatalf("ReadFullResponse err = %v, want *MySQLServerError", err)
			}
			if serverErr.Code != 1146 || serverErr.SQLState != "42S02" {
				t.Errorf("server error = %+v", serverErr)
			}
			if n != int64(len(tt.data)) {
				t.Errorf("bytes read = %d, want %d (whole response consumed)", n, len(tt.data))
			}
		})
	}
}

func TestReadFullResponse_OKIsNotError(t *testing.T) {
	ok := buildMySQLOKPacket(1)
	if _, err := readResponseFrom(t, ok, (*MySQLPacketReader).ReadFullResponse); err != nil {
		t.Errorf("ReadFullResponse on OK: %v", err)
	}
}

func TestServerErrorMessageTruncated(t *testing.T) {
	// The two-byte "é" straddles the cut, which falls 3 bytes before the cap.
	long := strings.Repeat("x", maxServerErrorMessage-len("...")-1) + "é" + strings.Repeat("y", 100)

	my := parseMySQLErrPacket(buildMySQLErrPacket(1, 1064, "42000", long))
	if len(my.Message) > maxServerErrorMessage || !strings.HasSuffix(my.Message, "...") {
		t.Errorf("MySQL message len %d (suffix %q), want at most %d bytes including ...", len(my.Message), my.Message[len(my.Message)-5:], maxServerErrorMessage)
	}
	if !utf8.ValidString(my.Message) {
		t.Errorf("MySQL message is not valid UTF-8 after the cut")
	}

	msg, err := ReadMessage(bytes.NewReader(buildPgErrorResponse("ERROR", "XX000", long)))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	pg := parsePgErrorResponse(msg)
	if len(pg.Message) > maxServerErrorMessage || !strings.HasSuffix(pg.Message, "...") || !utf8.ValidString(pg.Message) {
		t.Errorf("pgwire message len %d, want at most %d bytes including ..., valid UTF-8", len(pg.Message), maxServerErrorMessage)
	}

	if got := truncateServerMessage([]byte("short")); got != "short" {
		t.Errorf("truncateServerMessage(short) = %q", got)
	}
}

func TestReadSimpleResponse_ErrPacket(t *testing.T) {
	errPkt := buildMySQLErrPacket(1, 1049, "42000", "Unknown database 'nope'")
	n, err := readResponseFrom(t, errPkt, (*MySQLPacketReader).ReadSimpleResponse)
	var serverErr *MySQLServerError
	if !errors.As(err, &serverErr) || serverErr.Code != 1049 {
		t.Fatalf("ReadSimpleResponse err = %v, want server error 1049", err)
	}
	if n != int64(len(errPkt)) {
		t.Errorf("bytes read = %d, want %d", n, len(errPkt))
	}

	if _, err := readResponseFrom(t, buildMySQLOKPacket(1), (*MySQLPacketReader).ReadSimpleResponse); err != nil {
		t.Errorf("ReadSimpleResponse on OK: %v", err)
	}

	// A one-byte ERR is still a server error and does not panic.
	if _, err := readResponseFrom(t, buildMySQLPacket([]byte{0xFF}, 1), (*MySQLPacketReader).ReadSimpleResponse); !errors.As(err, &serverErr) || serverErr.Code != 0 {
		t.Errorf("ReadSimpleResponse on 1-byte ERR: %v, want server error 0", err)
	}
	// An empty packet is not an ERR.
	if _, err := readResponseFrom(t, []byte{0, 0, 0, 1}, (*MySQLPacketReader).ReadSimpleResponse); err != nil {
		t.Errorf("ReadSimpleResponse on empty packet: %v", err)
	}
}

// TestShadowWorker_ServerErrorCountedAndLogged checks that an ERR packet from
// the shadow is counted in shadow_proxy_query_errors_total{target="shadow"}
// and logged as a failure, and that the next request on the same connection
// still succeeds (the ERR packet doesn't desync it).
func TestShadowWorker_ServerErrorCountedAndLogged(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	logger := newTestQueryLogger()
	w := NewShadowWorker(&Config{ShadowQueueSize: 4, ShadowReadTimeout: 2 * time.Second}, "", nil, nil, logger)
	w.conn = client
	reader := NewMySQLPacketReader(client)

	join := func(pkts [][]byte) []byte { return bytes.Join(pkts, nil) }
	responses := [][]byte{
		buildMySQLErrPacket(1, 1146, "42S02", "Table 'db.missing' doesn't exist"),
		buildMySQLErrPacket(1, 1049, "42000", "Unknown database 'nope'"),
		buildMySQLOKPacket(1),
		join(rowErrResponses()["SELECT row_err"]),
		join(rowErrResponses()["SELECT 1; SELECT row_err"]),
		buildMySQLErrPacket(1, 1146, "42S02", "Table 'db.prep' doesn't exist"),
		buildMySQLErrPacket(1, 1243, "HY000", "Unknown prepared statement handler"),
		buildMySQLOKPacket(1),
	}
	go func() {
		r := NewMySQLPacketReader(server)
		for _, resp := range responses {
			if _, err := r.ReadMultiPacket(); err != nil {
				return
			}
			if _, err := server.Write(resp); err != nil {
				return
			}
		}
	}()

	errCounter := queryErrors.WithLabelValues("shadow")
	before := counterValue(t, errCounter)

	// 1. COM_QUERY that fails on the shadow: counted and logged as an error.
	w.processRequest(NewQueryRequest(buildMySQLQueryPacket("SELECT * FROM missing", 0), "test"), reader)
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after ERR = %v, want 1", got)
	}
	e := nextLogEntry(t, logger)
	if e.Success || !strings.Contains(e.Error, "1146") || !strings.Contains(e.Error, "42S02") {
		t.Errorf("log entry for ERR: success=%v error=%q, want failure with code and SQL state", e.Success, e.Error)
	}
	if e.Target != "shadow" || e.Command != "COM_QUERY" {
		t.Errorf("log entry target=%q command=%q", e.Target, e.Command)
	}

	// 2. COM_INIT_DB ERR: logged as an error but not counted, matching
	// queries_total, which counts only COM_QUERY / COM_STMT_PREPARE / COM_STMT_EXECUTE.
	w.processRequest(NewQueryRequest(buildMySQLInitDBPacket("nope", 0), "test"), reader)
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after COM_INIT_DB ERR = %v, want 1", got)
	}
	if e := nextLogEntry(t, logger); e.Success || !strings.Contains(e.Error, "1049") {
		t.Errorf("log entry for COM_INIT_DB ERR: success=%v error=%q", e.Success, e.Error)
	}

	// 3. The same connection still works.
	w.processRequest(NewQueryRequest(buildMySQLQueryPacket("SELECT 1", 0), "test"), reader)
	if e := nextLogEntry(t, logger); !e.Success || e.Error != "" {
		t.Errorf("log entry after ERR: success=%v error=%q, want success", e.Success, e.Error)
	}
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after OK = %v, want 1", got)
	}

	// 4. ERR after rows, and ERR in the second result set of a multi-statement:
	// each command is counted once and logged with the server's code.
	for i, sql := range []string{"SELECT row_err", "SELECT 1; SELECT row_err"} {
		w.processRequest(NewQueryRequest(buildMySQLQueryPacket(sql, 0), "test"), reader)
		if got := counterValue(t, errCounter) - before; got != float64(2+i) {
			t.Errorf("query_errors_total{shadow} delta after %q = %v, want %d", sql, got, 2+i)
		}
		if e := nextLogEntry(t, logger); e.Success || !strings.Contains(e.Error, "1300") {
			t.Errorf("log entry for %q: success=%v error=%q, want failure with code 1300", sql, e.Success, e.Error)
		}
	}

	// 5. COM_STMT_PREPARE and COM_STMT_EXECUTE ERRs: both are counted
	// commands, so each is counted once and logged with the server's code.
	stmtCmds := []struct {
		packet  []byte
		command string
		code    string
	}{
		{buildMySQLPacket(append([]byte{comStmtPrepare}, "SELECT * FROM prep WHERE id = ?"...), 0), "COM_STMT_PREPARE", "1146"},
		{buildMySQLPacket([]byte{comStmtExecute, 1, 0, 0, 0, 0, 1, 0, 0, 0}, 0), "COM_STMT_EXECUTE", "1243"},
	}
	for i, sc := range stmtCmds {
		w.processRequest(NewQueryRequest(sc.packet, "test"), reader)
		if got := counterValue(t, errCounter) - before; got != float64(4+i) {
			t.Errorf("query_errors_total{shadow} delta after %s ERR = %v, want %d", sc.command, got, 4+i)
		}
		e := nextLogEntry(t, logger)
		if e.Success || !strings.Contains(e.Error, sc.code) || e.Command != sc.command {
			t.Errorf("log entry for %s ERR: success=%v command=%q error=%q, want failure with code %s", sc.command, e.Success, e.Command, e.Error, sc.code)
		}
	}

	// 6. The connection is still in sync after the multi-packet and
	// prepared-statement errors.
	w.processRequest(NewQueryRequest(buildMySQLQueryPacket("SELECT 1", 0), "test"), reader)
	if e := nextLogEntry(t, logger); !e.Success {
		t.Errorf("log entry after ERRs: success=%v error=%q, want success", e.Success, e.Error)
	}
	if got := counterValue(t, errCounter) - before; got != 5 {
		t.Errorf("query_errors_total{shadow} delta at end = %v, want 5", got)
	}
}

// readCountingConn fails every Write and counts read attempts, to prove the
// worker does not read after a failed write.
type readCountingConn struct {
	failOnWriteConn
	reads atomic.Int32
}

func (c *readCountingConn) Read(b []byte) (int, error) {
	c.reads.Add(1)
	return 0, errors.New("read after failed write")
}

func (c *readCountingConn) SetReadDeadline(time.Time) error {
	c.reads.Add(1)
	return nil
}

// TestShadowWorker_WriteErrorCountedOnce checks that a failed write to the
// shadow is counted once for a counted command, not counted for any other
// command, logged as a failure, and never followed by a read.
func TestShadowWorker_WriteErrorCountedOnce(t *testing.T) {
	errCounter := queryErrors.WithLabelValues("shadow")
	for _, tc := range []struct {
		name   string
		packet []byte
		delta  float64
	}{
		{"counted COM_QUERY", buildMySQLQueryPacket("SELECT 1", 0), 1},
		{"not counted COM_INIT_DB", buildMySQLInitDBPacket("db", 0), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &readCountingConn{}
			logger := newTestQueryLogger()
			w := NewShadowWorker(&Config{ShadowQueueSize: 4, ShadowReadTimeout: 2 * time.Second}, "", nil, nil, logger)
			w.conn = conn

			before := counterValue(t, errCounter)
			w.processRequest(NewQueryRequest(tc.packet, "test"), NewMySQLPacketReader(conn))
			if got := counterValue(t, errCounter) - before; got != tc.delta {
				t.Errorf("query_errors_total{shadow} delta = %v, want %v", got, tc.delta)
			}
			if e := nextLogEntry(t, logger); e.Success || !strings.Contains(e.Error, "write boom") {
				t.Errorf("log entry: success=%v error=%q, want failure with the write error", e.Success, e.Error)
			}
			if n := conn.reads.Load(); n != 0 {
				t.Errorf("read attempted %d times after a failed write, want 0", n)
			}
		})
	}
}

// TestShadowServerErrorDoesNotAffectPrimary runs a full proxy where the shadow
// answers every query with an ERR packet. The client must get the primary's OK
// packets unchanged, and the shadow errors must be counted.
func TestShadowServerErrorDoesNotAffectPrimary(t *testing.T) {
	primaryOK := buildMySQLOKPacket(1)
	primaryServer, err := NewMockMySQLServer("root", "", primaryOK)
	if err != nil {
		t.Fatalf("primary mock: %v", err)
	}
	defer primaryServer.Close()
	shadowServer, err := NewMockMySQLServer("root", "", buildMySQLErrPacket(1, 1146, "42S02", "Table 'db.t' doesn't exist"))
	if err != nil {
		t.Fatalf("shadow mock: %v", err)
	}
	defer shadowServer.Close()

	primaryParts := strings.Split(primaryServer.Addr(), ":")
	shadowParts := strings.Split(shadowServer.Addr(), ":")
	proxy, err := NewTCPProxy(&Config{
		ListenAddr:         "127.0.0.1:0",
		PrimaryHost:        primaryParts[0],
		PrimaryPort:        primaryParts[1],
		PrimaryUser:        "root",
		ShadowHost:         shadowParts[0],
		ShadowPort:         shadowParts[1],
		ShadowUser:         "root",
		ShadowQueueSize:    100,
		ShadowReadTimeout:  2 * time.Second,
		ShadowDrainTimeout: 500 * time.Millisecond,
		ShadowSampleRate:   1.0,
	})
	if err != nil {
		t.Fatalf("NewTCPProxy: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		proxy.handleConnection(conn, nil)
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	handshake, err := readMySQLPacket(conn)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if _, err := conn.Write(buildTestAuthPacket("root", "", handshake)); err != nil {
		t.Fatalf("auth write: %v", err)
	}
	if resp, err := readMySQLPacket(conn); err != nil || (len(resp) > 4 && resp[4] == 0xFF) {
		t.Fatalf("auth failed: %v", err)
	}

	errCounter := queryErrors.WithLabelValues("shadow")
	before := counterValue(t, errCounter)

	queries := []string{"SELECT shadow_err_1", "SELECT shadow_err_2"}
	for _, q := range queries {
		if _, err := conn.Write(buildMySQLQueryPacket(q, 0)); err != nil {
			t.Fatalf("write %q: %v", q, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := readMySQLPacket(conn)
		if err != nil {
			t.Fatalf("read response to %q: %v", q, err)
		}
		if !bytes.Equal(resp, primaryOK) {
			t.Errorf("client got %x for %q, want the primary's OK %x", resp, q, primaryOK)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for counterValue(t, errCounter)-before < float64(len(queries)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := counterValue(t, errCounter) - before; got != float64(len(queries)) {
		t.Errorf("query_errors_total{shadow} delta = %v, want %d", got, len(queries))
	}
	for _, q := range queries {
		if countReceivedWithSubstring(primaryServer, q) == 0 {
			t.Errorf("primary did not receive %q", q)
		}
		// The second query reaching the shadow shows the ERR packet didn't break its connection.
		if countReceivedWithSubstring(shadowServer, q) == 0 {
			t.Errorf("shadow did not receive %q", q)
		}
	}
}

// =============================================================================
// Postgres
// =============================================================================

func TestParsePgErrorResponse(t *testing.T) {
	raw := buildPgErrorResponse("ERROR", "42P01", `relation "missing" does not exist`)
	msg, err := ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	got := parsePgErrorResponse(msg)
	want := PgServerError{Severity: "ERROR", Code: "42P01", Message: `relation "missing" does not exist`}
	if *got != want {
		t.Errorf("parsePgErrorResponse = %+v, want %+v", *got, want)
	}
	if got.Error() != `server ERROR 42P01: relation "missing" does not exist` {
		t.Errorf("Error() = %q", got.Error())
	}
	if got := (&PgServerError{Code: "XX000", Message: "no severity"}).Error(); got != "server XX000: no severity" {
		t.Errorf("Error() without severity = %q, want no double space", got)
	}

	// Malformed bodies don't panic; complete fields before the damage are kept.
	malformed := []struct {
		name string
		body []byte
		want PgServerError
	}{
		{"empty", nil, PgServerError{}},
		{"type_only", []byte{'S'}, PgServerError{}},
		{"unterminated_value", []byte("SERR"), PgServerError{}},
		{"terminator_only", []byte{0}, PgServerError{}},
		{"no_final_terminator", []byte("SERROR\x00C42P01\x00"), PgServerError{Severity: "ERROR", Code: "42P01"}},
		{"unterminated_after_field", []byte("SERROR\x00Mbroken"), PgServerError{Severity: "ERROR"}},
		{"unknown_fields_only", []byte("Dx\x00Hy\x00\x00"), PgServerError{}},
	}
	for _, tc := range malformed {
		payload := binary.BigEndian.AppendUint32(nil, uint32(4+len(tc.body)))
		got := parsePgErrorResponse(&PgPacket{Type: pgBackendErrorResponse, Payload: append(payload, tc.body...)})
		if *got != tc.want {
			t.Errorf("%s: parsePgErrorResponse = %+v, want %+v", tc.name, *got, tc.want)
		}
	}
	if got := parsePgErrorResponse(nil); *got != (PgServerError{}) {
		t.Errorf("parsePgErrorResponse(nil) = %+v", *got)
	}
	if got := parsePgErrorResponse(&PgPacket{Type: pgBackendErrorResponse, Payload: []byte{0, 0}}); *got != (PgServerError{}) {
		t.Errorf("parsePgErrorResponse(short payload) = %+v", *got)
	}

	// The non-localized V field wins over the localized S field in either
	// order; S is used when V is absent (servers before 9.6).
	severities := []struct {
		name string
		body string
		want string
	}{
		{"V_after_S", "SERREUR\x00VERROR\x00C42P01\x00\x00", "ERROR"},
		{"V_before_S", "VERROR\x00SERREUR\x00C42P01\x00\x00", "ERROR"},
		{"S_only", "SERREUR\x00C42P01\x00\x00", "ERREUR"},
	}
	for _, tc := range severities {
		payload := binary.BigEndian.AppendUint32(nil, uint32(4+len(tc.body)))
		got := parsePgErrorResponse(&PgPacket{Type: pgBackendErrorResponse, Payload: append(payload, tc.body...)})
		if got.Severity != tc.want || got.Code != "42P01" {
			t.Errorf("%s: severity=%q code=%q, want %q 42P01", tc.name, got.Severity, got.Code, tc.want)
		}
	}
}

// TestPgShadowWorker_ErrorResponseCountedAndLogged checks that an
// ErrorResponse before ReadyForQuery is counted and logged as an error, that
// the worker is not marked dead, and that the next cycle succeeds.
func TestPgShadowWorker_ErrorResponseCountedAndLogged(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	logger := newTestQueryLogger()
	w := NewPgShadowWorker(&Config{ShadowQueueSize: 4, ShadowReadTimeout: 2 * time.Second}, logger)
	w.conn = client

	readyForQuery := buildPgBackendMessage(pgBackendReadyForQuery, []byte{'I'})
	commandComplete := buildPgBackendMessage('C', append([]byte("SELECT 1"), 0))
	join := func(msgs ...[]byte) []byte { return bytes.Join(msgs, nil) }
	responses := [][]byte{
		join(buildPgErrorResponse("ERROR", "42P01", `relation "missing" does not exist`), readyForQuery),
		join(commandComplete, readyForQuery),
		// Two ErrorResponses before one ReadyForQuery: one error, the first kept.
		join(buildPgErrorResponse("ERROR", "22012", "division by zero"), buildPgErrorResponse("ERROR", "25P02", "current transaction is aborted"), readyForQuery),
		// A malformed ErrorResponse is still an error.
		join(buildPgBackendMessage(pgBackendErrorResponse, []byte("Sbroken")), readyForQuery),
		join(commandComplete, readyForQuery),
	}
	go func() {
		for _, resp := range responses {
			if _, err := ReadMessage(server); err != nil {
				return
			}
			if _, err := server.Write(resp); err != nil {
				return
			}
		}
	}()

	queryFrame := func(sql string) pgShadowFrame {
		body := append([]byte(sql), 0)
		payload := make([]byte, 5+len(body))
		payload[0] = pgMsgQuery
		binary.BigEndian.PutUint32(payload[1:5], uint32(4+len(body)))
		copy(payload[5:], body)
		return pgShadowFrame{
			req:             QueryRequest{Command: "Query", QueryText: sql},
			payload:         payload,
			expectsResponse: true,
		}
	}

	errCounter := queryErrors.WithLabelValues("shadow")
	before := counterValue(t, errCounter)

	w.processFrame(queryFrame("SELECT * FROM missing"))
	if w.dead.Load() {
		t.Fatal("worker marked dead after an ErrorResponse; the connection is still in sync")
	}
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after ErrorResponse = %v, want 1", got)
	}
	e := nextLogEntry(t, logger)
	if e.Success || !strings.Contains(e.Error, "42P01") {
		t.Errorf("log entry for ErrorResponse: success=%v error=%q, want failure with SQLSTATE", e.Success, e.Error)
	}

	w.processFrame(queryFrame("SELECT 1"))
	if e := nextLogEntry(t, logger); !e.Success || e.Error != "" {
		t.Errorf("log entry after ErrorResponse: success=%v error=%q, want success", e.Success, e.Error)
	}
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after success = %v, want 1", got)
	}

	w.processFrame(queryFrame("SELECT 1/0"))
	if got := counterValue(t, errCounter) - before; got != 2 {
		t.Errorf("query_errors_total{shadow} delta after two ErrorResponses in one cycle = %v, want 2", got)
	}
	if e := nextLogEntry(t, logger); e.Success || !strings.Contains(e.Error, "22012") || strings.Contains(e.Error, "25P02") {
		t.Errorf("log entry for two ErrorResponses: success=%v error=%q, want the first only", e.Success, e.Error)
	}

	w.processFrame(queryFrame("SELECT broken"))
	if got := counterValue(t, errCounter) - before; got != 3 {
		t.Errorf("query_errors_total{shadow} delta after malformed ErrorResponse = %v, want 3", got)
	}
	if e := nextLogEntry(t, logger); e.Success {
		t.Errorf("log entry for malformed ErrorResponse: success=%v, want failure", e.Success)
	}

	w.processFrame(queryFrame("SELECT 1"))
	if w.dead.Load() {
		t.Fatal("worker marked dead after ErrorResponses")
	}
	if e := nextLogEntry(t, logger); !e.Success {
		t.Errorf("log entry at end: success=%v error=%q, want success", e.Success, e.Error)
	}
}

// TestPgShadowWorker_FatalThenCloseLogsServerError checks that a FATAL
// ErrorResponse followed by the server closing the connection is counted
// once and logged with the server's SQLSTATE and message, not the EOF.
func TestPgShadowWorker_FatalThenCloseLogsServerError(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	logger := newTestQueryLogger()
	w := NewPgShadowWorker(&Config{ShadowQueueSize: 4, ShadowReadTimeout: 2 * time.Second}, logger)
	w.conn = client

	go func() {
		defer server.Close()
		if _, err := ReadMessage(server); err != nil {
			return
		}
		_, _ = server.Write(buildPgErrorResponse("FATAL", "57P01", "terminating connection due to administrator command"))
	}()

	body := append([]byte("SELECT 1"), 0)
	payload := make([]byte, 5+len(body))
	payload[0] = pgMsgQuery
	binary.BigEndian.PutUint32(payload[1:5], uint32(4+len(body)))
	copy(payload[5:], body)

	errCounter := queryErrors.WithLabelValues("shadow")
	before := counterValue(t, errCounter)

	w.processFrame(pgShadowFrame{req: QueryRequest{Command: "Query", QueryText: "SELECT 1"}, payload: payload, expectsResponse: true})
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after FATAL then close = %v, want 1", got)
	}
	e := nextLogEntry(t, logger)
	if e.Success || !strings.Contains(e.Error, "FATAL") || !strings.Contains(e.Error, "57P01") || !strings.Contains(e.Error, "administrator command") || strings.Contains(e.Error, "EOF") {
		t.Errorf("log entry: success=%v error=%q, want the FATAL SQLSTATE and message, not EOF", e.Success, e.Error)
	}
	if !w.dead.Load() {
		t.Error("worker not marked dead after the server closed the connection")
	}
}

// TestPgShadowWorker_ErrorThenTimeoutCountedOnce checks that an ErrorResponse
// followed by a read timeout (no ReadyForQuery) is counted once, logged with
// the server's error, counted as a read timeout, and marks the worker dead.
func TestPgShadowWorker_ErrorThenTimeoutCountedOnce(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	logger := newTestQueryLogger()
	w := NewPgShadowWorker(&Config{ShadowQueueSize: 4, ShadowReadTimeout: 100 * time.Millisecond}, logger)
	w.conn = client

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		if _, err := ReadMessage(server); err != nil {
			return
		}
		// Send the error, then stall without ReadyForQuery.
		_, _ = server.Write(buildPgErrorResponse("ERROR", "42P01", `relation "missing" does not exist`))
	}()

	body := append([]byte("SELECT * FROM missing"), 0)
	payload := make([]byte, 5+len(body))
	payload[0] = pgMsgQuery
	binary.BigEndian.PutUint32(payload[1:5], uint32(4+len(body)))
	copy(payload[5:], body)

	errCounter := queryErrors.WithLabelValues("shadow")
	before := counterValue(t, errCounter)
	timeoutsBefore := counterValue(t, shadowReadTimeouts)

	w.processFrame(pgShadowFrame{req: QueryRequest{Command: "Query", QueryText: "SELECT * FROM missing"}, payload: payload, expectsResponse: true})
	<-sent
	if got := counterValue(t, errCounter) - before; got != 1 {
		t.Errorf("query_errors_total{shadow} delta after ErrorResponse then timeout = %v, want 1", got)
	}
	if got := counterValue(t, shadowReadTimeouts) - timeoutsBefore; got != 1 {
		t.Errorf("shadow_proxy_read_timeouts_total delta = %v, want 1", got)
	}
	e := nextLogEntry(t, logger)
	if e.Success || !strings.Contains(e.Error, "ERROR") || !strings.Contains(e.Error, "42P01") || !strings.Contains(e.Error, "missing") {
		t.Errorf("log entry: success=%v error=%q, want the server's severity, SQLSTATE and message", e.Success, e.Error)
	}
	if !w.dead.Load() {
		t.Error("worker not marked dead after a read timeout")
	}
}
