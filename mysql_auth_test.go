package main

import (
	"encoding/binary"
	"testing"
)

// TestIsSSLRequest tests the SSL request packet detection
func TestIsSSLRequest(t *testing.T) {
	tests := []struct {
		name     string
		packet   []byte
		expected bool
	}{
		{
			name:     "empty packet",
			packet:   []byte{},
			expected: false,
		},
		{
			name:     "too small packet",
			packet:   []byte{0x01, 0x02, 0x03, 0x04},
			expected: false,
		},
		{
			name: "SSL request packet (32 bytes payload + 4 header = 36 total)",
			// 4-byte header (length=32, seq=1) + capabilities with CLIENT_SSL flag
			packet: func() []byte {
				p := make([]byte, 36)
				// Header: length=32 (little endian), seq=1
				p[0] = 32
				p[1] = 0
				p[2] = 0
				p[3] = 1
				// Capabilities with CLIENT_SSL (0x0800) set
				p[4] = 0x00
				p[5] = 0x08 // CLIENT_SSL in low word
				p[6] = 0x00
				p[7] = 0x00
				return p
			}(),
			expected: true,
		},
		{
			name: "non-SSL auth packet (longer than 36 bytes)",
			packet: func() []byte {
				p := make([]byte, 100)
				p[0] = 96
				p[1] = 0
				p[2] = 0
				p[3] = 1
				// Has CLIENT_SSL flag but packet is too long
				p[4] = 0x00
				p[5] = 0x08
				p[6] = 0x00
				p[7] = 0x00
				return p
			}(),
			expected: false,
		},
		{
			name: "40 byte packet with CLIENT_SSL flag (not the SSLRequest length)",
			packet: func() []byte {
				p := make([]byte, 40)
				p[0] = 36
				p[3] = 1
				p[5] = 0x08
				return p
			}(),
			expected: false,
		},
		{
			name: "35 byte packet with CLIENT_SSL flag",
			packet: func() []byte {
				p := make([]byte, 35)
				p[0] = 31
				p[3] = 1
				p[5] = 0x08
				return p
			}(),
			expected: false,
		},
		{
			name: "36 byte packet without CLIENT_SSL flag",
			packet: func() []byte {
				p := make([]byte, 36)
				p[0] = 32
				p[1] = 0
				p[2] = 0
				p[3] = 1
				// No CLIENT_SSL flag
				p[4] = 0x00
				p[5] = 0x00
				p[6] = 0x00
				p[7] = 0x00
				return p
			}(),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isSSLRequest(tt.packet)
			if result != tt.expected {
				t.Errorf("isSSLRequest() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

// TestModifyHandshakeForSSL tests that SSL capability is added to handshake
func TestModifyHandshakeForSSL(t *testing.T) {
	// Create a minimal MySQL handshake packet
	// Format: header(4) + protocol(1) + version(null-term) + conn_id(4) + auth(8) + filler(1) + caps(2)
	packet := []byte{
		// Header: length=30, seq=0
		30, 0, 0, 0,
		// Protocol version
		10,
		// Server version "8.0" + null
		'8', '.', '0', 0,
		// Connection ID (4 bytes)
		1, 0, 0, 0,
		// Auth plugin data part 1 (8 bytes)
		1, 2, 3, 4, 5, 6, 7, 8,
		// Filler
		0,
		// Capability flags (lower 2 bytes) - no SSL initially
		0x00, 0x00,
		// More data...
		0, 0, 0, 0, 0, 0,
	}

	modified := modifyHandshakeForSSL(packet)

	// Check that CLIENT_SSL flag is now set in capability flags
	// Position: 4 (header) + 1 (protocol) + 4 (version+null) + 4 (conn_id) + 8 (auth) + 1 (filler) = 22
	capPos := 22
	capLow := uint16(modified[capPos]) | uint16(modified[capPos+1])<<8

	if capLow&uint16(clientSSL) == 0 {
		t.Error("CLIENT_SSL flag was not set in modified handshake")
	}
}

func TestHandshakeSSLHelpers(t *testing.T) {
	withSSL := (&fakeMySQLBackend{advertiseSSL: true}).greeting()
	withoutSSL := (&fakeMySQLBackend{}).greeting()

	if !handshakeAdvertisesSSL(withSSL) || handshakeAdvertisesSSL(withoutSSL) {
		t.Fatal("handshakeAdvertisesSSL misreads the greeting")
	}
	cleared := clearHandshakeSSL(append([]byte(nil), withSSL...))
	if handshakeAdvertisesSSL(cleared) {
		t.Error("clearHandshakeSSL left CLIENT_SSL set")
	}
	if !handshakeAdvertisesSSL(modifyHandshakeForSSL(cleared)) {
		t.Error("modifyHandshakeForSSL did not set CLIENT_SSL")
	}
	short := []byte{1, 0, 0, 0, 10}
	if handshakeAdvertisesSSL(short) || len(clearHandshakeSSL(short)) != len(short) {
		t.Error("short packets must be left alone")
	}
}

func TestSetClientSSLAndBuildSSLRequest(t *testing.T) {
	greeting := (&fakeMySQLBackend{}).greeting()
	auth := buildTestAuthPacket("root", "pw", greeting)

	withSSL := setClientSSL(auth)
	if authCaps(withSSL)&clientSSL == 0 {
		t.Error("setClientSSL did not set CLIENT_SSL")
	}
	if authCaps(auth)&clientSSL != 0 {
		t.Error("setClientSSL must not modify its input")
	}

	req, err := buildSSLRequestFromAuth(auth, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(req) != 36 || req[0] != 32 || req[3] != 1 {
		t.Fatalf("SSLRequest header = %v, want length 32 seq 1", req[:4])
	}
	if !isSSLRequest(req) {
		t.Error("built SSLRequest is not recognized by isSSLRequest")
	}
	if authCaps(req) != authCaps(withSSL) {
		t.Errorf("SSLRequest caps 0x%08x != auth caps 0x%08x", authCaps(req), authCaps(withSSL))
	}
	if _, err := buildSSLRequestFromAuth(auth[:20], 1); err == nil {
		t.Error("expected an error for a pre-4.1 (short) auth packet")
	}
}

func TestHandshakeDeprecateEOFHelpers(t *testing.T) {
	g := (&fakeMySQLBackend{deprecateEOF: true, advertiseSSL: true}).greeting()
	if !handshakeAdvertisesDeprecateEOF(g) {
		t.Fatal("handshakeAdvertisesDeprecateEOF misreads the greeting")
	}
	cleared := clearHandshakeDeprecateEOF(append([]byte(nil), g...))
	if handshakeAdvertisesDeprecateEOF(cleared) {
		t.Error("clearHandshakeDeprecateEOF left CLIENT_DEPRECATE_EOF set")
	}
	if !handshakeAdvertisesSSL(cleared) {
		t.Error("clearHandshakeDeprecateEOF must not touch the lower capability bytes")
	}
	short := []byte{1, 0, 0, 0, 10}
	if handshakeAdvertisesDeprecateEOF(short) || len(clearHandshakeDeprecateEOF(short)) != len(short) {
		t.Error("short packets must be left alone")
	}
}

func TestBuildMySQLErrPacket(t *testing.T) {
	pkt := buildMySQLErrPacket(3, erHandshakeError, "08S01", "nope")
	if pkt[3] != 3 || pkt[4] != 0xFF || binary.LittleEndian.Uint16(pkt[5:7]) != erHandshakeError {
		t.Fatalf("bad ERR header: %v", pkt[:7])
	}
	if int(pkt[0]) != len(pkt)-4 || string(pkt[7:13]) != "#08S01" || mysqlErrMessage(pkt) != "nope" {
		t.Fatalf("bad ERR body: %q", pkt[4:])
	}
	if mysqlErrMessage(pkt[:6]) != "(no message)" {
		t.Error("short ERR packet must not panic")
	}
}

func TestAuthPacketPluginName(t *testing.T) {
	const (
		pluginAuth = 0x00080000
		withDB     = 0x00000008
		lenenc     = 0x00200000
	)
	build := func(caps uint32, authPrefix []byte, db, plugin string) []byte {
		p := binary.LittleEndian.AppendUint32(nil, caps|0x8200)
		p = append(p, 0, 0, 0, 1, 33)
		p = append(p, make([]byte, 23)...)
		p = append(p, "root"...)
		p = append(p, 0)
		p = append(p, authPrefix...)
		p = append(p, make([]byte, 20)...)
		if caps&withDB != 0 {
			p = append(p, db...)
			p = append(p, 0)
		}
		p = append(p, plugin...)
		p = append(p, 0)
		return buildMySQLPacket(p, 1)
	}
	noDBField := build(pluginAuth, []byte{20}, "", "")
	noDBField = buildMySQLPacket(noDBField[4:len(noDBField)-1], 1) // drop the plugin NUL
	binary.LittleEndian.PutUint32(noDBField[4:8], authCaps(noDBField)|withDB)
	valid := build(pluginAuth, []byte{20}, "", authPluginSHA256)
	unterminated := buildMySQLPacket(valid[4:len(valid)-1], 1)
	missing := buildMySQLPacket(valid[4:len(valid)-len(authPluginSHA256)-1], 1)
	cases := []struct {
		name   string
		pkt    []byte
		want   string
		wantOK bool
	}{
		{"secure connection", valid, authPluginSHA256, true},
		{"plugin name missing", missing, "", false},
		{"plugin name empty", build(pluginAuth, []byte{20}, "", ""), "", false},
		{"plugin name not NUL-terminated", unterminated, "", false},
		{"lenenc auth data", build(pluginAuth|lenenc, []byte{20}, "", authPluginClear), authPluginClear, true},
		{"with database", build(pluginAuth|withDB, []byte{20}, "db1", "caching_sha2_password"), "caching_sha2_password", true},
		{"no CLIENT_PLUGIN_AUTH", build(0, []byte{20}, "", authPluginSHA256), "", true},
		{"auth length past end", build(pluginAuth, []byte{200}, "", authPluginSHA256), "", false},
		{"lenenc auth length past end", build(pluginAuth|lenenc, []byte{0xFC, 0xFF, 0x00}, "", authPluginSHA256), "", false},
		{"database field missing", noDBField, "", false},
		{"plugin auth set, shorter than 4.1 fixed fields", buildMySQLPacket(binary.LittleEndian.AppendUint32(nil, pluginAuth), 1), "", false},
		{"too short for capabilities", []byte{1, 0, 0, 0, 0}, "", false},
	}
	for _, tc := range cases {
		if got, ok := authPacketPluginName(tc.pkt); got != tc.want || ok != tc.wantOK {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}
}

// handshakeAdvertisesDeprecateEOF reports whether the server greeting sets
// CLIENT_DEPRECATE_EOF.
func handshakeAdvertisesDeprecateEOF(packet []byte) bool {
	pos := handshakeCapHighOffset(packet)
	if pos < 0 {
		return false
	}
	return binary.LittleEndian.Uint16(packet[pos:pos+2])&uint16(clientDeprecateEOF>>16) != 0
}

func TestAuthSwitchPluginName(t *testing.T) {
	if got := authSwitchPluginName((&fakeMySQLBackend{switchPlugin: authPluginClear}).authSwitchPayloadPacket()); got != authPluginClear {
		t.Errorf("got %q", got)
	}
	if authSwitchPluginName(buildMySQLOKPacket(2)) != "" {
		t.Error("non-switch packet must return empty")
	}
}

func TestReadLenEncInt(t *testing.T) {
	cases := []struct {
		in       []byte
		val      uint64
		consumed int
	}{
		{[]byte{5}, 5, 1},
		{[]byte{0xFC, 0x01, 0x02}, 0x0201, 3},
		{[]byte{0xFD, 1, 2, 3}, 0x030201, 4},
		{[]byte{0xFE, 1, 0, 0, 0, 0, 0, 0, 0}, 1, 9},
		{[]byte{0xFC, 1}, 0, 0},
		{[]byte{0xFB}, 0, 0},
		{nil, 0, 0},
	}
	for _, tc := range cases {
		if v, n := readLenEncInt(tc.in); v != tc.val || n != tc.consumed {
			t.Errorf("readLenEncInt(%v) = %d,%d want %d,%d", tc.in, v, n, tc.val, tc.consumed)
		}
	}
}
