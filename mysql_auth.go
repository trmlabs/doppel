// mysql_auth.go — MySQL SSL/TLS detection, handshake modification, scramble
// extraction, and native password hashing. These are standalone protocol helpers
// used by the proxy during connection setup.
package main

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
)

// sslRequestLen is the payload length of a protocol-4.1 SSLRequest: capability
// flags (4), max packet size (4), charset (1) and 23 reserved bytes.
const sslRequestLen = 32

// isSSLRequest reports whether packet (including its 4-byte header) is an
// SSLRequest: exactly the SSLRequest length with CLIENT_SSL set. A full auth
// packet always carries at least a username terminator after those 32 bytes.
func isSSLRequest(packet []byte) bool {
	if len(packet) != 4+sslRequestLen {
		return false
	}
	return binary.LittleEndian.Uint32(packet[4:8])&clientSSL != 0
}

// clientDeprecateEOF is the CLIENT_DEPRECATE_EOF capability flag.
// When set, the server sends OK packets instead of EOF markers in result sets.
// The proxy's response parser doesn't handle this protocol variant, so we strip it.
const clientDeprecateEOF = 0x01000000

// removeUnsupportedCapabilities removes capability flags from a client auth packet
// that the proxy doesn't support. This includes:
//   - CLIENT_SSL: proxy terminates TLS, connects to backend with plain TCP
//   - CLIENT_DEPRECATE_EOF: proxy's response parser expects traditional EOF markers
func removeUnsupportedCapabilities(packet []byte) []byte {
	if len(packet) < 8 {
		return packet
	}
	// Create a copy to avoid modifying the original
	modified := make([]byte, len(packet))
	copy(modified, packet)

	// Capabilities are 4 bytes at offset 4 (after 4-byte header): low 2 bytes + high 2 bytes
	capLow := binary.LittleEndian.Uint16(modified[4:6])
	capHigh := binary.LittleEndian.Uint16(modified[6:8])

	// Remove CLIENT_SSL (bit in low bytes)
	capLow &^= uint16(clientSSL & 0xFFFF)

	// Remove CLIENT_DEPRECATE_EOF (bit in high bytes)
	capHigh &^= uint16((clientDeprecateEOF >> 16) & 0xFFFF)

	// Write back
	binary.LittleEndian.PutUint16(modified[4:6], capLow)
	binary.LittleEndian.PutUint16(modified[6:8], capHigh)

	return modified
}

// handshakeCapLowOffset returns the offset of the lower 2 capability bytes in a
// server greeting (Protocol::HandshakeV10, including the 4-byte header), or -1
// if the packet is too short.
//
// Layout after the header: protocol version (1), server version (NUL-terminated),
// connection id (4), auth-plugin-data-part-1 (8), filler (1), capability flags lower (2).
func handshakeCapLowOffset(packet []byte) int {
	pos := 5 // Start after header (4) and protocol version (1)
	for pos < len(packet) && packet[pos] != 0 {
		pos++ // Skip server version string
	}
	pos++            // Skip null terminator
	pos += 4 + 8 + 1 // Skip conn_id, auth-part-1, filler
	if pos+2 > len(packet) {
		return -1
	}
	return pos
}

// handshakeCapHighOffset returns the offset of the upper 2 capability bytes in a
// server greeting, or -1 if the packet is too short. They follow the lower
// capability bytes, the charset (1) and the status flags (2).
func handshakeCapHighOffset(packet []byte) int {
	pos := handshakeCapLowOffset(packet)
	if pos < 0 || pos+2+1+2+2 > len(packet) {
		return -1
	}
	return pos + 2 + 1 + 2
}

// clearHandshakeDeprecateEOF clears CLIENT_DEPRECATE_EOF in the server greeting.
// The proxy strips it from the client's auth packet, so the client must not
// believe it was negotiated.
func clearHandshakeDeprecateEOF(packet []byte) []byte {
	pos := handshakeCapHighOffset(packet)
	if pos < 0 {
		return packet
	}
	capHigh := binary.LittleEndian.Uint16(packet[pos : pos+2])
	capHigh &^= uint16(clientDeprecateEOF >> 16)
	binary.LittleEndian.PutUint16(packet[pos:pos+2], capHigh)
	return packet
}

// modifyHandshakeForSSL modifies the server handshake to advertise SSL capability
func modifyHandshakeForSSL(packet []byte) []byte {
	pos := handshakeCapLowOffset(packet)
	if pos < 0 {
		return packet // Can't modify, return as-is
	}
	capLow := binary.LittleEndian.Uint16(packet[pos : pos+2])
	capLow |= uint16(clientSSL & 0xFFFF)
	binary.LittleEndian.PutUint16(packet[pos:pos+2], capLow)
	return packet
}

// clearHandshakeSSL clears CLIENT_SSL in the server greeting so that clients of
// a plain (non-TLS) listener do not attempt an SSL upgrade the proxy cannot serve.
func clearHandshakeSSL(packet []byte) []byte {
	pos := handshakeCapLowOffset(packet)
	if pos < 0 {
		return packet
	}
	capLow := binary.LittleEndian.Uint16(packet[pos : pos+2])
	capLow &^= uint16(clientSSL & 0xFFFF)
	binary.LittleEndian.PutUint16(packet[pos:pos+2], capLow)
	return packet
}

// handshakeAdvertisesSSL reports whether the server greeting sets CLIENT_SSL.
func handshakeAdvertisesSSL(packet []byte) bool {
	pos := handshakeCapLowOffset(packet)
	if pos < 0 {
		return false
	}
	return binary.LittleEndian.Uint16(packet[pos:pos+2])&uint16(clientSSL&0xFFFF) != 0
}

// setClientSSL returns a copy of a client HandshakeResponse41 packet with
// CLIENT_SSL set. Used when the proxy upgrades the primary connection itself.
func setClientSSL(packet []byte) []byte {
	if len(packet) < 8 {
		return packet
	}
	modified := make([]byte, len(packet))
	copy(modified, packet)
	capLow := binary.LittleEndian.Uint16(modified[4:6])
	capLow |= uint16(clientSSL & 0xFFFF)
	binary.LittleEndian.PutUint16(modified[4:6], capLow)
	return modified
}

// buildSSLRequestFromAuth builds the SSLRequest packet the proxy sends to the
// primary before the TLS handshake. It reuses the first 32 payload bytes of the
// client's HandshakeResponse41 (capabilities, max packet size, charset, reserved)
// with CLIENT_SSL set, so the capabilities match the auth packet that follows.
func buildSSLRequestFromAuth(authPacket []byte, seq byte) ([]byte, error) {
	if len(authPacket) < 4+sslRequestLen {
		return nil, fmt.Errorf("client auth packet too short for SSLRequest (%d bytes); HandshakeResponse41 required", len(authPacket))
	}
	pkt := make([]byte, 4+sslRequestLen)
	pkt[0] = sslRequestLen
	pkt[3] = seq
	copy(pkt[4:], authPacket[4:4+sslRequestLen])
	capLow := binary.LittleEndian.Uint16(pkt[4:6])
	capLow |= uint16(clientSSL & 0xFFFF)
	binary.LittleEndian.PutUint16(pkt[4:6], capLow)
	return pkt, nil
}

// erHandshakeError is the server error code for a failed connection phase
// (ER_HANDSHAKE_ERROR, SQLSTATE 08S01).
const erHandshakeError = 1043

// buildMySQLErrPacket builds a protocol-4.1 ERR packet.
func buildMySQLErrPacket(seq byte, code uint16, sqlState, message string) []byte {
	payload := []byte{0xFF}
	payload = binary.LittleEndian.AppendUint16(payload, code)
	payload = append(payload, '#')
	payload = append(payload, sqlState...)
	payload = append(payload, message...)
	pkt := make([]byte, 4, 4+len(payload))
	pkt[0] = byte(len(payload))
	pkt[1] = byte(len(payload) >> 8)
	pkt[2] = byte(len(payload) >> 16)
	pkt[3] = seq
	return append(pkt, payload...)
}

// Auth plugin names whose exchange carries the password in a form only safe
// over TLS (cleartext) or bound to the transport (RSA when insecure, cleartext
// when secure).
const (
	authPluginSHA256 = "sha256_password"
	authPluginClear  = "mysql_clear_password"
)

// pluginNeedsSameTransport reports whether plugin's exchange depends on the
// transport, so it cannot be relayed between legs with different TLS state.
func pluginNeedsSameTransport(plugin string) bool {
	return plugin == authPluginSHA256 || plugin == authPluginClear
}

// authSwitchPluginName returns the plugin name in an AuthSwitchRequest packet.
func authSwitchPluginName(packet []byte) string {
	if len(packet) < 5 || packet[4] != 0xFE {
		return ""
	}
	return cString(packet[5:])
}

// authPacketPluginName returns the auth plugin a HandshakeResponse41 names.
// ok is false when the packet cannot be parsed far enough to tell: it is too
// short to hold capability flags, or it sets CLIENT_PLUGIN_AUTH but the fields
// up to and including the plugin name are malformed, or the plugin name is
// missing, empty or not NUL-terminated. A packet without CLIENT_PLUGIN_AUTH
// returns "", true.
func authPacketPluginName(packet []byte) (plugin string, ok bool) {
	const (
		clientConnectWithDB      = 0x00000008
		clientSecureConnection   = 0x00008000
		clientPluginAuth         = 0x00080000
		clientPluginAuthLenencCD = 0x00200000
	)
	if len(packet) < 8 {
		return "", false
	}
	caps := binary.LittleEndian.Uint32(packet[4:8])
	if caps&clientPluginAuth == 0 {
		return "", true
	}
	if len(packet) < 4+32 {
		return "", false
	}
	rest := packet[4+32:]
	user := cString(rest)
	if len(user) >= len(rest) {
		return "", false
	}
	rest = rest[len(user)+1:]
	var authLen int
	switch {
	case caps&clientPluginAuthLenencCD != 0:
		n, size := readLenEncInt(rest)
		if size == 0 || n > uint64(len(rest)-size) {
			return "", false
		}
		authLen, rest = int(n), rest[size:]
	case caps&clientSecureConnection != 0:
		if len(rest) < 1 {
			return "", false
		}
		authLen, rest = int(rest[0]), rest[1:]
	default:
		authLen = len(cString(rest)) + 1
	}
	if authLen > len(rest) {
		return "", false
	}
	rest = rest[authLen:]
	if caps&clientConnectWithDB != 0 {
		db := cString(rest)
		if len(db) >= len(rest) {
			return "", false
		}
		rest = rest[len(db)+1:]
	}
	plugin = cString(rest)
	if plugin == "" || len(plugin) >= len(rest) {
		return "", false
	}
	return plugin, true
}

// cString returns b up to (not including) the first NUL, or all of b.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// readLenEncInt decodes a length-encoded integer, returning the value and the
// number of bytes consumed (0 if b is too short or the prefix is invalid).
func readLenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xFC:
		if len(b) < 3 {
			return 0, 0
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3
	case 0xFD:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xFE:
		if len(b) < 9 {
			return 0, 0
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9
	case 0xFB, 0xFF:
		return 0, 0
	}
	return uint64(b[0]), 1
}

// extractScrambleFromHandshake extracts the 20-byte scramble from MySQL handshake packet
func extractScrambleFromHandshake(packet []byte) []byte {
	if len(packet) < 5 {
		return nil
	}

	// Skip header (4 bytes) and protocol version (1 byte)
	pos := 5

	// Skip server version (null-terminated string)
	for pos < len(packet) && packet[pos] != 0 {
		pos++
	}
	pos++ // skip null terminator

	if pos+4 > len(packet) {
		return nil
	}

	// Skip connection id (4 bytes)
	pos += 4

	// Read scramble part 1 (8 bytes)
	if pos+8 > len(packet) {
		return nil
	}
	scramble1 := packet[pos : pos+8]
	pos += 8

	// Skip filler (1 byte)
	pos++

	// Skip capability flags lower (2 bytes)
	pos += 2

	// Skip charset (1 byte)
	pos++

	// Skip status flags (2 bytes)
	pos += 2

	// Skip capability flags upper (2 bytes)
	pos += 2

	// Read auth plugin data length (1 byte)
	if pos >= len(packet) {
		// No more data, just return first 8 bytes
		return scramble1
	}
	authPluginDataLen := int(packet[pos])
	pos++

	// Skip reserved (10 bytes)
	pos += 10

	// Read scramble part 2
	scramble2Len := authPluginDataLen - 8
	if scramble2Len < 12 {
		scramble2Len = 12
	}
	if pos+scramble2Len > len(packet) {
		scramble2Len = len(packet) - pos
	}

	scramble2 := packet[pos : pos+scramble2Len]

	// Combine scramble parts (remove trailing null if present)
	scramble := make([]byte, 0, 20)
	scramble = append(scramble, scramble1...)
	for i := 0; i < len(scramble2) && len(scramble) < 20; i++ {
		if scramble2[i] != 0 {
			scramble = append(scramble, scramble2[i])
		}
	}

	return scramble
}

// mysqlNativePassword computes MySQL native password hash
// Formula: SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))
func mysqlNativePassword(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}

	// SHA1(password)
	crypt := sha1.New()
	crypt.Write([]byte(password))
	hash1 := crypt.Sum(nil)

	// SHA1(SHA1(password))
	crypt.Reset()
	crypt.Write(hash1)
	hash2 := crypt.Sum(nil)

	// SHA1(scramble + SHA1(SHA1(password)))
	crypt.Reset()
	crypt.Write(scramble)
	crypt.Write(hash2)
	hash3 := crypt.Sum(nil)

	// XOR SHA1(password) with SHA1(scramble + SHA1(SHA1(password)))
	result := make([]byte, len(hash1))
	for i := range hash1 {
		result[i] = hash1[i] ^ hash3[i]
	}

	return result
}
