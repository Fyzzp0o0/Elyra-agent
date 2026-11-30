package secure

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Auth packet type bytes.
const (
	TypeTCP byte = 0x30 // '0'
	TypeUDP byte = 0x40 // '@'
)

// NAT modes (server side dispatch).
const (
	NATProbe  byte = 1 // reply with the client's observed IP, then close
	NATPair   byte = 2 // TCP: connpool pairing; UDP: formal session
	NATTunnel byte = 3 // TCP: formal tunnel (handleMultiplexer)
)

// MD5AuthLen is the byte length of the md5 auth value on the wire: the
// ASCII hex encoding of a 16-byte MD5 digest (32 characters).
const MD5AuthLen = 32

// AuthPacket is the plaintext carried by the first frames of a Secure /
// SecureX connection.
//
// Verified wire layout (see docs/p0-protocol-verification.md):
//
//	[1B type][8B LE unix ts][1B ruleID len][ruleID][1B nat][1B pad len]
//	[padding zeros][if nat != 1: 1B 0x20 + 32B md5 hex]
type AuthPacket struct {
	Type      byte
	Timestamp int64 // unix seconds
	RuleID    string
	NAT       byte
	Padding   int
	MD5Auth   string // hex string, "" for probe packets
}

// BuildAuthPacket serializes the handshake packet.
func BuildAuthPacket(p AuthPacket) []byte {
	total := 1 + 8 + 1 + len(p.RuleID) + 1 + 1 + p.Padding
	if p.NAT != NATProbe {
		total += 1 + MD5AuthLen
	}
	b := make([]byte, total)
	b[0] = p.Type
	binary.LittleEndian.PutUint64(b[1:9], uint64(p.Timestamp))
	b[9] = byte(len(p.RuleID))
	copy(b[10:], p.RuleID)
	off := 10 + len(p.RuleID)
	b[off] = p.NAT
	off++
	b[off] = byte(p.Padding)
	off++
	// padding is zero-filled already
	off += p.Padding
	if p.NAT != NATProbe {
		b[off] = MD5AuthLen
		off++
		copy(b[off:off+MD5AuthLen], p.MD5Auth)
	}
	return b
}

// ParseAuthPacket parses a handshake packet. It rejects structurally
// invalid packets and returns the md5 auth value (hex) when present.
func ParseAuthPacket(b []byte) (AuthPacket, error) {
	var p AuthPacket
	if len(b) < 1+8+1+1+1 {
		return p, errors.New("secure: short auth packet")
	}
	p.Type = b[0]
	p.Timestamp = int64(binary.LittleEndian.Uint64(b[1:9]))
	idLen := int(b[9])
	off := 10
	if off+idLen > len(b) {
		return p, errors.New("secure: bad rule id length")
	}
	p.RuleID = string(b[off : off+idLen])
	off += idLen
	if off >= len(b) {
		return p, errors.New("secure: missing nat")
	}
	p.NAT = b[off]
	off++
	if off >= len(b) {
		return p, errors.New("secure: missing padding")
	}
	p.Padding = int(b[off])
	off++
	if off+p.Padding > len(b) {
		return p, errors.New("secure: bad padding length")
	}
	off += p.Padding
	if p.NAT != NATProbe {
		if off+1+MD5AuthLen > len(b) {
			return p, errors.New("secure: missing md5 auth")
		}
		if b[off] != MD5AuthLen {
			return p, fmt.Errorf("secure: bad md5 auth length %d", b[off])
		}
		p.MD5Auth = string(b[off+1 : off+1+MD5AuthLen])
		if _, err := md5DecodeHex(p.MD5Auth); err != nil {
			return p, fmt.Errorf("secure: bad md5 auth: %w", err)
		}
		off += 1 + MD5AuthLen
	}
	return p, nil
}

// BuildProbeResponse builds the probe response: the client's observed IP
// string, plain (verified: no length prefix on the wire).
func BuildProbeResponse(ip string) []byte {
	return []byte(ip)
}

// ParseProbeResponse parses the probe response and returns the IP string.
func ParseProbeResponse(b []byte) (string, error) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("secure: empty probe response")
	}
	return s, nil
}

func md5DecodeHex(s string) ([]byte, error) {
	if len(s) != MD5AuthLen {
		return nil, errors.New("bad md5 hex length")
	}
	out := make([]byte, MD5AuthLen/2)
	for i := range out {
		hi, ok := fromHex(s[2*i])
		if !ok {
			return nil, errors.New("bad md5 hex digit")
		}
		lo, ok := fromHex(s[2*i+1])
		if !ok {
			return nil, errors.New("bad md5 hex digit")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
