package elyrax

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// buildUnmaskedFrame crafts a server→client frame (unmasked) with the given
// 16-bit declared length plus payload. Only the header is emitted for the
// clamp tests: the length guard fires before any payload read.
func buildUnmaskedFrameHeader(t *testing.T, declared uint16) *bytes.Buffer {
	t.Helper()
	var frame bytes.Buffer
	frame.WriteByte(0x82) // FIN + binary, unmasked
	frame.WriteByte(126)  // 16-bit length follows
	if err := binary.Write(&frame, binary.BigEndian, declared); err != nil {
		t.Fatal(err)
	}
	return &frame
}

// buildMaskedFrameHeader crafts a client→server frame (masked) with a 64-bit
// declared length and a 4-byte mask key; no payload.
func buildMaskedFrameHeader(t *testing.T, declared uint64) *bytes.Buffer {
	t.Helper()
	var frame bytes.Buffer
	frame.WriteByte(0x82)
	frame.WriteByte(0x80 | 127) // masked + 64-bit length
	if err := binary.Write(&frame, binary.BigEndian, declared); err != nil {
		t.Fatal(err)
	}
	frame.WriteString("MASK")
	return &frame
}

// TestWSFrameLengthClampClientSide guards the defense-in-depth cap on top of
// the gobwas/ws v1.5.0 GO-2026-6940 fix on the WS client end (unmasked
// server frames): an oversized declared length must be rejected before any
// allocation happens.
func TestWSFrameLengthClampClientSide(t *testing.T) {
	var frame bytes.Buffer
	frame.WriteByte(0x82) // FIN + binary, unmasked
	frame.WriteByte(127)  // 64-bit length follows
	if err := binary.Write(&frame, binary.BigEndian, uint64(maxWSFrameLength)+1); err != nil {
		t.Fatal(err)
	}

	c := newWSConn(nil, bufio.NewReader(&frame), true) // WS client end
	buf := make([]byte, 4096)
	_, err := c.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "ws 帧过长") {
		t.Fatalf("Read() error = %v, want frame-too-long rejection", err)
	}
}

// TestWSFrameLengthClampServerSide locks the server end (masked client
// frames) as well.
func TestWSFrameLengthClampServerSide(t *testing.T) {
	frame := buildMaskedFrameHeader(t, uint64(maxWSFrameLength)+1)

	c := newWSConn(nil, bufio.NewReader(frame), false) // WS server end
	buf := make([]byte, 4096)
	_, err := c.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "ws 帧过长") {
		t.Fatalf("Read() error = %v, want frame-too-long rejection", err)
	}
}

// TestWSFrameReadClientSide accepts a legitimate unmasked server frame on
// the client end — this previously failed with ErrProtocolMaskRequired
// (AGENT-016).
func TestWSFrameReadClientSide(t *testing.T) {
	const payloadLen = 65535
	var frame bytes.Buffer
	frame.WriteByte(0x82)
	frame.WriteByte(126)
	if err := binary.Write(&frame, binary.BigEndian, uint16(payloadLen)); err != nil {
		t.Fatal(err)
	}
	frame.Write(bytes.Repeat([]byte("x"), payloadLen))

	c := newWSConn(nil, bufio.NewReader(&frame), true) // WS client end
	got := 0
	buf := make([]byte, 8192)
	for got < payloadLen {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		got += n
	}
	if got != payloadLen {
		t.Fatalf("Read() got %d bytes, want %d", got, payloadLen)
	}
}

// TestWSFrameReadServerSide accepts a legitimate masked client frame on the
// server end — this previously failed with ErrProtocolMaskUnexpected
// (AGENT-016). The mask XOR of the payload is irrelevant: only the length is
// asserted.
func TestWSFrameReadServerSide(t *testing.T) {
	const payloadLen = 65535
	var frame bytes.Buffer
	frame.WriteByte(0x82)
	frame.WriteByte(0x80 | 126)
	if err := binary.Write(&frame, binary.BigEndian, uint16(payloadLen)); err != nil {
		t.Fatal(err)
	}
	frame.WriteString("MASK")
	frame.Write(bytes.Repeat([]byte("x"), payloadLen))

	c := newWSConn(nil, bufio.NewReader(&frame), false) // WS server end
	got := 0
	buf := make([]byte, 8192)
	for got < payloadLen {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		got += n
	}
	if got != payloadLen {
		t.Fatalf("Read() got %d bytes, want %d", got, payloadLen)
	}
}
