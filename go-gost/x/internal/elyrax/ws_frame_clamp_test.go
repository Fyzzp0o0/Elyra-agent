package elyrax

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// buildMaskedFrame crafts a client→server frame (masked) with the given
// declared length. Only the header and mask key are emitted; the payload is
// left out, which is fine for the clamp test because the length guard fires
// before any payload read.
func buildMaskedFrame(t *testing.T, declared uint64) *bytes.Buffer {
	t.Helper()
	var frame bytes.Buffer
	frame.WriteByte(0x82 | 0x00) // FIN + binary
	frame.WriteByte(0x80 | 127)  // masked + 64-bit length
	if err := binary.Write(&frame, binary.BigEndian, declared); err != nil {
		t.Fatal(err)
	}
	frame.WriteString("MASK") // 4-byte mask key
	return &frame
}

// TestWSFrameLengthClamp guards the defense-in-depth cap on top of the
// gobwas/ws v1.5.0 GO-2026-6940 fix: a peer-declared frame length above
// maxWSFrameLength must be rejected before any allocation happens.
func TestWSFrameLengthClamp(t *testing.T) {
	frame := buildMaskedFrame(t, uint64(maxWSFrameLength)+1)

	c := newWSConn(nil, bufio.NewReader(frame), true) // masked frames accepted end
	buf := make([]byte, 4096)
	_, err := c.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "ws 帧过长") {
		t.Fatalf("Read() error = %v, want frame-too-long rejection", err)
	}
}

// TestWSFrameLengthClampAcceptsLargeFrame confirms the cap is above any
// legitimate single-message size the relay copy loop produces.
func TestWSFrameLengthClampAcceptsLargeFrame(t *testing.T) {
	const payloadLen = 65535
	var frame bytes.Buffer
	frame.WriteByte(0x82)
	frame.WriteByte(0x80 | 126) // masked + 16-bit length
	if err := binary.Write(&frame, binary.BigEndian, uint16(payloadLen)); err != nil {
		t.Fatal(err)
	}
	frame.WriteString("MASK")
	frame.Write(bytes.Repeat([]byte("x"), payloadLen))

	c := newWSConn(nil, bufio.NewReader(&frame), true) // masked frames accepted end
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
