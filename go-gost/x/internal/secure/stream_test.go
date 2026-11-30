package secure

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"io"
	"net"
	"testing"
)

const katKey = "59b99c24c552f6b651a1dd3a382d2e58"

type katVector struct {
	frame, nonce, pt string
	isClientWrite    bool // stream role that produced the frame
}

var katVectors = []katVector{
	{
		frame:         "1701000064676db4eb7e2c7f221708160189da8bbc806bc420b8a4b17935bafc3da49afabfe847adedee7ad50cae1d21b0fed6b40579554e01eddc0338e5c5c41807bd2bd38e46e32ae21783e2acfe1b091a9b42c7399ae0a7bdd8d810040e171bb87bdb92b94b31a0b7a5a7e9ce51b2b713dd56ab9886e5594ce3e2dba665718693f91418b6004f0013b6e5a57aef943953ed4c24b8cc145fd6cd8c1d9fd47cd84cad52d1e5fb5d755055faf114921fd6f74c207d5dd56d7be9a6ab82badfe4062b89841ab0b6456d84ad166f3be5263b1bc55683c6628b05a69ba1e62b510d96720fe1ea8ff554b96648b4bacb1292c6943075de0fec7dd02eabafcd0779dbf73cc1083aed51157d8ab5a6a008ee7d9ec1c6c10a63187fee2b47",
		nonce:         "64676db4eb7e2c7f22170816",
		pt:            "3084ca0d6b000000000672756c652d3701e90000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		isClientWrite: true,
	},
	{
		frame:         "2a000000ccfa5e146d6d6d9f38d76d934055b4beaa59d9e3a294e02e83bc28b0f11f03e54f6b978d8b0bfd3575d1",
		nonce:         "ccfa5e146d6d6d9f38d76d93",
		pt:            "3135332e37362e3131322e313130",
		isClientWrite: false,
	},
	{
		frame:         "be00000024fb953077b52426e561dc94cceb2f77deb3f46184dab3ea5bb335f6c495fdba590edba745645b47a26ed0c7965dbab84fae09881b7fa5d98699a28f8c3639d9354bc75e2008d3ac85873f253bfec030579324a39396a94442dd7ac7946e740f0549d1c45510995f676e5404a2e5a94b63040bbac6917645a404ac4a25fc0544101677873a140bbc7c0518020a9fb48ee0b7acd719aab382257c8aaf9d076b22e04d34eb4e5e7ff92a90c01f5e2abd286830e3fe62da77e0d649437c8deb",
		nonce:         "24fb953077b52426e561dc94",
		pt:            "3084ca0d6b000000000672756c652d37036f000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000203539323434346366373763366339333033386462303638393631393064656232",
		isClientWrite: true,
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func mustHexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func katConfig() Config {
	block, err := aes.NewCipher(mustHexBytes(katKey))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return Config{AEAD: aead}
}

// TestKATDecode feeds each captured frame through Stream.Read and
// compares the plaintext with the decrypted capture.
func TestKATDecode(t *testing.T) {
	for i, v := range katVectors {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go func() {
			_, _ = server.Write(mustHex(t, v.frame))
			_ = server.Close()
		}()
		// The receiving role is the opposite of the writing role.
		s := NewStream(client, katConfig(), !v.isClientWrite)
		want := mustHex(t, v.pt)
		got := make([]byte, len(want)+64)
		n, err := s.Read(got)
		if err != nil && err != io.EOF {
			t.Fatalf("vec %d: read: %v", i, err)
		}
		if n != len(want) || !bytes.Equal(got[:n], want) {
			t.Fatalf("vec %d: plaintext mismatch: got %d bytes %x", i, n, got[:n])
		}
	}
}

// TestKATEncode reproduces the captured frames byte-for-byte using the
// captured nonces as the entropy source.
func TestKATEncode(t *testing.T) {
	for i, v := range katVectors {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		cfg := katConfig()
		cfg.Rand = bytes.NewReader(mustHex(t, v.nonce))
		s := NewStream(client, cfg, v.isClientWrite)
		want := mustHex(t, v.frame)
		got := make([]byte, len(want))
		done := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(server, got)
			done <- err
		}()
		if _, err := s.Write(mustHex(t, v.pt)); err != nil {
			t.Fatalf("vec %d: write: %v", i, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("vec %d: read raw: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("vec %d: frame mismatch:\n got %x\nwant %x", i, got, want)
		}
	}
}

// TestRoundtrip checks both directions with random data and multiple
// chunks (exercising the 4096-byte framing and counter increments).
func TestRoundtrip(t *testing.T) {
	for _, isClient := range []bool{true, false} {
		client, server := net.Pipe()
		a := NewStream(client, katConfig(), isClient)
		b := NewStream(server, katConfig(), !isClient)
		msg := bytes.Repeat([]byte("P0-verified-"), 700) // > 4096 bytes
		go func() {
			_, _ = a.Write(msg)
			_ = client.Close()
		}()
		got, err := io.ReadAll(b)
		if err != nil {
			t.Fatalf("isClient=%v: read: %v", isClient, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("isClient=%v: roundtrip mismatch", isClient)
		}
		_ = server.Close()
	}
}

// TestEncodeHeader verifies the perm{2,0,3,1} counter obfuscation
// against values captured on the wire.
func TestEncodeHeader(t *testing.T) {
	cases := []struct {
		bodyLen int
		ctr     uint32
		want    [4]byte
	}{
		{279, 0, [4]byte{0x17, 0x01, 0x00, 0x00}}, // probe frame
		{42, 0, [4]byte{0x2a, 0x00, 0x00, 0x00}},  // probe response
		{190, 0, [4]byte{0xbe, 0x00, 0x00, 0x00}}, // formal frame
		{36, 1, [4]byte{0x24, 0x00, 0x01, 0x00}},  // heartbeat ctr=1
		{36, 2, [4]byte{0x24, 0x00, 0x02, 0x00}},  // heartbeat ctr=2
		{36, 3, [4]byte{0x24, 0x00, 0x03, 0x00}},  // heartbeat ctr=3
	}
	for _, tc := range cases {
		got := encodeHeader(tc.bodyLen, tc.ctr)
		if got != tc.want {
			t.Fatalf("encodeHeader(%d,%d) = % x, want % x", tc.bodyLen, tc.ctr, got, tc.want)
		}
		if decodeHeader(got, tc.ctr) != tc.bodyLen {
			t.Fatalf("decodeHeader roundtrip failed for %d/%d", tc.bodyLen, tc.ctr)
		}
	}
}

// TestDirectionBit verifies the reader rejects frames with the wrong
// direction bit (reflection defense).
func TestDirectionBit(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	// Server stream (expects client frames with bit7=0). Feed a frame
	// whose nonce has bit7=1.
	s := NewStream(client, katConfig(), false)
	cfg := katConfig()
	cfg.Rand = bytes.NewReader(bytes.Repeat([]byte{0xff}, 12))
	w := NewStream(server, cfg, false) // wrong role: marks bit7=1
	go func() { _, _ = w.Write([]byte("hi")) }()
	buf := make([]byte, 64)
	if _, err := s.Read(buf); err != ErrDirection {
		t.Fatalf("expected ErrDirection, got %v", err)
	}
}

// TestAuthPacketRoundtrip checks the handshake packet layout against
// the captured formal packet fields.
func TestAuthPacketRoundtrip(t *testing.T) {
	p := AuthPacket{
		Type: TypeTCP, Timestamp: 1796065924, RuleID: "rule-7",
		NAT: NATTunnel, Padding: 111, MD5Auth: "592444cf77c6c93038db06896190deb2",
	}
	b := BuildAuthPacket(p)
	got, err := ParseAuthPacket(b)
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Fatalf("roundtrip mismatch:\n got %+v\nwant %+v", got, p)
	}

	// The captured formal plaintext must parse to the same values.
	captured := mustHex(t, katVectors[2].pt)
	parsed, err := ParseAuthPacket(captured)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Type != TypeTCP || parsed.Timestamp != 1796065924 || parsed.RuleID != "rule-7" || parsed.NAT != NATTunnel {
		t.Fatalf("captured parse mismatch: %+v", parsed)
	}
	if parsed.MD5Auth != "592444cf77c6c93038db06896190deb2" {
		t.Fatalf("captured md5auth mismatch: %s", parsed.MD5Auth)
	}
}
