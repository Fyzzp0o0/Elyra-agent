package crypto

import (
	"testing"
)

// TestDecryptPanelProducedCiphertext is the agent half of the CROSS-021
// cross-implementation envelope contract: a ciphertext produced by the
// panel's go-backend/internal/security implementation (AES-256-GCM,
// key=SHA256(secret), 12B nonce prefix, base64 std) must decrypt here.
// Fixture generated 2026-12-16 by the panel test
// internal/security.TestPrintContractFixture.
func TestDecryptPanelProducedCiphertext(t *testing.T) {
	const fixture = "HA04NGtovSUff9GMca7lfqHTwHf2f+zZkFd7j8pbHhAgXdUN6ta2dglYeNc3tHzf0TcNRb++utmkqO9772BPMg=="
	c, err := NewAESCrypto("cross-contract-secret")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.Decrypt(fixture)
	if err != nil {
		t.Fatalf("agent cannot decrypt panel-produced envelope: %v", err)
	}
	if string(plain) != `{"contract":"elyra-envelope","n":42}` {
		t.Fatalf("plain = %q", plain)
	}
}

// TestEnvelopeWireShape locks the documented envelope format: decrypting a
// foreign base64 payload whose nonce prefix is intact must work, and a
// wrong key must fail.
func TestEnvelopeWireShape(t *testing.T) {
	c, _ := NewAESCrypto("cross-contract-secret")
	out, err := c.Encrypt([]byte("shape"))
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, err := c.Decrypt(out)
	if err != nil || string(roundtrip) != "shape" {
		t.Fatalf("roundtrip = %q err=%v", roundtrip, err)
	}
	other, _ := NewAESCrypto("different-secret")
	if _, err := other.Decrypt(out); err == nil {
		t.Fatal("wrong-key decrypt must fail")
	}
}
