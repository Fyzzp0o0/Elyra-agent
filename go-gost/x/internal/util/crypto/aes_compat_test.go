package crypto

import (
	"crypto/sha256"
	"testing"
)

// TestAESHKDFCompat guards CROSS-025:HKDF 往返 + 旧 SHA256 密文双试解。
func TestAESHKDFCompat(t *testing.T) {
	c, err := NewAESCrypto("my-secret")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt([]byte("hello elyra"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.Decrypt(enc)
	if err != nil || string(plain) != "hello elyra" {
		t.Fatalf("roundtrip = %q err=%v", plain, err)
	}

	legacy := sha256.Sum256([]byte("my-secret"))
	legacyCrypto := &AESCrypto{key: legacy[:]}
	legacyEnc, err := legacyCrypto.Encrypt([]byte("legacy blob"))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := c.Decrypt(legacyEnc)
	if err != nil || string(decoded) != "legacy blob" {
		t.Fatalf("legacy decrypt = %q err=%v", decoded, err)
	}
}
