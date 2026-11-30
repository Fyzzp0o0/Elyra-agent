package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Protocol names used to select the AEAD construction.
const (
	ProtocolSecure  = "secure"
	ProtocolSecureX = "securex"
)

// AEADFromSecret builds the AEAD for a tunnel protocol from its secret.
// Verified key handling (docs/p0-protocol-verification.md): zero
// derivation — secure uses AES-128-GCM with the first 16 bytes, securex
// uses ChaCha20-Poly1305 with 32 bytes.
func AEADFromSecret(protocol string, secret []byte) (cipher.AEAD, error) {
	switch protocol {
	case ProtocolSecure:
		if len(secret) < 16 {
			return nil, fmt.Errorf("secure: secret too short: %d bytes (need >= 16)", len(secret))
		}
		block, err := aes.NewCipher(secret[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case ProtocolSecureX:
		if len(secret) < 32 {
			return nil, fmt.Errorf("securex: secret too short: %d bytes (need >= 32)", len(secret))
		}
		return chacha20poly1305.New(secret[:32])
	default:
		return nil, fmt.Errorf("secure: unknown protocol %q", protocol)
	}
}
