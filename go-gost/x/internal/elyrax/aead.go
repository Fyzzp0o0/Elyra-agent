package elyrax

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
)

func newAEADErr(key [keySize]byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key[:])
}
