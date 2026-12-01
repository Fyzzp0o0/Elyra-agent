package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"github.com/xtaci/kcp-go/v5"
	"golang.org/x/crypto/chacha20"
)

// kcpBlockCrypt implements kcp-go's BlockCrypt contract for the Secure /
// SecureX UDP data plane.
//
// kcp-go contract (see kcp-go crypt.go): the input block carries a 16-byte
// per-packet nonce header followed by a CRC and the payload, and the block
// length must be preserved exactly (no expansion) — the buffer slices are
// fixed-size and the tail is copied verbatim. An AEAD with a 16-byte tag
// cannot satisfy that contract, so segment-level confidentiality uses the
// stream mode of the same AEAD construction:
//
//	Secure  → AES-128-CTR (key = secret[:16], IV = per-packet nonce)
//	SecureX → ChaCha20     (key = secret 32B,   nonce = per-packet nonce)
//
// The nonce header stays in place and only the remainder is XORed. The
// framed-AEAD layer above provides integrity, exactly like the TCP path.
type kcpBlockCrypt struct {
	newStream func(nonce []byte) (cipher.Stream, error)
}

// NewKCPBlockCrypt builds the segment-level cipher for the UDP/KCP data
// plane using the same secret derivation as the stream codec.
func NewKCPBlockCrypt(protocol string, secret []byte) (kcp.BlockCrypt, error) {
	switch protocol {
	case ProtocolSecure:
		block, err := aes.NewCipher(secret[:16])
		if err != nil {
			return nil, err
		}
		return &kcpBlockCrypt{newStream: func(nonce []byte) (cipher.Stream, error) {
			if len(nonce) < aes.BlockSize {
				return nil, fmt.Errorf("secure: kcp nonce too short: %d", len(nonce))
			}
			return cipher.NewCTR(block, nonce[:aes.BlockSize]), nil
		}}, nil
	case ProtocolSecureX:
		key := make([]byte, chacha20.KeySize)
		copy(key, secret)
		return &kcpBlockCrypt{newStream: func(nonce []byte) (cipher.Stream, error) {
			if len(nonce) < chacha20.NonceSize {
				return nil, fmt.Errorf("secure: kcp nonce too short: %d", len(nonce))
			}
			return chacha20.NewUnauthenticatedCipher(key, nonce[:chacha20.NonceSize])
		}}, nil
	default:
		return nil, fmt.Errorf("secure: unsupported protocol %q", protocol)
	}
}

func (c *kcpBlockCrypt) Encrypt(dst, src []byte) {
	if len(src) < kcpNonceHeaderSize {
		copy(dst, src)
		return
	}
	copy(dst, src)
	stream, err := c.newStream(src[:kcpNonceHeaderSize])
	if err != nil {
		return
	}
	stream.XORKeyStream(dst[kcpNonceHeaderSize:], src[kcpNonceHeaderSize:])
}

func (c *kcpBlockCrypt) Decrypt(dst, src []byte) {
	c.Encrypt(dst, src) // CTR/XOR 自反:加解密同构
}

// kcpNonceHeaderSize is the per-packet nonce header length kcp-go writes
// before invoking the block crypt.
const kcpNonceHeaderSize = 16
