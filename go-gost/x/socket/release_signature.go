package socket

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"sync"
)

// releaseSigningPublicKeyPEM is the Ed25519 public key whose private
// counterpart signs every release asset checksum in CI. Upgrades refuse
// any asset whose signature does not verify against this key.
const releaseSigningPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAStTB41TikB91UEQ39HPIVjp7eDddpSiTsLqCYaSt8V4=
-----END PUBLIC KEY-----`

var (
	releasePubKeyOnce sync.Once
	releasePubKey     ed25519.PublicKey
)

func releaseSigningPublicKey() ed25519.PublicKey {
	releasePubKeyOnce.Do(func() {
		block, _ := pem.Decode([]byte(releaseSigningPublicKeyPEM))
		if block == nil {
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return
		}
		if k, ok := pub.(ed25519.PublicKey); ok {
			releasePubKey = k
		}
	})
	return releasePubKey
}

// verifyReleaseSignature checks an Ed25519 signature over the exact
// checksum-file bytes against the baked-in release public key.
func verifyReleaseSignature(checksumBody, sigBody []byte) bool {
	pub := releaseSigningPublicKey()
	if len(pub) == 0 {
		return false
	}
	return ed25519.Verify(pub, checksumBody, sigBody)
}
