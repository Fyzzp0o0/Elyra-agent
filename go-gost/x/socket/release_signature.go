package socket

// AGENT-009 互指注释:本文件内嵌的 Ed25519 验签公钥与 install.sh 的
// RELEASE_SIGNING_PUBLIC_KEY_PEM 是同一把——两处改动必须同步
// (install.sh 为启动关键路径,保留 bash 双实现)。

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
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

// releaseSigningPublicKey returns the baked-in release Ed25519 public key.
// It is a var so tests can substitute a freshly generated key pair.
var releaseSigningPublicKey = func() ed25519.PublicKey {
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

// VerifyReleaseFiles verifies that the Ed25519 signature in sigPath covers
// the exact bytes of the checksum file at checksumPath, against the baked-in
// release public key. Any failure (missing files, unreadable files, failed
// signature verification) is returned as an error.
//
// This is the contract used by the main module's -verify-release-signature
// flag and by install.sh fallback verification; the signature must not
// change.
func VerifyReleaseFiles(checksumPath, sigPath string) error {
	checksumBody, err := os.ReadFile(checksumPath)
	if err != nil {
		return fmt.Errorf("读取校验和文件 %s 失败: %w", checksumPath, err)
	}
	sigBody, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("读取签名文件 %s 失败: %w", sigPath, err)
	}
	if len(releaseSigningPublicKey()) == 0 {
		return fmt.Errorf("发布物签名验证失败: 公钥解析失败")
	}
	if !verifyReleaseSignature(checksumBody, sigBody) {
		return fmt.Errorf("发布物签名验证失败: 资产可能被篡改")
	}
	return nil
}
