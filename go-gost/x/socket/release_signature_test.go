package socket

import (
	"crypto/ed25519"
	"testing"
)

func TestVerifyReleaseSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("abc123  gost-amd64\n")
	// 用其他密钥签名 → 拒绝
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	bad := ed25519.Sign(otherPriv, body)
	if verifyReleaseSignature(body, bad) {
		t.Fatal("signature from wrong key must be rejected")
	}
	// 篡改正文 → 拒绝
	good := ed25519.Sign(priv, body)
	if verifyReleaseSignature(append([]byte{}, body[:len(body)-1]...), good) {
		t.Fatal("tampered checksum must be rejected")
	}
	// 内置公钥自检:签名用内置公钥的私钥不在此,至少验证解析成功
	if len(releaseSigningPublicKey()) != ed25519.PublicKeySize {
		t.Fatalf("embedded public key not parsed: %v", releaseSigningPublicKey())
	}
	_ = pub
}
