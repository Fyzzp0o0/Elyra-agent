package socket

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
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

// overrideReleaseSigningKey swaps the release public key getter for the
// duration of one test, so VerifyReleaseFiles can be exercised with a
// freshly generated key pair.
func overrideReleaseSigningKey(t *testing.T, pub ed25519.PublicKey) {
	t.Helper()
	orig := releaseSigningPublicKey
	releaseSigningPublicKey = func() ed25519.PublicKey { return pub }
	t.Cleanup(func() { releaseSigningPublicKey = orig })
}

func writeReleaseFixture(t *testing.T, dir string, priv ed25519.PrivateKey) (checksumPath, sigPath string, checksumBody []byte) {
	t.Helper()
	checksumBody = []byte("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  gost-amd64\n")
	checksumPath = filepath.Join(dir, "gost-amd64.sha256")
	sigPath = filepath.Join(dir, "gost-amd64.sha256.sig")
	if err := os.WriteFile(checksumPath, checksumBody, 0o644); err != nil {
		t.Fatalf("write checksum: %v", err)
	}
	if err := os.WriteFile(sigPath, ed25519.Sign(priv, checksumBody), 0o644); err != nil {
		t.Fatalf("write signature: %v", err)
	}
	return checksumPath, sigPath, checksumBody
}

func TestVerifyReleaseFilesPassesWithMatchingKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)

	checksumPath, sigPath, _ := writeReleaseFixture(t, t.TempDir(), priv)
	if err := VerifyReleaseFiles(checksumPath, sigPath); err != nil {
		t.Fatalf("expected verification to pass, got %v", err)
	}
}

func TestVerifyReleaseFilesRejectsTamperedChecksum(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)

	checksumPath, sigPath, _ := writeReleaseFixture(t, t.TempDir(), priv)
	// 篡改校验和原文(签名未变)
	if err := os.WriteFile(checksumPath, []byte("beefdead  gost-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = VerifyReleaseFiles(checksumPath, sigPath)
	if err == nil {
		t.Fatal("tampered checksum must be rejected")
	}
	if !strings.Contains(err.Error(), "发布物签名验证失败") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyReleaseFilesRejectsTamperedSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)

	checksumPath, sigPath, _ := writeReleaseFixture(t, t.TempDir(), priv)
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0xff
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	err = VerifyReleaseFiles(checksumPath, sigPath)
	if err == nil {
		t.Fatal("tampered signature must be rejected")
	}
	if !strings.Contains(err.Error(), "发布物签名验证失败") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyReleaseFilesRejectsWrongKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)

	checksumPath, sigPath, _ := writeReleaseFixture(t, t.TempDir(), otherPriv)
	err = VerifyReleaseFiles(checksumPath, sigPath)
	if err == nil {
		t.Fatal("signature from the wrong key must be rejected")
	}
	if !strings.Contains(err.Error(), "发布物签名验证失败") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyReleaseFilesMissingFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.sha256")

	err := VerifyReleaseFiles(missing, filepath.Join(dir, "missing.sig"))
	if err == nil {
		t.Fatal("missing checksum file must be rejected")
	}
	if !strings.Contains(err.Error(), "missing.sha256") {
		t.Fatalf("error must name the missing checksum file, got: %v", err)
	}

	checksumPath := filepath.Join(dir, "present.sha256")
	if err := os.WriteFile(checksumPath, []byte("abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = VerifyReleaseFiles(checksumPath, filepath.Join(dir, "missing.sig"))
	if err == nil {
		t.Fatal("missing signature file must be rejected")
	}
	if !strings.Contains(err.Error(), "missing.sig") {
		t.Fatalf("error must name the missing signature file, got: %v", err)
	}
}
