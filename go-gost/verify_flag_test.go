package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-gost/x/socket"
)

func writeSignatureFixture(t *testing.T, checksum, sig []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	checksumPath := filepath.Join(dir, "release.sha256")
	sigPath := filepath.Join(dir, "release.sha256.sig")
	if err := os.WriteFile(checksumPath, checksum, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return checksumPath, sigPath
}

// injectVerifier 用真实 Ed25519 密钥对的校验函数替换 flag 验证后端,
// 使 -verify-release-signature 的逻辑(文件透传/退出码/错误传播)可测。
func injectVerifier(t *testing.T, verifier func(string, string) error) {
	t.Helper()
	old := verifyReleaseFiles
	verifyReleaseFiles = verifier
	t.Cleanup(func() { verifyReleaseFiles = old })
}

func TestRunVerifyReleaseSignatureAcceptsValidSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	checksum := []byte("e3b0c44298fc1c149afbf4c8996fb924  Elyra-Agent-linux-amd64\n")
	checksumPath, sigPath := writeSignatureFixture(t, checksum, ed25519.Sign(priv, checksum))

	injectVerifier(t, func(cp, sp string) error {
		body, err := os.ReadFile(cp)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		if !ed25519.Verify(pub, body, sig) {
			return errors.New("invalid signature")
		}
		return nil
	})

	if code := runVerifyReleaseSignature(checksumPath, sigPath); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}

func TestRunVerifyReleaseSignatureRejectsTamperedChecksum(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	checksum := []byte("abc123  Elyra-Agent-linux-amd64\n")
	checksumPath, sigPath := writeSignatureFixture(t, checksum, ed25519.Sign(priv, checksum))
	// 篡改 .sha256 正文。
	if err := os.WriteFile(checksumPath, []byte("abc124  Elyra-Agent-linux-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	injectVerifier(t, func(cp, sp string) error {
		body, err := os.ReadFile(cp)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		if !ed25519.Verify(pub, body, sig) {
			return errors.New("invalid signature")
		}
		return nil
	})

	if code := runVerifyReleaseSignature(checksumPath, sigPath); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

func TestRunVerifyReleaseSignaturePropagatesVerifierError(t *testing.T) {
	checksumPath, sigPath := writeSignatureFixture(t, []byte("x"), []byte("y"))
	injectVerifier(t, func(cp, sp string) error { return errors.New("boom") })
	if code := runVerifyReleaseSignature(checksumPath, sigPath); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

func TestSocketVerifyReleaseFilesRejectsForeignSignature(t *testing.T) {
	// 直接调用真实的 x/socket.VerifyReleaseFiles:测试内生成的密钥对不是
	// 发布密钥,签名必须被拒绝(伪造/篡改路径)。
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	checksum := []byte("abc123  Elyra-Agent-linux-amd64\n")
	checksumPath, sigPath := writeSignatureFixture(t, checksum, ed25519.Sign(priv, checksum))
	if err := socket.VerifyReleaseFiles(checksumPath, sigPath); err == nil {
		t.Fatal("VerifyReleaseFiles() = nil, foreign-key signature must be rejected")
	}
}

func TestSocketVerifyReleaseFilesRejectsMissingFiles(t *testing.T) {
	dir := t.TempDir()
	if err := socket.VerifyReleaseFiles(filepath.Join(dir, "missing.sha256"), filepath.Join(dir, "missing.sig")); err == nil {
		t.Fatal("VerifyReleaseFiles() = nil, want error for missing files")
	}
}
