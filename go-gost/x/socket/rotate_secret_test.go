package socket

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestHandleRotateSecretPersistsAndSwaps: RotateSecret 命令应持久化新
// 密钥、清除 bootstrap 并切换会话密钥。
func TestHandleRotateSecretPersistsAndSwaps(t *testing.T) {
	dir := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	cfg := map[string]interface{}{
		"addr":      "panel.example.com:443",
		"secret":    "old-secret",
		"bootstrap": "tok-1",
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile("config.json", raw, 0o600); err != nil {
		t.Fatal(err)
	}

	w := NewWebSocketReporter("wss://panel.example.com:443", "old-secret")
	if err := w.handleRotateSecret(map[string]interface{}{"secret": "new-secret-123"}); err != nil {
		t.Fatal(err)
	}
	// 立即生效
	if w.secret != "new-secret-123" {
		t.Fatalf("session secret not swapped: %q", w.secret)
	}
	if w.bootstrap != "" {
		t.Fatalf("bootstrap must be cleared, got %q", w.bootstrap)
	}

	time.Sleep(100 * time.Millisecond)
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]interface{}
	_ = json.Unmarshal(b, &persisted)
	if persisted["secret"] != "new-secret-123" {
		t.Fatalf("config secret not persisted: %v", persisted)
	}
	if _, ok := persisted["bootstrap"]; ok {
		t.Fatalf("bootstrap still in config: %v", persisted)
	}

	// 空密钥拒绝
	if err := w.handleRotateSecret(map[string]interface{}{"secret": "  "}); err == nil {
		t.Fatal("empty secret must be rejected")
	}
}
