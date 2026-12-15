package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyEnvConfigInvalidEnvDoesNotTouchFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	original := []byte(`{"addr":"panel.example.com:6365","secret":"saved-secret","http":1,"tls":0,"socks":0}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ELYRA_AGENT_ADDR", "not-a-hostport")
	t.Setenv("ELYRA_AGENT_SECRET", "")
	if err := ApplyEnvConfig(path); err == nil {
		t.Fatal("ApplyEnvConfig() = nil, want error")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatalf("file modified by failed apply: %q", after)
	}
}

func TestApplyEnvConfigInvalidMergedFieldsRejectedWithoutWrite(t *testing.T) {
	// env 合并后 http=2(存量脏值)必须拒绝且不写盘。
	path := filepath.Join(t.TempDir(), "config.json")
	original := []byte(`{"addr":"panel.example.com:6365","secret":"s","http":2}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ELYRA_AGENT_ADDR", "new.example.com:6365")
	t.Setenv("ELYRA_AGENT_SECRET", "new-secret")
	if err := ApplyEnvConfig(path); err == nil {
		t.Fatal("ApplyEnvConfig() = nil, want error")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatalf("file modified by failed apply: %q", after)
	}
}

func TestApplyEnvConfigInvalidEnvCreatesNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("ELYRA_AGENT_ADDR", "not-a-hostport")
	t.Setenv("ELYRA_AGENT_SECRET", "s")
	if err := ApplyEnvConfig(path); err == nil {
		t.Fatal("ApplyEnvConfig() = nil, want error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file must not be created on invalid env config")
	}
}

func TestApplyEnvConfigWritesValidAtomicConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("ELYRA_AGENT_ADDR", "ws://panel.example.com:6365")
	t.Setenv("ELYRA_AGENT_SECRET", "node-secret")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 600", fi.Mode().Perm())
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "ws://panel.example.com:6365" || cfg.Secret != "node-secret" {
		t.Fatalf("config = %+v", cfg)
	}
	// 完整 JSON,无截断。
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("written file is not valid JSON: %v\n%s", err, data)
	}
	if raw["addr"] != "ws://panel.example.com:6365" || raw["secret"] != "node-secret" {
		t.Fatalf("raw = %v", raw)
	}
}

func TestApplyEnvConfigMergesSecretIntoExistingValidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	original := []byte(`{"addr":"panel.example.com:6365","secret":"old","http":1,"tls":0,"socks":0,"backup_addrs":["b1.example.com:6365"]}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ELYRA_AGENT_ADDR", "")
	t.Setenv("ELYRA_AGENT_SECRET", "new-secret")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "panel.example.com:6365" || cfg.Secret != "new-secret" || cfg.Http != 1 || cfg.Tls != 0 || cfg.Socks != 0 {
		t.Fatalf("config = %+v", cfg)
	}
	if len(cfg.BackupAddrs) != 1 || cfg.BackupAddrs[0] != "b1.example.com:6365" {
		t.Fatalf("BackupAddrs = %v", cfg.BackupAddrs)
	}
}

func TestApplyEnvConfigEmptyEnvIsNoop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("ELYRA_AGENT_ADDR", "")
	t.Setenv("ELYRA_AGENT_SECRET", "")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file must not be created when env is empty")
	}
}
