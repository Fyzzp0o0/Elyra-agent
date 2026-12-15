package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentConfigRequiresPanelAddress(t *testing.T) {
	for _, raw := range []string{`{}`, `{"addr":""}`, `{"addr":" \t\n ","secret":"node-secret"}`} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "ELYRA_AGENT_ADDR") {
			t.Fatalf("config %s: error = %v", raw, err)
		}
	}
}

func TestAgentEnvBootstrapsDockerConfig(t *testing.T) {
	for _, name := range []string{"ELYRA_AGENT_ADDR", "ELYRA_AGENT_SECRET", "ELYRA_AGENT_ADDR", "ELYRA_AGENT_SECRET"} {
		t.Setenv(name, "")
	}
	t.Setenv("ELYRA_AGENT_ADDR", "panel.example.com:6365")
	t.Setenv("ELYRA_AGENT_SECRET", "node-secret")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "panel.example.com:6365" || cfg.Secret != "node-secret" {
		t.Fatalf("configuration = %+v", cfg)
	}
}

func TestAgentIdentityEnvPreservesSavedConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// http/tls/socks 与 addr 必须满足 Validate(0/1 开关 + host:port);
	// 旧夹具值(端口数字、非 host:port 串)在新校验规则下属非法配置。
	if err := os.WriteFile(path, []byte(`{"addr":"saved.example.com:6365","secret":"saved-secret","http":1,"tls":0,"socks":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ELYRA_AGENT_ADDR", "legacy.example.com:6365")
	t.Setenv("ELYRA_AGENT_SECRET", "legacy-secret")
	t.Setenv("ELYRA_AGENT_ADDR", "canonical.example.com:6365")
	t.Setenv("ELYRA_AGENT_SECRET", "canonical-secret")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "canonical.example.com:6365" || cfg.Secret != "canonical-secret" || cfg.Http != 1 || cfg.Tls != 0 || cfg.Socks != 1 {
		t.Fatalf("configuration = %+v", cfg)
	}
	t.Setenv("ELYRA_AGENT_ADDR", "")
	t.Setenv("ELYRA_AGENT_SECRET", "")
	if err := ApplyEnvConfig(path); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(data) {
		t.Fatal("explicitly empty new variables unexpectedly reused legacy values")
	}
}
