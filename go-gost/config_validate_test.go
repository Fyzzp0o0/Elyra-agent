package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestConfigValidateValidMatrix(t *testing.T) {
	cases := []struct {
		name   string
		config *Config
	}{
		{"plain host:port", &Config{Addr: "panel.example.com:6365", Secret: "s"}},
		{"ws prefix", &Config{Addr: "ws://panel.example.com:6365", Secret: "s", Http: 1}},
		{"wss prefix", &Config{Addr: "wss://panel.example.com:443", Secret: "s", Tls: 1}},
		{"http prefix", &Config{Addr: "http://panel.example.com:80", Secret: "s", Http: 1}},
		{"https prefix", &Config{Addr: "https://panel.example.com:443", Bootstrap: "boot"}},
		{"uppercase scheme", &Config{Addr: "WS://panel.example.com:6365", Secret: "s"}},
		{"ipv6", &Config{Addr: "[::1]:443", Secret: "s", Socks: 1}},
		{"legacy http=0 only secret", &Config{Addr: "127.0.0.1:8080", Secret: "s", Http: 0}},
		{"bootstrap only", &Config{Addr: "127.0.0.1:8080", Bootstrap: "boot"}},
		{"all flags on", &Config{Addr: "panel.example.com:6365", Secret: "s", Http: 1, Tls: 1, Socks: 1}},
		{"backup valid with prefixes", &Config{Addr: "panel.example.com:6365", Secret: "s", BackupAddrs: []string{"ws://b1.example.com:6365", "b2.example.com:6365"}}},
		{"whitespace trimmed", &Config{Addr: "  panel.example.com:6365 ", Secret: " s ", Bootstrap: " b "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.config.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestConfigValidateInvalidMatrix(t *testing.T) {
	cases := []struct {
		name    string
		config  *Config
		errPart string
	}{
		{"empty addr", &Config{Secret: "s"}, "addr"},
		{"whitespace addr", &Config{Addr: " \t\n ", Secret: "s"}, "ELYRA_AGENT_ADDR"},
		{"addr without port", &Config{Addr: "panel.example.com", Secret: "s"}, "addr"},
		{"addr port zero", &Config{Addr: "panel.example.com:0", Secret: "s"}, "addr"},
		{"addr port too big", &Config{Addr: "panel.example.com:70000", Secret: "s"}, "addr"},
		{"addr port not a number", &Config{Addr: "panel.example.com:http", Secret: "s"}, "addr"},
		{"addr ipv6 without brackets", &Config{Addr: "::1:443", Secret: "s"}, "addr"},
		{"http=2", &Config{Addr: "panel.example.com:6365", Secret: "s", Http: 2}, "http 必须为 0 或 1"},
		{"http=-1", &Config{Addr: "panel.example.com:6365", Secret: "s", Http: -1}, "http 必须为 0 或 1"},
		{"tls=2", &Config{Addr: "panel.example.com:6365", Secret: "s", Tls: 2}, "tls 必须为 0 或 1"},
		{"socks=2", &Config{Addr: "panel.example.com:6365", Secret: "s", Socks: 2}, "socks 必须为 0 或 1"},
		{"secret and bootstrap both empty", &Config{Addr: "panel.example.com:6365"}, "secret"},
		{"secret and bootstrap whitespace only", &Config{Addr: "panel.example.com:6365", Secret: "  ", Bootstrap: "\t"}, "secret"},
		{"backup invalid entry", &Config{Addr: "panel.example.com:6365", Secret: "s", BackupAddrs: []string{"not-a-hostport"}}, "backup_addrs"},
		{"backup port out of range", &Config{Addr: "panel.example.com:6365", Secret: "s", BackupAddrs: []string{"b.example.com:70000"}}, "backup_addrs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.Validate()
			if err == nil {
				t.Fatal("Validate() = nil, want error")
			}
			if !strings.Contains(err.Error(), tc.errPart) {
				t.Fatalf("Validate() error = %q, want it to contain %q", err, tc.errPart)
			}
		})
	}
}

func TestConfigValidateTrimsSecretBootstrapAndAddr(t *testing.T) {
	cfg := &Config{
		Addr:      " ws://panel.example.com:6365 ",
		Secret:    "  node-secret  ",
		Bootstrap: "\tbootstrap-token\n",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "ws://panel.example.com:6365" || cfg.Secret != "node-secret" || cfg.Bootstrap != "bootstrap-token" {
		t.Fatalf("configuration = %+v", cfg)
	}
}

func TestConfigValidateBackupAddrsNormalized(t *testing.T) {
	cfg := &Config{
		Addr:   "ws://panel.example.com:6365",
		Secret: "s",
		BackupAddrs: []string{
			"panel.example.com:6365",       // 等于主 addr(前缀剥离后) → 剔除
			"wss://panel.example.com:6365", // 同上 → 剔除
			"b1.example.com:6365",
			"ws://b1.example.com:6365", // 重复(前缀剥离后) → 去重
			" b2.example.com:6365 ",    // 保留并规范化
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{"b1.example.com:6365", "b2.example.com:6365"}
	if !reflect.DeepEqual(cfg.BackupAddrs, want) {
		t.Fatalf("BackupAddrs = %v, want %v", cfg.BackupAddrs, want)
	}
}

func TestConfigValidateIPv6BackupDedup(t *testing.T) {
	cfg := &Config{
		Addr:   "[::1]:443",
		Secret: "s",
		BackupAddrs: []string{
			"[::1]:443",  // 等于主 addr → 剔除
			"[::1]:8443", // 保留
			"[::1]:8443", // 去重
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{"[::1]:8443"}
	if !reflect.DeepEqual(cfg.BackupAddrs, want) {
		t.Fatalf("BackupAddrs = %v, want %v", cfg.BackupAddrs, want)
	}
}

func TestConfigValidateBackupEmptyEntriesAreRejected(t *testing.T) {
	cfg := &Config{
		Addr:        "panel.example.com:6365",
		Secret:      "s",
		BackupAddrs: []string{""},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "backup_addrs") {
		t.Fatalf("Validate() = %v, want backup_addrs error", err)
	}
}
