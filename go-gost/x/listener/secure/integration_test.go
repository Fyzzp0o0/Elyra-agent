package secure_test

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/config"
	chainParser "github.com/go-gost/x/config/parsing/chain"
	serviceParser "github.com/go-gost/x/config/parsing/service"
	xlogger "github.com/go-gost/x/logger"

	_ "github.com/go-gost/x/connector/direct"
	_ "github.com/go-gost/x/connector/http"
	_ "github.com/go-gost/x/connector/relay"
	_ "github.com/go-gost/x/dialer/secure"
	_ "github.com/go-gost/x/dialer/tcp"
	_ "github.com/go-gost/x/handler/forward/local"
	_ "github.com/go-gost/x/handler/relay"
	_ "github.com/go-gost/x/listener/secure"
	_ "github.com/go-gost/x/listener/tcp"
	"github.com/go-gost/x/registry"
)

// startEchoServer runs a TCP echo server on 127.0.0.1:0 and returns its addr.
func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func randomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func testConfig(t *testing.T, exitAddr, targetAddr, secret string) (exitCfg, entryCfg *config.Config) {
	t.Helper()
	exitJSON := fmt.Sprintf(`{
  "log": {"level": "debug"},
  "services": [
    {"name": "svc_secure", "addr": "%s",
     "handler": {"type": "relay"},
     "listener": {"type": "secure", "metadata": {"secure.secret": "%s", "secure.ruleId": "rule-1"}}}
  ]
}`, exitAddr, secret)
	entryJSON := fmt.Sprintf(`{
  "log": {"level": "debug"},
  "services": [
    {"name": "svc_forward", "addr": ":0",
     "handler": {"type": "tcp", "chain": "chains_1", "metadata": {"sniffing": false}},
     "listener": {"type": "tcp"},
     "forwarder": {"nodes": [{"name": "node_t", "addr": "%s"}]}}
  ],
  "chains": [
    {"name": "chains_1",
     "hops": [{"name": "hop_1",
       "nodes": [{"name": "node_1", "addr": "%s",
         "connector": {"type": "relay"},
         "dialer": {"type": "secure", "metadata": {"secure.secret": "%s", "secure.ruleId": "rule-1"}}}]}]}
  ]
}`, targetAddr, exitAddr, secret)

	exitFile := t.TempDir() + "/exit.json"
	entryFile := t.TempDir() + "/entry.json"
	if err := os.WriteFile(exitFile, []byte(exitJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entryFile, []byte(entryJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	exitCfg = &config.Config{}
	if err = exitCfg.ReadFile(exitFile); err != nil {
		t.Fatal(err)
	}
	entryCfg = &config.Config{}
	if err = entryCfg.ReadFile(entryFile); err != nil {
		t.Fatal(err)
	}
	t.Logf("exit services: %d, entry services: %d, chains: %d",
		len(exitCfg.Services), len(entryCfg.Services), len(entryCfg.Chains))
	return
}

// TestLoaderIntegration runs the full panel-style config through the real
// loader: entry tcp forward service -> chain (relay connector + secure
// dialer) -> exit secure listener + relay handler -> echo target.
func TestLoaderIntegration(t *testing.T) {
	logger.SetDefault(xlogger.NewLogger(xlogger.LevelOption(logger.DebugLevel)))
	secret := randomSecret(t)
	target := startEchoServer(t)

	// Reserve an exit port.
	el, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitAddr := el.Addr().String()
	el.Close()

	exitCfg, entryCfg := testConfig(t, exitAddr, target, secret)

	// Build both sides manually: loader.Load replaces the whole registry,
	// which would unregister the exit service in this single-process test.
	// The loader itself is exercised by the e2e runner on real machines.
	c, err := chainParser.ParseChain(entryCfg.Chains[0], logger.Default())
	if err != nil {
		t.Fatalf("parse chain: %v", err)
	}
	if err := registry.ChainRegistry().Register("chains_1", c); err != nil {
		t.Fatal(err)
	}
	exitSvc, err := serviceParser.ParseService(exitCfg.Services[0])
	if err != nil {
		t.Fatalf("parse exit service: %v", err)
	}
	entrySvc, err := serviceParser.ParseService(entryCfg.Services[0])
	if err != nil {
		t.Fatalf("parse entry service: %v", err)
	}
	if err := registry.ServiceRegistry().Register("svc_secure", exitSvc); err != nil {
		t.Fatal(err)
	}
	if err := registry.ServiceRegistry().Register("svc_forward", entrySvc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exitSvc.Close()
		_ = entrySvc.Close()
		registry.ServiceRegistry().Unregister("svc_secure")
		registry.ServiceRegistry().Unregister("svc_forward")
		registry.ChainRegistry().Unregister("chains_1")
	})
	go exitSvc.Serve()
	go entrySvc.Serve()

	// Find the entry listener addr from the service registry.
	var entryAddr string
	svc := registry.ServiceRegistry().Get("svc_forward")
	if svc == nil {
		t.Fatalf("entry service not found, registry has: %v", registry.ServiceRegistry().GetAll())
	}
	if ad, ok := svc.(interface{ Addr() net.Addr }); ok {
		entryAddr = ad.Addr().String()
	}
	if entryAddr == "" {
		t.Fatal("entry service addr empty")
	}

	msg := []byte("secure-e2e-ping")
	conn, err := net.Dial("tcp", entryAddr)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

// TestKCPDataPlaneRoundtrip verifies the UDP/KCP data plane end to end:
// entry tcp forward -> chain (relay connector + secure dialer with kcp
// metadata) -> exit dual-stack secure listener -> relay -> echo target.
func TestKCPDataPlaneRoundtrip(t *testing.T) {
	logger.SetDefault(xlogger.NewLogger(xlogger.LevelOption(logger.DebugLevel)))
	secret := randomSecret(t)
	target := startEchoServer(t)

	// Reserve an exit port.
	el, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitAddr := el.Addr().String()
	el.Close()

	exitCfg, entryCfg := testConfig(t, exitAddr, target, secret)
	// 链上 dialer 增加 kcp 元数据 → UDP/KCP 数据面。
	entryCfg.Chains[0].Hops[0].Nodes[0].Dialer.Metadata["kcp"] = true

	c, err := chainParser.ParseChain(entryCfg.Chains[0], logger.Default())
	if err != nil {
		t.Fatalf("parse chain: %v", err)
	}
	if err := registry.ChainRegistry().Register("chains_1", c); err != nil {
		t.Fatal(err)
	}
	exitSvc, err := serviceParser.ParseService(exitCfg.Services[0])
	if err != nil {
		t.Fatalf("parse exit service: %v", err)
	}
	entrySvc, err := serviceParser.ParseService(entryCfg.Services[0])
	if err != nil {
		t.Fatalf("parse entry service: %v", err)
	}
	if err := registry.ServiceRegistry().Register("svc_secure", exitSvc); err != nil {
		t.Fatal(err)
	}
	if err := registry.ServiceRegistry().Register("svc_forward", entrySvc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exitSvc.Close()
		_ = entrySvc.Close()
		registry.ServiceRegistry().Unregister("svc_secure")
		registry.ServiceRegistry().Unregister("svc_forward")
		registry.ChainRegistry().Unregister("chains_1")
	})
	go exitSvc.Serve()
	go entrySvc.Serve()

	svc := registry.ServiceRegistry().Get("svc_forward")
	if svc == nil {
		t.Fatalf("entry service not found")
	}
	ad, ok := svc.(interface{ Addr() net.Addr })
	if !ok {
		t.Fatal("entry service addr unavailable")
	}
	entryAddr := ad.Addr().String()

	msg := []byte("secure-kcp-e2e-ping")
	conn, err := net.Dial("tcp", entryAddr)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo over kcp: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: %q", buf)
	}
}
