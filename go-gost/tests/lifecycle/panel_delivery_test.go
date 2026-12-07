//go:build linux || darwin

package lifecycle_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestPanelDeliverySurfaceApplies mirrors the panel's typical delivery set —
// chains (connector relay + dialer elyrax), tcp/udp forward services, an
// elyrax relay service and traffic/conn limiters — and asserts the trimmed
// agent still parses, registers and runs every piece. It guards the GOST
// protocol-surface trim against regressions in the panel contract.
func TestPanelDeliverySurfaceApplies(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the real agent")
	}
	binary := filepath.Join(t.TempDir(), "gost")
	build := exec.Command("go", "build", "-o", binary, "../..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	dir := t.TempDir()

	const secretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const route = "rule-1"

	tcpA, udpA, elyA := addresses(t, 3)[0], addresses(t, 3)[1], addresses(t, 3)[2]

	type command struct {
		id   string
		typ  string
		data any
	}
	cmds := []command{
		{
			id:  "chain-1",
			typ: "AddChains",
			data: map[string]any{
				"name": "chains_1",
				"hops": []any{map[string]any{
					"name": "hop_1",
					"nodes": []any{map[string]any{
						"name": "node_1",
						"addr": "127.0.0.1:19999",
						"connector": map[string]any{
							"type": "relay",
						},
						"dialer": map[string]any{
							"type": "elyrax",
							"metadata": map[string]any{
								"elyrax.secret": secretHex,
								"elyrax.route":  route,
								"kcp":           true,
								"elyrax.shape":  true,
							},
						},
					}},
					"selector": map[string]any{
						"strategy":    "round",
						"maxFails":    1,
						"failTimeout": int64(600000000000), // 面板隧道链下发的是纳秒整数(与 tunnel_runtime.go 一致)
					},
				}},
			},
		},
		{
			id:  "svc-tcp",
			typ: "AddService",
			data: []any{map[string]any{
				"name":     "fwd_tcp",
				"addr":     tcpA,
				"handler":  map[string]any{"type": "tcp"},
				"listener": map[string]any{"type": "tcp"},
			}},
		},
		{
			id:  "svc-udp",
			typ: "AddService",
			data: []any{map[string]any{
				"name":    "fwd_udp",
				"addr":    udpA,
				"handler": map[string]any{"type": "udp"},
				"listener": map[string]any{
					"type": "udp",
					"metadata": map[string]any{
						"keepAlive": true,
						"ttl":       "30s",
					},
				},
			}},
		},
		{
			id:  "svc-ely",
			typ: "AddService",
			data: []any{map[string]any{
				"name": "ely_in",
				"addr": elyA,
				"handler": map[string]any{
					"type": "relay",
					"metadata": map[string]any{
						"elyrax.secret": secretHex,
						"elyrax.route":  route,
					},
				},
				"listener": map[string]any{
					"type": "elyrax",
					"metadata": map[string]any{
						"elyrax.secret": secretHex,
						"elyrax.route":  route,
						"kcp":           true,
						"elyrax.shape":  true,
					},
				},
			}},
		},
		{
			id:   "limiter-t",
			typ:  "AddLimiters",
			data: map[string]any{"name": "tl1", "limits": []string{"1MB 1MB"}},
		},
		{
			id:   "limiter-c",
			typ:  "AddCLimiters",
			data: map[string]any{"name": "cl1", "limits": []string{"100"}},
		},
	}
	want := map[string]bool{}
	for _, c := range cmds {
		want[c.id] = true
	}

	wsReady := make(chan struct{})
	responses := make(chan map[string]any, len(cmds))
	var ready sync.Once
	upgrader := websocket.Upgrader{}
	panel := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/system-info" {
			w.Write([]byte("ok"))
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		ready.Do(func() { close(wsReady) })
		for _, cmd := range cmds {
			if err := c.WriteJSON(map[string]any{"type": cmd.typ, "requestId": cmd.id, "data": cmd.data}); err != nil {
				return
			}
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return
			}
			_, payload, err := c.ReadMessage()
			if err != nil {
				return
			}
			env := decodeResponse(t, payload)
			if env != nil && want[asString(env["requestId"])] {
				responses <- env
			}
		}
	}))
	panel.Start()
	defer panel.Close()

	writeJSON(t, filepath.Join(dir, "config.json"), map[string]any{
		"addr": panel.URL, "secret": "audit-secret", "http": 1, "tls": 1, "socks": 1,
	})
	writeJSON(t, filepath.Join(dir, "gost.json"), map[string]any{"services": []any{}})

	logPath := filepath.Join(dir, "agent.log")
	logfile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logfile.Close()

	ctx := t.Context()
	agent := exec.CommandContext(ctx, binary)
	agent.Dir, agent.Stdout, agent.Stderr = dir, logfile, logfile
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- agent.Wait() }()
	defer func() {
		agent.Process.Kill()
		if t.Failed() {
			b, _ := os.ReadFile(logPath)
			t.Logf("agent log:\n%s", b)
		}
	}()

	select {
	case <-wsReady:
	case <-time.After(15 * time.Second):
		t.Fatal("agent did not connect to the panel")
	}

	got := map[string]map[string]any{}
	for len(got) < len(cmds) {
		select {
		case env := <-responses:
			got[asString(env["requestId"])] = env
		case err := <-exited:
			t.Fatalf("agent exited before finishing delivery: %v", err)
		case <-time.After(20 * time.Second):
			t.Fatalf("missing responses, got %d/%d: %v", len(got), len(cmds), got)
		}
	}
	for id, env := range got {
		if env["success"] != true {
			t.Fatalf("%s failed: %v", id, env)
		}
	}

	await(t, "tcp forward listener", func() bool { return listening(tcpA) })
	await(t, "elyrax relay listener", func() bool { return listening(elyA) })

	saved, err := os.ReadFile(filepath.Join(dir, "gost.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"fwd_tcp", "fwd_udp", "ely_in", "chains_1", "tl1", "cl1"} {
		if !strings.Contains(string(saved), marker) {
			t.Fatalf("persisted config missing %q:\n%s", marker, saved)
		}
	}

	if err := agent.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop")
	}
	if listening(tcpA) || listening(elyA) {
		t.Fatal("shutdown left listeners open")
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
