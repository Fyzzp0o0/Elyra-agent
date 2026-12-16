package kernel

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeKernel prints its version, echoes the config path and then sleeps, or
// exits immediately when the config contains "crash".
const fakeKernel = `#!/bin/sh
if [ "$1" = "version" ]; then echo "Xray 9.9.9 (fake)"; exit 0; fi
echo "starting with $3"
if grep -q crash "$3"; then echo "config error"; exit 1; fi
exec sleep 300
`

func zipWith(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetMode(0o755)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func serveKernel(t *testing.T, payload []byte) (*httptest.Server, *int) {
	t.Helper()
	sum := sha256.Sum256(payload)
	downloads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Xray-linux-test.zip":
			downloads++
			_, _ = w.Write(payload)
		case "/Xray-linux-test.zip.dgst":
			fmt.Fprintf(w, "MD5= 00000000000000000000000000000000\nSHA2-256= %s\nSHA2-512= %s\n", hex.EncodeToString(sum[:]), strings.Repeat("ab", 64))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &downloads
}

func applyRequest(srv *httptest.Server, config string, enabled bool) ApplyRequest {
	return ApplyRequest{
		Type:    "xray",
		Version: "latest",
		Download: &Download{
			URL:         srv.URL + "/Xray-linux-{ARCH}.zip",
			ChecksumURL: srv.URL + "/Xray-linux-{ARCH}.zip.dgst",
			Archive:     "zip",
			BinName:     "xray",
			ArchMap:     map[string]string{runtime.GOARCH: "test"},
		},
		Files:   []File{{Name: "config.json", Content: config}},
		Args:    []string{"run", "-c", "{RUN_DIR}/config.json"},
		Hash:    hashString(config),
		Enabled: enabled,
		Ports:   []Port{{InboundID: 7, Port: 443, Network: "tcp"}, {InboundID: 8, Port: 8388, Network: "tcp,udp"}},
	}
}

func TestApplyValidation(t *testing.T) {
	m := NewManager(t.TempDir())
	base := ApplyRequest{Type: "xray", Version: "latest", Download: &Download{BinName: "xray", Archive: "zip"}}
	cases := map[string]func(r *ApplyRequest){
		"unknown type":  func(r *ApplyRequest) { r.Type = "gost" },
		"bad version":   func(r *ApplyRequest) { r.Version = "../../etc" },
		"file escape":   func(r *ApplyRequest) { r.Files = []File{{Name: "../x"}} },
		"bad bin name":  func(r *ApplyRequest) { r.Download.BinName = "a/b" },
		"bad archive":   func(r *ApplyRequest) { r.Download.Archive = "rar" },
		"bad port":      func(r *ApplyRequest) { r.Ports = []Port{{InboundID: 1, Port: 0}} },
		"no download":   func(r *ApplyRequest) { r.Download = nil },
		"hidden config": func(r *ApplyRequest) { r.Files = []File{{Name: ".."}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			d := *base.Download
			r.Download = &d
			mutate(&r)
			if _, err := m.Apply(r); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestParseChecksum(t *testing.T) {
	h := strings.Repeat("a1", 32)
	cases := map[string]string{
		h + "  Xray-linux-64.zip\n":                                         h,
		"MD5= d41d8cd98f00b204e9800998ecf8427e\nSHA2-256= " + h + "\n":      h,
		"SHA2-512= " + strings.Repeat("cd", 64) + "\nSHA2-256= " + h + "\n": h,
	}
	for in, want := range cases {
		if got, ok := parseChecksum(in); !ok || got != want {
			t.Fatalf("parseChecksum(%q) = %q %v", in, got, ok)
		}
	}
	if _, ok := parseChecksum("nothing"); ok {
		t.Fatal("expected no checksum")
	}
}

func TestProcessBackoffRestarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	logs := &logRing{}
	p := newProcess("/bin/sh", []string{"-c", "echo boom; exit 3"}, t.TempDir(), logs)
	p.start()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, restarts, _, _ := p.snapshot(); restarts >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.stop()
	_, _, restarts, lastErr, _ := p.snapshot()
	if restarts < 2 || !strings.Contains(lastErr, "exit status 3") {
		t.Fatalf("restarts=%d lastErr=%q", restarts, lastErr)
	}
	if !strings.Contains(strings.Join(logs.tail(0), "\n"), "boom") {
		t.Fatal("process output not captured")
	}
}

func TestApplyRejectsBadAllow(t *testing.T) {
	m := NewManager(t.TempDir())
	r := ApplyRequest{Type: "xray", Version: "latest", Download: &Download{BinName: "xray", Archive: "zip"},
		Ports: []Port{{InboundID: 1, Port: 443, Network: "tcp", Allow: []string{"1.2.3.4/32; drop"}}}}
	if _, err := m.Apply(r); err == nil || !strings.Contains(err.Error(), "白名单") {
		t.Fatalf("expected whitelist validation error, got %v", err)
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestInstallIntegrityRules(t *testing.T) {
	payload := []byte("#!/bin/sh\nexec sleep 300\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bin-test":
			_, _ = w.Write(payload)
		case "/sum-test":
			fmt.Fprintf(w, "sha256:%s  tool-1.2.3-test", sha(payload))
		case "/repos/o/r/releases/latest":
			fmt.Fprintf(w, `{"tag_name":"v1.2.3","assets":[{"name":"tool-1.2.3-test","digest":"sha256:%s","browser_download_url":"%s/bin-test"},{"name":"nodigest-1.2.3-test","browser_download_url":"x"}]}`, sha(payload), "http://"+r.Host)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = old }()
	arch := map[string]string{runtime.GOARCH: "test"}

	cases := []struct {
		name    string
		d       Download
		wantErr string
	}{
		{"pinned ok", Download{URL: srv.URL + "/bin-{ARCH}", Archive: "raw", BinName: "tool", ArchMap: arch, SHA256: map[string]string{"test": sha(payload)}}, ""},
		{"pinned mismatch", Download{URL: srv.URL + "/bin-{ARCH}", Archive: "raw", BinName: "tool", ArchMap: arch, SHA256: map[string]string{"test": strings.Repeat("0", 64)}}, "校验失败"},
		{"no checksum refused", Download{URL: srv.URL + "/bin-{ARCH}", Archive: "raw", BinName: "tool", ArchMap: arch}, "拒绝安装"},
		{"github digest", Download{URL: "{VERSION}", Archive: "raw", BinName: "tool", ArchMap: arch, GitHub: &GitHubRelease{Repo: "o/r", Asset: "tool-{VERSION}-{ARCH}"}}, ""},
		{"github without digest", Download{Archive: "raw", BinName: "tool", ArchMap: arch, GitHub: &GitHubRelease{Repo: "o/r", Asset: "nodigest-{VERSION}-{ARCH}"}}, "校验值"},
		{"github missing asset", Download{Archive: "raw", BinName: "tool", ArchMap: arch, GitHub: &GitHubRelease{Repo: "o/r", Asset: "missing-{ARCH}"}}, "没有文件"},
		{"checksum file independent ok", Download{URL: srv.URL + "/bin-{ARCH}", ChecksumURL: srv.URL + "/sum-{ARCH}", Archive: "raw", BinName: "tool", ArchMap: arch}, ""},
		{"checksum file conflicts payload digest", Download{URL: srv.URL + "/bin-{ARCH}", ChecksumURL: srv.URL + "/sum-{ARCH}", Archive: "raw", BinName: "tool", ArchMap: arch, SHA256: map[string]string{"test": strings.Repeat("0", 64)}}, "不一致"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bin")
			err := install(&tc.d, dir)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("install: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dir, "tool")); err != nil {
					t.Fatal("binary not installed")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error %q, got %v", tc.wantErr, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "tool")); err == nil {
				t.Fatal("failed install must not leave a binary")
			}
		})
	}
}

func TestLogRingStripsANSI(t *testing.T) {
	r := &logRing{}
	r.add("[stls-3] \x1b[2m2026-10-14T16:14:14Z\x1b[0m \x1b[31mERROR\x1b[0m bind failed")
	if got := r.tail(1)[0]; got != "[stls-3] 2026-10-14T16:14:14Z ERROR bind failed" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveGitHubThroughPanelMirror(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		fmt.Fprintf(w, `{"tag_name":"v1.0.0","assets":[{"name":"tool-1.0.0","digest":"sha256:%s","browser_download_url":"https://github.com/o/r/releases/download/v1.0.0/tool-1.0.0"}]}`, strings.Repeat("a", 64))
	}))
	defer srv.Close()

	mirror := srv.URL + "/api/v1/open_api/gh"
	url, _, err := resolveGitHub(context.Background(), &GitHubRelease{Repo: "o/r", Asset: "tool-{VERSION}", Proxy: mirror}, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != "/api/v1/open_api/gh/https://api.github.com/repos/o/r/releases/latest" {
		t.Fatalf("API looked up at %v", paths)
	}
	if url != mirror+"/https://github.com/o/r/releases/download/v1.0.0/tool-1.0.0" {
		t.Fatalf("download url %s", url)
	}
}

func TestValidatePortsSpeedLimits(t *testing.T) {
	ok := ApplyRequest{Ports: []Port{{InboundID: 1, Port: 443, Network: "tcp", LimitUpMbps: 100000}}}
	if err := ok.validatePorts(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []Port{
		{InboundID: 1, Port: 443, Network: "tcp", LimitUpMbps: -1},
		{InboundID: 1, Port: 443, Network: "tcp", LimitDownMbps: 100001},
	} {
		r := ApplyRequest{Ports: []Port{p}}
		if r.validatePorts() == nil {
			t.Fatalf("%+v must be refused", p)
		}
	}
}

func TestMieruAdapterAndProcessEnv(t *testing.T) {
	base := func(env map[string]string) ApplyRequest {
		return ApplyRequest{
			Type:    "mieru",
			Version: "3.40.0",
			Download: &Download{
				URL:     "https://example.com/mita.tar.gz",
				Archive: "tar.gz",
				BinName: "mita",
			},
			Files: []File{{Name: "mita-1.json", Content: "{}"}},
			Processes: []ProcessSpec{{
				Name: "mita-1",
				Args: []string{"run"},
				Env:  env,
			}},
		}
	}
	good := base(map[string]string{
		"MITA_CONFIG_JSON_FILE": "{RUN_DIR}/mita-1.json",
		"MITA_UDS_PATH":         "{RUN_DIR}/mita-1.sock",
		"MITA_INSECURE_UDS":     "1",
		"MITA_LOG_NO_TIMESTAMP": "1",
	})
	if err := good.validate(); err != nil {
		t.Fatalf("valid mieru request rejected: %v", err)
	}
	for name, env := range map[string]map[string]string{
		"disallowed key": {"LD_PRELOAD": "/tmp/evil.so"},
		"parent dir":     {"MITA_CONFIG_JSON_FILE": "{RUN_DIR}/../secret.json"},
		"nul byte":       {"MITA_UDS_PATH": "/tmp/a\x00b"},
	} {
		r := base(env)
		if err := r.validate(); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	got := expandEnv(good.Processes[0].Env, "/var/lib/elyra/mieru/run", "/var/lib/elyra/mieru/bin/3.40.0")
	want := []string{
		"MITA_CONFIG_JSON_FILE=/var/lib/elyra/mieru/run/mita-1.json",
		"MITA_INSECURE_UDS=1",
		"MITA_LOG_NO_TIMESTAMP=1",
		"MITA_UDS_PATH=/var/lib/elyra/mieru/run/mita-1.sock",
	}
	if len(got) != len(want) {
		t.Fatalf("expandEnv len=%d want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expandEnv[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestProcessStopRightAfterStartDoesNotWaitStopGrace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sleep")
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not found")
	}
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		p := newProcess(sleepBin, []string{"30"}, dir, &logRing{})
		p.start()
		// Exercise immediate stop and slightly staggered stop across the cmd.Start window.
		if i%2 == 1 {
			time.Sleep(time.Duration(i) * time.Millisecond)
		}
		start := time.Now()
		p.stop()
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("iter %d: stop() stalled for %v (missed SIGTERM during start)", i, elapsed)
		}
	}
}
