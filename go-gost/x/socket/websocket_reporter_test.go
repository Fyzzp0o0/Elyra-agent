package socket

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = orig
		_ = w.Close()
		_ = r.Close()
	}()

	fn()

	_ = w.Close()

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	return buf.String()
}

func TestBuildWebSocketCandidatesSecureFirst(t *testing.T) {
	candidates := buildWebSocketCandidates("panel.example.com:443", "abc", "2.0.2", 1, 0, 1, "")

	// 面板已启用 TLS:默认仅 wss 单候选,secret 不进 URL。
	if len(candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(candidates))
	}
	if !strings.HasPrefix(candidates[0], "wss://") {
		t.Fatalf("expected first candidate to start with wss://, got %s", candidates[0])
	}
	if strings.Contains(candidates[0], "secret=") {
		t.Fatalf("secret must not appear in the URL: %s", candidates[0])
	}
}

func TestBuildWebSocketCandidatesUsesPreferredSchemeOnlyOnLoopback(t *testing.T) {
	// 非回环地址即使有 ws 偏好也只给 wss;回环地址允许 ws。
	candidates := buildWebSocketCandidates("panel.example.com:443", "abc", "2.0.2", 1, 0, 1, "ws")
	if len(candidates) != 1 || !strings.HasPrefix(candidates[0], "wss://") {
		t.Fatalf("public addr with ws preference must stay wss-only, got %v", candidates)
	}

	candidates = buildWebSocketCandidates("127.0.0.1:8080", "abc", "2.0.2", 1, 0, 1, "ws")
	if len(candidates) != 2 || !strings.HasPrefix(candidates[0], "ws://") {
		t.Fatalf("loopback with ws preference must prefer ws, got %v", candidates)
	}
}

func TestBuildWebSocketCandidatesNormalizesSchemePrefixedAddr(t *testing.T) {
	candidates := buildWebSocketCandidates("https://panel.example.com:443/path?q=1", "abc", "2.0.2", 0, 0, 0, "")

	if len(candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(candidates))
	}
	if !strings.HasPrefix(candidates[0], "wss://panel.example.com:443/") {
		t.Fatalf("expected normalized wss candidate, got %s", candidates[0])
	}
	// 显式 ws:// 地址只走明文
	candidates = buildWebSocketCandidates("ws://127.0.0.1:8080", "abc", "2.0.2", 0, 0, 0, "")
	if len(candidates) != 1 || !strings.HasPrefix(candidates[0], "ws://") {
		t.Fatalf("explicit ws scheme must be respected, got %v", candidates)
	}
}

func TestDialWebSocketWithFallbackTriesWSAfterWSSFailure(t *testing.T) {
	orig := wsDial
	defer func() { wsDial = orig }()

	var attempts []string
	wsDial = func(_ *websocket.Dialer, rawURL string, _ http.Header) (*websocket.Conn, *http.Response, error) {
		attempts = append(attempts, rawURL)
		if strings.HasPrefix(rawURL, "wss://") {
			return nil, nil, errors.New("tls failed")
		}
		return &websocket.Conn{}, nil, nil
	}

	_, usedURL, _, err := dialWebSocketWithFallback(
		&websocket.Dialer{},
		[]string{
			"wss://panel.example.com/system-info?type=1",
			"ws://panel.example.com/system-info?type=1",
		},
		http.Header{nodeSecretHeader: []string{"abc"}},
	)
	if err != nil {
		t.Fatalf("expected fallback success, got err=%v", err)
	}
	if !strings.HasPrefix(usedURL, "ws://") {
		t.Fatalf("expected fallback ws:// url, got %s", usedURL)
	}
	if len(attempts) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(attempts))
	}
	if !strings.HasPrefix(attempts[0], "wss://") || !strings.HasPrefix(attempts[1], "ws://") {
		t.Fatalf("unexpected attempt order: %#v", attempts)
	}
}

func TestDetectWebSocketScheme(t *testing.T) {
	if detectWebSocketScheme("wss://panel.example.com/system-info") != "wss" {
		t.Fatalf("expected wss detection")
	}
	if detectWebSocketScheme("ws://panel.example.com/system-info") != "ws" {
		t.Fatalf("expected ws detection")
	}
	if detectWebSocketScheme("http://panel.example.com/system-info") != "" {
		t.Fatalf("expected empty detection for non-websocket scheme")
	}
}

func TestSanitizeWebSocketURL(t *testing.T) {
	raw := "wss://panel.example.com/system-info?type=1&secret=abc&version=2.0.2"
	sanitized := sanitizeWebSocketURL(raw)

	if strings.Contains(sanitized, "secret=abc") {
		t.Fatalf("expected secret to be masked, got %s", sanitized)
	}
	if !strings.Contains(sanitized, "secret=%2A%2A%2A") {
		t.Fatalf("expected masked secret in url, got %s", sanitized)
	}
}

func TestNewWebSocketReporterUsesReducedMetricInterval(t *testing.T) {
	reporter := NewWebSocketReporter("panel.example.com:443", "abc")

	if reporter.pingInterval != defaultMetricReportInterval {
		t.Fatalf("expected metric interval %s, got %s", defaultMetricReportInterval, reporter.pingInterval)
	}
}

func TestFormatWebSocketDialErrorIncludesHTTPStatus(t *testing.T) {
	err := errors.New("websocket: bad handshake")
	resp := &http.Response{
		Status: "403 Forbidden",
		Body:   io.NopCloser(strings.NewReader("forbidden")),
	}

	msg := formatWebSocketDialError(err, resp)
	if !strings.Contains(msg, "HTTP 403 Forbidden") {
		t.Fatalf("expected status in message, got %s", msg)
	}
	if !strings.Contains(msg, "forbidden") {
		t.Fatalf("expected response body in message, got %s", msg)
	}
}

func TestAgentUpgradeRestartScriptStopsLegacyGostService(t *testing.T) {
	script := buildAgentRestartScript("/tmp/elyra-agent.new", "/etc/elyra-agent/elyra-agent")

	if !strings.Contains(script, "systemctl stop elyra-agent") {
		t.Fatalf("expected script to stop elyra-agent, got %s", script)
	}
	if !strings.Contains(script, "mv '/tmp/elyra-agent.new' '/etc/elyra-agent/elyra-agent'") {
		t.Fatalf("expected script to replace the elyra-agent binary, got %s", script)
	}
	if !strings.Contains(script, "systemctl stop gost") {
		t.Fatalf("expected script to stop the legacy gost service, got %s", script)
	}
	if !strings.Contains(script, "systemctl disable gost") {
		t.Fatalf("expected script to disable the legacy gost service, got %s", script)
	}
	if !strings.Contains(script, "rm -f /usr/local/bin/gost") {
		t.Fatalf("expected script to remove the legacy gost binary, got %s", script)
	}
	if !strings.Contains(script, "WorkingDirectory=/etc/gost") {
		t.Fatalf("expected script to scope cleanup to the Elyra-agent service definition, got %s", script)
	}
	if !strings.Contains(script, "systemctl start elyra-agent") {
		t.Fatalf("expected script to restart flux_agent, got %s", script)
	}
	if strings.Contains(script, "systemctl stop elyra-agent && systemctl stop gost 2>/dev/null || true") {
		t.Fatalf("expected legacy gost cleanup fallback to be scoped, got %s", script)
	}
	if runtime.GOARCH == "" {
		t.Fatalf("unexpected empty runtime arch")
	}
}

func TestAgentUpgradeRestartScriptUsesElyraAgentIdentity(t *testing.T) {
	script := buildAgentRestartScript("/tmp/Elyra-Agent.new", "/etc/Elyra-Agent/Elyra-Agent")

	if !strings.Contains(script, "systemctl stop Elyra-Agent") {
		t.Fatalf("expected script to stop Elyra-Agent, got %s", script)
	}
	if !strings.Contains(script, "systemctl start Elyra-Agent") {
		t.Fatalf("expected script to restart Elyra-Agent, got %s", script)
	}
}

func TestStartWebSocketReporterWithConfigPreservesProtocolDefaultsWithoutConfigFile(t *testing.T) {
	origDial := wsDial
	defer func() { wsDial = origDial }()

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatalf("change working directory: %v", err)
	}

	urls := make(chan string, 1)
	wsDial = func(_ *websocket.Dialer, rawURL string, _ http.Header) (*websocket.Conn, *http.Response, error) {
		select {
		case urls <- rawURL:
		default:
		}
		return nil, nil, errors.New("dial failed")
	}

	reporter := StartWebSocketReporterWithConfig("panel.example.com:443", "abc", 1, 0, 1, "2.0.2")
	defer reporter.Stop()

	select {
	case rawURL := <-urls:
		if !strings.Contains(rawURL, "http=1&tls=0&socks=1") {
			t.Fatalf("expected reconnect URL to preserve startup protocol values, got %s", rawURL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for websocket dial")
	}
}

func TestStartWebSocketReporterWithConfigLogsSanitizedURL(t *testing.T) {
	origDial := wsDial
	defer func() { wsDial = origDial }()

	ready := make(chan struct{}, 1)
	wsDial = func(_ *websocket.Dialer, rawURL string, _ http.Header) (*websocket.Conn, *http.Response, error) {
		select {
		case ready <- struct{}{}:
		default:
		}
		return nil, nil, errors.New("dial failed")
	}

	output := captureStdout(t, func() {
		reporter := StartWebSocketReporterWithConfig("panel.example.com:443", "abc123", 1, 0, 1, "2.0.2")
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for websocket dial")
		}
		reporter.Stop()
	})

	if strings.Contains(output, "secret=") {
		t.Fatalf("secret must not appear in any logged URL, got %s", output)
	}
}

func TestCollectSystemInfoReportsCapacity(t *testing.T) {
	info := (&WebSocketReporter{}).collectSystemInfo()
	if info.CPUCores <= 0 {
		t.Fatalf("cpu_cores = %d", info.CPUCores)
	}
	if info.MemTotal == 0 || info.MemUsed > info.MemTotal {
		t.Fatalf("memory = %d / %d", info.MemUsed, info.MemTotal)
	}
	if info.DiskTotal == 0 || info.DiskUsed > info.DiskTotal {
		t.Fatalf("disk = %d / %d", info.DiskUsed, info.DiskTotal)
	}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"cpu_cores"`, `"mem_used"`, `"mem_total"`, `"disk_used"`, `"disk_total"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("report lacks %s: %s", key, raw)
		}
	}
}

func TestBuildAgentRestartScriptKillsOrphan(t *testing.T) {
	script := buildAgentRestartScript("/tmp/x.new", "/etc/elyra-agent/elyra-agent")
	if !strings.Contains(script, "pkill -x 'elyra-agent'") {
		t.Fatalf("restart script missing orphan kill: %s", script)
	}
	// 顺序:stop → 补杀 → mv → start
	stopIdx := strings.Index(script, "systemctl stop elyra-agent")
	killIdx := strings.Index(script, "pkill -x 'elyra-agent'")
	mvIdx := strings.Index(script, "mv '/tmp/x.new' '/etc/elyra-agent/elyra-agent'")
	startIdx := strings.Index(script, "systemctl start elyra-agent")
	if !(stopIdx >= 0 && killIdx > stopIdx && mvIdx > killIdx && startIdx > mvIdx) {
		t.Fatalf("script ordering wrong: stop=%d kill=%d mv=%d start=%d\n%s",
			stopIdx, killIdx, mvIdx, startIdx, script)
	}
}

// TestBuildErrorResponseEchoesRequestId guards CROSS-011: error responses
// carry the requestId whenever it is recoverable, so the panel can pair the
// failure instead of waiting for the command timeout. Decrypt errors cannot
// recover the inner requestId and stay empty by design.
func TestBuildErrorResponseEchoesRequestId(t *testing.T) {
	resp := buildErrorResponse("ParseError", "解析命令失败: boom", "7_1234567890")
	if resp.RequestId != "7_1234567890" || resp.Type != "ParseError" || resp.Success {
		t.Fatalf("error response = %+v, want requestId echoed", resp)
	}
	resp = buildErrorResponse("DecryptError", "解密失败", "")
	if resp.RequestId != "" || resp.Success {
		t.Fatalf("decrypt error response = %+v, want empty requestId", resp)
	}
}
