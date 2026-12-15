package socket

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-gost/x/identity"
)

// ---- 测试环境注入 ---------------------------------------------------------

// stubUpgradeEnv redirects every upgrade-related package var into dir and
// returns a restore function plus the redirected binary path. Register the
// restore with defer BEFORE defer w.Stop() so the watchdog goroutine is
// joined (WaitGroup edge) before the package vars are put back.
func stubUpgradeEnv(t *testing.T, dir string) (binaryPath string, restore func()) {
	t.Helper()
	origDataDir := upgradeDataDir
	origBinaryPath := upgradeBinaryPath
	origInContainer := upgradeInContainer
	origRestart := upgradeRestartInContainer
	origLaunch := upgradeLaunchRestartScript
	origClient := upgradeHTTPClient
	origMaxSize := upgradeMaxDownloadSize
	origWindow := upgradeHealthWindow
	origPoll := watchdogPoll

	binaryPath = filepath.Join(dir, identity.AgentName)
	upgradeDataDir = func() string { return dir }
	upgradeBinaryPath = func() string { return binaryPath }
	restore = func() {
		upgradeDataDir = origDataDir
		upgradeBinaryPath = origBinaryPath
		upgradeInContainer = origInContainer
		upgradeRestartInContainer = origRestart
		upgradeLaunchRestartScript = origLaunch
		upgradeHTTPClient = origClient
		upgradeMaxDownloadSize = origMaxSize
		upgradeHealthWindow = origWindow
		watchdogPoll = origPoll
	}
	return binaryPath, restore
}

func newWatchdogTestReporter(t *testing.T) *WebSocketReporter {
	t.Helper()
	return NewWebSocketReporter("panel.example.com:443", "test-secret")
}

func setReporterConnected(w *WebSocketReporter, connected bool) {
	w.connMutex.Lock()
	w.connected = connected
	w.connMutex.Unlock()
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func writeUpgradeStateFile(t *testing.T, dir string, st upgradeState) {
	t.Helper()
	st.Schema = upgradeStateSchema
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "update-state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readUpgradeStateFile(t *testing.T, dir string) (upgradeState, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "update-state.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return upgradeState{}, false
		}
		t.Fatal(err)
	}
	var st upgradeState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("state file unparseable: %v (%s)", err, b)
	}
	return st, true
}

func waitForStage(t *testing.T, dir, want string) upgradeState {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := readUpgradeStateFile(t, dir); ok && st.Stage == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, _ := readUpgradeStateFile(t, dir)
	t.Fatalf("timed out waiting for stage %q, current state: %+v", want, st)
	return upgradeState{}
}

func waitForStateFileRemoved(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, "update-state.json")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("state file was not removed in time")
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return fi.Mode()
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err == nil {
		return true
	}
	if os.IsNotExist(err) {
		return false
	}
	t.Fatalf("stat %s: %v", path, err)
	return false
}

// ---- 升级看门狗(watchdog) -------------------------------------------------

func TestUpgradeWatchdogPendingHealthConnectedCompletes(t *testing.T) {
	dir := t.TempDir()
	_, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = time.Second
	watchdogPoll = 20 * time.Millisecond

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: nowRFC3339(),
	})
	setReporterConnected(w, true)

	startUpgradeWatchdog(w)

	st := waitForStage(t, dir, stageComplete)
	if st.Attempts != 0 {
		t.Fatalf("attempts must stay 0, got %d", st.Attempts)
	}
	if st.Version != "2.1.9" {
		t.Fatalf("version must be preserved, got %q", st.Version)
	}
}

func TestUpgradeWatchdogPendingHealthConnectsDuringWindow(t *testing.T) {
	dir := t.TempDir()
	_, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = 5 * time.Second
	watchdogPoll = 20 * time.Millisecond

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: nowRFC3339(),
	})
	setReporterConnected(w, false)

	startUpgradeWatchdog(w)

	// 让看门狗轮询几轮后连接成功
	time.Sleep(3 * watchdogPoll)
	setReporterConnected(w, true)

	st := waitForStage(t, dir, stageComplete)
	if st.Attempts != 0 || st.Version != "2.1.9" {
		t.Fatalf("unexpected final state: %+v", st)
	}
}

func TestUpgradeWatchdogPendingHealthTimeoutRollsBackInContainer(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = 100 * time.Millisecond
	watchdogPoll = 20 * time.Millisecond
	upgradeInContainer = func() bool { return true }

	type renameCall struct{ src, dst string }
	renameCh := make(chan renameCall, 4)
	upgradeRestartInContainer = func(src, dst string) error {
		renameCh <- renameCall{src, dst}
		return nil
	}

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	if err := os.WriteFile(binaryPath, []byte("new-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath+".old", []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: nowRFC3339(),
	})

	startUpgradeWatchdog(w)

	st := waitForStage(t, dir, stageRollingBack)
	if st.Attempts != 1 {
		t.Fatalf("rollback must bump attempts to 1, got %d", st.Attempts)
	}

	select {
	case call := <-renameCh:
		if call.src != binaryPath+".new" || call.dst != binaryPath {
			t.Fatalf("unexpected rename call: %+v", call)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for container rollback rename")
	}

	// .new 为备份内容,权限 0755
	data, err := os.ReadFile(binaryPath + ".new")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old-version" {
		t.Fatalf("unexpected .new content: %q", data)
	}
	if fileMode(t, binaryPath+".new").Perm() != 0o755 {
		t.Fatalf(".new mode = %v, want 0755", fileMode(t, binaryPath+".new").Perm())
	}
}

func TestUpgradeWatchdogPendingHealthTimeoutRollsBackViaScript(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = 100 * time.Millisecond
	watchdogPoll = 20 * time.Millisecond
	upgradeInContainer = func() bool { return false }

	scriptCh := make(chan string, 4)
	upgradeLaunchRestartScript = func(script string) error {
		scriptCh <- script
		return nil
	}

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	if err := os.WriteFile(binaryPath, []byte("new-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binaryPath+".old", []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: nowRFC3339(),
	})

	startUpgradeWatchdog(w)

	st := waitForStage(t, dir, stageRollingBack)
	if st.Attempts != 1 {
		t.Fatalf("rollback must bump attempts to 1, got %d", st.Attempts)
	}

	select {
	case script := <-scriptCh:
		want := "cp '" + binaryPath + ".old' '" + binaryPath + "'"
		if !strings.Contains(script, want) {
			t.Fatalf("rollback script must copy .old over the binary (%s), got:\n%s", want, script)
		}
		if !strings.Contains(script, "systemctl start "+identity.AgentName) {
			t.Fatalf("rollback script must restart the service, got:\n%s", script)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rollback script")
	}
}

func TestUpgradeWatchdogRollingBackTimeoutFailsWithoutSecondRollback(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = 100 * time.Millisecond
	watchdogPoll = 20 * time.Millisecond
	upgradeInContainer = func() bool { return false }

	scriptCh := make(chan string, 4)
	upgradeLaunchRestartScript = func(script string) error {
		scriptCh <- script
		return nil
	}

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	if err := os.WriteFile(binaryPath+".old", []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stageRollingBack,
		Attempts:  1,
		UpdatedAt: nowRFC3339(),
	})

	startUpgradeWatchdog(w)

	st := waitForStage(t, dir, stageFailed)
	if st.Attempts != 1 {
		t.Fatalf("attempts must stay 1, got %d", st.Attempts)
	}

	// 不得触发第二次回滚
	select {
	case script := <-scriptCh:
		t.Fatalf("unexpected second rollback script: %s", script)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestUpgradeWatchdogPendingHealthAttemptsExhaustedFails(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeHealthWindow = 100 * time.Millisecond
	watchdogPoll = 20 * time.Millisecond
	upgradeInContainer = func() bool { return false }

	scriptCh := make(chan string, 4)
	upgradeLaunchRestartScript = func(script string) error {
		scriptCh <- script
		return nil
	}

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	if err := os.WriteFile(binaryPath+".old", []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 防御性场景:pending_health 但 attempts 已经 >= 1(不应出现,但必须防循环)
	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  1,
		UpdatedAt: nowRFC3339(),
	})

	startUpgradeWatchdog(w)

	st := waitForStage(t, dir, stageFailed)
	if st.Attempts != 1 {
		t.Fatalf("attempts must stay 1, got %d", st.Attempts)
	}

	select {
	case script := <-scriptCh:
		t.Fatalf("attempts>=1 must not roll back, got script: %s", script)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestUpgradeWatchdogStaleStateIgnored(t *testing.T) {
	dir := t.TempDir()
	_, restore := stubUpgradeEnv(t, dir)

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	writeUpgradeStateFile(t, dir, upgradeState{
		Version:   "2.1.9",
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: time.Now().UTC().Add(-25 * time.Hour).Format(time.RFC3339),
	})

	startUpgradeWatchdog(w)

	// 超过 24h 的旧状态:删除后忽略,不进入看门狗
	waitForStateFileRemoved(t, dir)
}

func TestUpgradeWatchdogMissingOrUnparseableStateIgnored(t *testing.T) {
	dir := t.TempDir()
	_, restore := stubUpgradeEnv(t, dir)

	w := newWatchdogTestReporter(t)
	defer restore()
	defer w.Stop()

	// 文件不存在:静默返回
	startUpgradeWatchdog(w)
	if fileExists(t, filepath.Join(dir, "update-state.json")) {
		t.Fatal("state file must not be created for a missing input")
	}

	// 文件损坏:静默返回,不删除、不报错
	path := filepath.Join(dir, "update-state.json")
	if err := os.WriteFile(path, []byte("not json {{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	startUpgradeWatchdog(w)
	if !fileExists(t, path) {
		t.Fatal("unparseable state file must be left untouched")
	}
}

func TestUpgradeWatchdogCompleteFailedUntouched(t *testing.T) {
	for _, stage := range []string{stageComplete, stageFailed} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			_, restore := stubUpgradeEnv(t, dir)

			w := newWatchdogTestReporter(t)
			defer restore()
			defer w.Stop()

			writeUpgradeStateFile(t, dir, upgradeState{
				Version:   "2.1.9",
				Stage:     stage,
				Attempts:  1,
				UpdatedAt: nowRFC3339(),
			})

			startUpgradeWatchdog(w)

			time.Sleep(150 * time.Millisecond)
			st, ok := readUpgradeStateFile(t, dir)
			if !ok {
				t.Fatal("state file must not be removed")
			}
			if st.Stage != stage {
				t.Fatalf("stage %q must be left untouched, got %q", stage, st.Stage)
			}
		})
	}
}

// ---- handleUpgradeAgent(fail-closed) ---------------------------------------

// newUpgradeFixtureServer serves a signed upgrade payload at /gost-{ARCH},
// /gost-{ARCH}.sha256 and /gost-{ARCH}.sha256.sig.
func newUpgradeFixtureServer(t *testing.T, binary []byte, priv ed25519.PrivateKey) (*httptest.Server, []byte) {
	t.Helper()
	sum := sha256.Sum256(binary)
	checksum := []byte(fmt.Sprintf("%x  gost-amd64\n", sum))
	sig := ed25519.Sign(priv, checksum)

	base := "/gost-" + runtime.GOARCH
	mux := http.NewServeMux()
	mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	})
	mux.HandleFunc(base+".sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(checksum)
	})
	mux.HandleFunc(base+".sha256.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(sig)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, checksum
}

func upgradeReq(t *testing.T, downloadURL, checksumURL, signatureURL string) map[string]interface{} {
	t.Helper()
	return map[string]interface{}{
		"downloadUrl":  downloadURL,
		"checksumUrl":  checksumURL,
		"signatureUrl": signatureURL,
	}
}

func TestHandleUpgradeAgentRejectsMissingURLs(t *testing.T) {
	w := newWatchdogTestReporter(t)

	err := w.handleUpgradeAgent(map[string]interface{}{
		"downloadUrl": "http://example.com/gost-amd64",
	})
	if err == nil || !strings.Contains(err.Error(), "校验和地址不能为空") {
		t.Fatalf("missing checksumUrl must be rejected, got %v", err)
	}

	err = w.handleUpgradeAgent(map[string]interface{}{
		"downloadUrl": "http://example.com/gost-amd64",
		"checksumUrl": "http://example.com/gost-amd64.sha256",
	})
	if err == nil || !strings.Contains(err.Error(), "签名地址不能为空") {
		t.Fatalf("missing signatureUrl must be rejected, got %v", err)
	}
}

func TestHandleUpgradeAgentRejectsChecksumDownload404(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	defer restore()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)
	srv, _ := newUpgradeFixtureServer(t, []byte("new-binary"), priv)
	upgradeHTTPClient = srv.Client()

	w := newWatchdogTestReporter(t)
	base := srv.URL + "/gost-" + runtime.GOARCH
	err = w.handleUpgradeAgent(upgradeReq(t, base, srv.URL+"/missing", base+".sha256.sig"))
	if err == nil || !strings.Contains(err.Error(), "下载校验和失败") {
		t.Fatalf("checksum 404 must fail closed, got %v", err)
	}
	if fileExists(t, binaryPath+".new") {
		t.Fatal("partial download must be cleaned up")
	}
	if fileExists(t, filepath.Join(dir, "update-state.json")) {
		t.Fatal("no update state may be written on failure")
	}
}

func TestHandleUpgradeAgentRejectsSignatureDownload404(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	defer restore()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)
	srv, _ := newUpgradeFixtureServer(t, []byte("new-binary"), priv)
	upgradeHTTPClient = srv.Client()

	w := newWatchdogTestReporter(t)
	base := srv.URL + "/gost-" + runtime.GOARCH
	err = w.handleUpgradeAgent(upgradeReq(t, base, base+".sha256", srv.URL+"/missing"))
	if err == nil || !strings.Contains(err.Error(), "下载发布物签名失败") {
		t.Fatalf("signature 404 must fail closed, got %v", err)
	}
	if fileExists(t, binaryPath+".new") {
		t.Fatal("partial download must be cleaned up")
	}
}

func TestHandleUpgradeAgentRejectsChecksumMismatch(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	defer restore()

	// 服务端返回错误的校验和(哈希不符)
	base := "/gost-" + runtime.GOARCH
	mux := http.NewServeMux()
	mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("new-binary"))
	})
	mux.HandleFunc(base+".sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("deadbeef  gost-amd64\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	upgradeHTTPClient = srv.Client()

	w := newWatchdogTestReporter(t)
	err := w.handleUpgradeAgent(upgradeReq(t, srv.URL+base, srv.URL+base+".sha256", srv.URL+base+".sha256.sig"))
	if err == nil || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("checksum mismatch must fail closed, got %v", err)
	}
	if fileExists(t, binaryPath+".new") {
		t.Fatal("partial download must be cleaned up")
	}
}

func TestHandleUpgradeAgentRejectsBadSignature(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	defer restore()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)
	srv, _ := newUpgradeFixtureServer(t, []byte("new-binary"), priv)
	upgradeHTTPClient = srv.Client()

	// 签名端点为垃圾字节
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not an ed25519 signature"))
	}))
	defer garbage.Close()

	w := newWatchdogTestReporter(t)
	err = w.handleUpgradeAgent(upgradeReq(t,
		srv.URL+"/gost-"+runtime.GOARCH,
		srv.URL+"/gost-"+runtime.GOARCH+".sha256",
		garbage.URL+"/gost-"+runtime.GOARCH+".sha256.sig"))
	if err == nil || !strings.Contains(err.Error(), "发布物签名验证失败") {
		t.Fatalf("bad signature must fail closed, got %v", err)
	}
	if fileExists(t, binaryPath+".new") {
		t.Fatal("partial download must be cleaned up")
	}
}

func TestHandleUpgradeAgentRejectsOversizeDownload(t *testing.T) {
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeMaxDownloadSize = 1024
	defer restore()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 4096))
	}))
	defer srv.Close()
	upgradeHTTPClient = srv.Client()

	w := newWatchdogTestReporter(t)
	err := w.handleUpgradeAgent(upgradeReq(t, srv.URL+"/big", srv.URL+"/big.sha256", srv.URL+"/big.sha256.sig"))
	if err == nil || !strings.Contains(err.Error(), "大小上限") {
		t.Fatalf("oversized download must be rejected, got %v", err)
	}
	if fileExists(t, binaryPath+".new") {
		t.Fatal("oversized download must be cleaned up")
	}
}

const versionProbeScript = "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then echo \"gost 2.1.9 (go1.25 linux/amd64)\"; exit 0; fi\nexit 1\n"

func TestHandleUpgradeAgentSuccessWritesUpdateState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("version probe fixture uses /bin/sh")
	}
	dir := t.TempDir()
	binaryPath, restore := stubUpgradeEnv(t, dir)
	upgradeInContainer = func() bool { return false }
	defer restore()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	overrideReleaseSigningKey(t, pub)
	srv, _ := newUpgradeFixtureServer(t, []byte(versionProbeScript), priv)
	upgradeHTTPClient = srv.Client()

	scriptCh := make(chan string, 4)
	upgradeLaunchRestartScript = func(script string) error {
		scriptCh <- script
		return nil
	}

	// 当前运行的二进制(将被备份为 .old)
	if err := os.WriteFile(binaryPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	w := newWatchdogTestReporter(t)
	base := srv.URL + "/gost-" + runtime.GOARCH
	err = w.handleUpgradeAgent(upgradeReq(t, base, base+".sha256", base+".sha256.sig"))
	if err != nil {
		t.Fatalf("valid upgrade must succeed, got %v", err)
	}

	select {
	case script := <-scriptCh:
		if !strings.Contains(script, "mv '"+binaryPath+".new' '"+binaryPath+"'") {
			t.Fatalf("restart script must replace the binary, got:\n%s", script)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for restart script")
	}

	// update-state.json:内容 + 权限 600
	statePath := filepath.Join(dir, "update-state.json")
	st, ok := readUpgradeStateFile(t, dir)
	if !ok {
		t.Fatalf("%s not written", statePath)
	}
	if st.Schema != 1 {
		t.Fatalf("schema = %d, want 1", st.Schema)
	}
	if st.Stage != stagePendingHealth {
		t.Fatalf("stage = %q, want %q", st.Stage, stagePendingHealth)
	}
	if st.Attempts != 0 {
		t.Fatalf("attempts = %d, want 0", st.Attempts)
	}
	if st.Version != "2.1.9" {
		t.Fatalf("version = %q, want 2.1.9 (probed via -V)", st.Version)
	}
	if _, err := time.Parse(time.RFC3339, st.UpdatedAt); err != nil {
		t.Fatalf("updatedAt %q is not RFC3339: %v", st.UpdatedAt, err)
	}
	if fileMode(t, statePath).Perm() != 0o600 {
		t.Fatalf("update-state.json mode = %v, want 0600", fileMode(t, statePath).Perm())
	}

	// .old 备份与 .new 落盘
	if data, err := os.ReadFile(binaryPath + ".old"); err != nil || string(data) != "old-binary" {
		t.Fatalf(".old backup missing or wrong: %q, %v", data, err)
	}
	if !fileExists(t, binaryPath+".new") {
		t.Fatal(".new binary must still exist before the restart script runs")
	}
}

// ---- 配置原子写(权限统一 0600) --------------------------------------------

func TestUpdateLocalConfigJSONWritesMode0600(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	if err := updateLocalConfigJSON(1, 0, 1); err != nil {
		t.Fatalf("updateLocalConfigJSON: %v", err)
	}
	if fileMode(t, "config.json").Perm() != 0o600 {
		t.Fatalf("config.json mode = %v, want 0600", fileMode(t, "config.json").Perm())
	}
	b, err := os.ReadFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"http": 1`) {
		t.Fatalf("config.json content wrong: %s", b)
	}
}

func TestPersistConfigSecretWritesMode0600(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	if err := os.WriteFile("config.json", []byte(`{"addr":"panel:443","secret":"old-secret","http":1,"tls":0,"socks":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := persistConfigSecret("new-secret"); err != nil {
		t.Fatalf("persistConfigSecret: %v", err)
	}
	if fileMode(t, "config.json").Perm() != 0o600 {
		t.Fatalf("config.json mode = %v, want 0600", fileMode(t, "config.json").Perm())
	}
	b, err := os.ReadFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"new-secret"`) {
		t.Fatalf("secret not persisted: %s", b)
	}
	var cfg struct {
		Bootstrap string `json:"bootstrap"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Bootstrap != "" {
		t.Fatalf("bootstrap must be cleared, got %q", cfg.Bootstrap)
	}
}
