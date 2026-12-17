package socket

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-gost/x/identity"
)

// 升级健康看门狗(update watchdog)。
//
// 状态机(与 install.sh 共享 update-state.json 的 schema):
// AGENT-009 互指注释:字段 {schema,version,stage,attempts,updatedAt}
// 与 install.sh 的 write_update_state 共享——两处改动必须同步,
// 本 Go 实现为状态机权威。
//
//	pending_health --(连接成功)--> complete
//	pending_health --(150s 超时且有 .old)--> rolling_back (attempts+1)
//	pending_health --(150s 超时且无 .old / attempts>=1)--> failed
//	rolling_back   --(连接成功)--> complete
//	rolling_back   --(150s 超时)--> failed(不再回滚,防止循环)
//
// 防循环策略:rollbackToPrevious 仅在 attempts==0 时执行回滚,一旦回滚过
// 一次(attempts>=1)就只写 failed;rolling_back 阶段的看门狗超时也只写
// failed,绝不触发第二次回滚。

const (
	upgradeStateSchema = 1

	stagePendingHealth = "pending_health"
	stageRollingBack   = "rolling_back"
	stageComplete      = "complete"
	stageFailed        = "failed"
)

var (
	// upgradeDataDir / upgradeBinaryPath let tests redirect the installation
	// layout; production defaults to the running executable's directory.
	upgradeDataDir    = identity.DataDir
	upgradeBinaryPath = identity.BinaryPath

	// upgradeInContainer / upgradeRestartInContainer mirror container.go so
	// tests can stub the container swap path without killing themselves.
	upgradeInContainer        = InContainer
	upgradeRestartInContainer = installAndRestartInContainer

	// upgradeLaunchRestartScript starts the detached restart script; tests
	// capture the script instead of executing systemd-run.
	upgradeLaunchRestartScript = func(script string) error {
		return agentRestartCommand(script).Start()
	}

	// 看门狗时间参数(包级 var 便于测试缩短)。
	upgradeHealthWindow = 150 * time.Second
	watchdogPoll        = 5 * time.Second
	staleAfter          = 24 * time.Hour
)

// upgradeState is the on-disk schema of update-state.json. Field names and
// semantics are shared with install.sh: schema, version, stage, attempts,
// updatedAt (RFC3339 UTC, 秒级)。Go 用 time.Parse(time.RFC3339, ...) 解析
// install.sh 的 date -u +%Y-%m-%dT%H:%M:%SZ 输出完全兼容。
type upgradeState struct {
	Schema    int    `json:"schema"`
	Version   string `json:"version"`
	Stage     string `json:"stage"`
	Attempts  int    `json:"attempts"`
	UpdatedAt string `json:"updatedAt"`
}

func upgradeStatePath() string {
	return filepath.Join(upgradeDataDir(), "update-state.json")
}

func readUpgradeState() (upgradeState, bool) {
	var st upgradeState
	b, err := os.ReadFile(upgradeStatePath())
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, false
	}
	return st, true
}

// writeUpgradeState atomically persists the state, stamping schema and
// updatedAt so callers only provide the meaningful fields.
func writeUpgradeState(st upgradeState) error {
	st.Schema = upgradeStateSchema
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(upgradeStatePath(), b, 0o600)
}

func writeUpgradeStage(st upgradeState, stage string, attempts int) error {
	st.Stage = stage
	st.Attempts = attempts
	return writeUpgradeState(st)
}

// stale reports whether the recorded updatedAt is missing, unparseable, or
// older than staleAfter.
func (st upgradeState) stale() bool {
	t, err := time.Parse(time.RFC3339, st.UpdatedAt)
	if err != nil {
		return true
	}
	return time.Since(t) > staleAfter
}

// Connected reports whether the reporter currently holds an established
// WebSocket connection to the panel. The upgrade watchdog polls it to judge
// post-upgrade health.
func (w *WebSocketReporter) Connected() bool {
	w.connMutex.Lock()
	defer w.connMutex.Unlock()
	return w.connected
}

// startUpgradeWatchdog inspects update-state.json and, for pending_health /
// rolling_back stages written less than staleAfter ago, launches a watchdog
// goroutine that resolves the state once the panel connection is healthy or
// the health window expires. Missing or unparseable files are ignored
// silently, as are complete/failed/unknown stages.
func startUpgradeWatchdog(w *WebSocketReporter) {
	st, ok := readUpgradeState()
	if !ok {
		return
	}
	switch st.Stage {
	case stagePendingHealth, stageRollingBack:
		if st.stale() {
			// 超过一天的旧状态:验证窗口早已过去,清理后忽略。
			_ = os.Remove(upgradeStatePath())
			return
		}
	default:
		return
	}
	w.workers.Add(1)
	go func() {
		defer w.workers.Done()
		watchUpgradeHealth(w, st)
	}()
}

func watchUpgradeHealth(w *WebSocketReporter, st upgradeState) {
	ctx := w.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if w.Connected() {
		if err := writeUpgradeStage(st, stageComplete, st.Attempts); err != nil {
			fmt.Printf("❌ 升级看门狗: 写入完成状态失败: %v\n", err)
		}
		return
	}
	ticker := time.NewTicker(watchdogPoll)
	defer ticker.Stop()
	timer := time.NewTimer(upgradeHealthWindow)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if st.Stage == stagePendingHealth {
				rollbackToPrevious(w)
			} else {
				// rolling_back: 已经回滚过一次,不再回滚,置 failed 防循环。
				if err := writeUpgradeStage(st, stageFailed, st.Attempts); err != nil {
					fmt.Printf("❌ 升级看门狗: 写入失败状态失败: %v\n", err)
				}
			}
			return
		case <-ticker.C:
			if w.Connected() {
				if err := writeUpgradeStage(st, stageComplete, st.Attempts); err != nil {
					fmt.Printf("❌ 升级看门狗: 写入完成状态失败: %v\n", err)
				}
				return
			}
		}
	}
}

// rollbackToPrevious restores the .old backup exactly once. attempts >= 1
// means a rollback already ran: it records failure instead of looping.
func rollbackToPrevious(w *WebSocketReporter) {
	st, ok := readUpgradeState()
	if !ok {
		fmt.Println("⚠️ 升级看门狗: update-state.json 不可读, 跳过自动回滚")
		return
	}
	if st.Attempts >= 1 {
		_ = writeUpgradeStage(st, stageFailed, st.Attempts)
		return
	}
	binaryPath := upgradeBinaryPath()
	backupPath := binaryPath + ".old"
	fi, err := os.Stat(backupPath)
	if err != nil || fi.Size() == 0 {
		fmt.Printf("⚠️ 升级看门狗: 无可用备份(%s), 不回滚\n", backupPath)
		_ = writeUpgradeStage(st, stageFailed, st.Attempts)
		return
	}
	if err := writeUpgradeStage(st, stageRollingBack, st.Attempts+1); err != nil {
		fmt.Printf("❌ 升级看门狗: 记录回滚状态失败: %v\n", err)
		return
	}
	if upgradeInContainer() {
		data, err := os.ReadFile(backupPath)
		if err != nil {
			fmt.Printf("❌ 升级看门狗: 读取备份失败: %v\n", err)
			_ = writeUpgradeStage(st, stageFailed, st.Attempts+1)
			return
		}
		tmpPath := binaryPath + ".new"
		if err := writeFileAtomic(tmpPath, data, 0o755); err != nil {
			fmt.Printf("❌ 升级看门狗: 写入备份失败: %v\n", err)
			_ = writeUpgradeStage(st, stageFailed, st.Attempts+1)
			return
		}
		if err := upgradeRestartInContainer(tmpPath, binaryPath); err != nil {
			_ = os.Remove(tmpPath)
			fmt.Printf("❌ 升级看门狗: 回滚失败: %v\n", err)
			_ = writeUpgradeStage(st, stageFailed, st.Attempts+1)
			return
		}
		fmt.Println("🔄 升级看门狗: 已回退到旧版本, 容器将在 1 秒后重启...")
		return
	}
	script := buildAgentServiceScript(binaryPath, "cp "+tuneShellQuote(backupPath)+" "+tuneShellQuote(binaryPath))
	if err := upgradeLaunchRestartScript(script); err != nil {
		fmt.Printf("❌ 升级看门狗: 启动回退脚本失败: %v\n", err)
		_ = writeUpgradeStage(st, stageFailed, st.Attempts+1)
		return
	}
	fmt.Println("🔄 升级看门狗: 回退脚本已启动, Agent 将在 1 秒后重启...")
}

// probeBinaryVersion runs the freshly downloaded binary with -V and returns
// its version token, or "" when the probe fails (timeout, non-zero exit).
func probeBinaryVersion(binary string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "-V").Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(out))
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	// 形如 "gost 2.1.9 (go1.25 linux/amd64)",版本取第二个字段。
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return line
	}
	return fields[1]
}
