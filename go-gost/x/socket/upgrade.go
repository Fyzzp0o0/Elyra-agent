package socket

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-gost/x/identity"
)

// sendUpgradeProgress 通过 WS 发送升级进度消息
func (w *WebSocketReporter) sendUpgradeProgress(stage string, percent int, message string) {
	response := CommandResponse{
		Type:    "UpgradeProgress",
		Success: true,
		Message: message,
		Data: map[string]interface{}{
			"stage":   stage,
			"percent": percent,
		},
	}
	w.sendResponse(response)
}

// upgradeHTTPClient is the shared HTTP client for upgrade downloads
// (binary/checksum/signature); tests replace it with a client pointed at an
// httptest server.

// downloadUpgradeFile fetches a small verification asset (checksum or
// signature) through the shared upgrade client and fails closed on any
// HTTP error, non-200 status, read failure, or oversized body.
func downloadUpgradeFile(rawURL string) ([]byte, error) {
	resp, err := upgradeHTTPClient.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP状态码: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 1<<20 {
		return nil, fmt.Errorf("校验资产超过大小上限(1MiB)")
	}
	return body, nil
}

func (w *WebSocketReporter) handleUpgradeAgent(data interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("序列化数据失败: %v", err)
	}

	var req struct {
		DownloadURL  string `json:"downloadUrl"`
		ChecksumURL  string `json:"checksumUrl"`
		SignatureURL string `json:"signatureUrl"`
	}
	if err := json.Unmarshal(jsonData, &req); err != nil {
		return fmt.Errorf("解析升级参数失败: %v", err)
	}
	if strings.TrimSpace(req.DownloadURL) == "" {
		return fmt.Errorf("下载地址不能为空")
	}
	if strings.TrimSpace(req.ChecksumURL) == "" {
		return fmt.Errorf("校验和地址不能为空, 拒绝升级")
	}
	if strings.TrimSpace(req.SignatureURL) == "" {
		return fmt.Errorf("签名地址不能为空, 拒绝升级")
	}

	// 替换架构占位符
	downloadURL := strings.ReplaceAll(req.DownloadURL, "{ARCH}", runtime.GOARCH)
	checksumURL := strings.ReplaceAll(req.ChecksumURL, "{ARCH}", runtime.GOARCH)
	signatureURL := strings.ReplaceAll(req.SignatureURL, "{ARCH}", runtime.GOARCH)

	w.sendUpgradeProgress("downloading", 0, "开始下载升级包...")
	fmt.Printf("📦 开始下载升级包: %s\n", downloadURL)

	// 下载新版本二进制
	binaryPath := upgradeBinaryPath()
	tmpPath := binaryPath + ".new"
	backupPath := binaryPath + ".old"

	resp, err := upgradeHTTPClient.Get(downloadURL)
	if err != nil {
		return fmt.Errorf("下载升级包失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载升级包失败, HTTP状态码: %d", resp.StatusCode)
	}

	outFile, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %v", err)
	}

	// 带进度的下载
	totalSize := resp.ContentLength
	var downloaded int64
	buf := make([]byte, 32*1024)
	lastPercent := 0
	hasher := sha256.New()

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			if downloaded > upgradeMaxDownloadSize {
				outFile.Close()
				os.Remove(tmpPath)
				return fmt.Errorf("升级包超过大小上限 %d MiB, 拒绝升级", upgradeMaxDownloadSize/(1<<20))
			}
			if _, wErr := outFile.Write(buf[:n]); wErr != nil {
				outFile.Close()
				os.Remove(tmpPath)
				return fmt.Errorf("写入升级包失败: %v", wErr)
			}
			hasher.Write(buf[:n])
			if totalSize > 0 {
				percent := int(downloaded * 100 / totalSize)
				if percent-lastPercent >= 10 {
					lastPercent = percent
					w.sendUpgradeProgress("downloading", percent, fmt.Sprintf("下载中... %d%%", percent))
				}
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			outFile.Close()
			os.Remove(tmpPath)
			return fmt.Errorf("读取升级包失败: %v", readErr)
		}
	}
	outFile.Close()

	if downloaded == 0 {
		os.Remove(tmpPath)
		return fmt.Errorf("下载的升级包为空")
	}

	w.sendUpgradeProgress("downloading", 100, fmt.Sprintf("下载完成 (%d bytes)", downloaded))

	// Checksum 与 Ed25519 验签(fail-closed):任一环节缺失或失败都拒绝升级。
	w.sendUpgradeProgress("verifying", 0, "校验文件完整性...")
	checksumBody, err := downloadUpgradeFile(checksumURL)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("下载校验和失败: %v", err)
	}
	// 格式: "<hash>  <filename>" 或 "<hash>"
	expectedHash := strings.TrimSpace(strings.Split(string(checksumBody), " ")[0])
	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(expectedHash, actualHash) {
		os.Remove(tmpPath)
		return fmt.Errorf("校验失败: 期望 %s, 实际 %s", expectedHash, actualHash)
	}
	fmt.Printf("✅ Checksum 校验通过: %s\n", actualHash)

	sigBody, err := downloadUpgradeFile(signatureURL)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("下载发布物签名失败: %v", err)
	}
	if !verifyReleaseSignature(checksumBody, sigBody) {
		os.Remove(tmpPath)
		return fmt.Errorf("发布物签名验证失败: 资产可能被篡改,已拒绝升级")
	}
	fmt.Println("✅ Ed25519 签名验证通过")
	w.sendUpgradeProgress("verifying", 100, "校验通过")

	if err := os.Chmod(tmpPath, 0755); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("设置执行权限失败: %v", err)
	}

	// 备份旧版本
	w.sendUpgradeProgress("installing", 50, "备份旧版本...")
	if _, err := os.Stat(binaryPath); err == nil {
		// 复制旧文件作为备份（不用 rename，因为可能正在运行）
		oldData, err := os.ReadFile(binaryPath)
		if err == nil {
			_ = os.WriteFile(backupPath, oldData, 0755)
			fmt.Println("📦 旧版本已备份到", backupPath)
		}
	}

	// 校验全部通过且备份就绪:重启前记录健康检查状态。新进程的看门狗
	// 在面板连接建立后置 complete,超时则自动回滚到 .old。
	version := probeBinaryVersion(tmpPath)
	if err := writeUpgradeState(upgradeState{
		Schema:    upgradeStateSchema,
		Version:   version,
		Stage:     stagePendingHealth,
		Attempts:  0,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("写入升级状态失败: %v", err)
	}

	w.sendUpgradeProgress("installing", 80, "准备重启...")
	fmt.Printf("✅ 升级包下载完成 (%d bytes), 准备重启...\n", downloaded)

	if upgradeInContainer() {
		if err := upgradeRestartInContainer(tmpPath, binaryPath); err != nil {
			os.Remove(tmpPath)
			_ = os.Remove(upgradeStatePath())
			return err
		}
		w.sendUpgradeProgress("installing", 100, "重启中...")
		fmt.Println("🔄 新版本已就位, 容器将在 1 秒后重启...")
		return nil
	}

	// 执行重启脚本
	// 使用 systemd-run 在独立的 transient unit 中运行重启脚本，
	// 避免 systemctl stop 杀死 flux_agent cgroup 内所有进程（包括此脚本自身）导致 mv 未执行。
	script := buildAgentRestartScript(tmpPath, binaryPath)
	if err := upgradeLaunchRestartScript(script); err != nil {
		os.Remove(tmpPath)
		_ = os.Remove(upgradeStatePath())
		return fmt.Errorf("启动重启脚本失败: %v", err)
	}

	w.sendUpgradeProgress("installing", 100, "重启中...")
	fmt.Println("🔄 重启脚本已启动, Agent 将在 1 秒后重启...")
	return nil
}

func (w *WebSocketReporter) handleRollbackAgent(data interface{}) error {
	binaryPath := identity.BinaryPath()
	backupPath := binaryPath + ".old"

	// 检查备份文件是否存在
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		return fmt.Errorf("没有可用的备份文件，无法回退")
	}

	fmt.Println("🔄 开始回退到旧版本...")

	if InContainer() {
		// The running binary can't be written in place; copy the backup
		// beside it and rename over it.
		data, err := os.ReadFile(backupPath)
		if err != nil {
			return fmt.Errorf("读取备份失败: %v", err)
		}
		tmpPath := binaryPath + ".new"
		if err := os.WriteFile(tmpPath, data, 0755); err != nil {
			return fmt.Errorf("写入备份失败: %v", err)
		}
		if err := installAndRestartInContainer(tmpPath, binaryPath); err != nil {
			os.Remove(tmpPath)
			return err
		}
		fmt.Println("🔄 已回退, 容器将在 1 秒后重启...")
		return nil
	}

	// 执行回退脚本（同升级逻辑，使用 systemd-run 避免 cgroup 问题）
	script := buildAgentServiceScript(binaryPath, "cp "+tuneShellQuote(backupPath)+" "+tuneShellQuote(binaryPath))
	cmd := agentRestartCommand(script)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动回退脚本失败: %v", err)
	}

	fmt.Println("🔄 回退脚本已启动, Agent 将在 1 秒后重启...")
	return nil
}

func buildAgentRestartScript(tmpPath, binaryPath string) string {
	// stop 之后显式按二进制名补杀一次:systemd 若因 fork 型单元跟踪
	// 不到实际进程,stop 后旧进程仍持端口,新实例启动时端口被占而
	// 跳过服务(生产多次复现的「孤儿进程」根因)。kill 后留 1s 让
	// 端口释放。
	return fmt.Sprintf(
		"sleep 1 && %s && %s && legacy_service='' && for service_file in /etc/systemd/system/gost.service /lib/systemd/system/gost.service /usr/lib/systemd/system/gost.service; do if [ -f \"$service_file\" ] && grep -Fq \"WorkingDirectory=/etc/gost\" \"$service_file\" && (grep -Fq \"ExecStart=/etc/gost/gost\" \"$service_file\" || (grep -Fq \"ExecStart=/usr/local/bin/gost\" \"$service_file\" && [ -f /etc/gost/config.json ] && [ -f /etc/gost/gost.json ])); then legacy_service=\"$service_file\"; break; fi; done && if [ -n \"$legacy_service\" ]; then (systemctl stop gost 2>/dev/null || true) && (systemctl disable gost 2>/dev/null || true) && rm -f /usr/local/bin/gost /etc/gost/gost \"$legacy_service\" && (systemctl daemon-reload 2>/dev/null || true); fi && mv %s %s && %s",
		agentServiceCommand(binaryPath, "stop"),
		agentKillCommand(binaryPath),
		tuneShellQuote(tmpPath),
		tuneShellQuote(binaryPath),
		agentServiceCommand(binaryPath, "start"),
	)
}

// agentKillCommand 按服务同名二进制补杀残留进程并等待端口释放。

// agentKillCommand 按服务同名二进制补杀残留进程并等待端口释放。
func agentKillCommand(binaryPath string) string {
	name := filepath.Base(binaryPath)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = identity.AgentName
	}
	return "(pkill -x " + tuneShellQuote(name) + " 2>/dev/null || true) && sleep 1"
}

// Both native service managers use the name of the installed executable.

// Both native service managers use the name of the installed executable.
func agentServiceCommand(binaryPath, action string) string {
	// 服务名 = 运行中二进制的名字(旧安装的 flyx-agent/flux_agent 服务
	// 亦按此命名),与 installer 写入的单元一致。
	name := filepath.Base(binaryPath)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = identity.AgentName
	}
	return "(if command -v rc-service >/dev/null 2>&1 && [ -f /etc/alpine-release ]; then rc-service " + name + " " + action + "; else systemctl " + action + " " + name + "; fi)"
}

func buildAgentServiceScript(binaryPath, replacement string) string {
	return "sleep 1 && " + agentServiceCommand(binaryPath, "stop") + " && " + replacement + " && " + agentServiceCommand(binaryPath, "start")
}

func agentRestartCommand(script string) *exec.Cmd {
	if _, err := os.Stat("/etc/alpine-release"); err == nil {
		// OpenRC stops the supervised process, while this detached child completes
		// the replacement and restart. It must not inherit the agent's log pipes.
		return exec.Command("sh", "-c", "nohup sh -c "+tuneShellQuote(script)+" </dev/null >/dev/null 2>&1 &")
	}
	return exec.Command("systemd-run", "--quiet", "/bin/sh", "-c", script)
}

// updateLocalConfigJSON 将 http/tls/socks 写入工作目录下的 config.json
