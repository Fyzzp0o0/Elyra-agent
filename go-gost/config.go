package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-gost/x/identity"
)

// Config 配置结构体
type Config struct {
	Addr   string `json:"addr"`
	Secret string `json:"secret"`
	// Bootstrap 是一次性引导 Token:首次连接面板时注册换取长期
	// Secret;注册成功后会被清除。
	Bootstrap string `json:"bootstrap,omitempty"`
	Http      int    `json:"http"`
	Tls       int    `json:"tls"`
	Socks     int    `json:"socks"`
	// BackupAddrs 是备用主控地址(主地址 addr 不可达时按序尝试);
	// 面板据此显示"备用连接"状态。
	BackupAddrs []string `json:"backup_addrs,omitempty"`
}

// LoadConfig 加载配置文件
func LoadConfig(configPath string) (*Config, error) {
	// 检查文件是否存在
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("配置文件不存在: %s", configPath)
	}

	// 读取文件内容
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %v", err)
	}

	// 解析JSON
	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %v", err)
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	return &config, nil
}

// stripAddrScheme removes a tolerated ws/wss/http/https scheme prefix so the
// remaining host:port can be validated with net.SplitHostPort.
func stripAddrScheme(addr string) string {
	lower := strings.ToLower(addr)
	for _, scheme := range []string{"ws://", "wss://", "http://", "https://"} {
		if strings.HasPrefix(lower, scheme) {
			return strings.TrimSpace(addr[len(scheme):])
		}
	}
	return addr
}

// normalizeAddr validates an address as host:port (tolerating a
// ws/wss/http/https scheme prefix) and returns its canonical form.
func normalizeAddr(raw string) (string, error) {
	addr := strings.TrimSpace(stripAddrScheme(raw))
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%q 不是合法的 host:port: %v", raw, err)
	}
	if strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("%q 缺少主机名", raw)
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%q 端口必须在 1-65535 之间", raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// Validate checks the whole configuration and normalizes it in place:
// Addr/Secret/Bootstrap are trimmed and BackupAddrs is canonicalized,
// deduplicated and stripped of entries equal to the main Addr.
func (c *Config) Validate() error {
	c.Addr = strings.TrimSpace(c.Addr)
	if c.Addr == "" {
		return fmt.Errorf("config: addr 服务器地址不能为空，请设置 ELYRA_AGENT_ADDR 环境变量或 config.json 中的 addr")
	}
	mainAddr, err := normalizeAddr(c.Addr)
	if err != nil {
		return fmt.Errorf("config: addr %v", err)
	}

	if c.Http != 0 && c.Http != 1 {
		return fmt.Errorf("config: http 必须为 0 或 1")
	}
	if c.Tls != 0 && c.Tls != 1 {
		return fmt.Errorf("config: tls 必须为 0 或 1")
	}
	if c.Socks != 0 && c.Socks != 1 {
		return fmt.Errorf("config: socks 必须为 0 或 1")
	}

	c.Secret = strings.TrimSpace(c.Secret)
	c.Bootstrap = strings.TrimSpace(c.Bootstrap)
	if c.Secret == "" && c.Bootstrap == "" {
		return fmt.Errorf("config: secret 与 bootstrap 至少一个不能为空")
	}

	seen := make(map[string]struct{}, len(c.BackupAddrs))
	backups := make([]string, 0, len(c.BackupAddrs))
	for i, raw := range c.BackupAddrs {
		b, err := normalizeAddr(raw)
		if err != nil {
			return fmt.Errorf("config: backup_addrs[%d] %v", i, err)
		}
		if b == mainAddr {
			continue
		}
		if _, ok := seen[b]; ok {
			continue
		}
		seen[b] = struct{}{}
		backups = append(backups, b)
	}
	c.BackupAddrs = backups

	return nil
}

// writeFileAtomic writes data to path atomically: the data goes to a
// temporary file in the same directory which is synced, then renamed over
// path, and the parent directory is synced so the rename survives a crash.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".cfg-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %v", err)
	}
	tmp := f.Name()
	defer func() {
		// Best effort: after a successful rename the temp name no longer exists.
		_ = os.Remove(tmp)
	}()

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// Syncing the directory makes the rename durable. Failing to open it is
	// non-fatal (deployment surface is Linux/darwin only).
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ApplyEnvConfig writes ELYRA_AGENT_ADDR and ELYRA_AGENT_SECRET into the
// config file, creating it when missing. Installations that pass the address
// and secret through environment variables are configured this way; the
// ports the panel stored in the file are kept.
func ApplyEnvConfig(configPath string) error {
	addr := identity.Env("ELYRA_AGENT_ADDR")
	secret := identity.Env("ELYRA_AGENT_SECRET")
	if addr == "" && secret == "" {
		return nil
	}

	var config Config
	if data, err := os.ReadFile(configPath); err == nil {
		if err := json.Unmarshal(data, &config); err != nil {
			return fmt.Errorf("解析配置文件失败: %v", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("读取配置文件失败: %v", err)
	}
	if addr != "" {
		config.Addr = addr
	}
	if secret != "" {
		config.Secret = secret
	}
	if err := config.Validate(); err != nil {
		return fmt.Errorf("环境变量配置校验失败: %v", err)
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(configPath, data, 0o600)
}
