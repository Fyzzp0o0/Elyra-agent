package socket

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/go-gost/x/internal/util/crypto"
)

// applySecretRotation 持久化面板回传的长期 Secret 并切换当前会话加密器。
func (w *WebSocketReporter) applySecretRotation(newSecret string) {
	newSecret = strings.TrimSpace(newSecret)
	if newSecret == "" || newSecret == w.secret {
		return
	}
	fmt.Printf("🔐 面板已签发长期密钥,更新本地配置...\n")
	if err := persistConfigSecret(newSecret); err != nil {
		fmt.Printf("❌ 保存新密钥失败: %v\n", err)
		return
	}
	w.secret = newSecret
	w.bootstrap = ""
	if aes, err := crypto.NewAESCrypto(newSecret); err == nil {
		w.aesCrypto = aes
	} else {
		fmt.Printf("❌ 新密钥加密器创建失败: %v\n", err)
		w.aesCrypto = nil
	}
}

// persistConfigSecret 更新 config.json 的 secret 并清除 bootstrap。

// persistConfigSecret 更新 config.json 的 secret 并清除 bootstrap。
func persistConfigSecret(newSecret string) error {
	type localCfg struct {
		Addr      string `json:"addr"`
		Secret    string `json:"secret"`
		Bootstrap string `json:"bootstrap,omitempty"`
		Http      int    `json:"http"`
		Tls       int    `json:"tls"`
		Socks     int    `json:"socks"`
	}
	raw, err := os.ReadFile("config.json")
	if err != nil {
		return err
	}
	var cfg localCfg
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	cfg.Secret = newSecret
	cfg.Bootstrap = ""
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic("config.json", out, 0o600)
}

// handleRotateSecret applies a panel-issued secret rotation: persist the
// new secret, swap the session cipher, then drop the current connection so
// the reporter reconnects with the new credential.

// handleRotateSecret applies a panel-issued secret rotation: persist the
// new secret, swap the session cipher, then drop the current connection so
// the reporter reconnects with the new credential.
func (w *WebSocketReporter) handleRotateSecret(data map[string]interface{}) error {
	secret, _ := data["secret"].(string)
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return fmt.Errorf("missing secret")
	}
	if secret == w.secret {
		return nil
	}
	w.applySecretRotation(secret)
	// 稍等命令响应送达面板,再断开旧会话触发重连。
	go func() {
		time.Sleep(1500 * time.Millisecond)
		w.connMutex.Lock()
		if w.conn != nil {
			_ = w.conn.Close()
			w.connected = false
		}
		w.connMutex.Unlock()
	}()
	return nil
}
