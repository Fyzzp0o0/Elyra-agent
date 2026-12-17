package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// AESCrypto AES 加密器结构
type AESCrypto struct {
	key []byte
	// legacyKey 修复(CROSS-025):旧派生密钥,解密兼容窗口用。
	legacyKey []byte
}

// NewAESCrypto 创建新的 AES 加密器
// secret: 用于生成密钥的密码字符串
func NewAESCrypto(secret string) (*AESCrypto, error) {
	if secret == "" {
		return nil, fmt.Errorf("密钥不能为空")
	}

	// 修复(CROSS-025):HKDF-SHA256(salt="elyrax")替代裸 SHA256,
	// 弱密钥注入面收窄;旧密钥保留用于解密兼容窗口(双试解)。
	legacy := sha256.Sum256([]byte(secret))
	return &AESCrypto{
		key:       deriveKeyHKDF(secret, "elyra-aes-v2"),
		legacyKey: legacy[:],
	}, nil
}

// deriveKeyHKDF 实现 HKDF-SHA256(无外部依赖)。
func deriveKeyHKDF(secret, info string) []byte {
	salt := []byte("elyrax")
	prk := hmac.New(sha256.New, salt)
	_, _ = prk.Write([]byte(secret))
	key := prk.Sum(nil)

	var okm []byte
	var t []byte
	for i := byte(1); len(okm) < 32; i++ {
		h := hmac.New(sha256.New, key)
		_, _ = h.Write(t)
		_, _ = h.Write([]byte(info))
		_, _ = h.Write([]byte{i})
		t = h.Sum(nil)
		okm = append(okm, t...)
	}
	return okm[:32]
}

// Encrypt 加密数据
// data: 要加密的原始数据
// 返回: base64编码的加密数据
func (a *AESCrypto) Encrypt(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("待加密数据不能为空")
	}

	// 创建 AES cipher
	block, err := aes.NewCipher(a.key)
	if err != nil {
		return "", fmt.Errorf("创建 AES cipher 失败: %v", err)
	}

	// 使用 GCM 模式
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("创建 GCM 失败: %v", err)
	}

	// 生成随机 nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("生成 nonce 失败: %v", err)
	}

	// 加密数据
	ciphertext := gcm.Seal(nil, nonce, data, nil)

	// 组合 nonce + ciphertext
	encrypted := append(nonce, ciphertext...)

	// 返回 base64 编码结果
	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// Decrypt 解密数据
// encryptedData: base64编码的加密数据
// 返回: 解密后的原始数据
func (a *AESCrypto) Decrypt(encryptedData string) ([]byte, error) {
	plain, err := a.decryptWithKey(encryptedData, a.key)
	if err == nil {
		return plain, nil
	}
	// 修复(CROSS-025):HKDF 前持久化的旧密文用 legacy 密钥兜底解。
	if a.legacyKey != nil {
		return a.decryptWithKey(encryptedData, a.legacyKey)
	}
	return nil, err
}

func (a *AESCrypto) decryptWithKey(encryptedData string, key []byte) ([]byte, error) {
	if encryptedData == "" {
		return nil, fmt.Errorf("加密数据不能为空")
	}

	// base64 解码
	encrypted, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		return nil, fmt.Errorf("base64 解码失败: %v", err)
	}

	// 创建 AES cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("创建 AES cipher 失败: %v", err)
	}

	// 使用 GCM 模式
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("创建 GCM 失败: %v", err)
	}

	nonceSize := gcm.NonceSize()
	if len(encrypted) < nonceSize {
		return nil, fmt.Errorf("加密数据长度不足")
	}

	// 分离 nonce 和 ciphertext
	nonce := encrypted[:nonceSize]
	ciphertext := encrypted[nonceSize:]

	// 解密数据
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("解密失败: %v", err)
	}

	return plaintext, nil
}

// EncryptString 加密字符串并返回加密后的字符串
func (a *AESCrypto) EncryptString(data string) (string, error) {
	return a.Encrypt([]byte(data))
}

// DecryptString 解密字符串并返回解密后的字符串
func (a *AESCrypto) DecryptString(encryptedData string) (string, error) {
	plaintext, err := a.Decrypt(encryptedData)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}
