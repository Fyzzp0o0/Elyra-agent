// obfs 无特征模式(借鉴 tsubasa -obfs):默认帧头是明文
// [8B 计数器 | 2B 长度],被动探针可按结构识别 ElyraX 流量并看到
// 长度字段。开启后帧头与每方向独立的 ChaCha20 流密钥做异或,
// 线上不再有任何固定/结构化字节(握手消息本就全随机)。
// 流密钥位置随帧序推进,载体是可靠字节流,两端天然同步;
// 与 AEAD 轮换互相独立(obfs 只负责去除特征,机密性仍由 AEAD)。
package elyrax

import (
	"crypto/hkdf"
	"crypto/sha256"

	"golang.org/x/crypto/chacha20"
)

const obfsInfo = "elyrax-obfs"

// obfsStream 是一把每方向独立、按 10 字节/帧推进的流密钥。
type obfsStream struct {
	cipher chacha20KeyStream
}

type chacha20KeyStream interface {
	XORKeyStream(dst, src []byte)
}

// EnableObfs 开启本会话双向帧头混淆(必须在首条数据帧前调用,
// 两侧配置一致;面板通过 metadata "elyrax.obfs" 下发)。
func (s *Session) EnableObfs() {
	if s.obfsSend != nil {
		return
	}
	s.sendMu.Lock()
	sendKey := s.sendKey
	s.sendMu.Unlock()
	s.recvMu.Lock()
	recvKey := s.recvKey
	s.recvMu.Unlock()

	s.obfsSend = newObfsStream(sendKey)
	s.obfsRecv = newObfsStream(recvKey)
}

func newObfsStream(key [keySize]byte) *obfsStream {
	ikm, _ := hkdf.Key(sha256.New, key[:], nil, obfsInfo, keySize)
	var nonce [12]byte
	c, err := chacha20.NewUnauthenticatedCipher(ikm, nonce[:])
	if err != nil {
		panic(err)
	}
	return &obfsStream{cipher: c}
}

// mask 对 10 字节帧头做异或混淆。
func (o *obfsStream) mask(hdr []byte) {
	if o == nil {
		return
	}
	o.cipher.XORKeyStream(hdr, hdr)
}

// EnableObfs 在连接层开启帧头混淆(会话层的 EnableObfs 包装)。
func (c *Conn) EnableObfs() {
	c.sess.EnableObfs()
}
