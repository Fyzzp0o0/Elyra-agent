package elyrax

import (
	"crypto/cipher"
	"fmt"
	"net"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"golang.org/x/crypto/chacha20"
)

// KCP session parameters for the ElyraX UDP data plane(FEC 关闭,
// ARQ 重传覆盖丢失;帧层 AEAD 提供完整性)。
const (
	kcpMTU    = 1350
	kcpSndWnd = 4096
	kcpRcvWnd = 4096
)

// KCPDataShards/KCPParityShards:blockcrypt 缓冲契约要求无扩展。
const (
	KCPDataShards   = 0
	KCPParityShards = 0
)

// NewKCPBlockCrypt builds the segment cipher (ChaCha20) hiding the KCP
// header; the AEAD frame layer above provides integrity.
func NewKCPBlockCrypt(secret []byte) (kcp.BlockCrypt, error) {
	key := hash(secret, []byte("elyrax-kcp"))
	return &kcpBlockCrypt{key: key}, nil
}

type kcpBlockCrypt struct {
	key [32]byte
}

func (c *kcpBlockCrypt) Encrypt(dst, src []byte) {
	cryptKCP(c.key, dst, src, true)
}

func (c *kcpBlockCrypt) Decrypt(dst, src []byte) {
	cryptKCP(c.key, dst, src, false)
}

// cryptKCP XORs the payload after the 16-byte nonce header (kcp-go
// blockcrypt contract: fixed size, no expansion).
func cryptKCP(key [32]byte, dst, src []byte, encrypt bool) {
	nonce := src[:chacha20.NonceSize]
	stream, err := chacha20.NewUnauthenticatedCipher(key[:], nonce)
	if err != nil {
		return
	}
	var _ cipher.Stream = stream
	// 头部 16B 保持明文,其余 XOR
	if len(src) <= chacha20.NonceSize {
		copy(dst, src)
		return
	}
	copy(dst[:chacha20.NonceSize], src[:chacha20.NonceSize])
	stream.XORKeyStream(dst[chacha20.NonceSize:], src[chacha20.NonceSize:])
	_ = encrypt
}

// ConfigureKCPSession applies the fast-mode parameters.
func ConfigureKCPSession(sess *kcp.UDPSession) {
	sess.SetStreamMode(true) // 帧层自携长度前缀
	sess.SetWriteDelay(false)
	sess.SetNoDelay(1, 20, 2, 1) // fast3
	sess.SetWindowSize(kcpSndWnd, kcpRcvWnd)
	sess.SetMtu(kcpMTU)
	sess.SetACKNoDelay(true)
	sess.SetReadBuffer(4 * 1024 * 1024)
	sess.SetWriteBuffer(4 * 1024 * 1024)
	sess.SetDeadline(time.Time{})
}

// KCPServer demuxes per-peer KCP sessions from a shared UDP socket.
type KCPServer struct {
	ln *kcp.Listener
}

func ServeKCP(conn net.PacketConn, secret []byte) (*KCPServer, error) {
	block, err := NewKCPBlockCrypt(secret)
	if err != nil {
		return nil, err
	}
	ln, err := kcp.ServeConn(block, KCPDataShards, KCPParityShards, conn)
	if err != nil {
		return nil, err
	}
	return &KCPServer{ln: ln}, nil
}

func (s *KCPServer) Accept() (*kcp.UDPSession, error) {
	sess, err := s.ln.AcceptKCP()
	if err != nil {
		return nil, err
	}
	ConfigureKCPSession(sess)
	return sess, nil
}

func (s *KCPServer) Close() error {
	if s.ln == nil {
		return nil
	}
	return s.ln.Close()
}

// DialKCP establishes a configured KCP session to addr.
func DialKCP(addr string, secret []byte) (*kcp.UDPSession, error) {
	block, err := NewKCPBlockCrypt(secret)
	if err != nil {
		return nil, err
	}
	sess, err := kcp.DialWithOptions(addr, block, KCPDataShards, KCPParityShards)
	if err != nil {
		return nil, fmt.Errorf("elyrax: kcp dial: %w", err)
	}
	ConfigureKCPSession(sess)
	return sess, nil
}
