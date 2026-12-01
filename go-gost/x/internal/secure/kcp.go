package secure

import (
	"net"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

// KCP session parameters for the Secure/SecureX UDP data plane.
// FEC is disabled: kcp-go's block crypt buffer contract requires
// no expansion, and ARQ retransmission covers loss.
const (
	kcpMTU      = 1350
	kcpSndWnd   = 4096
	kcpRcvWnd   = 4096
	kcpReadBuf  = 4 * 1024 * 1024
	kcpWriteBuf = 4 * 1024 * 1024
	// KCPDataShards/KCPParityShards: FEC 关闭(kcp-go 块加密缓冲契约
	// 要求无扩展,重传由 ARQ 覆盖)。
	KCPDataShards   = 0
	KCPParityShards = 0
)

func ConfigureKCPSession(sess *kcp.UDPSession) {
	sess.SetStreamMode(true) // 帧编解码自携长度前缀,需要字节流语义
	sess.SetWriteDelay(false)
	sess.SetNoDelay(1, 20, 2, 1) // fast3
	sess.SetWindowSize(kcpSndWnd, kcpRcvWnd)
	sess.SetMtu(kcpMTU)
	sess.SetACKNoDelay(true)
	sess.SetReadBuffer(kcpReadBuf)
	sess.SetWriteBuffer(kcpWriteBuf)
	sess.SetDeadline(time.Time{})
}

// KCPServer demuxes per-peer KCP sessions from a shared UDP socket.
type KCPServer struct {
	ln *kcp.Listener
}

// ServeKCP wraps a UDP socket into a KCP session demuxer.
func ServeKCP(conn net.PacketConn, block kcp.BlockCrypt) (*KCPServer, error) {
	ln, err := kcp.ServeConn(block, KCPDataShards, KCPParityShards, conn)
	if err != nil {
		return nil, err
	}
	return &KCPServer{ln: ln}, nil
}

// Accept returns the next configured KCP session.
func (s *KCPServer) Accept() (*kcp.UDPSession, error) {
	sess, err := s.ln.AcceptKCP()
	if err != nil {
		return nil, err
	}
	ConfigureKCPSession(sess)
	return sess, nil
}

func (s *KCPServer) Close() error {
	return s.ln.Close()
}
