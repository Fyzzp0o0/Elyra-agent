// QUIC transport for the ElyraX data plane: 同一套握手+帧层跑在
// quic-go 的可靠流上(替代已移除的 KCP)。UDP 承载、自带拥塞控制
// 与连接生命周期管理,不存在 kcp-go 那类监听器死亡问题。
package elyrax

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

const quicALPN = "elyrax-quic"

// quicClientTLS builds the dialer-side TLS config. ElyraX 自身握手
// 提供加密与认证,QUIC 的 TLS 仅作为传输层外壳,故跳过证书校验。
func quicClientTLS() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{quicALPN},
	}
}

// quicServerTLS generates one in-memory self-signed cert per listener.
// 证书只服务 QUIC 握手外壳;身份由内层 ElyraX 保证。
func quicServerTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "elyrax"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{quicALPN},
	}, nil
}

// DialQUIC dials addr over QUIC, opens a stream and completes the
// ElyraX handshake on it. The returned conn is the elyrax-framed
// stream; closing it closes the underlying QUIC connection.
func DialQUIC(ctx context.Context, addr string, secret []byte, route string) (*Conn, error) {
	conn, err := quic.DialAddr(ctx, addr, quicClientTLS(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(0, "open stream")
		return nil, err
	}
	sc := &quicStreamConn{Stream: stream, conn: conn}
	_ = sc.SetDeadline(time.Now().Add(5 * time.Second))
	c, err := DialElyraX(sc, secret, route, BuildPayload(route, nil))
	if err != nil {
		sc.Close()
		return nil, err
	}
	_ = sc.SetDeadline(time.Time{})
	go c.probeDropWindowAsync()
	return c, nil
}

// quicStreamConn adapts a quic-go stream to net.Conn; closing the
// stream also closes the owning QUIC connection.
type quicStreamConn struct {
	*quic.Stream
	conn *quic.Conn
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *quicStreamConn) Close() error {
	c.Stream.CancelRead(0)
	err := c.Stream.Close()
	c.conn.CloseWithError(0, "closed")
	return err
}

// QUICServer accepts QUIC connections on a shared UDP socket and hands
// each first stream (after the ElyraX handshake) to the listener.
type QUICServer struct {
	pc      net.PacketConn
	ln      *quic.Listener
	deliver func(net.Conn)
}

// ServeQUIC starts the QUIC server on the given UDP socket.
func ServeQUIC(pc net.PacketConn, deliver func(net.Conn)) (*QUICServer, error) {
	tlsCfg, err := quicServerTLS()
	if err != nil {
		return nil, err
	}
	ln, err := quic.Listen(pc, tlsCfg, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return nil, err
	}
	s := &QUICServer{pc: pc, ln: ln, deliver: deliver}
	go s.acceptLoop()
	return s, nil
}

// acceptLoop 逐连接接收,取每条连接的第一个流做 ElyraX 握手。
func (s *QUICServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func(conn *quic.Conn) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				conn.CloseWithError(0, "accept stream")
				return
			}
			sc := &quicStreamConn{Stream: stream, conn: conn}
			// 原样交付流连接:监听器的 handshakeAndDeliver 负责
			// ElyraX 握手(避免双重握手)。
			s.deliver(sc)
		}(conn)
	}
}

// Close 释放 QUIC 监听与底层 socket(端口即释放)。
func (s *QUICServer) Close() error {
	if s.ln == nil {
		return nil
	}
	err := s.ln.Close()
	s.pc.Close()
	return err
}
