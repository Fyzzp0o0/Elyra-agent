// Package secure implements the Secure/SecureX tunnel listener (server
// side of the verified PortForwardGo-compatible protocol).
//
// Accept performs the verified handshake per connection: probe packets
// (nat=1) are answered with the client's observed IP and closed; formal
// packets (nat=2/3) are authenticated by md5(observed IP) and the
// connection is returned as the tunnel stream.
package secure

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	mdata "github.com/go-gost/core/metadata"
	codec "github.com/go-gost/x/internal/secure"
	mdutil "github.com/go-gost/x/metadata/util"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.ListenerRegistry().Register(codec.ProtocolSecure, NewListener)
	registry.ListenerRegistry().Register(codec.ProtocolSecureX, NewSecureXListener)
}

// NewListener creates a Secure (AES-128-GCM) listener.
func NewListener(opts ...listener.Option) listener.Listener {
	return newListener(codec.ProtocolSecure, opts...)
}

// NewSecureXListener creates a SecureX (ChaCha20-Poly1305) listener.
func NewSecureXListener(opts ...listener.Option) listener.Listener {
	return newListener(codec.ProtocolSecureX, opts...)
}

func newListener(protocol string, opts ...listener.Option) listener.Listener {
	options := listener.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &secureListener{
		protocol: protocol,
		logger:   options.Logger,
		options:  options,
	}
}

type secureListener struct {
	ln       net.Listener
	udpConn  *net.UDPConn
	kcpSrv   *codec.KCPServer
	protocol string
	ruleID   string
	aeadKey  []byte
	logger   logger.Logger
	options  listener.Options

	accCh chan net.Conn
	done  chan struct{}
}

func (l *secureListener) Init(md mdata.Metadata) (err error) {
	l.ruleID = mdutil.GetString(md, "secure.ruleId")
	secretHex := mdutil.GetString(md, "secure.secret")
	if secretHex == "" {
		return errors.New("secure: missing metadata secure.secret")
	}
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return fmt.Errorf("secure: bad secret hex: %w", err)
	}
	if _, err := codec.AEADFromSecret(l.protocol, secret); err != nil {
		return err
	}
	l.aeadKey = secret

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", l.options.Addr)
	if err != nil {
		return err
	}
	l.ln = ln

	// UDP/KCP 数据面:同一端口双开 TCP 与 UDP(PFG 完全体行为)。
	udpAddr, err := udpAddrFromTCPAddr(l.ln.Addr())
	if err != nil {
		ln.Close()
		return err
	}
	udpConn, err := lc.ListenPacket(context.Background(), "udp", udpAddr.String())
	if err != nil {
		ln.Close()
		return fmt.Errorf("secure: udp listen: %w", err)
	}
	l.udpConn = udpConn.(*net.UDPConn)

	block, err := codec.NewKCPBlockCrypt(l.protocol, l.aeadKey)
	if err != nil {
		ln.Close()
		udpConn.Close()
		return err
	}
	kcpSrv, err := codec.ServeKCP(udpConn, block)
	if err != nil {
		ln.Close()
		udpConn.Close()
		return err
	}
	l.kcpSrv = kcpSrv

	l.accCh = make(chan net.Conn, 16)
	l.done = make(chan struct{})
	go l.tcpAcceptLoop()
	go l.kcpAcceptLoop()
	return nil
}

// udpAddrFromTCPAddr mirrors a TCP listen address onto UDP.
func udpAddrFromTCPAddr(addr net.Addr) (*net.UDPAddr, error) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return nil, errors.New("secure: not a tcp address")
	}
	return &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port, Zone: tcpAddr.Zone}, nil
}

// Accept returns the next authenticated tunnel stream (TCP or KCP).
// Probe connections are answered and discarded transparently.
func (l *secureListener) Accept() (net.Conn, error) {
	select {
	case conn, ok := <-l.accCh:
		if !ok {
			return nil, errors.New("secure: listener closed")
		}
		return conn, nil
	case <-l.done:
		return nil, errors.New("secure: listener closed")
	}
}

func (l *secureListener) tcpAcceptLoop() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			l.fail()
			return
		}
		go l.authenticateAndDeliver(conn, codec.TypeTCP, codec.NATTunnel)
	}
}

func (l *secureListener) kcpAcceptLoop() {
	for {
		sess, err := l.kcpSrv.Accept()
		if err != nil {
			l.fail()
			return
		}
		go l.authenticateAndDeliver(sess, codec.TypeUDP, codec.NATPair)
	}
}

// authenticateAndDeliver 在独立 goroutine 内握手并投递,避免单个
// 慢会话(重传/畸形包)阻塞整个 accept 循环。
func (l *secureListener) authenticateAndDeliver(conn net.Conn, wantType byte, formalNAT byte) {
	stream, ok := l.authenticate(conn, wantType, formalNAT)
	if !ok {
		return
	}
	select {
	case l.accCh <- stream:
	case <-l.done:
		stream.Close()
	}
}

// authenticate runs the handshake over a raw conn and returns the framed
// stream when the formal packet verifies; probe packets are answered and
// discarded (returns ok=false).
func (l *secureListener) authenticate(conn net.Conn, wantType byte, formalNAT byte) (*codec.Stream, bool) {
	remoteIP := observedIP(conn.RemoteAddr())
	aead, err := codec.AEADFromSecret(l.protocol, l.aeadKey)
	if err != nil {
		conn.Close()
		return nil, false
	}
	stream := codec.NewStream(conn, codec.Config{AEAD: aead}, false)

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, err := stream.Read(buf)
	if err != nil {
		conn.Close()
		return nil, false
	}
	_ = conn.SetReadDeadline(time.Time{})

	pkt, err := codec.ParseAuthPacket(buf[:n])
	if err != nil {
		conn.Close()
		return nil, false
	}
	if pkt.Type != wantType {
		conn.Close()
		return nil, false
	}
	if pkt.NAT == codec.NATProbe {
		// Verified: the probe response is the bare observed IP string.
		_, _ = stream.Write(codec.BuildProbeResponse(remoteIP))
		conn.Close()
		return nil, false
	}
	if pkt.NAT != formalNAT {
		conn.Close()
		return nil, false
	}
	if l.ruleID != "" && pkt.RuleID != l.ruleID {
		conn.Close()
		return nil, false
	}
	if pkt.MD5Auth != md5Hex(remoteIP) {
		conn.Close()
		return nil, false
	}
	return stream, true
}

func (l *secureListener) fail() {
	select {
	case <-l.done:
	default:
		close(l.done)
		close(l.accCh)
	}
}

func (l *secureListener) Addr() net.Addr {
	return l.ln.Addr()
}

func (l *secureListener) Close() error {
	l.fail()
	errTCP := l.ln.Close()
	var errUDP, errKCP error
	if l.udpConn != nil {
		errUDP = l.udpConn.Close()
	}
	if l.kcpSrv != nil {
		errKCP = l.kcpSrv.Close()
	}
	if errTCP != nil {
		return errTCP
	}
	if errUDP != nil {
		return errUDP
	}
	return errKCP
}

// observedIP returns the host portion of the remote address, matching the
// verified md5 auth input (the bare IP string the server sees).
func observedIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	host = strings.Trim(host, "[]")
	return host
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
