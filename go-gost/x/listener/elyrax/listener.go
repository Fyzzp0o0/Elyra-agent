// Package elyrax implements the ElyraX tunnel listener (responder side).
// It replaces the legacy Secure/SecureX listener.
package elyrax

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	mdata "github.com/go-gost/core/metadata"
	codec "github.com/go-gost/x/internal/elyrax"
	mdutil "github.com/go-gost/x/metadata/util"
	stats_wrapper "github.com/go-gost/x/observer/stats/wrapper"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.ListenerRegistry().Register(codec.Protocol, NewListener)
}

// NewListener creates an ElyraX listener.
func NewListener(opts ...listener.Option) listener.Listener {
	options := listener.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &elyraxListener{
		logger:  options.Logger,
		options: options,
	}
}

type elyraxListener struct {
	udpConn net.PacketConn // QUIC socket 直引用(Close 双保险释放)
	secret  []byte
	route   string
	useQUIC bool
	wsMode  string // "ws" | "wss" | ""
	shape   bool
	obfs    bool
	ln      net.Listener
	quicSrv *codec.QUICServer
	accCh   chan net.Conn
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	logger  logger.Logger
	options listener.Options
}

func (l *elyraxListener) Init(md mdata.Metadata) (err error) {
	l.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
	l.useQUIC = mdutil.GetBool(md, "quic")
	l.wsMode = strings.TrimSpace(mdutil.GetString(md, "ws"))
	if l.wsMode != "ws" && l.wsMode != "wss" {
		l.wsMode = ""
	}
	l.shape = mdutil.GetBool(md, "elyrax.shape")
	l.obfs = mdutil.GetBool(md, "elyrax.obfs")
	secretHex := strings.TrimSpace(mdutil.GetString(md, codec.MetadataSecretKey))
	if secretHex == "" {
		return errors.New("elyrax: missing metadata " + codec.MetadataSecretKey)
	}
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return fmt.Errorf("elyrax: bad secret hex: %w", err)
	}
	if len(secret) != 32 {
		return errors.New("elyrax: secret must be 32 bytes")
	}
	l.secret = secret
	l.accCh = make(chan net.Conn, 16)
	l.done = make(chan struct{})
	l.udpConn = nil
	base := &net.ListenConfig{}
	ln, err := base.Listen(contextBackground(), "tcp", l.options.Addr)
	if err != nil {
		return err
	}
	l.ln = ln
	go l.acceptLoop()
	if l.useQUIC {
		// QUIC 服务端绑定与 TCP 监听相同的端口号(QUIC 在 UDP 上)。
		// 监听器重建时旧 UDP socket 可能尚未释放——保留后台重试绑定,
		// 端口一空即自愈(此前 KCP 时代的现场教训)。
		go l.serveQUICWithRetry(secret)
	}
	return nil
}

// serveQUICWithRetry binds the UDP/QUIC server on the listener's port,
// retrying so a transient bind conflict during listener recreation
// never leaves the listener without a QUIC side.
func (l *elyraxListener) serveQUICWithRetry(secret []byte) {
	addr := l.ln.Addr().String()
	delay := 300 * time.Millisecond
	for attempt := 0; ; attempt++ {
		select {
		case <-l.done:
			return
		default:
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			time.Sleep(delay)
			if delay < 15*time.Second {
				delay = delay * 2
			}
			continue
		}
		srv, serr := codec.ServeQUIC(pc, l.handshakeAndDeliver)
		if serr != nil {
			pc.Close()
			time.Sleep(delay)
			continue
		}
		l.udpConn = pc
		l.quicSrv = srv
		return
	}
}

func (l *elyraxListener) Accept() (net.Conn, error) {
	select {
	case conn, ok := <-l.accCh:
		if !ok {
			return nil, errors.New("elyrax: listener closed")
		}
		return conn, nil
	case <-l.done:
		return nil, errors.New("elyrax: listener closed")
	}
}

func (l *elyraxListener) Addr() net.Addr {
	if l.ln == nil {
		return emptyAddr{}
	}
	return l.ln.Addr()
}

func (l *elyraxListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		if l.ln != nil {
			l.ln.Close()
		}
		// 直接释放 UDP socket(端口残留会令重建后的 QUIC 服务端
		// 永久缺失),双保险。
		if l.udpConn != nil {
			l.udpConn.Close()
		}
		if l.quicSrv != nil {
			l.quicSrv.Close()
		}
	})
	return nil
}

func (l *elyraxListener) acceptLoop() {
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.done:
			default:
				l.Close()
			}
			return
		}
		go func(raw net.Conn) {
			if l.wsMode != "" {
				up, uerr := codec.UpgradeWS(raw, l.wsMode)
				if uerr != nil {
					if l.logger != nil {
						l.logger.Debugf("elyrax: ws upgrade rejected: %v", uerr)
					}
					return
				}
				raw = up
			}
			l.handshakeAndDeliver(raw)
		}(raw)
	}
}

func (l *elyraxListener) handshakeAndDeliver(raw net.Conn) {
	conn, err := codec.NewConn(raw, l.secret, l.route, nil)
	if err != nil {
		if l.logger != nil {
			l.logger.Debugf("elyrax: handshake rejected: %v", err)
		}
		return
	}
	if l.shape {
		conn.EnableShaping(codec.DefaultPadInterval)
	}
	if l.obfs {
		conn.EnableObfs()
	}
	// 带内逐跳状态:每跳定期向上游报告本跳流量与 RTT。
	conn.StartStatusLoop(codec.DefaultStatusInterval)
	// 单路传输:接受即交付,无配对等待
	l.deliver(conn)
}

func (l *elyraxListener) deliver(conn net.Conn) {
	if l.options.Stats != nil {
		conn = stats_wrapper.WrapConn(conn, l.options.Stats)
	}
	select {
	case l.accCh <- conn:
	case <-l.done:
		conn.Close()
	}
}

type emptyAddr struct{}

func (emptyAddr) Network() string { return "tcp" }
func (emptyAddr) String() string  { return ":0" }
