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
	"syscall"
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

const (
	// QUIC 绑定/重建退避:初始 300ms,指数翻倍封顶 15s(重建时旧 UDP
	// socket 可能短暂残留,端口一空即自愈)。
	defaultQUICRetryDelay    = 300 * time.Millisecond
	defaultQUICRetryMaxDelay = 15 * time.Second
)

// NewListener creates an ElyraX listener.
func NewListener(opts ...listener.Option) listener.Listener {
	options := listener.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &elyraxListener{
		logger:                options.Logger,
		options:               options,
		quicRetryInitialDelay: defaultQUICRetryDelay,
		quicRetryMaxDelay:     defaultQUICRetryMaxDelay,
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
	mu      sync.Mutex // 保护 udpConn/quicSrv(Close 与 serve 循环并发)
	// QUIC 绑定/重建退避参数(测试经实例字段注入短值)。
	quicRetryInitialDelay time.Duration
	quicRetryMaxDelay     time.Duration
	logger                logger.Logger
	options               listener.Options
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

// isClosed reports whether the listener has been closed.
func (l *elyraxListener) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// sleepInterruptible waits for delay; Close interrupts it immediately.
// It returns false when the listener was closed (caller should exit).
func (l *elyraxListener) sleepInterruptible(delay time.Duration) bool {
	select {
	case <-l.done:
		return false
	case <-time.After(delay):
		return true
	}
}

// quicNextDelay advances the exponential backoff (capped).
func (l *elyraxListener) quicNextDelay(delay time.Duration) time.Duration {
	delay *= 2
	if delay > l.quicRetryMaxDelay {
		delay = l.quicRetryMaxDelay
	}
	return delay
}

// storeQUIC publishes a freshly built QUIC server. It returns false when
// the listener is already closed (the caller must clean up), closing the
// Close-vs-rebuild race that previously leaked the socket.
func (l *elyraxListener) storeQUIC(pc net.PacketConn, srv *codec.QUICServer) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClosed() {
		return false
	}
	l.udpConn = pc
	l.quicSrv = srv
	return true
}

// clearQUIC drops references to a dead QUIC instance, but only if they
// still point at that exact instance.
func (l *elyraxListener) clearQUIC(pc net.PacketConn, srv *codec.QUICServer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.udpConn == pc {
		l.udpConn = nil
	}
	if l.quicSrv == srv {
		l.quicSrv = nil
	}
}

// serveQUICWithRetry binds and serves the UDP/QUIC side on the listener's
// port, retrying transient bind conflicts with capped exponential backoff
// (listener recreation leaves a stale UDP socket for a while). Once
// serving, it monitors the socket: if the socket dies (transport/accept
// loop failure — quic-go v0.58 closes the socket it was handed), the old
// server is closed and the whole bind+serve flow is rebuilt on the same
// port, so a dead accept loop never leaves the listener without a QUIC
// side. Every sleep and wait is interruptible by Close.
func (l *elyraxListener) serveQUICWithRetry(secret []byte) {
	addr := l.ln.Addr().String()
	delay := l.quicRetryInitialDelay
	for {
		if l.isClosed() {
			return
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			if !l.sleepInterruptible(delay) {
				return
			}
			delay = l.quicNextDelay(delay)
			continue
		}
		w := &watchPacketConn{PacketConn: pc, died: make(chan struct{})}
		srv, serr := codec.ServeQUIC(w, l.handshakeAndDeliver)
		if serr != nil {
			w.Close()
			if !l.sleepInterruptible(delay) {
				return
			}
			delay = l.quicNextDelay(delay)
			continue
		}
		if !l.storeQUIC(w, srv) {
			srv.Close()
			return
		}
		started := time.Now()
		select {
		case <-l.done:
			srv.Close()
			return
		case <-w.died:
			// accept 循环/传输层死亡:socket 已被关闭,先关旧实例
			// (幂等,释放端口),再重新走绑定+服务流程。
			srv.Close()
		}
		l.clearQUIC(w, srv)
		// 稳定运行过一段时间的实例死亡按瞬时故障处理(退避复位);
		// 起服务即死则视为持续故障,退避继续翻倍,避免 300ms 紧循环。
		if time.Since(started) < l.quicRetryInitialDelay*30 {
			delay = l.quicNextDelay(delay)
		} else {
			delay = l.quicRetryInitialDelay
		}
	}
}

// watchPacketConn wraps the QUIC UDP socket so the serve loop can detect
// when the socket is closed out from under the server (transport death or
// listener Close): quic-go closes the PacketConn it was handed when its
// accept loop dies, which signals the rebuild path.
type watchPacketConn struct {
	net.PacketConn
	once sync.Once
	died chan struct{}
}

func (w *watchPacketConn) Close() error {
	w.once.Do(func() { close(w.died) })
	return w.PacketConn.Close()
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
		// 永久缺失),双保险。持 mu 读取,避免与 serve 循环竞态。
		l.mu.Lock()
		pc, srv := l.udpConn, l.quicSrv
		l.udpConn, l.quicSrv = nil, nil
		l.mu.Unlock()
		if pc != nil {
			pc.Close()
		}
		if srv != nil {
			srv.Close()
		}
	})
	return nil
}

func (l *elyraxListener) acceptLoop() {
	backoff := l.quicRetryInitialDelay
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue // accept 超时:瞬时,直接重试
			}
			if isTransientAcceptError(err) {
				// 修复(AGENT-006):EMFILE/EINTR/ECONNABORTED 等瞬时错误
				// 退避重试,与 QUIC 侧重试-重建策略对称;不再因单次
				// 瞬时故障关闭整个 TCP 监听器。
				if !l.sleepInterruptible(backoff) {
					return
				}
				backoff = l.quicNextDelay(backoff)
				continue
			}
			// 非瞬时错误(或外部关闭):保持历史行为,关闭整个监听器。
			l.Close()
			return
		}
		backoff = l.quicRetryInitialDelay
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

// isTransientAcceptError reports accept-time errors worth retrying instead
// of tearing the whole listener down (AGENT-006).
func isTransientAcceptError(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.ECONNABORTED)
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
