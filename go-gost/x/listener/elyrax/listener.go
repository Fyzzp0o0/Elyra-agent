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
	secret    []byte
	route     string
	useKCP    bool
	fec       bool
	shape     bool
	ln        net.Listener
	kcpSrv    *codec.KCPServer
	accCh     chan net.Conn
	done      chan struct{}
	once      sync.Once
	mu        sync.Mutex
	pending   map[string]*codec.Conn
	pendingMu sync.Mutex
	logger    logger.Logger
	options   listener.Options
}

func (l *elyraxListener) Init(md mdata.Metadata) (err error) {
	l.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
	l.useKCP = mdutil.GetBool(md, "kcp")
	l.fec = mdutil.GetString(md, "elyrax.fec") == "on"
	l.shape = mdutil.GetBool(md, "elyrax.shape")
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
	l.pending = make(map[string]*codec.Conn)
	base := &net.ListenConfig{}
	ln, err := base.Listen(contextBackground(), "tcp", l.options.Addr)
	if err != nil {
		return err
	}
	l.ln = ln
	go l.acceptLoop()
	if l.useKCP {
		// UDP/KCP 同端口双栈(竞速拨号的接收侧):绑定 TCP 监听实际端口,
		// 保证与 ln.Addr() 端口号一致(:0 测试下 UDP 不会漂到别的端口)。
		// 监听器重建时旧 UDP socket 可能尚未释放,绑定失败被静默吞掉
		// 会让新监听器永久缺失 KCP 服务端(现场实证:重启后 ~30s 配置
		// 重推,KCP 随即死亡)——改为后台重试绑定,自愈。
		go l.serveKCPWithRetry(secret)
	}
	return nil
}

// serveKCPWithRetry binds the UDP/KCP server on the listener's port,
// retrying for a short window so a transient bind conflict during
// listener recreation never leaves the listener without a KCP side.
func (l *elyraxListener) serveKCPWithRetry(secret []byte) {
	addr := l.ln.Addr().String()
	for attempt := 0; attempt < 10; attempt++ {
		select {
		case <-l.done:
			return
		default:
		}
		pc, err := net.ListenPacket("udp", addr)
		if err == nil {
			srv, serr := codec.ServeKCP(pc, secret, l.fec)
			if serr == nil {
				l.kcpSrv = srv
				go l.kcpAcceptLoop()
				return
			}
			pc.Close()
		}
		time.Sleep(500 * time.Millisecond)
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
		if l.kcpSrv != nil {
			l.kcpSrv.Close()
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
		go l.handshakeAndDeliver(raw)
	}
}

func (l *elyraxListener) kcpAcceptLoop() {
	for {
		sess, err := l.kcpSrv.Accept()
		if err != nil {
			// 瞬态错误(杂散 UDP 包/ICMP 等)不得让循环永久退出:
			// 曾经一次 Accept 错误就杀死整个 KCP 接收,此后所有
			// 竞速握手挂起,每条连接白等 1.5s 配对宽限。
			select {
			case <-l.done:
				return
			default:
			}
			time.Sleep(time.Second)
			continue
		}
		go l.handshakeAndDeliver(sess)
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
	l.pairAndDeliver(conn)
}

// pairAndDeliver pairs the TCP and KCP conns of one dialer (same session
// token) into a PairConn; a lone conn is delivered after a short grace.
// 纯 TCP 隧道没有可配对的第二路,等待宽限期只会让每条新连接多等
// 1.5 秒——立即交付。
func (l *elyraxListener) pairAndDeliver(conn *codec.Conn) {
	if !l.useKCP {
		l.deliver(conn)
		return
	}
	key := string(conn.Token)
	l.pendingMu.Lock()
	other, ok := l.pending[key]
	if ok {
		delete(l.pending, key)
		l.pendingMu.Unlock()
		l.deliver(codec.NewPairConn(other, conn))
		return
	}
	l.pending[key] = conn
	l.pendingMu.Unlock()
	time.AfterFunc(1500*time.Millisecond, func() {
		l.pendingMu.Lock()
		if l.pending[key] != conn {
			l.pendingMu.Unlock()
			return
		}
		delete(l.pending, key)
		l.pendingMu.Unlock()
		l.deliver(conn)
	})
}

func (l *elyraxListener) deliver(conn net.Conn) {
	select {
	case l.accCh <- conn:
	case <-l.done:
		conn.Close()
	}
}

type emptyAddr struct{}

func (emptyAddr) Network() string { return "tcp" }
func (emptyAddr) String() string  { return ":0" }
