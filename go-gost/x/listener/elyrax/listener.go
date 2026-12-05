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
	secret  []byte
	route   string
	ln      net.Listener
	accCh   chan net.Conn
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	logger  logger.Logger
	options listener.Options
}

func (l *elyraxListener) Init(md mdata.Metadata) (err error) {
	l.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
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
	base := &net.ListenConfig{}
	ln, err := base.Listen(contextBackground(), "tcp", l.options.Addr)
	if err != nil {
		return err
	}
	l.ln = ln
	go l.acceptLoop()
	return nil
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

func (l *elyraxListener) handshakeAndDeliver(raw net.Conn) {
	conn, err := codec.NewConn(raw, l.secret, l.route, nil)
	if err != nil {
		if l.logger != nil {
			l.logger.Debugf("elyrax: handshake rejected: %v", err)
		}
		return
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
