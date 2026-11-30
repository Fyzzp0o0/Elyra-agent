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
	protocol string
	ruleID   string
	aeadKey  []byte
	logger   logger.Logger
	options  listener.Options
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

	network := "tcp"
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), network, l.options.Addr)
	if err != nil {
		return err
	}
	l.ln = ln
	return nil
}

// Accept returns the next authenticated tunnel stream. Probe connections
// are answered and discarded transparently.
func (l *secureListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return nil, err
		}
		remoteIP := observedIP(conn.RemoteAddr())
		aead, err := codec.AEADFromSecret(l.protocol, l.aeadKey)
		if err != nil {
			conn.Close()
			return nil, err
		}
		stream := codec.NewStream(conn, codec.Config{AEAD: aead}, false)

		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 2048)
		n, err := stream.Read(buf)
		if err != nil {
			conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Time{})

		pkt, err := codec.ParseAuthPacket(buf[:n])
		if err != nil {
			conn.Close()
			continue
		}
		if pkt.Type != codec.TypeTCP {
			conn.Close()
			continue
		}
		if pkt.NAT == codec.NATProbe {
			// Verified: the probe response is the bare observed IP string.
			_, _ = stream.Write(codec.BuildProbeResponse(remoteIP))
			conn.Close()
			continue
		}
		if l.ruleID != "" && pkt.RuleID != l.ruleID {
			conn.Close()
			continue
		}
		if pkt.MD5Auth != md5Hex(remoteIP) {
			conn.Close()
			continue
		}
		return stream, nil
	}
}

func (l *secureListener) Addr() net.Addr {
	return l.ln.Addr()
}

func (l *secureListener) Close() error {
	return l.ln.Close()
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
