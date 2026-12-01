// Package secure implements the Secure/SecureX tunnel dialer (client
// side of the verified PortForwardGo-compatible protocol).
//
// The dialer performs the verified two-connection handshake: a probe
// connection learns the IP the server observes, then a formal connection
// authenticates with md5(observed IP) and becomes the tunnel stream.
package secure

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/logger"
	mdata "github.com/go-gost/core/metadata"
	codec "github.com/go-gost/x/internal/secure"
	mdutil "github.com/go-gost/x/metadata/util"
	"github.com/go-gost/x/registry"
	"github.com/xtaci/kcp-go/v5"
)

func init() {
	registry.DialerRegistry().Register(codec.ProtocolSecure, NewDialer)
	registry.DialerRegistry().Register(codec.ProtocolSecureX, NewSecureXDialer)
}

// NewDialer creates a Secure (AES-128-GCM) dialer.
func NewDialer(opts ...dialer.Option) dialer.Dialer {
	return newDialer(codec.ProtocolSecure, opts...)
}

// NewSecureXDialer creates a SecureX (ChaCha20-Poly1305) dialer.
func NewSecureXDialer(opts ...dialer.Option) dialer.Dialer {
	return newDialer(codec.ProtocolSecureX, opts...)
}

func newDialer(protocol string, opts ...dialer.Option) dialer.Dialer {
	options := dialer.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &secureDialer{
		protocol: protocol,
		logger:   options.Logger,
		options:  options,
	}
}

type secureDialer struct {
	protocol string
	ruleID   string
	aeadKey  []byte
	useKCP   bool // metadata "kcp": true → UDP/KCP 数据面
	logger   logger.Logger
	options  dialer.Options
}

func (d *secureDialer) Init(md mdata.Metadata) (err error) {
	d.ruleID = mdutil.GetString(md, "secure.ruleId")
	d.useKCP = mdutil.GetBool(md, "kcp")
	secretHex := mdutil.GetString(md, "secure.secret")
	if secretHex == "" {
		return errors.New("secure: missing metadata secure.secret")
	}
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return fmt.Errorf("secure: bad secret hex: %w", err)
	}
	if _, err := codec.AEADFromSecret(d.protocol, secret); err != nil {
		return err
	}
	d.aeadKey = secret
	return nil
}

// Dial establishes the probe connection, learns the observed IP, then
// opens the formal tunnel connection and returns it as a net.Conn.
func (d *secureDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	var options dialer.DialOptions
	for _, opt := range opts {
		opt(&options)
	}

	if d.useKCP {
		return d.dialKCP(ctx, addr, options)
	}

	observedIP, err := d.probe(ctx, addr, options)
	if err != nil {
		return nil, err
	}

	return d.dialFormal(ctx, addr, options, observedIP)
}

// dialKCP establishes the UDP/KCP data plane: probe session learns the
// observed IP, then a formal session (Type=0x40, nat=2) becomes the
// tunnel stream. The framed-AEAD codec is shared with the TCP path.
func (d *secureDialer) dialKCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	observedIP, err := d.kcpProbe(ctx, addr, options)
	if err != nil {
		return nil, err
	}

	block, err := codec.NewKCPBlockCrypt(d.protocol, d.aeadKey)
	if err != nil {
		return nil, err
	}
	sess, err := kcp.DialWithOptions(addr, block, codec.KCPDataShards, codec.KCPParityShards)
	if err != nil {
		return nil, fmt.Errorf("secure: kcp dial: %w", err)
	}
	codec.ConfigureKCPSession(sess)

	aead, err := codec.AEADFromSecret(d.protocol, d.aeadKey)
	if err != nil {
		sess.Close()
		return nil, err
	}
	stream := codec.NewStream(sess, codec.Config{AEAD: aead}, true)

	pkt := codec.AuthPacket{
		Type:      codec.TypeUDP,
		Timestamp: time.Now().Unix(),
		RuleID:    d.ruleID,
		NAT:       codec.NATPair,
		Padding:   randomInt(150, 250),
		MD5Auth:   md5Hex(observedIP),
	}
	if _, err := stream.Write(codec.BuildAuthPacket(pkt)); err != nil {
		sess.Close()
		return nil, fmt.Errorf("secure: kcp formal write: %w", err)
	}
	return stream, nil
}

func (d *secureDialer) kcpProbe(ctx context.Context, addr string, options dialer.DialOptions) (string, error) {
	block, err := codec.NewKCPBlockCrypt(d.protocol, d.aeadKey)
	if err != nil {
		return "", err
	}
	sess, err := kcp.DialWithOptions(addr, block, codec.KCPDataShards, codec.KCPParityShards)
	if err != nil {
		return "", fmt.Errorf("secure: kcp probe dial: %w", err)
	}
	defer sess.Close()
	codec.ConfigureKCPSession(sess)

	aead, err := codec.AEADFromSecret(d.protocol, d.aeadKey)
	if err != nil {
		return "", err
	}
	stream := codec.NewStream(sess, codec.Config{AEAD: aead}, true)

	pkt := codec.AuthPacket{
		Type:      codec.TypeUDP,
		Timestamp: time.Now().Unix(),
		RuleID:    d.ruleID,
		NAT:       codec.NATProbe,
		Padding:   randomInt(150, 250),
	}
	if _, err := stream.Write(codec.BuildAuthPacket(pkt)); err != nil {
		return "", fmt.Errorf("secure: kcp probe write: %w", err)
	}

	_ = sess.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 256)
	n, err := stream.Read(buf)
	if err != nil {
		return "", fmt.Errorf("secure: kcp probe read: %w", err)
	}
	ip, err := codec.ParseProbeResponse(buf[:n])
	if err != nil {
		return "", err
	}
	return ip, nil
}

func (d *secureDialer) probe(ctx context.Context, addr string, options dialer.DialOptions) (string, error) {
	conn, err := d.dialTCP(ctx, addr, options)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	aead, err := codec.AEADFromSecret(d.protocol, d.aeadKey)
	if err != nil {
		return "", err
	}
	stream := codec.NewStream(conn, codec.Config{AEAD: aead}, true)

	pkt := codec.AuthPacket{
		Type:      codec.TypeTCP,
		Timestamp: time.Now().Unix(),
		RuleID:    d.ruleID,
		NAT:       codec.NATProbe,
		Padding:   randomInt(150, 250),
	}
	if _, err := stream.Write(codec.BuildAuthPacket(pkt)); err != nil {
		return "", fmt.Errorf("secure: probe write: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 256)
	n, err := stream.Read(buf)
	if err != nil {
		return "", fmt.Errorf("secure: probe read: %w", err)
	}
	ip, err := codec.ParseProbeResponse(buf[:n])
	if err != nil {
		return "", err
	}
	return ip, nil
}

func (d *secureDialer) dialFormal(ctx context.Context, addr string, options dialer.DialOptions, observedIP string) (net.Conn, error) {
	conn, err := d.dialTCP(ctx, addr, options)
	if err != nil {
		return nil, err
	}

	aead, err := codec.AEADFromSecret(d.protocol, d.aeadKey)
	if err != nil {
		conn.Close()
		return nil, err
	}
	stream := codec.NewStream(conn, codec.Config{AEAD: aead}, true)

	pkt := codec.AuthPacket{
		Type:      codec.TypeTCP,
		Timestamp: time.Now().Unix(),
		RuleID:    d.ruleID,
		NAT:       codec.NATTunnel,
		Padding:   randomInt(50, 150),
		MD5Auth:   md5Hex(observedIP),
	}
	if _, err := stream.Write(codec.BuildAuthPacket(pkt)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("secure: formal write: %w", err)
	}
	return stream, nil
}

func (d *secureDialer) dialTCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	if options.Dialer != nil {
		return options.Dialer.Dial(ctx, "tcp", addr)
	}
	nd := &net.Dialer{}
	return nd.DialContext(ctx, "tcp", addr)
}

// md5Hex returns the verified auth value: lowercase hex md5 of the
// observed IP string (docs/p0-protocol-verification.md).
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomInt(min, max int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}
