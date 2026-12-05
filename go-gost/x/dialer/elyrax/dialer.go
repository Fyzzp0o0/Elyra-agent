// Package elyrax implements the ElyraX tunnel dialer (initiator side).
// It replaces the legacy Secure/SecureX dialer.
package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/logger"
	mdata "github.com/go-gost/core/metadata"
	codec "github.com/go-gost/x/internal/elyrax"
	mdutil "github.com/go-gost/x/metadata/util"
	"github.com/go-gost/x/registry"
)

func init() {
	registry.DialerRegistry().Register(codec.Protocol, NewDialer)
}

// NewDialer creates an ElyraX dialer.
func NewDialer(opts ...dialer.Option) dialer.Dialer {
	options := dialer.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &elyraxDialer{
		logger:  options.Logger,
		options: options,
	}
}

type elyraxDialer struct {
	secret  []byte
	route   string
	logger  logger.Logger
	options dialer.Options
}

func (d *elyraxDialer) Init(md mdata.Metadata) (err error) {
	d.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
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
	d.secret = secret
	return nil
}

// Dial establishes one TCP connection and performs the IKpsk2 handshake,
// returning the AEAD-framed conn.
func (d *elyraxDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	var options dialer.DialOptions
	for _, opt := range opts {
		opt(&options)
	}
	var raw net.Conn
	var err error
	if options.Dialer != nil {
		raw, err = options.Dialer.Dial(ctx, "tcp", addr)
	} else {
		nd := &net.Dialer{}
		raw, err = nd.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("elyrax: dial: %w", err)
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		raw.Close()
		return nil, err
	}
	conn, err := codec.DialElyraX(raw, d.secret, d.route, codecBuildPayload(d.route, token))
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("elyrax: handshake: %w", err)
	}
	return conn, nil
}
