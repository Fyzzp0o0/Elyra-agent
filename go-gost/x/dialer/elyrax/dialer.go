// Package elyrax implements the ElyraX tunnel dialer (initiator side).
// 单路传输:仅 TCP 或仅 QUIC;预建池仅适配仅 TCP。
package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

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
	secret   []byte
	route    string
	useQUIC  bool
	wsMode   string // "ws" | "wss" | ""
	shape    bool   // 轻档特征弱化(包长填充 + 恒速整形)
	obfs     bool   // 帧头无特征混淆
	poolOn   bool
	poolSize int
	// 池周期/退避参数:Init 时从包级默认值初始化,后台 refillLoop
	// 并发读取,测试经实例字段注入短值(勿改包级默认值)。
	poolHealthTick    time.Duration
	poolIdleTimeout   time.Duration
	poolRefillWait    time.Duration
	poolRefillMaxWait time.Duration
	poolRefillMaxFail int
	poolsMu           sync.Mutex
	pools             map[string]*hopPool
	logger            logger.Logger
	options           dialer.Options
}

func (d *elyraxDialer) Init(md mdata.Metadata) (err error) {
	d.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
	d.useQUIC = mdutil.GetBool(md, "quic")
	d.wsMode = strings.TrimSpace(mdutil.GetString(md, "ws"))
	if d.wsMode != "ws" && d.wsMode != "wss" {
		d.wsMode = ""
	}
	d.shape = mdutil.GetBool(md, "elyrax.shape")
	d.obfs = mdutil.GetBool(md, "elyrax.obfs")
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
	// 预建连接池参数(仅适配仅 TCP 单路)。
	d.poolOn = strings.TrimSpace(mdutil.GetString(md, "elyrax.pool")) == "on"
	d.poolSize = mdutil.GetInt(md, "elyrax.pool.size")
	if d.poolSize < 1 {
		d.poolSize = poolDefaultSize
	}
	if d.poolSize > poolMaxSize {
		d.poolSize = poolMaxSize
	}
	// 周期与退避参数:包级默认值 → 实例字段(见 pool.go)。
	d.poolHealthTick = poolDefaultHealthTick
	d.poolIdleTimeout = poolDefaultIdleTimeout
	d.poolRefillWait = poolDefaultRefillWait
	d.poolRefillMaxWait = poolDefaultRefillMaxWait
	d.poolRefillMaxFail = poolDefaultRefillMaxFail
	// 池仅在纯 TCP 单路时生效:shape 整形、ws/wss 载体与 QUIC 单路
	// 均强制关池(此前 ws/quic + pool 会预建无人取用的死池)。
	if d.shape || d.wsMode != "" || d.useQUIC {
		d.poolOn = false
	}
	d.pools = make(map[string]*hopPool)
	// 预热:面板随元数据下发下一跳地址,配置到达即开始补建。
	if d.poolOn {
		if warm := strings.TrimSpace(mdutil.GetString(md, "elyrax.pool.addr")); warm != "" {
			d.ensureRefill(d.poolFor(warm))
		}
	}
	return nil
}

// Dial establishes a single-link tunnel connection. The transport is
// selected by metadata: QUIC (quic=true), WebSocket (ws=ws|wss), or
// plain TCP (default, optionally via the prebuilt pool).
func (d *elyraxDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	var options dialer.DialOptions
	for _, opt := range opts {
		opt(&options)
	}
	if d.useQUIC {
		return d.dialQUIC(ctx, addr, options)
	}
	if d.wsMode != "" {
		return d.dialWS(ctx, addr, options)
	}
	if d.poolEnabled() {
		return d.dialWithPool(ctx, addr, options)
	}
	return d.dialTCP(ctx, addr, options)
}

func (d *elyraxDialer) dialTCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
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
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := d.finishHandshake(raw, nil)
	if err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, nil
}

func (d *elyraxDialer) dialQUIC(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	conn, err := codec.DialQUIC(ctx, addr, d.secret, d.route)
	if err != nil {
		return nil, fmt.Errorf("elyrax: dial quic: %w", err)
	}
	if d.shape {
		conn.EnableShaping(codec.DefaultPadInterval)
	}
	if d.obfs {
		conn.EnableObfs()
	}
	return conn, nil
}

// dialWS 走 ws/wss 传输内胆。DialWS 的 wss 分支(tls.DialWithDialer)
// 与 ws 升级握手不感知 ctx:这里保证传入的 ctx 始终带 deadline(调用
// 方未设时以 15s 兜底),把拨号总时长限定在 ctx 控制范围内。
func (d *elyraxDialer) dialWS(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	conn, err := codec.DialWS(ctx, addr, d.secret, d.route, d.wsMode)
	if err != nil {
		return nil, fmt.Errorf("elyrax: dial ws: %w", err)
	}
	if d.shape {
		conn.EnableShaping(codec.DefaultPadInterval)
	}
	if d.obfs {
		conn.EnableObfs()
	}
	return conn, nil
}

func (d *elyraxDialer) finishHandshake(raw net.Conn, token []byte) (net.Conn, error) {
	if token == nil {
		token = make([]byte, 32)
		if _, err := rand.Read(token); err != nil {
			raw.Close()
			return nil, err
		}
	}
	conn, err := codec.DialElyraX(raw, d.secret, d.route, codecBuildPayload(d.route, token))
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("elyrax: handshake: %w", err)
	}
	if d.shape {
		conn.EnableShaping(codec.DefaultPadInterval)
	}
	if d.obfs {
		conn.EnableObfs()
	}
	return conn, nil
}
