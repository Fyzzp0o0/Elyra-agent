// Package elyrax implements the ElyraX tunnel dialer (initiator side).
// 单路传输:仅 TCP 或仅 KCP;预建池仅适配仅 TCP。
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

// 测试用:KCP 路强制失败 / 挂起(模拟生产 UDP 阻断)。
var errTestKCPDown = errors.New("test: kcp down")

// kcpHandshakeTimeout:KCP 握手期限(UDP 阻断时快速失败;健康链路
// 通常 20-100ms,300ms 足够)。kcp-go 会吞掉底层 socket 读写超时,
// SetDeadline 不可靠,故用定时器 + 强制关会话实现。
const kcpHandshakeTimeout = 300 * time.Millisecond

type elyraxDialer struct {
	failKCP  bool
	hangKCP  bool
	secret   []byte
	route    string
	useKCP   bool
	fec      string // "on" | "off"
	shape    bool   // 轻档特征弱化(包长填充 + 恒速整形)
	poolOn   bool
	poolSize int
	poolsMu  sync.Mutex
	pools    map[string]*hopPool
	logger   logger.Logger
	options  dialer.Options
}

func (d *elyraxDialer) Init(md mdata.Metadata) (err error) {
	d.route = strings.TrimSpace(mdutil.GetString(md, codec.MetadataRouteKey))
	d.useKCP = mdutil.GetBool(md, "kcp")
	d.fec = strings.TrimSpace(mdutil.GetString(md, "elyrax.fec"))
	if d.fec == "" {
		d.fec = "off"
	}
	d.shape = mdutil.GetBool(md, "elyrax.shape")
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
	if d.useKCP || d.shape {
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

// Dial establishes a single-link tunnel connection (tcp or kcp).
func (d *elyraxDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	var options dialer.DialOptions
	for _, opt := range opts {
		opt(&options)
	}
	if d.useKCP {
		return d.dialKCP(ctx, addr, options)
	}
	if d.poolOn {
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

func (d *elyraxDialer) dialKCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	if d.failKCP {
		return nil, errTestKCPDown
	}
	fecOn := d.fec == "on"
	return d.dialKCPWithFEC(addr, fecOn)
}

func (d *elyraxDialer) dialKCPWithFEC(addr string, fec bool) (net.Conn, error) {
	sess, err := codec.DialKCP(addr, d.secret, fec)
	if err != nil {
		return nil, err
	}
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		if d.hangKCP {
			// 测试钩子:模拟 UDP 静默丢弃(握手读挂起)
			time.Sleep(10 * time.Minute)
			ch <- res{err: errTestKCPDown}
			return
		}
		conn, err := d.finishHandshake(sess, nil)
		ch <- res{conn, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			sess.Close()
			return nil, r.err
		}
		return r.conn, nil
	case <-time.After(kcpHandshakeTimeout):
		sess.Close()
		select {
		case <-ch:
		default:
		}
		return nil, fmt.Errorf("elyrax: kcp handshake timeout")
	}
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
	return conn, nil
}
