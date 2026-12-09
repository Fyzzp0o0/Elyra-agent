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
	"sync"
	"sync/atomic"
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

// 测试用:KCP 路强制失败(模拟生产 UDP 阻断)。
var errTestKCPDown = errors.New("test: kcp down")

// kcpHandshakeTimeout 必须明显小于监听端 1.5s 配对宽限,保证顶替
// TCP 能在宽限前到达并完成配对。健康链路 KCP 握手通常 20-100ms,
// 300ms 足够;UDP 被阻断时 300ms 快速失败并顶替,避免每条新连接
// 白等秒级。
const kcpHandshakeTimeout = 300 * time.Millisecond

type elyraxDialer struct {
	failKCP  bool
	hangKCP  bool
	secret   []byte
	route    string
	useKCP   bool
	fec      string // "on" | "off" | "adaptive"
	shape    bool   // 轻档特征弱化(包长填充 + 恒速整形)
	lastLoss atomic.Bool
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
	// 预建连接池参数(仅纯 tcp 且无整形时生效)
	d.poolOn = strings.TrimSpace(mdutil.GetString(md, "elyrax.pool")) == "on"
	d.poolSize = mdutil.GetInt(md, "elyrax.pool.size")
	if d.poolSize < 1 {
		d.poolSize = poolDefaultSize
	}
	if d.poolSize > poolMaxSize {
		d.poolSize = poolMaxSize
	}
	// 池支持 tcp 与 adaptive(双路 Pair 预建);仅整形排除。
	if d.shape {
		d.poolOn = false
	}
	d.pools = make(map[string]*hopPool)
	// 预热:面板随元数据下发下一跳地址,配置到达即开始补建,
	// 用户首连接无需承担冷启动(池暖机延后到配置时刻)。
	if d.poolOn {
		if warm := strings.TrimSpace(mdutil.GetString(md, "elyrax.pool.addr")); warm != "" {
			d.ensureRefill(d.poolFor(warm))
		}
	}
	return nil
}

// Dial establishes a tunnel connection. With kcp enabled it races TCP and
// UDP/KCP; without kcp it dials TCP only.
func (d *elyraxDialer) Dial(ctx context.Context, addr string, opts ...dialer.DialOption) (net.Conn, error) {
	var options dialer.DialOptions
	for _, opt := range opts {
		opt(&options)
	}
	// 池优先:adaptive 隧道开池时走双路 Pair 池(取空回退新鲜竞速);
	// 未开池时 adaptive 走竞速、tcp 走单路。
	if d.poolOn {
		return d.dialWithPool(ctx, addr, options)
	}
	if d.useKCP {
		return d.dialRace(ctx, addr, options)
	}
	return d.dialTCP(ctx, addr, options)
}

// dialRace races the TCP and UDP/KCP paths; the first successful
// handshake wins and the loser is closed. 两条路共享同一会话 token,
// 服务端才能把它们配对成 PairConn(否则各自等 1.5s 宽限期,每跳每
// 连接白等 1.5 秒且切换会断流)。
func (d *elyraxDialer) dialRace(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
		kcp  bool
	}
	ch := make(chan result, 2)
	race := func(dialFn func() (net.Conn, error), kcp bool) {
		conn, err := dialFn()
		ch <- result{conn: conn, err: err, kcp: kcp}
	}
	go race(func() (net.Conn, error) { return d.dialTCPWithToken(ctx, addr, options, token) }, false)
	go race(func() (net.Conn, error) { return d.dialKCPWithToken(ctx, addr, options, token) }, true)

	var firstErr error
	firstErrKCP := false
	for i := 0; i < 2; i++ {
		select {
		case res := <-ch:
			if res.err == nil {
				// 首成功立即返回(不拖建连);第二路到达后附加到同一 PairConn
				// 作为备用链路(此前误对 *Conn 断言 PairConn,备用路被直接关闭,
				// 导致切换从未真正生效)。
				pair := codec.NewPairConn(res.conn.(*codec.Conn), nil)
				pair.OnQuality = func(loss int) {
					if loss >= 3 {
						d.lastLoss.Store(true)
					} else if loss == 0 {
						d.lastLoss.Store(false)
					}
				}
				if i == 0 {
					go func() {
						nudged := false
						select {
						case second := <-ch:
							switch {
							case second.err == nil:
								if second.kcp && nudged {
									// 顶替后迟到的 KCP:丢弃,避免服务端
									// 出现第二条独立交付的杂散流
									second.conn.Close()
									return
								}
								pair.AddLink(second.conn.(*codec.Conn))
							case second.kcp:
								// KCP 路失败(UDP 阻断等):用第二条同 token
								// TCP 顶替配对,触发监听端立即交付,
								// 避免等满 1.5s 配对宽限
								nudged = true
								if nudge, err := d.dialTCPWithToken(
									context.Background(), addr,
									dialer.DialOptions{}, token); err == nil {
									nudge.Close()
								}
							default:
								if second.conn != nil {
									second.conn.Close()
								}
							}
						case <-ctx.Done():
						}
					}()
				} else if firstErrKCP && !res.kcp {
					// 先到的是 KCP 失败、后到的是 TCP 成功:
					// 同样用第二条同 token TCP 顶替配对
					if nudge, err := d.dialTCPWithToken(
						context.Background(), addr,
						dialer.DialOptions{}, token); err == nil {
						nudge.Close()
					}
				}
				return pair, nil
			}
			if firstErr == nil {
				firstErr = res.err
				firstErrKCP = res.kcp
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, errors.New("elyrax: both transports failed")
}

func (d *elyraxDialer) dialTCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	return d.dialTCPWithToken(ctx, addr, options, nil)
}

// dialTCPWithToken dials TCP and finishes the handshake with the given
// token(nil = 每次新建,用于纯 TCP 场景与池补建)。
func (d *elyraxDialer) dialTCPWithToken(ctx context.Context, addr string, options dialer.DialOptions, token []byte) (net.Conn, error) {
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
	conn, err := d.finishHandshake(raw, token)
	if err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, nil
}

func (d *elyraxDialer) dialKCP(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	return d.dialKCPWithToken(ctx, addr, options, nil)
}

func (d *elyraxDialer) dialKCPWithToken(_ context.Context, addr string, _ dialer.DialOptions, token []byte) (net.Conn, error) {
	if d.failKCP {
		return nil, errTestKCPDown
	}
	fecOn := d.fec == "on" || (d.fec == "adaptive" && d.lastLoss.Load())
	return d.dialKCPWithFEC(addr, fecOn, token)
}

// fecEnabledForDial exposes the FEC decision (测试用)。
func (d *elyraxDialer) fecEnabledForDial() bool {
	return d.fec == "on" || (d.fec == "adaptive" && d.lastLoss.Load())
}

func (d *elyraxDialer) dialKCPWithFEC(addr string, fec bool, token []byte) (net.Conn, error) {
	sess, err := codec.DialKCP(addr, d.secret, fec)
	if err != nil {
		return nil, err
	}
	// KCP 握手期限:UDP 被阻断时快速失败,以便竞速回退 TCP 并触发
	// 同 token 第二条 TCP 顶替配对(否则监听端等满 1.5s 配对宽限)。
	// 注意:kcp-go 会吞掉底层 UDP 的读写超时,SetDeadline 不可靠,
	// 必须用定时器 + 强制关会话让阻塞的握手读立即返回。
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
		conn, err := d.finishHandshake(sess, token)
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
		// 非阻塞收割:Close 使阻塞读返回后 goroutine 自行退出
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
