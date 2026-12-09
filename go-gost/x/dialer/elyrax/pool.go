package elyrax

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/go-gost/core/dialer"
	codec "github.com/go-gost/x/internal/elyrax"
)

// 独占式预建池:按 (route, secret, addr) 分子池。池连接在下发后后台
// 预握手;用户连接取用一条(独占,用完销毁),取用前探测验活;失效或
// 池空时回退新鲜拨号并触发补建。池仅在纯 tcp 且无整形时启用。

const (
	poolDefaultSize = 4
	poolMaxSize     = 16
	poolPingTimeout = 2 * time.Second
	poolRefillWait  = 2 * time.Second
)

// 周期与空闲回收阈值(变量便于测试缩短)。
var (
	poolHealthTick  = time.Minute
	poolIdleTimeout = 10 * time.Minute
)

type hopPool struct {
	addr     string
	ch       chan net.Conn
	size     int
	lastUsed atomic.Int64 // UnixNano
	wake     chan struct{}
	filling  atomic.Bool
}

func (d *elyraxDialer) poolEnabled() bool {
	return d.poolOn && !d.useKCP && !d.shape
}

// poolFor returns (creating if needed) the pool for the next-hop addr.
func (d *elyraxDialer) poolFor(addr string) *hopPool {
	key := string(d.secret) + "|" + d.route + "|" + addr
	d.poolsMu.Lock()
	defer d.poolsMu.Unlock()
	if p, ok := d.pools[key]; ok {
		return p
	}
	p := &hopPool{
		addr: addr,
		ch:   make(chan net.Conn, d.poolSize),
		size: d.poolSize,
		wake: make(chan struct{}, 1),
	}
	p.lastUsed.Store(time.Now().UnixNano())
	d.pools[key] = p
	return p
}

// buildPoolConn dials one pooled connection: adaptive 隧道预建双路
// Pair(竞速返回 PairConn,备用路后台附加);tcp 隧道预建单路。
func (d *elyraxDialer) buildPoolConn(ctx context.Context, addr string) (net.Conn, error) {
	if d.useKCP {
		return d.dialRace(ctx, addr, dialer.DialOptions{})
	}
	return d.dialTCP(ctx, addr, dialer.DialOptions{})
}

// validatePooled checks liveness of a pooled conn before checkout:
// 单路用探测往返;双路 Pair 用 lastRx 活性(监控每秒探测刷新)。
func validatePooled(c net.Conn) bool {
	switch v := c.(type) {
	case *codec.Conn:
		return v.Ping(poolPingTimeout) == nil
	case *codec.PairConn:
		return v.Healthy(3 * time.Second)
	default:
		return false
	}
}

// dialWithPool services one user connection through the exclusive pool.
func (d *elyraxDialer) dialWithPool(ctx context.Context, addr string, options dialer.DialOptions) (net.Conn, error) {
	p := d.poolFor(addr)
	p.lastUsed.Store(time.Now().UnixNano())

	// 取用一条预建连接并验活
	for {
		select {
		case c := <-p.ch:
			if validatePooled(c) {
				d.ensureRefill(p)
				return c, nil
			}
			c.Close()
			d.ensureRefill(p)
			// 失效连接丢弃,继续取下一候选;取不到则回退新鲜拨号
		default:
			conn, err := d.buildPoolConn(ctx, addr)
			if err == nil {
				d.ensureRefill(p)
			}
			return conn, err
		}
	}
}

// ensureRefill tops the pool back up to size in the background.
// 每次取用/失效后立即唤醒补建(此前补建循环只在第一轮补一次,
// 之后整分钟睡眠,期间池被取空也无法回填)。
func (d *elyraxDialer) ensureRefill(p *hopPool) {
	if p.filling.CompareAndSwap(false, true) {
		go d.refillLoop(p)
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// refillLoop keeps the pool at size, health-checks pooled conns once a
// minute, and self-terminates (draining the pool) after the hop has been
// idle for poolIdleTimeout — so abandoned dialers do not leak connections.
func (d *elyraxDialer) refillLoop(p *hopPool) {
	defer p.filling.Store(false)

	fill := func() {
		for len(p.ch) < p.size {
			conn, err := d.buildPoolConn(context.Background(), p.addr)
			if err != nil {
				time.Sleep(poolRefillWait)
				continue
			}
			if pair, ok := conn.(*codec.PairConn); ok {
				pair.Touch() // 建池完成标记活性
			}
			select {
			case p.ch <- conn:
			default:
				conn.Close()
				return
			}
		}
	}

	health := func() bool {
		// 空闲超时:整池关闭并退出(配置被替换后自然回收)
		if time.Since(time.Unix(0, p.lastUsed.Load())) > poolIdleTimeout {
			for {
				select {
				case c := <-p.ch:
					c.Close()
				default:
					return false
				}
			}
		}

		// 周期验活:坏连接丢弃,由 fill 补回
		alive := make([]net.Conn, 0, len(p.ch))
		for {
			select {
			case c := <-p.ch:
				if validatePooled(c) {
					alive = append(alive, c)
				} else {
					c.Close()
				}
			default:
				goto drained
			}
		}
	drained:
		for _, c := range alive {
			select {
			case p.ch <- c:
			default:
				c.Close()
			}
		}
		return true
	}

	tick := time.NewTicker(poolHealthTick)
	defer tick.Stop()
	for {
		fill()
		select {
		case <-p.wake:
			// 取用/失效唤醒:立即回填
		case <-tick.C:
			if !health() {
				return
			}
		}
	}
}
