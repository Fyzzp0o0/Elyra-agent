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
// 池空时回退新鲜拨号并触发补建。池仅在纯 tcp 单路时启用:Init 对
// ws/wss 载体、QUIC 单路与整形(shape)均强制关池。

const (
	poolDefaultSize = 4
	poolMaxSize     = 16
	poolPingTimeout = 2 * time.Second
)

// 包级默认值:Init 时拷贝到 dialer 实例字段。refillLoop 在后台
// goroutine 中并发读取这些参数,因此一律经实例字段读取——测试注入
// 用实例字段,勿再修改包级变量(曾造成 -race 红)。
const (
	// 健康检查 30s 一轮:空闲池连接的逐跳状态帧靠这一轮的 Ping
	// 读取消化,30s 节奏与面板 60s 存活判定匹配。
	poolDefaultHealthTick  = 30 * time.Second
	poolDefaultIdleTimeout = 10 * time.Minute
	// 补建失败指数退避:初始 2s,翻倍至 30s 上限。
	poolDefaultRefillWait    = 2 * time.Second
	poolDefaultRefillMaxWait = 30 * time.Second
	// 连续建连失败上限:达到即放弃本轮补建并回收整池(下次拨号重建)。
	poolDefaultRefillMaxFail = 10
)

type hopPool struct {
	d        *elyraxDialer
	addr     string
	ch       chan net.Conn
	size     int
	lastUsed atomic.Int64 // UnixNano
	wake     chan struct{}
	filling  atomic.Bool
	fails    atomic.Int64 // 连续建连失败计数(成功即清零)
	evicted  atomic.Bool  // 已从 d.pools 摘除;迟到的 ensureRefill 不再复活
}

func (d *elyraxDialer) poolEnabled() bool {
	// Init 已归一化:shape/ws/quic 时 poolOn 强制 false;此处兜底复核。
	return d.poolOn && !d.shape && d.wsMode == "" && !d.useQUIC
}

// poolKey computes the per-(route, secret, addr) pool key.
func (d *elyraxDialer) poolKey(addr string) string {
	return string(d.secret) + "|" + d.route + "|" + addr
}

// poolFor returns (creating if needed) the pool for the next-hop addr.
func (d *elyraxDialer) poolFor(addr string) *hopPool {
	key := d.poolKey(addr)
	d.poolsMu.Lock()
	defer d.poolsMu.Unlock()
	if p, ok := d.pools[key]; ok {
		return p
	}
	p := &hopPool{
		d:    d,
		addr: addr,
		ch:   make(chan net.Conn, d.poolSize),
		size: d.poolSize,
		wake: make(chan struct{}, 1),
	}
	p.lastUsed.Store(time.Now().UnixNano())
	d.pools[key] = p
	return p
}

// buildPoolConn dials one pooled connection. 池只在纯 TCP 时启用
// (Init 对 ws/wss/quic 强制关池),因此这里只有 TCP 路径;此前按载体
// 分派的 ws 分支是永不可达的死路径,已删除。
func (d *elyraxDialer) buildPoolConn(ctx context.Context, addr string) (net.Conn, error) {
	return d.dialTCP(ctx, addr, dialer.DialOptions{})
}

// validatePooled checks liveness of a pooled conn before checkout:
// 单路探测往返验活。
func validatePooled(c net.Conn) bool {
	if ec, ok := c.(*codec.Conn); ok {
		return ec.Ping(poolPingTimeout) == nil
	}
	return false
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
			// 成功或失败都唤醒补建循环:死地址池靠失败上限退避
			// 后被 evict(R1/R4),避免 map 里留下永不回收的空池。
			d.ensureRefill(p)
			return conn, err
		}
	}
}

// ensureRefill tops the pool back up to size in the background.
// 每次取用/失效后立即唤醒补建(此前补建循环只在第一轮补一次,
// 之后整分钟睡眠,期间池被取空也无法回填)。
func (d *elyraxDialer) ensureRefill(p *hopPool) {
	if p.evicted.Load() {
		return
	}
	if p.filling.CompareAndSwap(false, true) {
		go d.refillLoop(p)
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// refillBackoff 计算第 fails 次连续失败的退避:initial 起指数翻倍、
// 封顶 max(成功一次由调用方清零计数)。
func refillBackoff(initial, max time.Duration, fails int64) time.Duration {
	delay := initial
	for i := int64(1); i < fails && delay < max; i++ {
		delay *= 2
	}
	if delay > max {
		delay = max
	}
	return delay
}

// evictPool drains and removes the pool from d.pools once its refillLoop
// has exited (idle reaping or dial-failure cap), so the map stays bounded
// when next-hop addresses churn. 持 poolsMu 校验 map 中仍是同一实例后
// delete,避免误删已重建的新池;已取出的用户连接不受影响。
func (d *elyraxDialer) evictPool(p *hopPool) {
	p.evicted.Store(true)
	for {
		select {
		case c := <-p.ch:
			c.Close()
		default:
			goto drained
		}
	}
drained:
	d.poolsMu.Lock()
	defer d.poolsMu.Unlock()
	key := d.poolKey(p.addr)
	if cur, ok := d.pools[key]; ok && cur == p {
		delete(d.pools, key)
	}
}

// refillLoop keeps the pool at size, health-checks pooled conns every
// poolHealthTick (30s default), and self-terminates — draining and
// evicting the pool — when the hop has been idle for poolIdleTimeout or
// when consecutive dial failures hit the cap, so abandoned dialers do not
// leak connections and dead addresses do not spin forever.
func (d *elyraxDialer) refillLoop(p *hopPool) {
	if p.evicted.Load() {
		return
	}
	defer p.filling.Store(false)

	fill := func() bool {
		for len(p.ch) < p.size {
			conn, err := d.buildPoolConn(context.Background(), p.addr)
			if err != nil {
				// 指数退避 + 失败上限:到顶即放弃本轮补建,
				// 由调用方 evict 整池(R1)。
				fails := p.fails.Add(1)
				if fails >= int64(d.poolRefillMaxFail) {
					return false
				}
				time.Sleep(refillBackoff(d.poolRefillWait, d.poolRefillMaxWait, fails))
				continue
			}
			p.fails.Store(0)
			select {
			case p.ch <- conn:
			default:
				conn.Close()
				return true
			}
		}
		return true
	}

	health := func() bool {
		// 空闲超时:整池关闭并退出,随后 evict 从 map 摘除
		if time.Since(time.Unix(0, p.lastUsed.Load())) > d.poolIdleTimeout {
			for {
				select {
				case c := <-p.ch:
					c.Close()
				default:
					return false
				}
			}
		}

		// 周期验活:坏连接丢弃,由 fill 补回。排空窗口内并发 Dial
		// 见空池即回退新鲜拨号,连接不会被重复发放(每条连接要么
		// 在 ch、要么在 alive 列表、要么已交付)。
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

	tick := time.NewTicker(d.poolHealthTick)
	defer tick.Stop()
	for {
		if !fill() {
			d.evictPool(p)
			return
		}
		select {
		case <-p.wake:
			// 取用/失效唤醒:立即回填
		case <-tick.C:
			if !health() {
				d.evictPool(p)
				return
			}
		}
	}
}
