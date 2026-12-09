package elyrax

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// slowConn 为每条写入与读取注入固定时延(合成 RTT)。
type slowConn struct {
	net.Conn
	d time.Duration
}

func (s slowConn) Read(p []byte) (int, error) {
	time.Sleep(s.d)
	return s.Conn.Read(p)
}

func (s slowConn) Write(p []byte) (int, error) {
	time.Sleep(s.d)
	return s.Conn.Write(p)
}

var chainLegHandshakes atomic.Int64

// delayDialer 在传输层注入时延:握手与数据都经过延迟腿。
// 每次新建底层连接都计入握手次数(池化取用不经过这里)。
type delayDialer struct {
	d time.Duration
}

func (dd delayDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	chainLegHandshakes.Add(1)
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if dd.d > 0 {
		return slowConn{Conn: c, d: dd.d}, nil
	}
	return c, nil
}

// chainHop 模拟 gost 链路一跳:接受 elyrax 连接,拨下一跳并双向转发;
// 最后一跳为 echo(读回写)。legDelay 给「拨下一跳」的腿注入合成 RTT。
type chainHop struct {
	legDelay time.Duration
	ln       listener.Listener
	dialer   *elyraxDialer
	next     string // 下一跳地址;空 = echo 终点
	closed   atomic.Bool
}

func newChainHop(t *testing.T, secretHex, route, next string, pooled bool, size int, legDelay time.Duration) *chainHop {
	t.Helper()
	h := &chainHop{next: next, legDelay: legDelay}
	h.ln = elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := h.ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	})); err != nil {
		t.Fatal(err)
	}
	h.dialer = NewDialer().(*elyraxDialer)
	md := map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	}
	if pooled {
		md["elyrax.pool"] = "on"
		md["elyrax.pool.size"] = size
	}
	if err := h.dialer.Init(xmetadata.NewMetadata(md)); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := h.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if next == "" {
					// echo 终点
					_, _ = io.Copy(c, c)
					return
				}
				// 合成 RTT 作用于传输层(含握手);池化预热时的补建走
				// refillLoop(不带延迟),模拟「握手提前完成」。
				up, err := h.dialer.Dial(
					context.Background(), next,
					dialer.NetDialerDialOption(delayDialer{d: h.legDelay}),
				)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return h
}

func (h *chainHop) close() {
	if h.closed.CompareAndSwap(false, true) {
		h.ln.Close()
	}
}

// TestChainPoolEndToEnd builds 入口→中转→落地 三跳链,对比池化与
// 新鲜拨号的首包往返耗时,并验证突发回退。
func TestChainPoolEndToEnd(t *testing.T) {
	secretHex := newTestSecret()
	route := "rule-e2e"

	measure := func(pooled bool) (time.Duration, int64, int, int) {
		// 每种模式独立建链:中转腿注入 15ms×2 合成 RTT(30ms),
		// 使「省去落地侧握手」的收益可测
		exit := newChainHop(t, secretHex, route, "", false, 0, 0)
		defer exit.close()
		relay := newChainHop(t, secretHex, route, exit.ln.Addr().String(), pooled, 2, 15*time.Millisecond)
		defer relay.close()

		entry := NewDialer().(*elyraxDialer)
		md := map[string]any{"elyrax.secret": secretHex, "elyrax.route": route}
		if pooled {
			md["elyrax.pool"] = "on"
			md["elyrax.pool.size"] = 2
		}
		if err := entry.Init(xmetadata.NewMetadata(md)); err != nil {
			t.Fatal(err)
		}
		// 预热:首拨触发建池与级联
		warm, err := entry.Dial(context.Background(), relay.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		warm.Close()
		if pooled {
			time.Sleep(1500 * time.Millisecond) // 等级联与补建
		}
		// 预热后、打流前采样:预建与级联应已完成
		entryPoolPre, relayPoolPre := 0, 0
		if pooled {
			entryPoolPre = poolLenTest(entry, relay.ln.Addr().String())
			relayPoolPre = poolLenTest(relay.dialer, exit.ln.Addr().String())
		}

		chainLegHandshakes.Store(0)
		var total time.Duration
		for i := 0; i < 30; i++ {
			start := time.Now()
			c, err := entry.Dial(context.Background(), relay.ln.Addr().String())
			if err != nil {
				t.Fatalf("dial %d: %v", i, err)
			}
			if _, err := c.Write([]byte("P")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Fatalf("echo %d: %v", i, err)
			}
			total += time.Since(start)
			c.Close()
		}
		return total / 30, chainLegHandshakes.Load(), entryPoolPre, relayPoolPre
	}

	fresh, freshHandshakes, _, _ := measure(false)
	pooled, pooledHandshakes, entryPre, relayPre := measure(true)
	t.Logf("fresh mean=%v handshakes=%d; pooled mean=%v handshakes=%d entryPre=%d relayPre=%d",
		fresh, freshHandshakes, pooled, pooledHandshakes, entryPre, relayPre)
	// 核心断言:暖机后入口与中转池均已预建(级联生效);
	// 打流期间池容量 2 面对 30 条突发,取空回退新鲜拨号是设计行为
	if entryPre < 1 || relayPre < 1 {
		t.Fatalf("pools should be prebuilt after warm: entry=%d relay=%d", entryPre, relayPre)
	}
	if pooled > fresh {
		t.Fatalf("pooled latency (%v) above fresh (%v)", pooled, fresh)
	}

	// 突发回退:独立建链,池容量 2,突发 10 条全部成功
	exit2 := newChainHop(t, secretHex, route, "", false, 0, 0)
	defer exit2.close()
	relay2 := newChainHop(t, secretHex, route, exit2.ln.Addr().String(), true, 2, 0)
	defer relay2.close()
	entry := NewDialer().(*elyraxDialer)
	if err := entry.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex, "elyrax.route": route,
		"elyrax.pool": "on", "elyrax.pool.size": 2,
	})); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		c, err := entry.Dial(context.Background(), relay2.ln.Addr().String())
		if err != nil {
			t.Fatalf("burst %d: %v", i, err)
		}
		c.Close()
	}
}
