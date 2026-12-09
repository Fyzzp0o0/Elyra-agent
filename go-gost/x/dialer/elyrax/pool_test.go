package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	codec "github.com/go-gost/x/internal/elyrax"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

func newTestSecret() string {
	var secret [32]byte
	rand.Read(secret[:])
	return hex.EncodeToString(secret[:])
}

func poolForTest(d *elyraxDialer, addr string) *hopPool {
	d.poolsMu.Lock()
	defer d.poolsMu.Unlock()
	return d.pools[string(d.secret)+"|"+d.route+"|"+addr]
}

func poolLenTest(d *elyraxDialer, addr string) int {
	p := poolForTest(d, addr)
	if p == nil {
		return -1
	}
	return len(p.ch)
}

func waitPoolLen(t *testing.T, d *elyraxDialer, addr string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if poolLenTest(d, addr) >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pool len = %d, want >= %d", poolLenTest(d, addr), want)
}

func TestDialerPoolMetadata(t *testing.T) {
	secretHex := newTestSecret()
	cases := []struct {
		name     string
		md       map[string]any
		wantOn   bool
		wantSize int
	}{
		{"默认关闭", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r"}, false, 4},
		{"开池默认大小", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r", "elyrax.pool": "on"}, true, 4},
		{"开池指定大小", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r", "elyrax.pool": "on", "elyrax.pool.size": 8}, true, 8},
		{"大小钳制", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r", "elyrax.pool": "on", "elyrax.pool.size": 64}, true, 16},
		{"adaptive 允许池(双路预建)", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r", "elyrax.pool": "on", "kcp": true}, true, 4},
		{"整形忽略池", map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r", "elyrax.pool": "on", "elyrax.shape": true}, false, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDialer().(*elyraxDialer)
			if err := d.Init(xmetadata.NewMetadata(tc.md)); err != nil {
				t.Fatal(err)
			}
			if d.poolOn != tc.wantOn {
				t.Fatalf("poolOn = %v, want %v", d.poolOn, tc.wantOn)
			}
			if d.poolSize != tc.wantSize {
				t.Fatalf("poolSize = %d, want %d", d.poolSize, tc.wantSize)
			}
		})
	}
}

// newPoolHarness builds a live listener + pooled dialer. Accepted conns
// are read continuously so probe frames get answered (production 下游
// handler 同样会持续读)。
func newPoolHarness(t *testing.T, size int) (ln listener.Listener, d *elyraxDialer, addr string, accCh chan net.Conn) {
	t.Helper()
	secretHex := newTestSecret()
	ln = elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-pool",
	})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	accCh = make(chan net.Conn, 32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 32*1024)
				for {
					if _, err := c.Read(buf); err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()

	d = NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     "rule-pool",
		"elyrax.pool":      "on",
		"elyrax.pool.size": size,
	})); err != nil {
		t.Fatal(err)
	}
	return ln, d, ln.Addr().String(), accCh
}

func TestDialerPoolPrebuildAndCheckout(t *testing.T) {
	_, d, addr, _ := newPoolHarness(t, 2)

	// 首次拨号触发补建
	c1, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitPoolLen(t, d, addr, 2)

	// 第二次拨号应取用池内连接
	c2, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if got := poolLenTest(d, addr); got > 2 {
		t.Fatalf("pool grew beyond size: %d", got)
	}
	// 池连接可用:探测往返证明对端会话存活、帧层正常
	ec, ok := c2.(*codec.Conn)
	if !ok {
		t.Fatalf("pooled conn type = %T", c2)
	}
	if err := ec.Ping(2 * time.Second); err != nil {
		t.Fatalf("pooled conn ping failed: %v", err)
	}
	// 服务端侧连接仍会送达 accCh(配对宽限期后),不影响断言
}

func TestDialerPoolDeadFallback(t *testing.T) {
	_, d, addr, _ := newPoolHarness(t, 2)
	if _, err := d.Dial(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	waitPoolLen(t, d, addr, 2)

	// 清空并销毁池内连接 → 下次 Dial 必须回退新鲜拨号且成功
	p := poolForTest(d, addr)
	for {
		select {
		case c := <-p.ch:
			c.Close()
		default:
			goto drained
		}
	}
drained:
	conn, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("fallback dial failed: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("fallback conn broken: %v", err)
	}
}

func TestDialerPoolBurstFallback(t *testing.T) {
	_, d, addr, _ := newPoolHarness(t, 1)
	for i := 0; i < 5; i++ {
		conn, err := d.Dial(context.Background(), addr)
		if err != nil {
			t.Fatalf("burst dial %d failed: %v", i, err)
		}
		if _, err := conn.Write([]byte("y")); err != nil {
			t.Fatalf("burst conn %d broken: %v", i, err)
		}
		conn.Close()
	}
}

// TestDialerPoolIdleReap verifies abandoned pools drain themselves after
// the idle timeout (config replaced / dialer dropped).
func TestDialerPoolIdleReap(t *testing.T) {
	oldTick, oldIdle := poolHealthTick, poolIdleTimeout
	poolHealthTick, poolIdleTimeout = 100*time.Millisecond, 500*time.Millisecond
	defer func() { poolHealthTick, poolIdleTimeout = oldTick, oldIdle }()

	_, d, addr, _ := newPoolHarness(t, 1)
	if _, err := d.Dial(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	waitPoolLen(t, d, addr, 1)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if poolLenTest(d, addr) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("idle pool not drained: len=%d", poolLenTest(d, addr))
}

// TestDialerPoolAdaptivePair: adaptive 隧道开池后,池内预建的是双路
// PairConn(同 token 配对),取用验活、失效回退、突发回退全部成立。
func TestDialerPoolAdaptivePair(t *testing.T) {
	secretHex := newTestSecret()
	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-adaptpool",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 32*1024)
				for {
					if _, err := c.Read(buf); err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     "rule-adaptpool",
		"kcp":              true,
		"elyrax.pool":      "on",
		"elyrax.pool.size": 2,
	})); err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	// 首拨触发补建
	c1, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitPoolLen(t, d, addr, 2)

	// 池内必须是双路 Pair
	p := poolForTest(d, addr)
	for i := 0; i < 2; i++ {
		c := <-p.ch
		pair, ok := c.(*codec.PairConn)
		if !ok {
			t.Fatalf("pooled conn %d type = %T, want PairConn", i, c)
		}
		// 等备用路附加
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && pair.Links() < 2 {
			time.Sleep(20 * time.Millisecond)
		}
		if got := pair.Links(); got != 2 {
			t.Fatalf("pooled pair links = %d, want 2", got)
		}
		p.ch <- c
	}

	// 取用:验活通过且可用(写回显)
	c2, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	pair2, ok := c2.(*codec.PairConn)
	if !ok {
		t.Fatalf("checkout type = %T", c2)
	}
	if !pair2.Healthy(3 * time.Second) {
		t.Fatal("checkout pair not healthy")
	}
	defer c2.Close()

	// 池连接全部关闭(模拟死亡)→ 下次 Dial 回退新鲜竞速且成功
	for {
		select {
		case c := <-p.ch:
			c.Close()
		default:
			goto drained
		}
	}
drained:
	time.Sleep(100 * time.Millisecond)
	c3, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("fallback dial: %v", err)
	}
	c3.Close()

	// 突发回退:容量 2,突发 5 条全部成功
	for i := 0; i < 5; i++ {
		c, err := d.Dial(context.Background(), addr)
		if err != nil {
			t.Fatalf("burst %d: %v", i, err)
		}
		c.Close()
	}
}

// TestDialerPoolPromptRefill:取用消耗后,池必须在秒级内回填,
// 不得等待分钟级健康周期(回归:补建循环曾在首轮后整分钟睡眠)。
func TestDialerPoolPromptRefill(t *testing.T) {
	_, d, addr, _ := newPoolHarness(t, 2)
	if _, err := d.Dial(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	waitPoolLen(t, d, addr, 2)

	// 取走两条(池空),随后必须自动回填
	for i := 0; i < 2; i++ {
		c, err := d.Dial(context.Background(), addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if poolLenTest(d, addr) >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("pool not refilled promptly: len=%d", poolLenTest(d, addr))
}

// TestDialerPoolPrewarmOnInit:面板随元数据下发下一跳地址时,配置
// 到达即预建,无需等首条用户连接(消除冷启动)。
func TestDialerPoolPrewarmOnInit(t *testing.T) {
	secretHex := newTestSecret()
	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-prewarm",
	})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 32*1024)
				for {
					if _, err := c.Read(buf); err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     "rule-prewarm",
		"elyrax.pool":      "on",
		"elyrax.pool.size": 2,
		"elyrax.pool.addr": ln.Addr().String(),
	})); err != nil {
		t.Fatal(err)
	}
	// 不拨号,池必须在配置时刻自行预建
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if poolLenTest(d, ln.Addr().String()) >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("pool not prewarmed on init: len=%d", poolLenTest(d, ln.Addr().String()))
}
