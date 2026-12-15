package elyrax

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// startElyraxEchoListener 起一个 elyrax 监听器并持续 echo(读回写),
// 供池/载体路径测试使用。
func startElyraxEchoListener(t *testing.T, md map[string]any) (ln listener.Listener, addr string) {
	t.Helper()
	ln = elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(md)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln, ln.Addr().String()
}

func poolMapLen(d *elyraxDialer) int {
	d.poolsMu.Lock()
	defer d.poolsMu.Unlock()
	return len(d.pools)
}

// TestPoolRefillBackoffDeadServer:补建对死地址的失败重试必须有界
// 指数退避,达到失败上限后停止 refillLoop 并 evict 池(R1)。
func TestPoolRefillBackoffDeadServer(t *testing.T) {
	secretHex := newTestSecret()
	// 计数拒绝服务器:accept 即关闭,每接受一条 = 一次建连尝试。
	var mu sync.Mutex
	attempts := 0
	refuse, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer refuse.Close()
	go func() {
		for {
			c, err := refuse.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			attempts++
			mu.Unlock()
			c.Close()
		}
	}()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     "rule-backoff",
		"elyrax.pool":      "on",
		"elyrax.pool.size": 2,
	})); err != nil {
		t.Fatal(err)
	}
	d.poolRefillWait = 25 * time.Millisecond
	d.poolRefillMaxWait = 100 * time.Millisecond
	d.poolRefillMaxFail = 6

	dead := refuse.Addr().String()
	if _, err := d.Dial(context.Background(), dead); err == nil {
		t.Fatal("dial to refuse server unexpectedly succeeded")
	}

	// 失败上限(6)→ 池应被 evict:总尝试 = 用户拨号 1 + 补建循环 6。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if poolForTest(d, dead) == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if poolForTest(d, dead) != nil {
		t.Fatalf("pool not evicted after failure cap")
	}

	mu.Lock()
	got := attempts
	mu.Unlock()
	if got != 7 {
		t.Fatalf("dial attempts = %d, want 7 (bounded backoff)", got)
	}
	// evict 后循环必须真正退出,不得继续重试。
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	after := attempts
	mu.Unlock()
	if after != got {
		t.Fatalf("refill loop kept retrying after eviction: %d -> %d", got, after)
	}
}

// TestPoolEvictionFromMap:下一跳地址 churn 后 pools map 必须有界——
// 活地址由空闲回收、死地址由失败上限回收,条目最终被 delete(R4)。
func TestPoolEvictionFromMap(t *testing.T) {
	secretHex := newTestSecret()
	const route = "rule-churn"

	var liveAddrs []string
	for i := 0; i < 3; i++ {
		_, addr := startElyraxEchoListener(t, map[string]any{
			"elyrax.secret": secretHex,
			"elyrax.route":  route,
		})
		liveAddrs = append(liveAddrs, addr)
	}
	var deadAddrs []string
	for i := 0; i < 3; i++ {
		tmp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddrs = append(deadAddrs, tmp.Addr().String())
		tmp.Close()
	}

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     route,
		"elyrax.pool":      "on",
		"elyrax.pool.size": 1,
	})); err != nil {
		t.Fatal(err)
	}
	d.poolHealthTick = 30 * time.Millisecond
	d.poolIdleTimeout = 150 * time.Millisecond
	d.poolRefillWait = 10 * time.Millisecond
	d.poolRefillMaxWait = 20 * time.Millisecond
	d.poolRefillMaxFail = 3

	// 每地址拨一次即建池。
	for _, addr := range append(append([]string{}, liveAddrs...), deadAddrs...) {
		conn, err := d.Dial(context.Background(), addr)
		if err == nil {
			conn.Close()
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if poolMapLen(d) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pools map not evicted after churn: %d entries remain", poolMapLen(d))
}

// TestPoolHealthDrainConcurrentCheckout:健康检查高频排空期间,并发
// Dial 必须全部成功(池空时回退新鲜拨号),且连接不被重复发放——
// 每连接写唯一标记并读回,重复发放会令标记串扰(R3,-race)。
func TestPoolHealthDrainConcurrentCheckout(t *testing.T) {
	secretHex := newTestSecret()
	const route = "rule-drain"
	_, addr := startElyraxEchoListener(t, map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	})

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     route,
		"elyrax.pool":      "on",
		"elyrax.pool.size": 4,
	})); err != nil {
		t.Fatal(err)
	}
	d.poolHealthTick = 40 * time.Millisecond // 高频健康排空
	d.poolIdleTimeout = 30 * time.Second     // 测试期间不回收

	// 预热并等池填满。
	if _, err := d.Dial(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	waitPoolLen(t, d, addr, 4)

	const workers = 8
	const rounds = 3
	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				conn, err := d.Dial(ctx, addr)
				if err != nil {
					cancel()
					errCh <- fmt.Errorf("w%d r%d dial: %w", w, r, err)
					return
				}
				marker := fmt.Sprintf("m-%d-%d-", w, r)
				if _, err := conn.Write([]byte(marker)); err != nil {
					cancel()
					conn.Close()
					errCh <- fmt.Errorf("w%d r%d write: %w", w, r, err)
					return
				}
				buf := make([]byte, len(marker))
				if _, err := io.ReadFull(conn, buf); err != nil {
					cancel()
					conn.Close()
					errCh <- fmt.Errorf("w%d r%d read: %w", w, r, err)
					return
				}
				cancel()
				conn.Close()
				if string(buf) != marker {
					errCh <- fmt.Errorf("w%d r%d echo mismatch: got %q", w, r, buf)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := poolLenTest(d, addr); got > 4 {
		t.Fatalf("pool overfilled: %d", got)
	}
}

// TestPoolWSDialPath:ws 载体下必须强制关池、不预热,拨号走 ws 路径
// 且不创建任何池条目(R2)。
func TestPoolWSDialPath(t *testing.T) {
	secretHex := newTestSecret()
	const route = "rule-wspool"
	_, addr := startElyraxEchoListener(t, map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
		"ws":            "ws",
	})

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     route,
		"ws":               "ws",
		"elyrax.pool":      "on",
		"elyrax.pool.size": 2,
		"elyrax.pool.addr": addr,
	})); err != nil {
		t.Fatal(err)
	}
	if d.poolOn {
		t.Fatal("ws dialer must have pool forced off")
	}
	if poolForTest(d, addr) != nil {
		t.Fatal("ws dialer must not prewarm a pool")
	}

	conn, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("ws-pool")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("ws-pool"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ws-pool" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	if poolForTest(d, addr) != nil {
		t.Fatal("dial must not create pool entries in ws mode")
	}
}

// TestPoolQuicNoPrewarmTCP:quic 单路下必须强制关池,不得以 TCP 预热
// (quic 监听器恰好也绑 TCP 端口,旧实现会建出无人取用的 TCP 池)。
func TestPoolQuicNoPrewarmTCP(t *testing.T) {
	secretHex := newTestSecret()
	const route = "rule-quicpool"

	accepted := make(chan net.Conn, 16)
	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
		"quic":          true,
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
			accepted <- c
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	addr := ln.Addr().String()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret":    secretHex,
		"elyrax.route":     route,
		"quic":             true,
		"elyrax.pool":      "on",
		"elyrax.pool.size": 2,
		"elyrax.pool.addr": addr,
	})); err != nil {
		t.Fatal(err)
	}
	if d.poolOn {
		t.Fatal("quic dialer must have pool forced off")
	}
	if poolForTest(d, addr) != nil {
		t.Fatal("quic dialer must not prewarm a TCP pool")
	}

	// 无预热:Init 后监听器 TCP/QUIC 任一侧都不得收到连接。
	time.Sleep(250 * time.Millisecond)
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("listener received a connection despite pool disabled")
	default:
	}

	// QUIC 拨号本身不受影响。
	conn, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("quic-pool")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("quic-pool"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "quic-pool" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	if poolForTest(d, addr) != nil {
		t.Fatal("dial must not create pool entries in quic mode")
	}
}
