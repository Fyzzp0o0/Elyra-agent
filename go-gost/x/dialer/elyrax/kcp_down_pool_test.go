package elyrax

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

type abHop struct {
	ln       listener.Listener
	dialer   *elyraxDialer
	next     string
	legDelay time.Duration
}

func newAbHop(t *testing.T, secretHex, route, next string, adaptive bool, legDelay time.Duration) *abHop {
	t.Helper()
	h := &abHop{next: next, legDelay: legDelay}
	h.ln = elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	md := map[string]any{"elyrax.secret": secretHex, "elyrax.route": route}
	if adaptive {
		md["kcp"] = true
	}
	if err := h.ln.Init(xmetadata.NewMetadata(md)); err != nil {
		t.Fatal(err)
	}
	h.dialer = NewDialer().(*elyraxDialer)
	dmd := map[string]any{
		"elyrax.secret": secretHex, "elyrax.route": route,
		"elyrax.pool": "on", "elyrax.pool.size": 8,
	}
	if adaptive {
		dmd["kcp"] = true
	}
	if err := h.dialer.Init(xmetadata.NewMetadata(dmd)); err != nil {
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
					_, _ = io.Copy(c, c) // echo 终点
					return
				}
				up, err := h.dialer.Dial(context.Background(), next,
					dialer.NetDialerDialOption(delayDialer{d: h.legDelay}))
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

// TestZZABAdaptiveVsTCP:3 跳链,每腿 15ms 合成 RTT;
// 对比 tcp+池8 vs adaptive+池8 的 20 条顺序短连接耗时。
// TestAdaptivePoolSurvivesKCPDown:KCP 路死掉(UDP 阻断)时,池化取用
// 不得退化到每连接 1.5s 配对宽限(顶替 TCP 触发立即配对)。
func TestAdaptivePoolSurvivesKCPDown(t *testing.T) {
	for _, tc := range []struct {
		adaptive, failKCP bool
	}{
		{false, false}, // tcp+pool
		{true, false},  // adaptive+pool(KCP 正常)
		{true, true},   // adaptive+pool(KCP 死,模拟生产 UDP 阻断)
	} {
		secretHex := newTestSecret()
		exit := newAbHop(t, secretHex, "r-ab", "", false, 0)
		defer exit.ln.Close()
		relay := newAbHop(t, secretHex, "r-ab", exit.ln.Addr().String(), tc.adaptive, 15*time.Millisecond)
		defer relay.ln.Close()
		relay.dialer.failKCP = tc.failKCP
		entry := NewDialer().(*elyraxDialer)
		entry.failKCP = tc.failKCP
		emd := map[string]any{"elyrax.secret": secretHex, "elyrax.route": "r-ab",
			"elyrax.pool": "on", "elyrax.pool.size": 8}
		if tc.adaptive {
			emd["kcp"] = true
		}
		if err := entry.Init(xmetadata.NewMetadata(emd)); err != nil {
			t.Fatal(err)
		}

		// 预热 + 级联
		warm, err := entry.Dial(context.Background(), relay.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		warm.Close()
		time.Sleep(2500 * time.Millisecond)

		var total time.Duration
		for i := 0; i < 20; i++ {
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
		name := "tcp+pool"
		if tc.adaptive {
			name = "adaptive+pool"
		}
		if tc.failKCP {
			name += "(KCP死)"
		}
		t.Logf("%s: mean=%v", name, total/20)
	}
}

// TestKCPDownColdStart: KCP 死时,池空的首条连接(冷启动)建立+回显
// 必须亚秒级——KCP 300ms 超时后顶替配对,不得拖到 1.2s 超时+
// 1.5s 宽限(生产 v2rayN 单次测速的残留延迟来源)。
func TestKCPDownColdStart(t *testing.T) {
	secretHex := newTestSecret()
	exit := newAbHop(t, secretHex, "r-cold", "", false, 0)
	defer exit.ln.Close()
	relay := newAbHop(t, secretHex, "r-cold", exit.ln.Addr().String(), true, 0)
	defer relay.ln.Close()
	relay.dialer.failKCP = true

	entry := NewDialer().(*elyraxDialer)
	entry.failKCP = true
	if err := entry.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex, "elyrax.route": "r-cold",
		"kcp": true, "elyrax.pool": "on", "elyrax.pool.size": 8,
	})); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	c, err := entry.Dial(context.Background(), relay.ln.Addr().String())
	if err != nil {
		t.Fatalf("cold dial: %v", err)
	}
	if _, err := c.Write([]byte("P")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("cold echo: %v", err)
	}
	c.Close()
	elapsed := time.Since(start)
	t.Logf("cold first conn(KCP死): %v", elapsed)
	if elapsed > time.Second {
		t.Fatalf("cold first conn took %v, want < 1s", elapsed)
	}
}

// TestKCPHangColdStart: UDP 静默丢弃(握手挂起)时,定时器超时必须
// 生效并触发顶替配对——冷启动首连亚秒级(生产 1650ms 回归的根因:
// kcp-go 吞掉 socket 超时,SetDeadline 无效)。
func TestKCPHangColdStart(t *testing.T) {
	secretHex := newTestSecret()
	exit := newAbHop(t, secretHex, "r-hang", "", false, 0)
	defer exit.ln.Close()
	relay := newAbHop(t, secretHex, "r-hang", exit.ln.Addr().String(), true, 0)
	defer relay.ln.Close()
	relay.dialer.hangKCP = true

	entry := NewDialer().(*elyraxDialer)
	entry.hangKCP = true
	if err := entry.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex, "elyrax.route": "r-hang",
		"kcp": true, "elyrax.pool": "on", "elyrax.pool.size": 8,
	})); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	c, err := entry.Dial(context.Background(), relay.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := c.Write([]byte("P")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	c.Close()
	elapsed := time.Since(start)
	t.Logf("cold first conn(KCP 挂起): %v", elapsed)
	if elapsed > time.Second {
		t.Fatalf("cold first conn took %v, want < 1s", elapsed)
	}
}
