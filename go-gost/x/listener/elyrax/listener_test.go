package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxDialer "github.com/go-gost/x/dialer/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

func newTestSecretHex() string {
	var secret [32]byte
	rand.Read(secret[:])
	return hex.EncodeToString(secret[:])
}

// newQUICListener 起一个 QUIC elyrax 监听器 + echo accept 循环。
// retryDelay/retryMax 非零时在 Init 前注入退避参数。
func newQUICListener(t *testing.T, addr, secretHex, route string, retryDelay, retryMax time.Duration) (listener.Listener, *elyraxListener, string) {
	t.Helper()
	ln := NewListener(listener.AddrOption(addr))
	l := ln.(*elyraxListener)
	if retryDelay > 0 {
		l.quicRetryInitialDelay = retryDelay
	}
	if retryMax > 0 {
		l.quicRetryMaxDelay = retryMax
	}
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
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln, l, ln.Addr().String()
}

// waitQUIC 轮询直到 QUIC 侧完成绑定(l.quicSrv != nil)。
func waitQUIC(t *testing.T, l *elyraxListener) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		srv := l.quicSrv
		l.mu.Unlock()
		if srv != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("QUIC server never bound")
}

// dialQUICEcho 走 QUIC 拨号并验证 echo 往返(服务端重建期间短暂重试)。
func dialQUICEcho(t *testing.T, secretHex, route, addr string) {
	t.Helper()
	d := elyraxDialer.NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
		"quic":          true,
	})); err != nil {
		t.Fatal(err)
	}
	var conn net.Conn
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err = d.Dial(context.Background(), addr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("quic dial: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	const marker = "echo-check"
	if _, err := conn.Write([]byte(marker)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(marker))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(buf) != marker {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

// TestServeQUICRetryRebindsAfterRelease:UDP 端口被占时 TCP 监听照常
// 建立,QUIC 侧后台退避重试;端口一释放即绑定成功并可用。
func TestServeQUICRetryRebindsAfterRelease(t *testing.T) {
	secretHex := newTestSecretHex()
	const route = "rule-retry"

	// 先占住 UDP 端口(同端口 TCP 绑定不受影响)。
	occ, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := occ.LocalAddr().(*net.UDPAddr).Port

	ln, l, addr := newQUICListener(t, fmt.Sprintf("127.0.0.1:%d", udpPort), secretHex, route,
		30*time.Millisecond, 150*time.Millisecond)
	_ = ln

	// 端口仍被占:重试循环处于退避中,QUIC 侧未绑定。
	time.Sleep(200 * time.Millisecond)
	l.mu.Lock()
	srv := l.quicSrv
	l.mu.Unlock()
	if srv != nil {
		t.Fatal("QUIC bound while UDP port still occupied")
	}

	// 释放端口:后台重试必须最终绑定成功(自愈)。
	occ.Close()
	waitQUIC(t, l)
	dialQUICEcho(t, secretHex, route, addr)
}

// TestListenerCloseReleasesUDPSocket:Close 后 UDP/TCP 端口立即可重绑
// (双保险释放路径),且 Close 幂等。
func TestListenerCloseReleasesUDPSocket(t *testing.T) {
	secretHex := newTestSecretHex()
	ln, l, addr := newQUICListener(t, "127.0.0.1:0", secretHex, "rule-close", 0, 0)
	waitQUIC(t, l)

	ln.Close()
	ln.Close() // 幂等

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("udp rebind after Close: %v", err)
	}
	pc.Close()

	tl, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("tcp rebind after Close: %v", err)
	}
	tl.Close()
}

// TestQUICAcceptLoopRestart:服务中的 QUIC 侧 socket 死亡后(accept 循环
// 随之退出),监控循环应关闭旧实例并在同一端口重建,拨号恢复可用。
func TestQUICAcceptLoopRestart(t *testing.T) {
	secretHex := newTestSecretHex()
	const route = "rule-restart"
	_, l, addr := newQUICListener(t, "127.0.0.1:0", secretHex, route,
		30*time.Millisecond, 150*time.Millisecond)
	waitQUIC(t, l)
	dialQUICEcho(t, secretHex, route, addr)

	// 模拟 accept 循环/传输层死亡:关闭 socket(quic-go 会随之
	// 结束 accept 循环,watcher 捕获后触发重建)。
	l.mu.Lock()
	pc := l.udpConn
	l.mu.Unlock()
	if pc == nil {
		t.Fatal("udpConn nil")
	}
	pc.Close()

	// 等待重建:udpConn 换成新实例且 quicSrv 就绪。
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		cur, srv := l.udpConn, l.quicSrv
		l.mu.Unlock()
		if cur != nil && cur != pc && srv != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("QUIC server not rebuilt after accept-loop death")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if l.isClosed() {
		t.Fatal("listener closed unexpectedly during rebuild")
	}
	// 重建后可正常拨号往返。
	dialQUICEcho(t, secretHex, route, addr)
}

// TestQUICRetryLoopStopsOnClose:绑定失败的重试循环必须随 Close 退出
// ——Close 后释放端口,若循环仍存活它会抢绑端口,后续重绑必失败。
func TestQUICRetryLoopStopsOnClose(t *testing.T) {
	secretHex := newTestSecretHex()
	const route = "rule-stop"

	occ, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := occ.LocalAddr().(*net.UDPAddr).Port

	ln, _, _ := newQUICListener(t, fmt.Sprintf("127.0.0.1:%d", udpPort), secretHex, route,
		20*time.Millisecond, 80*time.Millisecond)

	ln.Close()
	occ.Close()

	// 给足时间:若重试循环未退出,它会在窗口内绑走端口。
	time.Sleep(300 * time.Millisecond)
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	if err != nil {
		t.Fatalf("stale retry loop rebound the port after Close: %v", err)
	}
	pc.Close()
}

// TestIsTransientAcceptError guards AGENT-006: EMFILE/EINTR/ECONNABORTED are
// classified as retryable, while ordinary errors are not.
func TestIsTransientAcceptError(t *testing.T) {
	if !isTransientAcceptError(syscall.EMFILE) || !isTransientAcceptError(syscall.EINTR) || !isTransientAcceptError(syscall.ECONNABORTED) {
		t.Fatal("EMFILE/EINTR/ECONNABORTED must be transient")
	}
	if isTransientAcceptError(errors.New("use of closed network connection")) {
		t.Fatal("closed-connection error must not be transient")
	}
}
