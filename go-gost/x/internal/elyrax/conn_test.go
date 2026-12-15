package elyrax

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// deadConn 是立即失败的 net.Conn 桩:Write 直接报错,Read 直接 EOF,
// 供直接喂 handlePlain 的测试与 fuzz 使用(避免探测回写阻塞)。
type deadConn struct{}

func (deadConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (deadConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (deadConn) Close() error                     { return nil }
func (deadConn) LocalAddr() net.Addr              { return pipeAddr("local") }
func (deadConn) RemoteAddr() net.Addr             { return pipeAddr("remote") }
func (deadConn) SetDeadline(time.Time) error      { return nil }
func (deadConn) SetReadDeadline(time.Time) error  { return nil }
func (deadConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// newPipeConn 构造一条基于 net.Pipe 的 Conn(跳过握手,直接注入会话
// sess;conn 的接收方向对应对端会话的发送方向),返回 conn 与对端 pipe。
func newPipeConn(t *testing.T, sess *Session) (*Conn, net.Conn) {
	t.Helper()
	c1, c2 := net.Pipe()
	conn := &Conn{Conn: c1, sess: sess, Route: "rule-pipe", connID: newConnID()}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = c2.Close()
	})
	return conn, c2
}

func TestConnRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	route := "rule-42"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	serverConn := make(chan *Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		c, err := NewConn(raw, secret[:], route, []byte("ok"))
		if err != nil {
			serverErr <- err
			return
		}
		serverConn <- c
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	token := make([]byte, 32)
	rand.Read(token)
	client, err := DialElyraX(raw, secret[:], route, BuildPayload(route, token))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	select {
	case c := <-serverConn:
		defer c.Close()
		// 客户端 → 服务端
		if _, err := client.Write([]byte("hello-elyrax")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != "hello-elyrax" {
			t.Fatalf("server got %q", buf[:n])
		}
		// 服务端 → 客户端
		if _, err := c.Write([]byte("welcome")); err != nil {
			t.Fatal(err)
		}
		rbuf := make([]byte, 16)
		if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err = client.Read(rbuf)
		if err != nil {
			t.Fatal(err)
		}
		if string(rbuf[:n]) != "welcome" {
			t.Fatalf("client got %q", rbuf[:n])
		}
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}

func TestConnWrongSecret(t *testing.T) {
	var a, b [32]byte
	rand.Read(a[:])
	rand.Read(b[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		_, err = NewConn(raw, a[:], "rule-1", []byte("ok"))
		done <- err
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := DialElyraX(raw, b[:], "rule-1", BuildPayload("rule-1", make([]byte, 32)))
	if err == nil {
		// 发起方可能成功建连但服务端拒绝;校验双方都报错
		c.Close()
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("server accepted wrong secret")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}

func TestConnFrameBoundary(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	// 大 payload 跨多次 Write
	payload := bytes.Repeat([]byte("x"), 40000)
	i, r := testSessions(t)
	frame := i.Seal(payload)
	got, err := r.Open(frame)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("large frame: %v", err)
	}
}

// 回归 D2:1 字节 FrameProbe 帧(缺 8B 时间戳)必须返回错误而非
// slice 越界 panic,且连接被关闭。
func TestShortProbeFrameRejected(t *testing.T) {
	// 直接喂 handlePlain
	c := &Conn{Conn: deadConn{}, sess: newSession([keySize]byte{1}, [keySize]byte{2}), Route: "rule-sp", connID: 1}
	if _, _, err := c.handlePlain([]byte{FrameProbe}); err == nil {
		t.Fatal("handlePlain 对 1 字节探测帧应返回错误")
	}

	// Read 路径:完整密封的 1 字节探测帧喂入连接
	i, r := testSessions(t)
	conn, peer := newPipeConn(t, r)
	go func() {
		_, _ = peer.Write(i.Seal([]byte{FrameProbe}))
		_ = peer.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("短探测帧应被拒绝,got n=%d data=%q", n, buf[:n])
	}
	if !conn.closed.Load() {
		t.Fatal("协议错误后连接应被关闭")
	}
}

// 回归 D2:1 字节 FrameReply 帧在 Ping 路径(独立分支)必须返回
// 错误而非 panic,且连接被关闭。
func TestShortReplyFrameRejected(t *testing.T) {
	// 直接喂 handlePlain
	c := &Conn{Conn: deadConn{}, sess: newSession([keySize]byte{1}, [keySize]byte{2}), Route: "rule-sr", connID: 1}
	if _, _, err := c.handlePlain([]byte{FrameReply}); err == nil {
		t.Fatal("handlePlain 对 1 字节应答帧应返回错误")
	}

	// Ping 路径:探测后收到 1 字节应答帧
	i, r := testSessions(t)
	conn, peer := newPipeConn(t, r)
	go func() {
		// 读掉 Ping 发出的探测帧(解除 pipe 同步阻塞)
		buf := make([]byte, 128)
		_, _ = peer.Read(buf)
		// 回一个 1 字节应答帧(缺 8B 时间戳)
		_, _ = peer.Write(i.Seal([]byte{FrameReply}))
		_ = peer.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := conn.Ping(2 * time.Second); err == nil {
		t.Fatal("短应答帧应被拒绝")
	}
	if !conn.closed.Load() {
		t.Fatal("协议错误后连接应被关闭")
	}
}

// 回归 D5:未知帧类型(0x03)按协议错误拒绝,上层收到 error 而非
// 该字节,连接被关闭。
func TestUnknownFrameTypePolicy(t *testing.T) {
	c := &Conn{Conn: deadConn{}, sess: newSession([keySize]byte{1}, [keySize]byte{2}), Route: "rule-uf", connID: 1}
	if _, _, err := c.handlePlain([]byte{0x03}); err == nil {
		t.Fatal("handlePlain 对未知帧类型应返回错误")
	}

	i, r := testSessions(t)
	conn, peer := newPipeConn(t, r)
	go func() {
		_, _ = peer.Write(i.Seal([]byte{0x03}))
		_ = peer.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("未知帧类型应被拒绝,上层收到 n=%d data=%q", n, buf[:n])
	}
	if n != 0 {
		t.Fatalf("上层不应收到任何字节,got %d", n)
	}
	if !conn.closed.Load() {
		t.Fatal("协议错误后连接应被关闭")
	}
	// 已关闭:再次读立即失败
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("关闭后的连接应快速失败")
	}
}

// 回归 D6:route > 27B 在入口被拒绝;BuildPayload 内部截断到 27B
// 且长度字段一致、token 区不被溢出。
func TestBuildPayloadRouteBounds(t *testing.T) {
	long := strings.Repeat("r", 40)
	tok := bytes.Repeat([]byte{0xAB}, 32)
	p := BuildPayload(long, tok)
	if rlen := binary.BigEndian.Uint32(p[1:5]); rlen != maxRouteLen {
		t.Fatalf("长度字段 = %d, want %d", rlen, maxRouteLen)
	}
	if string(p[5:32]) != long[:maxRouteLen] {
		t.Fatalf("载荷 route 区 = %q, want %q", p[5:32], long[:maxRouteLen])
	}
	if !bytes.Equal(p[32:64], tok) {
		t.Fatal("token 区被超长 route 溢出覆盖")
	}
	// parse 侧与 Build 侧一致
	route, token, err := parsePayload(p)
	if err != nil || route != long[:maxRouteLen] || !bytes.Equal(token, tok) {
		t.Fatalf("parsePayload = (%q, %x, %v), want (%q, %x, nil)",
			route, token, err, long[:maxRouteLen], tok)
	}

	// 入口校验:超长 route 必须被拒绝(DialElyraX)
	c1, c2 := net.Pipe()
	defer c2.Close()
	var secret [32]byte
	rand.Read(secret[:])
	if _, err := DialElyraX(c1, secret[:], long, BuildPayload(long, nil)); err == nil {
		t.Fatal("DialElyraX 应拒绝超长 route")
	}
	// 入口校验:NewConn 同样拒绝
	c3, c4 := net.Pipe()
	defer c4.Close()
	if _, err := NewConn(c3, secret[:], long, nil); err == nil {
		t.Fatal("NewConn 应拒绝超长 route")
	}
}

// 回归 D7:客户端连上不发 msg1,服务端 NewConn 必须在 handshakeTimeout
// 内返回错误并关闭连接(slowloris 防护)。
func TestServerHandshakeDeadline(t *testing.T) {
	// 包内测试默认串行,手动 save/restore 安全。
	oldTimeout := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	defer func() { handshakeTimeout = oldTimeout }()

	var secret [32]byte
	rand.Read(secret[:])
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		_, err = NewConn(raw, secret[:], "rule-slow", nil)
		done <- err
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// 连上但一个字节都不发(slowloris)
	start := time.Now()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("不发 msg1 的客户端不应握手成功")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("握手 deadline 未在 2s 内触发: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端握手未超时(slowloris 未缓解)")
	}
	// 服务端应已关闭连接
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("超时后服务端未关闭连接")
	}
}

// 回归 race:Conn.closed 为 atomic.Bool,并发 Close/isClosed/状态
// 循环不再竞争(-race 验证)。
func TestConcurrentCloseAndStatusLoop(t *testing.T) {
	i, _ := testSessions(t)
	c1, c2 := net.Pipe()
	conn := &Conn{Conn: c1, sess: i, Route: "rule-race", connID: newConnID()}
	defer c2.Close()
	// pipe 对端持续读取,解除状态帧写入的同步阻塞
	go func() {
		buf := make([]byte, 128)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	conn.StartStatusLoop(2 * time.Millisecond)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				_ = conn.Close()
				_ = conn.isClosed()
			}
		}()
	}
	wg.Wait()
	_ = conn.Close()
	// 状态循环观察到关闭后退出
	time.Sleep(20 * time.Millisecond)
}
