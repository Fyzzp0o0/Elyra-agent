package elyrax

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func TestShapePaddedRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverCh := make(chan *Conn, 1)
	go func() {
		raw, _ := ln.Accept()
		c, err := NewConn(raw, secret[:], "rule-s", nil)
		if err != nil {
			return
		}
		serverCh <- c
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := DialElyraX(raw, secret[:], "rule-s", BuildPayload("rule-s", make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.EnableShaping(100 * time.Millisecond)

	server := <-serverCh
	defer server.Close()
	server.EnableShaping(100 * time.Millisecond)

	// 各种长度的数据,往返校验原始长度恢复
	for _, size := range []int{1, 33, 200, 1000, 3000} {
		msg := bytes.Repeat([]byte("x"), size)
		if _, err := client.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := server.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("size %d mismatch: got %d bytes %q want %q", size, n, buf[:n], msg)
		}
	}
}

func TestShapePayloadBuckets(t *testing.T) {
	for _, size := range []int{0, 10, 100, 500, 1500} {
		shaped := shapePayload(make([]byte, size))
		if len(shaped) < 2+size {
			t.Fatalf("shaped too short for size %d: %d", size, len(shaped))
		}
		restored, err := unshapePayload(shaped)
		if err != nil || len(restored) != size {
			t.Fatalf("size %d restored as %d (err=%v)", size, len(restored), err)
		}
	}
}

// roundtrip 通过 client.Write 发送 payload,从 server 读回并逐字节
// 比对(全程有 deadline 兜底,防挂死)。
func roundtrip(t *testing.T, client, server *Conn, payload []byte) {
	t.Helper()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		got := make([]byte, 0, len(payload))
		buf := make([]byte, 32*1024)
		for len(got) < len(payload) {
			n, err := server.Read(buf)
			if err != nil {
				done <- fmt.Errorf("read: %w", err)
				return
			}
			got = append(got, buf[:n]...)
		}
		if !bytes.Equal(got[:len(payload)], payload) {
			done <- fmt.Errorf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
			return
		}
		done <- nil
	}()
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("roundtrip 挂死")
	}
}

// 回归 D3:shape=true + 单次超长写(65551B,与生产 relay 合并写同
// 量级)往返字节一致,不挂死、不损坏。
func TestShapeOversizeWriteIntegrity(t *testing.T) {
	i, r := testSessions(t)
	c1, c2 := net.Pipe()
	client := &Conn{Conn: c1, sess: i, Route: "rule-shape", connID: newConnID()}
	server := &Conn{Conn: c2, sess: r, Route: "rule-shape", connID: newConnID()}
	client.EnableShaping(100 * time.Millisecond)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	payload := make([]byte, 65551)
	for k := range payload {
		payload[k] = byte(k % 251)
	}
	roundtrip(t, client, server, payload)
}

// 回归 D3:拆分边界 0xFFFD/0xFFFE/0xFFFF 逐一验证(shapedChunkMax
// = 0xFFFC,三种大小分别跨 1/1/2 次拆分)。
func TestShapeWriteAtSplitBoundary(t *testing.T) {
	for _, size := range []int{0xFFFD, 0xFFFE, 0xFFFF} {
		t.Run(fmt.Sprintf("size-%d", size), func(t *testing.T) {
			i, r := testSessions(t)
			c1, c2 := net.Pipe()
			client := &Conn{Conn: c1, sess: i, Route: "rule-sb", connID: newConnID()}
			server := &Conn{Conn: c2, sess: r, Route: "rule-sb", connID: newConnID()}
			client.EnableShaping(10 * time.Millisecond)
			t.Cleanup(func() {
				_ = client.Close()
				_ = server.Close()
			})
			payload := make([]byte, size)
			for k := range payload {
				payload[k] = byte(k)
			}
			roundtrip(t, client, server, payload)
		})
	}
}

// unshapePayload 对损坏长度字段(原长 > 剩余数据)返回错误而非
// 静默透传。
func TestUnshapeMalformedLength(t *testing.T) {
	// 合法
	got, err := unshapePayload([]byte{0x00, 0x03, 'a', 'b', 'c'})
	if err != nil || string(got) != "abc" {
		t.Fatalf("legal unshape = %q, %v", got, err)
	}
	// 声明长度 > 剩余数据
	if _, err := unshapePayload([]byte{0x00, 0x05, 'a', 'b', 'c'}); err == nil {
		t.Fatal("损坏长度字段应返回错误")
	}
	// 短于 2 字节
	if _, err := unshapePayload([]byte{0x01}); err == nil {
		t.Fatal("1 字节填充帧应返回错误")
	}
	if _, err := unshapePayload(nil); err == nil {
		t.Fatal("空填充帧应返回错误")
	}
}

// 组合回归:整形 × 密钥轮换(窗口非空 + 超长写)。
func TestShapePlusRekey(t *testing.T) {
	i, r := testSessions(t)
	c1, c2 := net.Pipe()
	client := &Conn{Conn: c1, sess: i, Route: "rule-sr", connID: newConnID()}
	server := &Conn{Conn: c2, sess: r, Route: "rule-sr", connID: newConnID()}
	client.EnableShaping(50 * time.Millisecond)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	// 先整形往返,填充窗口
	roundtrip(t, client, server, bytes.Repeat([]byte("a"), 3000))
	for n := 0; n < 1100; n++ {
		msg := bytes.Repeat([]byte{byte(n)}, 64)
		roundtrip(t, client, server, msg)
	}
	// 推满字节预算触发双向轮换
	i.sendMu.Lock()
	i.sentBytes = RekeyBytes
	i.sendMu.Unlock()
	r.recvMu.Lock()
	r.recvBytes = RekeyBytes
	r.recvMu.Unlock()
	// 轮换后继续整形超长写
	roundtrip(t, client, server, bytes.Repeat([]byte("b"), 70000))
}

// 组合回归:整形 × obfs(帧头混淆与填充帧定界叠加,含超长写)。
func TestShapePlusObfs(t *testing.T) {
	i, r := testSessions(t)
	i.EnableObfs()
	r.EnableObfs()
	c1, c2 := net.Pipe()
	client := &Conn{Conn: c1, sess: i, Route: "rule-so", connID: newConnID()}
	server := &Conn{Conn: c2, sess: r, Route: "rule-so", connID: newConnID()}
	client.EnableShaping(50 * time.Millisecond)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	roundtrip(t, client, server, bytes.Repeat([]byte("o"), 70000))
	roundtrip(t, client, server, []byte("small"))
}

// TestShapePayloadRandomPadding guards AGENT-007: the padding tail is random
// (not all zeros) and large frames keep getting padded instead of exposing
// their exact length.
func TestShapePayloadRandomPadding(t *testing.T) {
	// 40B 载荷:最大抖动 63 下目标仍 ≥65 > 42,填充恒非空。
	shaped := shapePayload(make([]byte, 40))
	if len(shaped) <= 42 {
		t.Fatalf("40B frame must be padded beyond length prefix, got %d", len(shaped))
	}
	nonZero := 0
	for _, b := range shaped[42:] {
		if b != 0 {
			nonZero++
		}
	}
	if nonZero == 0 {
		t.Fatal("padding must contain random non-zero bytes")
	}
	if got, err := unshapePayload(shaped); err != nil || len(got) != 40 {
		t.Fatalf("unshape = %d bytes, err=%v", len(got), err)
	}

	// 原 1460 桶封顶导致 >1.4KB 帧零填充,现在大帧也必须带填充。
	big := shapePayload(make([]byte, 3000))
	if len(big) <= 3002 {
		t.Fatalf("3000B frame must be padded, got %d", len(big))
	}
	restored, err := unshapePayload(big)
	if err != nil || len(restored) != 3000 {
		t.Fatalf("big unshape = %d bytes, err=%v", len(restored), err)
	}
}

// TestObfsConcurrentWrites guards AGENT-015: obfs 的流密钥按 10 字节/帧
// 推进,契约要求写入侧串行化(sendMu 包住 Seal+mask)。并发写必须
// 保持帧序与字节完整,否则对端解混淆后 MAC 校验必然失败。
func TestObfsConcurrentWrites(t *testing.T) {
	i, r := testSessions(t)
	i.EnableObfs()
	r.EnableObfs()
	c1, c2 := net.Pipe()
	client := &Conn{Conn: c1, sess: i, Route: "rule-ocw", connID: newConnID()}
	server := &Conn{Conn: c2, sess: r, Route: "rule-ocw", connID: newConnID()}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	const writers = 8
	const perWriter = 32 * 1024
	total := writers * perWriter
	go func() {
		var wg sync.WaitGroup
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(seed byte) {
				defer wg.Done()
				chunk := bytes.Repeat([]byte{seed}, perWriter)
				if _, err := client.Write(chunk); err != nil {
					t.Errorf("concurrent write: %v", err)
				}
			}(byte(w))
		}
		wg.Wait()
	}()

	got := make([]byte, 0, total)
	buf := make([]byte, 32*1024)
	deadline := time.Now().Add(15 * time.Second)
	_ = server.SetReadDeadline(deadline)
	for len(got) < total {
		n, err := server.Read(buf)
		if err != nil {
			t.Fatalf("read: %v (got %d/%d)", err, len(got), total)
		}
		got = append(got, buf[:n]...)
	}
	// 并发完成序不定:契约是每个 32KB 段必须保持单一字节值(帧不交错),
	// 且 8 个段的值集合为 0..7。
	seen := map[byte]bool{}
	for w := 0; w < writers; w++ {
		seg := got[w*perWriter : (w+1)*perWriter]
		first := seg[0]
		seen[first] = true
		for k, b := range seg {
			if b != first {
				t.Fatalf("interleaved/corrupt frame in segment %d at %d: %d vs %d", w, k, b, first)
			}
		}
	}
	if len(seen) != writers {
		t.Fatalf("segment values = %v, want all of 0..%d", seen, writers-1)
	}
}
