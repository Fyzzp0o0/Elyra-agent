package elyrax

import (
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// newStatusPair 建立一对握手完成的连接(客户端=入口方向,服务端=
// 跳方向),返回两端的 *Conn。
func newStatusPair(t *testing.T, secret []byte, route string) (*Conn, *Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	serverCh := make(chan *Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		c, err := NewConn(raw, secret, route, nil)
		if err != nil {
			errCh <- err
			return
		}
		serverCh <- c
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := DialElyraX(raw, secret, route, BuildPayload(route, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	select {
	case server := <-serverCh:
		t.Cleanup(func() { _ = server.Close() })
		return client, server
	case err := <-errCh:
		t.Fatal(err)
		return nil, nil
	}
}

func TestStatusLoopReachesUpstream(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	entry, hop := newStatusPair(t, secret[:], "rule-status")

	hop.StartStatusLoop(100 * time.Millisecond)
	// 入口侧需要持续读取,状态帧才被 Conn.Read 处理(生产上由
	// 中继 copy 循环承担)。
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := entry.Read(buf); err != nil {
				return
			}
		}
	}()
	// 入口写一些数据,让跳的会话计数增长(状态帧携带计数)。
	if _, err := entry.Write([]byte("payload-for-counters")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := hop.Read(buf); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for {
		if st, ok := entry.LastStatus(); ok {
			if st.Hop != 0 {
				t.Fatalf("hop = %d, want 0(直连跳自身状态)", st.Hop)
			}
			if st.Recv == 0 {
				t.Fatal("recv counter = 0, 状态帧未携带流量计数")
			}
			t.Logf("entry sees hop status: sent=%d recv=%d rtt=%dms", st.Sent, st.Recv, st.RTTMs)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no status frame received within deadline")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestStatusForwardingIncrementsHop(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	// 两跳:entry ↔ hop1(对1),hop1 ↔ hop2(对2)。
	entry, hop1Up := newStatusPair(t, secret[:], "rule-hop")
	hop1Down, hop2 := newStatusPair(t, secret[:], "rule-hop")

	// hop1 的 handler 把下游连接收到的状态转发到上游原始连接。
	hop1Down.ForwardStatusTo(hop1Up)
	hop2.StartStatusLoop(100 * time.Millisecond)
	// 两端持续读取,状态帧才能被处理与转发。
	discard := func(c *Conn) {
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}()
	}
	discard(entry)
	discard(hop1Down)

	// 让 hop2 的会话计数增长:hop1Down(下游发起方)写数据。
	if _, err := hop1Down.Write([]byte("downstream-data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := hop2.Read(buf); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for {
		if st, ok := entry.LastStatus(); ok {
			if st.Hop != 1 {
				t.Fatalf("hop = %d, want 1(经 hop1 转发 +1)", st.Hop)
			}
			t.Logf("entry sees forwarded hop2 status: hop=%d recv=%d", st.Hop, st.Recv)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no forwarded status received within deadline")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
