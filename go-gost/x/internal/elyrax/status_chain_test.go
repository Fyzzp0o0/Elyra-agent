package elyrax

import (
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// newStatusPairOpt 建立一对握手完成的连接(可选 obfs)。
func newStatusPairOpt(t *testing.T, secret []byte, route string, obfs bool) (*Conn, *Conn) {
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
		if obfs {
			c.EnableObfs()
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
	if obfs {
		client.EnableObfs()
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

// TestStatusChainTwoHopsPlain 对照:不开 obfs 的两级链。
func TestStatusChainTwoHopsPlain(t *testing.T) {
	runStatusChain(t, false)
}

// TestStatusChainTwoHopsObfs 复现生产两级链 + obfs:跳2 的状态经
// 跳1 转发到入口(hop=1),跳1 自己的状态直接到入口(hop=0),
// 两条都不能丢。
func TestStatusChainTwoHopsObfs(t *testing.T) {
	runStatusChain(t, true)
}

func runStatusChain(t *testing.T, obfs bool) {
	var secret [32]byte
	rand.Read(secret[:])
	route := "rule-chain"

	entry, hop1Up := newStatusPairOpt(t, secret[:], route, obfs)  // 入口 ↔ 跳1
	hop1Down, hop2 := newStatusPairOpt(t, secret[:], route, obfs) // 跳1 ↔ 跳2

	hop1Down.ForwardStatusTo(hop1Up)
	hop1Up.StartStatusLoop(100 * time.Millisecond) // 跳1 自己的状态
	hop2.StartStatusLoop(100 * time.Millisecond)   // 跳2 的状态

	// 入口持续读取,状态帧被处理
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := entry.Read(buf); err != nil {
				return
			}
		}
	}()
	// 跳1 下游持续读取(处理跳2 的状态并转发)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := hop1Down.Read(buf); err != nil {
				return
			}
		}
	}()

	// 遥测缓冲持续收集两条 hop 的状态(不依赖 LastStatus 的单值)。
	deadline := time.Now().Add(5 * time.Second)
	sawHop0, sawHop1 := false, false
	originCount := 0
	for !(sawHop0 && sawHop1) {
		for _, it := range DrainTelemetry() {
			if it.Kind != "hop-status" {
				continue
			}
			if it.OriginAddr != "" {
				originCount++
			}
			if it.Hop == 0 {
				sawHop0 = true
			}
			if it.Hop == 1 {
				sawHop1 = true
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("状态缺失: hop0=%v hop1=%v (obfs=%v)", sawHop0, sawHop1, obfs)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if originCount == 0 {
		t.Fatalf("遥测缺来源地址 (obfs=%v)", obfs)
	}
}
