package elyrax

import (
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// TestObfsConnRoundTrip:连接级(握手后双方启用 obfs)往返。
func TestObfsConnRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	route := "rule-obfs"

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
		c, err := NewConn(raw, secret[:], route, nil)
		if err != nil {
			serverErr <- err
			return
		}
		c.EnableObfs()
		serverConn <- c
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := DialElyraX(raw, secret[:], route, BuildPayload(route, nil))
	if err != nil {
		t.Fatal(err)
	}
	client.EnableObfs()
	defer client.Close()

	select {
	case c := <-serverConn:
		defer c.Close()
		// 客户端 → 服务端
		if _, err := client.Write([]byte("hello-obfs")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		if _, err := c.Read(buf); err != nil {
			t.Fatalf("server read: %v", err)
		}
		if string(buf[:10]) != "hello-obfs" {
			t.Fatalf("payload mismatch: %q", buf[:10])
		}
		// 服务端 → 客户端(回程同样混淆)
		if _, err := c.Write([]byte("back")); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Read(buf); err != nil {
			t.Fatalf("client read: %v", err)
		}
		if string(buf[:4]) != "back" {
			t.Fatalf("return payload mismatch: %q", buf[:4])
		}
		// 多帧往返(流密钥按帧序推进)
		for i := 0; i < 20; i++ {
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Read(buf); err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
		}
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("handshake timeout")
	}
}
