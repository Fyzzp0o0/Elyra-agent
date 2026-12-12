package elyrax

import (
	"crypto/rand"
	"fmt"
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

// TestObfsLargeUpload 回归昨天的方向性故障:超大写入走「拆多帧」
// 路径,与 obfs 的帧定界叠加时上行方向必须完整送达(下行可用的
// 同时上行也不能挂)。
func TestObfsLargeUpload(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	route := "rule-obfs-upload"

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

	c := <-serverConn
	defer c.Close()

	const payloadSize = 256 * 1024 // 超过单帧上限,触发拆多帧
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	done := make(chan error, 1)
	go func() {
		got := make([]byte, 0, payloadSize)
		buf := make([]byte, 32*1024)
		for len(got) < payloadSize {
			n, err := c.Read(buf)
			if err != nil {
				done <- err
				return
			}
			got = append(got, buf[:n]...)
		}
		for i, b := range got[:payloadSize] {
			if b != payload[i] {
				done <- fmt.Errorf("byte %d mismatch: %d != %d", i, b, payload[i])
				return
			}
		}
		done <- nil
	}()
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("upload write: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("upload read: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("upload timeout:上行方向挂起")
	}
}
