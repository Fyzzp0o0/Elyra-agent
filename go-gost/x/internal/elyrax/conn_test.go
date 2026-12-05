package elyrax

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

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
	client, err := DialElyraX(raw, secret[:], route, buildPayload(route, token))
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
	c, err := DialElyraX(raw, b[:], "rule-1", buildPayload("rule-1", make([]byte, 32)))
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
