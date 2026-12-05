package elyrax

import (
	"bytes"
	"crypto/rand"
	"net"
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
		restored := unshapePayload(shaped)
		if len(restored) != size {
			t.Fatalf("size %d restored as %d", size, len(restored))
		}
	}
}
