package elyrax

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestQUICRoundtrip:QUIC 传输内胆 + ElyraX 握手 + 双向大块(含
// 超帧长上限的写入拆分路径)完整回归。
func TestQUICRoundtrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])
	const route = "rule-q"

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
		"quic":          true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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

	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
		"quic":          true,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	payload := append(bytes.Repeat([]byte("q"), 65551), bytes.Repeat([]byte("x"), 200*1024)...)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("payload mismatch")
	}
}
