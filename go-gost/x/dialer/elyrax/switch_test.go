package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

func TestSwitchPairKeepsStream(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])

	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-9",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		for i := 0; i < 3; i++ {
			n, err := c.Read(buf)
			if err != nil {
				serverErr <- err
				return
			}
			// 回显(带上序号,证明计数器连续无重放)
			if _, err := c.Write(append([]byte{byte('a' + i)}, buf[:n]...)); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-9",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// 首链接上后,等待备用链路附加(竞速第二路)
	time.Sleep(1200 * time.Millisecond)
	for i := 0; i < 3; i++ {
		msg := []byte("m" + string(rune('a'+i)))
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		rbuf := make([]byte, 64)
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(rbuf)
		if err != nil {
			t.Fatal(err)
		}
		want := string(append([]byte{byte('a' + i)}, msg...))
		if string(rbuf[:n]) != want {
			t.Fatalf("echo mismatch: got %q want %q", rbuf[:n], want)
		}
	}
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}
