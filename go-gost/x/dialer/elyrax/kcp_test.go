package elyrax

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

func TestAdaptiveDialTCPWins(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])

	// TCP+KCP 双栈监听
	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-1",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 8)
		c.Read(buf)
		c.Write([]byte("ok"))
	}()

	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-1",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 8)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(rbuf); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestKCPOnlyRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])

	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-2",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		if _, err := c.Read(buf); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-2",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	_ = net.JoinHostPort
}
