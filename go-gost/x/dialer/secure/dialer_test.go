package secure

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	sl "github.com/go-gost/x/listener/secure"
	xmetadata "github.com/go-gost/x/metadata"
)

func testSecret(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func newTestDialer(t *testing.T, secret string, securex bool) dialer.Dialer {
	t.Helper()
	d := NewDialer(dialer.LoggerOption(logger.Default()))
	if securex {
		d = NewSecureXDialer(dialer.LoggerOption(logger.Default()))
	}
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"secure.secret": secret,
		"secure.ruleId": "rule-42",
	})); err != nil {
		t.Fatal(err)
	}
	return d
}

func startTestListener(t *testing.T, secret string, securex bool) (listener.Listener, string) {
	t.Helper()
	l := sl.NewListener(listener.AddrOption("127.0.0.1:0"), listener.LoggerOption(logger.Default()))
	if securex {
		l = sl.NewSecureXListener(listener.AddrOption("127.0.0.1:0"), listener.LoggerOption(logger.Default()))
	}
	if err := l.Init(xmetadata.NewMetadata(map[string]any{
		"secure.secret": secret,
		"secure.ruleId": "rule-42",
	})); err != nil {
		t.Fatal(err)
	}
	return l, l.Addr().String()
}

func roundtrip(t *testing.T, securex bool) {
	t.Helper()
	secret := testSecret(t)
	ln, addr := startTestListener(t, secret, securex)
	defer ln.Close()
	d := newTestDialer(t, secret, securex)

	// The listener must Accept concurrently: the dialer blocks on the
	// probe response, which the listener answers inside Accept.
	type accepted struct {
		conn net.Conn
		err  error
	}
	ac := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ac <- accepted{c, err}
	}()

	// The dialer performs probe+formal internally.
	conn, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	r := <-ac
	srv := r.conn
	if r.err != nil {
		t.Fatalf("accept: %v", r.err)
	}
	defer srv.Close()

	msg := []byte("P3-e2e-secure")
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(srv, buf); err != nil {
			done <- err
			return
		}
		if _, err := srv.Write(buf); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: %q", buf)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSecureRoundtrip(t *testing.T)  { roundtrip(t, false) }
func TestSecureXRoundtrip(t *testing.T) { roundtrip(t, true) }

// TestProbeIsTransparent verifies the listener answers probe connections
// without surfacing them to the caller: a second Accept returns the
// formal connection only.
func TestProbeIsTransparent(t *testing.T) {
	secret := testSecret(t)
	ln, addr := startTestListener(t, secret, false)
	defer ln.Close()

	// Drive the full probe+formal flow through the dialer: the listener
	// answers the probe internally and Accept returns only the formal
	// connection.
	d := newTestDialer(t, secret, false)
	type accepted struct {
		conn net.Conn
		err  error
	}
	ac := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ac <- accepted{c, err}
	}()
	conn, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatalf("dial (probe+formal): %v", err)
	}
	defer conn.Close()
	r := <-ac
	if r.err != nil {
		t.Fatalf("accept after probe: %v", r.err)
	}
	srv := r.conn
	defer srv.Close()
	// data flows on the formal connection
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Fatalf("server read: %v", err)
	}
}
