package elyrax

import (
	"context"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	codec "github.com/go-gost/x/internal/elyrax"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestAdaptiveRaceSharesToken 竞速两路必须共享同一配对 token:
// 服务端应立即交付(而非各等 1.5s 宽限)且只交付一条 PairConn。
func TestAdaptiveRaceSharesToken(t *testing.T) {
	secretHex := newTestSecret()
	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-race",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	acceptCh := make(chan struct {
		c   interface{ Close() error }
		err error
	}, 2)
	go func() {
		c, err := ln.Accept()
		acceptCh <- struct {
			c   interface{ Close() error }
			err error
		}{c, err}
	}()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-race",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	pc, ok := conn.(*codec.PairConn)
	if !ok {
		t.Fatalf("adaptive dial must return PairConn, got %T", conn)
	}

	// 立即交付:不应等待 1.5s 宽限期
	select {
	case res := <-acceptCh:
		if res.err != nil {
			t.Fatal(res.err)
		}
		defer res.c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("server did not deliver promptly (token pairing failed?)")
	}

	// 备用路附加后,客户端应为双链路,且活跃路必须让位 TCP
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pc.Links() == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := pc.Links(); got != 2 {
		t.Fatalf("expected 2 links after standby attach, got %d", got)
	}
	if !pc.ActiveIsTCP() {
		t.Fatal("active link must be TCP after race attach")
	}
	t.Logf("links=%d activeTCP=%v", pc.Links(), pc.ActiveIsTCP())

	// 服务端只应交付一条连接(配对成功)
	select {
	case second := <-acceptCh:
		second.c.Close()
		t.Fatal("server delivered a second standalone conn")
	case <-time.After(500 * time.Millisecond):
	}
}
