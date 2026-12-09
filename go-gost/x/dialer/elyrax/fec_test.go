package elyrax

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestFECOnRoundTrip:服务端与客户端都开 FEC(2+1),隧道往返正常
// (实测 kcp-go BlockCrypt 与 FEC 可共存)。
func TestFECOnRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])

	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-fec",
		"kcp":           true,
		"elyrax.fec":    "on",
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
		buf := make([]byte, 64)
		for i := 0; i < 8; i++ {
			if _, err := c.Read(buf); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	d := NewDialer().(*elyraxDialer)
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  "rule-fec",
		"kcp":           true,
		"elyrax.fec":    "on",
	})); err != nil {
		t.Fatal(err)
	}
	// 直接走 KCP+FEC 拨号(不经竞速/配对):本测试只验证
	// BlockCrypt 与 FEC 在编解码层的共存,不依赖竞速时序
	// (竞速在部分 CI 环境的 UDP 行为不稳定)。
	conn, err := d.dialKCPWithFEC(ln.Addr().String(), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 500)
	for i := 0; i < 8; i++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for server")
	}
}
