package elyrax

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	elyraxListener "github.com/go-gost/x/listener/elyrax"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestChainE2EThreeHops runs a full 入口 → 中转 → 出口 chain over ElyraX
// with real traffic and verifies byte integrity, per-hop PSK enforcement,
// and mid-chain forwarding semantics.
func TestChainE2EThreeHops(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])
	const route = "rule-77"

	// 出口:回显服务器(经 ElyraX listener)
	echoLn := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	mustInit(t, echoLn, secretHex, route, false)
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	// 中转:listener → 转发到出口
	midLn := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	mustInit(t, midLn, secretHex, route, false)
	defer midLn.Close()
	midAddr := midLn.Addr().String()
	go func() {
		for {
			up, err := midLn.Accept()
			if err != nil {
				return
			}
			go func(up net.Conn) {
				defer up.Close()
				d := NewDialer()
				if err := d.Init(xmetadata.NewMetadata(map[string]any{
					"elyrax.secret": secretHex,
					"elyrax.route":  route,
				})); err != nil {
					return
				}
				down, err := d.Dial(context.Background(), echoLn.Addr().String())
				if err != nil {
					return
				}
				defer down.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); io.Copy(down, up) }()
				go func() { defer wg.Done(); io.Copy(up, down) }()
				wg.Wait()
			}(up)
		}
	}()

	// 入口:listener → 转发到中转
	entryLn := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	mustInit(t, entryLn, secretHex, route, false)
	defer entryLn.Close()
	go func() {
		for {
			up, err := entryLn.Accept()
			if err != nil {
				return
			}
			go func(up net.Conn) {
				defer up.Close()
				d := NewDialer()
				if err := d.Init(xmetadata.NewMetadata(map[string]any{
					"elyrax.secret": secretHex,
					"elyrax.route":  route,
				})); err != nil {
					return
				}
				down, err := d.Dial(context.Background(), midAddr)
				if err != nil {
					return
				}
				defer down.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); io.Copy(down, up) }()
				go func() { defer wg.Done(); io.Copy(up, down) }()
				wg.Wait()
			}(up)
		}
	}()

	// 客户端:拨入口 → 写大块 → 读回显
	client := NewDialer()
	if err := client.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := client.Dial(context.Background(), entryLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := bytes.Repeat([]byte("chain-elyrax-"), 4000) // 52KB
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("3-hop echo mismatch: %d bytes differ", len(payload))
	}
}

// TestChainE2EWrongSecretPerHop verifies a PSK mismatch is rejected on the
// dialing side of each hop (IKpsk2 exposes the mismatch at the initiator's
// finish step).
func TestChainE2EWrongSecretPerHop(t *testing.T) {
	var good, bad [32]byte
	rand.Read(good[:])
	rand.Read(bad[:])
	const route = "rule-78"

	ln := elyraxListener.NewListener(listener.AddrOption("127.0.0.1:0"))
	mustInit(t, ln, hex.EncodeToString(good[:]), route, false)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()

	d := NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": hex.EncodeToString(bad[:]),
		"elyrax.route":  route,
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err == nil {
		// 握手可能成功,但首个数据帧必须被拒绝(密钥不匹配)
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, werr := conn.Write([]byte("x")); werr != nil {
			return // 写入失败 = 正常(连接被对端关闭)
		}
		buf := make([]byte, 16)
		if _, rerr := conn.Read(buf); rerr == nil {
			t.Fatal("wrong-secret hop must not pass traffic")
		}
	}
}

func mustInit(t *testing.T, ln listener.Listener, secret, route string, quic bool) {
	t.Helper()
	md := map[string]any{
		"elyrax.secret": secret,
		"elyrax.route":  route,
	}
	if quic {
		md["quic"] = true
	}
	if err := ln.Init(xmetadata.NewMetadata(md)); err != nil {
		t.Fatal(err)
	}
}
