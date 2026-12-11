package elyrax

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/listener"
	xchain "github.com/go-gost/x/chain"
	relayConnector "github.com/go-gost/x/connector/relay"
	elyraxDialer "github.com/go-gost/x/dialer/elyrax"
	relayHandler "github.com/go-gost/x/handler/relay"
	"github.com/go-gost/x/logger"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestRelayUploadStream 复现生产管线:真实 relay 连接器(合并写入+
// 响应排空)+ 真实 relay handler(nodelay)+ 纯上行丢弃目标。
// 回归:任何一条连接的任一帧认证失败都算失败。
func TestRelayUploadStream(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])
	const route = "rule-66"

	discard, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer discard.Close()
	go func() {
		for {
			c, err := discard.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(io.Discard, c)
			}(c)
		}
	}()

	ln := NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h := relayHandler.NewHandler(handler.ServiceOption("relay-test"),
		handler.LoggerOption(logger.NewLogger()),
		handler.RouterOption(xchain.NewRouter(
			chain.TimeoutRouterOption(5*time.Second),
			chain.LoggerRouterOption(logger.NewLogger()))))
	if err := h.Init(xmetadata.NewMetadata(map[string]any{"nodelay": true})); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.Handle(context.Background(), c)
		}
	}()

	// 真实链路:elyrax 拨号器 + relay 连接器(生产 chains_6 的组成)
	discardHost, discardPort, _ := net.SplitHostPort(discard.Addr().String())
	target := fmt.Sprintf("%s:%d", discardHost, atoi(discardPort))

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if err := runUploadConn(secretHex, route, ln.Addr().String(), target); err != nil {
				errCh <- fmt.Errorf("conn %d: %w", n, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func runUploadConn(secretHex, route, lnAddr, target string) error {
	d := elyraxDialer.NewDialer()
	if err := d.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": secretHex,
		"elyrax.route":  route,
	})); err != nil {
		return err
	}
	conn, err := d.Dial(context.Background(), lnAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	// 真实 relay 连接器(合并写入 + 响应排空)
	c := relayConnector.NewConnector(connector.LoggerOption(logger.NewLogger()))
	if err := c.Init(xmetadata.NewMetadata(map[string]any{})); err != nil {
		return err
	}
	cc, err := c.Connect(context.Background(), conn, "tcp", target)
	if err != nil {
		return err
	}
	// 与生产 transport 相同:双向拷贝;上行持续写
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, err := cc.Read(buf); err != nil {
				return
			}
		}
	}()
	chunk := bytes.Repeat([]byte("u"), 64*1024) // 64KB:请求头合并后超帧长上限,回归拆分
	for i := 0; i < 64; i++ {                   // 2MB 持续上行
		if _, err := cc.Write(chunk); err != nil {
			return fmt.Errorf("write %d: %w", i, err)
		}
	}
	return nil
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
