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

// TestOversizeWriteSplit 回归:一次写入超过帧长度字段上限(0xFFFF,
// 含类型字节)时,写入路径拆成多个独立帧,接收方逐帧解密,字节
// 完整一致(生产上行测速根因:relay 请求头与 64KB 首块合并后
// 长度字段溢出截断 → MAC 认证失败)。
func TestOversizeWriteSplit(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	secretHex := hex.EncodeToString(secret[:])
	const route = "rule-88"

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
	})); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// 65551 = relay 请求头(15B)+ 首块 64KB —— 触发历史溢出
	// 再叠加 200KB(多个超限块)一起验证
	payload := append(bytes.Repeat([]byte("a"), 65551), bytes.Repeat([]byte("b"), 200*1024)...)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("payload mismatch: %d bytes", len(payload))
	}
}
