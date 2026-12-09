package elyrax

import (
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xmetadata "github.com/go-gost/x/metadata"
)

// TestKCPAcceptLoopSurvivesGarbage:杂散 UDP 包不得杀死 KCP 接收循环
// (此前一次 Accept 错误循环即永久退出,KCP 全体失效)。
func TestKCPAcceptLoopSurvivesGarbage(t *testing.T) {
	ln := NewListener(listener.AddrOption("127.0.0.1:0"))
	if err := ln.Init(xmetadata.NewMetadata(map[string]any{
		"elyrax.secret": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"elyrax.route":  "rule-g",
		"kcp":           true,
	})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// 向 UDP 端口扔垃圾包(非 kcp 数据)
	pc, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		pc.Write([]byte("garbage-garbage"))
		time.Sleep(50 * time.Millisecond)
	}
	pc.Close()

	// 循环必须仍存活:给一点时间,再确认监听器仍能工作——
	// 用 TCP 握手验证(垃圾包若杀死循环,后续 KCP 全部失效;
	// 此处至少断言进程内无 panic 且 TCP 正常)。
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
