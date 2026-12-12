package net

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestTransportHalfClose:客户端发完请求即半关闭写侧,目标端分两段
// 延迟回包——响应尾部不得被掐断(旧实现任一方向先结束即整体关闭)。
func TestTransportHalfClose(t *testing.T) {
	// 目标端(响应方):收请求 → 分两段延迟回包 → 关闭
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		if _, err := c.Read(buf); err != nil { // 收请求
			return
		}
		_, _ = c.Write([]byte("part1-"))
		time.Sleep(200 * time.Millisecond)
		_, _ = c.Write([]byte("part2"))
	}()

	// 客户端(发起方):经 Transport 与目标连通,半关闭写侧
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientLn.Close()
	go func() {
		up, err := clientLn.Accept()
		if err != nil {
			return
		}
		defer up.Close()
		down, err := net.Dial("tcp", targetLn.Addr().String())
		if err != nil {
			return
		}
		defer down.Close()
		_ = Transport(up, down)
	}()

	cli, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := cli.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if tc, ok := cli.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "part1-part2" {
		t.Fatalf("half-close tail lost: got %q", string(got))
	}
}
