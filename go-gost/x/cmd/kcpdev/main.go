// kcpdev:现场 KCP 服务端探针(诊断用,不发版)
package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	codec "github.com/go-gost/x/internal/elyrax"
)

func main() {
	addr := os.Args[1]
	secretHex := os.Args[2]
	secret, _ := hex.DecodeString(secretHex)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		fmt.Println("bind err:", err)
		os.Exit(1)
	}
	fmt.Println("listening udp", pc.LocalAddr())
	srv, err := codec.ServeKCP(pc, secret, false)
	if err != nil {
		fmt.Println("ServeKCP err:", err)
		os.Exit(1)
	}
	for {
		sess, err := srv.Accept()
		if err != nil {
			fmt.Println("accept err:", err)
			return
		}
		fmt.Println("KCP session accepted:", sess.RemoteAddr())
		_ = sess.SetDeadline(time.Now().Add(4 * time.Second))
		conn, err := codec.NewConn(sess, secret, "rule-x", nil)
		if err != nil {
			fmt.Println("handshake err:", err)
			continue
		}
		fmt.Println("handshake OK")
		conn.Close()
	}
}
