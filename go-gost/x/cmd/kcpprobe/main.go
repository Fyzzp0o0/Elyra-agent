// kcpprobe:现场 KCP 握手探针(诊断用,不发版)
package main

import (
	"crypto/rand"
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
	route := os.Args[3]
	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		fmt.Println("bad secret:", err)
		os.Exit(1)
	}
	token := make([]byte, 32)
	rand.Read(token)

	start := time.Now()
	sess, err := codec.DialKCP(addr, secret, false)
	if err != nil {
		fmt.Println("DialKCP err:", err)
		os.Exit(1)
	}
	fmt.Printf("DialKCP ok in %v\n", time.Since(start))
	_ = sess.SetDeadline(time.Now().Add(3 * time.Second))
	conn, err := codec.DialElyraX(net.Conn(sess), secret, route, codec.BuildPayload(route, token))
	if err != nil {
		fmt.Printf("handshake FAIL in %v: %v\n", time.Since(start), err)
		os.Exit(1)
	}
	fmt.Printf("handshake OK in %v\n", time.Since(start))
	conn.Close()
}
