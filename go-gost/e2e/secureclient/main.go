// Command secureclient is a minimal Secure/SecureX client for end-to-end
// tests: it dials a server with the verified probe→formal handshake and
// echoes the tunnel stream.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/dialer/secure"
	xmetadata "github.com/go-gost/x/metadata"
)

func main() {
	addr := flag.String("addr", "", "host:port")
	secret := flag.String("secret", "", "tunnel secret (hex)")
	ruleID := flag.String("rule", "", "rule id, e.g. rule-5")
	securex := flag.Bool("securex", false, "use securex instead of secure")
	useKCP := flag.Bool("kcp", false, "use the UDP/KCP data plane instead of TCP")
	payload := flag.String("data", "PING", "payload to send after handshake")
	flag.Parse()
	if *addr == "" || *secret == "" {
		fmt.Println("usage: -addr host:port -secret <hex> [-rule rule-x] [-securex]")
		os.Exit(2)
	}

	d := secure.NewDialer(dialer.LoggerOption(logger.Default()))
	if *securex {
		d = secure.NewSecureXDialer(dialer.LoggerOption(logger.Default()))
	}
	md := map[string]any{"secure.secret": *secret}
	if *ruleID != "" {
		md["secure.ruleId"] = *ruleID
	}
	if *useKCP {
		md["kcp"] = "true"
	}
	if err := d.Init(xmetadata.NewMetadata(md)); err != nil {
		fmt.Println("init:", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := d.Dial(ctx, *addr)
	if err != nil {
		fmt.Println("DIAL FAIL:", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Println("HANDSHAKE OK, remote:", conn.RemoteAddr())

	if _, err := conn.Write([]byte(*payload)); err != nil {
		fmt.Println("write:", err)
		os.Exit(1)
	}
	_ = conn.SetReadDeadline(time.Now().Add(25 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		fmt.Printf("read: %v (got %d bytes)\n", err, n)
	} else {
		fmt.Printf("READ %d bytes: %q\n", n, buf[:n])
	}
}
