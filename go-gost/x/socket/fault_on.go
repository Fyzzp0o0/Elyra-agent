//go:build faultinject

package socket

import (
	"errors"
	"math/rand"
	"net"
	"os"
	"strconv"
	"time"
)

// faultNetDial injects latency/断链 per ELYRA_FAULT_DELAY_MS and
// ELYRA_FAULT_DROP_PCT (only the faultinject build, CROSS-032 P1).
func faultNetDial(dialer net.Dialer) func(network, addr string) (net.Conn, error) {
	delayMs, _ := strconv.Atoi(os.Getenv("ELYRA_FAULT_DELAY_MS"))
	dropPct, _ := strconv.Atoi(os.Getenv("ELYRA_FAULT_DROP_PCT"))
	if delayMs <= 0 && dropPct <= 0 {
		return func(network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	}
	return func(network, addr string) (net.Conn, error) {
		c, err := dialer.Dial(network, addr)
		if err != nil {
			return c, err
		}
		return &faultConn{
			Conn:    c,
			delay:   time.Duration(delayMs) * time.Millisecond,
			dropPct: dropPct,
		}, nil
	}
}

// faultConn adds fixed latency to every read/write and, with probability
// dropPct, breaks the connection on write (断链注入,驱动重连/重放路径)。
type faultConn struct {
	net.Conn
	delay   time.Duration
	dropPct int
}

func (c *faultConn) Read(b []byte) (int, error) {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	return c.Conn.Read(b)
}

func (c *faultConn) Write(b []byte) (int, error) {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	if c.dropPct > 0 && rand.Intn(100) < c.dropPct {
		return 0, errors.New("injected disconnect")
	}
	return c.Conn.Write(b)
}
