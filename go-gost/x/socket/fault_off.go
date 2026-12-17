//go:build !faultinject

package socket

import "net"

// faultNetDial wraps outgoing TCP connections with the fault injector
// (CROSS-032 P1). 默认构建:恒等返回,零行为变更。
func faultNetDial(dialer net.Dialer) func(network, addr string) (net.Conn, error) {
	return func(network, addr string) (net.Conn, error) {
		return dialer.Dial(network, addr)
	}
}
