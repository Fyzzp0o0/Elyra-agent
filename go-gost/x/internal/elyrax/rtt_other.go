//go:build !linux

package elyrax

import (
	"net"
	"time"
)

func tcpInfoRTT(conn net.Conn) (time.Duration, bool) {
	return 0, false
}
