//go:build linux

package elyrax

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// tcpInfoRTT 从底层 TCP 连接读取内核平滑 RTT(实时,无需探测)。
func tcpInfoRTT(conn net.Conn) (time.Duration, bool) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info unix.TCPInfo
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO, &info)
	}); err != nil {
		return 0, false
	}
	if serr != nil {
		return 0, false
	}
	// tcpi_rtt:已平滑的往返时间,单位微秒。
	return time.Duration(info.Rtt) * time.Microsecond, true
}
