//go:build linux

package elyrax

import (
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// tcpInfoRTT 从底层 TCP 连接读取内核平滑 RTT(实时,无需探测)。
// 用原始 getsockopt 而非版本敏感的高层封装,兼容各 x/sys 版本。
func tcpInfoRTT(conn net.Conn) (time.Duration, bool) {
	// 监听侧连接可能被限速包装(serverConn 透传 SyscallConn),
	// 用 syscall.Conn 断言兼容原始 TCP 连接与包装层。
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info unix.TCPInfo
	var serr error
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd,
			unix.IPPROTO_TCP, unix.TCP_INFO,
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)), 0)
		if errno != 0 {
			serr = errno
		}
	}); err != nil {
		return 0, false
	}
	if serr != nil {
		return 0, false
	}
	// tcpi_rtt:已平滑的往返时间,单位微秒。
	return time.Duration(info.Rtt) * time.Microsecond, true
}
