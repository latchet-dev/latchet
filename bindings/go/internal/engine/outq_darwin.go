package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// unacknowledged returns how many bytes written to a TCP socket its other end
// has not received, 0 once the connection is closed.
func unacknowledged(raw syscall.RawConn) (bytes int64) {
	_ = raw.Control(func(fd uintptr) {
		count, _ := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NWRITE)
		// Apple refuses the question about a connection that it has dropped.
		const closed = 0
		info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err != nil || info.State == closed {
			count = 0
		}
		bytes = int64(count)
	})
	return bytes
}
