package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// unacknowledged returns how many bytes written to a TCP socket its other end
// has not received, 0 once the connection is closed: Linux goes on counting
// what a reset connection never delivered.
func unacknowledged(raw syscall.RawConn) (bytes int64) {
	_ = raw.Control(func(fd uintptr) {
		count, _ := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		// Asked by the state: reading the socket error would take it from
		// whoever reads or writes next.
		const closed = 7
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil && info.State == closed {
			count = 0
		}
		bytes = int64(count)
	})
	return bytes
}
