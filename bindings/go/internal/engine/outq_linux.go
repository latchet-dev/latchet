package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// unacknowledged returns how many bytes written to a TCP socket its other end
// has not received.
func unacknowledged(raw syscall.RawConn) (bytes int64) {
	_ = raw.Control(func(fd uintptr) {
		count, _ := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		bytes = int64(count)
	})
	return bytes
}
