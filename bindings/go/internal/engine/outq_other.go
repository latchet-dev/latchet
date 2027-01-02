//go:build !linux && !darwin

package engine

import "syscall"

// unacknowledged is not known here.
func unacknowledged(syscall.RawConn) int64 { return 0 }
