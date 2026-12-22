//go:build !latchet_packet && cgo && !latchet_purego && (linux || darwin) && (amd64 || arm64 || riscv64)

package latchet

// The default build links the base library: streams and datagrams, no IP stack.
// Build with -tags latchet_packet to link the packet variant instead.

/*
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/lib/linux_amd64/liblatchet_ffi.a -ldl -lm -lpthread -lrt
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/lib/linux_arm64/liblatchet_ffi.a -ldl -lm -lpthread -lrt
#cgo linux,riscv64 LDFLAGS: ${SRCDIR}/lib/linux_riscv64/liblatchet_ffi.a -ldl -lm -lpthread -lrt
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/lib/darwin_amd64/liblatchet_ffi.a -framework Security -framework CoreFoundation -lpthread -lm
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/lib/darwin_arm64/liblatchet_ffi.a -framework Security -framework CoreFoundation -lpthread -lm
*/
import "C"
