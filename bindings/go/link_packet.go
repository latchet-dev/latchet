//go:build latchet_packet && cgo && !latchet_purego && (linux || darwin) && (amd64 || arm64 || riscv64)

package latchet

// With the latchet_packet tag the package links the packet variant of the
// library, which bindings/go/build.sh --packet produces. It carries the IP
// stack that packet mode needs, so it is larger than the base library.

/*
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/lib/linux_amd64/liblatchet_ffi_packet.a -ldl -lm -lpthread -lrt
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/lib/linux_arm64/liblatchet_ffi_packet.a -ldl -lm -lpthread -lrt
#cgo linux,riscv64 LDFLAGS: ${SRCDIR}/lib/linux_riscv64/liblatchet_ffi_packet.a -ldl -lm -lpthread -lrt
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/lib/darwin_amd64/liblatchet_ffi_packet.a -framework Security -framework CoreFoundation -lpthread -lm
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/lib/darwin_arm64/liblatchet_ffi_packet.a -framework Security -framework CoreFoundation -lpthread -lm
*/
import "C"
