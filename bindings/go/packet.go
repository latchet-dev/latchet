//go:build latchet_packet && cgo && !latchet_purego && (linux || darwin) && (amd64 || arm64 || riscv64)

package latchet

/*
#include <stdlib.h>
#include "latchet_packet.h"

// The C ABI calls this trampoline for every outbound packet; it hands the
// packet to the Go function registered under the handle in context.
extern int32_t latchetPacketWrite(void *context, uint8_t *packet, size_t len);

static int32_t latchet_go_packet_write(void *context, const uint8_t *packet, size_t len) {
	return latchetPacketWrite(context, (uint8_t *)packet, len);
}

static int32_t latchet_go_packet_attach(latchet_node node, uintptr_t context,
                                        latchet_packet *out_handle, char **out_error) {
	return latchet_packet_attach(node, latchet_go_packet_write, (void *)context, out_handle, out_error);
}
*/
import "C"

import (
	"runtime/cgo"
	"sync"
	"unsafe"
)

// PacketWriter receives one outbound IP packet. The slice is only valid during
// the call. Return false when the packet could not be taken; the node treats
// it as lost. The function runs on a library thread: it must not block and
// must not call Detach.
type PacketWriter func(packet []byte) bool

// PacketInterface is the packet stack attached to a node, for a program that
// owns the virtual network interface itself.
type PacketInterface struct {
	handle uint64
	writer cgo.Handle

	detachOnce sync.Once
	detachErr  error
}

//export latchetPacketWrite
func latchetPacketWrite(context unsafe.Pointer, packet *C.uint8_t, length C.size_t) C.int32_t {
	writer, ok := cgo.Handle(uintptr(context)).Value().(PacketWriter)
	if !ok {
		return 1
	}
	if writer(unsafe.Slice((*byte)(unsafe.Pointer(packet)), int(length))) {
		return 0
	}
	return 1
}

// AttachPacket attaches the packet stack to the node. write receives every IP
// packet the node wants to hand to the local interface. A node has at most one
// packet interface.
func (n *Node) AttachPacket(write PacketWriter) (*PacketInterface, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if write == nil {
		return nil, invalidArgument("The packet writer must not be nil.", "Pass the function that writes a packet to the interface.")
	}
	writer := cgo.NewHandle(write)
	var handle C.latchet_packet
	var object *C.char
	status := C.latchet_go_packet_attach(C.latchet_node(n.handle), C.uintptr_t(writer), &handle, &object)
	if status != C.LATCHET_OK {
		writer.Delete()
		return nil, takeError(status, object)
	}
	return &PacketInterface{handle: uint64(handle), writer: writer}, nil
}

// Input feeds one IP packet that the local interface read into the node. The
// bytes are copied before the call returns. A full queue is reported as an
// error; the packet is then dropped.
func (p *PacketInterface) Input(packet []byte) error {
	var object *C.char
	status := C.latchet_packet_input(C.latchet_packet(p.handle), bytesPointer(packet), C.size_t(len(packet)), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// Detach stops the packet stack. When it returns without an error the writer
// is not running and will not be called again. It is safe to call more than
// once.
func (p *PacketInterface) Detach() error {
	p.detachOnce.Do(func() {
		var object *C.char
		status := C.latchet_packet_detach(C.latchet_packet(p.handle), &object)
		if status != C.LATCHET_OK {
			p.detachErr = takeError(status, object)
			return
		}
		// The library no longer calls the trampoline, so the handle behind
		// its context can go.
		p.writer.Delete()
	})
	return p.detachErr
}

// PacketConfig returns what the host has to configure on its interface, as the
// JSON object the C ABI documents: the interface address, one route for the
// local address block plus the routed targets, the resolver, the suffix and
// whether an approved exit route is available. Call it again after the network
// map changes.
func (n *Node) PacketConfig() (string, error) {
	if err := n.checkOpen(); err != nil {
		return "", err
	}
	var text *C.char
	var object *C.char
	status := C.latchet_packet_config_json(C.latchet_node(n.handle), &text, &object)
	if status != C.LATCHET_OK {
		return "", takeError(status, object)
	}
	return takeText(text), nil
}
