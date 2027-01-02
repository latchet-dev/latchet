//go:build cgo && !latchet_purego && (linux || darwin) && (amd64 || arm64 || riscv64)

package latchet

/*
#cgo CFLAGS: -I${SRCDIR}/include
#include <stdlib.h>
#include "latchet.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"unsafe"
)

// Version returns the version of the C library, for diagnostics.
func Version() string {
	return C.GoString(C.latchet_version())
}

// Commit returns the short git commit identifier of the C library build.
func Commit() string {
	return C.GoString(C.latchet_commit())
}

// checkABI compares the ABI version of the linked library with the one the
// header this package was compiled against declares. They can only differ when
// the archive and the header come from different builds, and then no call is
// safe to make.
func checkABI() *Error {
	linked := uint32(C.latchet_abi_version())
	compiled := uint32(C.LATCHET_ABI_VERSION)
	if linked == compiled {
		return nil
	}
	return &Error{
		Status:  int(statusUnsupported),
		Code:    "unsupported",
		Message: fmt.Sprintf("The linked library has ABI version %d, but this package was built for version %d.", linked, compiled),
		Hint:    "Rebuild the library and the header together with bindings/go/build.sh.",
	}
}

// takeError copies the error object a call handed back into an *Error and
// frees the C string.
func takeError(status C.int32_t, object *C.char) *Error {
	failure := &Error{Status: int(status)}
	if object == nil {
		failure.Code = "unknown"
		failure.Message = "The library reported a failure without an error object."
		failure.Hint = "Retry the operation; if it keeps failing, report the version and the operation."
		return failure
	}
	defer C.latchet_string_free(object)
	var payload struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	}
	if err := json.Unmarshal([]byte(C.GoString(object)), &payload); err != nil {
		failure.Code = "unknown"
		failure.Message = "The library returned an error object this binding could not decode."
		failure.Hint = "Retry the operation; if it keeps failing, report the version and the operation."
		return failure
	}
	failure.Code = payload.Code
	failure.Message = payload.Message
	failure.Hint = payload.Hint
	return failure
}

// cText converts a Go string into a C string, returning the release function.
func cText(text string) (*C.char, func()) {
	pointer := C.CString(text)
	return pointer, func() { C.free(unsafe.Pointer(pointer)) }
}

// takeText copies a C string this library returned and releases it.
func takeText(pointer *C.char) string {
	if pointer == nil {
		return ""
	}
	text := C.GoString(pointer)
	C.latchet_string_free(pointer)
	return text
}

// releaseDescriptor closes a descriptor the caller does not use after all.
func releaseDescriptor(descriptor int) {
	if descriptor < 0 {
		return
	}
	if file := os.NewFile(uintptr(descriptor), "latchet-stream"); file != nil {
		_ = file.Close()
	}
}

// upOptions is what ffiUp passes to the library.
type upOptions struct {
	joinToken         string
	stateDir          string
	name              string
	flags             uint32
	timeoutMS         int32
	shutdownTimeoutMS int32
}

// ffiUp starts a node.
//
// The options structure and its strings are allocated in C memory: a C
// structure that the library reads must not hold pointers into the Go heap.
func ffiUp(options upOptions) (uint64, *Error) {
	if failure := checkABI(); failure != nil {
		return 0, failure
	}
	size := C.size_t(unsafe.Sizeof(C.latchet_options{}))
	native := (*C.latchet_options)(C.calloc(1, size))
	if native == nil {
		return 0, &Error{
			Status:  int(statusError),
			Code:    "internal",
			Message: "The options could not be allocated.",
			Hint:    "Retry; the process is out of memory.",
		}
	}
	defer C.free(unsafe.Pointer(native))
	native.size = C.uint32_t(size)
	native.flags = C.uint32_t(options.flags)
	native.timeout_ms = C.int32_t(options.timeoutMS)
	native.shutdown_timeout_ms = C.int32_t(options.shutdownTimeoutMS)
	// An empty string stays a null pointer, which the library reads as "not
	// given".
	if options.joinToken != "" {
		text, free := cText(options.joinToken)
		defer free()
		native.join_token = text
	}
	if options.stateDir != "" {
		text, free := cText(options.stateDir)
		defer free()
		native.state_dir = text
	}
	if options.name != "" {
		text, free := cText(options.name)
		defer free()
		native.name = text
	}
	var handle C.latchet_node
	var object *C.char
	status := C.latchet_up(native, &handle, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(handle), nil
}

// ffiStreamWaitClosed waits until the peer acknowledged the stream. A timeout
// of zero uses the library's default deadline.
func ffiStreamWaitClosed(stream uint64, timeoutMS int32) *Error {
	var object *C.char
	status := C.latchet_stream_wait_closed(C.latchet_stream(stream), C.int32_t(timeoutMS), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiStreamEnd says how a stream ended: the descriptor reads end of file also
// when the connection broke off.
func ffiStreamEnd(stream uint64) *Error {
	var object *C.char
	status := C.latchet_stream_end(C.latchet_stream(stream), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiStreamClose releases a stream handle and reports any internal failure.
func ffiStreamClose(stream uint64) *Error {
	var object *C.char
	status := C.latchet_stream_close(C.latchet_stream(stream), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiStreamFree releases a stream handle when the caller is already discarding it.
func ffiStreamFree(stream uint64) {
	C.latchet_stream_free(C.latchet_stream(stream))
}

// ffiShutdown starts the node's shutdown, or joins the one that is running,
// and waits for it up to the timeout.
func ffiShutdown(node uint64, timeoutMS int32) *Error {
	var object *C.char
	status := C.latchet_shutdown(C.latchet_node(node), C.int32_t(timeoutMS), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiNodeClose stops a node, releases its handle, and reports any internal failure.
func ffiNodeClose(node uint64) *Error {
	var object *C.char
	status := C.latchet_node_close(C.latchet_node(node), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiListen publishes a port.
func ffiListen(node uint64, port uint16, timeoutMS int32) (uint64, *Error) {
	var listener C.latchet_listener
	var object *C.char
	status := C.latchet_listen(C.latchet_node(node), C.uint16_t(port), C.int32_t(timeoutMS), &listener, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(listener), nil
}

// ffiListenerClose releases a listener handle and reports any internal failure.
func ffiListenerClose(listener uint64) *Error {
	var object *C.char
	status := C.latchet_listener_close(C.latchet_listener(listener), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// bridged is one stream as the library hands it over: the handle that names
// it and the descriptor that carries its bytes.
type bridged struct {
	stream     uint64
	descriptor int
}

// release gives back a stream the caller does not use after all.
func (b bridged) release() {
	releaseDescriptor(b.descriptor)
	ffiStreamFree(b.stream)
}

// open turns the descriptor into a connection. The stream is released when that
// fails.
//
// net.FileConn duplicates the descriptor into the Go runtime's poller, so the
// original is closed here and the returned connection owns the duplicate. A
// stream that cannot be wrapped is released, so nothing is left open.
func (b bridged) open() (net.Conn, error) {
	file := os.NewFile(uintptr(b.descriptor), "latchet-stream")
	if file == nil {
		ffiStreamFree(b.stream)
		return nil, &Error{
			Status:  int(statusError),
			Code:    "internal",
			Message: "The connection descriptor could not be wrapped.",
			Hint:    "Retry the connection; if it keeps failing, report the version.",
		}
	}
	underlying, err := net.FileConn(file)
	// The duplicate, when there is one, is all the connection needs.
	_ = file.Close()
	if err != nil {
		ffiStreamFree(b.stream)
		return nil, fmt.Errorf("latchet: wrapping the connection descriptor: %w", err)
	}
	return underlying, nil
}

// ffiAccept waits for one connection and returns it with the peer JSON.
func ffiAccept(listener uint64, timeoutMS int32) (bridged, string, *Error) {
	var stream C.latchet_stream
	var descriptor C.int32_t
	var peerJSON *C.char
	var object *C.char
	status := C.latchet_accept(C.latchet_listener(listener), C.int32_t(timeoutMS), &stream, &descriptor, &peerJSON, &object)
	if status != C.LATCHET_OK {
		return bridged{}, "", takeError(status, object)
	}
	return bridged{stream: uint64(stream), descriptor: int(descriptor)}, takeText(peerJSON), nil
}

// ffiDial opens one connection.
func ffiDial(node uint64, target string, port uint16, timeoutMS int32) (bridged, *Error) {
	text, free := cText(target)
	defer free()
	var stream C.latchet_stream
	var descriptor C.int32_t
	var object *C.char
	status := C.latchet_dial(C.latchet_node(node), text, C.uint16_t(port), C.int32_t(timeoutMS), &stream, &descriptor, &object)
	if status != C.LATCHET_OK {
		return bridged{}, takeError(status, object)
	}
	return bridged{stream: uint64(stream), descriptor: int(descriptor)}, nil
}

// ffiDialVia opens one connection through a router member.
func ffiDialVia(node uint64, router, target string, port uint16, timeoutMS int32) (bridged, *Error) {
	routerText, freeRouter := cText(router)
	defer freeRouter()
	targetText, freeTarget := cText(target)
	defer freeTarget()
	var stream C.latchet_stream
	var descriptor C.int32_t
	var object *C.char
	status := C.latchet_dial_via(C.latchet_node(node), routerText, targetText, C.uint16_t(port), C.int32_t(timeoutMS), &stream, &descriptor, &object)
	if status != C.LATCHET_OK {
		return bridged{}, takeError(status, object)
	}
	return bridged{stream: uint64(stream), descriptor: int(descriptor)}, nil
}

// ffiUDPPayloadLimit is the datagram limit the C header declares, so a drift
// between the two languages fails a unit test instead of a lab run.
func ffiUDPPayloadLimit() int {
	return int(C.LATCHET_UDP_MAX_PAYLOAD)
}

// ffiBindUDP publishes a UDP port.
func ffiBindUDP(node uint64, port uint16, timeoutMS int32) (uint64, *Error) {
	var listener C.latchet_udp_listener
	var object *C.char
	status := C.latchet_bind_udp(C.latchet_node(node), C.uint16_t(port), C.int32_t(timeoutMS), &listener, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(listener), nil
}

// ffiUDPListenerClose releases a published UDP port and reports any internal
// failure.
func ffiUDPListenerClose(listener uint64) *Error {
	var object *C.char
	status := C.latchet_udp_listener_close(C.latchet_udp_listener(listener), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiUDPRecvFrom waits for one datagram and returns its bytes and the peer JSON.
//
// The buffer is allocated for the protocol limit, so every datagram fits and the
// caller never sees a truncated payload.
func ffiUDPRecvFrom(listener uint64, timeoutMS int32) ([]byte, string, *Error) {
	buffer := make([]byte, MaxUDPPayload)
	var length C.size_t
	var peerJSON *C.char
	var object *C.char
	status := C.latchet_udp_recv_from(
		C.latchet_udp_listener(listener),
		(*C.uint8_t)(unsafe.Pointer(&buffer[0])),
		C.size_t(len(buffer)),
		C.int32_t(timeoutMS),
		&length,
		&peerJSON,
		&object,
	)
	if status != C.LATCHET_OK {
		return nil, "", takeError(status, object)
	}
	return buffer[:int(length)], takeText(peerJSON), nil
}

// ffiUDPSendTo sends one datagram back to a peer of a published port.
func ffiUDPSendTo(listener uint64, peer string, data []byte) *Error {
	text, free := cText(peer)
	defer free()
	var object *C.char
	status := C.latchet_udp_send_to(
		C.latchet_udp_listener(listener),
		text,
		bytesPointer(data),
		C.size_t(len(data)),
		&object,
	)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiDialUDP opens one UDP association.
func ffiDialUDP(node uint64, target string, port uint16, timeoutMS int32) (uint64, *Error) {
	text, free := cText(target)
	defer free()
	var socket C.latchet_udp_socket
	var object *C.char
	status := C.latchet_dial_udp(C.latchet_node(node), text, C.uint16_t(port), C.int32_t(timeoutMS), &socket, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(socket), nil
}

// ffiDialUDPVia opens one routed UDP association through a router member.
func ffiDialUDPVia(node uint64, router, target string, port uint16, timeoutMS int32) (uint64, *Error) {
	routerText, freeRouter := cText(router)
	defer freeRouter()
	targetText, freeTarget := cText(target)
	defer freeTarget()
	var socket C.latchet_udp_socket
	var object *C.char
	status := C.latchet_dial_udp_via(C.latchet_node(node), routerText, targetText, C.uint16_t(port), C.int32_t(timeoutMS), &socket, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(socket), nil
}

// ffiUDPSocketClose releases a UDP association and reports any internal failure.
func ffiUDPSocketClose(socket uint64) *Error {
	var object *C.char
	status := C.latchet_udp_socket_close(C.latchet_udp_socket(socket), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiUDPSocketFree releases a UDP association when no error can be returned.
func ffiUDPSocketFree(socket uint64) {
	C.latchet_udp_socket_free(C.latchet_udp_socket(socket))
}

// ffiUDPSend sends one datagram on an association.
func ffiUDPSend(socket uint64, data []byte) *Error {
	var object *C.char
	status := C.latchet_udp_send(C.latchet_udp_socket(socket), bytesPointer(data), C.size_t(len(data)), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiUDPRecv waits for one datagram on an association.
//
// The second result is true when the association ended, which is how the caller
// tells the end apart from an empty datagram.
func ffiUDPRecv(socket uint64, timeoutMS int32) ([]byte, bool, *Error) {
	buffer := make([]byte, MaxUDPPayload)
	var length C.size_t
	var ended C.int32_t
	var object *C.char
	status := C.latchet_udp_recv(
		C.latchet_udp_socket(socket),
		(*C.uint8_t)(unsafe.Pointer(&buffer[0])),
		C.size_t(len(buffer)),
		C.int32_t(timeoutMS),
		&length,
		&ended,
		&object,
	)
	if status != C.LATCHET_OK {
		return nil, false, takeError(status, object)
	}
	if ended != 0 {
		return nil, true, nil
	}
	return buffer[:int(length)], false, nil
}

// bytesPointer turns a byte slice into the pointer the C ABI takes; an empty
// slice has no bytes to point at.
func bytesPointer(data []byte) *C.uint8_t {
	if len(data) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&data[0]))
}

// ffiExpose publishes a port and forwards it to a local service.
func ffiExpose(node uint64, port uint16, local string, timeoutMS int32) (uint64, *Error) {
	text, free := cText(local)
	defer free()
	var service C.latchet_service
	var object *C.char
	status := C.latchet_expose(C.latchet_node(node), C.uint16_t(port), text, C.int32_t(timeoutMS), &service, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(service), nil
}

// ffiForward listens locally and forwards connections into the network.
func ffiForward(node uint64, localPort uint16, target string, targetPort uint16, timeoutMS int32) (uint64, uint16, *Error) {
	text, free := cText(target)
	defer free()
	var service C.latchet_service
	var bound C.uint16_t
	var object *C.char
	status := C.latchet_forward(C.latchet_node(node), C.uint16_t(localPort), text, C.uint16_t(targetPort), C.int32_t(timeoutMS), &service, &bound, &object)
	if status != C.LATCHET_OK {
		return 0, 0, takeError(status, object)
	}
	return uint64(service), uint16(bound), nil
}

// ffiProxy starts the loopback proxy.
func ffiProxy(node uint64, timeoutMS int32) (uint64, string, string, *Error) {
	var service C.latchet_service
	var url *C.char
	var socks *C.char
	var object *C.char
	status := C.latchet_proxy(C.latchet_node(node), C.int32_t(timeoutMS), &service, &url, &socks, &object)
	if status != C.LATCHET_OK {
		return 0, "", "", takeError(status, object)
	}
	return uint64(service), takeText(url), takeText(socks), nil
}

// ffiServiceClose releases a service handle and reports any internal failure.
func ffiServiceClose(service uint64) *Error {
	var object *C.char
	status := C.latchet_service_close(C.latchet_service(service), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiServiceFree releases a service handle when no error can be returned.
func ffiServiceFree(service uint64) {
	C.latchet_service_free(C.latchet_service(service))
}

// ffiWhois maps a local address of an exposed connection to its peer. The
// address may be followed by a space and the address it was accepted on.
func ffiWhois(node uint64, address string) (string, *Error) {
	text, free := cText(address)
	defer free()
	var peerJSON *C.char
	var object *C.char
	status := C.latchet_whois(C.latchet_node(node), text, &peerJSON, &object)
	if status != C.LATCHET_OK {
		return "", takeError(status, object)
	}
	return takeText(peerJSON), nil
}

// ffiStatus returns the node snapshot as JSON.
func ffiStatus(node uint64) (string, *Error) {
	var object *C.char
	var json *C.char
	status := C.latchet_status_json(C.latchet_node(node), &json, &object)
	if status != C.LATCHET_OK {
		return "", takeError(status, object)
	}
	return takeText(json), nil
}

// ffiRoutes returns the node's available routes as a JSON array.
func ffiRoutes(node uint64) (string, *Error) {
	var object *C.char
	var json *C.char
	status := C.latchet_routes_json(C.latchet_node(node), &json, &object)
	if status != C.LATCHET_OK {
		return "", takeError(status, object)
	}
	return takeText(json), nil
}

// ffiEventsSubscribe opens a pull-handle event stream on the node.
func ffiEventsSubscribe(node uint64) (uint64, *Error) {
	var stream C.latchet_event_stream
	var object *C.char
	status := C.latchet_events_subscribe(C.latchet_node(node), &stream, &object)
	if status != C.LATCHET_OK {
		return 0, takeError(status, object)
	}
	return uint64(stream), nil
}

// ffiEventsNext waits for the next event JSON payload on an event stream.
func ffiEventsNext(stream uint64, timeoutMS int32) (string, bool, *Error) {
	var eventJSON *C.char
	var ended C.int32_t
	var object *C.char
	status := C.latchet_events_next(C.latchet_event_stream(stream), C.int32_t(timeoutMS), &eventJSON, &ended, &object)
	if status != C.LATCHET_OK {
		return "", false, takeError(status, object)
	}
	if ended != 0 {
		return "", true, nil
	}
	return takeText(eventJSON), false, nil
}

// ffiEventsClose closes an event stream handle and wakes any waiting reader.
func ffiEventsClose(stream uint64) *Error {
	var object *C.char
	status := C.latchet_events_close(C.latchet_event_stream(stream), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiEventsFree releases an event stream handle when no error can be returned.
func ffiEventsFree(stream uint64) {
	C.latchet_events_free(C.latchet_event_stream(stream))
}

// The power modes of latchet_set_power_mode.
const (
	powerForeground = C.LATCHET_POWER_FOREGROUND
	powerBackground = C.LATCHET_POWER_BACKGROUND
	powerSilent     = C.LATCHET_POWER_SILENT
)

// ffiSetPowerMode tells the node whether the application is in the foreground,
// background, or silent mode.
func ffiSetPowerMode(node uint64, mode int32) *Error {
	var object *C.char
	status := C.latchet_set_power_mode(C.latchet_node(node), C.int32_t(mode), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiMintChildKey asks the node for a narrower join key and returns its JSON object.
func ffiMintChildKey(node uint64, tags string, ttlSeconds, maxUses uint32, timeoutMS int32) (string, *Error) {
	text, free := cText(tags)
	defer free()
	var payload *C.char
	var object *C.char
	status := C.latchet_mint_child_key(C.latchet_node(node), text, C.uint32_t(ttlSeconds), C.uint32_t(maxUses), C.int32_t(timeoutMS), &payload, &object)
	if status != C.LATCHET_OK {
		return "", takeError(status, object)
	}
	return takeText(payload), nil
}

// ffiRevokeChildKey revokes an unused child join key minted by this node.
func ffiRevokeChildKey(node uint64, keyID string, timeoutMS int32) *Error {
	text, free := cText(keyID)
	defer free()
	var object *C.char
	status := C.latchet_revoke_child_key(C.latchet_node(node), text, C.int32_t(timeoutMS), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}

// ffiPing round trips a small encrypted message to another member.
func ffiPing(node uint64, target string, timeoutMS int32) *Error {
	text, free := cText(target)
	defer free()
	var object *C.char
	status := C.latchet_ping(C.latchet_node(node), text, C.int32_t(timeoutMS), &object)
	if status != C.LATCHET_OK {
		return takeError(status, object)
	}
	return nil
}
