//go:build !cgo || latchet_purego || !(linux || darwin) || !(amd64 || arm64 || riscv64)

package latchet

// This file runs the node in Go. It has the same functions as ffi.go, which
// calls the native library, so everything above it is shared. A build without
// cgo, or for a platform without a prebuilt library, uses it on its own; the
// tag latchet_purego selects it in a build that has cgo.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"latchet.dev/latchet/internal/engine"
	"latchet.dev/latchet/internal/path"
	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	closeTimeout      = 10 * time.Second
	waitClosedTimeout = time.Minute

	joinVariable = "LATCHET_JOIN"
	modulePath   = "latchet.dev/latchet"
)

// Version returns the version of the node, for diagnostics.
func Version() string { return "latchet-ffi " + nodeVersion + " (go)" }

// Commit returns the short git commit identifier of the build, or "unknown"
// when the module was built without one.
func Commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Path != modulePath {
		return "unknown"
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && len(setting.Value) >= 7 {
			return setting.Value[:7]
		}
	}
	return "unknown"
}

// checkABI has nothing to compare in a build without a library.
func checkABI() *Error { return nil }

// handles maps the numbers the shared code keeps to what they stand for.
var handles = struct {
	sync.Mutex
	next  uint64
	items map[uint64]any
}{items: map[uint64]any{}}

func addHandle(item any) uint64 {
	handles.Lock()
	defer handles.Unlock()
	handles.next++
	handles.items[handles.next] = item
	return handles.next
}

func handle[T any](id uint64, name string) (T, *Error) {
	handles.Lock()
	defer handles.Unlock()
	if item, ok := handles.items[id].(T); ok {
		return item, nil
	}
	var none T
	return none, invalidArgument("The "+name+" is not valid.", "Use one that is still open.")
}

// takeHandle removes a handle; ok is false when it was removed before.
func takeHandle[T any](id uint64) (item T, ok bool) {
	handles.Lock()
	defer handles.Unlock()
	if item, ok = handles.items[id].(T); ok {
		delete(handles.items, id)
	}
	return item, ok
}

func nodeOf(id uint64) (*engine.Node, *Error) { return handle[*engine.Node](id, "node") }

// libraryHints replace the default hints that name the command line tool, which
// can sign in and request access. A program using the library cannot.
var libraryHints = map[string]string{
	wire.CodeJoinSecretRequired:  "Pass a join key (or set LATCHET_JOIN), or use the state directory this node joined with before.",
	wire.CodeJoinSecretExhausted: "If this node joined before, use the state directory it joined with; otherwise ask an administrator for a new join key.",
	wire.CodePolicyDenied:        "Ask an administrator to allow this access in the network policy.",
}

func fromWire(failure *wire.Error) *Error {
	if failure == nil {
		return nil
	}
	status := statusError
	switch failure.Code {
	case wire.CodeInvalidArgument:
		status = statusInvalidArgument
	case wire.CodeTimeout:
		status = statusTimeout
	case wire.CodeUnsupported:
		status = statusUnsupported
	}
	hint := failure.Hint
	if own, ok := libraryHints[failure.Code]; ok && hint == wire.NewError(failure.Code).Hint {
		hint = own
	}
	return &Error{Status: int(status), Code: failure.Code, Message: failure.Message, Hint: hint}
}

func timedOut(what string, limit time.Duration) *Error {
	return &Error{
		Status:  int(statusTimeout),
		Code:    wire.CodeTimeout,
		Message: fmt.Sprintf("%s did not finish within %d milliseconds.", what, limit.Milliseconds()),
		Hint:    "Check connectivity to the network, or pass a longer timeout if the network is slow.",
	}
}

func limitOf(timeoutMS int32, fallback time.Duration) time.Duration {
	if timeoutMS <= 0 {
		return fallback
	}
	return min(time.Duration(timeoutMS)*time.Millisecond, maxTimeout)
}

// within runs one call with a deadline and names it when the deadline passes.
func within[T any](timeoutMS int32, fallback time.Duration, what string, call func(context.Context) (T, *wire.Error)) (T, *Error) {
	limit := limitOf(timeoutMS, fallback)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	value, failure := call(ctx)
	if failure != nil && ctx.Err() != nil {
		return value, timedOut(what, limit)
	}
	return value, fromWire(failure)
}

type upOptions struct {
	joinToken         string
	stateDir          string
	name              string
	flags             uint32
	timeoutMS         int32
	shutdownTimeoutMS int32
}

func ffiUp(options upOptions) (uint64, *Error) {
	if options.flags&flagRouter != 0 {
		return 0, &Error{
			Status:  int(statusUnsupported),
			Code:    wire.CodeUnsupported,
			Message: "The router role is not supported in the pure-Go build.",
			Hint:    "Build with cgo enabled (without -tags latchet_purego) to serve subnet routes.",
		}
	}
	ephemeral := options.flags&flagEphemeral != 0
	switch {
	case ephemeral && options.stateDir != "":
		return 0, invalidArgument("A node is either ephemeral or keeps a state directory, not both.",
			"Pass a state directory, or set the ephemeral flag, but not both.")
	case !ephemeral && options.stateDir == "":
		return 0, invalidArgument("The node has no state directory and was not made ephemeral.",
			"Pass a state directory, or choose ephemeral explicitly.")
	}
	joinKey := strings.TrimSpace(options.joinToken)
	if joinKey == "" {
		joinKey = os.Getenv(joinVariable)
	}
	node, failure := within(options.timeoutMS, upTimeout, "Joining the network", func(ctx context.Context) (*engine.Node, *wire.Error) {
		return engine.Start(ctx, engine.Config{
			JoinKey:         joinKey,
			StateDir:        options.stateDir,
			Name:            options.name,
			Gateway:         options.flags&flagGateway != 0,
			ShutdownTimeout: time.Duration(options.shutdownTimeoutMS) * time.Millisecond,
			Version:         nodeVersion,
		})
	})
	if failure != nil {
		return 0, failure
	}
	return addHandle(node), nil
}

// stopNode waits for a shutdown, which goes on by itself when the wait is over.
func stopNode(node *engine.Node, limit time.Duration) *Error {
	go node.Shutdown()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-node.Done():
		return nil
	case <-timer.C:
		return timedOut("Shutting the node down", limit)
	}
}

func ffiShutdown(id uint64, timeoutMS int32) *Error {
	node, failure := nodeOf(id)
	if failure != nil {
		return failure
	}
	return stopNode(node, limitOf(timeoutMS, defaultTimeout))
}

func ffiNodeClose(id uint64) *Error {
	if node, ok := takeHandle[*engine.Node](id); ok {
		return stopNode(node, closeTimeout)
	}
	return nil
}

// bridged is one stream as the node hands it over.
type bridged struct {
	stream uint64
	conn   *session.Stream
}

func (b bridged) open() (net.Conn, error) { return streamConn{b.conn}, nil }

func (b bridged) release() {
	if b.conn != nil {
		_ = b.conn.Close()
	}
	ffiStreamFree(b.stream)
}

func bridge(stream *session.Stream) bridged { return bridged{addHandle(stream), stream} }

// streamConn gives the errors of a stream the form of the net package.
type streamConn struct{ *session.Stream }

func netError(op string, err error) error {
	var failure *wire.Error
	if errors.As(err, &failure) {
		return &net.OpError{Op: op, Net: "latchet", Err: fromWire(failure)}
	}
	return err
}

func (c streamConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	return n, netError("read", err)
}

func (c streamConn) Write(p []byte) (int, error) {
	n, err := c.Stream.Write(p)
	return n, netError("write", err)
}

func (c streamConn) CloseWrite() error { return netError("close", c.Stream.CloseWrite()) }

func (streamConn) LocalAddr() net.Addr  { return latchetAddr{network: "latchet"} }
func (streamConn) RemoteAddr() net.Addr { return latchetAddr{network: "latchet"} }

func ffiStreamWaitClosed(id uint64, timeoutMS int32) *Error {
	stream, failure := handle[*session.Stream](id, "connection")
	if failure != nil {
		return failure
	}
	limit := limitOf(timeoutMS, waitClosedTimeout)
	if err := stream.WaitClosed(limit); err != nil {
		if err.Code == wire.CodeTimeout {
			return timedOut("Waiting for the peer to acknowledge the stream", limit)
		}
		return fromWire(err)
	}
	return nil
}

func ffiStreamClose(id uint64) *Error {
	takeHandle[*session.Stream](id)
	return nil
}

func ffiStreamFree(id uint64) { ffiStreamClose(id) }

func ffiListen(id uint64, port uint16, timeoutMS int32) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	listener, failure := within(timeoutMS, defaultTimeout, "Publishing the port", func(ctx context.Context) (*engine.Listener, *wire.Error) {
		return node.Listen(ctx, port)
	})
	if failure != nil {
		return 0, failure
	}
	return addHandle(listener), nil
}

func ffiListenerClose(id uint64) *Error {
	if listener, ok := takeHandle[*engine.Listener](id); ok {
		listener.Close()
	}
	return nil
}

func ffiAccept(id uint64, timeoutMS int32) (bridged, string, *Error) {
	listener, failure := handle[*engine.Listener](id, "listener")
	if failure != nil {
		return bridged{}, "", failure
	}
	limit := limitOf(timeoutMS, defaultTimeout)
	timer := time.NewTimer(limit)
	defer timer.Stop()
	in, err := listener.Accept(timer.C)
	switch {
	case err == nil:
		return bridge(in.Stream), peerText(in.Peer), nil
	case err.Code == wire.CodeTimeout:
		return bridged{}, "", timedOut("Waiting for a connection", limit)
	}
	return bridged{}, "", &Error{
		Status:  int(statusError),
		Code:    wire.CodeNotRunning,
		Message: "The listener is no longer accepting connections.",
		Hint:    "Create a new listener on a running node.",
	}
}

func jsonText(value any) string {
	// The values are plain structs, which always encode.
	text, _ := json.Marshal(value)
	return string(text)
}

func peerText(peer *wire.Peer) string { return jsonText(engine.Describe(peer)) }

func ffiDial(id uint64, target string, port uint16, timeoutMS int32) (bridged, *Error) {
	return dialStream(id, timeoutMS, "Dialling the member", func(ctx context.Context, node *engine.Node) (*session.Stream, *wire.Error) {
		return node.Dial(ctx, target, port)
	})
}

func ffiDialVia(id uint64, router, target string, port uint16, timeoutMS int32) (bridged, *Error) {
	return dialStream(id, timeoutMS, "Dialling through the router", func(ctx context.Context, node *engine.Node) (*session.Stream, *wire.Error) {
		return node.DialVia(ctx, router, target, port)
	})
}

func dialStream(id uint64, timeoutMS int32, what string, dial func(context.Context, *engine.Node) (*session.Stream, *wire.Error)) (bridged, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return bridged{}, failure
	}
	stream, failure := within(timeoutMS, defaultTimeout, what, func(ctx context.Context) (*session.Stream, *wire.Error) {
		return dial(ctx, node)
	})
	if failure != nil {
		return bridged{}, failure
	}
	return bridge(stream), nil
}

func ffiUDPPayloadLimit() int { return wire.MaxUDPPayload }

func ffiBindUDP(id uint64, port uint16, timeoutMS int32) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	listener, failure := within(timeoutMS, defaultTimeout, "Publishing the UDP port", func(ctx context.Context) (*engine.UDPListener, *wire.Error) {
		return node.ListenUDP(ctx, port)
	})
	if failure != nil {
		return 0, failure
	}
	return addHandle(listener), nil
}

func ffiUDPListenerClose(id uint64) *Error {
	if listener, ok := takeHandle[*engine.UDPListener](id); ok {
		listener.Close()
	}
	return nil
}

func ffiUDPRecvFrom(id uint64, timeoutMS int32) ([]byte, string, *Error) {
	listener, failure := handle[*engine.UDPListener](id, "UDP listener")
	if failure != nil {
		return nil, "", failure
	}
	datagram, failure := within(timeoutMS, defaultTimeout, "Waiting for a datagram", listener.Receive)
	if failure != nil {
		return nil, "", failure
	}
	return datagram.Data, peerText(datagram.Peer), nil
}

func ffiUDPSendTo(id uint64, peer string, data []byte) *Error {
	key, err := wire.ParseNodeID(strings.TrimSpace(peer))
	if err != nil {
		return invalidArgument("The peer key is not a node id.",
			"Pass the 64 character hexadecimal key of the peer, as a receive reported it.")
	}
	listener, failure := handle[*engine.UDPListener](id, "UDP listener")
	if failure != nil {
		return failure
	}
	return fromWire(listener.Send(key, data))
}

func ffiDialUDP(id uint64, target string, port uint16, timeoutMS int32) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	socket, failure := within(timeoutMS, defaultTimeout, "Opening the UDP association", func(ctx context.Context) (*engine.UDPSocket, *wire.Error) {
		return node.DialUDP(ctx, target, port)
	})
	if failure != nil {
		return 0, failure
	}
	return addHandle(socket), nil
}

func ffiDialUDPVia(id uint64, router, target string, port uint16, timeoutMS int32) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	socket, failure := within(timeoutMS, defaultTimeout, "Opening the routed UDP association", func(ctx context.Context) (*engine.UDPSocket, *wire.Error) {
		return node.DialUDPVia(ctx, router, target, port)
	})
	if failure != nil {
		return 0, failure
	}
	return addHandle(socket), nil
}

func ffiUDPSocketClose(id uint64) *Error {
	if socket, ok := takeHandle[*engine.UDPSocket](id); ok {
		socket.Close()
	}
	return nil
}

func ffiUDPSocketFree(id uint64) { ffiUDPSocketClose(id) }

func ffiUDPSend(id uint64, data []byte) *Error {
	socket, failure := handle[*engine.UDPSocket](id, "UDP association")
	if failure != nil {
		return failure
	}
	return fromWire(socket.Send(data))
}

func ffiUDPRecv(id uint64, timeoutMS int32) ([]byte, bool, *Error) {
	socket, failure := handle[*engine.UDPSocket](id, "UDP association")
	if failure != nil {
		return nil, false, failure
	}
	ended := false
	data, failure := within(timeoutMS, defaultTimeout, "Waiting for a datagram", func(ctx context.Context) (data []byte, failure *wire.Error) {
		data, ended, failure = socket.Receive(ctx)
		return data, failure
	})
	return data, ended, failure
}

func addService(service io.Closer, failure *Error) (uint64, *Error) {
	if failure != nil {
		return 0, failure
	}
	return addHandle(service), nil
}

func ffiExpose(id uint64, port uint16, local string, timeoutMS int32) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	return addService(within(timeoutMS, defaultTimeout, "Exposing the local service", func(ctx context.Context) (io.Closer, *wire.Error) {
		return node.Expose(ctx, port, local)
	}))
}

func ffiForward(id uint64, localPort uint16, target string, targetPort uint16, _ int32) (uint64, uint16, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, 0, failure
	}
	if strings.TrimSpace(target) == "" {
		return 0, 0, invalidArgument("The target must not be empty.", "Pass a member name, a suffixed name or a node id.")
	}
	service, bound, err := node.Forward(localPort, target, targetPort)
	if err != nil {
		return 0, 0, fromWire(err)
	}
	return addHandle(service), bound, nil
}

func ffiProxy(id uint64, _ int32) (uint64, string, string, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, "", "", failure
	}
	service, httpURL, socksURL, err := node.Proxy()
	if err != nil {
		return 0, "", "", fromWire(err)
	}
	return addHandle(service), httpURL, socksURL, nil
}

func ffiServiceClose(id uint64) *Error {
	if service, ok := takeHandle[io.Closer](id); ok {
		_ = service.Close()
	}
	return nil
}

func ffiWhois(id uint64, address string) (string, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return "", failure
	}
	source, err := netip.ParseAddrPort(address)
	if err != nil {
		return "", invalidArgument("The address is not an IP:PORT address.",
			"Pass the source address the local service saw, for example 127.0.0.1:53122.")
	}
	peer, missing := node.Whois(source)
	if missing != nil {
		return "", fromWire(missing)
	}
	return peerText(peer), nil
}

func ffiStatus(id uint64) (string, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return "", failure
	}
	return jsonText(node.Status()), nil
}

func ffiRoutes(id uint64) (string, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return "", failure
	}
	return jsonText(node.Routes()), nil
}

func ffiEventsSubscribe(id uint64) (uint64, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return 0, failure
	}
	return addHandle(node.SubscribeEvents()), nil
}

func ffiEventsNext(id uint64, timeoutMS int32) (string, bool, *Error) {
	stream, failure := handle[*engine.EventStream](id, "event stream")
	if failure != nil {
		return "", false, failure
	}
	ended := false
	payload, failure := within(timeoutMS, defaultTimeout, "Waiting for a node event", func(ctx context.Context) (payload string, failure *wire.Error) {
		payload, ended, failure = stream.Next(ctx)
		return payload, failure
	})
	return payload, ended, failure
}

func ffiEventsClose(id uint64) *Error {
	if stream, ok := takeHandle[*engine.EventStream](id); ok {
		stream.Close()
	}
	return nil
}

func ffiEventsFree(id uint64) { _ = ffiEventsClose(id) }

const (
	powerForeground = 1
	powerBackground = 2
	powerSilent     = 3
)

func ffiSetPowerMode(id uint64, mode int32) *Error {
	var wanted path.Mode
	switch mode {
	case powerForeground:
		wanted = path.Foreground
	case powerBackground:
		wanted = path.Background
	case powerSilent:
		wanted = path.Silent
	default:
		return invalidArgument("The mode is not a power mode.", "Pass PowerForeground, PowerBackground or PowerSilent.")
	}
	node, failure := nodeOf(id)
	if failure != nil {
		return failure
	}
	node.SetPowerMode(wanted)
	return nil
}

func ffiSetRouter(id uint64, enabled bool) *Error {
	if _, failure := nodeOf(id); failure != nil {
		return failure
	}
	if enabled {
		return &Error{
			Status:  int(statusUnsupported),
			Code:    wire.CodeUnsupported,
			Message: "The router role is not supported in the pure-Go build.",
			Hint:    "Build with cgo enabled (without -tags latchet_purego) to serve subnet routes.",
		}
	}
	return nil
}

func ffiIsRouter(id uint64) (bool, *Error) {
	if _, failure := nodeOf(id); failure != nil {
		return false, failure
	}
	return false, nil
}

func ffiMintChildKey(id uint64, tagsJSON string, ttlSeconds, maxUses uint32, timeoutMS int32) (string, *Error) {
	node, failure := nodeOf(id)
	if failure != nil {
		return "", failure
	}
	var tags []string
	if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
		return "", invalidArgument("The tags are not a list of strings.", "Pass plain tag strings.")
	}
	key, failure := within(timeoutMS, defaultTimeout, "Minting a join key", func(ctx context.Context) (engine.ChildKey, *wire.Error) {
		return node.MintChildKey(ctx, tags, ttlSeconds, maxUses)
	})
	if failure != nil {
		return "", failure
	}
	return jsonText(key), nil
}

func ffiRevokeChildKey(id uint64, keyID string, timeoutMS int32) *Error {
	node, failure := nodeOf(id)
	if failure != nil {
		return failure
	}
	_, failure = within(timeoutMS, defaultTimeout, "Revoking a child join key", func(ctx context.Context) (struct{}, *wire.Error) {
		return struct{}{}, node.RevokeChildKey(ctx, keyID)
	})
	return failure
}
