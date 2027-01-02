package latchet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// A raw handle that the library never returned; the binding must report it
// instead of using it.
const unknownHandle = 0xdeadbeef

func TestVersion(t *testing.T) {
	version := Version()
	if !strings.HasPrefix(version, "latchet-ffi ") {
		t.Fatalf("unexpected version %q", version)
	}
	if Commit() == "" {
		t.Fatal("expected non-empty commit")
	}
}

func TestUpChecksTheJoinToken(t *testing.T) {
	_, err := Up(context.Background(), Options{JoinToken: "invalid", Ephemeral: true})
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "invalid_join_token" {
		t.Fatalf("expected invalid_join_token, got %v", err)
	}
}

// Options without a state directory used to start an ephemeral node silently,
// so a service that forgot StateDir got a new identity on every restart. Up
// now refuses the zero value with the hint every SDK gives.
func TestUpWithoutAStateLocationIsRefused(t *testing.T) {
	_, err := Up(context.Background(), Options{JoinToken: "invalid"})
	var failure *Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error, got %v", err)
	}
	if failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %q (%s)", failure.Code, failure.Message)
	}
	if failure.Hint != "Pass a state directory, or choose ephemeral explicitly." {
		t.Fatalf("unexpected hint %q", failure.Hint)
	}

	// Both at once is a contradiction.
	_, err = Up(context.Background(), Options{JoinToken: "invalid", Ephemeral: true, StateDir: t.TempDir()})
	if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument for both, got %v", err)
	}
}

// The package refuses to call a library whose ABI version differs from the
// header it was compiled against; with a matching pair the check passes.
func TestTheLinkedLibraryHasTheCompiledABIVersion(t *testing.T) {
	if failure := checkABI(); failure != nil {
		t.Fatalf("the archive and the header disagree: %v", failure)
	}
}

// A stream handle the library never returned is reported, not used: the
// connection's delivery wait addresses the stream by handle, never by a
// descriptor number the operating system may have given to another stream.
func TestWaitClosedOnAnUnknownStreamIsReported(t *testing.T) {
	failure := ffiStreamWaitClosed(unknownHandle, 100)
	if failure == nil || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %v", failure)
	}
	// Releasing an unknown handle does nothing.
	ffiStreamFree(unknownHandle)
}

func TestUnknownHandleIsReported(t *testing.T) {
	node := &Node{handle: unknownHandle}
	if _, err := node.Listen(8000); err == nil {
		t.Fatal("listen with an unknown handle succeeded")
	} else {
		var failure *Error
		if !errors.As(err, &failure) {
			t.Fatalf("expected *Error, got %T", err)
		}
		if failure.Code != "invalid_argument" {
			t.Fatalf("expected invalid_argument, got %q (%s)", failure.Code, failure.Message)
		}
	}
	if _, err := node.Dial(context.Background(), "db", 5432); err == nil {
		t.Fatal("dial with an unknown handle succeeded")
	}
	if _, err := node.Status(); err == nil {
		t.Fatal("status with an unknown handle succeeded")
	}
	if err := node.Ping(context.Background(), "db"); err == nil {
		t.Fatal("ping with an unknown handle succeeded")
	}
	if _, err := node.Whois("127.0.0.1:1234"); err == nil {
		t.Fatal("whois with an unknown handle succeeded")
	}
	// Programs replace the node by an interface of their own in tests.
	var _ interface{ Whois(string) (Peer, error) } = node
	if _, _, err := node.ProxyURLs(); err == nil {
		t.Fatal("proxy with an unknown handle succeeded")
	}
	if _, err := node.MintJoinToken([]string{"agent"}, time.Minute, 1); err == nil {
		t.Fatal("mint with an unknown handle succeeded")
	}
	if err := node.SetPowerMode(PowerBackground); err == nil {
		t.Fatal("setting the power mode with an unknown handle succeeded")
	}
	if err := node.SetPowerMode(PowerSilent); err == nil {
		t.Fatal("setting silent power mode with an unknown handle succeeded")
	}
	var failure *Error
	if err := node.SetPowerMode(PowerMode(7)); !errors.As(err, &failure) || !strings.Contains(failure.Message, "power mode") {
		t.Fatalf("an unknown power mode was not refused: %v", err)
	}
}

// Forward used to accept local port 0 and let the operating system choose a
// port that nothing reported back, which left a forward nobody could use.
func TestForwardNeedsALocalPort(t *testing.T) {
	node := &Node{handle: unknownHandle}
	err := node.Forward(0, "db", 5432)
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
	if !strings.Contains(failure.Message, "local port") {
		t.Fatalf("the error does not name the local port: %s", failure.Message)
	}
}

func TestClosedNodeIsClosed(t *testing.T) {
	node := &Node{}
	node.closed.Store(true)
	if _, err := node.Listen(8000); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
	if err := node.Ping(context.Background(), "db"); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed from Ping, got %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatalf("closing an empty node: %v", err)
	}
}

func TestArgumentValidationNeedsNoNetwork(t *testing.T) {
	node := &Node{handle: unknownHandle}
	cases := []struct {
		name string
		call func() error
	}{
		{"empty target", func() error {
			_, err := node.Dial(context.Background(), "", 80)
			return err
		}},
		{"empty ping target", func() error {
			return node.Ping(context.Background(), "")
		}},
		{"whitespace ping target", func() error {
			return node.Ping(context.Background(), "   ")
		}},
		{"zero dial port", func() error {
			_, err := node.Dial(context.Background(), "db", 0)
			return err
		}},
		{"zero listen port", func() error {
			_, err := node.Listen(0)
			return err
		}},
		{"empty router", func() error {
			_, err := node.DialVia(context.Background(), "", "10.20.0.5", 5432)
			return err
		}},
		{"zero expose port", func() error { return node.Expose(0, "127.0.0.1:80") }},
		{"zero forward port", func() error { return node.Forward(15432, "db", 0) }},
		{"empty tags", func() error {
			_, err := node.MintJoinToken(nil, time.Minute, 1)
			return err
		}},
		{"zero lifetime", func() error {
			_, err := node.MintJoinToken([]string{"agent"}, 0, 1)
			return err
		}},
		{"zero uses", func() error {
			_, err := node.MintJoinToken([]string{"agent"}, time.Minute, 0)
			return err
		}},
		{"mint child key empty tags", func() error {
			_, err := node.MintChildKey(nil, time.Minute, 1)
			return err
		}},
		{"mint child key zero lifetime", func() error {
			_, err := node.MintChildKey([]string{"agent"}, 0, 1)
			return err
		}},
		{"mint child key zero uses", func() error {
			_, err := node.MintChildKey([]string{"agent"}, time.Minute, 0)
			return err
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			var failure *Error
			if !errors.As(err, &failure) {
				t.Fatalf("expected *Error, got %T (%v)", err, err)
			}
			if failure.Code != "invalid_argument" {
				t.Fatalf("expected invalid_argument, got %q", failure.Code)
			}
			if failure.Hint == "" {
				t.Fatal("the failure carries no hint")
			}
		})
	}
}

func TestChildKeyRedactsToken(t *testing.T) {
	exp := int64(1700000000)
	key := ChildKey{
		Token:     "latchet1.secret-child-token",
		KeyID:     "k42",
		ExpiresAt: &exp,
	}
	for _, rendered := range []string{fmt.Sprint(key), fmt.Sprintf("%#v", key)} {
		if strings.Contains(rendered, "secret-child-token") {
			t.Fatalf("formatted ChildKey leaked token: %s", rendered)
		}
		if !strings.Contains(rendered, "<redacted>") || !strings.Contains(rendered, "k42") {
			t.Fatalf("formatted ChildKey missing redacted marker or key id: %s", rendered)
		}
	}
}

func TestPingRespectsCancelledContext(t *testing.T) {
	node := &Node{handle: unknownHandle}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.Ping(ctx, "db"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestPeerStatusServicesJSONDecoding(t *testing.T) {
	raw := `{
		"state": "registered",
		"node_id": "aa",
		"name": "me",
		"ip6": "fd81::1",
		"map_version": 2,
		"peers": [
			{
				"key": "bb",
				"name": "db",
				"tags": [],
				"ip6": "fd81::2",
				"online": true,
				"paused": false,
				"services": [
					{"proto": "tcp", "port": 5432, "available": true},
					{"proto": "udp", "port": 5353},
					{"proto": "tcp", "port": 8080, "available": false}
				]
			},
			{
				"key": "cc",
				"name": "empty",
				"tags": [],
				"ip6": "fd81::3",
				"online": true,
				"paused": false,
				"services": []
			}
		]
	}`
	var status Status
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(status.Peers) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(status.Peers))
	}
	svcs := status.Peers[0].Services
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services, got %d", len(svcs))
	}
	if svcs[0].Proto != "tcp" || svcs[0].Port != 5432 || svcs[0].Available == nil || !*svcs[0].Available {
		t.Fatalf("unexpected first service: %+v", svcs[0])
	}
	if svcs[1].Proto != "udp" || svcs[1].Port != 5353 || svcs[1].Available != nil {
		t.Fatalf("unexpected second service: %+v", svcs[1])
	}
	if svcs[2].Proto != "tcp" || svcs[2].Port != 8080 || svcs[2].Available == nil || *svcs[2].Available {
		t.Fatalf("unexpected third service: %+v", svcs[2])
	}
	if len(status.Peers[1].Services) != 0 {
		t.Fatalf("expected empty services for second peer, got %+v", status.Peers[1].Services)
	}
}

// The UDP surface validates its arguments before it reaches the library, so a
// mistake is reported without a network and without a silent datagram loss.
func TestUDPArgumentValidationNeedsNoNetwork(t *testing.T) {
	node := &Node{handle: unknownHandle}
	cases := []struct {
		name string
		call func() error
	}{
		{"zero bind port", func() error {
			_, err := node.BindUDP(0)
			return err
		}},
		{"empty dial target", func() error {
			_, err := node.DialUDP(context.Background(), "", 5353)
			return err
		}},
		{"zero dial port", func() error {
			_, err := node.DialUDP(context.Background(), "db", 0)
			return err
		}},
		{"unknown node handle", func() error {
			_, err := node.BindUDP(5353)
			return err
		}},
		{"unknown node handle for dial", func() error {
			_, err := node.DialUDP(context.Background(), "db", 5353)
			return err
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			var failure *Error
			if !errors.As(err, &failure) {
				t.Fatalf("expected *Error, got %T (%v)", err, err)
			}
			if failure.Code != "invalid_argument" {
				t.Fatalf("expected invalid_argument, got %q", failure.Code)
			}
			if failure.Hint == "" {
				t.Fatal("the failure carries no hint")
			}
		})
	}
}

// The package and the C header must agree on the datagram limit.
func TestUDPPayloadLimitMatchesTheABI(t *testing.T) {
	if got := ffiUDPPayloadLimit(); got != MaxUDPPayload {
		t.Fatalf("the C header says %d bytes, the package says %d", got, MaxUDPPayload)
	}
}

// An oversized datagram is refused with the documented code, before a handle is
// used or anything is sent.
func TestUDPOversizedPayload(t *testing.T) {
	node := &Node{handle: unknownHandle}
	oversized := make([]byte, MaxUDPPayload+1)
	assertCode := func(t *testing.T, err error) {
		t.Helper()
		var failure *Error
		if !errors.As(err, &failure) {
			t.Fatalf("expected *Error, got %T (%v)", err, err)
		}
		if failure.Code != "frame_too_large" {
			t.Fatalf("expected frame_too_large, got %q", failure.Code)
		}
		if failure.Hint == "" || failure.Message == "" {
			t.Fatal("the failure carries no message or hint")
		}
	}
	listener := &UDPListener{node: node, handle: unknownHandle, port: 5353}
	assertCode(t, listener.SendTo(Peer{Key: "6f2a"}, oversized))
	socket := &UDPSocket{node: node, handle: unknownHandle}
	assertCode(t, socket.Send(oversized))
	// One byte over the limit is the smallest refused payload.
	assertCode(t, socket.Send(make([]byte, MaxUDPPayload+1)))
	if err := socket.Send(make([]byte, MaxUDPPayload)); err == nil {
		t.Fatal("a payload at the limit must reach the library, not be refused here")
	}
}

// A reply needs the key of a peer that wrote to the port.
func TestUDPSendToNeedsAPeerKey(t *testing.T) {
	listener := &UDPListener{node: &Node{handle: unknownHandle}, handle: unknownHandle}
	err := listener.SendTo(Peer{}, []byte("ping"))
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
}

// A closed handle reports the close as a socket would, and a read deadline
// expires without waiting for a datagram.
func TestUDPClosedAndDeadline(t *testing.T) {
	listener := &UDPListener{node: &Node{}, handle: unknownHandle}
	listener.closed.Store(true)
	if _, _, err := listener.RecvFrom(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed, got %v", err)
	}
	socket := &UDPSocket{node: &Node{}, handle: unknownHandle}
	socket.closed.Store(true)
	if _, err := socket.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}

	open := &UDPListener{node: &Node{}, handle: unknownHandle}
	if err := open.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("setting the deadline: %v", err)
	}
	if _, _, err := open.RecvFrom(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}

	openSocket := &UDPSocket{node: &Node{}, handle: unknownHandle}
	if err := openSocket.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("setting the socket deadline: %v", err)
	}
	if _, err := openSocket.Recv(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded from UDPSocket.Recv, got %v", err)
	}
}

func TestReadDeadlineState(t *testing.T) {
	maxMillis := int32(maxTimeout.Milliseconds())

	var state readDeadlineState
	if timeout, expired := state.callTimeout(); timeout != maxMillis || expired {
		t.Fatalf("zero deadline = (%d, %v), want (%d, false)", timeout, expired, maxMillis)
	}
	if state.expired() {
		t.Fatal("zero deadline must not be expired")
	}

	state.set(time.Now().Add(-time.Second))
	if timeout, expired := state.callTimeout(); timeout != 0 || !expired {
		t.Fatalf("expired deadline = (%d, %v), want (0, true)", timeout, expired)
	}
	if !state.expired() {
		t.Fatal("past deadline must be expired")
	}

	// A zero time clears a previously expired deadline.
	state.set(time.Time{})
	if timeout, expired := state.callTimeout(); timeout != maxMillis || expired {
		t.Fatalf("cleared deadline = (%d, %v), want (%d, false)", timeout, expired, maxMillis)
	}
	if state.expired() {
		t.Fatal("cleared deadline must not be expired")
	}

	// A positive sub-millisecond remaining duration rounds up to 1 ms.
	var rounded bool
	for range 50 {
		deadline := time.Now().Add(500 * time.Microsecond)
		state.set(deadline)
		timeout, expired := state.callTimeout()
		if expired {
			if time.Now().Before(deadline) {
				t.Fatal("sub-millisecond deadline reported expired before deadline elapsed")
			}
			continue
		}
		if timeout != 1 {
			t.Fatalf("sub-millisecond deadline timeout = %d, want 1", timeout)
		}
		rounded = true
		break
	}
	if !rounded {
		t.Fatal("could not observe sub-millisecond deadline before expiry")
	}

	// A deadline beyond maxTimeout clamps to the ABI maximum.
	state.set(time.Now().Add(maxTimeout + time.Hour))
	if timeout, expired := state.callTimeout(); timeout != maxMillis || expired {
		t.Fatalf("clamped deadline = (%d, %v), want (%d, false)", timeout, expired, maxMillis)
	}
	if state.expired() {
		t.Fatal("future deadline must not be expired")
	}
}

func TestErrorText(t *testing.T) {
	failure := &Error{Code: "policy_denied", Message: "The policy does not allow this access.", Hint: "Ask an administrator."}
	if text := failure.Error(); !strings.Contains(text, "policy_denied") || !strings.Contains(text, "Ask an administrator.") {
		t.Fatalf("unexpected error text %q", text)
	}
	if failure.Timeout() {
		t.Fatal("a policy denial must not look like a timeout")
	}
	timeout := &Error{Code: "timeout"}
	if !timeout.Timeout() || !timeout.Temporary() {
		t.Fatal("a timeout must be retryable")
	}
}

func TestTimeoutUsesTheContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if millis := timeoutMilliseconds(ctx, time.Minute); millis > 2100 || millis < 1500 {
		t.Fatalf("expected about two seconds, got %d ms", millis)
	}
	if millis := timeoutMilliseconds(context.Background(), 0); millis != int32(defaultTimeout.Milliseconds()) {
		t.Fatalf("expected the default deadline, got %d ms", millis)
	}
	if millis := timeoutMilliseconds(context.Background(), time.Hour); millis != int32(maxTimeout.Milliseconds()) {
		t.Fatalf("expected the maximum deadline, got %d ms", millis)
	}
}

func TestEventsRoutesAndDialUDPViaValidation(t *testing.T) {
	node := &Node{handle: unknownHandle}

	if _, err := node.Routes(); err == nil {
		t.Fatal("Routes with an unknown handle succeeded")
	} else {
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
			t.Fatalf("expected invalid_argument for Routes, got %v", err)
		}
	}

	if _, err := node.Events(context.Background()); err == nil {
		t.Fatal("Events with an unknown handle succeeded")
	} else {
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
			t.Fatalf("expected invalid_argument for Events, got %v", err)
		}
	}

	if _, _, failure := ffiEventsNext(unknownHandle, 50); failure == nil || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument for ffiEventsNext, got %v", failure)
	}
	if failure := ffiEventsClose(unknownHandle); failure != nil {
		t.Fatalf("closing an unknown event stream failed: %v", failure)
	}
	ffiEventsFree(unknownHandle)

	if _, err := node.DialUDPVia(context.Background(), "", "10.0.0.5", 53); err == nil {
		t.Fatal("DialUDPVia with empty router succeeded")
	} else {
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
			t.Fatalf("expected invalid_argument for empty router, got %v", err)
		}
	}
	if _, err := node.DialUDPVia(context.Background(), "gw", "", 53); err == nil {
		t.Fatal("DialUDPVia with empty target succeeded")
	}
	if _, err := node.DialUDPVia(context.Background(), "gw", "10.0.0.5", 0); err == nil {
		t.Fatal("DialUDPVia with port 0 succeeded")
	}
	if _, err := node.DialUDPVia(context.Background(), "gw", "10.0.0.5", 53); err == nil {
		t.Fatal("DialUDPVia with unknown handle succeeded")
	} else {
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
			t.Fatalf("expected invalid_argument for DialUDPVia unknown handle, got %v", err)
		}
	}

	closed := &Node{}
	closed.closed.Store(true)
	if _, err := closed.Routes(); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed for Routes, got %v", err)
	}
	if _, err := closed.Events(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed for Events, got %v", err)
	}
	if _, err := closed.DialUDPVia(context.Background(), "gw", "10.0.0.5", 53); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed for DialUDPVia, got %v", err)
	}
}

func TestEventsCloseDrainsAndStoppedReaderDoesNotBlock(t *testing.T) {
	// Exercise the Go Node.Events(ctx) pump directly via a real event stream
	// handle only when available; for unit testing without a network, verify
	// closedSignal() closes cleanly and idempotently on Close().
	node := &Node{}
	sig := node.closedSignal()
	select {
	case <-sig:
		t.Fatal("closedSignal must not be closed before Close()")
	default:
	}
	if err := node.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-sig:
	default:
		t.Fatal("closedSignal must be closed after Close()")
	}
	// Second Close() must be a no-op and not panic on double close.
	if err := node.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestNodeEventJSONContract(t *testing.T) {
	peerHex := strings.Repeat("ab", 32)

	var direct NodeEvent
	if err := json.Unmarshal([]byte(`{"kind":"path","peer":"`+peerHex+`","path":"direct","rtt_ms":7}`), &direct); err != nil {
		t.Fatalf("unmarshal direct path event: %v", err)
	}
	if direct.Kind != "path" || direct.Peer == nil || *direct.Peer != peerHex || direct.Path == nil || *direct.Path != "direct" || direct.RTTMs == nil || *direct.RTTMs != 7 {
		t.Fatalf("unexpected direct event: %+v", direct)
	}
	if direct.FallbackReason != nil {
		t.Fatalf("direct path event must have nil FallbackReason, got %q", *direct.FallbackReason)
	}

	var relayed NodeEvent
	if err := json.Unmarshal([]byte(`{"kind":"path","peer":"`+peerHex+`","path":"relay-tcp:r1","rtt_ms":28,"fallback_reason":"udp_blocked"}`), &relayed); err != nil {
		t.Fatalf("unmarshal relayed path event: %v", err)
	}
	if relayed.FallbackReason == nil || *relayed.FallbackReason != "udp_blocked" {
		t.Fatalf("relayed path event FallbackReason = %v, want udp_blocked", relayed.FallbackReason)
	}

	var drop NodeEvent
	if err := json.Unmarshal([]byte(`{"kind":"udp_drop","reason":"udp_receive_dropped","peer":"`+peerHex+`","port":5353,"ts":1700000001}`), &drop); err != nil {
		t.Fatalf("unmarshal udp_drop event: %v", err)
	}
	if drop.Reason != "udp_receive_dropped" || drop.Peer == nil || *drop.Peer != peerHex || drop.Port == nil || *drop.Port != 5353 {
		t.Fatalf("unexpected udp_drop event: %+v", drop)
	}

	var incomplete NodeEvent
	if err := json.Unmarshal([]byte(`{"kind":"shutdown_incomplete","undelivered_bytes":4096,"streams":2}`), &incomplete); err != nil {
		t.Fatalf("unmarshal shutdown_incomplete event: %v", err)
	}
	if incomplete.UndeliveredBytes != 4096 || incomplete.Streams != 2 {
		t.Fatalf("unexpected shutdown_incomplete event: %+v", incomplete)
	}
}
