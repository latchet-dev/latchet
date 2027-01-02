package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"latchet.dev/latchet/internal/wire"
)

// halfClosed is a peer that finished sending and then went away.
type halfClosed struct{ *net.TCPConn }

func (h halfClosed) OnBroken(f func()) { time.AfterFunc(50*time.Millisecond, f) }

func tcpPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err = net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	b, err = l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestSpliceLetsGoOfASilentService(t *testing.T) {
	client, stream := tcpPair(t)
	backend, service := tcpPair(t)
	done := make(chan struct{})
	go func() {
		(&Node{ctx: context.Background()}).splice(halfClosed{stream}, backend, drainTime)
		close(done)
	}()
	io.WriteString(client, "request")
	client.CloseWrite()
	if got, err := io.ReadAll(service); err != nil || string(got) != "request" {
		t.Fatalf("%q, %v", got, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the service stayed open after its peer left")
	}
}

func TestSpliceCarriesABreakOn(t *testing.T) {
	for _, breaks := range []bool{false, true} {
		for _, reversed := range []bool{false, true} {
			client, near := tcpPair(t)
			far, service := tcpPair(t)
			if reversed {
				near, far = far, near
				client, service = service, client
			}
			go (&Node{ctx: context.Background()}).splice(near, far, drainTime)
			io.WriteString(client, "part")
			got := make([]byte, 4)
			if _, err := io.ReadFull(service, got); err != nil || string(got) != "part" {
				t.Fatalf("%q, %v", got, err)
			}
			if breaks {
				_ = client.SetLinger(0)
			}
			client.Close()
			_ = service.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, err := service.Read(got)
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() || (err == io.EOF) == breaks {
				t.Fatalf("broken %v, reversed %v: the other side got %v", breaks, reversed, err)
			}
		}
	}
}

// What the service has not taken yet still arrives after the client broke off.
func TestSpliceDeliversWhatCameBeforeABreak(t *testing.T) {
	client, near := tcpPair(t)
	far, service := tcpPair(t)
	_ = service.SetReadBuffer(32 << 10)
	_ = far.SetWriteBuffer(1 << 20)
	go (&Node{ctx: context.Background()}).splice(near, far, drainTime)
	sent := make([]byte, 128<<10)
	if _, err := client.Write(sent); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = client.SetLinger(0)
	client.Close()
	time.Sleep(200 * time.Millisecond)
	got, err := io.ReadAll(service)
	if len(got) != len(sent) || err == nil {
		t.Fatalf("%d of %d bytes, then %v", len(got), len(sent), err)
	}
}

// A reader that is slower than any fixed delay still gets everything.
func TestSpliceWaitsForASlowReaderAfterABreak(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the system does not tell what the other end has received")
	}
	client, near := tcpPair(t)
	far, service := tcpPair(t)
	_ = service.SetReadBuffer(16 << 10)
	_ = far.SetWriteBuffer(1 << 20)
	go (&Node{ctx: context.Background()}).splice(near, far, drainTime)
	sent := make([]byte, 300<<10)
	if _, err := client.Write(sent); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = client.SetLinger(0)
	client.Close()
	total, block := 0, make([]byte, 8<<10)
	for {
		time.Sleep(60 * time.Millisecond)
		n, err := service.Read(block)
		total += n
		if err == io.EOF || err != nil && total != len(sent) {
			t.Fatalf("%d of %d bytes, then %v", total, len(sent), err)
		}
		if err != nil {
			return
		}
	}
}

// refusing takes no data, and the write that failed took the error with it.
type refusing struct {
	*net.TCPConn
	with    error
	refused chan struct{}
}

func (r refusing) Write([]byte) (int, error) {
	close(r.refused)
	return 0, &net.OpError{Op: "write", Err: r.with}
}

func TestNothingWaitsOnAConnectionThatWasReset(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("what waits is not known here")
	}
	client, server := tcpPair(t)
	// The client has sent everything, and reads nothing.
	client.CloseWrite()
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	server.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	server.Write(make([]byte, 16<<20))
	server.CloseWrite()
	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if unacknowledged(raw) == 0 {
		t.Fatal("a slow reader has received everything")
	}
	// Closing with unread bytes resets the connection.
	client.Close()
	time.Sleep(200 * time.Millisecond)
	if left := unacknowledged(raw); left != 0 {
		t.Fatalf("%d bytes wait on a reset connection", left)
	}
}

func TestSpliceHandsOverTheAnswerAfterARefusedWrite(t *testing.T) {
	for _, with := range []error{syscall.EPIPE, syscall.ECONNRESET} {
		client, near := tcpPair(t)
		far, service := tcpPair(t)
		_, _ = io.WriteString(client, "request")
		_, _ = io.WriteString(service, "denied")
		refused := make(chan struct{})
		go (&Node{ctx: context.Background()}).splice(near, refusing{far, with, refused}, drainTime)
		<-refused
		service.CloseWrite()
		_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
		got := make([]byte, 6)
		if _, err := io.ReadFull(client, got); err != nil || string(got) != "denied" {
			t.Fatalf("%q, %v", got, err)
		}
		if _, err := client.Read(got); (err == io.EOF) != (with == syscall.EPIPE) {
			t.Fatalf("after %v the client got %v", with, err)
		}
	}
}

func TestSpliceDoesNotHoldUpAStoppingNode(t *testing.T) {
	client, near := tcpPair(t)
	far, _ := tcpPair(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan struct{})
	go func() {
		(&Node{ctx: ctx}).splice(near, far, time.Minute)
		close(done)
	}()
	_ = client.SetLinger(0)
	client.Close()
	time.Sleep(100 * time.Millisecond)
	stop()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a broken connection held up the stopping node")
	}
}

// withdrawn is a stream whose access ends when the channel closes.
type withdrawn struct {
	*net.TCPConn
	at chan struct{}
}

func (w withdrawn) OnRevoked(f func()) {
	go func() {
		<-w.at
		f()
	}()
}

// The service neither reads nor sends, so both directions are blocked.
func TestSpliceLetsGoOfAStalledService(t *testing.T) {
	for _, cause := range []string{"access withdrawn", "node stopping"} {
		client, stream := tcpPair(t)
		backend, service := tcpPair(t)
		_ = service.SetReadBuffer(8192)
		_ = backend.SetWriteBuffer(8192)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		revoked, done := make(chan struct{}), make(chan struct{})
		go func() {
			(&Node{ctx: ctx}).splice(withdrawn{stream, revoked}, backend, drainTime)
			close(done)
		}()
		_ = client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		// In chunks: Windows takes a single write of any size whole.
		var stalled error
		for chunk, sent := make([]byte, 64<<10), 0; stalled == nil && sent < 1024; sent++ {
			_, stalled = client.Write(chunk)
		}
		if stalled == nil {
			t.Fatal("the service was meant to stall the connection")
		}
		if cause == "node stopping" {
			stop()
		} else {
			close(revoked)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the connection to the stalled service stayed open", cause)
		}
	}
}

func TestALocalAddressInUseIsNotGivenToASecondConnection(t *testing.T) {
	service, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	var other *backendConn
	release := func() {}
	conn, err := dialBackend(func() (*net.TCPConn, error) {
		dialed, err := dialLocal(t.Context(), service.Addr().String())
		if err == nil && other == nil {
			// Another service got this address in the meantime.
			other = &backendConn{dialed, release}
			sources.claim(other)
		}
		return dialed, err
	}, release)
	if err != nil {
		t.Fatal(err)
	}
	if addressKey(conn.LocalAddr()) == addressKey(other.LocalAddr()) {
		t.Fatal("two connections share a local address")
	}
	if sources.claim(&backendConn{conn.TCPConn, release}) {
		t.Fatal("the address of an open connection was given away")
	}

	// It is free again once its connection is gone.
	conn.Close()
	if !sources.claim(conn) {
		t.Fatal("the address of a closed connection is still in use")
	}
	sources.release(conn)
	other.Close()
}

func TestWhoisMatchesBothEndsWhenBothAreGiven(t *testing.T) {
	n := &Node{whois: map[string]forwarded{}}
	n.remember("127.0.0.1:50000", "127.0.0.1:8000", &wire.Peer{})
	source := netip.MustParseAddrPort("127.0.0.1:50000")
	for _, local := range []netip.AddrPort{
		{},
		netip.MustParseAddrPort("127.0.0.1:8000"),
		netip.MustParseAddrPort("[::ffff:127.0.0.1]:8000"),
	} {
		if _, err := n.Whois(source, local); err != nil {
			t.Fatalf("local %v: %v", local, err)
		}
	}
	_, err := n.Whois(source, netip.MustParseAddrPort("127.0.0.1:8001"))
	if err == nil || err.Code != wire.CodeNotFound {
		t.Fatalf("another local address: %v", err)
	}
}
