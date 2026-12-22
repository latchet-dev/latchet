package engine

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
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
		(&Node{ctx: context.Background()}).splice(halfClosed{stream}, backend)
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
			(&Node{ctx: ctx}).splice(withdrawn{stream, revoked}, backend)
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
