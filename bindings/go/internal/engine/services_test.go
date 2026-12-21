package engine

import (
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
		splice(halfClosed{stream}, backend)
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
