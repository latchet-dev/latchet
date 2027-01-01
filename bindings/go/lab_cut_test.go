package latchet_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"latchet.dev/latchet"
)

// TestBrokenConnectionIsNotAnEnd reads from a published service that sends a
// few bytes and then ends or breaks off. The C library hands the connection
// over as a socket pair, which reads end of file both times.
func TestBrokenConnectionIsNotAnEnd(t *testing.T) {
	server, client := labNodes(t)
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local service: %v", err)
	}
	defer local.Close()
	go func() {
		for {
			conn, err := local.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// The node probes a published service without sending a byte.
				how := make([]byte, 1)
				if _, err := io.ReadFull(conn, how); err != nil {
					return
				}
				_, _ = conn.Write([]byte("part"))
				// Break off only when the reader has the bytes.
				_, _ = io.ReadFull(conn, make([]byte, 1))
				if how[0] == 'b' {
					_ = conn.(*net.TCPConn).SetLinger(0)
				}
			}()
		}
	}()
	port := uint16(envInt("LATCHET_CUT_PORT", 9319))
	if err := server.Expose(port, local.Addr().String()); err != nil {
		t.Fatalf("expose: %v", err)
	}
	name := labName(t, server)

	for _, how := range []string{"e", "b"} {
		conn := dialWithRetry(t, client, name, port)
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Fatalf("deadline: %v", err)
		}
		if _, err := conn.Write([]byte(how)); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "part" {
			t.Fatalf("read %q: %v", got, err)
		}
		if _, err := conn.Write([]byte("k")); err != nil {
			t.Fatalf("write: %v", err)
		}
		rest, err := io.ReadAll(conn)
		if how == "e" {
			if len(rest) != 0 || err != nil {
				t.Fatalf("an orderly end read %q: %v", rest, err)
			}
			continue
		}
		var failure *latchet.Error
		var operation *net.OpError
		if !errors.As(err, &operation) || !errors.As(err, &failure) || failure.Code != "peer_unreachable" {
			t.Fatalf("a broken connection ended with %v", err)
		}
		if _, again := conn.Read(got); !errors.As(again, &failure) {
			t.Fatalf("the next read ended with %v", again)
		}
	}
}
