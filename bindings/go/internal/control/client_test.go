package control

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

// refusingServer answers every registration with one error code.
func refusingServer(t *testing.T, code string) (wire.Endpoint, wire.NodeID) {
	t.Helper()
	private, id := key(7)
	server, err := identity.New(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	config := server.Server(wire.ControlALPN, func(wire.NodeID) error { return nil })
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				conn := tls.Server(raw, config)
				defer conn.Close()
				if _, err := wire.ReadFrame(conn); err != nil {
					return
				}
				body := []byte(`{"id":1,"error":{"code":"` + code + `","message":"no"}}`)
				conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	endpoint, err := wire.ParseEndpoint(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return endpoint, id
}

func testClient(t *testing.T, endpoint wire.Endpoint, pinned wire.NodeID, secret string) *Client {
	t.Helper()
	private, _ := key(8)
	self, err := identity.New(private)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	return &Client{ctx: ctx, endpoints: []wire.Endpoint{endpoint}, config: Config{
		Trust: NewTrust(pinned, nil), Identity: self, Secret: secret, Handle: func(Event) {},
	}}
}

func TestARateLimitedJoinKeepsItsKey(t *testing.T) {
	endpoint, id := refusingServer(t, wire.CodeRateLimited)
	client := testClient(t, endpoint, id, "secret")
	end := client.connect(nil, nil)
	if end.code != wire.CodeRateLimited || client.config.Secret != "secret" {
		t.Fatalf("%+v, key kept: %v", end, client.config.Secret != "")
	}
}

func TestAJoinRefusedForLackOfRoomSaysSo(t *testing.T) {
	endpoint, id := refusingServer(t, wire.CodeResourceLimit)
	end := testClient(t, endpoint, id, "secret").connect(nil, nil)
	if end.permanent == nil || end.permanent.Code != wire.CodeResourceLimit {
		t.Fatalf("%+v", end)
	}
}

func TestAnUnknownServerKeyEndsOnlyAJoin(t *testing.T) {
	endpoint, _ := refusingServer(t, wire.CodeRateLimited)
	_, other := key(9)
	if end := testClient(t, endpoint, other, "").connect(nil, nil); end.permanent != nil || end.code != wire.CodeServerKeyChanged {
		t.Fatalf("a member gave up: %+v", end)
	}
	if end := testClient(t, endpoint, other, "secret").connect(nil, nil); end.permanent == nil {
		t.Fatalf("a join went on: %+v", end)
	}
}

func TestTheWaitGrowsWhileARegisteredNodeCannotConnect(t *testing.T) {
	endpoint, id := refusingServer(t, wire.CodeRateLimited)
	endpoint.Port = 1
	client := testClient(t, endpoint, id, "")
	client.registered = true
	if end := client.connect(nil, nil); end.registered {
		t.Fatalf("a failed attempt resets the wait: %+v", end)
	}
}

func TestAResentMapCanComeInParts(t *testing.T) {
	_, self := key(1)
	v := view{self: self}
	v.full(&wire.Netmap{Version: 5, Self: self})
	v.resync()
	part := func(index int) *wire.Part { return &wire.Part{Version: 5, Index: index, Count: 2, Data: []byte("x")} }
	now := time.Now()
	if got := v.part(part(1), now); got != waiting {
		t.Fatalf("the tail of an earlier sequence: %d", got)
	}
	if got := v.part(part(0), now); got != ignored || v.count != 2 {
		t.Fatalf("the first part was not taken: %d", got)
	}
}

func TestADroppedAnnouncementIsForgotten(t *testing.T) {
	first, firstID := key(1)
	_, secondID := key(2)
	const at = 10_000_000
	trust := NewTrust(firstID, &statedir.NextKey{Key: secondID, At: at})
	if trust.Withdraw(ticket(first), at+oldKeyGrace) {
		t.Fatal("the word of a dead key counted")
	}
	forged, _ := key(3)
	if trust.Withdraw(ticket(forged), at) || !trust.Withdraw(ticket(first), at) {
		t.Fatal("only the pinned key can withdraw")
	}
	if got := trust.Accepted(at + oldKeyGrace); len(got) != 1 || got[0] != firstID {
		t.Fatalf("accepted %v", got)
	}
}
