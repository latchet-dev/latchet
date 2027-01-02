package engine

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

func TestARestartWithTheJoinKeyKeepsTheRotatedServerKey(t *testing.T) {
	path := t.TempDir()
	dir, err := statedir.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	old, _ := wire.ParseEndpoint("old.test:443")
	moved, _ := wire.ParseEndpoint("moved.test:443")
	token := func(key byte) *wire.JoinToken {
		return &wire.JoinToken{Endpoints: []wire.Endpoint{old}, ServerKey: wire.NodeID{key}, Secret: "1234567890abcdef"}
	}
	first, failure := newNode(Config{StateDir: path}, dir, token(0xaa), nil)
	if failure != nil {
		t.Fatal(failure)
	}
	if failure = first.registered(control.Registered{
		Registration: &wire.Registration{Network: wire.NetworkID{1}, Suffix: "latchet.internal", Name: "app"},
		Endpoints:    []wire.Endpoint{moved}, Active: moved,
	}); failure != nil {
		t.Fatal(failure)
	}
	first.trust.Pin(wire.NodeID{0xbb})
	first.handle(control.KeyPinned{Key: wire.NodeID{0xbb}}, nil)
	// A later registration must not forget the replaced key.
	if err := first.save(); err != nil {
		t.Fatal(err)
	}
	for _, named := range []byte{0xaa, 0xbb} {
		node, failure := newNode(Config{StateDir: path}, dir, token(named), nil)
		if failure != nil {
			t.Fatal(failure)
		}
		if node.trust.Pinned() != (wire.NodeID{0xbb}) || node.endpoints[0] != moved || node.endpoints[1] != old {
			t.Fatalf("pinned %v, endpoints %v", node.trust.Pinned(), node.endpoints)
		}
	}
	// A key for another server replaces the registration.
	node, failure := newNode(Config{StateDir: path}, dir, token(0xcc), nil)
	if failure != nil || node.trust.Pinned() != (wire.NodeID{0xcc}) || node.endpoints[0] != old {
		t.Fatalf("%v, %v", failure, node)
	}
}

func TestAnEmptyKeyFileDoesNotBlockTheNextStart(t *testing.T) {
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "node.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := statedir.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if _, err := dir.Identity(); err != nil {
		t.Fatal(err)
	}
}

func TestSecretFlipRestartsWithAKeyThatMayHaveBeenLost(t *testing.T) {
	if wanted, flip := flipSecret(wire.CodeJoinSecretRequired, true); !wanted || !flip {
		t.Fatal("a key the server never looked at was not sent again")
	}
	if _, flip := flipSecret(wire.CodeInvalidParams, false); flip {
		t.Fatal("a member was started again for nothing")
	}
}

func TestAGatewayReportsWhyAPublicConnectionFailed(t *testing.T) {
	_, client, server, _, _, _ := newTestLoopbackPair(t, "server", nil, "")
	node := &Node{session: client, ctx: context.Background(), events: make(chan session.Event, 8)}
	stream := node.SubscribeEvents()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	public, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	(&gateway{node: node}).bridge(&ingress{entry: wire.Ingress{Name: "web", Target: server.ID, Port: 81}},
		public.(*net.TCPConn), netip.MustParseAddr("198.51.100.1"))
	node.finishEventStreams()
	for {
		event, ended, err := stream.Next(context.Background())
		if err != nil || ended {
			t.Fatal("no ingress event")
		}
		if strings.Contains(event, `"kind":"ingress"`) {
			if !strings.Contains(event, `"result":"not_published"`) {
				t.Fatal(event)
			}
			return
		}
	}
}

func TestANodeThatIsRemovedDropsItsPeers(t *testing.T) {
	_, client, server, self, _, netmap := newTestLoopbackPair(t, "server", nil, "")
	node := &Node{identity: self, session: client, netmap: netmap, changed: make(chan struct{})}
	node.dropPeers()
	if len(node.Netmap().Peers) != 0 || client.Netmap().Peer(server.ID) != nil {
		t.Fatal("the peers are still allowed")
	}
}
