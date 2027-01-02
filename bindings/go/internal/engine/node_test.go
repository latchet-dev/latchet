package engine

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"path/filepath"
	"testing"

	"latchet.dev/latchet/internal/control"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

// A state directory can be reused with a join key for another network. The key
// the previous server announced must not be trusted there.
func TestAnnouncedKeyBelongsToItsNetwork(t *testing.T) {
	old, next, other := wire.NodeID{1}, wire.NodeID{2}, wire.NodeID{3}
	for _, c := range []struct {
		joined wire.NodeID
		trusts int
	}{{old, 2}, {other, 1}} {
		dir, failure := statedir.Open(filepath.Join(t.TempDir(), "state"))
		if failure != nil {
			t.Fatal(failure)
		}
		defer dir.Close()
		key, failure := dir.Identity()
		if failure != nil {
			t.Fatal(failure)
		}
		saved := &statedir.State{
			NodeID:    wire.NodeID(key.Public().(ed25519.PublicKey)).String(),
			Name:      "n",
			ServerKey: old.String(),
			Network:   statedir.StateNetwork{ID: wire.NetworkID{1}.String(), Suffix: "latchet.internal"},
		}
		endpoint := wire.Endpoint{Host: "old.example", Port: 443}
		saved.SetEndpoints([]wire.Endpoint{endpoint}, endpoint)
		if err := dir.Save(saved); err != nil {
			t.Fatal(err)
		}
		if err := dir.SaveNextKey(&statedir.NextKey{Key: next, At: control.Now()}); err != nil {
			t.Fatal(err)
		}
		token := &wire.JoinToken{Endpoints: []wire.Endpoint{endpoint}, ServerKey: c.joined, Secret: "x"}
		n, err := newNode(Config{}, dir, token, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := n.trust.Accepted(control.Now()); len(got) != c.trusts || got[0] != c.joined {
			t.Fatalf("joined with %s, the node trusts %v", c.joined.Short(), got)
		}
	}
}

func TestStatusIncludesPeerServicesAndPingValidation(t *testing.T) {
	dir, failure := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if failure != nil {
		t.Fatal(failure)
	}
	defer dir.Close()
	token := &wire.JoinToken{
		Endpoints: []wire.Endpoint{{Host: "ctrl.example", Port: 443}},
		ServerKey: wire.NodeID{1},
		Secret:    "x",
	}
	n, err := newNode(Config{}, dir, token, nil)
	if err != nil {
		t.Fatal(err)
	}
	availTrue := true
	availFalse := false
	n.mu.Lock()
	n.netmap = &wire.Netmap{
		Version: 1,
		Network: wire.NetworkID{2},
		Suffix:  "latchet.internal",
		Self:    n.identity.ID,
		SelfIP6: netip.MustParseAddr("fd81::1"),
		Peers: []wire.Peer{
			{
				Key:    wire.NodeID{3},
				Name:   "db",
				IP6:    netip.MustParseAddr("fd81::2"),
				Online: true,
				Services: []wire.Service{
					{Proto: wire.TCP, Port: 5432, Available: &availTrue},
					{Proto: wire.UDP, Port: 5353},
					{Proto: wire.TCP, Port: 8080, Available: &availFalse},
				},
			},
			{
				Key:    wire.NodeID{4},
				Name:   "idle",
				IP6:    netip.MustParseAddr("fd81::3"),
				Online: true,
			},
		},
	}
	n.mu.Unlock()

	status := n.Status()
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
	if status.Peers[1].Services == nil || len(status.Peers[1].Services) != 0 {
		t.Fatalf("expected empty non-nil services slice, got %#v", status.Peers[1].Services)
	}

	if pingErr := n.Ping(context.Background(), "   "); pingErr == nil || pingErr.Code != wire.CodeInvalidArgument {
		t.Fatalf("expected invalid_argument for blank target, got %v", pingErr)
	}
	if pingErr := n.Ping(context.Background(), "missing"); pingErr == nil || pingErr.Code != wire.CodeNotFound {
		t.Fatalf("expected not_found for unknown target, got %v", pingErr)
	}
}
