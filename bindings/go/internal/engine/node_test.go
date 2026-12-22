package engine

import (
	"crypto/ed25519"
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
