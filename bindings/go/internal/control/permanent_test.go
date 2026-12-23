package control

import (
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func TestKeyInAnotherNetworkIsNotRetried(t *testing.T) {
	if !permanent(wire.CodeNodeKeyInUse) {
		t.Fatal("a retry cannot free the node key")
	}
}
