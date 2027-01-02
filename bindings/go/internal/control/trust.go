package control

import (
	"slices"
	"sync"
	"time"

	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

const (
	nextKeyWindow = 60 * 60
	oldKeyGrace   = 7 * 24 * 60 * 60
)

// Trust is the server key this node pinned, and the one the server announced
// to replace it.
type Trust struct {
	mu         sync.Mutex
	pinned     wire.NodeID
	next       *statedir.NextKey
	previous   wire.NodeID
	previousAt uint64
}

// NewTrust starts from the key of the join key or of the saved state.
func NewTrust(pinned wire.NodeID, next *statedir.NextKey) *Trust {
	if next != nil && next.Key == pinned {
		next = nil
	}
	return &Trust{pinned: pinned, next: next}
}

// Pinned returns the current server key.
func (t *Trust) Pinned() wire.NodeID {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pinned
}

func (t *Trust) accepted(now uint64) []wire.NodeID {
	switch {
	case t.next == nil:
		return []wire.NodeID{t.pinned}
	case now >= t.next.At+oldKeyGrace:
		// The announcement had its whole grace period. The old key is dead even
		// for a node that never saw the switch.
		return []wire.NodeID{t.next.Key}
	case now+nextKeyWindow >= t.next.At:
		return []wire.NodeID{t.pinned, t.next.Key}
	}
	return []wire.NodeID{t.pinned}
}

// Accepted lists the keys a server may present at this moment.
func (t *Trust) Accepted(now uint64) []wire.NodeID {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.accepted(now)
}

// VerifiesTicket checks that a server key signed a relay ticket. The previous
// key still counts for a while, since tickets outlive the switch.
func (t *Trust) VerifiesTicket(ticket wire.Ticket, now uint64) bool {
	t.mu.Lock()
	keys := t.accepted(now)
	if t.previousAt != 0 && now < t.previousAt+oldKeyGrace {
		keys = append(keys, t.previous)
	}
	t.mu.Unlock()
	input := ticket.SigningInput()
	for _, key := range keys {
		if key.Verify(input, ticket.Signature) {
			return true
		}
	}
	return false
}

// Announce takes over an announcement the pinned key signed and returns what
// to save, or nil when nothing changed. Only an earlier switch may replace a
// known announcement of the same key.
func (t *Trust) Announce(next *wire.ServerKeyNext) *statedir.NextKey {
	t.mu.Lock()
	defer t.mu.Unlock()
	if next == nil || next.Key == t.pinned || !next.SignedBy(t.pinned) {
		return nil
	}
	if t.next != nil && t.next.Key == next.Key && t.next.At <= next.At {
		return nil
	}
	t.next = &statedir.NextKey{Key: next.Key, At: next.At}
	return t.next
}

// Withdraw forgets an announced key that the server no longer announces, as one
// restored from before the announcement does. ticket is from a whole map without
// one: the pinned key has to have signed it and still be accepted.
func (t *Trust) Withdraw(ticket wire.Ticket, now uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.next == nil || !slices.Contains(t.accepted(now), t.pinned) || !t.pinned.Verify(ticket.SigningInput(), ticket.Signature) {
		return false
	}
	t.next = nil
	return true
}

// Pin moves to the key a server proved to own. It reports whether that was a
// change.
func (t *Trust) Pin(key wire.NodeID) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if key == t.pinned {
		return false
	}
	t.previous, t.previousAt = t.pinned, Now()
	if t.next != nil {
		t.previousAt = t.next.At
		if t.next.Key == key {
			t.next = nil
		}
	}
	t.pinned = key
	return true
}

// Now is the time in seconds since 1970, as the protocol counts it.
func Now() uint64 { return uint64(max(time.Now().Unix(), 0)) }
