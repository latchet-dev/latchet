package session

import (
	"maps"
	"sync"
	"time"

	"latchet.dev/latchet/internal/wire"
)

// Admission gates new inbound and outbound peer sessions for a locked network.
// Existing sessions remain alive on the last verified map while new sessions
// are blocked whenever a map was rejected, when the applied map version does
// not match the last verified map, or when the active signed policy, this
// node's membership, or the peer's membership has expired.
type Admission struct {
	mu             sync.Mutex
	paused         bool
	version        uint64
	policyNotAfter *uint64
	ownNotAfter    *uint64
	peerNotAfter   map[wire.NodeID]uint64
	now            func() uint64
}

// NewAdmission returns an Admission gate initially paused until the first
// verified map calls ResumeAfter.
func NewAdmission() *Admission {
	return &Admission{
		paused: true,
		now: func() uint64 {
			t := time.Now().Unix()
			if t < 0 {
				return 0
			}
			return uint64(t)
		},
	}
}

// Pause blocks all new peer sessions until ResumeAfter is called with a fresh
// verified map.
func (a *Admission) Pause() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.paused = true
	a.mu.Unlock()
}

// ResumeAfter unpauses admission for the given verified map version and
// installs its expiry deadlines.
func (a *Admission) ResumeAfter(version uint64, policyNotAfter, ownNotAfter *uint64, peerNotAfter map[wire.NodeID]uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.paused = false
	a.version = version
	a.policyNotAfter = cloneUint64Ptr(policyNotAfter)
	a.ownNotAfter = cloneUint64Ptr(ownNotAfter)
	if len(peerNotAfter) > 0 {
		a.peerNotAfter = maps.Clone(peerNotAfter)
	} else {
		a.peerNotAfter = nil
	}
	a.mu.Unlock()
}

// Check reports whether a new peer session with peer is currently permitted
// under the applied network map, returning a typed protocol error on refusal.
func (a *Admission) Check(applied *wire.Netmap, peer wire.NodeID) *wire.Error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if applied == nil || a.paused || a.version != applied.Version {
		return wire.Errorf(wire.CodeNetmapInvalid, "New peer sessions are paused until a verified network map arrives.")
	}
	return a.checkDeadlinesLocked(applied, peer)
}

// CheckStream reports whether a new stream on an existing peer connection is
// permitted under the last verified deadlines, ignoring the pause state and
// map version transitions.
func (a *Admission) CheckStream(applied *wire.Netmap, peer wire.NodeID) *wire.Error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.version == 0 {
		return nil
	}
	return a.checkDeadlinesLocked(applied, peer)
}

func (a *Admission) checkDeadlinesLocked(applied *wire.Netmap, peer wire.NodeID) *wire.Error {
	now := a.now()
	if a.policyNotAfter != nil && now >= *a.policyNotAfter {
		return wire.Errorf(wire.CodePolicyDenied, "The signed network policy expired.")
	}
	if a.ownNotAfter != nil && now >= *a.ownNotAfter {
		self := "self"
		if applied != nil {
			self = applied.Self.Short()
		}
		return wire.Errorf(wire.CodePolicyDenied, "The network-lock membership for node %s has expired.", self)
	}
	if until, ok := a.peerNotAfter[peer]; ok && now >= until {
		return wire.Errorf(wire.CodePolicyDenied, "The network-lock membership for node %s has expired.", peer.Short())
	}
	return nil
}

// PeerExpired reports whether the verified membership of a peer has expired.
func (a *Admission) PeerExpired(peer wire.NodeID) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.peerNotAfter[peer]
	return ok && a.now() >= until
}

// SetClock overrides the clock used by Check (intended for tests).
func (a *Admission) SetClock(fn func() uint64) {
	a.mu.Lock()
	a.now = fn
	a.mu.Unlock()
}

func cloneUint64Ptr(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}
