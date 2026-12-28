package session

import (
	"maps"
	"sync"
	"time"

	"latchet.dev/latchet/internal/wire"
)

// Admission gates new inbound and outbound peer sessions for a locked network.
// Existing sessions remain alive on the last verified map while new sessions
// are blocked whenever a map was rejected or when the active signed policy,
// this node's membership, or the peer's membership has expired.
type Admission struct {
	mu             sync.Mutex
	paused         bool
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

// ResumeAfter unpauses admission and installs the expiry deadlines from the
// latest verified map.
func (a *Admission) ResumeAfter(policyNotAfter, ownNotAfter *uint64, peerNotAfter map[wire.NodeID]uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.paused = false
	a.policyNotAfter = cloneUint64Ptr(policyNotAfter)
	a.ownNotAfter = cloneUint64Ptr(ownNotAfter)
	if len(peerNotAfter) > 0 {
		a.peerNotAfter = maps.Clone(peerNotAfter)
	} else {
		a.peerNotAfter = nil
	}
	a.mu.Unlock()
}

// Check reports whether a new peer session with peer is currently permitted.
func (a *Admission) Check(peer wire.NodeID) bool {
	if a == nil {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.paused {
		return false
	}
	now := a.now()
	if a.policyNotAfter != nil && now >= *a.policyNotAfter {
		return false
	}
	if a.ownNotAfter != nil && now >= *a.ownNotAfter {
		return false
	}
	if until, ok := a.peerNotAfter[peer]; ok && now >= until {
		return false
	}
	return true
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
