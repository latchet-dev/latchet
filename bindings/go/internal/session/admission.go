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
	customClock    bool
	onUpdate       func()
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

func (a *Admission) setOnUpdate(fn func()) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.onUpdate = fn
	a.mu.Unlock()
}

// Pause blocks all new peer sessions until ResumeAfter is called with a fresh
// verified map. Verified deadlines remain intact so established sessions still
// expire on schedule.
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
	cb := a.onUpdate
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
}

// Check reports whether a new peer session or stream with peer is currently
// permitted under the applied network map, returning a typed protocol error on
// refusal.
func (a *Admission) Check(applied *wire.Netmap, peer wire.NodeID) *wire.Error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if applied == nil || a.paused || a.version != applied.Version {
		return wire.Errorf(wire.CodeNetmapInvalid, "New peer sessions are paused until a verified network map arrives.")
	}
	now := a.now()
	if a.policyNotAfter != nil && now >= *a.policyNotAfter {
		return wire.Errorf(wire.CodePolicyDenied, "The signed network policy expired.")
	}
	if a.ownNotAfter != nil && now >= *a.ownNotAfter {
		return wire.Errorf(wire.CodePolicyDenied, "The network-lock membership for node %s has expired.", applied.Self.Short())
	}
	if until, ok := a.peerNotAfter[peer]; ok && now >= until {
		return wire.Errorf(wire.CodePolicyDenied, "The network-lock membership for node %s has expired.", peer.Short())
	}
	return nil
}

// classifyDeadlines inspects verified deadlines (even while paused) for all
// currently connected peers, returning peers whose deadline has passed and the
// wait duration until the earliest remaining deadline.
func (a *Admission) classifyDeadlines(conns map[wire.NodeID]*conn) (expiredKeys []wire.NodeID, nextWait time.Duration, hasNext bool) {
	if a == nil || len(conns) == 0 {
		return nil, 0, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.version == 0 {
		return nil, 0, false
	}
	now := a.now()
	var global uint64
	hasGlobal := false
	if a.policyNotAfter != nil {
		global = *a.policyNotAfter
		hasGlobal = true
	}
	if a.ownNotAfter != nil && (!hasGlobal || *a.ownNotAfter < global) {
		global = *a.ownNotAfter
		hasGlobal = true
	}
	var earliest uint64
	for peer := range conns {
		deadline := global
		hasDeadline := hasGlobal
		if until, ok := a.peerNotAfter[peer]; ok && (!hasDeadline || until < deadline) {
			deadline = until
			hasDeadline = true
		}
		if !hasDeadline {
			continue
		}
		if now >= deadline {
			expiredKeys = append(expiredKeys, peer)
		} else if !hasNext || deadline < earliest {
			earliest = deadline
			hasNext = true
		}
	}
	if hasNext {
		if a.customClock {
			if cur := a.now(); cur >= earliest {
				nextWait = 0
			} else {
				nextWait = time.Duration(earliest-cur) * time.Second
			}
		} else {
			wait := time.Until(time.Unix(int64(earliest), 0))
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			nextWait = wait
		}
	}
	return expiredKeys, nextWait, hasNext
}

// SetClock overrides the clock used by Check and deadline scheduling (intended for tests).
func (a *Admission) SetClock(fn func() uint64) {
	a.mu.Lock()
	a.now = fn
	a.customClock = true
	cb := a.onUpdate
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func cloneUint64Ptr(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}
