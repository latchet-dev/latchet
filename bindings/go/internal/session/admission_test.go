package session

import (
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func TestAdmissionGatingAndExpiry(t *testing.T) {
	peerA := wire.NodeID{0x01}
	peerB := wire.NodeID{0x02}

	now := uint64(1000)
	adm := NewAdmission()
	adm.SetClock(func() uint64 { return now })

	// Starts paused until first verified map.
	if adm.Check(peerA) {
		t.Fatal("expected new Admission to start paused")
	}

	policyExp := uint64(2000)
	ownExp := uint64(1500)
	peerAExp := uint64(1200)
	adm.ResumeAfter(&policyExp, &ownExp, map[wire.NodeID]uint64{peerA: peerAExp})

	if !adm.Check(peerA) || !adm.Check(peerB) {
		t.Fatal("expected both peers admitted before any deadline")
	}

	// Pause blocks all peers immediately.
	adm.Pause()
	if adm.Check(peerA) || adm.Check(peerB) {
		t.Fatal("expected paused Admission to block all peers")
	}

	// Resume and test peerA expiry boundary.
	adm.ResumeAfter(&policyExp, &ownExp, map[wire.NodeID]uint64{peerA: peerAExp})
	now = 1199
	if !adm.Check(peerA) {
		t.Fatal("expected peerA admitted at deadline-1")
	}
	now = 1200
	if adm.Check(peerA) {
		t.Fatal("expected peerA blocked at peer deadline")
	}
	if !adm.Check(peerB) {
		t.Fatal("expected peerB still admitted when only peerA expired")
	}

	// Own membership expiry blocks all peers.
	now = 1500
	if adm.Check(peerB) {
		t.Fatal("expected peerB blocked at own membership deadline")
	}

	// Policy expiry blocks all peers even when own deadline is nil.
	adm.ResumeAfter(&policyExp, nil, nil)
	now = 1999
	if !adm.Check(peerB) {
		t.Fatal("expected peerB admitted before policy deadline")
	}
	now = 2000
	if adm.Check(peerB) {
		t.Fatal("expected peerB blocked at policy deadline")
	}

	// Nil Admission (unlocked network) always permits.
	var nilAdm *Admission
	if !nilAdm.Check(peerA) {
		t.Fatal("expected nil Admission to allow")
	}
}
