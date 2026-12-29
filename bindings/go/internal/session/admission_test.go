package session

import (
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func TestAdmissionGatingAndExpiry(t *testing.T) {
	selfKey := wire.NodeID{0x99}
	peerA := wire.NodeID{0x01}
	peerB := wire.NodeID{0x02}
	mapV1 := &wire.Netmap{Version: 1, Self: selfKey}
	mapV2 := &wire.Netmap{Version: 2, Self: selfKey}

	now := uint64(1000)
	adm := NewAdmission()
	adm.SetClock(func() uint64 { return now })

	// Starts paused until first verified map; returns netmap_invalid.
	if err := adm.Check(mapV1, peerA); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected paused Admission to return netmap_invalid, got %v", err)
	}

	policyExp := uint64(2000)
	ownExp := uint64(1500)
	peerAExp := uint64(1200)
	adm.ResumeAfter(1, &policyExp, &ownExp, map[wire.NodeID]uint64{peerA: peerAExp})

	if err := adm.Check(mapV1, peerA); err != nil {
		t.Fatalf("expected peerA admitted on v1, got %v", err)
	}
	if err := adm.Check(mapV1, peerB); err != nil {
		t.Fatalf("expected peerB admitted on v1, got %v", err)
	}

	// Mismatched map version is refused as netmap_invalid (not peer_unreachable).
	if err := adm.Check(mapV2, peerA); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected version mismatch to return netmap_invalid, got %v", err)
	}

	// Pause blocks all peers immediately with netmap_invalid.
	adm.Pause()
	if err := adm.Check(mapV1, peerA); err == nil || err.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected paused Admission to return netmap_invalid, got %v", err)
	}

	// Resume on v2 and test peerA expiry boundary (policy_denied).
	adm.ResumeAfter(2, &policyExp, &ownExp, map[wire.NodeID]uint64{peerA: peerAExp})
	now = 1199
	if err := adm.Check(mapV2, peerA); err != nil {
		t.Fatalf("expected peerA admitted at deadline-1, got %v", err)
	}
	now = 1200
	if err := adm.Check(mapV2, peerA); err == nil || err.Code != wire.CodePolicyDenied {
		t.Fatalf("expected peerA blocked with policy_denied at peer deadline, got %v", err)
	}
	if err := adm.Check(mapV2, peerB); err != nil {
		t.Fatalf("expected peerB still admitted when only peerA expired, got %v", err)
	}

	// Own membership expiry blocks all peers with policy_denied.
	now = 1500
	if err := adm.Check(mapV2, peerB); err == nil || err.Code != wire.CodePolicyDenied {
		t.Fatalf("expected peerB blocked with policy_denied at own deadline, got %v", err)
	}

	// Policy expiry blocks all peers with policy_denied even when own deadline is nil.
	adm.ResumeAfter(2, &policyExp, nil, nil)
	now = 1999
	if err := adm.Check(mapV2, peerB); err != nil {
		t.Fatalf("expected peerB admitted before policy deadline, got %v", err)
	}
	now = 2000
	if err := adm.Check(mapV2, peerB); err == nil || err.Code != wire.CodePolicyDenied {
		t.Fatalf("expected peerB blocked with policy_denied at policy deadline, got %v", err)
	}

	// Nil Admission (unlocked network) always permits.
	var nilAdm *Admission
	if err := nilAdm.Check(mapV2, peerA); err != nil {
		t.Fatalf("expected nil Admission to allow, got %v", err)
	}
}
