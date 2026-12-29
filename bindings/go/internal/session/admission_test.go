package session

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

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

func TestLiveSessionStreamExpiryAndTimerEviction(t *testing.T) {
	f := newFabric(t)
	a := f.node()
	b := f.node()
	a.allow(b, access{in: []string{"tcp:80", "udp:53"}, out: []string{"tcp:80", "udp:53"}})
	b.allow(a, access{in: []string{"tcp:80", "udp:53"}, out: []string{"tcp:80", "udp:53"}})
	a.start()
	b.start()

	var now atomic.Uint64
	now.Store(1000)
	admA := NewAdmission()
	admA.SetClock(now.Load)
	a.SetAdmission(admA)
	peerExp := uint64(1010)
	admA.ResumeAfter(a.Netmap().Version, nil, nil, map[wire.NodeID]uint64{b.id.ID: peerExp})

	bTCP, err := b.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bTCP.Close() })
	bUDP, err := b.ListenUDP(53)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bUDP.Close() })
	aTCP, err := a.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aTCP.Close() })
	aUDP, err := a.ListenUDP(53)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aUDP.Close() })

	// Establish live QUIC connection with an open TCP stream and UDP association.
	ctx := context.Background()
	acceptedCh := make(chan *Incoming, 1)
	go func() {
		in, _ := bTCP.Accept(nil)
		acceptedCh <- in
	}()
	client, werr := a.DialTCP(ctx, b.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("initial DialTCP failed: %v", werr)
	}
	server := <-acceptedCh
	if server == nil {
		t.Fatal("initial TCP accept returned nil")
	}
	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(server.Stream, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("initial TCP echo failed: %q err=%v", buf, err)
	}

	udpAccepted := make(chan IncomingUDP, 1)
	go func() {
		in, _ := bUDP.Accept()
		udpAccepted <- in
	}()
	assoc, werr := a.DialUDP(ctx, b.id.ID, 53)
	if werr != nil {
		t.Fatalf("initial DialUDP failed: %v", werr)
	}
	defer assoc.Close()
	if inUDP := <-udpAccepted; inUDP.Association != nil {
		defer inUDP.Association.Close()
	}

	// Advance clock to peer expiry without applying any new netmap.
	now.Store(peerExp)
	admA.SetClock(now.Load)

	// 1. Outbound TCP and UDP dials on the live QUIC connection fail immediately.
	if _, werr := a.DialTCP(ctx, b.id.ID, 80, true); werr == nil || werr.Code != wire.CodePolicyDenied {
		t.Fatalf("expected outbound DialTCP to fail with policy_denied after expiry, got %v", werr)
	}
	if _, werr := a.DialUDP(ctx, b.id.ID, 53); werr == nil || werr.Code != wire.CodePolicyDenied {
		t.Fatalf("expected outbound DialUDP to fail with policy_denied after expiry, got %v", werr)
	}

	// 2. Inbound TCP and UDP streams opened by b on the live QUIC connection are reset by a.
	shortCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if s, werr := b.DialTCP(shortCtx, a.id.ID, 80, true); werr == nil {
		s.Close()
		t.Fatal("expected inbound TCP stream on expired peer connection to be rejected")
	}
	if u, werr := b.DialUDP(shortCtx, a.id.ID, 53); werr == nil {
		u.Close()
		t.Fatal("expected inbound UDP stream on expired peer connection to be rejected")
	}

	// 3. Within departedGrace (1500 ms + small slack), the single expiry timer
	//    evicts and closes the expired QUIC connection and its open stream.
	deadline := time.Now().Add(departedGrace + 800*time.Millisecond)
	for {
		_, _, connected := a.Peer(b.id.ID)
		_, writeErr := client.Write([]byte("x"))
		if !connected && writeErr != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expired connection not evicted within grace window (connected=%v writeErr=%v)", connected, writeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPausedAdmissionPreservesSessionUntilExpiryAndRevokeAllClosesImmediately(t *testing.T) {
	f := newFabric(t)
	a := f.node()
	b := f.node()
	c := f.node()
	a.allow(b, access{in: []string{"tcp:80"}, out: []string{"tcp:80"}})
	b.allow(a, access{in: []string{"tcp:80"}, out: []string{"tcp:80"}})
	c.allow(a, access{in: []string{"tcp:80"}, out: []string{"tcp:80"}})
	a.start()
	b.start()
	c.start()

	var now atomic.Uint64
	now.Store(1000)
	admA := NewAdmission()
	admA.SetClock(now.Load)
	a.SetAdmission(admA)
	policyExp := uint64(2000)
	admA.ResumeAfter(a.Netmap().Version, &policyExp, nil, nil)

	b.echo(80)
	ctx := context.Background()
	stream, werr := a.DialTCP(ctx, b.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("DialTCP failed: %v", werr)
	}
	defer stream.Close()

	// Simulating an unverified/forged/rolled-back map pauses new handshakes and
	// streams while keeping established verified connections alive.
	admA.Pause()
	if _, _, connected := a.Peer(b.id.ID); !connected {
		t.Fatal("established connection closed when admission was paused")
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("established stream write failed while paused: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("established stream read failed while paused: %q err=%v", buf, err)
	}
	if _, werr := a.DialTCP(ctx, b.id.ID, 80, true); werr == nil || werr.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected new stream on live conn to fail with netmap_invalid while paused, got %v", werr)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if s, werr := c.DialTCP(shortCtx, a.id.ID, 80, true); werr == nil {
		s.Close()
		t.Fatal("expected new inbound handshake to fail while paused")
	}

	// Simulating a verified OwnMembershipRevoked or PolicyExpired rejection
	// immediately tears down all live peer QUIC connections and revokes streams.
	a.RevokeAll()
	if _, _, connected := a.Peer(b.id.ID); connected {
		t.Fatal("expected RevokeAll to close active peer connection immediately")
	}
	if _, err := stream.Write([]byte("after")); err == nil {
		t.Fatal("expected RevokeAll to revoke active stream immediately")
	}
}
