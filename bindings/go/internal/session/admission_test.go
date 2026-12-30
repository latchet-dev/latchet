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

func TestLiveSessionStreamExpiryLeavesOpenStreamsRunning(t *testing.T) {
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
	defer client.Close()
	server := <-acceptedCh
	if server == nil {
		t.Fatal("initial TCP accept returned nil")
	}
	defer server.Stream.Close()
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
	inUDP := <-udpAccepted
	if inUDP.Association == nil {
		t.Fatal("initial UDP accept returned nil")
	}
	defer inUDP.Association.Close()
	if err := assoc.Send([]byte("d1")); err != nil {
		t.Fatal(err)
	}
	if got, err := inUDP.Association.Receive(time.After(time.Second)); err != nil || string(got) != "d1" {
		t.Fatalf("initial UDP recv failed: %q err=%v", got, err)
	}

	// Advance clock to peer expiry without applying any new netmap.
	now.Store(peerExp)

	// 1. Outbound TCP and UDP dials on the live QUIC connection fail immediately.
	if _, werr := a.DialTCP(ctx, b.id.ID, 80, true); werr == nil || werr.Code != wire.CodePolicyDenied {
		t.Fatalf("expected outbound DialTCP to fail with policy_denied after expiry, got %v", werr)
	}
	if _, werr := a.DialUDP(ctx, b.id.ID, 53); werr == nil || werr.Code != wire.CodePolicyDenied {
		t.Fatalf("expected outbound DialUDP to fail with policy_denied after expiry, got %v", werr)
	}

	// 2. The QUIC connection stays live, while inbound TCP and UDP streams opened
	//    by b on the existing connection are reset by a's handle().
	if _, _, connected := a.Peer(b.id.ID); !connected {
		t.Fatal("live connection closed after deadline")
	}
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

	// 3. Peer PING on the existing connection still succeeds.
	if werr := b.Ping(shortCtx, a.id.ID); werr != nil {
		t.Fatalf("expected peer PING on existing connection to succeed after deadline, got %v", werr)
	}

	// 4. Already-open TCP stream and UDP association continue running to their end.
	if _, err := client.Write([]byte("go")); err != nil {
		t.Fatalf("open TCP write after expiry failed: %v", err)
	}
	if _, err := io.ReadFull(server.Stream, buf); err != nil || string(buf) != "go" {
		t.Fatalf("open TCP read after expiry failed: %q err=%v", buf, err)
	}
	if err := inUDP.Association.Send([]byte("d2")); err != nil {
		t.Fatalf("open UDP send after expiry failed: %v", err)
	}
	if got, err := assoc.Receive(time.After(500 * time.Millisecond)); err != nil || string(got) != "d2" {
		t.Fatalf("open UDP recv after expiry failed: %q err=%v", got, err)
	}
}

func TestStreamChecksIgnoreVersionMismatchAndPauseWhileNewSessionsEnforceThem(t *testing.T) {
	f := newFabric(t)
	a := f.node()
	b := f.node()
	c := f.node()
	d := f.node()
	a.allow(b, access{in: []string{"tcp:80", "udp:53"}, out: []string{"tcp:80", "udp:53"}})
	b.allow(a, access{in: []string{"tcp:80", "udp:53"}, out: []string{"tcp:80", "udp:53"}})
	c.allow(a, access{in: []string{"tcp:80"}, out: []string{"tcp:80"}})
	d.allow(b, access{in: []string{"tcp:80"}, out: []string{"tcp:80"}})
	a.start()
	b.start()
	c.start()
	d.start()

	var now atomic.Uint64
	now.Store(1000)
	admA := NewAdmission()
	admA.SetClock(now.Load)
	a.SetAdmission(admA)
	policyExp := uint64(2000)
	admA.ResumeAfter(a.Netmap().Version, &policyExp, nil, nil)

	admD := NewAdmission()
	admD.SetClock(now.Load)
	d.SetAdmission(admD)
	admD.ResumeAfter(d.Netmap().Version+1, &policyExp, nil, nil)

	b.echo(80)
	a.echo(80)
	bUDP, err := b.ListenUDP(53)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bUDP.Close() })

	ctx := context.Background()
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
	inUDP := <-udpAccepted
	if inUDP.Association == nil {
		t.Fatal("initial UDP accept returned nil")
	}
	defer inUDP.Association.Close()

	// 1. Simulate map update in flight: verified version is ahead of applied version.
	//    New streams on the existing connection must succeed; new connections fail.
	admA.ResumeAfter(a.Netmap().Version+1, &policyExp, nil, nil)
	s1, werr := a.DialTCP(ctx, b.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("outbound stream during version mismatch failed: %v", werr)
	}
	s1.Close()
	s2, werr := b.DialTCP(ctx, a.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("inbound stream during version mismatch failed: %v", werr)
	}
	s2.Close()
	if _, werr := d.DialTCP(ctx, b.id.ID, 80, true); werr == nil || werr.Code != wire.CodeNetmapInvalid {
		t.Fatalf("expected new outbound connection during version mismatch to fail with netmap_invalid, got %v", werr)
	}

	// 2. Simulate a rejected map calling Pause() while deadlines have not expired.
	//    New streams on the existing connection, open UDP datagrams, and peer PING
	//    all keep working; new connections to c remain refused.
	admA.Pause()
	s3, werr := a.DialTCP(ctx, b.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("outbound stream while paused before deadline failed: %v", werr)
	}
	defer s3.Close()
	s4, werr := b.DialTCP(ctx, a.id.ID, 80, true)
	if werr != nil {
		t.Fatalf("inbound stream while paused before deadline failed: %v", werr)
	}
	s4.Close()

	shortCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := inUDP.Association.Send([]byte("u1")); err != nil {
		t.Fatalf("UDP send while paused failed: %v", err)
	}
	if got, err := assoc.Receive(time.After(500 * time.Millisecond)); err != nil || string(got) != "u1" {
		t.Fatalf("open UDP association stopped receiving after Pause(): %q err=%v", got, err)
	}
	if werr := b.Ping(shortCtx, a.id.ID); werr != nil {
		t.Fatalf("peer PING failed after Pause(): %v", werr)
	}
	if s, werr := c.DialTCP(shortCtx, a.id.ID, 80, true); werr == nil {
		s.Close()
		t.Fatal("expected new inbound handshake from c to fail while paused")
	}

	// 3. Once the last verified deadline passes while still paused, new streams
	//    are refused while already-open streams continue.
	now.Store(policyExp)
	if _, werr := a.DialTCP(ctx, b.id.ID, 80, true); werr == nil || werr.Code != wire.CodePolicyDenied {
		t.Fatalf("expected outbound stream after deadline while paused to fail with policy_denied, got %v", werr)
	}
	if s, werr := b.DialTCP(shortCtx, a.id.ID, 80, true); werr == nil {
		s.Close()
		t.Fatal("expected inbound stream after deadline while paused to fail")
	}
	if _, err := s3.Write([]byte("ok")); err != nil {
		t.Fatalf("already-open stream write failed after deadline: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s3, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("already-open stream read failed after deadline: %q err=%v", buf, err)
	}
}

func TestRouterWithExpiredMembershipIsPassedOver(t *testing.T) {
	f := newFabric(t)
	client, first, second := f.node(), f.node(), f.node()
	for _, router := range []*member{first, second} {
		router.allow(client, access{})
		client.allow(router, access{})
		router.start()
	}
	client.routes = []any{map[string]any{"name": "lan", "via": first.id.ID.String(), "standby": []any{second.id.ID.String()},
		"targets": []any{"10.1.0.0/16"}, "ports": []any{"tcp:80"}}}
	client.start()

	admission := NewAdmission()
	admission.SetClock(func() uint64 { return 1000 })
	client.SetAdmission(admission)
	admission.ResumeAfter(client.Netmap().Version, nil, nil, map[wire.NodeID]uint64{first.id.ID: 999})
	target, _ := wire.ParseViaTarget("10.1.0.5")

	// The second router does not serve routes, and says so: it was asked.
	_, err := client.DialTCPVia(context.Background(), first.id.ID, target, 80)
	expect(t, err, wire.CodePortNotPublished)

	// An expired policy concerns every router.
	policy := uint64(999)
	admission.ResumeAfter(client.Netmap().Version, &policy, nil, nil)
	_, err = client.DialTCPVia(context.Background(), first.id.ID, target, 80)
	expect(t, err, wire.CodePolicyDenied)
}
