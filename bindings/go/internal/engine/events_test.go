package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"latchet.dev/latchet/internal/egress"
	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

func TestEventStreamReceiveLagTimeoutAndCloseWakeup(t *testing.T) {
	node := &Node{}
	stream := node.SubscribeEvents()

	// Idle wait respects context deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, ended, err := stream.Next(ctx); err == nil || ended {
		t.Fatalf("expected timeout error on idle stream, got ended=%v err=%v", ended, err)
	}

	// Normal event delivery.
	node.emitNetmapEvent(7)
	payload, ended, err := stream.Next(context.Background())
	if err != nil || ended {
		t.Fatalf("expected event, got ended=%v err=%v", ended, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if parsed["kind"] != "netmap" || parsed["version"] != float64(7) {
		t.Fatalf("unexpected event %v", parsed)
	}

	// Overflow bounded queue to verify lag reporting.
	for i := 0; i < eventStreamCapacity+3; i++ {
		node.emitNetmapEvent(uint64(i))
	}
	payload, ended, err = stream.Next(context.Background())
	if err != nil || ended {
		t.Fatalf("expected lagged event, got ended=%v err=%v", ended, err)
	}
	parsed = nil
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		t.Fatalf("unmarshal lagged event: %v", err)
	}
	if parsed["kind"] != "lagged" || parsed["missed"] != float64(3) {
		t.Fatalf("expected lagged missed=3, got %v", parsed)
	}
	// Drain remaining buffered events.
	for i := 0; i < eventStreamCapacity; i++ {
		if _, ended, err := stream.Next(context.Background()); err != nil || ended {
			t.Fatalf("drain %d failed: ended=%v err=%v", i, ended, err)
		}
	}

	// Concurrent Close wakes a blocked Next immediately.
	done := make(chan bool, 1)
	go func() {
		_, ended, err := stream.Next(context.Background())
		done <- (err == nil && ended)
	}()
	time.Sleep(25 * time.Millisecond)
	stream.Close()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("expected ended=true and err=nil after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake waiting Next call")
	}
}

func TestEventStreamEmitsAllParityKindsAndDrainsOnFinish(t *testing.T) {
	node := &Node{}
	stream := node.SubscribeEvents()

	var peer wire.NodeID
	peer[0] = 0xab
	port := uint16(5353)

	node.emitNetmapEvent(3)
	node.emitNetmapRejectedEvent(wire.Errorf(wire.CodeNetmapInvalid, "bad map"))
	node.emitControlEvent(State{Name: Registered})
	node.emitPathEvent(peer, "direct", 12, "")
	node.emitConnectionEvent(session.Event{Peer: peer, Proto: wire.TCP, Port: 443, Result: session.Allowed, Time: 100})
	node.emitUdpDropEvent(session.DropReceive, &peer, &port, 101)
	node.emitIngressEvent("web", "198.51.100.1", peer, 8080, session.Allowed, 102)
	node.emitShutdownIncompleteEvent(1024, 2)
	node.emitControlEvent(State{Name: Stopped})
	node.finishEventStreams()

	wantKinds := []string{
		"netmap",
		"netmap_rejected",
		"control",
		"path",
		"connection",
		"udp_drop",
		"ingress",
		"shutdown_incomplete",
		"control",
	}
	for i, want := range wantKinds {
		payload, ended, err := stream.Next(context.Background())
		if err != nil || ended {
			t.Fatalf("event %d (%s): ended=%v err=%v", i, want, ended, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
			t.Fatalf("event %d unmarshal: %v", i, err)
		}
		if parsed["kind"] != want {
			t.Fatalf("event %d: got kind=%v, want %s (%s)", i, parsed["kind"], want, payload)
		}
		if want == "connection" && parsed["proto"] != "tcp" {
			t.Fatalf("connection event: proto=%q", parsed["proto"])
		}
		if i == len(wantKinds)-1 && parsed["state"] != Stopped {
			t.Fatalf("final control event: got state=%v, want %s", parsed["state"], Stopped)
		}
	}

	// After draining all unread events including stopped, Next reports ended=true.
	_, ended, err := stream.Next(context.Background())
	if err != nil || !ended {
		t.Fatalf("expected ended=true after draining finished stream, got ended=%v err=%v", ended, err)
	}
}

func TestEmitPathEventIncludesFallbackReasonOnlyWhenRelayed(t *testing.T) {
	node := &Node{}
	stream := node.SubscribeEvents()

	var peer wire.NodeID
	peer[0] = 0xcd

	node.emitPathEvent(peer, "direct", 5, "")
	node.emitPathEvent(peer, "relay-tcp:r1", 25, "udp_blocked")
	node.emitPathEvent(peer, "", 0, "initial_probing")

	// Direct path must omit fallback_reason.
	payload, ended, err := stream.Next(context.Background())
	if err != nil || ended {
		t.Fatalf("direct event: ended=%v err=%v", ended, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		t.Fatalf("unmarshal direct: %v", err)
	}
	if _, exists := parsed["fallback_reason"]; exists {
		t.Fatalf("direct path event must omit fallback_reason, got %s", payload)
	}

	// Relayed path must include fallback_reason.
	payload, ended, err = stream.Next(context.Background())
	if err != nil || ended {
		t.Fatalf("relayed event: ended=%v err=%v", ended, err)
	}
	parsed = nil
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		t.Fatalf("unmarshal relayed: %v", err)
	}
	if parsed["path"] != "relay-tcp:r1" || parsed["fallback_reason"] != "udp_blocked" {
		t.Fatalf("unexpected relayed path event: %s", payload)
	}

	// Empty path must omit fallback_reason.
	payload, ended, err = stream.Next(context.Background())
	if err != nil || ended {
		t.Fatalf("empty path event: ended=%v err=%v", ended, err)
	}
	parsed = nil
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		t.Fatalf("unmarshal empty path: %v", err)
	}
	if _, exists := parsed["fallback_reason"]; exists {
		t.Fatalf("empty path event must omit fallback_reason, got %s", payload)
	}
}

type dropConn struct {
	conn net.PacketConn
	drop *atomic.Bool
}

func (c *dropConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.conn.ReadFrom(p) }
func (c *dropConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop != nil && c.drop.Load() {
		return len(p), nil
	}
	return c.conn.WriteTo(p, addr)
}
func (c *dropConn) Close() error                       { return c.conn.Close() }
func (c *dropConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *dropConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *dropConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *dropConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type testDirectory struct {
	mu    sync.Mutex
	nodes map[wire.NodeID]net.Addr
}

type testLoopbackPath struct {
	dir  *testDirectory
	conn net.PacketConn
}

func (p *testLoopbackPath) PacketConn() net.PacketConn    { return p.conn }
func (p *testLoopbackPath) Update(*wire.Netmap)           {}
func (p *testLoopbackPath) Opened(wire.NodeID) (_ func()) { return func() {} }
func (p *testLoopbackPath) Addr(peer wire.NodeID) net.Addr {
	p.dir.mu.Lock()
	defer p.dir.mu.Unlock()
	return p.dir.nodes[peer]
}
func (p *testLoopbackPath) PeerOf(addr net.Addr) (wire.NodeID, bool) {
	p.dir.mu.Lock()
	defer p.dir.mu.Unlock()
	for id, at := range p.dir.nodes {
		if at.String() == addr.String() {
			return id, true
		}
	}
	return wire.NodeID{}, false
}

func newTestIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func buildTestNetmap(t *testing.T, selfID wire.NodeID, peers []map[string]any, names []map[string]any) *wire.Netmap {
	t.Helper()
	network := wire.NetworkID{1, 2, 3}
	ticket, _ := json.Marshal(map[string]any{"node": selfID.String(), "net": network.String(), "exp": 2_000_000_000})
	data := map[string]any{
		"version":      1,
		"network":      map[string]any{"id": network.String(), "suffix": "latchet.internal"},
		"self":         map[string]any{"key": selfID.String(), "name": "me", "ip6": wire.NodeIP6(network, selfID).String(), "tags": []any{}, "expires_at": nil},
		"peers":        peers,
		"relays":       []any{},
		"endpoints":    []any{},
		"server_time":  1_900_000_000,
		"relay_ticket": map[string]any{"payload": wire.EncodeBase64(ticket), "sig": wire.EncodeBase64(make([]byte, 64))},
	}
	if len(names) > 0 {
		data["names"] = names
	}
	document, _ := json.Marshal(map[string]any{"event": "netmap", "data": data})
	message, err := wire.DecodeMessage(document)
	if err != nil || message.Invalid {
		t.Fatalf("invalid test netmap: %v\n%s", err, document)
	}
	return message.Event.(*wire.Netmap)
}

func newTestLoopbackPair(t *testing.T, serverName string, services []map[string]any, customName string) (serverSess, clientSess *session.Session, serverID, clientID *identity.Identity, drop *atomic.Bool, clientNetmap *wire.Netmap) {
	t.Helper()
	serverID = newTestIdentity(t)
	clientID = newTestIdentity(t)
	network := wire.NetworkID{1, 2, 3}

	dir := &testDirectory{nodes: map[wire.NodeID]net.Addr{}}
	serverSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		serverSock.Close()
		t.Fatal(err)
	}
	dir.nodes[serverID.ID] = serverSock.LocalAddr()
	dir.nodes[clientID.ID] = clientSock.LocalAddr()

	drop = &atomic.Bool{}
	serverPath := &testLoopbackPath{dir: dir, conn: &dropConn{conn: serverSock, drop: drop}}
	clientPath := &testLoopbackPath{dir: dir, conn: &dropConn{conn: clientSock, drop: drop}}

	serverNetmap := buildTestNetmap(t, serverID.ID, []map[string]any{
		{
			"key": clientID.ID.String(), "name": "client", "ip6": wire.NodeIP6(network, clientID.ID).String(),
			"tags": []any{}, "online": true, "home_relay": nil, "endpoints": []any{}, "services": []any{},
			"allow_in": []string{"*"}, "allow_out": []string{"*"},
		},
	}, nil)

	var names []map[string]any
	if customName != "" {
		names = []map[string]any{
			{"name": customName, "targets": []map[string]any{{"kind": "node", "key": serverID.ID.String()}}},
		}
	}
	svcList := make([]any, 0, len(services))
	for _, s := range services {
		svcList = append(svcList, s)
	}
	clientNetmap = buildTestNetmap(t, clientID.ID, []map[string]any{
		{
			"key": serverID.ID.String(), "name": serverName, "ip6": wire.NodeIP6(network, serverID.ID).String(),
			"tags": []any{}, "online": true, "home_relay": nil, "endpoints": []any{}, "services": svcList,
			"allow_in": []string{"*"}, "allow_out": []string{"*"},
		},
	}, names)

	serverSess = session.New(serverID, func(session.Event) {})
	if err := serverSess.Start(serverPath, serverNetmap); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		serverSess.Shutdown(time.Second)
		serverSock.Close()
	})

	clientSess = session.New(clientID, func(session.Event) {})
	if err := clientSess.Start(clientPath, clientNetmap); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clientSess.Shutdown(time.Second)
		clientSock.Close()
	})
	return serverSess, clientSess, serverID, clientID, drop, clientNetmap
}

func TestEngineShutdownIncompleteReportsUndeliveredBytes(t *testing.T) {
	serverSess, clientSess, serverID, clientID, drop, _ := newTestLoopbackPair(t, "svc", []map[string]any{{"proto": "tcp", "port": 80}}, "")

	listener, err := serverSess.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	dir, ferr := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if ferr != nil {
		t.Fatal(ferr)
	}
	ctx, stop := context.WithCancel(context.Background())
	node := &Node{
		config:   Config{ShutdownTimeout: 50 * time.Millisecond},
		identity: clientID,
		dir:      dir,
		session:  clientSess,
		changed:  make(chan struct{}),
		ctx:      ctx,
		stop:     stop,
		stopped:  make(chan struct{}),
	}
	events := node.SubscribeEvents()

	stream, err := clientSess.DialTCP(ctx, serverID.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	in, err := listener.Accept(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Stream.Close()

	// Drop all packets before writing so the peer never acknowledges the FIN.
	drop.Store(true)
	payload := bytes.Repeat([]byte("x"), 4096)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseWrite()

	node.Shutdown()

	var found map[string]any
	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		raw, ended, err := events.Next(readCtx)
		if err != nil {
			t.Fatalf("reading events: %v", err)
		}
		if ended {
			break
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			t.Fatalf("unmarshal event: %v", err)
		}
		if ev["kind"] == "shutdown_incomplete" {
			found = ev
		}
	}
	if found == nil {
		t.Fatal("expected shutdown_incomplete event from engine.Node.Shutdown")
	}
	if found["streams"] != float64(1) {
		t.Fatalf("shutdown_incomplete streams = %v, want 1", found["streams"])
	}
	if got, ok := found["undelivered_bytes"].(float64); !ok || uint64(got) != uint64(len(payload)) {
		t.Fatalf("shutdown_incomplete undelivered_bytes = %v, want %d", found["undelivered_bytes"], len(payload))
	}
}

func TestEngineStartNetworkWiresUDPBlockedAndUDPDropPeerPort(t *testing.T) {
	localID := newTestIdentity(t)
	remoteID := newTestIdentity(t)

	dir, ferr := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if ferr != nil {
		t.Fatal(ferr)
	}
	ctx, stop := context.WithCancel(context.Background())
	node := &Node{
		identity: localID,
		dir:      dir,
		proxy:    &egress.Proxy{},
		events:   make(chan session.Event, 8),
		kick:     make(chan struct{}, 1),
		changed:  make(chan struct{}),
		ctx:      ctx,
		stop:     stop,
		stopped:  make(chan struct{}),
		netmap: &wire.Netmap{
			Version: 1,
			Suffix:  "latchet.internal",
			Peers: []wire.Peer{
				{Key: remoteID.ID, Name: "remote", HomeRelay: "r1"},
			},
		},
	}
	events := node.SubscribeEvents()

	if err := node.startNetwork(); err != nil {
		t.Fatalf("startNetwork: %v", err)
	}
	defer node.Shutdown()

	// 1. Proxy configured => engine path event reports fallback_reason = "udp_blocked".
	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, ended, err := events.Next(readCtx)
	if err != nil || ended {
		t.Fatalf("waiting for udp_blocked path event: ended=%v err=%v", ended, err)
	}
	var pathEv map[string]any
	if err := json.Unmarshal([]byte(raw), &pathEv); err != nil {
		t.Fatalf("unmarshal path event: %v", err)
	}
	if pathEv["kind"] != "path" || pathEv["peer"] != remoteID.ID.String() ||
		pathEv["path"] != "relay:r1" || pathEv["fallback_reason"] != "udp_blocked" {
		t.Fatalf("unexpected path event: %s", raw)
	}

	// 2. Full replica UDPSocket queue through startNetwork's SetOnDrop wiring reports peer and port.
	sock := &UDPSocket{
		node:     node,
		target:   "svc",
		port:     5353,
		incoming: make(chan []byte, 1),
		outgoing: make(chan []byte, 1),
		done:     make(chan struct{}),
	}
	peerCopy := remoteID.ID
	sock.peer.Store(&peerCopy)

	if err := sock.Send([]byte("first")); err != nil {
		t.Fatalf("first send: %v", err)
	}
	// Second send overflows the replica outgoing queue and must emit udp_drop with peer and port.
	if err := sock.Send([]byte("second")); err != nil {
		t.Fatalf("second send: %v", err)
	}

	raw, ended, err = events.Next(readCtx)
	if err != nil || ended {
		t.Fatalf("waiting for udp_drop event: ended=%v err=%v", ended, err)
	}
	var dropEv map[string]any
	if err := json.Unmarshal([]byte(raw), &dropEv); err != nil {
		t.Fatalf("unmarshal udp_drop event: %v", err)
	}
	if dropEv["kind"] != "udp_drop" || dropEv["reason"] != "udp_send_dropped" ||
		dropEv["peer"] != remoteID.ID.String() || dropEv["port"] != float64(5353) {
		t.Fatalf("unexpected udp_drop event from full replica queue: %s", raw)
	}
}

func TestDialPassesAReplicaWhoseMembershipExpired(t *testing.T) {
	services := []map[string]any{{"proto": "tcp", "port": 80}}
	serverSess, clientSess, serverID, clientID, _, _ := newTestLoopbackPair(t, "replica-2", services, "")
	listener, err := serverSess.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	expired := newTestIdentity(t).ID
	var peers, targets []map[string]any
	for i, key := range []wire.NodeID{expired, serverID.ID} {
		peers = append(peers, map[string]any{
			"key": key.String(), "name": []string{"replica-1", "replica-2"}[i], "ip6": wire.NodeIP6(wire.NetworkID{1, 2, 3}, key).String(),
			"tags": []any{}, "online": true, "home_relay": nil, "endpoints": []any{}, "services": services,
			"allow_in": []string{"*"}, "allow_out": []string{"*"},
		})
		targets = append(targets, map[string]any{"kind": "node", "key": key.String()})
	}
	slices.SortFunc(targets, func(a, b map[string]any) int { return strings.Compare(a["key"].(string), b["key"].(string)) })
	netmap := buildTestNetmap(t, clientID.ID, peers, []map[string]any{{"name": "svc.latchet.internal", "targets": targets}})
	netmap.Version = 2
	clientSess.Apply(netmap)

	admission := session.NewAdmission()
	admission.SetClock(func() uint64 { return 1000 })
	clientSess.SetAdmission(admission)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	node := &Node{identity: clientID, session: clientSess, netmap: netmap, admission: admission, ctx: ctx, stop: stop}

	// Whichever replica is first in turn, both dials reach the one that is left.
	admission.ResumeAfter(2, nil, nil, map[wire.NodeID]uint64{expired: 999})
	for range 2 {
		node.replicas.resting = nil
		stream, derr := node.Dial(ctx, "svc", 80)
		if derr != nil {
			t.Fatalf("dial: %v", derr)
		}
		stream.Close()
	}

	// This node's own expired membership concerns every replica.
	own := uint64(999)
	admission.ResumeAfter(2, nil, &own, nil)
	if _, derr := node.Dial(ctx, "svc", 80); derr == nil || derr.Code != wire.CodePolicyDenied {
		t.Fatalf("own expired membership: got %v", derr)
	}
}

// The peer must not take the first bytes of a request for all of it.
func TestAProxyThatStopsDuringTheSetupBreaksTheTunnelOff(t *testing.T) {
	serverSess, clientSess, _, clientID, _, netmap := newTestLoopbackPair(t, "svc", []map[string]any{{"proto": "tcp", "port": 80}}, "")
	listener, err := serverSess.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	node := &Node{identity: clientID, session: clientSess, netmap: netmap, admission: session.NewAdmission(), ctx: t.Context()}
	program, client := tcpPair(t)
	head := connectHead("svc:80", testToken+":"+testToken)
	if _, err := io.WriteString(program, head+"half"); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = program.Read(make([]byte, 64))
	}()
	node.serveProxy(client, testToken, func() bool {
		// The peer has the bytes by the time the node stops.
		time.Sleep(200 * time.Millisecond)
		return false
	})
	in, failure := listener.Accept(nil)
	if failure != nil {
		t.Fatal(failure)
	}
	defer in.Stream.Close()
	if got, err := io.ReadAll(in.Stream); err == nil {
		t.Fatalf("%q looks complete", got)
	}
}

func TestEngineReplicaDialUDPDropReportsPeerAndPort(t *testing.T) {
	serverSess, clientSess, serverID, clientID, _, netmap := newTestLoopbackPair(t, "replica-1", []map[string]any{{"proto": "udp", "port": 5353}}, "svc.latchet.internal")

	listener, err := serverSess.ListenUDP(5353)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	dir, ferr := statedir.Open(filepath.Join(t.TempDir(), "state"))
	if ferr != nil {
		t.Fatal(ferr)
	}
	ctx, stop := context.WithCancel(context.Background())
	node := &Node{
		identity: clientID,
		dir:      dir,
		session:  clientSess,
		netmap:   netmap,
		changed:  make(chan struct{}),
		ctx:      ctx,
		stop:     stop,
		stopped:  make(chan struct{}),
	}
	clientSess.SetOnDrop(func(reason session.Drop, peer *wire.NodeID, port *uint16) {
		node.emitUdpDropEvent(reason, peer, port, 1700000000)
	})
	events := node.SubscribeEvents()

	sock, derr := node.DialUDP(ctx, "svc", 5353)
	if derr != nil {
		t.Fatalf("DialUDP replica: %v", derr)
	}
	defer node.Shutdown()
	defer sock.Close()

	if got := sock.currentPeer(); got == nil || *got != serverID.ID {
		t.Fatalf("replica UDPSocket currentPeer = %v, want %s", got, serverID.ID)
	}

	// Oversized datagram on the dialed replica UDPSocket must report peer and port.
	if serr := sock.Send(make([]byte, wire.MaxUDPPayload+1)); serr == nil {
		t.Fatal("expected frame_too_large error for oversized datagram")
	}

	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, ended, rerr := events.Next(readCtx)
	if rerr != nil || ended {
		t.Fatalf("waiting for replica udp_drop event: ended=%v err=%v", ended, rerr)
	}
	var dropEv map[string]any
	if err := json.Unmarshal([]byte(raw), &dropEv); err != nil {
		t.Fatalf("unmarshal udp_drop event: %v", err)
	}
	if dropEv["kind"] != "udp_drop" || dropEv["reason"] != "udp_send_dropped" ||
		dropEv["peer"] != serverID.ID.String() || dropEv["port"] != float64(5353) {
		t.Fatalf("unexpected replica udp_drop event: %s", raw)
	}
}

