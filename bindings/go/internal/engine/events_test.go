package engine

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"latchet.dev/latchet/internal/session"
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

