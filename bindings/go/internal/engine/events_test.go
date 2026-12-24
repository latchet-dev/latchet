package engine

import (
	"context"
	"encoding/json"
	"testing"
	"time"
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
