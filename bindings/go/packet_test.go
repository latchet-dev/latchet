//go:build latchet_packet

package latchet

import (
	"errors"
	"testing"
)

// The packet variant links and reports a caller mistake as an error. What
// needs a live node is covered by the packet scenario of the lab.
func TestPacketCallsRejectAnUnknownNode(t *testing.T) {
	node := &Node{handle: unknownHandle}
	_, err := node.AttachPacket(func([]byte) bool { return true })
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
	if _, err := node.PacketConfig(); !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
	if _, err := node.AttachPacket(nil); err == nil {
		t.Fatal("a nil writer was accepted")
	}

	// A detached or unknown interface takes no input, and detaching it again
	// is a no-op.
	stale := &PacketInterface{handle: unknownHandle}
	if err := stale.Input(make([]byte, 20)); err == nil {
		t.Fatal("input on an unknown interface succeeded")
	}
}
