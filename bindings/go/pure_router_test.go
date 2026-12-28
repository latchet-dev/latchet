//go:build !cgo || latchet_purego || !(linux || darwin) || !(amd64 || arm64 || riscv64)

package latchet

import (
	"context"
	"errors"
	"strings"
	"testing"

	"latchet.dev/latchet/internal/engine"
)

func TestPureGoRouterOptionReturnsUnsupported(t *testing.T) {
	_, err := Up(context.Background(), Options{
		Ephemeral: true,
		Router:    true,
	})
	var failure *Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error, got %v", err)
	}
	if failure.Code != "unsupported" {
		t.Fatalf("expected unsupported, got %q (%s)", failure.Code, failure.Message)
	}
	if !strings.Contains(strings.ToLower(failure.Hint), "cgo") {
		t.Fatalf("expected hint to mention cgo build, got %q", failure.Hint)
	}
}

func TestPureGoSetRouterReturnsUnsupported(t *testing.T) {
	handle := addHandle(&engine.Node{})
	defer takeHandle[*engine.Node](handle)
	node := &Node{handle: handle}

	if node.IsRouter() {
		t.Fatal("expected IsRouter() == false in pure-Go build")
	}
	if err := node.SetRouter(false); err != nil {
		t.Fatalf("expected SetRouter(false) to succeed, got %v", err)
	}
	err := node.SetRouter(true)
	var failure *Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error, got %v", err)
	}
	if failure.Code != "unsupported" {
		t.Fatalf("expected unsupported, got %q (%s)", failure.Code, failure.Message)
	}
	if !strings.Contains(strings.ToLower(failure.Hint), "cgo") {
		t.Fatalf("expected hint to mention cgo build, got %q", failure.Hint)
	}
}
