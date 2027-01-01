package latchethttp

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"latchet.dev/latchet"
)

func TestTransportDisablesProxy(t *testing.T) {
	transport := Transport(nil)
	if transport.Proxy != nil {
		t.Fatal("expected Transport.Proxy to be nil so host proxies cannot intercept Latchet traffic")
	}

	client := Client(nil)
	clientTransport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if clientTransport.Proxy != nil {
		t.Fatal("expected Client.Transport.Proxy to be nil")
	}
}

func TestTransportValidatesAddressAndPort(t *testing.T) {
	transport := Transport(nil)
	ctx := context.Background()

	if _, err := transport.DialContext(ctx, "tcp", "db"); err == nil || !strings.Contains(err.Error(), "is not a member:port address") {
		t.Fatalf("expected member:port error for missing port, got %v", err)
	}

	for _, address := range []string{"db:0", "db:notaport", "db:65536", "db:-1"} {
		if _, err := transport.DialContext(ctx, "tcp", address); err == nil || !strings.Contains(err.Error(), "is not a usable port") {
			t.Fatalf("expected usable port error for %q, got %v", address, err)
		}
	}
}

func TestTransportDelegatesToNodeDial(t *testing.T) {
	ctx := context.Background()

	// A nil node reaches Node.Dial and fails with ErrClosed.
	if _, err := Transport(nil).DialContext(ctx, "tcp", "db:8080"); !errors.Is(err, latchet.ErrClosed) {
		t.Fatalf("expected latchet.ErrClosed from nil node Dial, got %v", err)
	}

	// An empty host passes SplitHostPort and port parsing, then reaches
	// Node.Dial's argument validation on a non-nil open-looking node.
	var node latchet.Node
	_, err := Transport(&node).DialContext(ctx, "tcp", ":8080")
	var failure *latchet.Error
	if !errors.As(err, &failure) || failure.Code != "invalid_argument" {
		t.Fatalf("expected invalid_argument from node.Dial for empty host, got %v", err)
	}
}

func TestClientIgnoresHostProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	_, err := Client(nil).Get("http://db.latchet.internal:8080/health")
	if !errors.Is(err, latchet.ErrClosed) {
		t.Fatalf("expected request to dial through node and return latchet.ErrClosed (ignoring HTTP_PROXY), got %v", err)
	}
}
