// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCreateNetworkSendsIdempotencyKeyAndBearerAuth(t *testing.T) {
	var gotAuth, gotIdem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotIdem = r.Header.Get("Idempotency-Key")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(NetworkSummary{
			ID:     "11111111-1111-1111-1111-111111111111",
			Name:   "prod",
			Suffix: "prod-abc",
		})
	}))
	defer srv.Close()

	c := New(srv.URL, "acme", "latchet_tok_secret_value", "test")
	net, err := c.CreateNetwork(context.Background(), CreateNetworkRequest{Name: "prod"}, "")
	if err != nil {
		t.Fatalf("CreateNetwork error: %v", err)
	}
	if gotAuth != "Bearer latchet_tok_secret_value" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotIdem == "" {
		t.Fatalf("expected non-empty Idempotency-Key header")
	}
	if net.Name != "prod" {
		t.Fatalf("unexpected network name: %q", net.Name)
	}
}

func TestAPIErrorParsingAndSecretRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(ErrorResponse{
			Error: ErrorBody{
				Code:    "policy_stale",
				Message: "Policy changed since base_policy_version_id.",
				Hint:    "Re-read the policy and retry.",
			},
		})
	}))
	defer srv.Close()

	c := New(srv.URL, "acme", "latchet_tok_super_secret", "test")
	_, err := c.ReplacePolicy(context.Background(), "prod", ApplyPolicyRequest{
		Document: json.RawMessage(`{"rules":[]}`),
	})
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !IsConflictCode(err, "policy_stale") {
		t.Fatalf("expected policy_stale conflict, got %v", err)
	}
	if strings.Contains(err.Error(), "latchet_tok_super_secret") {
		t.Fatalf("error message leaked API token: %s", err.Error())
	}
}
