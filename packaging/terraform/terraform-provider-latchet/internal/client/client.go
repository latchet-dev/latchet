// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const DefaultBaseURL = "https://app.latchet.dev"

// APIError represents an error response returned by the Latchet Cloud API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Hint       string
}

func (e *APIError) Error() string {
	var parts []string
	if e.Code != "" {
		parts = append(parts, fmt.Sprintf("HTTP %d (%s)", e.StatusCode, e.Code))
	} else {
		parts = append(parts, fmt.Sprintf("HTTP %d", e.StatusCode))
	}
	if e.Message != "" {
		parts = append(parts, e.Message)
	}
	if e.Hint != "" {
		parts = append(parts, "Hint: "+e.Hint)
	}
	return strings.Join(parts, ": ")
}

func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func IsConflictCode(err error, code string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == code
}

// Client is a typed HTTP client for the Latchet Cloud REST API.
type Client struct {
	baseURL    string
	org        string
	apiToken   string
	userAgent  string
	httpClient *http.Client
}

func New(baseURL, org, apiToken, version string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	ua := "terraform-provider-latchet/" + version
	return &Client{
		baseURL:   baseURL,
		org:       org,
		apiToken:  apiToken,
		userAgent: ua,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

func (c *Client) Org() string {
	return c.org
}

func (c *Client) orgPath(elem ...string) string {
	parts := make([]string, 0, len(elem)+4)
	parts = append(parts, "/api/v1/orgs", url.PathEscape(c.org))
	for _, p := range elem {
		parts = append(parts, url.PathEscape(p))
	}
	return strings.Join(parts, "/")
}

func (c *Client) doJSON(ctx context.Context, method, path string, headers map[string]string, reqBody any, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encoding request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("building HTTP request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("calling Latchet Cloud API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("reading response body: %w", err)
	}

	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		var env ErrorResponse
		if json.Unmarshal(raw, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
			apiErr.Code = env.Error.Code
			apiErr.Message = env.Error.Message
			apiErr.Hint = env.Error.Hint
		} else {
			apiErr.Message = http.StatusText(resp.StatusCode)
		}
		return apiErr
	}

	if respBody != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("decoding response from %s %s: %w", method, path, err)
		}
	}
	return nil
}

// Networks

func (c *Client) ListNetworks(ctx context.Context) ([]NetworkSummary, error) {
	var out []NetworkSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks"), nil, nil, &out)
	return out, err
}

func (c *Client) GetNetwork(ctx context.Context, network string) (*NetworkSummary, error) {
	var out NetworkSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreateNetwork(ctx context.Context, req CreateNetworkRequest, idempotencyKey string) (*NetworkSummary, error) {
	if idempotencyKey == "" {
		idempotencyKey = uuid.NewString()
	}
	var out NetworkSummary
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks"), map[string]string{
		"Idempotency-Key": idempotencyKey,
	}, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateNetwork(ctx context.Context, network string, req UpdateNetworkRequest) (*NetworkSummary, error) {
	var out NetworkSummary
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("networks", network), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteNetwork(ctx context.Context, network string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network), nil, nil, nil)
}

// Policy

func (c *Client) GetPolicy(ctx context.Context, network string) (*NetworkPolicy, error) {
	var out NetworkPolicy
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "policy"), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ReplacePolicy(ctx context.Context, network string, req ApplyPolicyRequest) (*AppliedPolicy, error) {
	var out AppliedPolicy
	err := c.doJSON(ctx, http.MethodPut, c.orgPath("networks", network, "policy"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Join keys

func (c *Client) ListJoinKeys(ctx context.Context, network string) ([]JoinKeySummary, error) {
	var out []JoinKeySummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "join-keys"), nil, nil, &out)
	return out, err
}

func (c *Client) CreateJoinKey(ctx context.Context, network string, req CreateJoinKeyRequest) (*CreatedJoinKey, error) {
	var out CreatedJoinKey
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks", network, "join-keys"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ReclassifyJoinKey(ctx context.Context, network, keyID string, req ReclassifyJoinKeyRequest) (*JoinKeySummary, error) {
	var out JoinKeySummary
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("networks", network, "join-keys", keyID), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteJoinKey(ctx context.Context, network, keyID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "join-keys", keyID), nil, nil, nil)
}

// DNS Suffix

func (c *Client) GetSuffix(ctx context.Context, network string) (*SuffixResponse, error) {
	var out SuffixResponse
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "suffix"), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateSuffix(ctx context.Context, network, suffix string) (*SuffixResponse, error) {
	var out SuffixResponse
	err := c.doJSON(ctx, http.MethodPut, c.orgPath("networks", network, "suffix"), nil, UpdateSuffixRequest{Suffix: suffix}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DNS Custom Names

func (c *Client) ListNames(ctx context.Context, network string) ([]CustomNameSummary, error) {
	var out []CustomNameSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "names"), nil, nil, &out)
	return out, err
}

func (c *Client) CreateName(ctx context.Context, network string, req CreateCustomNameRequest) (*CreatedCustomName, error) {
	var out CreatedCustomName
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks", network, "names"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateName(ctx context.Context, network, nameID string, req UpdateCustomNameRequest) (*CreatedCustomName, error) {
	var out CreatedCustomName
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("networks", network, "names", nameID), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteName(ctx context.Context, network, nameID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "names", nameID), nil, nil, nil)
}

// Nodes

func (c *Client) ListNodes(ctx context.Context, network string) ([]NodeSummary, error) {
	var out []NodeSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "nodes"), nil, nil, &out)
	return out, err
}

func (c *Client) UpdateNode(ctx context.Context, network, nodeID string, req UpdateNodeRequest) (*NodeSummary, error) {
	var out NodeSummary
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("networks", network, "nodes", nodeID), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteNode(ctx context.Context, network, nodeID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "nodes", nodeID), nil, nil, nil)
}

// Ingress

func (c *Client) ListIngresses(ctx context.Context, network string) ([]IngressSummary, error) {
	var out []IngressSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "ingress"), nil, nil, &out)
	return out, err
}

func (c *Client) GetIngress(ctx context.Context, network, ingressID string) (*IngressSummary, error) {
	var out IngressSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "ingress", ingressID), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreateIngress(ctx context.Context, network string, req CreateIngressRequest) (*IngressSummary, error) {
	var out IngressSummary
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks", network, "ingress"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateIngress(ctx context.Context, network, ingressID string, req UpdateIngressRequest) (*IngressSummary, error) {
	payload := map[string]any{}
	if req.AnyPublisher != nil {
		payload["any_publisher"] = *req.AnyPublisher
	}
	if req.Name != nil {
		payload["name"] = *req.Name
	}
	if req.Protocol != nil {
		payload["protocol"] = *req.Protocol
	}
	if req.ListenPort != nil {
		payload["listen_port"] = *req.ListenPort
	}
	if req.TargetPort != nil {
		payload["target_port"] = *req.TargetPort
	}
	if req.TargetNodeID != nil {
		payload["target_node_id"] = *req.TargetNodeID
	}
	if req.ClearExpiry {
		payload["expires_at"] = nil
	} else if req.ExpiresAt != nil {
		payload["expires_at"] = *req.ExpiresAt
	}
	if req.Enabled != nil {
		payload["enabled"] = *req.Enabled
	}
	if req.AccessMode != nil {
		payload["access_mode"] = *req.AccessMode
	}
	if req.AccessRules != nil {
		payload["access_rules"] = req.AccessRules
	}

	var out IngressSummary
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("networks", network, "ingress", ingressID), nil, payload, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteIngress(ctx context.Context, network, ingressID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "ingress", ingressID), nil, nil, nil)
}

// Ingress Custom Domains

func (c *Client) ListIngressDomains(ctx context.Context, network, ingressID string) ([]DomainSummary, error) {
	var out []DomainSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "ingress", ingressID, "domains"), nil, nil, &out)
	return out, err
}

func (c *Client) CreateIngressDomain(ctx context.Context, network, ingressID, domain string) (*DomainSummary, error) {
	var out DomainSummary
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks", network, "ingress", ingressID, "domains"), nil, CreateIngressDomainRequest{Domain: domain}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteIngressDomain(ctx context.Context, network, ingressID, domainID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "ingress", ingressID, "domains", domainID), nil, nil, nil)
}

func (c *Client) GetIngressDomainDNSSetup(ctx context.Context, network, ingressID, domainID string) (*IngressDomainDNSSetup, error) {
	var out IngressDomainDNSSetup
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "ingress", ingressID, "domains", domainID, "dns-setup"), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Audit Webhooks

func (c *Client) ListAuditWebhooks(ctx context.Context) ([]AuditWebhookSummary, error) {
	var out []AuditWebhookSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("audit", "webhooks"), nil, nil, &out)
	return out, err
}

func (c *Client) CreateAuditWebhook(ctx context.Context, req CreateAuditWebhookRequest) (*AuditWebhookCreated, error) {
	var out AuditWebhookCreated
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("audit", "webhooks"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateAuditWebhook(ctx context.Context, webhookID string, req UpdateAuditWebhookRequest) (*AuditWebhookSummary, error) {
	var out AuditWebhookSummary
	err := c.doJSON(ctx, http.MethodPatch, c.orgPath("audit", "webhooks", webhookID), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteAuditWebhook(ctx context.Context, webhookID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("audit", "webhooks", webhookID), nil, nil, nil)
}

// OIDC Trust Rules

func (c *Client) ListOidcTrustRules(ctx context.Context, network string) ([]OidcTrustRuleSummary, error) {
	var out []OidcTrustRuleSummary
	err := c.doJSON(ctx, http.MethodGet, c.orgPath("networks", network, "oidc-trust-rules"), nil, nil, &out)
	return out, err
}

func (c *Client) CreateOidcTrustRule(ctx context.Context, network string, req CreateOidcTrustRuleRequest) (*OidcTrustRuleSummary, error) {
	var out OidcTrustRuleSummary
	err := c.doJSON(ctx, http.MethodPost, c.orgPath("networks", network, "oidc-trust-rules"), nil, req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteOidcTrustRule(ctx context.Context, network, ruleID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.orgPath("networks", network, "oidc-trust-rules", ruleID), nil, nil, nil)
}
