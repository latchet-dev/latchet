// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package client

import "encoding/json"

// ErrorResponse matches the Latchet Cloud API error envelope.
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Network types.

type NetworkSummary struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Suffix           string `json:"suffix"`
	Generation       int64  `json:"generation"`
	PeerRelayEnabled bool   `json:"peer_relay_enabled"`
	CreatedAt        string `json:"created_at"`
}

type CreateNetworkRequest struct {
	Name   string          `json:"name"`
	Policy json.RawMessage `json:"policy,omitempty"`
}

type UpdateNetworkRequest struct {
	Name string `json:"name"`
}

// Policy types.

type NetworkPolicy struct {
	NetworkID       string          `json:"network_id"`
	Generation      int64           `json:"generation"`
	PolicyVersionID *string         `json:"policy_version_id"`
	AppliedAt       *string         `json:"applied_at"`
	AppliedBy       *string         `json:"applied_by"`
	Document        json.RawMessage `json:"document"`
}

type ApplyPolicyRequest struct {
	Document            json.RawMessage `json:"document"`
	Note                *string         `json:"note,omitempty"`
	BasePolicyVersionID *string         `json:"base_policy_version_id,omitempty"`
}

type AppliedPolicy struct {
	NetworkPolicy
	Widening bool `json:"widening"`
}

// Join key types.

type JoinKeySummary struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	KeyPrefix              string   `json:"key_prefix"`
	Tags                   []string `json:"tags"`
	TTLSeconds             int32    `json:"ttl_seconds"`
	NodeTTLSeconds         *int32   `json:"node_ttl_seconds"`
	EphemeralOnly          bool     `json:"ephemeral_only"`
	Note                   *string  `json:"note"`
	Kind                   *string  `json:"kind"`
	AppLanguage            *string  `json:"app_language"`
	MaxUses                *int32   `json:"max_uses"`
	Uses                   int32    `json:"uses"`
	AllowDelegation        bool     `json:"allow_delegation"`
	DelegableTags          []string `json:"delegable_tags"`
	DelegableMaxTTLSeconds *int32   `json:"delegable_max_ttl_seconds"`
	DelegableMaxChildren   *int32   `json:"delegable_max_children"`
	DelegablePersistent    bool     `json:"delegable_persistent"`
	ParentNodeID           *string  `json:"parent_node_id"`
	Status                 string   `json:"status"`
	CreatedAt              string   `json:"created_at"`
	ExpiresAt              string   `json:"expires_at"`
	RevokedAt              *string  `json:"revoked_at"`
}

type CreateJoinKeyRequest struct {
	Name                   string   `json:"name"`
	Note                   *string  `json:"note,omitempty"`
	Kind                   *string  `json:"kind,omitempty"`
	AppLanguage            *string  `json:"app_language,omitempty"`
	TTLSeconds             *int32   `json:"ttl_seconds,omitempty"`
	NodeTTLSeconds         *int32   `json:"node_ttl_seconds,omitempty"`
	MaxUses                *int32   `json:"max_uses,omitempty"`
	EphemeralOnly          *bool    `json:"ephemeral_only,omitempty"`
	Tags                   []string `json:"tags,omitempty"`
	AllowDelegation        *bool    `json:"allow_delegation,omitempty"`
	DelegableTags          []string `json:"delegable_tags,omitempty"`
	DelegableMaxTTLSeconds *int32   `json:"delegable_max_ttl_seconds,omitempty"`
	DelegableMaxChildren   *int32   `json:"delegable_max_children,omitempty"`
	DelegablePersistent    *bool    `json:"delegable_persistent,omitempty"`
	Format                 *string  `json:"format,omitempty"`
}

type CreatedJoinKey struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	KeyPrefix      string  `json:"key_prefix"`
	Key            string  `json:"key"`
	ExpiresAt      string  `json:"expires_at"`
	NodeTTLSeconds *int32  `json:"node_ttl_seconds"`
	EphemeralOnly  bool    `json:"ephemeral_only"`
	Note           *string `json:"note"`
	Kind           *string `json:"kind"`
	AppLanguage    *string `json:"app_language"`
	Command        string  `json:"command"`
	Format         string  `json:"format"`
}

type ReclassifyJoinKeyRequest struct {
	Kind        string  `json:"kind"`
	AppLanguage *string `json:"app_language"`
}

// DNS suffix and custom DNS name types.

type SuffixResponse struct {
	Suffix     string `json:"suffix"`
	Generation int64  `json:"generation"`
}

type UpdateSuffixRequest struct {
	Suffix string `json:"suffix"`
}

type CustomNameTargetSummary struct {
	Kind         string  `json:"kind"`
	NodeID       *string `json:"node_id,omitempty"`
	Name         *string `json:"name,omitempty"`
	Key          *string `json:"key,omitempty"`
	Tag          *string `json:"tag,omitempty"`
	MatchedNodes *int32  `json:"matched_nodes,omitempty"`
}

type CustomNameSummary struct {
	ID        string                    `json:"id"`
	Name      string                    `json:"name"`
	Targets   []CustomNameTargetSummary `json:"targets"`
	Warning   *string                   `json:"warning"`
	CreatedAt string                    `json:"created_at"`
}

type CreatedCustomName struct {
	CustomNameSummary
	Warnings []string `json:"warnings"`
}

type CreateCustomNameRequest struct {
	Name  string   `json:"name"`
	Nodes []string `json:"nodes,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

type UpdateCustomNameRequest struct {
	Name  *string  `json:"name,omitempty"`
	Nodes []string `json:"nodes,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

// Node types.

type NodeSummary struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	IP6         string   `json:"ip6"`
	NodeIDShort string   `json:"node_id_short"`
	Tags        []string `json:"tags"`
	Offers      []string `json:"offers"`
	Note        *string  `json:"note"`
	Ephemeral   bool     `json:"ephemeral"`
	LastSeenAt  *string  `json:"last_seen_at"`
	CreatedAt   string   `json:"created_at"`
	RevokedAt   *string  `json:"revoked_at"`
}

type UpdateNodeRequest struct {
	Name *string `json:"name,omitempty"`
	Note *string `json:"note"`
}

// Ingress and custom domain types.

type IngressAccessRule struct {
	Type    string  `json:"type"`
	MinRole *string `json:"min_role,omitempty"`
	UserID  *string `json:"user_id,omitempty"`
	Domain  *string `json:"domain,omitempty"`
}

type IngressDomainBrief struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	Verified   bool   `json:"verified"`
	CertStatus string `json:"cert_status"`
}

type IngressSummary struct {
	ID             string               `json:"id"`
	NetworkID      string               `json:"network_id"`
	Name           string               `json:"name"`
	PlatformDomain *string              `json:"platform_domain"`
	Protocol       string               `json:"protocol"`
	ListenPort     int32                `json:"listen_port"`
	AnyPublisher   bool                 `json:"any_publisher"`
	TargetNodeID   *string              `json:"target_node_id"`
	TargetNodeName *string              `json:"target_node_name"`
	TargetMissing  bool                 `json:"target_missing"`
	TargetPort     int32                `json:"target_port"`
	Enabled        bool                 `json:"enabled"`
	State          string               `json:"state"`
	ApprovedAt     *string              `json:"approved_at"`
	ExpiresAt      *string              `json:"expires_at"`
	Error          *string              `json:"error"`
	Domains        []IngressDomainBrief `json:"domains"`
	AccessMode     string               `json:"access_mode"`
	AccessRules    []IngressAccessRule  `json:"access_rules"`
	AccessVersion  int64                `json:"access_version"`
	CreatedAt      string               `json:"created_at"`
}

type CreateIngressRequest struct {
	Name         string              `json:"name"`
	Protocol     string              `json:"protocol,omitempty"`
	ListenPort   int32               `json:"listen_port"`
	AccessMode   string              `json:"access_mode"`
	AccessRules  []IngressAccessRule `json:"access_rules,omitempty"`
	TargetNodeID *string             `json:"target_node_id,omitempty"`
	TargetPort   int32               `json:"target_port"`
	AnyPublisher bool                `json:"any_publisher,omitempty"`
	ExpiresAt    *string             `json:"expires_at,omitempty"`
}

type UpdateIngressRequest struct {
	AnyPublisher *bool               `json:"any_publisher,omitempty"`
	Name         *string             `json:"name,omitempty"`
	Protocol     *string             `json:"protocol,omitempty"`
	ListenPort   *int32              `json:"listen_port,omitempty"`
	TargetPort   *int32              `json:"target_port,omitempty"`
	TargetNodeID *string             `json:"target_node_id,omitempty"`
	ExpiresAt    *string             `json:"expires_at,omitempty"`
	ClearExpiry  bool                `json:"-"`
	Enabled      *bool               `json:"enabled,omitempty"`
	AccessMode   *string             `json:"access_mode,omitempty"`
	AccessRules  []IngressAccessRule `json:"access_rules,omitempty"`
}

type VerificationRecord struct {
	TXTName  string `json:"txt_name"`
	TXTValue string `json:"txt_value"`
}

type DomainSummary struct {
	ID            string             `json:"id"`
	IngressID     string             `json:"ingress_id"`
	Domain        string             `json:"domain"`
	Verification  VerificationRecord `json:"verification"`
	CNAMETarget   *string            `json:"cname_target"`
	VerifiedAt    *string            `json:"verified_at"`
	CertStatus    string             `json:"cert_status"`
	CertNotAfter  *string            `json:"cert_not_after"`
	CertIssuedAt  *string            `json:"cert_issued_at"`
	LastError     *string            `json:"last_error"`
	LastAttemptAt *string            `json:"last_attempt_at"`
	CreatedAt     string             `json:"created_at"`
}

type CreateIngressDomainRequest struct {
	Domain string `json:"domain"`
}

type IngressDomainDNSSetup struct {
	Provider *string `json:"provider"`
	URL      *string `json:"url"`
}

// Audit webhook types.

type AuditWebhookSummary struct {
	ID                      string   `json:"id"`
	OrgID                   string   `json:"org_id"`
	URL                     string   `json:"url"`
	Enabled                 bool     `json:"enabled"`
	Status                  string   `json:"status"`
	ActionFilters           []string `json:"action_filters"`
	SecretPrefix            string   `json:"secret_prefix"`
	PreviousSecretExpiresAt *string  `json:"previous_secret_expires_at"`
	ConsecutiveFailures     int32    `json:"consecutive_failures"`
	LastSuccessAt           *string  `json:"last_success_at"`
	LastErrorAt             *string  `json:"last_error_at"`
	LastStatusCode          *int32   `json:"last_status_code"`
	LastError               *string  `json:"last_error"`
	PendingEvents           int64    `json:"pending_events"`
	CreatedAt               string   `json:"created_at"`
	UpdatedAt               string   `json:"updated_at"`
}

type AuditWebhookCreated struct {
	AuditWebhookSummary
	SigningSecret string `json:"signing_secret"`
}

type CreateAuditWebhookRequest struct {
	URL           string   `json:"url"`
	ActionFilters []string `json:"action_filters,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
}

type UpdateAuditWebhookRequest struct {
	URL           *string  `json:"url,omitempty"`
	ActionFilters []string `json:"action_filters,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
}

// OIDC trust rule types.

type OidcTrustRuleSummary struct {
	ID             string            `json:"id"`
	NetworkID      string            `json:"network_id"`
	Name           string            `json:"name"`
	Provider       string            `json:"provider"`
	Issuer         string            `json:"issuer"`
	Audience       string            `json:"audience"`
	Claims         map[string]string `json:"claims"`
	Tags           []string          `json:"tags"`
	TTLSeconds     int32             `json:"ttl_seconds"`
	NodeTTLSeconds *int32            `json:"node_ttl_seconds"`
	CreatedBy      *string           `json:"created_by"`
	CreatedByEmail *string           `json:"created_by_email"`
	CreatedAt      string            `json:"created_at"`
	LastUsedAt     *string           `json:"last_used_at"`
}

type CreateOidcTrustRuleRequest struct {
	Name           string            `json:"name"`
	Provider       string            `json:"provider"`
	Audience       string            `json:"audience"`
	Claims         map[string]string `json:"claims"`
	Tags           []string          `json:"tags,omitempty"`
	TTLSeconds     *int32            `json:"ttl_seconds,omitempty"`
	NodeTTLSeconds *int32            `json:"node_ttl_seconds,omitempty"`
}
