// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

type fakeLatchetServer struct {
	mu                sync.Mutex
	server            *httptest.Server
	expectedToken     string
	networks          map[string]*client.NetworkSummary
	policies          map[string]*client.NetworkPolicy
	joinKeys          map[string]map[string]*client.JoinKeySummary
	usedJoinKeys      map[string]bool
	names             map[string]map[string]*client.CustomNameSummary
	nodes             map[string]map[string]*client.NodeSummary
	ingresses         map[string]map[string]*client.IngressSummary
	domains           map[string]map[string]*client.DomainSummary
	webhooks          map[string]*client.AuditWebhookSummary
	oidcRules         map[string]map[string]*client.OidcTrustRuleSummary
	idempotencyKeys   []string
	lastPolicyBaseVer string
}

func newFakeLatchetServer(token string) *fakeLatchetServer {
	f := &fakeLatchetServer{
		expectedToken: token,
		networks:      map[string]*client.NetworkSummary{},
		policies:      map[string]*client.NetworkPolicy{},
		joinKeys:      map[string]map[string]*client.JoinKeySummary{},
		usedJoinKeys:  map[string]bool{},
		names:         map[string]map[string]*client.CustomNameSummary{},
		nodes:         map[string]map[string]*client.NodeSummary{},
		ingresses:     map[string]map[string]*client.IngressSummary{},
		domains:       map[string]map[string]*client.DomainSummary{},
		webhooks:      map[string]*client.AuditWebhookSummary{},
		oidcRules:     map[string]map[string]*client.OidcTrustRuleSummary{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	return f
}

func (f *fakeLatchetServer) Close() {
	f.server.Close()
}

func (f *fakeLatchetServer) URL() string {
	return f.server.URL
}

func (f *fakeLatchetServer) seedNode(networkID string, node client.NodeSummary) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nodes[networkID] == nil {
		f.nodes[networkID] = map[string]*client.NodeSummary{}
	}
	cp := node
	f.nodes[networkID][node.ID] = &cp
}

func (f *fakeLatchetServer) markJoinKeyUsed(keyID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.usedJoinKeys[keyID] = true
}

func (f *fakeLatchetServer) bumpPolicyVersion(networkID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.policies[networkID]; ok {
		v := uuid.NewString()
		p.PolicyVersionID = &v
		p.Generation++
	}
}

func (f *fakeLatchetServer) resolveNetworkID(sel string) (string, bool) {
	if _, ok := f.networks[sel]; ok {
		return sel, true
	}
	for id, n := range f.networks {
		if n.Name == sel {
			return id, true
		}
	}
	return "", false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeAPIError(w http.ResponseWriter, status int, code, msg, hint string) {
	writeJSON(w, status, client.ErrorResponse{
		Error: client.ErrorBody{Code: code, Message: msg, Hint: hint},
	})
}

func (f *fakeLatchetServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.expectedToken {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Invalid bearer token.", "")
		return
	}

	const prefix = "/api/v1/orgs/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		writeAPIError(w, http.StatusNotFound, "not_found", "Not found.", "")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		writeAPIError(w, http.StatusNotFound, "not_found", "Not found.", "")
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// /api/v1/orgs/{org}/audit/webhooks[/{id}]
	if len(parts) >= 3 && parts[1] == "audit" && parts[2] == "webhooks" {
		f.handleWebhooks(w, r, parts[3:])
		return
	}

	if parts[1] != "networks" {
		writeAPIError(w, http.StatusNotFound, "not_found", "Not found.", "")
		return
	}

	// /api/v1/orgs/{org}/networks
	if len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.NetworkSummary, 0, len(f.networks))
			for _, n := range f.networks {
				out = append(out, *n)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			if k := r.Header.Get("Idempotency-Key"); k != "" {
				f.idempotencyKeys = append(f.idempotencyKeys, k)
			}
			var req client.CreateNetworkRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			net := &client.NetworkSummary{
				ID:               id,
				Name:             req.Name,
				Suffix:           req.Name + ".internal",
				Generation:       1,
				PeerRelayEnabled: false,
				CreatedAt:        "2027-01-01T00:00:00Z",
			}
			f.networks[id] = net
			verID := uuid.NewString()
			doc := req.Policy
			if len(doc) == 0 {
				doc = json.RawMessage(`{"rules":[]}`)
			}
			f.policies[id] = &client.NetworkPolicy{
				NetworkID:       id,
				Generation:      1,
				PolicyVersionID: &verID,
				Document:        doc,
			}
			writeJSON(w, http.StatusCreated, net)
		}
		return
	}

	netID, ok := f.resolveNetworkID(parts[2])
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Network not found.", "")
		return
	}

	// /api/v1/orgs/{org}/networks/{network}
	if len(parts) == 3 {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, f.networks[netID])
		case http.MethodPatch:
			var req client.UpdateNetworkRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.networks[netID].Name = req.Name
			f.networks[netID].Generation++
			writeJSON(w, http.StatusOK, f.networks[netID])
		case http.MethodDelete:
			delete(f.networks, netID)
			delete(f.policies, netID)
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}

	sub := parts[3]
	tail := parts[4:]
	switch sub {
	case "policy":
		f.handlePolicy(w, r, netID)
	case "join-keys":
		f.handleJoinKeys(w, r, netID, tail)
	case "suffix":
		f.handleSuffix(w, r, netID)
	case "names":
		f.handleNames(w, r, netID, tail)
	case "nodes":
		f.handleNodes(w, r, netID, tail)
	case "ingress":
		f.handleIngress(w, r, netID, tail)
	case "oidc-trust-rules":
		f.handleOidcRules(w, r, netID, tail)
	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "Endpoint not found.", "")
	}
}

func (f *fakeLatchetServer) handlePolicy(w http.ResponseWriter, r *http.Request, netID string) {
	pol := f.policies[netID]
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, pol)
	case http.MethodPut:
		var req client.ApplyPolicyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.BasePolicyVersionID != nil {
			f.lastPolicyBaseVer = *req.BasePolicyVersionID
			if pol.PolicyVersionID != nil && *req.BasePolicyVersionID != *pol.PolicyVersionID {
				writeAPIError(w, http.StatusConflict, "policy_stale", "Policy version does not match current version.", "Reload policy and retry.")
				return
			}
		}
		newVer := uuid.NewString()
		now := "2027-01-01T00:01:00Z"
		pol.PolicyVersionID = &newVer
		pol.Generation++
		pol.Document = req.Document
		pol.AppliedAt = &now
		writeJSON(w, http.StatusOK, client.AppliedPolicy{NetworkPolicy: *pol})
	}
}

func (f *fakeLatchetServer) handleJoinKeys(w http.ResponseWriter, r *http.Request, netID string, tail []string) {
	if f.joinKeys[netID] == nil {
		f.joinKeys[netID] = map[string]*client.JoinKeySummary{}
	}
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.JoinKeySummary, 0, len(f.joinKeys[netID]))
			for _, k := range f.joinKeys[netID] {
				out = append(out, *k)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req client.CreateJoinKeyRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			ttl := int32(86400)
			if req.TTLSeconds != nil {
				ttl = *req.TTLSeconds
			}
			eph := false
			if req.EphemeralOnly != nil {
				eph = *req.EphemeralOnly
			}
			allowDel := false
			if req.AllowDelegation != nil {
				allowDel = *req.AllowDelegation
			}
			delPers := false
			if req.DelegablePersistent != nil {
				delPers = *req.DelegablePersistent
			}
			rawKey := "latchet1_secret_" + id[:8]
			summary := &client.JoinKeySummary{
				ID:                     id,
				Name:                   req.Name,
				KeyPrefix:              rawKey[:12],
				Tags:                   req.Tags,
				TTLSeconds:             ttl,
				NodeTTLSeconds:         req.NodeTTLSeconds,
				EphemeralOnly:          eph,
				Note:                   req.Note,
				Kind:                   req.Kind,
				AppLanguage:            req.AppLanguage,
				MaxUses:                req.MaxUses,
				Uses:                   0,
				AllowDelegation:        allowDel,
				DelegableTags:          req.DelegableTags,
				DelegableMaxTTLSeconds: req.DelegableMaxTTLSeconds,
				DelegableMaxChildren:   req.DelegableMaxChildren,
				DelegablePersistent:    delPers,
				Status:                 "active",
				CreatedAt:              "2027-01-01T00:00:00Z",
				ExpiresAt:              "2027-01-02T00:00:00Z",
			}
			f.joinKeys[netID][id] = summary
			writeJSON(w, http.StatusCreated, client.CreatedJoinKey{
				ID:             id,
				Name:           req.Name,
				KeyPrefix:      summary.KeyPrefix,
				Key:            rawKey,
				ExpiresAt:      summary.ExpiresAt,
				NodeTTLSeconds: req.NodeTTLSeconds,
				EphemeralOnly:  eph,
				Note:           req.Note,
				Kind:           req.Kind,
				AppLanguage:    req.AppLanguage,
				Command:        "latchet --join '" + rawKey + "' up --name '" + req.Name + "'",
				Format:         "short",
			})
		}
		return
	}

	keyID := tail[0]
	k, ok := f.joinKeys[netID][keyID]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Join key not found.", "")
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req client.ReclassifyJoinKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		kind := req.Kind
		k.Kind = &kind
		k.AppLanguage = req.AppLanguage
		writeJSON(w, http.StatusOK, k)
	case http.MethodDelete:
		if f.usedJoinKeys[keyID] {
			writeAPIError(w, http.StatusConflict, "join_key_used", "Join key was already used.", "")
			return
		}
		delete(f.joinKeys[netID], keyID)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeLatchetServer) handleSuffix(w http.ResponseWriter, r *http.Request, netID string) {
	net := f.networks[netID]
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, client.SuffixResponse{Suffix: net.Suffix, Generation: net.Generation})
	case http.MethodPut:
		var req client.UpdateSuffixRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		net.Suffix = req.Suffix
		net.Generation++
		writeJSON(w, http.StatusOK, client.SuffixResponse{Suffix: net.Suffix, Generation: net.Generation})
	}
}

func (f *fakeLatchetServer) handleNames(w http.ResponseWriter, r *http.Request, netID string, tail []string) {
	if f.names[netID] == nil {
		f.names[netID] = map[string]*client.CustomNameSummary{}
	}
	buildTargets := func(nodes, tags []string) []client.CustomNameTargetSummary {
		out := make([]client.CustomNameTargetSummary, 0, len(nodes)+len(tags))
		for _, n := range nodes {
			v := n
			out = append(out, client.CustomNameTargetSummary{Kind: "node", Key: &v, Name: &v})
		}
		for _, t := range tags {
			v := t
			out = append(out, client.CustomNameTargetSummary{Kind: "tag", Tag: &v})
		}
		return out
	}

	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.CustomNameSummary, 0, len(f.names[netID]))
			for _, item := range f.names[netID] {
				out = append(out, *item)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req client.CreateCustomNameRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			item := &client.CustomNameSummary{
				ID:        id,
				Name:      req.Name,
				Targets:   buildTargets(req.Nodes, req.Tags),
				CreatedAt: "2027-01-01T00:00:00Z",
			}
			f.names[netID][id] = item
			writeJSON(w, http.StatusCreated, client.CreatedCustomName{CustomNameSummary: *item, Warnings: []string{}})
		}
		return
	}

	nameID := tail[0]
	item, ok := f.names[netID][nameID]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "DNS name not found.", "")
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req client.UpdateCustomNameRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Name != nil {
			item.Name = *req.Name
		}
		item.Targets = buildTargets(req.Nodes, req.Tags)
		writeJSON(w, http.StatusOK, client.CreatedCustomName{CustomNameSummary: *item, Warnings: []string{}})
	case http.MethodDelete:
		delete(f.names[netID], nameID)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeLatchetServer) handleNodes(w http.ResponseWriter, r *http.Request, netID string, tail []string) {
	if f.nodes[netID] == nil {
		f.nodes[netID] = map[string]*client.NodeSummary{}
	}
	if len(tail) == 0 && r.Method == http.MethodGet {
		out := make([]client.NodeSummary, 0, len(f.nodes[netID]))
		for _, n := range f.nodes[netID] {
			out = append(out, *n)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if len(tail) != 1 {
		writeAPIError(w, http.StatusNotFound, "not_found", "Not found.", "")
		return
	}
	nodeID := tail[0]
	n, ok := f.nodes[netID][nodeID]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Node not found.", "")
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req client.UpdateNodeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Name != nil {
			n.Name = *req.Name
		}
		n.Note = req.Note
		writeJSON(w, http.StatusOK, n)
	case http.MethodDelete:
		delete(f.nodes[netID], nodeID)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeLatchetServer) handleIngress(w http.ResponseWriter, r *http.Request, netID string, tail []string) {
	if f.ingresses[netID] == nil {
		f.ingresses[netID] = map[string]*client.IngressSummary{}
	}
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.IngressSummary, 0, len(f.ingresses[netID]))
			for _, ing := range f.ingresses[netID] {
				out = append(out, *ing)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req client.CreateIngressRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			proto := req.Protocol
			if proto == "" {
				proto = "https"
			}
			platDom := req.Name + ".ingress.latchet.dev"
			ing := &client.IngressSummary{
				ID:             id,
				NetworkID:      netID,
				Name:           req.Name,
				PlatformDomain: &platDom,
				Protocol:       proto,
				ListenPort:     req.ListenPort,
				AnyPublisher:   req.AnyPublisher,
				TargetNodeID:   req.TargetNodeID,
				TargetPort:     req.TargetPort,
				Enabled:        true,
				State:          "pending",
				ExpiresAt:      req.ExpiresAt,
				Domains:        []client.IngressDomainBrief{},
				AccessMode:     req.AccessMode,
				AccessRules:    req.AccessRules,
				AccessVersion:  1,
				CreatedAt:      "2027-01-01T00:00:00Z",
			}
			f.ingresses[netID][id] = ing
			writeJSON(w, http.StatusCreated, ing)
		}
		return
	}

	ingID := tail[0]
	ing, ok := f.ingresses[netID][ingID]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Ingress not found.", "")
		return
	}

	if len(tail) == 1 {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, ing)
		case http.MethodPatch:
			var raw map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&raw)
			if v, ok := raw["name"]; ok {
				_ = json.Unmarshal(v, &ing.Name)
			}
			if v, ok := raw["listen_port"]; ok {
				_ = json.Unmarshal(v, &ing.ListenPort)
			}
			if v, ok := raw["target_port"]; ok {
				_ = json.Unmarshal(v, &ing.TargetPort)
			}
			if v, ok := raw["enabled"]; ok {
				_ = json.Unmarshal(v, &ing.Enabled)
			}
			if v, ok := raw["access_mode"]; ok {
				_ = json.Unmarshal(v, &ing.AccessMode)
			}
			if v, ok := raw["access_rules"]; ok {
				_ = json.Unmarshal(v, &ing.AccessRules)
			}
			writeJSON(w, http.StatusOK, ing)
		case http.MethodDelete:
			delete(f.ingresses[netID], ingID)
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}

	if tail[1] == "domains" {
		if f.domains[ingID] == nil {
			f.domains[ingID] = map[string]*client.DomainSummary{}
		}
		if len(tail) == 2 {
			switch r.Method {
			case http.MethodGet:
				out := make([]client.DomainSummary, 0, len(f.domains[ingID]))
				for _, d := range f.domains[ingID] {
					out = append(out, *d)
				}
				writeJSON(w, http.StatusOK, out)
			case http.MethodPost:
				var req client.CreateIngressDomainRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				id := uuid.NewString()
				cname := "edge.latchet.dev"
				d := &client.DomainSummary{
					ID:        id,
					IngressID: ingID,
					Domain:    req.Domain,
					Verification: client.VerificationRecord{
						TXTName:  "_latchet-verify." + req.Domain,
						TXTValue: "latchet-verify=" + id[:8],
					},
					CNAMETarget: &cname,
					CertStatus:  "pending",
					CreatedAt:   "2027-01-01T00:00:00Z",
				}
				f.domains[ingID][id] = d
				writeJSON(w, http.StatusCreated, d)
			}
			return
		}
		domID := tail[2]
		if _, ok := f.domains[ingID][domID]; !ok {
			writeAPIError(w, http.StatusNotFound, "not_found", "Domain not found.", "")
			return
		}
		if len(tail) == 3 && r.Method == http.MethodDelete {
			delete(f.domains[ingID], domID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if len(tail) == 4 && tail[3] == "dns-setup" && r.Method == http.MethodGet {
			prov := "cloudflare"
			u := "https://dash.cloudflare.com/dns-setup"
			writeJSON(w, http.StatusOK, client.IngressDomainDNSSetup{Provider: &prov, URL: &u})
			return
		}
	}
}

func (f *fakeLatchetServer) handleWebhooks(w http.ResponseWriter, r *http.Request, tail []string) {
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.AuditWebhookSummary, 0, len(f.webhooks))
			for _, wh := range f.webhooks {
				out = append(out, *wh)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req client.CreateAuditWebhookRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			status := "active"
			if !enabled {
				status = "paused"
			}
			filters := req.ActionFilters
			if filters == nil {
				filters = []string{}
			}
			secret := "whsec_" + id[:12]
			wh := &client.AuditWebhookSummary{
				ID:            id,
				OrgID:         "00000000-0000-0000-0000-000000000001",
				URL:           req.URL,
				Enabled:       enabled,
				Status:        status,
				ActionFilters: filters,
				SecretPrefix:  secret[:10],
				CreatedAt:     "2027-01-01T00:00:00Z",
				UpdatedAt:     "2027-01-01T00:00:00Z",
			}
			f.webhooks[id] = wh
			writeJSON(w, http.StatusCreated, client.AuditWebhookCreated{
				AuditWebhookSummary: *wh,
				SigningSecret:       secret,
			})
		}
		return
	}
	whID := tail[0]
	wh, ok := f.webhooks[whID]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Webhook not found.", "")
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req client.UpdateAuditWebhookRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.URL != nil {
			wh.URL = *req.URL
		}
		if req.Enabled != nil {
			wh.Enabled = *req.Enabled
			if wh.Enabled {
				wh.Status = "active"
			} else {
				wh.Status = "paused"
			}
		}
		if req.ActionFilters != nil {
			wh.ActionFilters = req.ActionFilters
		}
		wh.UpdatedAt = "2027-01-01T00:05:00Z"
		writeJSON(w, http.StatusOK, wh)
	case http.MethodDelete:
		delete(f.webhooks, whID)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeLatchetServer) handleOidcRules(w http.ResponseWriter, r *http.Request, netID string, tail []string) {
	if f.oidcRules[netID] == nil {
		f.oidcRules[netID] = map[string]*client.OidcTrustRuleSummary{}
	}
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodGet:
			out := make([]client.OidcTrustRuleSummary, 0, len(f.oidcRules[netID]))
			for _, rule := range f.oidcRules[netID] {
				out = append(out, *rule)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req client.CreateOidcTrustRuleRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := uuid.NewString()
			ttl := int32(120)
			if req.TTLSeconds != nil {
				ttl = *req.TTLSeconds
			}
			tags := req.Tags
			if tags == nil {
				tags = []string{}
			}
			issuer := "https://token.actions.githubusercontent.com"
			if req.Provider == "gitlab_ci" {
				issuer = "https://gitlab.com"
			}
			rule := &client.OidcTrustRuleSummary{
				ID:             id,
				NetworkID:      netID,
				Name:           req.Name,
				Provider:       req.Provider,
				Issuer:         issuer,
				Audience:       req.Audience,
				Claims:         req.Claims,
				Tags:           tags,
				TTLSeconds:     ttl,
				NodeTTLSeconds: req.NodeTTLSeconds,
				CreatedAt:      "2027-01-01T00:00:00Z",
			}
			f.oidcRules[netID][id] = rule
			writeJSON(w, http.StatusCreated, rule)
		}
		return
	}
	ruleID := tail[0]
	if _, ok := f.oidcRules[netID][ruleID]; !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "OIDC rule not found.", "")
		return
	}
	if r.Method == http.MethodDelete {
		delete(f.oidcRules[netID], ruleID)
		w.WriteHeader(http.StatusNoContent)
	}
}
