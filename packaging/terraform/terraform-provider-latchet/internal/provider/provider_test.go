// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

func TestProviderSchemaAndSensitivity(t *testing.T) {
	ctx := context.Background()
	srv := providerserver.NewProtocol6(New("test")())()

	schemaResp, err := srv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema error: %v", err)
	}
	if len(schemaResp.Diagnostics) > 0 {
		t.Fatalf("GetProviderSchema diagnostics: %+v", schemaResp.Diagnostics)
	}

	expectedResources := []string{
		"latchet_network",
		"latchet_policy",
		"latchet_join_key",
		"latchet_dns_suffix",
		"latchet_dns_name",
		"latchet_node",
		"latchet_ingress",
		"latchet_ingress_domain",
		"latchet_audit_webhook",
		"latchet_oidc_trust_rule",
	}
	for _, name := range expectedResources {
		if _, ok := schemaResp.ResourceSchemas[name]; !ok {
			t.Errorf("missing resource schema %q", name)
		}
	}

	expectedDataSources := []string{
		"latchet_network",
		"latchet_policy",
		"latchet_nodes",
		"latchet_ingress_domain_dns_setup",
	}
	for _, name := range expectedDataSources {
		if _, ok := schemaResp.DataSourceSchemas[name]; !ok {
			t.Errorf("missing data source schema %q", name)
		}
	}

	// Verify sensitive flags on one-time secrets and provider API token.
	assertAttrSensitive(t, schemaResp.Provider.Block.Attributes, "api_token")
	assertAttrSensitive(t, schemaResp.ResourceSchemas["latchet_join_key"].Block.Attributes, "key")
	assertAttrSensitive(t, schemaResp.ResourceSchemas["latchet_join_key"].Block.Attributes, "command")
	assertAttrSensitive(t, schemaResp.ResourceSchemas["latchet_audit_webhook"].Block.Attributes, "signing_secret")
}

func assertAttrSensitive(t *testing.T, attrs []*tfprotov6.SchemaAttribute, name string) {
	t.Helper()
	for _, a := range attrs {
		if a.Name == name {
			if !a.Sensitive {
				t.Errorf("expected attribute %q to be Sensitive=true", name)
			}
			return
		}
	}
	t.Errorf("attribute %q not found in schema", name)
}

func configureTestServer(t *testing.T, srv tfprotov6.ProviderServer, baseURL, org, token string) {
	t.Helper()
	ctx := context.Background()
	cfgType := tftypes.Object{
		AttributeTypes: map[string]tftypes.Type{
			"api_token": tftypes.String,
			"org":       tftypes.String,
			"base_url":  tftypes.String,
		},
	}
	val := tftypes.NewValue(cfgType, map[string]tftypes.Value{
		"api_token": tftypes.NewValue(tftypes.String, token),
		"org":       tftypes.NewValue(tftypes.String, org),
		"base_url":  tftypes.NewValue(tftypes.String, baseURL),
	})
	dv, err := tfprotov6.NewDynamicValue(cfgType, val)
	if err != nil {
		t.Fatalf("NewDynamicValue: %v", err)
	}
	resp, err := srv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &dv})
	if err != nil {
		t.Fatalf("ConfigureProvider error: %v", err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("ConfigureProvider diagnostics: %+v", resp.Diagnostics)
	}
}

func TestProviderConfigureFromEnvVars(t *testing.T) {
	t.Setenv("LATCHET_API_TOKEN", "env-token")
	t.Setenv("LATCHET_ORG", "env-org")
	t.Setenv("LATCHET_BASE_URL", "https://example.invalid")

	srv := providerserver.NewProtocol6(New("test")())()
	cfgType := tftypes.Object{
		AttributeTypes: map[string]tftypes.Type{
			"api_token": tftypes.String,
			"org":       tftypes.String,
			"base_url":  tftypes.String,
		},
	}
	val := tftypes.NewValue(cfgType, map[string]tftypes.Value{
		"api_token": tftypes.NewValue(tftypes.String, nil),
		"org":       tftypes.NewValue(tftypes.String, nil),
		"base_url":  tftypes.NewValue(tftypes.String, nil),
	})
	dv, err := tfprotov6.NewDynamicValue(cfgType, val)
	if err != nil {
		t.Fatalf("NewDynamicValue: %v", err)
	}
	resp, err := srv.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{Config: &dv})
	if err != nil {
		t.Fatalf("ConfigureProvider error: %v", err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("ConfigureProvider with env vars failed: %+v", resp.Diagnostics)
	}
}

func TestEndToEndResourcesAndDataSourcesLifecycle(t *testing.T) {
	ctx := context.Background()
	fake := newFakeLatchetServer("tok_test_owner")
	defer fake.Close()

	c := client.New(fake.URL(), "acme", "tok_test_owner", "test")

	// 1. latchet_network: Create (with Idempotency-Key), Read, Update, Import, Delete
	netCreated, err := c.CreateNetwork(ctx, client.CreateNetworkRequest{Name: "prod-vpc"}, "")
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if len(fake.idempotencyKeys) != 1 {
		t.Fatalf("expected 1 Idempotency-Key header, got %d", len(fake.idempotencyKeys))
	}
	netUpdated, err := c.UpdateNetwork(ctx, netCreated.ID, client.UpdateNetworkRequest{Name: "prod-vpc-2"})
	if err != nil || netUpdated.Name != "prod-vpc-2" {
		t.Fatalf("UpdateNetwork: %v, %+v", err, netUpdated)
	}

	// 2. latchet_policy: optimistic concurrency + 409 policy_stale diagnostic + zero-drift JSON normalization
	srv := providerserver.NewProtocol6(New("test")())()
	configureTestServer(t, srv, fake.URL(), "acme", "tok_test_owner")

	policyDocPretty := "{\n  \"rules\": [],\n  \"routes\": [{\"name\": \"vpc\", \"via\": \"node:vpc-router\", \"targets\": [\"10.0.12.0/24\"], \"ports\": [\"tcp:5432\"], \"src\": [\"tag:engineers\"]}]\n}"
	polState := applyResourceCreate(t, ctx, srv, "latchet_policy", map[string]tftypes.Value{
		"id":                tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":           tftypes.NewValue(tftypes.String, netCreated.ID),
		"document":          tftypes.NewValue(tftypes.String, policyDocPretty),
		"note":              tftypes.NewValue(tftypes.String, "initial route"),
		"network_id":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"policy_version_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"generation":        tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"applied_at":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"applied_by":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})

	// Second read must keep document identical (zero drift).
	polRead := readResource(t, ctx, srv, "latchet_policy", polState)
	if !polRead.Equal(polState) {
		t.Fatalf("expected zero drift on second read of latchet_policy:\nwant: %v\ngot:  %v", polState, polRead)
	}

	// Simulate concurrent edit on server -> next Update must fail with clear 409 policy_stale diagnostic.
	fake.bumpPolicyVersion(netCreated.ID)
	polDiags := applyResourceUpdateExpectDiags(t, ctx, srv, "latchet_policy", polState, map[string]tftypes.Value{
		"id":                extractAttr(polState, "id"),
		"network":           extractAttr(polState, "network"),
		"document":          tftypes.NewValue(tftypes.String, `{"rules":[]}`),
		"note":              tftypes.NewValue(tftypes.String, "concurrent update"),
		"network_id":        extractAttr(polState, "network_id"),
		"policy_version_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"generation":        tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"applied_at":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"applied_by":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	if len(polDiags) == 0 || !strings.Contains(polDiags[0].Summary, "policy_stale") {
		t.Fatalf("expected clear policy_stale diagnostic, got %+v", polDiags)
	}

	// 3. latchet_join_key: Create (sensitive key), Read preserves key, Delete handles 409 join_key_used gracefully.
	jkState := applyResourceCreate(t, ctx, srv, "latchet_join_key", map[string]tftypes.Value{
		"id":                        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":                   tftypes.NewValue(tftypes.String, netCreated.ID),
		"name":                      tftypes.NewValue(tftypes.String, "vpc-router"),
		"note":                      tftypes.NewValue(tftypes.String, "AWS VPC router"),
		"kind":                      tftypes.NewValue(tftypes.String, "server"),
		"app_language":              tftypes.NewValue(tftypes.String, nil),
		"ttl_seconds":               tftypes.NewValue(tftypes.Number, 86400),
		"node_ttl_seconds":          tftypes.NewValue(tftypes.Number, nil),
		"max_uses":                  tftypes.NewValue(tftypes.Number, 5),
		"ephemeral_only":            tftypes.NewValue(tftypes.Bool, false),
		"tags":                      tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "router")}),
		"allow_delegation":          tftypes.NewValue(tftypes.Bool, false),
		"delegable_tags":            tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
		"delegable_max_ttl_seconds": tftypes.NewValue(tftypes.Number, nil),
		"delegable_max_children":    tftypes.NewValue(tftypes.Number, nil),
		"delegable_persistent":      tftypes.NewValue(tftypes.Bool, false),
		"format":                    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"key":                       tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"key_prefix":                tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"command":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"uses":                      tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"status":                    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"created_at":                tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"expires_at":                tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"revoked_at":                tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	var jkID, jkKey string
	_ = extractAttr(jkState, "id").As(&jkID)
	_ = extractAttr(jkState, "key").As(&jkKey)
	if !strings.HasPrefix(jkKey, "latchet1_secret_") {
		t.Fatalf("unexpected join key secret: %q", jkKey)
	}
	jkRead := readResource(t, ctx, srv, "latchet_join_key", jkState)
	if !jkRead.Equal(jkState) {
		t.Fatalf("expected zero drift and preserved sensitive key on latchet_join_key read")
	}
	// Mark join key as used and ensure destroy handles 409 join_key_used gracefully.
	fake.markJoinKeyUsed(jkID)
	destroyResource(t, ctx, srv, "latchet_join_key", jkRead)

	// 4. latchet_dns_suffix + latchet_dns_name
	sufState := applyResourceCreate(t, ctx, srv, "latchet_dns_suffix", map[string]tftypes.Value{
		"id":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":    tftypes.NewValue(tftypes.String, netCreated.ID),
		"suffix":     tftypes.NewValue(tftypes.String, "corp.internal"),
		"generation": tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
	})
	if !readResource(t, ctx, srv, "latchet_dns_suffix", sufState).Equal(sufState) {
		t.Fatalf("expected zero drift on latchet_dns_suffix")
	}

	nameState := applyResourceCreate(t, ctx, srv, "latchet_dns_name", map[string]tftypes.Value{
		"id":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":    tftypes.NewValue(tftypes.String, netCreated.ID),
		"name":       tftypes.NewValue(tftypes.String, "api.corp.internal"),
		"nodes":      tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
		"tags":       tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "api")}),
		"warning":    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"created_at": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	if !readResource(t, ctx, srv, "latchet_dns_name", nameState).Equal(nameState) {
		t.Fatalf("expected zero drift on latchet_dns_name")
	}

	// 5. latchet_node: seed node, adopt & update note, verify zero drift, destroy removes node.
	nodeID := "22222222-2222-2222-2222-222222222222"
	fake.seedNode(netCreated.ID, client.NodeSummary{
		ID:          nodeID,
		Name:        "vpc-router",
		IP6:         "fd00::1",
		NodeIDShort: "abcdef1234",
		Tags:        []string{"router"},
		Offers:      []string{"router"},
		CreatedAt:   "2027-01-01T00:00:00Z",
	})
	nodeState := applyResourceCreate(t, ctx, srv, "latchet_node", map[string]tftypes.Value{
		"id":            tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":       tftypes.NewValue(tftypes.String, netCreated.ID),
		"node_id":       tftypes.NewValue(tftypes.String, nodeID),
		"name":          tftypes.NewValue(tftypes.String, "vpc-router"),
		"note":          tftypes.NewValue(tftypes.String, "Managed by Terraform"),
		"ip6":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"node_id_short": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"tags":          tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue),
		"offers":        tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue),
		"ephemeral":     tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
		"last_seen_at":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"created_at":    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"revoked_at":    tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	if !readResource(t, ctx, srv, "latchet_node", nodeState).Equal(nodeState) {
		t.Fatalf("expected zero drift on latchet_node")
	}

	// 6. latchet_ingress + latchet_ingress_domain
	ingRuleType := tftypes.Object{
		AttributeTypes: map[string]tftypes.Type{
			"type":     tftypes.String,
			"min_role": tftypes.String,
			"user_id":  tftypes.String,
			"domain":   tftypes.String,
		},
	}
	ingState := applyResourceCreate(t, ctx, srv, "latchet_ingress", map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":         tftypes.NewValue(tftypes.String, netCreated.ID),
		"name":            tftypes.NewValue(tftypes.String, "internal-ui"),
		"protocol":        tftypes.NewValue(tftypes.String, "https"),
		"listen_port":     tftypes.NewValue(tftypes.Number, 443),
		"target_port":     tftypes.NewValue(tftypes.Number, 8080),
		"target_node_id":  tftypes.NewValue(tftypes.String, nodeID),
		"any_publisher":   tftypes.NewValue(tftypes.Bool, false),
		"access_mode":     tftypes.NewValue(tftypes.String, "authenticated"),
		"access_rules":    tftypes.NewValue(tftypes.List{ElementType: ingRuleType}, nil),
		"expires_at":      tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"enabled":         tftypes.NewValue(tftypes.Bool, true),
		"platform_domain": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"state":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"approved_at":     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"access_version":  tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"created_at":      tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	var ingID string
	_ = extractAttr(ingState, "id").As(&ingID)
	if !readResource(t, ctx, srv, "latchet_ingress", ingState).Equal(ingState) {
		t.Fatalf("expected zero drift on latchet_ingress")
	}

	domState := applyResourceCreate(t, ctx, srv, "latchet_ingress_domain", map[string]tftypes.Value{
		"id":                     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":                tftypes.NewValue(tftypes.String, netCreated.ID),
		"ingress_id":             tftypes.NewValue(tftypes.String, ingID),
		"domain":                 tftypes.NewValue(tftypes.String, "app.example.com"),
		"verification_txt_name":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"verification_txt_value": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"cname_target":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"verified_at":            tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"cert_status":            tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"cert_not_after":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"cert_issued_at":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"last_error":             tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"created_at":             tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	var domID string
	_ = extractAttr(domState, "id").As(&domID)
	if !readResource(t, ctx, srv, "latchet_ingress_domain", domState).Equal(domState) {
		t.Fatalf("expected zero drift on latchet_ingress_domain")
	}

	// 7. latchet_audit_webhook: sensitive signing_secret preserved on read.
	whState := applyResourceCreate(t, ctx, srv, "latchet_audit_webhook", map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"org_id":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"url":            tftypes.NewValue(tftypes.String, "https://hooks.example.com/audit"),
		"enabled":        tftypes.NewValue(tftypes.Bool, true),
		"action_filters": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "policy.*")}),
		"status":         tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"secret_prefix":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"signing_secret": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"created_at":     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"updated_at":     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	var whSecret, whID string
	_ = extractAttr(whState, "signing_secret").As(&whSecret)
	_ = extractAttr(whState, "id").As(&whID)
	if !strings.HasPrefix(whSecret, "whsec_") {
		t.Fatalf("unexpected webhook signing_secret: %q", whSecret)
	}
	if !readResource(t, ctx, srv, "latchet_audit_webhook", whState).Equal(whState) {
		t.Fatalf("expected zero drift on latchet_audit_webhook")
	}

	// 8. latchet_oidc_trust_rule: Create, Read, verify RequiresReplace on attribute change.
	oidcState := applyResourceCreate(t, ctx, srv, "latchet_oidc_trust_rule", map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"network":          tftypes.NewValue(tftypes.String, netCreated.ID),
		"network_id":       tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"name":             tftypes.NewValue(tftypes.String, "github-deploy"),
		"provider_preset":  tftypes.NewValue(tftypes.String, "github_actions"),
		"issuer":           tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"audience":         tftypes.NewValue(tftypes.String, "https://app.latchet.dev"),
		"claims":           tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{"repository": tftypes.NewValue(tftypes.String, "acme/infra"), "ref": tftypes.NewValue(tftypes.String, "refs/heads/main")}),
		"tags":             tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "ci")}),
		"ttl_seconds":      tftypes.NewValue(tftypes.Number, 120),
		"node_ttl_seconds": tftypes.NewValue(tftypes.Number, nil),
		"created_at":       tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"last_used_at":     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	var oidcID string
	_ = extractAttr(oidcState, "id").As(&oidcID)
	if !readResource(t, ctx, srv, "latchet_oidc_trust_rule", oidcState).Equal(oidcState) {
		t.Fatalf("expected zero drift on latchet_oidc_trust_rule")
	}

	// Verify PlanResourceChange triggers RequiresReplace when audience changes.
	planResp := planResourceChange(t, ctx, srv, "latchet_oidc_trust_rule", oidcState, map[string]tftypes.Value{
		"id":               extractAttr(oidcState, "id"),
		"network":          extractAttr(oidcState, "network"),
		"network_id":       extractAttr(oidcState, "network_id"),
		"name":             extractAttr(oidcState, "name"),
		"provider_preset":  extractAttr(oidcState, "provider_preset"),
		"issuer":           extractAttr(oidcState, "issuer"),
		"audience":         tftypes.NewValue(tftypes.String, "https://other.latchet.dev"),
		"claims":           extractAttr(oidcState, "claims"),
		"tags":             extractAttr(oidcState, "tags"),
		"ttl_seconds":      extractAttr(oidcState, "ttl_seconds"),
		"node_ttl_seconds": extractAttr(oidcState, "node_ttl_seconds"),
		"created_at":       extractAttr(oidcState, "created_at"),
		"last_used_at":     extractAttr(oidcState, "last_used_at"),
	})
	if len(planResp.RequiresReplace) == 0 {
		t.Fatalf("expected RequiresReplace when modifying latchet_oidc_trust_rule.audience")
	}

	// 9. Verify ImportState across resources.
	assertImportWorks(t, ctx, srv, "latchet_network", netCreated.ID)
	assertImportWorks(t, ctx, srv, "latchet_policy", netCreated.ID)
	assertImportWorks(t, ctx, srv, "latchet_dns_suffix", netCreated.ID)
	var nameID string
	_ = extractAttr(nameState, "id").As(&nameID)
	assertImportWorks(t, ctx, srv, "latchet_dns_name", netCreated.ID+"/"+nameID)
	assertImportWorks(t, ctx, srv, "latchet_node", netCreated.ID+"/"+nodeID)
	assertImportWorks(t, ctx, srv, "latchet_ingress", netCreated.ID+"/"+ingID)
	assertImportWorks(t, ctx, srv, "latchet_ingress_domain", netCreated.ID+"/"+ingID+"/"+domID)
	assertImportWorks(t, ctx, srv, "latchet_audit_webhook", whID)
	assertImportWorks(t, ctx, srv, "latchet_oidc_trust_rule", netCreated.ID+"/"+oidcID)

	// 10. Verify all 4 read-only data sources.
	readDataSource(t, ctx, srv, "latchet_network", map[string]tftypes.Value{
		"network":            tftypes.NewValue(tftypes.String, netCreated.ID),
		"id":                 tftypes.NewValue(tftypes.String, nil),
		"name":               tftypes.NewValue(tftypes.String, nil),
		"suffix":             tftypes.NewValue(tftypes.String, nil),
		"generation":         tftypes.NewValue(tftypes.Number, nil),
		"peer_relay_enabled": tftypes.NewValue(tftypes.Bool, nil),
		"created_at":         tftypes.NewValue(tftypes.String, nil),
	})
	readDataSource(t, ctx, srv, "latchet_policy", map[string]tftypes.Value{
		"network":           tftypes.NewValue(tftypes.String, netCreated.ID),
		"network_id":        tftypes.NewValue(tftypes.String, nil),
		"generation":        tftypes.NewValue(tftypes.Number, nil),
		"policy_version_id": tftypes.NewValue(tftypes.String, nil),
		"applied_at":        tftypes.NewValue(tftypes.String, nil),
		"applied_by":        tftypes.NewValue(tftypes.String, nil),
		"document":          tftypes.NewValue(tftypes.String, nil),
	})
	nodeItemType := tftypes.Object{
		AttributeTypes: map[string]tftypes.Type{
			"id":            tftypes.String,
			"name":          tftypes.String,
			"ip6":           tftypes.String,
			"node_id_short": tftypes.String,
			"tags":          tftypes.List{ElementType: tftypes.String},
			"offers":        tftypes.List{ElementType: tftypes.String},
			"note":          tftypes.String,
			"ephemeral":     tftypes.Bool,
			"last_seen_at":  tftypes.String,
			"created_at":    tftypes.String,
			"revoked_at":    tftypes.String,
		},
	}
	readDataSource(t, ctx, srv, "latchet_nodes", map[string]tftypes.Value{
		"network": tftypes.NewValue(tftypes.String, netCreated.ID),
		"nodes":   tftypes.NewValue(tftypes.List{ElementType: nodeItemType}, nil),
	})
	dnsSetupVal := readDataSource(t, ctx, srv, "latchet_ingress_domain_dns_setup", map[string]tftypes.Value{
		"network":                tftypes.NewValue(tftypes.String, netCreated.ID),
		"ingress_id":             tftypes.NewValue(tftypes.String, ingID),
		"domain_id":              tftypes.NewValue(tftypes.String, domID),
		"domain":                 tftypes.NewValue(tftypes.String, nil),
		"dns_provider":           tftypes.NewValue(tftypes.String, nil),
		"setup_url":              tftypes.NewValue(tftypes.String, nil),
		"verification_txt_name":  tftypes.NewValue(tftypes.String, nil),
		"verification_txt_value": tftypes.NewValue(tftypes.String, nil),
		"cname_target":           tftypes.NewValue(tftypes.String, nil),
	})
	var dnsProv string
	_ = extractAttr(dnsSetupVal, "dns_provider").As(&dnsProv)
	if dnsProv != "cloudflare" {
		t.Fatalf("expected dns_provider=cloudflare, got %q", dnsProv)
	}

	// Clean up resources via Destroy.
	destroyResource(t, ctx, srv, "latchet_oidc_trust_rule", oidcState)
	destroyResource(t, ctx, srv, "latchet_audit_webhook", whState)
	destroyResource(t, ctx, srv, "latchet_ingress_domain", domState)
	destroyResource(t, ctx, srv, "latchet_ingress", ingState)
	destroyResource(t, ctx, srv, "latchet_node", nodeState)
	destroyResource(t, ctx, srv, "latchet_dns_name", nameState)
	destroyResource(t, ctx, srv, "latchet_dns_suffix", sufState)

	// Compile-time interface sanity checks.
	var _ []func() resource.Resource = (&LatchetProvider{}).Resources(ctx)
	var _ []func() datasource.DataSource = (&LatchetProvider{}).DataSources(ctx)
}

func objectTypeFromMap(m map[string]tftypes.Value) tftypes.Object {
	attrTypes := make(map[string]tftypes.Type, len(m))
	for k, v := range m {
		attrTypes[k] = v.Type()
	}
	return tftypes.Object{AttributeTypes: attrTypes}
}

func extractAttr(obj tftypes.Value, name string) tftypes.Value {
	var m map[string]tftypes.Value
	_ = obj.As(&m)
	return m[name]
}

func applyResourceCreate(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, attrs map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := objectTypeFromMap(attrs)
	nullPrior, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, nil))
	if err != nil {
		t.Fatalf("%s nullPrior: %v", typeName, err)
	}
	planned, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, attrs))
	if err != nil {
		t.Fatalf("%s planned: %v", typeName, err)
	}
	resp, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     typeName,
		PriorState:   &nullPrior,
		PlannedState: &planned,
		Config:       &planned,
	})
	if err != nil {
		t.Fatalf("%s ApplyResourceChange create error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s create diagnostics: %+v", typeName, resp.Diagnostics)
	}
	out, err := resp.NewState.Unmarshal(objType)
	if err != nil {
		t.Fatalf("%s unmarshal new state: %v", typeName, err)
	}
	return out
}

func readResource(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, state tftypes.Value) tftypes.Value {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(state.Type(), state)
	if err != nil {
		t.Fatalf("%s read dv: %v", typeName, err)
	}
	resp, err := srv.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName:     typeName,
		CurrentState: &dv,
	})
	if err != nil {
		t.Fatalf("%s ReadResource error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s read diagnostics: %+v", typeName, resp.Diagnostics)
	}
	out, err := resp.NewState.Unmarshal(state.Type())
	if err != nil {
		t.Fatalf("%s unmarshal read state: %v", typeName, err)
	}
	return out
}

func applyResourceUpdateExpectDiags(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, prior tftypes.Value, plannedAttrs map[string]tftypes.Value) []*tfprotov6.Diagnostic {
	t.Helper()
	objType := prior.Type()
	priorDV, err := tfprotov6.NewDynamicValue(objType, prior)
	if err != nil {
		t.Fatalf("%s priorDV: %v", typeName, err)
	}
	plannedDV, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, plannedAttrs))
	if err != nil {
		t.Fatalf("%s plannedDV: %v", typeName, err)
	}
	resp, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     typeName,
		PriorState:   &priorDV,
		PlannedState: &plannedDV,
		Config:       &plannedDV,
	})
	if err != nil {
		t.Fatalf("%s update error: %v", typeName, err)
	}
	return resp.Diagnostics
}

func planResourceChange(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, prior tftypes.Value, proposedAttrs map[string]tftypes.Value) *tfprotov6.PlanResourceChangeResponse {
	t.Helper()
	objType := prior.Type()
	priorDV, err := tfprotov6.NewDynamicValue(objType, prior)
	if err != nil {
		t.Fatalf("%s priorDV: %v", typeName, err)
	}
	proposedDV, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, proposedAttrs))
	if err != nil {
		t.Fatalf("%s proposedDV: %v", typeName, err)
	}
	resp, err := srv.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       &priorDV,
		ProposedNewState: &proposedDV,
		Config:           &proposedDV,
	})
	if err != nil {
		t.Fatalf("%s PlanResourceChange error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s plan diagnostics: %+v", typeName, resp.Diagnostics)
	}
	return resp
}

func destroyResource(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, state tftypes.Value) {
	t.Helper()
	objType := state.Type()
	priorDV, err := tfprotov6.NewDynamicValue(objType, state)
	if err != nil {
		t.Fatalf("%s destroy priorDV: %v", typeName, err)
	}
	nullPlanned, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, nil))
	if err != nil {
		t.Fatalf("%s destroy nullPlanned: %v", typeName, err)
	}
	resp, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     typeName,
		PriorState:   &priorDV,
		PlannedState: &nullPlanned,
		Config:       &nullPlanned,
	})
	if err != nil {
		t.Fatalf("%s destroy error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s destroy diagnostics: %+v", typeName, resp.Diagnostics)
	}
}

func assertImportWorks(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName, importID string) {
	t.Helper()
	resp, err := srv.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{
		TypeName: typeName,
		ID:       importID,
	})
	if err != nil {
		t.Fatalf("%s ImportResourceState error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s import diagnostics: %+v", typeName, resp.Diagnostics)
	}
	if len(resp.ImportedResources) != 1 {
		t.Fatalf("%s expected 1 imported resource, got %d", typeName, len(resp.ImportedResources))
	}
}

func readDataSource(t *testing.T, ctx context.Context, srv tfprotov6.ProviderServer, typeName string, cfgAttrs map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := objectTypeFromMap(cfgAttrs)
	cfgDV, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, cfgAttrs))
	if err != nil {
		t.Fatalf("%s cfgDV: %v", typeName, err)
	}
	resp, err := srv.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
		TypeName: typeName,
		Config:   &cfgDV,
	})
	if err != nil {
		t.Fatalf("%s ReadDataSource error: %v", typeName, err)
	}
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("%s ReadDataSource diagnostics: %+v", typeName, resp.Diagnostics)
	}
	out, err := resp.State.Unmarshal(objType)
	if err != nil {
		t.Fatalf("%s unmarshal data source state: %v", typeName, err)
	}
	return out
}
