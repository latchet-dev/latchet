// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &OidcTrustRuleResource{}
	_ resource.ResourceWithConfigure   = &OidcTrustRuleResource{}
	_ resource.ResourceWithImportState = &OidcTrustRuleResource{}
)

type OidcTrustRuleResource struct {
	client *client.Client
}

type OidcTrustRuleResourceModel struct {
	ID             types.String `tfsdk:"id"`
	Network        types.String `tfsdk:"network"`
	NetworkID      types.String `tfsdk:"network_id"`
	Name           types.String `tfsdk:"name"`
	ProviderPreset types.String `tfsdk:"provider_preset"`
	Issuer         types.String `tfsdk:"issuer"`
	Audience       types.String `tfsdk:"audience"`
	Claims         types.Map    `tfsdk:"claims"`
	Tags           types.List   `tfsdk:"tags"`
	TTLSeconds     types.Int64  `tfsdk:"ttl_seconds"`
	NodeTTLSeconds types.Int64  `tfsdk:"node_ttl_seconds"`
	CreatedAt      types.String `tfsdk:"created_at"`
	LastUsedAt     types.String `tfsdk:"last_used_at"`
}

func NewOidcTrustRuleResource() resource.Resource {
	return &OidcTrustRuleResource{}
}

func (r *OidcTrustRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_trust_rule"
}

func (r *OidcTrustRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an immutable CI OIDC trust rule on a Latchet Cloud network via `/api/v1/orgs/{org}/networks/{network}/oidc-trust-rules` (requires the sensitive `oidc_trust:manage` scope). Any attribute change replaces the rule.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "OIDC trust rule UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"network_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resolved network UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Rule name (1 to 80 characters).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"provider_preset": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Curated CI OIDC provider preset (`github_actions` or `gitlab_ci`).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"issuer": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Fixed HTTPS OIDC issuer URL for the selected provider preset.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"audience": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Expected OIDC token audience (`aud` claim).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"claims": schema.MapAttribute{
				Required:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Exact string claims required on the CI OIDC JWT (no wildcards or regex).",
				PlanModifiers:       []planmodifier.Map{mapplanmodifier.RequiresReplace()},
			},
			"tags": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Policy tags assigned to ephemeral join keys minted by this rule.",
				PlanModifiers:       []planmodifier.List{listplanmodifier.RequiresReplace(), listplanmodifier.UseStateForUnknown()},
			},
			"ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Join key TTL in seconds (60 to 300, default 120).",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace(), int64planmodifier.UseStateForUnknown()},
			},
			"node_ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Optional admitted node TTL in seconds (60 to 31536000).",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"last_used_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last exchange timestamp (RFC 3339).",
			},
		},
	}
}

func (r *OidcTrustRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *OidcTrustRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan OidcTrustRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	claims := map[string]string{}
	resp.Diagnostics.Append(plan.Claims.ElementsAs(ctx, &claims, false)...)
	tags, d := listToStringSlice(ctx, plan.Tags)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := client.CreateOidcTrustRuleRequest{
		Name:     plan.Name.ValueString(),
		Provider: plan.ProviderPreset.ValueString(),
		Audience: plan.Audience.ValueString(),
		Claims:   claims,
		Tags:     tags,
	}
	if !plan.TTLSeconds.IsNull() && !plan.TTLSeconds.IsUnknown() {
		v := int32(plan.TTLSeconds.ValueInt64())
		createReq.TTLSeconds = &v
	}
	if !plan.NodeTTLSeconds.IsNull() && !plan.NodeTTLSeconds.IsUnknown() {
		v := int32(plan.NodeTTLSeconds.ValueInt64())
		createReq.NodeTTLSeconds = &v
	}

	created, err := r.client.CreateOidcTrustRule(ctx, plan.Network.ValueString(), createReq)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create OIDC Trust Rule", err.Error())
		return
	}

	resp.Diagnostics.Append(applyOidcTrustRuleSummary(ctx, &plan, created)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OidcTrustRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state OidcTrustRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	rules, err := r.client.ListOidcTrustRules(ctx, state.Network.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read OIDC Trust Rules", err.Error())
		return
	}

	for i := range rules {
		if rules[i].ID == state.ID.ValueString() {
			resp.Diagnostics.Append(applyOidcTrustRuleSummary(ctx, &state, &rules[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *OidcTrustRuleResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Immutable Resource", "CI OIDC trust rules are immutable after creation; all configurable attributes require replacement.")
}

func (r *OidcTrustRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state OidcTrustRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteOidcTrustRule(ctx, state.Network.ValueString(), state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete OIDC Trust Rule", err.Error())
	}
}

func (r *OidcTrustRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 2, "<network>/<rule_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	rules, err := r.client.ListOidcTrustRules(ctx, parts[0])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import OIDC Trust Rule", err.Error())
		return
	}
	for i := range rules {
		if rules[i].ID == parts[1] {
			state := OidcTrustRuleResourceModel{
				Network: types.StringValue(parts[0]),
			}
			resp.Diagnostics.Append(applyOidcTrustRuleSummary(ctx, &state, &rules[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("OIDC Trust Rule Not Found", fmt.Sprintf("OIDC trust rule %q was not found in network %q.", parts[1], parts[0]))
}

func applyOidcTrustRuleSummary(ctx context.Context, model *OidcTrustRuleResourceModel, rule *client.OidcTrustRuleSummary) (diags diag.Diagnostics) {
	model.ID = types.StringValue(rule.ID)
	model.NetworkID = types.StringValue(rule.NetworkID)
	model.Name = types.StringValue(rule.Name)
	model.ProviderPreset = types.StringValue(rule.Provider)
	model.Issuer = types.StringValue(rule.Issuer)
	model.Audience = types.StringValue(rule.Audience)
	model.TTLSeconds = types.Int64Value(int64(rule.TTLSeconds))
	model.NodeTTLSeconds = int32PointerValue(rule.NodeTTLSeconds)
	model.CreatedAt = types.StringValue(rule.CreatedAt)
	model.LastUsedAt = stringPointerValue(rule.LastUsedAt)

	claimsMap, d := types.MapValueFrom(ctx, types.StringType, rule.Claims)
	diags.Append(d...)
	model.Claims = claimsMap

	tagsList, d := stringSliceToList(ctx, rule.Tags)
	diags.Append(d...)
	model.Tags = tagsList
	return diags
}
