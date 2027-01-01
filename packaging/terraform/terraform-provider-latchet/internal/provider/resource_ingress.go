// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &IngressResource{}
	_ resource.ResourceWithConfigure   = &IngressResource{}
	_ resource.ResourceWithImportState = &IngressResource{}
)

type IngressResource struct {
	client *client.Client
}

type IngressAccessRuleModel struct {
	Type    types.String `tfsdk:"type"`
	MinRole types.String `tfsdk:"min_role"`
	UserID  types.String `tfsdk:"user_id"`
	Domain  types.String `tfsdk:"domain"`
}

type IngressResourceModel struct {
	ID             types.String             `tfsdk:"id"`
	Network        types.String             `tfsdk:"network"`
	Name           types.String             `tfsdk:"name"`
	Protocol       types.String             `tfsdk:"protocol"`
	ListenPort     types.Int64              `tfsdk:"listen_port"`
	TargetPort     types.Int64              `tfsdk:"target_port"`
	TargetNodeID   types.String             `tfsdk:"target_node_id"`
	AnyPublisher   types.Bool               `tfsdk:"any_publisher"`
	AccessMode     types.String             `tfsdk:"access_mode"`
	AccessRules    []IngressAccessRuleModel `tfsdk:"access_rules"`
	ExpiresAt      types.String             `tfsdk:"expires_at"`
	Enabled        types.Bool               `tfsdk:"enabled"`
	PlatformDomain types.String             `tfsdk:"platform_domain"`
	State          types.String             `tfsdk:"state"`
	ApprovedAt     types.String             `tfsdk:"approved_at"`
	AccessVersion  types.Int64              `tfsdk:"access_version"`
	CreatedAt      types.String             `tfsdk:"created_at"`
}

func NewIngressResource() resource.Resource {
	return &IngressResource{}
}

func (r *IngressResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ingress"
}

func (r *IngressResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Latchet Cloud HTTPS ingress endpoint via `/api/v1/orgs/{org}/networks/{network}/ingress`. Public ingress approval remains a human-only browser step.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Ingress UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Ingress display name (1 to 64 characters).",
			},
			"protocol": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("https"),
				MarkdownDescription: "Ingress protocol (`https`).",
			},
			"listen_port": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "External listen port (1 to 65535).",
			},
			"target_port": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Target service port published on the node (1 to 65535).",
			},
			"target_node_id": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Target node UUID (required when `any_publisher` is false).",
			},
			"any_publisher": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Route to any live node publishing `target_port` instead of a fixed `target_node_id`.",
			},
			"access_mode": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Access mode (`authenticated` or `public`).",
			},
			"access_rules": schema.ListNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Access rules when `access_mode = \"authenticated\"`.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							Required:            true,
							MarkdownDescription: "Rule type (`org_members`, `user`, or `email_domain`).",
						},
						"min_role": schema.StringAttribute{
							Optional:            true,
							MarkdownDescription: "Minimum role when `type = \"org_members\"` (`viewer`, `member`, `admin`, `owner`).",
						},
						"user_id": schema.StringAttribute{
							Optional:            true,
							MarkdownDescription: "User UUID when `type = \"user\"`.",
						},
						"domain": schema.StringAttribute{
							Optional:            true,
							MarkdownDescription: "Email domain when `type = \"email_domain\"`.",
						},
					},
				},
			},
			"expires_at": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Optional expiry timestamp (RFC 3339).",
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether the ingress is enabled.",
			},
			"platform_domain": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Assigned platform ingress domain.",
			},
			"state": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Approval/lifecycle state (`pending`, `approved`, `denied`, `expired`).",
			},
			"approved_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Approval timestamp (RFC 3339).",
			},
			"access_version": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Access configuration version counter.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *IngressResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *IngressResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan IngressResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := client.CreateIngressRequest{
		Name:         plan.Name.ValueString(),
		Protocol:     plan.Protocol.ValueString(),
		ListenPort:   int32(plan.ListenPort.ValueInt64()),
		TargetPort:   int32(plan.TargetPort.ValueInt64()),
		AnyPublisher: plan.AnyPublisher.ValueBool(),
		AccessMode:   plan.AccessMode.ValueString(),
		AccessRules:  toClientAccessRules(plan.AccessRules),
	}
	if !plan.TargetNodeID.IsNull() && !plan.TargetNodeID.IsUnknown() {
		v := plan.TargetNodeID.ValueString()
		createReq.TargetNodeID = &v
	}
	if !plan.ExpiresAt.IsNull() && !plan.ExpiresAt.IsUnknown() {
		v := plan.ExpiresAt.ValueString()
		createReq.ExpiresAt = &v
	}

	created, err := r.client.CreateIngress(ctx, plan.Network.ValueString(), createReq)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create Ingress", err.Error())
		return
	}

	// If user explicitly requested enabled = false on create, follow up with PATCH.
	if !plan.Enabled.IsNull() && !plan.Enabled.ValueBool() && created.Enabled {
		disabled := false
		updated, err := r.client.UpdateIngress(ctx, plan.Network.ValueString(), created.ID, client.UpdateIngressRequest{
			Enabled: &disabled,
		})
		if err != nil {
			resp.Diagnostics.AddError("Failed to Disable Created Ingress", err.Error())
			return
		}
		created = updated
	}

	applyIngressSummary(&plan, created, plan.AccessRules != nil)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *IngressResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state IngressResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	ing, err := r.client.GetIngress(ctx, state.Network.ValueString(), state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Ingress", err.Error())
		return
	}

	applyIngressSummary(&state, ing, state.AccessRules != nil)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *IngressResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state IngressResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	name := plan.Name.ValueString()
	proto := plan.Protocol.ValueString()
	listenPort := int32(plan.ListenPort.ValueInt64())
	targetPort := int32(plan.TargetPort.ValueInt64())
	anyPub := plan.AnyPublisher.ValueBool()
	enabled := plan.Enabled.ValueBool()
	accessMode := plan.AccessMode.ValueString()

	updateReq := client.UpdateIngressRequest{
		Name:         &name,
		Protocol:     &proto,
		ListenPort:   &listenPort,
		TargetPort:   &targetPort,
		AnyPublisher: &anyPub,
		Enabled:      &enabled,
		AccessMode:   &accessMode,
	}
	if !plan.TargetNodeID.IsNull() && !plan.TargetNodeID.IsUnknown() {
		v := plan.TargetNodeID.ValueString()
		updateReq.TargetNodeID = &v
	}
	if plan.AccessRules != nil {
		updateReq.AccessRules = toClientAccessRules(plan.AccessRules)
	}
	if !plan.ExpiresAt.IsUnknown() {
		if plan.ExpiresAt.IsNull() {
			if !state.ExpiresAt.IsNull() {
				updateReq.ClearExpiry = true
			}
		} else {
			v := plan.ExpiresAt.ValueString()
			updateReq.ExpiresAt = &v
		}
	}

	updated, err := r.client.UpdateIngress(ctx, state.Network.ValueString(), state.ID.ValueString(), updateReq)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update Ingress", err.Error())
		return
	}

	applyIngressSummary(&plan, updated, plan.AccessRules != nil)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *IngressResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state IngressResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteIngress(ctx, state.Network.ValueString(), state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete Ingress", err.Error())
	}
}

func (r *IngressResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 2, "<network>/<ingress_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	ing, err := r.client.GetIngress(ctx, parts[0], parts[1])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Ingress", fmt.Sprintf("Could not read ingress %q in network %q: %s", parts[1], parts[0], err))
		return
	}
	state := IngressResourceModel{
		Network: types.StringValue(parts[0]),
	}
	applyIngressSummary(&state, ing, len(ing.AccessRules) > 0)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func toClientAccessRules(in []IngressAccessRuleModel) []client.IngressAccessRule {
	if in == nil {
		return nil
	}
	out := make([]client.IngressAccessRule, 0, len(in))
	for _, r := range in {
		rule := client.IngressAccessRule{Type: r.Type.ValueString()}
		if !r.MinRole.IsNull() && !r.MinRole.IsUnknown() {
			v := r.MinRole.ValueString()
			rule.MinRole = &v
		}
		if !r.UserID.IsNull() && !r.UserID.IsUnknown() {
			v := r.UserID.ValueString()
			rule.UserID = &v
		}
		if !r.Domain.IsNull() && !r.Domain.IsUnknown() {
			v := r.Domain.ValueString()
			rule.Domain = &v
		}
		out = append(out, rule)
	}
	return out
}

func applyIngressSummary(model *IngressResourceModel, ing *client.IngressSummary, trackRules bool) {
	model.ID = types.StringValue(ing.ID)
	model.Name = types.StringValue(ing.Name)
	model.Protocol = types.StringValue(ing.Protocol)
	model.ListenPort = types.Int64Value(int64(ing.ListenPort))
	model.TargetPort = types.Int64Value(int64(ing.TargetPort))
	model.TargetNodeID = stringPointerValue(ing.TargetNodeID)
	model.AnyPublisher = types.BoolValue(ing.AnyPublisher)
	model.AccessMode = types.StringValue(ing.AccessMode)
	model.ExpiresAt = stringPointerValue(ing.ExpiresAt)
	model.Enabled = types.BoolValue(ing.Enabled)
	model.PlatformDomain = stringPointerValue(ing.PlatformDomain)
	model.State = types.StringValue(ing.State)
	model.ApprovedAt = stringPointerValue(ing.ApprovedAt)
	model.AccessVersion = types.Int64Value(ing.AccessVersion)
	model.CreatedAt = types.StringValue(ing.CreatedAt)

	if trackRules {
		rules := make([]IngressAccessRuleModel, 0, len(ing.AccessRules))
		for _, r := range ing.AccessRules {
			rules = append(rules, IngressAccessRuleModel{
				Type:    types.StringValue(r.Type),
				MinRole: stringPointerValue(r.MinRole),
				UserID:  stringPointerValue(r.UserID),
				Domain:  stringPointerValue(r.Domain),
			})
		}
		model.AccessRules = rules
	} else {
		model.AccessRules = nil
	}
}
