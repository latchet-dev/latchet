// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &NetworkResource{}
	_ resource.ResourceWithConfigure   = &NetworkResource{}
	_ resource.ResourceWithImportState = &NetworkResource{}
)

type NetworkResource struct {
	client *client.Client
}

type NetworkResourceModel struct {
	ID               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	InitialPolicy    types.String `tfsdk:"initial_policy"`
	Suffix           types.String `tfsdk:"suffix"`
	Generation       types.Int64  `tfsdk:"generation"`
	PeerRelayEnabled types.Bool   `tfsdk:"peer_relay_enabled"`
	CreatedAt        types.String `tfsdk:"created_at"`
}

func NewNetworkResource() resource.Resource {
	return &NetworkResource{}
}

func (r *NetworkResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_network"
}

func (r *NetworkResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Latchet Cloud private network.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network UUID.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network name (1 to 64 ASCII letters, digits, hyphens, or underscores).",
			},
			"initial_policy": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional initial policy JSON document applied atomically when creating the network (requires `policy:write`). Changing this value replaces the network; use `latchet_policy` to manage ongoing policy updates.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"suffix": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "DNS suffix assigned to the network.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"generation": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Network map generation counter.",
			},
			"peer_relay_enabled": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether nodes in this network may relay traffic for each other.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *NetworkResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *NetworkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan NetworkResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := client.CreateNetworkRequest{
		Name: plan.Name.ValueString(),
	}
	if !plan.InitialPolicy.IsNull() && !plan.InitialPolicy.IsUnknown() {
		raw := []byte(plan.InitialPolicy.ValueString())
		if !json.Valid(raw) {
			resp.Diagnostics.AddAttributeError(
				path.Root("initial_policy"),
				"Invalid Initial Policy JSON",
				"initial_policy must be a valid JSON document.",
			)
			return
		}
		createReq.Policy = json.RawMessage(raw)
	}

	created, err := r.client.CreateNetwork(ctx, createReq, "")
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create Network", err.Error())
		return
	}

	applyNetworkSummary(&plan, created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NetworkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state NetworkResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	net, err := r.client.GetNetwork(ctx, state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Network", err.Error())
		return
	}

	applyNetworkSummary(&state, net)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *NetworkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state NetworkResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updated, err := r.client.UpdateNetwork(ctx, state.ID.ValueString(), client.UpdateNetworkRequest{
		Name: plan.Name.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update Network", err.Error())
		return
	}

	applyNetworkSummary(&plan, updated)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NetworkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state NetworkResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteNetwork(ctx, state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete Network", err.Error())
	}
}

func (r *NetworkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	net, err := r.client.GetNetwork(ctx, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Network", fmt.Sprintf("Could not look up network %q: %s", req.ID, err))
		return
	}
	var state NetworkResourceModel
	applyNetworkSummary(&state, net)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func applyNetworkSummary(model *NetworkResourceModel, net *client.NetworkSummary) {
	model.ID = types.StringValue(net.ID)
	model.Name = types.StringValue(net.Name)
	model.Suffix = types.StringValue(net.Suffix)
	model.Generation = types.Int64Value(net.Generation)
	model.PeerRelayEnabled = types.BoolValue(net.PeerRelayEnabled)
	model.CreatedAt = types.StringValue(net.CreatedAt)
}
