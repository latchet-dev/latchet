// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &DNSSuffixResource{}
	_ resource.ResourceWithConfigure   = &DNSSuffixResource{}
	_ resource.ResourceWithImportState = &DNSSuffixResource{}
)

type DNSSuffixResource struct {
	client *client.Client
}

type DNSSuffixResourceModel struct {
	ID         types.String `tfsdk:"id"`
	Network    types.String `tfsdk:"network"`
	Suffix     types.String `tfsdk:"suffix"`
	Generation types.Int64  `tfsdk:"generation"`
}

func NewDNSSuffixResource() resource.Resource {
	return &DNSSuffixResource{}
}

func (r *DNSSuffixResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_suffix"
}

func (r *DNSSuffixResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the DNS suffix of a Latchet Cloud network via `/api/v1/orgs/{org}/networks/{network}/suffix`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network selector used as resource ID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"suffix": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Lowercase DNS suffix (no wildcard).",
			},
			"generation": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Network generation counter after updating the suffix.",
			},
		},
	}
}

func (r *DNSSuffixResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *DNSSuffixResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan DNSSuffixResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.UpdateSuffix(ctx, plan.Network.ValueString(), plan.Suffix.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Set DNS Suffix", err.Error())
		return
	}
	plan.ID = plan.Network
	plan.Suffix = types.StringValue(out.Suffix)
	plan.Generation = types.Int64Value(out.Generation)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSSuffixResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state DNSSuffixResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.GetSuffix(ctx, state.Network.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read DNS Suffix", err.Error())
		return
	}
	state.Suffix = types.StringValue(out.Suffix)
	state.Generation = types.Int64Value(out.Generation)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *DNSSuffixResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state DNSSuffixResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.UpdateSuffix(ctx, state.Network.ValueString(), plan.Suffix.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update DNS Suffix", err.Error())
		return
	}
	plan.ID = state.ID
	plan.Suffix = types.StringValue(out.Suffix)
	plan.Generation = types.Int64Value(out.Generation)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSSuffixResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	// Every Latchet network always has a DNS suffix; removing the resource stops managing it in Terraform state.
}

func (r *DNSSuffixResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	out, err := r.client.GetSuffix(ctx, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import DNS Suffix", fmt.Sprintf("Could not read DNS suffix for network %q: %s", req.ID, err))
		return
	}
	state := DNSSuffixResourceModel{
		ID:         types.StringValue(req.ID),
		Network:    types.StringValue(req.ID),
		Suffix:     types.StringValue(out.Suffix),
		Generation: types.Int64Value(out.Generation),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
