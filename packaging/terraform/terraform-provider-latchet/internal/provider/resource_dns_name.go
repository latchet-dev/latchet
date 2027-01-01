// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &DNSNameResource{}
	_ resource.ResourceWithConfigure   = &DNSNameResource{}
	_ resource.ResourceWithImportState = &DNSNameResource{}
)

type DNSNameResource struct {
	client *client.Client
}

type DNSNameResourceModel struct {
	ID        types.String `tfsdk:"id"`
	Network   types.String `tfsdk:"network"`
	Name      types.String `tfsdk:"name"`
	Nodes     types.List   `tfsdk:"nodes"`
	Tags      types.List   `tfsdk:"tags"`
	Warning   types.String `tfsdk:"warning"`
	CreatedAt types.String `tfsdk:"created_at"`
}

func NewDNSNameResource() resource.Resource {
	return &DNSNameResource{}
}

func (r *DNSNameResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_name"
}

func (r *DNSNameResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a custom DNS name in a Latchet Cloud network via `/api/v1/orgs/{org}/networks/{network}/names`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Custom DNS name UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Lowercase DNS name with at least two labels, optionally starting with `*.`.",
			},
			"nodes": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Target node IDs or names.",
			},
			"tags": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Target policy tags.",
			},
			"warning": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Warning reported by the control plane, if any.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *DNSNameResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *DNSNameResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan DNSNameResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	nodes, d := listToStringSlice(ctx, plan.Nodes)
	resp.Diagnostics.Append(d...)
	tags, d := listToStringSlice(ctx, plan.Tags)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	created, err := r.client.CreateName(ctx, plan.Network.ValueString(), client.CreateCustomNameRequest{
		Name:  plan.Name.ValueString(),
		Nodes: nodes,
		Tags:  tags,
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create DNS Name", err.Error())
		return
	}

	resp.Diagnostics.Append(applyCustomNameSummary(ctx, &plan, &created.CustomNameSummary)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSNameResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state DNSNameResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	names, err := r.client.ListNames(ctx, state.Network.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read DNS Names", err.Error())
		return
	}
	for i := range names {
		if names[i].ID == state.ID.ValueString() {
			resp.Diagnostics.Append(applyCustomNameSummary(ctx, &state, &names[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *DNSNameResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state DNSNameResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	nodes, d := listToStringSlice(ctx, plan.Nodes)
	resp.Diagnostics.Append(d...)
	tags, d := listToStringSlice(ctx, plan.Tags)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	name := plan.Name.ValueString()
	updated, err := r.client.UpdateName(ctx, state.Network.ValueString(), state.ID.ValueString(), client.UpdateCustomNameRequest{
		Name:  &name,
		Nodes: nodes,
		Tags:  tags,
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update DNS Name", err.Error())
		return
	}

	resp.Diagnostics.Append(applyCustomNameSummary(ctx, &plan, &updated.CustomNameSummary)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSNameResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state DNSNameResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteName(ctx, state.Network.ValueString(), state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete DNS Name", err.Error())
	}
}

func (r *DNSNameResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 2, "<network>/<name_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	names, err := r.client.ListNames(ctx, parts[0])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import DNS Name", err.Error())
		return
	}
	for i := range names {
		if names[i].ID == parts[1] {
			state := DNSNameResourceModel{
				Network: types.StringValue(parts[0]),
			}
			resp.Diagnostics.Append(applyCustomNameSummary(ctx, &state, &names[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("DNS Name Not Found", fmt.Sprintf("Custom DNS name %q was not found in network %q.", parts[1], parts[0]))
}

func applyCustomNameSummary(ctx context.Context, model *DNSNameResourceModel, s *client.CustomNameSummary) (diags diag.Diagnostics) {
	model.ID = types.StringValue(s.ID)
	model.Name = types.StringValue(s.Name)
	model.Warning = stringPointerValue(s.Warning)
	model.CreatedAt = types.StringValue(s.CreatedAt)

	nodes := make([]string, 0)
	tags := make([]string, 0)
	for _, t := range s.Targets {
		switch t.Kind {
		case "node":
			if t.Key != nil && *t.Key != "" {
				nodes = append(nodes, *t.Key)
			} else if t.NodeID != nil && *t.NodeID != "" {
				nodes = append(nodes, *t.NodeID)
			} else if t.Name != nil && *t.Name != "" {
				nodes = append(nodes, *t.Name)
			}
		case "tag":
			if t.Tag != nil {
				tags = append(tags, *t.Tag)
			}
		}
	}

	nodesList, d := stringSliceToList(ctx, nodes)
	diags.Append(d...)
	model.Nodes = nodesList

	tagsList, d := stringSliceToList(ctx, tags)
	diags.Append(d...)
	model.Tags = tagsList
	return diags
}
