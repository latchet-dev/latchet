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
	_ resource.Resource                = &NodeResource{}
	_ resource.ResourceWithConfigure   = &NodeResource{}
	_ resource.ResourceWithImportState = &NodeResource{}
)

type NodeResource struct {
	client *client.Client
}

type NodeResourceModel struct {
	ID          types.String `tfsdk:"id"`
	Network     types.String `tfsdk:"network"`
	NodeID      types.String `tfsdk:"node_id"`
	Name        types.String `tfsdk:"name"`
	Note        types.String `tfsdk:"note"`
	IP6         types.String `tfsdk:"ip6"`
	NodeIDShort types.String `tfsdk:"node_id_short"`
	Tags        types.List   `tfsdk:"tags"`
	Offers      types.List   `tfsdk:"offers"`
	Ephemeral   types.Bool   `tfsdk:"ephemeral"`
	LastSeenAt  types.String `tfsdk:"last_seen_at"`
	CreatedAt   types.String `tfsdk:"created_at"`
	RevokedAt   types.String `tfsdk:"revoked_at"`
}

func NewNodeResource() resource.Resource {
	return &NodeResource{}
}

func (r *NodeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_node"
}

func (r *NodeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages metadata (`name` and `note`) of a registered Latchet node and removes the node cleanly on `terraform destroy`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Node UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"node_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "UUID of the registered node to manage.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Node display name inside the network (updatable via `nodes:write` when not referenced by active policy).",
			},
			"note": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Plain-text operator note (null clears the note).",
			},
			"ip6": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Overlay IPv6 address of the node.",
			},
			"node_id_short": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Short form of the node public key ID.",
			},
			"tags": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Policy tags assigned to the node.",
			},
			"offers": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Runtime roles announced by the node (for example `router`).",
			},
			"ephemeral": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether the node is ephemeral.",
			},
			"last_seen_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last seen timestamp (RFC 3339).",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Registration timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"revoked_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Revocation timestamp if revoked (RFC 3339).",
			},
		},
	}
}

func (r *NodeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *NodeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan NodeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	node, err := r.findNode(ctx, plan.Network.ValueString(), plan.NodeID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Find Node", err.Error())
		return
	}
	if node == nil {
		resp.Diagnostics.AddError("Node Not Found", fmt.Sprintf("Node %q was not found in network %q.", plan.NodeID.ValueString(), plan.Network.ValueString()))
		return
	}

	needsPatch := false
	patchReq := client.UpdateNodeRequest{}
	if !plan.Name.IsNull() && !plan.Name.IsUnknown() && plan.Name.ValueString() != node.Name {
		v := plan.Name.ValueString()
		patchReq.Name = &v
		needsPatch = true
	}
	if !plan.Note.IsUnknown() {
		if plan.Note.IsNull() {
			if node.Note != nil {
				patchReq.Note = nil
				needsPatch = true
			}
		} else if node.Note == nil || *node.Note != plan.Note.ValueString() {
			v := plan.Note.ValueString()
			patchReq.Note = &v
			needsPatch = true
		}
	}

	if needsPatch {
		updated, err := r.client.UpdateNode(ctx, plan.Network.ValueString(), plan.NodeID.ValueString(), patchReq)
		if err != nil {
			resp.Diagnostics.AddError("Failed to Update Node", err.Error())
			return
		}
		node = updated
	}

	resp.Diagnostics.Append(applyNodeSummary(ctx, &plan, node)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NodeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state NodeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	node, err := r.findNode(ctx, state.Network.ValueString(), state.ID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Nodes", err.Error())
		return
	}
	if node == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	resp.Diagnostics.Append(applyNodeSummary(ctx, &state, node)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *NodeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state NodeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	patchReq := client.UpdateNodeRequest{}
	if !plan.Name.IsNull() && !plan.Name.IsUnknown() {
		v := plan.Name.ValueString()
		patchReq.Name = &v
	}
	if !plan.Note.IsNull() && !plan.Note.IsUnknown() {
		v := plan.Note.ValueString()
		patchReq.Note = &v
	}

	updated, err := r.client.UpdateNode(ctx, state.Network.ValueString(), state.ID.ValueString(), patchReq)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update Node", err.Error())
		return
	}

	resp.Diagnostics.Append(applyNodeSummary(ctx, &plan, updated)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NodeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state NodeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteNode(ctx, state.Network.ValueString(), state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Remove Node", err.Error())
	}
}

func (r *NodeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 2, "<network>/<node_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	node, err := r.findNode(ctx, parts[0], parts[1])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Node", err.Error())
		return
	}
	if node == nil {
		resp.Diagnostics.AddError("Node Not Found", fmt.Sprintf("Node %q was not found in network %q.", parts[1], parts[0]))
		return
	}
	state := NodeResourceModel{
		Network: types.StringValue(parts[0]),
		NodeID:  types.StringValue(node.ID),
	}
	resp.Diagnostics.Append(applyNodeSummary(ctx, &state, node)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *NodeResource) findNode(ctx context.Context, network, nodeID string) (*client.NodeSummary, error) {
	nodes, err := r.client.ListNodes(ctx, network)
	if err != nil {
		return nil, err
	}
	for i := range nodes {
		if nodes[i].ID == nodeID {
			return &nodes[i], nil
		}
	}
	return nil, nil
}

func applyNodeSummary(ctx context.Context, model *NodeResourceModel, n *client.NodeSummary) (diags diag.Diagnostics) {
	model.ID = types.StringValue(n.ID)
	model.NodeID = types.StringValue(n.ID)
	model.Name = types.StringValue(n.Name)
	model.Note = stringPointerValue(n.Note)
	model.IP6 = types.StringValue(n.IP6)
	model.NodeIDShort = types.StringValue(n.NodeIDShort)
	model.Ephemeral = types.BoolValue(n.Ephemeral)
	model.LastSeenAt = stringPointerValue(n.LastSeenAt)
	model.CreatedAt = types.StringValue(n.CreatedAt)
	model.RevokedAt = stringPointerValue(n.RevokedAt)

	tagsList, d := stringSliceToList(ctx, n.Tags)
	diags.Append(d...)
	model.Tags = tagsList

	offersList, d := stringSliceToList(ctx, n.Offers)
	diags.Append(d...)
	model.Offers = offersList
	return diags
}
