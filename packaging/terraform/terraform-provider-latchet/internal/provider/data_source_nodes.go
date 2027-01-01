// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ datasource.DataSource              = &NodesDataSource{}
	_ datasource.DataSourceWithConfigure = &NodesDataSource{}
)

type NodesDataSource struct {
	client *client.Client
}

type NodeItemModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	IP6         types.String `tfsdk:"ip6"`
	NodeIDShort types.String `tfsdk:"node_id_short"`
	Tags        types.List   `tfsdk:"tags"`
	Offers      types.List   `tfsdk:"offers"`
	Note        types.String `tfsdk:"note"`
	Ephemeral   types.Bool   `tfsdk:"ephemeral"`
	LastSeenAt  types.String `tfsdk:"last_seen_at"`
	CreatedAt   types.String `tfsdk:"created_at"`
	RevokedAt   types.String `tfsdk:"revoked_at"`
}

type NodesDataSourceModel struct {
	Network types.String    `tfsdk:"network"`
	Nodes   []NodeItemModel `tfsdk:"nodes"`
}

func NewNodesDataSource() datasource.DataSource {
	return &NodesDataSource{}
}

func (d *NodesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_nodes"
}

func (d *NodesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists nodes registered in a Latchet Cloud network.",
		Attributes: map[string]schema.Attribute{
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
			},
			"nodes": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Nodes in the network.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":            schema.StringAttribute{Computed: true},
						"name":          schema.StringAttribute{Computed: true},
						"ip6":           schema.StringAttribute{Computed: true},
						"node_id_short": schema.StringAttribute{Computed: true},
						"tags":          schema.ListAttribute{Computed: true, ElementType: types.StringType},
						"offers":        schema.ListAttribute{Computed: true, ElementType: types.StringType},
						"note":          schema.StringAttribute{Computed: true},
						"ephemeral":     schema.BoolAttribute{Computed: true},
						"last_seen_at":  schema.StringAttribute{Computed: true},
						"created_at":    schema.StringAttribute{Computed: true},
						"revoked_at":    schema.StringAttribute{Computed: true},
					},
				},
			},
		},
	}
}

func (d *NodesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *NodesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data NodesDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	nodes, err := d.client.ListNodes(ctx, data.Network.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to List Nodes", err.Error())
		return
	}

	items := make([]NodeItemModel, 0, len(nodes))
	for _, n := range nodes {
		tags, diags := stringSliceToList(ctx, n.Tags)
		resp.Diagnostics.Append(diags...)
		offers, diags := stringSliceToList(ctx, n.Offers)
		resp.Diagnostics.Append(diags...)
		items = append(items, NodeItemModel{
			ID:          types.StringValue(n.ID),
			Name:        types.StringValue(n.Name),
			IP6:         types.StringValue(n.IP6),
			NodeIDShort: types.StringValue(n.NodeIDShort),
			Tags:        tags,
			Offers:      offers,
			Note:        stringPointerValue(n.Note),
			Ephemeral:   types.BoolValue(n.Ephemeral),
			LastSeenAt:  stringPointerValue(n.LastSeenAt),
			CreatedAt:   types.StringValue(n.CreatedAt),
			RevokedAt:   stringPointerValue(n.RevokedAt),
		})
	}
	data.Nodes = items
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
