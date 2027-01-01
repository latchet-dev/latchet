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
	_ datasource.DataSource              = &NetworkDataSource{}
	_ datasource.DataSourceWithConfigure = &NetworkDataSource{}
)

type NetworkDataSource struct {
	client *client.Client
}

type NetworkDataSourceModel struct {
	Network          types.String `tfsdk:"network"`
	ID               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Suffix           types.String `tfsdk:"suffix"`
	Generation       types.Int64  `tfsdk:"generation"`
	PeerRelayEnabled types.Bool   `tfsdk:"peer_relay_enabled"`
	CreatedAt        types.String `tfsdk:"created_at"`
}

func NewNetworkDataSource() datasource.DataSource {
	return &NetworkDataSource{}
}

func (d *NetworkDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_network"
}

func (d *NetworkDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads an existing Latchet Cloud network by UUID or name.",
		Attributes: map[string]schema.Attribute{
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
			},
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network UUID.",
			},
			"name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network name.",
			},
			"suffix": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network DNS suffix.",
			},
			"generation": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Network map generation counter.",
			},
			"peer_relay_enabled": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether peer relay is enabled.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
			},
		},
	}
}

func (d *NetworkDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *NetworkDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data NetworkDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	net, err := d.client.GetNetwork(ctx, data.Network.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Network", err.Error())
		return
	}

	data.ID = types.StringValue(net.ID)
	data.Name = types.StringValue(net.Name)
	data.Suffix = types.StringValue(net.Suffix)
	data.Generation = types.Int64Value(net.Generation)
	data.PeerRelayEnabled = types.BoolValue(net.PeerRelayEnabled)
	data.CreatedAt = types.StringValue(net.CreatedAt)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
