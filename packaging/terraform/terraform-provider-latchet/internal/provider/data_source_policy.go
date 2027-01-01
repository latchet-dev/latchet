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
	_ datasource.DataSource              = &PolicyDataSource{}
	_ datasource.DataSourceWithConfigure = &PolicyDataSource{}
)

type PolicyDataSource struct {
	client *client.Client
}

type PolicyDataSourceModel struct {
	Network         types.String `tfsdk:"network"`
	NetworkID       types.String `tfsdk:"network_id"`
	Generation      types.Int64  `tfsdk:"generation"`
	PolicyVersionID types.String `tfsdk:"policy_version_id"`
	AppliedAt       types.String `tfsdk:"applied_at"`
	AppliedBy       types.String `tfsdk:"applied_by"`
	Document        types.String `tfsdk:"document"`
}

func NewPolicyDataSource() datasource.DataSource {
	return &PolicyDataSource{}
}

func (d *PolicyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (d *PolicyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the effective policy document and version metadata of a Latchet Cloud network.",
		Attributes: map[string]schema.Attribute{
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
			},
			"network_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resolved network UUID.",
			},
			"generation": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Current policy generation counter.",
			},
			"policy_version_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current policy version UUID.",
			},
			"applied_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Timestamp when the policy was applied (RFC 3339).",
			},
			"applied_by": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the actor that applied the policy.",
			},
			"document": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Canonical JSON policy document.",
			},
		},
	}
}

func (d *PolicyDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *PolicyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data PolicyDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	pol, err := d.client.GetPolicy(ctx, data.Network.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Policy", err.Error())
		return
	}

	canon, err := canonicalizeJSON(pol.Document)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Normalize Policy Document", err.Error())
		return
	}

	data.NetworkID = types.StringValue(pol.NetworkID)
	data.Generation = types.Int64Value(pol.Generation)
	data.PolicyVersionID = stringPointerValue(pol.PolicyVersionID)
	data.AppliedAt = stringPointerValue(pol.AppliedAt)
	data.AppliedBy = stringPointerValue(pol.AppliedBy)
	data.Document = types.StringValue(canon)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
