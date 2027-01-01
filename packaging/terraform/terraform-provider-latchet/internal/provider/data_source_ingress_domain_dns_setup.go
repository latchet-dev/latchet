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
	_ datasource.DataSource              = &IngressDomainDNSSetupDataSource{}
	_ datasource.DataSourceWithConfigure = &IngressDomainDNSSetupDataSource{}
)

type IngressDomainDNSSetupDataSource struct {
	client *client.Client
}

type IngressDomainDNSSetupDataSourceModel struct {
	Network              types.String `tfsdk:"network"`
	IngressID            types.String `tfsdk:"ingress_id"`
	DomainID             types.String `tfsdk:"domain_id"`
	Domain               types.String `tfsdk:"domain"`
	DNSProvider          types.String `tfsdk:"dns_provider"`
	SetupURL             types.String `tfsdk:"setup_url"`
	VerificationTXTName  types.String `tfsdk:"verification_txt_name"`
	VerificationTXTValue types.String `tfsdk:"verification_txt_value"`
	CNAMETarget          types.String `tfsdk:"cname_target"`
}

func NewIngressDomainDNSSetupDataSource() datasource.DataSource {
	return &IngressDomainDNSSetupDataSource{}
}

func (d *IngressDomainDNSSetupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ingress_domain_dns_setup"
}

func (d *IngressDomainDNSSetupDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the DNS verification records and DNS provider setup link for a custom ingress domain.",
		Attributes: map[string]schema.Attribute{
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
			},
			"ingress_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Ingress UUID.",
			},
			"domain_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Custom domain UUID.",
			},
			"domain": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Custom domain hostname.",
			},
			"dns_provider": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Detected DNS provider, if supported for automatic setup.",
			},
			"setup_url": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "DNS provider setup URL, if available.",
			},
			"verification_txt_name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "TXT record name for domain ownership verification.",
			},
			"verification_txt_value": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "TXT record value for domain ownership verification.",
			},
			"cname_target": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "CNAME target hostname for the custom domain.",
			},
		},
	}
}

func (d *IngressDomainDNSSetupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *IngressDomainDNSSetupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data IngressDomainDNSSetupDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	setup, err := d.client.GetIngressDomainDNSSetup(ctx, data.Network.ValueString(), data.IngressID.ValueString(), data.DomainID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Ingress Domain DNS Setup", err.Error())
		return
	}
	data.DNSProvider = stringPointerValue(setup.Provider)
	data.SetupURL = stringPointerValue(setup.URL)

	domains, err := d.client.ListIngressDomains(ctx, data.Network.ValueString(), data.IngressID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Ingress Domain Records", err.Error())
		return
	}
	for i := range domains {
		if domains[i].ID == data.DomainID.ValueString() {
			data.Domain = types.StringValue(domains[i].Domain)
			data.VerificationTXTName = types.StringValue(domains[i].Verification.TXTName)
			data.VerificationTXTValue = types.StringValue(domains[i].Verification.TXTValue)
			data.CNAMETarget = stringPointerValue(domains[i].CNAMETarget)
			break
		}
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
