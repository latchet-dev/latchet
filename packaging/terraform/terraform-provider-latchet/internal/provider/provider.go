// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var _ provider.Provider = &LatchetProvider{}

type LatchetProvider struct {
	version string
}

type LatchetProviderModel struct {
	APIToken types.String `tfsdk:"api_token"`
	Org      types.String `tfsdk:"org"`
	BaseURL  types.String `tfsdk:"base_url"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &LatchetProvider{version: version}
	}
}

func (p *LatchetProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "latchet"
	resp.Version = p.version
}

func (p *LatchetProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Official Terraform and OpenTofu provider for managing Latchet Cloud networks, policies, join keys, DNS, nodes, ingresses, audit webhooks, and CI OIDC trust rules.",
		Attributes: map[string]schema.Attribute{
			"api_token": schema.StringAttribute{
				MarkdownDescription: "Latchet Cloud API bearer token. May also be set via the `LATCHET_API_TOKEN` environment variable.",
				Optional:            true,
				Sensitive:           true,
			},
			"org": schema.StringAttribute{
				MarkdownDescription: "Latchet Cloud organization slug or UUID. May also be set via the `LATCHET_ORG` environment variable.",
				Optional:            true,
			},
			"base_url": schema.StringAttribute{
				MarkdownDescription: "Latchet Cloud API base URL. Defaults to `https://app.latchet.dev` or the `LATCHET_BASE_URL` environment variable.",
				Optional:            true,
			},
		},
	}
}

func (p *LatchetProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config LatchetProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.APIToken.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_token"),
			"Unknown Latchet API Token",
			"The provider cannot create the Latchet API client because api_token is unknown. Set a static value or use the LATCHET_API_TOKEN environment variable.",
		)
	}
	if config.Org.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("org"),
			"Unknown Latchet Organization",
			"The provider cannot create the Latchet API client because org is unknown. Set a static value or use the LATCHET_ORG environment variable.",
		)
	}
	if config.BaseURL.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("base_url"),
			"Unknown Latchet Base URL",
			"The provider cannot create the Latchet API client because base_url is unknown. Set a static value or use the LATCHET_BASE_URL environment variable.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	apiToken := os.Getenv("LATCHET_API_TOKEN")
	if !config.APIToken.IsNull() && config.APIToken.ValueString() != "" {
		apiToken = config.APIToken.ValueString()
	}

	org := os.Getenv("LATCHET_ORG")
	if !config.Org.IsNull() && config.Org.ValueString() != "" {
		org = config.Org.ValueString()
	}

	baseURL := os.Getenv("LATCHET_BASE_URL")
	if !config.BaseURL.IsNull() && config.BaseURL.ValueString() != "" {
		baseURL = config.BaseURL.ValueString()
	}
	if baseURL == "" {
		baseURL = client.DefaultBaseURL
	}

	if apiToken == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_token"),
			"Missing Latchet API Token",
			"Set api_token in the provider configuration or set the LATCHET_API_TOKEN environment variable.",
		)
	}
	if org == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("org"),
			"Missing Latchet Organization",
			"Set org in the provider configuration or set the LATCHET_ORG environment variable.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	c := client.New(baseURL, org, apiToken, p.version)
	resp.DataSourceData = c
	resp.ResourceData = c
}

func (p *LatchetProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewNetworkResource,
		NewPolicyResource,
		NewJoinKeyResource,
		NewDNSSuffixResource,
		NewDNSNameResource,
		NewNodeResource,
		NewIngressResource,
		NewIngressDomainResource,
		NewAuditWebhookResource,
		NewOidcTrustRuleResource,
	}
}

func (p *LatchetProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewNetworkDataSource,
		NewPolicyDataSource,
		NewNodesDataSource,
		NewIngressDomainDNSSetupDataSource,
	}
}
