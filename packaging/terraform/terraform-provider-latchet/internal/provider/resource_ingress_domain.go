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
	_ resource.Resource                = &IngressDomainResource{}
	_ resource.ResourceWithConfigure   = &IngressDomainResource{}
	_ resource.ResourceWithImportState = &IngressDomainResource{}
)

type IngressDomainResource struct {
	client *client.Client
}

type IngressDomainResourceModel struct {
	ID                   types.String `tfsdk:"id"`
	Network              types.String `tfsdk:"network"`
	IngressID            types.String `tfsdk:"ingress_id"`
	Domain               types.String `tfsdk:"domain"`
	VerificationTXTName  types.String `tfsdk:"verification_txt_name"`
	VerificationTXTValue types.String `tfsdk:"verification_txt_value"`
	CNAMETarget          types.String `tfsdk:"cname_target"`
	VerifiedAt           types.String `tfsdk:"verified_at"`
	CertStatus           types.String `tfsdk:"cert_status"`
	CertNotAfter         types.String `tfsdk:"cert_not_after"`
	CertIssuedAt         types.String `tfsdk:"cert_issued_at"`
	LastError            types.String `tfsdk:"last_error"`
	CreatedAt            types.String `tfsdk:"created_at"`
}

func NewIngressDomainResource() resource.Resource {
	return &IngressDomainResource{}
}

func (r *IngressDomainResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ingress_domain"
}

func (r *IngressDomainResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a custom domain attached to a Latchet Cloud ingress via `/api/v1/orgs/{org}/networks/{network}/ingress/{ingress}/domains`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Custom domain UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"ingress_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Parent ingress UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"domain": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Custom domain hostname (for example `app.example.com`).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"verification_txt_name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "DNS TXT record name for domain ownership verification.",
			},
			"verification_txt_value": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "DNS TXT record value for domain ownership verification.",
			},
			"cname_target": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Target hostname for the CNAME record.",
			},
			"verified_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Timestamp when ownership was verified (RFC 3339).",
			},
			"cert_status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "TLS certificate status.",
			},
			"cert_not_after": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "TLS certificate expiry timestamp (RFC 3339).",
			},
			"cert_issued_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "TLS certificate issuance timestamp (RFC 3339).",
			},
			"last_error": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last verification or certificate error, if any.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *IngressDomainResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *IngressDomainResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan IngressDomainResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	created, err := r.client.CreateIngressDomain(ctx, plan.Network.ValueString(), plan.IngressID.ValueString(), plan.Domain.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create Ingress Domain", err.Error())
		return
	}

	applyDomainSummary(&plan, created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *IngressDomainResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state IngressDomainResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	domains, err := r.client.ListIngressDomains(ctx, state.Network.ValueString(), state.IngressID.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Ingress Domains", err.Error())
		return
	}

	for i := range domains {
		if domains[i].ID == state.ID.ValueString() {
			applyDomainSummary(&state, &domains[i])
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *IngressDomainResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Unsupported Update", "Ingress custom domains are immutable; all configurable attributes trigger replacement.")
}

func (r *IngressDomainResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state IngressDomainResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteIngressDomain(ctx, state.Network.ValueString(), state.IngressID.ValueString(), state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete Ingress Domain", err.Error())
	}
}

func (r *IngressDomainResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 3, "<network>/<ingress_id>/<domain_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	domains, err := r.client.ListIngressDomains(ctx, parts[0], parts[1])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Ingress Domain", err.Error())
		return
	}
	for i := range domains {
		if domains[i].ID == parts[2] {
			state := IngressDomainResourceModel{
				Network:   types.StringValue(parts[0]),
				IngressID: types.StringValue(parts[1]),
			}
			applyDomainSummary(&state, &domains[i])
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("Ingress Domain Not Found", fmt.Sprintf("Domain %q was not found on ingress %q in network %q.", parts[2], parts[1], parts[0]))
}

func applyDomainSummary(model *IngressDomainResourceModel, d *client.DomainSummary) {
	model.ID = types.StringValue(d.ID)
	model.IngressID = types.StringValue(d.IngressID)
	model.Domain = types.StringValue(d.Domain)
	model.VerificationTXTName = types.StringValue(d.Verification.TXTName)
	model.VerificationTXTValue = types.StringValue(d.Verification.TXTValue)
	model.CNAMETarget = stringPointerValue(d.CNAMETarget)
	model.VerifiedAt = stringPointerValue(d.VerifiedAt)
	model.CertStatus = types.StringValue(d.CertStatus)
	model.CertNotAfter = stringPointerValue(d.CertNotAfter)
	model.CertIssuedAt = stringPointerValue(d.CertIssuedAt)
	model.LastError = stringPointerValue(d.LastError)
	model.CreatedAt = types.StringValue(d.CreatedAt)
}
