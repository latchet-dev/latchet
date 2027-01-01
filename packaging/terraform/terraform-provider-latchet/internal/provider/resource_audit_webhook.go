// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &AuditWebhookResource{}
	_ resource.ResourceWithConfigure   = &AuditWebhookResource{}
	_ resource.ResourceWithImportState = &AuditWebhookResource{}
)

type AuditWebhookResource struct {
	client *client.Client
}

type AuditWebhookResourceModel struct {
	ID            types.String `tfsdk:"id"`
	OrgID         types.String `tfsdk:"org_id"`
	URL           types.String `tfsdk:"url"`
	Enabled       types.Bool   `tfsdk:"enabled"`
	ActionFilters types.List   `tfsdk:"action_filters"`
	Status        types.String `tfsdk:"status"`
	SecretPrefix  types.String `tfsdk:"secret_prefix"`
	SigningSecret types.String `tfsdk:"signing_secret"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

func NewAuditWebhookResource() resource.Resource {
	return &AuditWebhookResource{}
}

func (r *AuditWebhookResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_audit_webhook"
}

func (r *AuditWebhookResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a signed organization audit log webhook via `/api/v1/orgs/{org}/audit/webhooks` (requires the sensitive `audit_webhooks:manage` scope).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Audit webhook UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"org_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Organization UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"url": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Public HTTPS webhook receiver URL (port 443 or 8443, no embedded credentials).",
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether deliveries to this webhook are enabled.",
			},
			"action_filters": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Optional list of audit action filters (for example `policy.*` or `node.remove`). Empty means all events.",
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Delivery status (`active`, `failing`, `paused`).",
			},
			"secret_prefix": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Non-sensitive prefix of the active HMAC signing secret.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"signing_secret": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "One-time HMAC-SHA256 signing secret returned on creation.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last update timestamp (RFC 3339).",
			},
		},
	}
}

func (r *AuditWebhookResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *AuditWebhookResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan AuditWebhookResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	filters, d := listToStringSlice(ctx, plan.ActionFilters)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	enabled := plan.Enabled.ValueBool()
	created, err := r.client.CreateAuditWebhook(ctx, client.CreateAuditWebhookRequest{
		URL:           plan.URL.ValueString(),
		ActionFilters: filters,
		Enabled:       &enabled,
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create Audit Webhook", err.Error())
		return
	}

	plan.SigningSecret = types.StringValue(created.SigningSecret)
	resp.Diagnostics.Append(applyAuditWebhookSummary(ctx, &plan, &created.AuditWebhookSummary)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AuditWebhookResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state AuditWebhookResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	webhooks, err := r.client.ListAuditWebhooks(ctx)
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Audit Webhooks", err.Error())
		return
	}

	for i := range webhooks {
		if webhooks[i].ID == state.ID.ValueString() {
			resp.Diagnostics.Append(applyAuditWebhookSummary(ctx, &state, &webhooks[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *AuditWebhookResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state AuditWebhookResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	filters, d := listToStringSlice(ctx, plan.ActionFilters)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if filters == nil {
		filters = []string{}
	}

	urlVal := plan.URL.ValueString()
	enabled := plan.Enabled.ValueBool()
	updated, err := r.client.UpdateAuditWebhook(ctx, state.ID.ValueString(), client.UpdateAuditWebhookRequest{
		URL:           &urlVal,
		ActionFilters: filters,
		Enabled:       &enabled,
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Update Audit Webhook", err.Error())
		return
	}

	// Preserve the one-time signing secret from state.
	plan.SigningSecret = state.SigningSecret
	resp.Diagnostics.Append(applyAuditWebhookSummary(ctx, &plan, updated)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AuditWebhookResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state AuditWebhookResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteAuditWebhook(ctx, state.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Failed to Delete Audit Webhook", err.Error())
	}
}

func (r *AuditWebhookResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	webhooks, err := r.client.ListAuditWebhooks(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Audit Webhook", err.Error())
		return
	}
	for i := range webhooks {
		if webhooks[i].ID == req.ID {
			state := AuditWebhookResourceModel{
				SigningSecret: types.StringNull(),
			}
			resp.Diagnostics.Append(applyAuditWebhookSummary(ctx, &state, &webhooks[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("Audit Webhook Not Found", fmt.Sprintf("Audit webhook %q was not found in organization %q.", req.ID, r.client.Org()))
}

func applyAuditWebhookSummary(ctx context.Context, model *AuditWebhookResourceModel, w *client.AuditWebhookSummary) (diags diag.Diagnostics) {
	model.ID = types.StringValue(w.ID)
	model.OrgID = types.StringValue(w.OrgID)
	model.URL = types.StringValue(w.URL)
	model.Enabled = types.BoolValue(w.Enabled)
	model.Status = types.StringValue(w.Status)
	model.SecretPrefix = types.StringValue(w.SecretPrefix)
	model.CreatedAt = types.StringValue(w.CreatedAt)
	model.UpdatedAt = types.StringValue(w.UpdatedAt)

	filtersList, d := stringSliceToList(ctx, w.ActionFilters)
	diags.Append(d...)
	model.ActionFilters = filtersList
	return diags
}
