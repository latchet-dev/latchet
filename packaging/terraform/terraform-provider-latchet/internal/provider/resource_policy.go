// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &PolicyResource{}
	_ resource.ResourceWithConfigure   = &PolicyResource{}
	_ resource.ResourceWithImportState = &PolicyResource{}
)

type PolicyResource struct {
	client *client.Client
}

type PolicyResourceModel struct {
	ID              types.String `tfsdk:"id"`
	Network         types.String `tfsdk:"network"`
	Document        types.String `tfsdk:"document"`
	Note            types.String `tfsdk:"note"`
	NetworkID       types.String `tfsdk:"network_id"`
	PolicyVersionID types.String `tfsdk:"policy_version_id"`
	Generation      types.Int64  `tfsdk:"generation"`
	AppliedAt       types.String `tfsdk:"applied_at"`
	AppliedBy       types.String `tfsdk:"applied_by"`
}

func NewPolicyResource() resource.Resource {
	return &PolicyResource{}
}

func (r *PolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *PolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Latchet Cloud network policy document via `PUT /api/v1/orgs/{org}/networks/{network}/policy` with optimistic concurrency (`base_policy_version_id`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Network UUID.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"document": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "JSON-encoded Latchet policy document (for example via `jsonencode(...)`).",
			},
			"note": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional plain-text note recorded in the audit log (up to 500 characters).",
			},
			"network_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resolved network UUID.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"policy_version_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current policy version UUID used as `base_policy_version_id` for optimistic concurrency.",
			},
			"generation": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Monotonically increasing policy generation counter.",
			},
			"applied_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Timestamp when the policy was applied (RFC 3339).",
			},
			"applied_by": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the actor that applied the policy.",
			},
		},
	}
}

func (r *PolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *PolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan PolicyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	rawDoc, err := canonicalizeJSON([]byte(plan.Document.ValueString()))
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid Policy JSON", err.Error())
		return
	}

	// Read current policy version first so initial apply participates in optimistic concurrency.
	current, err := r.client.GetPolicy(ctx, plan.Network.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Current Policy", err.Error())
		return
	}

	applyReq := client.ApplyPolicyRequest{
		Document:            json.RawMessage(rawDoc),
		BasePolicyVersionID: current.PolicyVersionID,
	}
	if !plan.Note.IsNull() && !plan.Note.IsUnknown() {
		note := plan.Note.ValueString()
		applyReq.Note = &note
	}

	applied, err := r.client.ReplacePolicy(ctx, plan.Network.ValueString(), applyReq)
	if err != nil {
		addPolicyApplyError(&resp.Diagnostics, current.PolicyVersionID, err)
		return
	}

	if err := applyNetworkPolicy(&plan, &applied.NetworkPolicy, plan.Document.ValueString()); err != nil {
		resp.Diagnostics.AddError("Failed to Normalize Policy Response", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *PolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state PolicyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	current, err := r.client.GetPolicy(ctx, state.Network.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Policy", err.Error())
		return
	}

	if err := applyNetworkPolicy(&state, current, state.Document.ValueString()); err != nil {
		resp.Diagnostics.AddError("Failed to Normalize Policy Response", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *PolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state PolicyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	rawDoc, err := canonicalizeJSON([]byte(plan.Document.ValueString()))
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid Policy JSON", err.Error())
		return
	}

	var baseVersion *string
	if !state.PolicyVersionID.IsNull() && !state.PolicyVersionID.IsUnknown() && state.PolicyVersionID.ValueString() != "" {
		v := state.PolicyVersionID.ValueString()
		baseVersion = &v
	}

	applyReq := client.ApplyPolicyRequest{
		Document:            json.RawMessage(rawDoc),
		BasePolicyVersionID: baseVersion,
	}
	if !plan.Note.IsNull() && !plan.Note.IsUnknown() {
		note := plan.Note.ValueString()
		applyReq.Note = &note
	}

	applied, err := r.client.ReplacePolicy(ctx, state.Network.ValueString(), applyReq)
	if err != nil {
		addPolicyApplyError(&resp.Diagnostics, baseVersion, err)
		return
	}

	if err := applyNetworkPolicy(&plan, &applied.NetworkPolicy, plan.Document.ValueString()); err != nil {
		resp.Diagnostics.AddError("Failed to Normalize Policy Response", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *PolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state PolicyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var baseVersion *string
	if !state.PolicyVersionID.IsNull() && !state.PolicyVersionID.IsUnknown() && state.PolicyVersionID.ValueString() != "" {
		v := state.PolicyVersionID.ValueString()
		baseVersion = &v
	}

	note := "Reset policy on terraform destroy"
	_, err := r.client.ReplacePolicy(ctx, state.Network.ValueString(), client.ApplyPolicyRequest{
		Document:            json.RawMessage(`{"rules":[]}`),
		Note:                &note,
		BasePolicyVersionID: baseVersion,
	})
	if err != nil && !client.IsNotFound(err) {
		addPolicyApplyError(&resp.Diagnostics, baseVersion, err)
	}
}

func (r *PolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	current, err := r.client.GetPolicy(ctx, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Policy", fmt.Sprintf("Could not read policy for network %q: %s", req.ID, err))
		return
	}
	state := PolicyResourceModel{
		Network: types.StringValue(req.ID),
	}
	if err := applyNetworkPolicy(&state, current, ""); err != nil {
		resp.Diagnostics.AddError("Failed to Normalize Imported Policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func applyNetworkPolicy(model *PolicyResourceModel, pol *client.NetworkPolicy, priorDoc string) error {
	remoteCanon, err := canonicalizeJSON(pol.Document)
	if err != nil {
		return err
	}
	model.ID = types.StringValue(pol.NetworkID)
	model.NetworkID = types.StringValue(pol.NetworkID)
	model.Generation = types.Int64Value(pol.Generation)
	model.PolicyVersionID = stringPointerValue(pol.PolicyVersionID)
	model.AppliedAt = stringPointerValue(pol.AppliedAt)
	model.AppliedBy = stringPointerValue(pol.AppliedBy)

	// Preserve the user's exact JSON formatting when semantically identical so
	// a follow-up terraform plan reports zero drift.
	if priorDoc != "" {
		if priorCanon, err := canonicalizeJSON([]byte(priorDoc)); err == nil && priorCanon == remoteCanon {
			model.Document = types.StringValue(priorDoc)
			return nil
		}
	}
	model.Document = types.StringValue(remoteCanon)
	return nil
}

func addPolicyApplyError(diags *diag.Diagnostics, baseVersion *string, err error) {
	if client.IsConflictCode(err, "policy_stale") {
		ver := "(none)"
		if baseVersion != nil {
			ver = *baseVersion
		}
		diags.AddError(
			"Concurrent Policy Conflict (409 policy_stale)",
			fmt.Sprintf(
				"The network policy changed on Latchet Cloud since base_policy_version_id %s. "+
					"Terraform refused to overwrite remote changes. Run `terraform refresh` and `terraform plan` to reconcile, then re-apply. API details: %s",
				ver, err.Error(),
			),
		)
		return
	}
	diags.AddError("Failed to Apply Policy", err.Error())
}
