// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

var (
	_ resource.Resource                = &JoinKeyResource{}
	_ resource.ResourceWithConfigure   = &JoinKeyResource{}
	_ resource.ResourceWithImportState = &JoinKeyResource{}
)

type JoinKeyResource struct {
	client *client.Client
}

type JoinKeyResourceModel struct {
	ID                     types.String `tfsdk:"id"`
	Network                types.String `tfsdk:"network"`
	Name                   types.String `tfsdk:"name"`
	Note                   types.String `tfsdk:"note"`
	Kind                   types.String `tfsdk:"kind"`
	AppLanguage            types.String `tfsdk:"app_language"`
	TTLSeconds             types.Int64  `tfsdk:"ttl_seconds"`
	NodeTTLSeconds         types.Int64  `tfsdk:"node_ttl_seconds"`
	MaxUses                types.Int64  `tfsdk:"max_uses"`
	EphemeralOnly          types.Bool   `tfsdk:"ephemeral_only"`
	Tags                   types.List   `tfsdk:"tags"`
	AllowDelegation        types.Bool   `tfsdk:"allow_delegation"`
	DelegableTags          types.List   `tfsdk:"delegable_tags"`
	DelegableMaxTTLSeconds types.Int64  `tfsdk:"delegable_max_ttl_seconds"`
	DelegableMaxChildren   types.Int64  `tfsdk:"delegable_max_children"`
	DelegablePersistent    types.Bool   `tfsdk:"delegable_persistent"`
	Format                 types.String `tfsdk:"format"`

	Key       types.String `tfsdk:"key"`
	KeyPrefix types.String `tfsdk:"key_prefix"`
	Command   types.String `tfsdk:"command"`
	Uses      types.Int64  `tfsdk:"uses"`
	Status    types.String `tfsdk:"status"`
	CreatedAt types.String `tfsdk:"created_at"`
	ExpiresAt types.String `tfsdk:"expires_at"`
	RevokedAt types.String `tfsdk:"revoked_at"`
}

func NewJoinKeyResource() resource.Resource {
	return &JoinKeyResource{}
}

func (r *JoinKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_join_key"
}

func (r *JoinKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Latchet Cloud join key. The raw `key` is returned once on creation and marked sensitive.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Join key UUID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Network UUID or name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Join key name.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"note": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional plain-text note copied to the first registered node.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"kind": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Classification (`server`, `computer`, `docker`, `kubernetes`, `app`, `ci`, `agent`, `phone`, `other`). Updatable in place.",
			},
			"app_language": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Application language when `kind = \"app\"` (`python`, `node`, `go`, `rust`). Updatable in place.",
			},
			"ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Lifetime of the join key itself in seconds.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace(), int64planmodifier.UseStateForUnknown()},
			},
			"node_ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Optional lifetime of nodes admitted by this key in seconds.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"max_uses": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Maximum number of times this key may be used.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"ephemeral_only": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether nodes admitted by this key are always ephemeral.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.RequiresReplace(), boolplanmodifier.UseStateForUnknown()},
			},
			"tags": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Policy tags applied to nodes admitted by this key.",
				PlanModifiers:       []planmodifier.List{listplanmodifier.RequiresReplace(), listplanmodifier.UseStateForUnknown()},
			},
			"allow_delegation": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether admitted nodes may delegate child keys.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.RequiresReplace(), boolplanmodifier.UseStateForUnknown()},
			},
			"delegable_tags": schema.ListAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Tags that admitted nodes may delegate.",
				PlanModifiers:       []planmodifier.List{listplanmodifier.RequiresReplace(), listplanmodifier.UseStateForUnknown()},
			},
			"delegable_max_ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Maximum TTL in seconds for delegated child keys and nodes.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"delegable_max_children": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Maximum combined live child nodes and unused child keys.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"delegable_persistent": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether delegated children may be persistent.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.RequiresReplace(), boolplanmodifier.UseStateForUnknown()},
			},
			"format": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Key format (`short` or `full`).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()},
			},
			"key": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "One-time raw join key secret returned on creation.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"key_prefix": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Non-sensitive display prefix of the join key.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"command": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "Paste-ready join command containing the raw key.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"uses": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Number of times this join key has been used.",
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Lifecycle status (`active`, `used`, `expired`, `revoked`).",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"expires_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Expiry timestamp (RFC 3339).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"revoked_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Revocation timestamp if revoked (RFC 3339).",
			},
		},
	}
}

func (r *JoinKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (r *JoinKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan JoinKeyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	tags, diags := listToStringSlice(ctx, plan.Tags)
	resp.Diagnostics.Append(diags...)
	delegableTags, diags := listToStringSlice(ctx, plan.DelegableTags)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := client.CreateJoinKeyRequest{
		Name:          plan.Name.ValueString(),
		Tags:          tags,
		DelegableTags: delegableTags,
	}
	if !plan.Note.IsNull() && !plan.Note.IsUnknown() {
		v := plan.Note.ValueString()
		createReq.Note = &v
	}
	if !plan.Kind.IsNull() && !plan.Kind.IsUnknown() {
		v := plan.Kind.ValueString()
		createReq.Kind = &v
	}
	if !plan.AppLanguage.IsNull() && !plan.AppLanguage.IsUnknown() {
		v := plan.AppLanguage.ValueString()
		createReq.AppLanguage = &v
	}
	if !plan.TTLSeconds.IsNull() && !plan.TTLSeconds.IsUnknown() {
		v := int32(plan.TTLSeconds.ValueInt64())
		createReq.TTLSeconds = &v
	}
	if !plan.NodeTTLSeconds.IsNull() && !plan.NodeTTLSeconds.IsUnknown() {
		v := int32(plan.NodeTTLSeconds.ValueInt64())
		createReq.NodeTTLSeconds = &v
	}
	if !plan.MaxUses.IsNull() && !plan.MaxUses.IsUnknown() {
		v := int32(plan.MaxUses.ValueInt64())
		createReq.MaxUses = &v
	}
	if !plan.EphemeralOnly.IsNull() && !plan.EphemeralOnly.IsUnknown() {
		v := plan.EphemeralOnly.ValueBool()
		createReq.EphemeralOnly = &v
	}
	if !plan.AllowDelegation.IsNull() && !plan.AllowDelegation.IsUnknown() {
		v := plan.AllowDelegation.ValueBool()
		createReq.AllowDelegation = &v
	}
	if !plan.DelegableMaxTTLSeconds.IsNull() && !plan.DelegableMaxTTLSeconds.IsUnknown() {
		v := int32(plan.DelegableMaxTTLSeconds.ValueInt64())
		createReq.DelegableMaxTTLSeconds = &v
	}
	if !plan.DelegableMaxChildren.IsNull() && !plan.DelegableMaxChildren.IsUnknown() {
		v := int32(plan.DelegableMaxChildren.ValueInt64())
		createReq.DelegableMaxChildren = &v
	}
	if !plan.DelegablePersistent.IsNull() && !plan.DelegablePersistent.IsUnknown() {
		v := plan.DelegablePersistent.ValueBool()
		createReq.DelegablePersistent = &v
	}
	if !plan.Format.IsNull() && !plan.Format.IsUnknown() {
		v := plan.Format.ValueString()
		createReq.Format = &v
	}

	created, err := r.client.CreateJoinKey(ctx, plan.Network.ValueString(), createReq)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Create Join Key", err.Error())
		return
	}

	plan.ID = types.StringValue(created.ID)
	plan.Key = types.StringValue(created.Key)
	plan.KeyPrefix = types.StringValue(created.KeyPrefix)
	plan.Command = types.StringValue(created.Command)
	plan.ExpiresAt = types.StringValue(created.ExpiresAt)
	if created.Format != "" {
		plan.Format = types.StringValue(created.Format)
	} else if plan.Format.IsUnknown() {
		plan.Format = types.StringNull()
	}

	// Read back summary fields (ttl_seconds, tags, status, created_at, etc.).
	keys, err := r.client.ListJoinKeys(ctx, plan.Network.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to Read Created Join Key", err.Error())
		return
	}
	for i := range keys {
		if keys[i].ID == created.ID {
			diags := applyJoinKeySummary(ctx, &plan, &keys[i])
			resp.Diagnostics.Append(diags...)
			break
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *JoinKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state JoinKeyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	keys, err := r.client.ListJoinKeys(ctx, state.Network.ValueString())
	if err != nil {
		if client.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to Read Join Keys", err.Error())
		return
	}

	for i := range keys {
		if keys[i].ID == state.ID.ValueString() {
			resp.Diagnostics.Append(applyJoinKeySummary(ctx, &state, &keys[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *JoinKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state JoinKeyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var appLang *string
	if !plan.AppLanguage.IsNull() && !plan.AppLanguage.IsUnknown() {
		v := plan.AppLanguage.ValueString()
		appLang = &v
	}
	updated, err := r.client.ReclassifyJoinKey(ctx, state.Network.ValueString(), state.ID.ValueString(), client.ReclassifyJoinKeyRequest{
		Kind:        plan.Kind.ValueString(),
		AppLanguage: appLang,
	})
	if err != nil {
		resp.Diagnostics.AddError("Failed to Reclassify Join Key", err.Error())
		return
	}

	// Preserve one-time secret fields from state.
	plan.Key = state.Key
	plan.Command = state.Command
	plan.Format = state.Format
	resp.Diagnostics.Append(applyJoinKeySummary(ctx, &plan, updated)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *JoinKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state JoinKeyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DeleteJoinKey(ctx, state.Network.ValueString(), state.ID.ValueString())
	if err != nil {
		// A join key that was already used (409 join_key_used) or deleted (404)
		// cannot be revoked again; treat destroy as complete.
		if client.IsNotFound(err) || client.IsConflictCode(err, "join_key_used") {
			return
		}
		resp.Diagnostics.AddError("Failed to Revoke Join Key", err.Error())
	}
}

func (r *JoinKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts, err := parseImportID(req.ID, 2, "<network>/<join_key_id>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	keys, err := r.client.ListJoinKeys(ctx, parts[0])
	if err != nil {
		resp.Diagnostics.AddError("Failed to Import Join Key", err.Error())
		return
	}
	for i := range keys {
		if keys[i].ID == parts[1] {
			state := JoinKeyResourceModel{
				Network: types.StringValue(parts[0]),
				Key:     types.StringNull(),
				Command: types.StringNull(),
				Format:  types.StringNull(),
			}
			resp.Diagnostics.Append(applyJoinKeySummary(ctx, &state, &keys[i])...)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("Join Key Not Found", fmt.Sprintf("Join key %q was not found in network %q.", parts[1], parts[0]))
}

func applyJoinKeySummary(ctx context.Context, model *JoinKeyResourceModel, k *client.JoinKeySummary) (diags diag.Diagnostics) {
	model.ID = types.StringValue(k.ID)
	model.Name = types.StringValue(k.Name)
	model.KeyPrefix = types.StringValue(k.KeyPrefix)
	model.TTLSeconds = types.Int64Value(int64(k.TTLSeconds))
	model.NodeTTLSeconds = int32PointerValue(k.NodeTTLSeconds)
	model.EphemeralOnly = types.BoolValue(k.EphemeralOnly)
	model.Note = stringPointerValue(k.Note)
	model.Kind = stringPointerValue(k.Kind)
	model.AppLanguage = stringPointerValue(k.AppLanguage)
	model.MaxUses = int32PointerValue(k.MaxUses)
	model.Uses = types.Int64Value(int64(k.Uses))
	model.AllowDelegation = types.BoolValue(k.AllowDelegation)
	model.DelegableMaxTTLSeconds = int32PointerValue(k.DelegableMaxTTLSeconds)
	model.DelegableMaxChildren = int32PointerValue(k.DelegableMaxChildren)
	model.DelegablePersistent = types.BoolValue(k.DelegablePersistent)
	model.Status = types.StringValue(k.Status)
	model.CreatedAt = types.StringValue(k.CreatedAt)
	model.ExpiresAt = types.StringValue(k.ExpiresAt)
	model.RevokedAt = stringPointerValue(k.RevokedAt)

	tagsList, d := stringSliceToList(ctx, k.Tags)
	diags.Append(d...)
	model.Tags = tagsList

	delTagsList, d := stringSliceToList(ctx, k.DelegableTags)
	diags.Append(d...)
	model.DelegableTags = delTagsList
	return diags
}
