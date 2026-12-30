package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*SCIMTokenResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*SCIMTokenResource)(nil)
	_ resource.ResourceWithImportState = (*SCIMTokenResource)(nil)
)

type SCIMTokenResource struct {
	client *client.Client
}

type scimTokenModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	OrganizationID types.String `tfsdk:"organization_id"`
	RoleID         types.String `tfsdk:"role_id"`
	ExpiresAt      types.String `tfsdk:"expires_at"`
	TokenVersion   types.Int64  `tfsdk:"token_version"`
	Prefix         types.String `tfsdk:"prefix"`
	Secret         types.String `tfsdk:"secret"`
}

func NewSCIMTokenResource() resource.Resource {
	return &SCIMTokenResource{}
}

func (r *SCIMTokenResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scim_token"
}

func (r *SCIMTokenResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an inbound SCIM 2.0 bearer token for Workforce or Organization directory sync.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Token UUID. Changes when token_version is incremented to rotate the token.",
			},
			"name": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					validateNonEmptyString("name"),
				},
			},
			"organization_id": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Optional organization UUID to scope inbound SCIM provisioning.",
				Validators: []validator.String{
					validateUUIDString("organization_id"),
				},
			},
			"role_id": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Optional role UUID assigned to provisioned users (required when organization_id is set).",
				Validators: []validator.String{
					validateUUIDString("role_id"),
				},
			},
			"expires_at": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Optional RFC3339 expiration timestamp.",
				Validators: []validator.String{
					validateRFC3339String(),
				},
			},
			"token_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to rotate the SCIM bearer token (mints a new token and revokes the previous one).",
			},
			"prefix": schema.StringAttribute{
				Computed: true,
			},
			"secret": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Plaintext SCIM bearer token returned upon creation or rotation. WARNING: This secret is stored in Terraform state until rotated or replaced; use an encrypted remote state backend with restricted access.",
			},
		},
	}
}

func (r *SCIMTokenResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type", fmt.Sprintf("Expected *client.Client, got %T", req.ProviderData))
		return
	}
	r.client = c
}

func (r *SCIMTokenResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state scimTokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.TokenVersion.Equal(state.TokenVersion) {
		plan.ID = state.ID
		plan.Prefix = state.Prefix
		plan.Secret = state.Secret
	} else {
		plan.ID = types.StringUnknown()
		plan.Prefix = types.StringUnknown()
		plan.Secret = types.StringUnknown()
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func applySCIMTokenToModel(tok client.ScimToken, m *scimTokenModel) {
	m.ID = types.StringValue(tok.ID)
	m.Name = types.StringValue(tok.Name)
	m.Prefix = types.StringValue(tok.Prefix)
	if tok.OrganizationID != nil && *tok.OrganizationID != "" {
		m.OrganizationID = types.StringValue(*tok.OrganizationID)
	} else {
		m.OrganizationID = types.StringNull()
	}
	if tok.RoleID != nil && *tok.RoleID != "" {
		m.RoleID = types.StringValue(*tok.RoleID)
	} else {
		m.RoleID = types.StringNull()
	}
	m.ExpiresAt = reconcileTimestamp(m.ExpiresAt, tok.ExpiresAt)
}

func (r *SCIMTokenResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan scimTokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	expiresAt := normalizeRFC3339UTC(plan.ExpiresAt)
	out, err := r.client.CreateScimToken(ctx, client.ScimTokenInput{
		Name:           plan.Name.ValueString(),
		OrganizationID: stringPtr(plan.OrganizationID),
		RoleID:         stringPtr(plan.RoleID),
		ExpiresAt:      stringPtr(expiresAt),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock SCIM token", err.Error())
		return
	}
	applySCIMTokenToModel(out.Token, &plan)
	plan.Secret = types.StringValue(out.Secret)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SCIMTokenResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state scimTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	tok, err := r.client.GetScimToken(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock SCIM token", err.Error())
		return
	}
	applySCIMTokenToModel(*tok, &state)
	if state.TokenVersion.IsNull() || state.TokenVersion.IsUnknown() {
		state.TokenVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SCIMTokenResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state scimTokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.TokenVersion.Equal(state.TokenVersion) {
		out, err := r.client.RotateScimToken(ctx, state.ID.ValueString())
		if err != nil {
			// Check whether the previous token is still active. RotateScimToken
			// revokes the old token and mints a new UUID, so a not-found/revoked
			// lookup means rotation may have committed server-side while the
			// response (and new one-time secret) was lost.
			if refreshed, getErr := r.client.GetScimToken(ctx, state.ID.ValueString()); getErr == nil {
				applySCIMTokenToModel(*refreshed, &state)
				resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
				resp.Diagnostics.AddError("Error rotating Klock SCIM token", err.Error())
				return
			} else if client.IsNotFound(getErr) {
				resp.Diagnostics.AddError(
					"Error rotating Klock SCIM token (previous token is no longer active)",
					fmt.Sprintf("%s — the previous SCIM token (%s) is now revoked or missing. Rotation may have succeeded server-side with its new one-time secret lost in transit; inspect Klock SCIM tokens, revoke any orphaned replacement token, and re-apply to provision a fresh token.", err.Error(), state.ID.ValueString()),
				)
				return
			}
			resp.Diagnostics.AddError("Error rotating Klock SCIM token", err.Error())
			return
		}
		applySCIMTokenToModel(out.Token, &plan)
		plan.Secret = types.StringValue(out.Secret)
	} else {
		plan.ID = state.ID
		plan.Prefix = state.Prefix
		plan.Secret = state.Secret
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SCIMTokenResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state scimTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.RevokeScimToken(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error revoking Klock SCIM token", err.Error())
	}
}

func (r *SCIMTokenResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("scim token id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
