package provider

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                   = (*SCIMOutboundTargetResource)(nil)
	_ resource.ResourceWithValidateConfig = (*SCIMOutboundTargetResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*SCIMOutboundTargetResource)(nil)
	_ resource.ResourceWithImportState    = (*SCIMOutboundTargetResource)(nil)
)

type SCIMOutboundTargetResource struct {
	client *client.Client
}

type scimOutboundTargetModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	BaseURL           types.String `tfsdk:"base_url"`
	AuthType          types.String `tfsdk:"auth_type"`
	Secret            types.String `tfsdk:"secret"`
	SecretVersion     types.Int64  `tfsdk:"secret_version"`
	OAuthTokenURL     types.String `tfsdk:"oauth_token_url"`
	OAuthClientID     types.String `tfsdk:"oauth_client_id"`
	OAuthScopes       types.String `tfsdk:"oauth_scopes"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	SyncUsers         types.Bool   `tfsdk:"sync_users"`
	SyncGroups        types.Bool   `tfsdk:"sync_groups"`
	DeprovisionAction types.String `tfsdk:"deprovision_action"`
	ScopeMode         types.String `tfsdk:"scope_mode"`
	AllowedRoleIDs    types.Set    `tfsdk:"allowed_role_ids"`
	OAuthClientIDRef  types.String `tfsdk:"oauth_client_id_ref"`
	SAMLAppIDRef      types.String `tfsdk:"saml_app_id_ref"`
}

func NewSCIMOutboundTargetResource() resource.Resource {
	return &SCIMOutboundTargetResource{}
}

func (r *SCIMOutboundTargetResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scim_outbound_target"
}

func (r *SCIMOutboundTargetResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an outbound SCIM 2.0 provisioning target (e.g. Cloudflare Zero Trust, AWS IAM Identity Center).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Display name for the outbound SCIM target.",
				Validators: []validator.String{
					validateNonEmptyString("name"),
				},
			},
			"base_url": schema.StringAttribute{
				Required:    true,
				Description: "HTTPS SCIM 2.0 base URL.",
				Validators: []validator.String{
					validateHTTPSURLString("base_url"),
					validateNoTrailingSlash("base_url"),
				},
			},
			"auth_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("bearer"),
				Description: "Authentication type: bearer or oauth2_client_credentials.",
				Validators: []validator.String{
					validateOneOfString("auth_type", "bearer", "oauth2_client_credentials"),
				},
			},
			"secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "Bearer token or OAuth2 client secret (required on create; write-only, never stored in Terraform state). The Klock API does not support clearing a stored secret in place; replace the target to remove it.",
			},
			"secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only secret.",
			},
			"oauth_token_url": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "OAuth2 token endpoint URL when auth_type is oauth2_client_credentials.",
			},
			"oauth_client_id": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "OAuth2 client_id when auth_type is oauth2_client_credentials.",
			},
			"oauth_scopes": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Space-delimited OAuth2 scopes when auth_type is oauth2_client_credentials.",
			},
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"sync_users": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"sync_groups": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"deprovision_action": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("deactivate"),
				Description: "Deprovisioning behavior: deactivate or delete.",
				Validators: []validator.String{
					validateOneOfString("deprovision_action", "deactivate", "delete"),
				},
			},
			"scope_mode": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("all_users"),
				Description: "Provisioning scope: all_users, assigned_roles, or app_policy.",
				Validators: []validator.String{
					validateOneOfString("scope_mode", "all_users", "assigned_roles", "app_policy"),
				},
			},
			"allowed_role_ids": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Description: "Role UUIDs synced when scope_mode is assigned_roles.",
			},
			"oauth_client_id_ref": schema.StringAttribute{
				Optional:    true,
				Description: "Linked OIDC client UUID when scope_mode is app_policy.",
				Validators: []validator.String{
					validateUUIDString("oauth_client_id_ref"),
				},
			},
			"saml_app_id_ref": schema.StringAttribute{
				Optional:    true,
				Description: "Linked SAML app UUID when scope_mode is app_policy.",
				Validators: []validator.String{
					validateUUIDString("saml_app_id_ref"),
				},
			},
		},
	}
}

func (r *SCIMOutboundTargetResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *SCIMOutboundTargetResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg scimOutboundTargetModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("secret"), "secret", "secret_version", cfg.Secret, cfg.SecretVersion)

	if !cfg.AuthType.IsNull() && !cfg.AuthType.IsUnknown() && cfg.AuthType.ValueString() == "oauth2_client_credentials" {
		if !cfg.OAuthTokenURL.IsUnknown() {
			raw := strings.TrimSpace(cfg.OAuthTokenURL.ValueString())
			u, err := url.Parse(raw)
			if raw == "" || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
				resp.Diagnostics.AddAttributeError(
					path.Root("oauth_token_url"),
					"Invalid oauth_token_url",
					"oauth_token_url must be a valid HTTPS URL (without credentials, query strings, or fragments) when auth_type is oauth2_client_credentials.",
				)
			}
		}
		if !cfg.OAuthClientID.IsUnknown() && strings.TrimSpace(cfg.OAuthClientID.ValueString()) == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("oauth_client_id"),
				"Missing oauth_client_id",
				"oauth_client_id must be non-empty when auth_type is oauth2_client_credentials.",
			)
		}
	}
}

func validateSCIMAuthTypeChange(diags *diag.Diagnostics, plan, state, cfg scimOutboundTargetModel) {
	if plan.AuthType.IsUnknown() || state.AuthType.IsUnknown() {
		return
	}
	if plan.AuthType.Equal(state.AuthType) {
		return
	}
	secretMissing := cfg.Secret.IsNull() || (!cfg.Secret.IsUnknown() && strings.TrimSpace(cfg.Secret.ValueString()) == "")
	if plan.AuthType.ValueString() == "oauth2_client_credentials" {
		versionUnchanged := !plan.SecretVersion.IsUnknown() && !state.SecretVersion.IsUnknown() &&
			plan.SecretVersion.Equal(state.SecretVersion)
		if secretMissing || versionUnchanged {
			diags.AddAttributeError(
				path.Root("secret"),
				"New secret required when switching auth_type to oauth2_client_credentials",
				"Changing auth_type to oauth2_client_credentials requires setting a new OAuth2 client secret in secret and incrementing secret_version so the previous bearer token is not reused.",
			)
		}
		return
	}
	if secretMissing {
		diags.AddAttributeError(
			path.Root("secret"),
			"New secret required when changing auth_type",
			"Changing auth_type requires providing a new secret for the selected authentication type.",
		)
	}
}

func (r *SCIMOutboundTargetResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state, cfg scimOutboundTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateSCIMAuthTypeChange(&resp.Diagnostics, plan, state, cfg)
	if resp.Diagnostics.HasError() {
		return
	}
	endpointChanged := (!plan.BaseURL.IsUnknown() && !plan.BaseURL.Equal(state.BaseURL)) ||
		(!plan.OAuthTokenURL.IsUnknown() && !plan.OAuthTokenURL.Equal(state.OAuthTokenURL)) ||
		(!plan.AuthType.IsUnknown() && !plan.AuthType.Equal(state.AuthType))
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("secret"), "secret", "secret_version", cfg.Secret, plan.SecretVersion, state.SecretVersion, endpointChanged)
}

func buildOutboundSCIMInput(ctx context.Context, m scimOutboundTargetModel, diags *diag.Diagnostics) client.OutboundScimTargetInput {
	return client.OutboundScimTargetInput{
		Name:              m.Name.ValueString(),
		BaseURL:           m.BaseURL.ValueString(),
		AuthType:          stringPtr(m.AuthType),
		Secret:            stringPtr(m.Secret),
		OAuthTokenURL:     stringPtr(m.OAuthTokenURL),
		OAuthClientID:     stringPtr(m.OAuthClientID),
		OAuthScopes:       stringPtr(m.OAuthScopes),
		Enabled:           boolPtr(m.Enabled),
		SyncUsers:         boolPtr(m.SyncUsers),
		SyncGroups:        boolPtr(m.SyncGroups),
		DeprovisionAction: stringPtr(m.DeprovisionAction),
		ScopeMode:         stringPtr(m.ScopeMode),
		AllowedRoleIDs:    stringSlicePtrFromSet(ctx, m.AllowedRoleIDs, diags),
		OAuthClientIDRef:  stringPtr(m.OAuthClientIDRef),
		SAMLAppIDRef:      stringPtr(m.SAMLAppIDRef),
	}
}

func applyOutboundSCIMToModel(out *client.OutboundScimTarget, m *scimOutboundTargetModel) {
	m.ID = types.StringValue(out.ID)
	m.Name = types.StringValue(out.Name)
	m.BaseURL = types.StringValue(out.BaseURL)
	m.AuthType = types.StringValue(out.AuthType)
	m.OAuthTokenURL = types.StringValue(out.OAuthTokenURL)
	m.OAuthClientID = types.StringValue(out.OAuthClientID)
	m.OAuthScopes = types.StringValue(out.OAuthScopes)
	m.Enabled = types.BoolValue(out.Enabled)
	m.SyncUsers = types.BoolValue(out.SyncUsers)
	m.SyncGroups = types.BoolValue(out.SyncGroups)
	m.DeprovisionAction = types.StringValue(out.DeprovisionAction)
	m.ScopeMode = types.StringValue(out.ScopeMode)
	m.AllowedRoleIDs = setFromStringSlice(out.AllowedRoleIDs)
	if out.OAuthClientIDRef != nil && *out.OAuthClientIDRef != "" {
		m.OAuthClientIDRef = types.StringValue(*out.OAuthClientIDRef)
	} else {
		m.OAuthClientIDRef = types.StringNull()
	}
	if out.SAMLAppIDRef != nil && *out.SAMLAppIDRef != "" {
		m.SAMLAppIDRef = types.StringValue(*out.SAMLAppIDRef)
	} else {
		m.SAMLAppIDRef = types.StringNull()
	}
}

func (r *SCIMOutboundTargetResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg scimOutboundTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.Secret = cfg.Secret
	in := buildOutboundSCIMInput(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateOutboundScimTarget(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating outbound SCIM target", err.Error())
		return
	}
	applyOutboundSCIMToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SCIMOutboundTargetResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state scimOutboundTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetOutboundScimTarget(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading outbound SCIM target", err.Error())
		return
	}
	applyOutboundSCIMToModel(out, &state)
	if state.SecretVersion.IsNull() || state.SecretVersion.IsUnknown() {
		state.SecretVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SCIMOutboundTargetResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg scimOutboundTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	secretVersionChanged := !plan.SecretVersion.Equal(state.SecretVersion)
	if secretVersionChanged && cfg.Secret.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("secret"),
			"Missing secret for version change",
			"secret_version changed, but secret is not set in configuration. Set secret to update the SCIM outbound target credential.",
		)
		return
	}
	validateSCIMAuthTypeChange(&resp.Diagnostics, plan, state, cfg)
	if resp.Diagnostics.HasError() {
		return
	}
	endpointChanged := !plan.BaseURL.Equal(state.BaseURL) ||
		!plan.OAuthTokenURL.Equal(state.OAuthTokenURL) ||
		!plan.AuthType.Equal(state.AuthType)
	if secretVersionChanged || (endpointChanged && !cfg.Secret.IsNull() && !cfg.Secret.IsUnknown()) {
		plan.Secret = cfg.Secret
	} else {
		plan.Secret = types.StringNull()
	}
	in := buildOutboundSCIMInput(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateOutboundScimTarget(ctx, state.ID.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating outbound SCIM target", err.Error())
		return
	}
	applyOutboundSCIMToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SCIMOutboundTargetResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state scimOutboundTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteOutboundScimTarget(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting outbound SCIM target", err.Error())
	}
}

func (r *SCIMOutboundTargetResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("scim target id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
