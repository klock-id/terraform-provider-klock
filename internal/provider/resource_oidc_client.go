package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                   = (*OIDCClientResource)(nil)
	_ resource.ResourceWithValidateConfig = (*OIDCClientResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*OIDCClientResource)(nil)
	_ resource.ResourceWithImportState    = (*OIDCClientResource)(nil)
)

type OIDCClientResource struct {
	client *client.Client
}

type oidcClientModel struct {
	ID                               types.String `tfsdk:"id"`
	ClientID                         types.String `tfsdk:"client_id"`
	Name                             types.String `tfsdk:"name"`
	Confidential                     types.Bool   `tfsdk:"confidential"`
	GrantTypes                       types.List   `tfsdk:"grant_types"`
	RedirectURIs                     types.List   `tfsdk:"redirect_uris"`
	Scopes                           types.List   `tfsdk:"scopes"`
	DefaultScopes                    types.List   `tfsdk:"default_scopes"`
	PostLogoutRedirectURIs           types.List   `tfsdk:"post_logout_redirect_uris"`
	WebOrigins                       types.List   `tfsdk:"web_origins"`
	RequirePKCE                      types.Bool   `tfsdk:"require_pkce"`
	Enabled                          types.Bool   `tfsdk:"enabled"`
	ConsentRequired                  types.Bool   `tfsdk:"consent_required"`
	DisplayClientOnScreen            types.Bool   `tfsdk:"display_client_on_screen"`
	ConsentScreenText                types.String `tfsdk:"consent_screen_text"`
	Description                      types.String `tfsdk:"description"`
	RootURL                          types.String `tfsdk:"root_url"`
	HomeURL                          types.String `tfsdk:"home_url"`
	AdminURL                         types.String `tfsdk:"admin_url"`
	LoginTheme                       types.String `tfsdk:"login_theme"`
	FrontChannelLogoutEnabled        types.Bool   `tfsdk:"front_channel_logout_enabled"`
	BackchannelLogoutURL             types.String `tfsdk:"backchannel_logout_url"`
	BackchannelLogoutSessionRequired types.Bool   `tfsdk:"backchannel_logout_session_required"`
	BackchannelLogoutRevokeOffline   types.Bool   `tfsdk:"backchannel_logout_revoke_offline"`
	LogoutConfirmation               types.Bool   `tfsdk:"logout_confirmation"`
	RequireDPoP                      types.Bool   `tfsdk:"require_dpop"`
	AlwaysDisplayInUI                types.Bool   `tfsdk:"always_display_in_ui"`
	AccessPolicy                     types.String `tfsdk:"access_policy"`
	AllowedRoles                     types.List   `tfsdk:"allowed_roles"`
	AllowedUserIDs                   types.List   `tfsdk:"allowed_user_ids"`
	AccessTokenTTLSeconds            types.Int64  `tfsdk:"access_token_ttl_seconds"`
	IDTokenTTLSeconds                types.Int64  `tfsdk:"id_token_ttl_seconds"`
	RefreshTokenTTLSeconds           types.Int64  `tfsdk:"refresh_token_ttl_seconds"`
	DefaultMaxAgeSeconds             types.Int64  `tfsdk:"default_max_age_seconds"`
	IDTokenSignedResponseAlg         types.String `tfsdk:"id_token_signed_response_alg"`
	TokenEndpointAuthMethod          types.String `tfsdk:"token_endpoint_auth_method"`
	JWKSURI                          types.String `tfsdk:"jwks_uri"`
	JWKSJSON                         types.String `tfsdk:"jwks_json"`
	SecretVersion                    types.Int64  `tfsdk:"secret_version"`
	ClientSecret                     types.String `tfsdk:"client_secret"`
}

func NewOIDCClientResource() resource.Resource {
	return &OIDCClientResource{}
}

func (r *OIDCClientResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_client"
}

func (r *OIDCClientResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an OIDC / OAuth 2.1 client application in Klock.id.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"client_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "OAuth2 client_id. Immutable after creation.",
				Validators: []validator.String{
					validateClientIDString(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Human-readable application name.",
				Validators: []validator.String{
					validateNonEmptyString("name"),
				},
			},
			"confidential": schema.BoolAttribute{
				Required: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
				Description: "Whether the client is confidential (has a client secret or private_key_jwt). Immutable after creation.",
			},
			"grant_types": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Enabled OAuth2 grant types (e.g. authorization_code, refresh_token, client_credentials).",
				Validators: []validator.List{
					validateStringListNonEmpty("grant type"),
				},
			},
			"redirect_uris": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Allowed exact OAuth2 redirect URIs (required non-empty when authorization_code is in grant_types).",
				Validators: []validator.List{
					validateRedirectURIList(),
				},
			},
			"scopes": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Allowed scopes for this client.",
				Validators: []validator.List{
					validateTokenStringsList("scope", false),
				},
			},
			"default_scopes": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"post_logout_redirect_uris": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"web_origins": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"require_pkce": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"consent_required": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"display_client_on_screen": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"consent_screen_text": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"root_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"home_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"admin_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"login_theme": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("klock.v1"),
			},
			"front_channel_logout_enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"backchannel_logout_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"backchannel_logout_session_required": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"backchannel_logout_revoke_offline": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"logout_confirmation": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"require_dpop": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"always_display_in_ui": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"access_policy": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("everyone"),
			},
			"allowed_roles": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"allowed_user_ids": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"access_token_ttl_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"id_token_ttl_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"refresh_token_ttl_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"default_max_age_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"id_token_signed_response_alg": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "ID token signing algorithm (e.g. RS256 or EdDSA; empty uses tenant default).",
			},
			"token_endpoint_auth_method": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "Token endpoint auth method: client_secret_basic, client_secret_post, client_secret_both, private_key_jwt, or none. Defaults to client_secret_basic for confidential clients and none for public clients.",
				Validators: []validator.String{
					validateOneOfString("token_endpoint_auth_method", "client_secret_basic", "client_secret_post", "client_secret_both", "private_key_jwt", "none"),
				},
			},
			"jwks_uri": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					validateOptionalJWKSURIString(),
				},
			},
			"jwks_json": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					validateOptionalJWKSJSONString(),
				},
			},
			"secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to rotate the client secret for confidential clients.",
			},
			"client_secret": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Plaintext client secret returned upon creation or rotation (empty for public or private_key_jwt clients). WARNING: This secret is stored in Terraform state until rotated or replaced; use an encrypted remote state backend with restricted access.",
			},
		},
	}
}

func (r *OIDCClientResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *OIDCClientResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg oidcClientModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.TokenEndpointAuthMethod.IsNull() && !cfg.TokenEndpointAuthMethod.IsUnknown() &&
		cfg.TokenEndpointAuthMethod.ValueString() == "private_key_jwt" &&
		!cfg.JWKSURI.IsUnknown() && !cfg.JWKSJSON.IsUnknown() {
		jwksURI := strings.TrimSpace(cfg.JWKSURI.ValueString())
		jwksJSON := strings.TrimSpace(cfg.JWKSJSON.ValueString())
		if jwksURI == "" && jwksJSON == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("token_endpoint_auth_method"),
				"Missing JWKS for private_key_jwt",
				"token_endpoint_auth_method = \"private_key_jwt\" requires setting either jwks_uri or jwks_json.",
			)
		}
	}
	if cfg.GrantTypes.IsNull() || cfg.GrantTypes.IsUnknown() || cfg.RedirectURIs.IsNull() || cfg.RedirectURIs.IsUnknown() {
		return
	}
	var grantElems []types.String
	resp.Diagnostics.Append(cfg.GrantTypes.ElementsAs(ctx, &grantElems, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	hasAuthCode := false
	for _, g := range grantElems {
		if g.IsUnknown() {
			return
		}
		if !g.IsNull() && g.ValueString() == "authorization_code" {
			hasAuthCode = true
		}
	}
	if !hasAuthCode {
		return
	}
	var uriElems []types.String
	resp.Diagnostics.Append(cfg.RedirectURIs.ElementsAs(ctx, &uriElems, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if len(uriElems) == 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("redirect_uris"),
			"Invalid redirect_uris",
			"redirect_uris must contain at least one value when authorization_code is in grant_types",
		)
		return
	}
	for _, u := range uriElems {
		if u.IsUnknown() {
			continue
		}
		if u.IsNull() || strings.TrimSpace(u.ValueString()) == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("redirect_uris"),
				"Invalid redirect_uris",
				"redirect_uris must not contain empty values",
			)
			return
		}
	}
}

func (r *OIDCClientResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state oidcClientModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.SecretVersion.Equal(state.SecretVersion) {
		plan.ClientSecret = state.ClientSecret
	} else {
		plan.ClientSecret = types.StringUnknown()
	}
	// Preserve the server-assigned auth method when the user did not set it.
	if plan.TokenEndpointAuthMethod.IsNull() && !state.TokenEndpointAuthMethod.IsNull() {
		plan.TokenEndpointAuthMethod = state.TokenEndpointAuthMethod
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func clientInputFromModel(ctx context.Context, m oidcClientModel, diags *diag.Diagnostics) client.ClientInput {
	return client.ClientInput{
		ClientID:                         m.ClientID.ValueString(),
		Name:                             m.Name.ValueString(),
		Confidential:                     m.Confidential.ValueBool(),
		GrantTypes:                       stringSliceFromList(ctx, m.GrantTypes, diags),
		RedirectURIs:                     stringSliceFromList(ctx, m.RedirectURIs, diags),
		Scopes:                           stringSliceFromList(ctx, m.Scopes, diags),
		DefaultScopes:                    stringSlicePtrFromList(ctx, m.DefaultScopes, diags),
		PostLogoutRedirectURIs:           stringSlicePtrFromList(ctx, m.PostLogoutRedirectURIs, diags),
		WebOrigins:                       stringSlicePtrFromList(ctx, m.WebOrigins, diags),
		RequirePKCE:                      boolPtr(m.RequirePKCE),
		Enabled:                          boolPtr(m.Enabled),
		ConsentRequired:                  boolPtr(m.ConsentRequired),
		DisplayClientOnScreen:            boolPtr(m.DisplayClientOnScreen),
		ConsentScreenText:                stringPtr(m.ConsentScreenText),
		Description:                      stringPtr(m.Description),
		RootURL:                          stringPtr(m.RootURL),
		HomeURL:                          stringPtr(m.HomeURL),
		AdminURL:                         stringPtr(m.AdminURL),
		LoginTheme:                       stringPtr(m.LoginTheme),
		FrontChannelLogoutEnabled:        boolPtr(m.FrontChannelLogoutEnabled),
		BackchannelLogoutURL:             stringPtr(m.BackchannelLogoutURL),
		BackchannelLogoutSessionRequired: boolPtr(m.BackchannelLogoutSessionRequired),
		BackchannelLogoutRevokeOffline:   boolPtr(m.BackchannelLogoutRevokeOffline),
		LogoutConfirmation:               boolPtr(m.LogoutConfirmation),
		RequireDPoP:                      boolPtr(m.RequireDPoP),
		AlwaysDisplayInUI:                boolPtr(m.AlwaysDisplayInUI),
		AccessPolicy:                     stringPtr(m.AccessPolicy),
		AllowedRoles:                     stringSlicePtrFromList(ctx, m.AllowedRoles, diags),
		AllowedUserIDs:                   stringSlicePtrFromList(ctx, m.AllowedUserIDs, diags),
		AccessTokenTTLSeconds:            intPtr(m.AccessTokenTTLSeconds),
		IDTokenTTLSeconds:                intPtr(m.IDTokenTTLSeconds),
		RefreshTokenTTLSeconds:           intPtr(m.RefreshTokenTTLSeconds),
		DefaultMaxAgeSeconds:             intPtr(m.DefaultMaxAgeSeconds),
		IDTokenSignedResponseAlg:         stringPtr(m.IDTokenSignedResponseAlg),
		TokenEndpointAuthMethod:          stringPtr(m.TokenEndpointAuthMethod),
		JWKSURI:                          stringPtr(m.JWKSURI),
		JWKSJSON:                         stringPtr(m.JWKSJSON),
	}
}

func applyAdminClientDTO(m *oidcClientModel, out *client.AdminClient) {
	m.ID = types.StringValue(out.ID)
	m.ClientID = types.StringValue(out.ClientID)
	m.Name = types.StringValue(out.Name)
	m.Confidential = types.BoolValue(out.Confidential)
	m.GrantTypes = listFromStringSlice(out.GrantTypes)
	m.RedirectURIs = listFromStringSlice(out.RedirectURIs)
	m.Scopes = listFromStringSlice(out.Scopes)
	m.DefaultScopes = listFromStringSlice(out.DefaultScopes)
	m.PostLogoutRedirectURIs = listFromStringSlice(out.PostLogoutRedirectURIs)
	m.WebOrigins = listFromStringSlice(out.WebOrigins)
	m.RequirePKCE = types.BoolValue(out.RequirePKCE)
	m.Enabled = types.BoolValue(out.Enabled)
	m.ConsentRequired = types.BoolValue(out.ConsentRequired)
	m.DisplayClientOnScreen = types.BoolValue(out.DisplayClientOnScreen)
	m.ConsentScreenText = types.StringValue(out.ConsentScreenText)
	m.Description = types.StringValue(out.Description)
	m.RootURL = types.StringValue(out.RootURL)
	m.HomeURL = types.StringValue(out.HomeURL)
	m.AdminURL = types.StringValue(out.AdminURL)
	m.LoginTheme = types.StringValue(out.LoginTheme)
	m.FrontChannelLogoutEnabled = types.BoolValue(out.FrontChannelLogoutEnabled)
	m.BackchannelLogoutURL = types.StringValue(out.BackchannelLogoutURL)
	m.BackchannelLogoutSessionRequired = types.BoolValue(out.BackchannelLogoutSessionRequired)
	m.BackchannelLogoutRevokeOffline = types.BoolValue(out.BackchannelLogoutRevokeOffline)
	m.LogoutConfirmation = types.BoolValue(out.LogoutConfirmation)
	m.RequireDPoP = types.BoolValue(out.RequireDPoP)
	m.AlwaysDisplayInUI = types.BoolValue(out.AlwaysDisplayInUI)
	m.AccessPolicy = types.StringValue(out.AccessPolicy)
	m.AllowedRoles = listFromStringSlice(out.AllowedRoles)
	m.AllowedUserIDs = listFromStringSlice(out.AllowedUserIDs)
	m.AccessTokenTTLSeconds = types.Int64Value(int64(out.AccessTokenTTLSeconds))
	m.IDTokenTTLSeconds = types.Int64Value(int64(out.IDTokenTTLSeconds))
	m.RefreshTokenTTLSeconds = types.Int64Value(int64(out.RefreshTokenTTLSeconds))
	m.DefaultMaxAgeSeconds = types.Int64Value(int64(out.DefaultMaxAgeSeconds))
	m.IDTokenSignedResponseAlg = types.StringValue(out.IDTokenSignedResponseAlg)
	m.TokenEndpointAuthMethod = types.StringValue(out.TokenEndpointAuthMethod)
	m.JWKSURI = types.StringValue(out.JWKSURI)
	m.JWKSJSON = types.StringValue(out.JWKSJSON)
}

func (r *OIDCClientResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan oidcClientModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := clientInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, secret, err := r.client.CreateClient(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock OIDC client", err.Error())
		return
	}
	applyAdminClientDTO(&plan, out)
	plan.ClientSecret = types.StringValue(secret)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OIDCClientResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state oidcClientModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetClient(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock OIDC client", err.Error())
		return
	}
	applyAdminClientDTO(&state, out)
	if state.SecretVersion.IsNull() || state.SecretVersion.IsUnknown() {
		state.SecretVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *OIDCClientResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state oidcClientModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := clientInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateClient(ctx, state.ID.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock OIDC client", err.Error())
		return
	}
	secret := state.ClientSecret
	if !plan.SecretVersion.Equal(state.SecretVersion) {
		rotated, err := r.client.RotateClientSecret(ctx, state.ID.ValueString())
		if err != nil {
			// The update already succeeded; re-read the client if possible and
			// persist the refreshed state with the prior secret_version so the
			// next apply retries rotation without repeating the config update.
			if refreshed, getErr := r.client.GetClient(ctx, state.ID.ValueString()); getErr == nil {
				out = refreshed
			}
			applyAdminClientDTO(&state, out)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			resp.Diagnostics.AddError(
				"Error rotating Klock OIDC client secret",
				fmt.Sprintf("%s — the client configuration update succeeded, but the secret rotation request failed or timed out. If the rotation committed server-side, the previous client_secret in state is now invalid and the new secret was lost in transit; keep secret_version incremented and re-apply to rotate again and capture a valid secret.", err.Error()),
			)
			return
		}
		secret = types.StringValue(rotated)
	}
	applyAdminClientDTO(&plan, out)
	plan.ClientSecret = secret
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OIDCClientResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state oidcClientModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteClient(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock OIDC client", err.Error())
	}
}

func (r *OIDCClientResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("client id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
