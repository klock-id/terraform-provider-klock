package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                   = (*SecurityPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*SecurityPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*SecurityPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*SecurityPolicyResource)(nil)
)

const securityPolicySingletonID = "tenant-security-policy"

type SecurityPolicyResource struct {
	client *client.Client
}

type securityPolicyModel struct {
	ID                            types.String `tfsdk:"id"`
	BlockBreachedPasswords        types.Bool   `tfsdk:"block_breached_passwords"`
	MaxConcurrentSessions         types.Int64  `tfsdk:"max_concurrent_sessions"`
	SelfSignup                    types.Bool   `tfsdk:"self_signup"`
	AllowedOrigins                types.List   `tfsdk:"allowed_origins"`
	BotProvider                   types.String `tfsdk:"bot_provider"`
	SiteKey                       types.String `tfsdk:"site_key"`
	BotSecret                     types.String `tfsdk:"bot_secret"`
	BotSecretVersion              types.Int64  `tfsdk:"bot_secret_version"`
	AutoLinkVerifiedEmails        types.Bool   `tfsdk:"auto_link_verified_emails"`
	MFAPolicy                     types.String `tfsdk:"mfa_policy"`
	SMSOtpEnabled                 types.Bool   `tfsdk:"sms_otp_enabled"`
	FailedLoginLimit              types.Int64  `tfsdk:"failed_login_limit"`
	FailedLoginWindowSeconds      types.Int64  `tfsdk:"failed_login_window_seconds"`
	LockoutSeconds                types.Int64  `tfsdk:"lockout_seconds"`
	CredentialIPRateLimit         types.Int64  `tfsdk:"credential_ip_rate_limit"`
	CredentialIPRateWindowSeconds types.Int64  `tfsdk:"credential_ip_rate_window_seconds"`
	PreTokenWebhookURL            types.String `tfsdk:"pre_token_webhook_url"`
	PreTokenWebhookSecret         types.String `tfsdk:"pre_token_webhook_secret"`
	PreTokenWebhookSecretVersion  types.Int64  `tfsdk:"pre_token_webhook_secret_version"`
	PreTokenWebhookFailOpen       types.Bool   `tfsdk:"pre_token_webhook_fail_open"`
}

func NewSecurityPolicyResource() resource.Resource {
	return &SecurityPolicyResource{}
}

func (r *SecurityPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_policy"
}

func (r *SecurityPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages tenant-wide authentication, CORS, rate limiting, BotGuard, MFA policy, and pre-token webhook settings.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"block_breached_passwords": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"max_concurrent_sessions": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"self_signup": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"allowed_origins": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"bot_provider": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"site_key": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"bot_secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "Bot protection secret (write-only; never stored in Terraform state).",
			},
			"bot_secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only bot_secret.",
			},
			"auto_link_verified_emails": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"mfa_policy": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{
					validateOneOfString("mfa_policy", "optional", "required_all", "required_non_sso"),
				},
			},
			"sms_otp_enabled": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"failed_login_limit": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"failed_login_window_seconds": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"lockout_seconds": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"credential_ip_rate_limit": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"credential_ip_rate_window_seconds": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"pre_token_webhook_url": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "HTTPS pre-token webhook URL (or \"\" to clear). Changing this value requires recent strong authentication (step-up); API-key-only credentials receive 403 step_up_required unless the server is configured with a step-up bridge.",
				Validators: []validator.String{
					validateOptionalHTTPSURLString("pre_token_webhook_url"),
				},
			},
			"pre_token_webhook_secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "Pre-token webhook HMAC secret (write-only; never stored in Terraform state). Changing it requires recent strong authentication (step-up).",
			},
			"pre_token_webhook_secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only pre_token_webhook_secret.",
			},
			"pre_token_webhook_fail_open": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *SecurityPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *SecurityPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg securityPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("bot_secret"), "bot_secret", "bot_secret_version", cfg.BotSecret, cfg.BotSecretVersion)
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("pre_token_webhook_secret"), "pre_token_webhook_secret", "pre_token_webhook_secret_version", cfg.PreTokenWebhookSecret, cfg.PreTokenWebhookSecretVersion)
}

func (r *SecurityPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state, cfg securityPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	botTargetChanged := !plan.BotProvider.IsUnknown() && !plan.SiteKey.IsUnknown() &&
		(!plan.BotProvider.Equal(state.BotProvider) || !plan.SiteKey.Equal(state.SiteKey)) &&
		plan.BotProvider.ValueString() != ""
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("bot_secret"), "bot_secret", "bot_secret_version", cfg.BotSecret, plan.BotSecretVersion, state.BotSecretVersion, botTargetChanged)

	webhookURLChanged := !plan.PreTokenWebhookURL.IsUnknown() && !plan.PreTokenWebhookURL.Equal(state.PreTokenWebhookURL)
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("pre_token_webhook_secret"), "pre_token_webhook_secret", "pre_token_webhook_secret_version", cfg.PreTokenWebhookSecret, plan.PreTokenWebhookSecretVersion, state.PreTokenWebhookSecretVersion, webhookURLChanged)
}

func buildSecurityPolicyInput(ctx context.Context, current *client.SecurityPolicy, m securityPolicyModel, diags *diag.Diagnostics) client.SecurityPolicy {
	out := client.SecurityPolicy{}
	if current != nil {
		out = *current
	}
	if out.AllowedOrigins == nil {
		out.AllowedOrigins = []string{}
	}
	if !m.BlockBreachedPasswords.IsNull() && !m.BlockBreachedPasswords.IsUnknown() {
		out.BlockBreachedPasswords = m.BlockBreachedPasswords.ValueBool()
	}
	if !m.MaxConcurrentSessions.IsNull() && !m.MaxConcurrentSessions.IsUnknown() {
		out.MaxConcurrentSessions = int(m.MaxConcurrentSessions.ValueInt64())
	}
	if !m.SelfSignup.IsNull() && !m.SelfSignup.IsUnknown() {
		out.SelfSignup = m.SelfSignup.ValueBool()
	}
	if !m.AllowedOrigins.IsNull() && !m.AllowedOrigins.IsUnknown() {
		origins := stringSliceFromList(ctx, m.AllowedOrigins, diags)
		if origins == nil {
			origins = []string{}
		}
		out.AllowedOrigins = origins
	}
	if !m.BotProvider.IsNull() && !m.BotProvider.IsUnknown() {
		out.BotProvider = m.BotProvider.ValueString()
	}
	if !m.SiteKey.IsNull() && !m.SiteKey.IsUnknown() {
		out.SiteKey = m.SiteKey.ValueString()
	}
	if !m.BotSecret.IsNull() && !m.BotSecret.IsUnknown() {
		out.BotSecret = stringPtr(m.BotSecret)
	}
	if !m.AutoLinkVerifiedEmails.IsNull() && !m.AutoLinkVerifiedEmails.IsUnknown() {
		out.AutoLinkVerifiedEmails = boolPtr(m.AutoLinkVerifiedEmails)
	}
	if !m.MFAPolicy.IsNull() && !m.MFAPolicy.IsUnknown() {
		out.MFAPolicy = stringPtr(m.MFAPolicy)
	}
	if !m.SMSOtpEnabled.IsNull() && !m.SMSOtpEnabled.IsUnknown() {
		out.SMSOtpEnabled = boolPtr(m.SMSOtpEnabled)
	}
	if !m.FailedLoginLimit.IsNull() && !m.FailedLoginLimit.IsUnknown() {
		out.FailedLoginLimit = intPtr(m.FailedLoginLimit)
	}
	if !m.FailedLoginWindowSeconds.IsNull() && !m.FailedLoginWindowSeconds.IsUnknown() {
		out.FailedLoginWindowSeconds = intPtr(m.FailedLoginWindowSeconds)
	}
	if !m.LockoutSeconds.IsNull() && !m.LockoutSeconds.IsUnknown() {
		out.LockoutSeconds = intPtr(m.LockoutSeconds)
	}
	if !m.CredentialIPRateLimit.IsNull() && !m.CredentialIPRateLimit.IsUnknown() {
		out.CredentialIPRateLimit = intPtr(m.CredentialIPRateLimit)
	}
	if !m.CredentialIPRateWindowSeconds.IsNull() && !m.CredentialIPRateWindowSeconds.IsUnknown() {
		out.CredentialIPRateWindowSeconds = intPtr(m.CredentialIPRateWindowSeconds)
	}
	if !m.PreTokenWebhookURL.IsNull() && !m.PreTokenWebhookURL.IsUnknown() {
		out.PreTokenWebhookURL = stringPtr(m.PreTokenWebhookURL)
	}
	if !m.PreTokenWebhookSecret.IsNull() && !m.PreTokenWebhookSecret.IsUnknown() {
		out.PreTokenWebhookSecret = stringPtr(m.PreTokenWebhookSecret)
	}
	if !m.PreTokenWebhookFailOpen.IsNull() && !m.PreTokenWebhookFailOpen.IsUnknown() {
		out.PreTokenWebhookFailOpen = boolPtr(m.PreTokenWebhookFailOpen)
	}
	return out
}

func applySecurityPolicyToModel(out *client.SecurityPolicy, m *securityPolicyModel) {
	m.ID = types.StringValue(securityPolicySingletonID)
	m.BlockBreachedPasswords = types.BoolValue(out.BlockBreachedPasswords)
	m.MaxConcurrentSessions = types.Int64Value(int64(out.MaxConcurrentSessions))
	m.SelfSignup = types.BoolValue(out.SelfSignup)
	m.AllowedOrigins = listFromStringSlice(out.AllowedOrigins)
	m.BotProvider = types.StringValue(out.BotProvider)
	m.SiteKey = types.StringValue(out.SiteKey)
	m.AutoLinkVerifiedEmails = types.BoolValue(out.AutoLinkVerifiedEmails != nil && *out.AutoLinkVerifiedEmails)
	mfa := "optional"
	if out.MFAPolicy != nil && *out.MFAPolicy != "" {
		mfa = *out.MFAPolicy
	}
	m.MFAPolicy = types.StringValue(mfa)
	m.SMSOtpEnabled = types.BoolValue(out.SMSOtpEnabled != nil && *out.SMSOtpEnabled)
	intOrZero := func(v *int) int64 {
		if v == nil {
			return 0
		}
		return int64(*v)
	}
	m.FailedLoginLimit = types.Int64Value(intOrZero(out.FailedLoginLimit))
	m.FailedLoginWindowSeconds = types.Int64Value(intOrZero(out.FailedLoginWindowSeconds))
	m.LockoutSeconds = types.Int64Value(intOrZero(out.LockoutSeconds))
	m.CredentialIPRateLimit = types.Int64Value(intOrZero(out.CredentialIPRateLimit))
	m.CredentialIPRateWindowSeconds = types.Int64Value(intOrZero(out.CredentialIPRateWindowSeconds))
	if out.PreTokenWebhookURL != nil {
		m.PreTokenWebhookURL = types.StringValue(*out.PreTokenWebhookURL)
	} else {
		m.PreTokenWebhookURL = types.StringValue("")
	}
	m.PreTokenWebhookFailOpen = types.BoolValue(out.PreTokenWebhookFailOpen != nil && *out.PreTokenWebhookFailOpen)
}

func (r *SecurityPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg securityPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddWarning(
		"Klock security policy is a tenant singleton",
		"Creating klock_security_policy updates the existing tenant security policy in place.",
	)
	plan.BotSecret = cfg.BotSecret
	plan.PreTokenWebhookSecret = cfg.PreTokenWebhookSecret
	current, err := r.client.GetSecurityPolicy(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock security policy", err.Error())
		return
	}
	in := buildSecurityPolicyInput(ctx, current, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateSecurityPolicy(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error configuring Klock security policy", stepUpHint(err))
		return
	}
	applySecurityPolicyToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SecurityPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state securityPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetSecurityPolicy(ctx)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock security policy", err.Error())
		return
	}
	applySecurityPolicyToModel(out, &state)
	if state.BotSecretVersion.IsNull() || state.BotSecretVersion.IsUnknown() {
		state.BotSecretVersion = types.Int64Value(1)
	}
	if state.PreTokenWebhookSecretVersion.IsNull() || state.PreTokenWebhookSecretVersion.IsUnknown() {
		state.PreTokenWebhookSecretVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SecurityPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg securityPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	botVersionChanged := !plan.BotSecretVersion.Equal(state.BotSecretVersion)
	if botVersionChanged && cfg.BotSecret.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("bot_secret"),
			"Missing bot_secret for version change",
			"bot_secret_version changed, but bot_secret is not set in configuration. Set bot_secret to update the bot protection secret.",
		)
	}
	webhookVersionChanged := !plan.PreTokenWebhookSecretVersion.Equal(state.PreTokenWebhookSecretVersion)
	if webhookVersionChanged && cfg.PreTokenWebhookSecret.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("pre_token_webhook_secret"),
			"Missing pre_token_webhook_secret for version change",
			"pre_token_webhook_secret_version changed, but pre_token_webhook_secret is not set in configuration. Set pre_token_webhook_secret to update the pre-token webhook secret.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	botTargetChanged := (!plan.BotProvider.Equal(state.BotProvider) || !plan.SiteKey.Equal(state.SiteKey)) &&
		plan.BotProvider.ValueString() != ""
	if botVersionChanged || (botTargetChanged && !cfg.BotSecret.IsNull() && !cfg.BotSecret.IsUnknown()) {
		plan.BotSecret = cfg.BotSecret
	} else {
		plan.BotSecret = types.StringNull()
	}
	webhookURLCleared := !plan.PreTokenWebhookURL.Equal(state.PreTokenWebhookURL) &&
		state.PreTokenWebhookURL.ValueString() != "" &&
		plan.PreTokenWebhookURL.ValueString() == ""
	webhookURLChanged := !plan.PreTokenWebhookURL.Equal(state.PreTokenWebhookURL) &&
		plan.PreTokenWebhookURL.ValueString() != ""
	if webhookURLCleared {
		// Clear the stored pre-token webhook secret alongside the cleared URL.
		plan.PreTokenWebhookSecret = types.StringValue("")
	} else if webhookVersionChanged || (webhookURLChanged && !cfg.PreTokenWebhookSecret.IsNull() && !cfg.PreTokenWebhookSecret.IsUnknown()) {
		plan.PreTokenWebhookSecret = cfg.PreTokenWebhookSecret
	} else {
		plan.PreTokenWebhookSecret = types.StringNull()
	}
	current, err := r.client.GetSecurityPolicy(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock security policy", err.Error())
		return
	}
	in := buildSecurityPolicyInput(ctx, current, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateSecurityPolicy(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock security policy", stepUpHint(err))
		return
	}
	applySecurityPolicyToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SecurityPolicyResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Klock retains tenant security policy",
		"Klock does not expose a security policy delete endpoint; removing klock_security_policy from Terraform state leaves the tenant policy unchanged.",
	)
}

func (r *SecurityPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateSingletonImportID(securityPolicySingletonID, req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), securityPolicySingletonID)...)
}
