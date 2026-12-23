package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*SecurityPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*SecurityPolicyResource)(nil)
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
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"max_concurrent_sessions": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"self_signup": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"allowed_origins": schema.ListAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			},
			"bot_provider": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"site_key": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"bot_secret": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
			},
			"auto_link_verified_emails": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"mfa_policy": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("optional"),
			},
			"sms_otp_enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"failed_login_limit": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"failed_login_window_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"lockout_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"credential_ip_rate_limit": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"credential_ip_rate_window_seconds": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"pre_token_webhook_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"pre_token_webhook_secret": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
			},
			"pre_token_webhook_fail_open": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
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

func buildSecurityPolicyInput(ctx context.Context, m securityPolicyModel, diags *diag.Diagnostics) client.SecurityPolicy {
	origins := stringSliceFromList(ctx, m.AllowedOrigins, diags)
	if origins == nil {
		origins = []string{}
	}
	return client.SecurityPolicy{
		BlockBreachedPasswords:        m.BlockBreachedPasswords.ValueBool(),
		MaxConcurrentSessions:         int(m.MaxConcurrentSessions.ValueInt64()),
		SelfSignup:                    m.SelfSignup.ValueBool(),
		AllowedOrigins:                origins,
		BotProvider:                   m.BotProvider.ValueString(),
		SiteKey:                       m.SiteKey.ValueString(),
		BotSecret:                     stringPtr(m.BotSecret),
		AutoLinkVerifiedEmails:        boolPtr(m.AutoLinkVerifiedEmails),
		MFAPolicy:                     stringPtr(m.MFAPolicy),
		SMSOtpEnabled:                 boolPtr(m.SMSOtpEnabled),
		FailedLoginLimit:              intPtr(m.FailedLoginLimit),
		FailedLoginWindowSeconds:      intPtr(m.FailedLoginWindowSeconds),
		LockoutSeconds:                intPtr(m.LockoutSeconds),
		CredentialIPRateLimit:         intPtr(m.CredentialIPRateLimit),
		CredentialIPRateWindowSeconds: intPtr(m.CredentialIPRateWindowSeconds),
		PreTokenWebhookURL:            stringPtr(m.PreTokenWebhookURL),
		PreTokenWebhookSecret:         stringPtr(m.PreTokenWebhookSecret),
		PreTokenWebhookFailOpen:       boolPtr(m.PreTokenWebhookFailOpen),
	}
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
	var plan securityPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildSecurityPolicyInput(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateSecurityPolicy(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error configuring Klock security policy", err.Error())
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
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SecurityPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan securityPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildSecurityPolicyInput(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateSecurityPolicy(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock security policy", err.Error())
		return
	}
	applySecurityPolicyToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SecurityPolicyResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *SecurityPolicyResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), securityPolicySingletonID)...)
}
