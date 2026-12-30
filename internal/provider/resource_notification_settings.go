package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                   = (*NotificationSettingsResource)(nil)
	_ resource.ResourceWithValidateConfig = (*NotificationSettingsResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*NotificationSettingsResource)(nil)
	_ resource.ResourceWithImportState    = (*NotificationSettingsResource)(nil)
)

const notificationSettingsSingletonID = "tenant-notification-settings"

var emailTemplateObjectType = types.ObjectType{
	AttrTypes: map[string]attr.Type{
		"subject": types.StringType,
		"body":    types.StringType,
	},
}

type NotificationSettingsResource struct {
	client *client.Client
}

type emailTemplateModel struct {
	Subject types.String `tfsdk:"subject"`
	Body    types.String `tfsdk:"body"`
}

type notificationSettingsModel struct {
	ID                           types.String `tfsdk:"id"`
	FromAddress                  types.String `tfsdk:"from_address"`
	FromName                     types.String `tfsdk:"from_name"`
	SMTPHost                     types.String `tfsdk:"smtp_host"`
	SMTPPort                     types.Int64  `tfsdk:"smtp_port"`
	SMTPUsername                 types.String `tfsdk:"smtp_username"`
	SMTPPassword                 types.String `tfsdk:"smtp_password"`
	SMTPPasswordVersion          types.Int64  `tfsdk:"smtp_password_version"`
	SMTPPasswordConfigured       types.Bool   `tfsdk:"smtp_password_configured"`
	SMTPTLSMode                  types.String `tfsdk:"smtp_tls_mode"`
	Templates                    types.Map    `tfsdk:"templates"`
	SMSProvider                  types.String `tfsdk:"sms_provider"`
	SMSFromNumber                types.String `tfsdk:"sms_from_number"`
	SMSTwilioAccountSID          types.String `tfsdk:"sms_twilio_account_sid"`
	SMSTwilioAuthToken           types.String `tfsdk:"sms_twilio_auth_token"`
	SMSTwilioAuthTokenVersion    types.Int64  `tfsdk:"sms_twilio_auth_token_version"`
	SMSTwilioAuthTokenConfigured types.Bool   `tfsdk:"sms_twilio_auth_token_configured"`
	SMSWebhookURL                types.String `tfsdk:"sms_webhook_url"`
	SMSWebhookSecret             types.String `tfsdk:"sms_webhook_secret"`
	SMSWebhookSecretVersion      types.Int64  `tfsdk:"sms_webhook_secret_version"`
	SMSWebhookSecretConfigured   types.Bool   `tfsdk:"sms_webhook_secret_configured"`
}

func NewNotificationSettingsResource() resource.Resource {
	return &NotificationSettingsResource{}
}

func (r *NotificationSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notification_settings"
}

func (r *NotificationSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages tenant email (SMTP), email templates, and SMS (Twilio / webhook) notification settings.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"from_address": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"from_name": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"smtp_host": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"smtp_port": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"smtp_username": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"smtp_password": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "SMTP password (write-only; never stored in Terraform state).",
			},
			"smtp_password_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only smtp_password.",
			},
			"smtp_password_configured": schema.BoolAttribute{
				Computed: true,
			},
			"smtp_tls_mode": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"templates": schema.MapNestedAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"subject": schema.StringAttribute{
							Optional: true,
							Computed: true,
							Default:  stringdefault.StaticString(""),
						},
						"body": schema.StringAttribute{
							Optional: true,
							Computed: true,
							Default:  stringdefault.StaticString(""),
						},
					},
				},
			},
			"sms_provider": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"sms_from_number": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"sms_twilio_account_sid": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"sms_twilio_auth_token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "Twilio auth token (write-only; never stored in Terraform state).",
			},
			"sms_twilio_auth_token_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only sms_twilio_auth_token.",
			},
			"sms_twilio_auth_token_configured": schema.BoolAttribute{
				Computed: true,
			},
			"sms_webhook_url": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"sms_webhook_secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "SMS webhook secret (write-only; never stored in Terraform state).",
			},
			"sms_webhook_secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only sms_webhook_secret.",
			},
			"sms_webhook_secret_configured": schema.BoolAttribute{
				Computed: true,
			},
		},
	}
}

func (r *NotificationSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *NotificationSettingsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg notificationSettingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("smtp_password"), "smtp_password", "smtp_password_version", cfg.SMTPPassword, cfg.SMTPPasswordVersion)
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("sms_twilio_auth_token"), "sms_twilio_auth_token", "sms_twilio_auth_token_version", cfg.SMSTwilioAuthToken, cfg.SMSTwilioAuthTokenVersion)
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("sms_webhook_secret"), "sms_webhook_secret", "sms_webhook_secret_version", cfg.SMSWebhookSecret, cfg.SMSWebhookSecretVersion)
}

func validateTwilioSIDChange(diags *diag.Diagnostics, plan, state, cfg notificationSettingsModel) {
	if plan.SMSProvider.IsUnknown() || plan.SMSTwilioAccountSID.IsUnknown() || state.SMSTwilioAccountSID.IsUnknown() {
		return
	}
	if plan.SMSProvider.ValueString() != "twilio" || plan.SMSTwilioAccountSID.ValueString() == "" {
		return
	}
	sidChanged := !plan.SMSTwilioAccountSID.Equal(state.SMSTwilioAccountSID)
	if !sidChanged {
		return
	}
	tokenMissing := cfg.SMSTwilioAuthToken.IsNull() || (!cfg.SMSTwilioAuthToken.IsUnknown() && strings.TrimSpace(cfg.SMSTwilioAuthToken.ValueString()) == "")
	if state.SMSTwilioAccountSID.ValueString() != "" {
		versionUnchanged := !plan.SMSTwilioAuthTokenVersion.IsUnknown() && !state.SMSTwilioAuthTokenVersion.IsUnknown() &&
			plan.SMSTwilioAuthTokenVersion.Equal(state.SMSTwilioAuthTokenVersion)
		if tokenMissing || versionUnchanged {
			diags.AddAttributeError(
				path.Root("sms_twilio_auth_token"),
				"New sms_twilio_auth_token required for sms_twilio_account_sid change",
				"Changing sms_twilio_account_sid requires providing a new sms_twilio_auth_token and incrementing sms_twilio_auth_token_version so the previous Twilio account's auth token is not reused.",
			)
		}
		return
	}
	if tokenMissing {
		diags.AddAttributeError(
			path.Root("sms_twilio_auth_token"),
			"Missing sms_twilio_auth_token for Twilio SMS provider",
			"Enabling Twilio SMS with sms_twilio_account_sid requires setting sms_twilio_auth_token.",
		)
	}
}

func (r *NotificationSettingsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state, cfg notificationSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateTwilioSIDChange(&resp.Diagnostics, plan, state, cfg)
	if resp.Diagnostics.HasError() {
		return
	}
	smtpHostChanged := !plan.SMTPHost.IsUnknown() && !plan.SMTPHost.Equal(state.SMTPHost) && plan.SMTPHost.ValueString() != ""
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("smtp_password"), "smtp_password", "smtp_password_version", cfg.SMTPPassword, plan.SMTPPasswordVersion, state.SMTPPasswordVersion, smtpHostChanged)

	twilioTargetChanged := !plan.SMSProvider.IsUnknown() && !plan.SMSTwilioAccountSID.IsUnknown() &&
		(!plan.SMSProvider.Equal(state.SMSProvider) || !plan.SMSTwilioAccountSID.Equal(state.SMSTwilioAccountSID)) &&
		plan.SMSProvider.ValueString() == "twilio"
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("sms_twilio_auth_token"), "sms_twilio_auth_token", "sms_twilio_auth_token_version", cfg.SMSTwilioAuthToken, plan.SMSTwilioAuthTokenVersion, state.SMSTwilioAuthTokenVersion, twilioTargetChanged)

	smsWebhookChanged := !plan.SMSWebhookURL.IsUnknown() && !plan.SMSProvider.IsUnknown() &&
		(!plan.SMSWebhookURL.Equal(state.SMSWebhookURL) || !plan.SMSProvider.Equal(state.SMSProvider)) &&
		plan.SMSWebhookURL.ValueString() != ""
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("sms_webhook_secret"), "sms_webhook_secret", "sms_webhook_secret_version", cfg.SMSWebhookSecret, plan.SMSWebhookSecretVersion, state.SMSWebhookSecretVersion, smsWebhookChanged)
}

func buildNotificationSettingsInput(ctx context.Context, current *client.NotificationSettings, m notificationSettingsModel, diags *diag.Diagnostics) client.NotificationSettingsInput {
	in := client.NotificationSettingsInput{
		SMTPTLSMode: "starttls",
		SMSProvider: "none",
		Templates:   map[string]client.EmailTemplate{},
	}
	if current != nil {
		in.FromAddress = current.FromAddress
		in.FromName = current.FromName
		in.SMTPHost = current.SMTPHost
		in.SMTPPort = current.SMTPPort
		in.SMTPUsername = current.SMTPUsername
		if current.SMTPTLSMode != "" {
			in.SMTPTLSMode = current.SMTPTLSMode
		}
		if current.Templates != nil {
			in.Templates = current.Templates
		}
		if current.SMSProvider != "" {
			in.SMSProvider = current.SMSProvider
		}
		in.SMSFromNumber = current.SMSFromNumber
		in.SMSTwilioAccountSID = current.SMSTwilioAccountSID
		in.SMSWebhookURL = current.SMSWebhookURL
	}
	if !m.FromAddress.IsNull() && !m.FromAddress.IsUnknown() {
		in.FromAddress = m.FromAddress.ValueString()
	}
	if !m.FromName.IsNull() && !m.FromName.IsUnknown() {
		in.FromName = m.FromName.ValueString()
	}
	if !m.SMTPHost.IsNull() && !m.SMTPHost.IsUnknown() {
		in.SMTPHost = m.SMTPHost.ValueString()
	}
	if !m.SMTPPort.IsNull() && !m.SMTPPort.IsUnknown() {
		in.SMTPPort = int(m.SMTPPort.ValueInt64())
	}
	if !m.SMTPUsername.IsNull() && !m.SMTPUsername.IsUnknown() {
		in.SMTPUsername = m.SMTPUsername.ValueString()
	}
	if !m.SMTPPassword.IsNull() && !m.SMTPPassword.IsUnknown() {
		in.SMTPPassword = stringPtr(m.SMTPPassword)
	}
	if !m.SMTPTLSMode.IsNull() && !m.SMTPTLSMode.IsUnknown() {
		in.SMTPTLSMode = m.SMTPTLSMode.ValueString()
	}
	if !m.Templates.IsNull() && !m.Templates.IsUnknown() {
		rawTemplates := make(map[string]emailTemplateModel)
		diags.Append(m.Templates.ElementsAs(ctx, &rawTemplates, false)...)
		templates := make(map[string]client.EmailTemplate, len(rawTemplates))
		for k, v := range rawTemplates {
			templates[k] = client.EmailTemplate{
				Subject: v.Subject.ValueString(),
				Body:    v.Body.ValueString(),
			}
		}
		in.Templates = templates
	}
	if !m.SMSProvider.IsNull() && !m.SMSProvider.IsUnknown() {
		in.SMSProvider = m.SMSProvider.ValueString()
	}
	if !m.SMSFromNumber.IsNull() && !m.SMSFromNumber.IsUnknown() {
		in.SMSFromNumber = m.SMSFromNumber.ValueString()
	}
	if !m.SMSTwilioAccountSID.IsNull() && !m.SMSTwilioAccountSID.IsUnknown() {
		in.SMSTwilioAccountSID = m.SMSTwilioAccountSID.ValueString()
	}
	if !m.SMSTwilioAuthToken.IsNull() && !m.SMSTwilioAuthToken.IsUnknown() {
		in.SMSTwilioAuthToken = stringPtr(m.SMSTwilioAuthToken)
	}
	if !m.SMSWebhookURL.IsNull() && !m.SMSWebhookURL.IsUnknown() {
		in.SMSWebhookURL = m.SMSWebhookURL.ValueString()
	}
	if !m.SMSWebhookSecret.IsNull() && !m.SMSWebhookSecret.IsUnknown() {
		in.SMSWebhookSecret = stringPtr(m.SMSWebhookSecret)
	}
	return in
}

func applyNotificationSettingsToModel(out *client.NotificationSettings, m *notificationSettingsModel) {
	m.ID = types.StringValue(notificationSettingsSingletonID)
	m.FromAddress = types.StringValue(out.FromAddress)
	m.FromName = types.StringValue(out.FromName)
	m.SMTPHost = types.StringValue(out.SMTPHost)
	m.SMTPPort = types.Int64Value(int64(out.SMTPPort))
	m.SMTPUsername = types.StringValue(out.SMTPUsername)
	m.SMTPPasswordConfigured = types.BoolValue(out.SMTPPasswordConfigured)
	tlsMode := out.SMTPTLSMode
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	m.SMTPTLSMode = types.StringValue(tlsMode)

	tmplElems := make(map[string]attr.Value, len(out.Templates))
	for k, v := range out.Templates {
		tmplElems[k] = types.ObjectValueMust(emailTemplateObjectType.AttrTypes, map[string]attr.Value{
			"subject": types.StringValue(v.Subject),
			"body":    types.StringValue(v.Body),
		})
	}
	m.Templates = types.MapValueMust(emailTemplateObjectType, tmplElems)

	smsProvider := out.SMSProvider
	if smsProvider == "" {
		smsProvider = "none"
	}
	m.SMSProvider = types.StringValue(smsProvider)
	m.SMSFromNumber = types.StringValue(out.SMSFromNumber)
	m.SMSTwilioAccountSID = types.StringValue(out.SMSTwilioAccountSID)
	m.SMSTwilioAuthTokenConfigured = types.BoolValue(out.SMSTwilioAuthTokenConfigured)
	m.SMSWebhookURL = types.StringValue(out.SMSWebhookURL)
	m.SMSWebhookSecretConfigured = types.BoolValue(out.SMSWebhookSecretConfigured)
}

func (r *NotificationSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg notificationSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddWarning(
		"Klock notification settings are a tenant singleton",
		"Creating klock_notification_settings updates the existing tenant notification settings in place.",
	)
	plan.SMTPPassword = cfg.SMTPPassword
	plan.SMSTwilioAuthToken = cfg.SMSTwilioAuthToken
	plan.SMSWebhookSecret = cfg.SMSWebhookSecret
	current, err := r.client.GetNotificationSettings(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock notification settings", err.Error())
		return
	}
	in := buildNotificationSettingsInput(ctx, current, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateNotificationSettings(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error configuring Klock notification settings", err.Error())
		return
	}
	applyNotificationSettingsToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NotificationSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state notificationSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetNotificationSettings(ctx)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock notification settings", err.Error())
		return
	}
	applyNotificationSettingsToModel(out, &state)
	if state.SMTPPasswordVersion.IsNull() || state.SMTPPasswordVersion.IsUnknown() {
		state.SMTPPasswordVersion = types.Int64Value(1)
	}
	if state.SMSTwilioAuthTokenVersion.IsNull() || state.SMSTwilioAuthTokenVersion.IsUnknown() {
		state.SMSTwilioAuthTokenVersion = types.Int64Value(1)
	}
	if state.SMSWebhookSecretVersion.IsNull() || state.SMSWebhookSecretVersion.IsUnknown() {
		state.SMSWebhookSecretVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *NotificationSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg notificationSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	smtpVersionChanged := !plan.SMTPPasswordVersion.Equal(state.SMTPPasswordVersion)
	if smtpVersionChanged && cfg.SMTPPassword.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("smtp_password"),
			"Missing smtp_password for version change",
			"smtp_password_version changed, but smtp_password is not set in configuration. Set smtp_password to update the SMTP password.",
		)
	}
	twilioVersionChanged := !plan.SMSTwilioAuthTokenVersion.Equal(state.SMSTwilioAuthTokenVersion)
	if twilioVersionChanged && cfg.SMSTwilioAuthToken.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("sms_twilio_auth_token"),
			"Missing sms_twilio_auth_token for version change",
			"sms_twilio_auth_token_version changed, but sms_twilio_auth_token is not set in configuration. Set sms_twilio_auth_token to update the Twilio auth token.",
		)
	}
	smsWebhookVersionChanged := !plan.SMSWebhookSecretVersion.Equal(state.SMSWebhookSecretVersion)
	if smsWebhookVersionChanged && cfg.SMSWebhookSecret.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("sms_webhook_secret"),
			"Missing sms_webhook_secret for version change",
			"sms_webhook_secret_version changed, but sms_webhook_secret is not set in configuration. Set sms_webhook_secret to update the SMS webhook secret.",
		)
	}
	validateTwilioSIDChange(&resp.Diagnostics, plan, state, cfg)
	if resp.Diagnostics.HasError() {
		return
	}

	smtpHostChanged := !plan.SMTPHost.Equal(state.SMTPHost) && plan.SMTPHost.ValueString() != ""
	if smtpVersionChanged || (smtpHostChanged && !cfg.SMTPPassword.IsNull() && !cfg.SMTPPassword.IsUnknown()) {
		plan.SMTPPassword = cfg.SMTPPassword
	} else {
		plan.SMTPPassword = types.StringNull()
	}
	twilioTargetChanged := (!plan.SMSProvider.Equal(state.SMSProvider) || !plan.SMSTwilioAccountSID.Equal(state.SMSTwilioAccountSID)) &&
		plan.SMSProvider.ValueString() == "twilio"
	if twilioVersionChanged || (twilioTargetChanged && !cfg.SMSTwilioAuthToken.IsNull() && !cfg.SMSTwilioAuthToken.IsUnknown()) {
		plan.SMSTwilioAuthToken = cfg.SMSTwilioAuthToken
	} else {
		plan.SMSTwilioAuthToken = types.StringNull()
	}
	smsWebhookChanged := (!plan.SMSWebhookURL.Equal(state.SMSWebhookURL) || !plan.SMSProvider.Equal(state.SMSProvider)) &&
		plan.SMSWebhookURL.ValueString() != ""
	if smsWebhookVersionChanged || (smsWebhookChanged && !cfg.SMSWebhookSecret.IsNull() && !cfg.SMSWebhookSecret.IsUnknown()) {
		plan.SMSWebhookSecret = cfg.SMSWebhookSecret
	} else {
		plan.SMSWebhookSecret = types.StringNull()
	}
	current, err := r.client.GetNotificationSettings(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock notification settings", err.Error())
		return
	}
	in := buildNotificationSettingsInput(ctx, current, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateNotificationSettings(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock notification settings", err.Error())
		return
	}
	applyNotificationSettingsToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *NotificationSettingsResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Klock retains tenant notification settings",
		"Klock does not expose a notification settings delete endpoint; removing klock_notification_settings from Terraform state leaves the tenant settings unchanged.",
	)
}

func (r *NotificationSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateSingletonImportID(notificationSettingsSingletonID, req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), notificationSettingsSingletonID)...)
}
