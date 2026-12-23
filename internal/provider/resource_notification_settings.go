package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*NotificationSettingsResource)(nil)
	_ resource.ResourceWithImportState = (*NotificationSettingsResource)(nil)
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
	SMTPPasswordConfigured       types.Bool   `tfsdk:"smtp_password_configured"`
	SMTPTLSMode                  types.String `tfsdk:"smtp_tls_mode"`
	Templates                    types.Map    `tfsdk:"templates"`
	SMSProvider                  types.String `tfsdk:"sms_provider"`
	SMSFromNumber                types.String `tfsdk:"sms_from_number"`
	SMSTwilioAccountSID          types.String `tfsdk:"sms_twilio_account_sid"`
	SMSTwilioAuthToken           types.String `tfsdk:"sms_twilio_auth_token"`
	SMSTwilioAuthTokenConfigured types.Bool   `tfsdk:"sms_twilio_auth_token_configured"`
	SMSWebhookURL                types.String `tfsdk:"sms_webhook_url"`
	SMSWebhookSecret             types.String `tfsdk:"sms_webhook_secret"`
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
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"from_name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"smtp_host": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"smtp_port": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
			"smtp_username": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"smtp_password": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
			},
			"smtp_password_configured": schema.BoolAttribute{
				Computed: true,
			},
			"smtp_tls_mode": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("starttls"),
			},
			"templates": schema.MapNestedAttribute{
				Optional: true,
				Computed: true,
				Default:  mapdefault.StaticValue(types.MapValueMust(emailTemplateObjectType, map[string]attr.Value{})),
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
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("none"),
			},
			"sms_from_number": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"sms_twilio_account_sid": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"sms_twilio_auth_token": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
			},
			"sms_twilio_auth_token_configured": schema.BoolAttribute{
				Computed: true,
			},
			"sms_webhook_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"sms_webhook_secret": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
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

func buildNotificationSettingsInput(ctx context.Context, m notificationSettingsModel, diags *diag.Diagnostics) client.NotificationSettingsInput {
	rawTemplates := make(map[string]emailTemplateModel)
	if !m.Templates.IsNull() && !m.Templates.IsUnknown() {
		diags.Append(m.Templates.ElementsAs(ctx, &rawTemplates, false)...)
	}
	templates := make(map[string]client.EmailTemplate, len(rawTemplates))
	for k, v := range rawTemplates {
		templates[k] = client.EmailTemplate{
			Subject: v.Subject.ValueString(),
			Body:    v.Body.ValueString(),
		}
	}
	return client.NotificationSettingsInput{
		FromAddress:         m.FromAddress.ValueString(),
		FromName:            m.FromName.ValueString(),
		SMTPHost:            m.SMTPHost.ValueString(),
		SMTPPort:            int(m.SMTPPort.ValueInt64()),
		SMTPUsername:        m.SMTPUsername.ValueString(),
		SMTPPassword:        stringPtr(m.SMTPPassword),
		SMTPTLSMode:         m.SMTPTLSMode.ValueString(),
		Templates:           templates,
		SMSProvider:         m.SMSProvider.ValueString(),
		SMSFromNumber:       m.SMSFromNumber.ValueString(),
		SMSTwilioAccountSID: m.SMSTwilioAccountSID.ValueString(),
		SMSTwilioAuthToken:  stringPtr(m.SMSTwilioAuthToken),
		SMSWebhookURL:       m.SMSWebhookURL.ValueString(),
		SMSWebhookSecret:    stringPtr(m.SMSWebhookSecret),
	}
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
	var plan notificationSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildNotificationSettingsInput(ctx, plan, &resp.Diagnostics)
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
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *NotificationSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan notificationSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildNotificationSettingsInput(ctx, plan, &resp.Diagnostics)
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

func (r *NotificationSettingsResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *NotificationSettingsResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), notificationSettingsSingletonID)...)
}
