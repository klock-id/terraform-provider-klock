package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                   = (*BrokerResource)(nil)
	_ resource.ResourceWithValidateConfig = (*BrokerResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*BrokerResource)(nil)
	_ resource.ResourceWithImportState    = (*BrokerResource)(nil)
)

const nilUUID = "00000000-0000-0000-0000-000000000000"

type BrokerResource struct {
	client *client.Client
}

type brokerModel struct {
	ID                    types.String `tfsdk:"id"`
	Slug                  types.String `tfsdk:"slug"`
	Protocol              types.String `tfsdk:"protocol"`
	ClientID              types.String `tfsdk:"client_id"`
	ClientSecret          types.String `tfsdk:"client_secret"`
	ClientSecretVersion   types.Int64  `tfsdk:"client_secret_version"`
	Issuer                types.String `tfsdk:"issuer"`
	AuthorizationURL      types.String `tfsdk:"authorization_url"`
	TokenURL              types.String `tfsdk:"token_url"`
	JWKSURL               types.String `tfsdk:"jwks_url"`
	UserInfoURL           types.String `tfsdk:"user_info_url"`
	Scopes                types.List   `tfsdk:"scopes"`
	IDPMetadataXML        types.String `tfsdk:"idp_metadata_xml"`
	IDPMetadataXMLVersion types.Int64  `tfsdk:"idp_metadata_xml_version"`
	EmailDomains          types.Set    `tfsdk:"email_domains"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	OrganizationID        types.String `tfsdk:"organization_id"`
}

func NewBrokerResource() resource.Resource {
	return &BrokerResource{}
}

func (r *BrokerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_broker"
}

func (r *BrokerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an external identity provider broker (Google, GitHub, OIDC, OAuth2, or SAML).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"slug": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Unique connector slug (letters, digits, hyphens, underscores).",
				Validators: []validator.String{
					validateSlugString("slug"),
				},
			},
			"protocol": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Connector protocol: google, github, oidc, oauth2, or saml.",
				Validators: []validator.String{
					validateOneOfString("protocol", "google", "github", "oidc", "oauth2", "saml"),
				},
			},
			"client_id": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"client_secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "OAuth2/OIDC client secret (write-only; never stored in Terraform state).",
			},
			"client_secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only client_secret.",
			},
			"issuer": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"authorization_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"token_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"jwks_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"user_info_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"scopes": schema.ListAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Description:   "OAuth2/OIDC scopes. Set to [] to clear.",
				Validators: []validator.List{
					validateTokenStringsList("scopes", true),
				},
			},
			"idp_metadata_xml": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				Description: "SAML IdP metadata XML (write-only; never stored in Terraform state).",
			},
			"idp_metadata_xml_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to update the write-only idp_metadata_xml.",
			},
			"email_domains": schema.SetAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown()},
				Description:   "Verified email domains routed to this broker for Home Realm Discovery. Omit (null) to leave server-side domain routing unmanaged (for example when managed by klock_domain_verification); set explicitly to [] to clear all routed domains.",
				Validators: []validator.Set{
					validateDomainSet(),
				},
			},
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"organization_id": schema.StringAttribute{
				Optional:    true,
				Description: "Optional organization UUID assigned to users signing in via this broker.",
				Validators: []validator.String{
					validateUUIDString("organization_id"),
				},
			},
		},
	}
}

func (r *BrokerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *BrokerResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg brokerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("client_secret"), "client_secret", "client_secret_version", cfg.ClientSecret, cfg.ClientSecretVersion)
	warnWriteOnlySecretWithoutVersion(&resp.Diagnostics, path.Root("idp_metadata_xml"), "idp_metadata_xml", "idp_metadata_xml_version", cfg.IDPMetadataXML, cfg.IDPMetadataXMLVersion)
}

func (r *BrokerResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state, cfg brokerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("client_secret"), "client_secret", "client_secret_version", cfg.ClientSecret, plan.ClientSecretVersion, state.ClientSecretVersion, false)
	checkWriteOnlySecretUpdate(&resp.Diagnostics, path.Root("idp_metadata_xml"), "idp_metadata_xml", "idp_metadata_xml_version", cfg.IDPMetadataXML, plan.IDPMetadataXMLVersion, state.IDPMetadataXMLVersion, false)
}

func buildBrokerInput(ctx context.Context, plan brokerModel, cfg brokerModel, prev *brokerModel, diags *diag.Diagnostics) client.Broker {
	orgID := stringPtr(plan.OrganizationID)
	if orgID == nil && prev != nil && !prev.OrganizationID.IsNull() {
		clearID := nilUUID
		orgID = &clearID
	}
	var emailDomains *[]string
	if !cfg.EmailDomains.IsNull() {
		// Explicitly configured (including [] to clear server-side routing).
		// When omitted (null), leave nil so Klock preserves existing routing
		// (e.g. domains managed by klock_domain_verification).
		emailDomains = stringSlicePtrFromSet(ctx, plan.EmailDomains, diags)
	}
	return client.Broker{
		Slug:             plan.Slug.ValueString(),
		Protocol:         plan.Protocol.ValueString(),
		ClientID:         plan.ClientID.ValueString(),
		ClientSecret:     stringPtr(plan.ClientSecret),
		Issuer:           plan.Issuer.ValueString(),
		AuthorizationURL: plan.AuthorizationURL.ValueString(),
		TokenURL:         plan.TokenURL.ValueString(),
		JWKSURL:          plan.JWKSURL.ValueString(),
		UserInfoURL:      plan.UserInfoURL.ValueString(),
		Scopes:           stringSlicePtrFromList(ctx, plan.Scopes, diags),
		IDPMetadataXML:   stringPtr(plan.IDPMetadataXML),
		EmailDomains:     emailDomains,
		Enabled:          boolPtr(plan.Enabled),
		OrganizationID:   orgID,
	}
}

func applyBrokerToModel(b *client.Broker, m *brokerModel) {
	m.ID = types.StringValue(b.Slug)
	m.Slug = types.StringValue(b.Slug)
	m.Protocol = types.StringValue(b.Protocol)
	m.ClientID = types.StringValue(b.ClientID)
	m.Issuer = types.StringValue(b.Issuer)
	m.AuthorizationURL = types.StringValue(b.AuthorizationURL)
	m.TokenURL = types.StringValue(b.TokenURL)
	m.JWKSURL = types.StringValue(b.JWKSURL)
	m.UserInfoURL = types.StringValue(b.UserInfoURL)
	scopes := []string{}
	if b.Scopes != nil {
		scopes = *b.Scopes
	}
	m.Scopes = listFromStringSlice(scopes)
	domains := []string{}
	if b.EmailDomains != nil {
		domains = *b.EmailDomains
	}
	m.EmailDomains = setFromStringSlice(domains)
	enabled := true
	if b.Enabled != nil {
		enabled = *b.Enabled
	}
	m.Enabled = types.BoolValue(enabled)
	if b.OrganizationID != nil && *b.OrganizationID != "" && *b.OrganizationID != nilUUID {
		m.OrganizationID = types.StringValue(*b.OrganizationID)
	} else {
		m.OrganizationID = types.StringNull()
	}
}

func (r *BrokerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg brokerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Write-only secrets are only available from configuration.
	plan.ClientSecret = cfg.ClientSecret
	plan.IDPMetadataXML = cfg.IDPMetadataXML
	slug := plan.Slug.ValueString()
	if _, err := r.client.GetBroker(ctx, slug); err == nil {
		resp.Diagnostics.AddError(
			"Klock broker already exists",
			fmt.Sprintf("A broker with slug %q already exists. Import it or choose a different slug.", slug),
		)
		return
	} else if !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Error checking existing Klock broker", err.Error())
		return
	}
	in := buildBrokerInput(ctx, plan, cfg, nil, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.SaveBroker(ctx, slug, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock broker", err.Error())
		return
	}
	applyBrokerToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *BrokerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state brokerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	slug := state.Slug.ValueString()
	if slug == "" {
		slug = state.ID.ValueString()
	}
	out, err := r.client.GetBroker(ctx, slug)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock broker", err.Error())
		return
	}
	applyBrokerToModel(out, &state)
	if state.ClientSecretVersion.IsNull() || state.ClientSecretVersion.IsUnknown() {
		state.ClientSecretVersion = types.Int64Value(1)
	}
	if state.IDPMetadataXMLVersion.IsNull() || state.IDPMetadataXMLVersion.IsUnknown() {
		state.IDPMetadataXMLVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *BrokerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg brokerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	clientSecretVersionChanged := !plan.ClientSecretVersion.Equal(state.ClientSecretVersion)
	if clientSecretVersionChanged && cfg.ClientSecret.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_secret"),
			"Missing client_secret for version change",
			"client_secret_version changed, but client_secret is not set in configuration. Set client_secret to update the broker client secret.",
		)
	}
	idpMetadataVersionChanged := !plan.IDPMetadataXMLVersion.Equal(state.IDPMetadataXMLVersion)
	if idpMetadataVersionChanged && cfg.IDPMetadataXML.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("idp_metadata_xml"),
			"Missing idp_metadata_xml for version change",
			"idp_metadata_xml_version changed, but idp_metadata_xml is not set in configuration. Set idp_metadata_xml to update the SAML IdP metadata.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if clientSecretVersionChanged {
		plan.ClientSecret = cfg.ClientSecret
	} else {
		plan.ClientSecret = types.StringNull()
	}
	if idpMetadataVersionChanged {
		plan.IDPMetadataXML = cfg.IDPMetadataXML
	} else {
		plan.IDPMetadataXML = types.StringNull()
	}
	in := buildBrokerInput(ctx, plan, cfg, &state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.SaveBroker(ctx, plan.Slug.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock broker", err.Error())
		return
	}
	applyBrokerToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *BrokerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state brokerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteBroker(ctx, state.Slug.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock broker", err.Error())
	}
}

func (r *BrokerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("broker slug", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	if !slugPattern.MatchString(req.ID) {
		resp.Diagnostics.AddError("Invalid Import ID", "broker slug must be 1-64 letters, digits, hyphens, or underscores")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("slug"), req.ID)...)
}
