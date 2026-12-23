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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*BrokerResource)(nil)
	_ resource.ResourceWithImportState = (*BrokerResource)(nil)
)

const nilUUID = "00000000-0000-0000-0000-000000000000"

type BrokerResource struct {
	client *client.Client
}

type brokerModel struct {
	ID               types.String `tfsdk:"id"`
	Slug             types.String `tfsdk:"slug"`
	Protocol         types.String `tfsdk:"protocol"`
	ClientID         types.String `tfsdk:"client_id"`
	ClientSecret     types.String `tfsdk:"client_secret"`
	Issuer           types.String `tfsdk:"issuer"`
	AuthorizationURL types.String `tfsdk:"authorization_url"`
	TokenURL         types.String `tfsdk:"token_url"`
	JWKSURL          types.String `tfsdk:"jwks_url"`
	UserInfoURL      types.String `tfsdk:"user_info_url"`
	Scopes           types.List   `tfsdk:"scopes"`
	IDPMetadataXML   types.String `tfsdk:"idp_metadata_xml"`
	EmailDomains     types.Set    `tfsdk:"email_domains"`
	Enabled          types.Bool   `tfsdk:"enabled"`
	OrganizationID   types.String `tfsdk:"organization_id"`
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
			},
			"protocol": schema.StringAttribute{
				Required:    true,
				Description: "Connector protocol: google, github, oidc, oauth2, or saml.",
			},
			"client_id": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"client_secret": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "OAuth2/OIDC client secret (write-only).",
			},
			"issuer": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"authorization_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"token_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"jwks_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"user_info_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"scopes": schema.ListAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			},
			"idp_metadata_xml": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "SAML IdP metadata XML (write-only).",
			},
			"email_domains": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Description: "Verified email domains routed to this broker for Home Realm Discovery.",
			},
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"organization_id": schema.StringAttribute{
				Optional:    true,
				Description: "Optional organization UUID assigned to users signing in via this broker.",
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

func buildBrokerInput(ctx context.Context, plan brokerModel, prev *brokerModel, diags *diag.Diagnostics) client.Broker {
	orgID := stringPtr(plan.OrganizationID)
	if orgID == nil && prev != nil && !prev.OrganizationID.IsNull() {
		clearID := nilUUID
		orgID = &clearID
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
		Scopes:           stringSliceFromList(ctx, plan.Scopes, diags),
		IDPMetadataXML:   stringPtr(plan.IDPMetadataXML),
		EmailDomains:     stringSliceFromSet(ctx, plan.EmailDomains, diags),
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
	m.Scopes = listFromStringSlice(b.Scopes)
	m.EmailDomains = setFromStringSlice(b.EmailDomains)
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
	var plan brokerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildBrokerInput(ctx, plan, nil, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.SaveBroker(ctx, plan.Slug.ValueString(), in)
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
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *BrokerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state brokerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := buildBrokerInput(ctx, plan, &state, &resp.Diagnostics)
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
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("slug"), req.ID)...)
}
