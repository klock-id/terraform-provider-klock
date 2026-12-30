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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*SAMLAppResource)(nil)
	_ resource.ResourceWithImportState = (*SAMLAppResource)(nil)
)

type SAMLAppResource struct {
	client *client.Client
}

type samlAppModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Slug              types.String `tfsdk:"slug"`
	EntityID          types.String `tfsdk:"entity_id"`
	ACSURL            types.String `tfsdk:"acs_url"`
	NameIDFormat      types.String `tfsdk:"name_id_format"`
	AttributeMapping  types.Map    `tfsdk:"attribute_mapping"`
	SignAssertion     types.Bool   `tfsdk:"sign_assertion"`
	SignResponse      types.Bool   `tfsdk:"sign_response"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	AccessPolicy      types.String `tfsdk:"access_policy"`
	AllowedRoleIDs    types.List   `tfsdk:"allowed_role_ids"`
	AllowedUserIDs    types.List   `tfsdk:"allowed_user_ids"`
	AlwaysDisplayInUI types.Bool   `tfsdk:"always_display_in_ui"`
	LaunchURL         types.String `tfsdk:"launch_url"`
	LogoURL           types.String `tfsdk:"logo_url"`
	Description       types.String `tfsdk:"description"`
	IdpInitURL        types.String `tfsdk:"idp_init_url"`
}

func NewSAMLAppResource() resource.Resource {
	return &SAMLAppResource{}
}

func (r *SAMLAppResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_saml_app"
}

func (r *SAMLAppResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a SAML 2.0 Service Provider application served by Klock's SAML IdP.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					validateNonEmptyString("name"),
				},
			},
			"slug": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{
					validateSAMLSlugString(),
				},
			},
			"entity_id": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					validateNonEmptyString("entity_id"),
				},
			},
			"acs_url": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					validateHTTPSURLString("acs_url"),
				},
			},
			"name_id_format": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "SAML NameID format: email, persistent, or transient.",
				Validators: []validator.String{
					validateOneOfString("name_id_format", "email", "persistent", "transient"),
				},
			},
			"attribute_mapping": schema.MapAttribute{
				Optional:      true,
				Computed:      true,
				ElementType:   types.StringType,
				PlanModifiers: []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
			},
			"sign_assertion": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"sign_response": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"access_policy": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("everyone"),
				Description: "Access policy: everyone, assigned_roles, assigned_users, or admin_only.",
				Validators: []validator.String{
					validateOneOfString("access_policy", "everyone", "assigned_roles", "assigned_users", "admin_only"),
				},
			},
			"allowed_role_ids": schema.ListAttribute{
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
			"always_display_in_ui": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"launch_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					validateOptionalLaunchURLString(),
				},
			},
			"logo_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Validators: []validator.String{
					validateOptionalLogoURLString(),
				},
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"idp_init_url": schema.StringAttribute{
				Computed:    true,
				Description: "IdP-initiated SSO URL for this SAML app.",
			},
		},
	}
}

func (r *SAMLAppResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func samlAppInputFromModel(ctx context.Context, m samlAppModel, diags *diag.Diagnostics) client.SAMLAppInput {
	return client.SAMLAppInput{
		Name:              m.Name.ValueString(),
		Slug:              stringPtr(m.Slug),
		EntityID:          m.EntityID.ValueString(),
		ACSURL:            m.ACSURL.ValueString(),
		NameIDFormat:      stringPtr(m.NameIDFormat),
		AttributeMapping:  stringMapPtrFromMap(ctx, m.AttributeMapping, diags),
		SignAssertion:     boolPtr(m.SignAssertion),
		SignResponse:      boolPtr(m.SignResponse),
		Enabled:           boolPtr(m.Enabled),
		AccessPolicy:      stringPtr(m.AccessPolicy),
		AllowedRoleIDs:    stringSlicePtrFromList(ctx, m.AllowedRoleIDs, diags),
		AllowedUserIDs:    stringSlicePtrFromList(ctx, m.AllowedUserIDs, diags),
		AlwaysDisplayInUI: boolPtr(m.AlwaysDisplayInUI),
		LaunchURL:         stringPtr(m.LaunchURL),
		LogoURL:           stringPtr(m.LogoURL),
		Description:       stringPtr(m.Description),
	}
}

func applySAMLAppDTO(m *samlAppModel, out *client.AdminSAMLApp) {
	m.ID = types.StringValue(out.ID)
	m.Name = types.StringValue(out.Name)
	m.Slug = types.StringValue(out.Slug)
	m.EntityID = types.StringValue(out.EntityID)
	m.ACSURL = types.StringValue(out.ACSURL)
	m.NameIDFormat = types.StringValue(out.NameIDFormat)
	if len(out.AttributeMapping) == 0 {
		m.AttributeMapping = types.MapValueMust(types.StringType, map[string]attr.Value{})
	} else {
		m.AttributeMapping = mapFromStringMap(out.AttributeMapping)
	}
	m.SignAssertion = types.BoolValue(out.SignAssertion)
	m.SignResponse = types.BoolValue(out.SignResponse)
	m.Enabled = types.BoolValue(out.Enabled)
	m.AccessPolicy = types.StringValue(out.AccessPolicy)
	m.AllowedRoleIDs = listFromStringSlice(out.AllowedRoleIDs)
	m.AllowedUserIDs = listFromStringSlice(out.AllowedUserIDs)
	m.AlwaysDisplayInUI = types.BoolValue(out.AlwaysDisplayInUI)
	m.LaunchURL = types.StringValue(out.LaunchURL)
	m.LogoURL = types.StringValue(out.LogoURL)
	m.Description = types.StringValue(out.Description)
	m.IdpInitURL = types.StringValue(out.IdpInitURL)
}

func (r *SAMLAppResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan samlAppModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := samlAppInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateSAMLApp(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock SAML app", err.Error())
		return
	}
	applySAMLAppDTO(&plan, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SAMLAppResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state samlAppModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetSAMLApp(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock SAML app", err.Error())
		return
	}
	applySAMLAppDTO(&state, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SAMLAppResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state samlAppModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := samlAppInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateSAMLApp(ctx, state.ID.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock SAML app", err.Error())
		return
	}
	applySAMLAppDTO(&plan, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SAMLAppResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state samlAppModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteSAMLApp(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock SAML app", err.Error())
	}
}

func (r *SAMLAppResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("saml app id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
