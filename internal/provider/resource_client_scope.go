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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*ClientScopeResource)(nil)
	_ resource.ResourceWithImportState = (*ClientScopeResource)(nil)
)

type ClientScopeResource struct {
	client *client.Client
}

var claimMapperObjectType = types.ObjectType{
	AttrTypes: map[string]attr.Type{
		"claim":               types.StringType,
		"source":              types.StringType,
		"add_to_id_token":     types.BoolType,
		"add_to_access_token": types.BoolType,
		"add_to_userinfo":     types.BoolType,
	},
}

type claimMapperModel struct {
	Claim            types.String `tfsdk:"claim"`
	Source           types.String `tfsdk:"source"`
	AddToIDToken     types.Bool   `tfsdk:"add_to_id_token"`
	AddToAccessToken types.Bool   `tfsdk:"add_to_access_token"`
	AddToUserinfo    types.Bool   `tfsdk:"add_to_userinfo"`
}

type clientScopeModel struct {
	ID                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	Description            types.String `tfsdk:"description"`
	Protocol               types.String `tfsdk:"protocol"`
	AssignedType           types.String `tfsdk:"assigned_type"`
	IncludeInTokenScope    types.Bool   `tfsdk:"include_in_token_scope"`
	DisplayOnConsentScreen types.Bool   `tfsdk:"display_on_consent_screen"`
	ConsentScreenText      types.String `tfsdk:"consent_screen_text"`
	Claims                 types.List   `tfsdk:"claims"`
	BuiltIn                types.Bool   `tfsdk:"built_in"`
}

func NewClientScopeResource() resource.Resource {
	return &ClientScopeResource{}
}

func (r *ClientScopeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_client_scope"
}

func (r *ClientScopeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an OIDC client scope and its claim mappers.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Scope name (e.g. billing or department).",
				Validators: []validator.String{
					validateNonEmptyString("name"),
				},
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"protocol": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("openid-connect"),
				Description: "Protocol for this scope (openid-connect).",
			},
			"assigned_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("optional"),
				Description: "Assignment behavior: default, optional, or none.",
				Validators: []validator.String{
					validateOneOfString("assigned_type", "default", "optional", "none"),
				},
			},
			"include_in_token_scope": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"display_on_consent_screen": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"consent_screen_text": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"claims": schema.ListNestedAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Description:   "Claim mappers attached to this scope. Set to [] to clear.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"claim": schema.StringAttribute{
							Required: true,
						},
						"source": schema.StringAttribute{
							Required: true,
						},
						"add_to_id_token": schema.BoolAttribute{
							Optional: true,
							Computed: true,
							Default:  booldefault.StaticBool(true),
						},
						"add_to_access_token": schema.BoolAttribute{
							Optional: true,
							Computed: true,
							Default:  booldefault.StaticBool(false),
						},
						"add_to_userinfo": schema.BoolAttribute{
							Optional: true,
							Computed: true,
							Default:  booldefault.StaticBool(true),
						},
					},
				},
			},
			"built_in": schema.BoolAttribute{
				Computed:    true,
				Description: "Whether this scope is a built-in system scope.",
			},
		},
	}
}

func (r *ClientScopeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func clientScopeInputFromModel(ctx context.Context, m clientScopeModel, diags *diag.Diagnostics) client.ClientScopeInput {
	in := client.ClientScopeInput{
		Name:                   m.Name.ValueString(),
		Description:            stringPtr(m.Description),
		Protocol:               stringPtr(m.Protocol),
		AssignedType:           stringPtr(m.AssignedType),
		IncludeInTokenScope:    boolPtr(m.IncludeInTokenScope),
		DisplayOnConsentScreen: boolPtr(m.DisplayOnConsentScreen),
		ConsentScreenText:      stringPtr(m.ConsentScreenText),
	}
	if !m.Claims.IsNull() && !m.Claims.IsUnknown() {
		var raw []claimMapperModel
		diags.Append(m.Claims.ElementsAs(ctx, &raw, false)...)
		mappers := make([]client.ClientScopeClaimMapper, len(raw))
		for i, c := range raw {
			mappers[i] = client.ClientScopeClaimMapper{
				Claim:            c.Claim.ValueString(),
				Source:           c.Source.ValueString(),
				AddToIDToken:     c.AddToIDToken.ValueBool(),
				AddToAccessToken: c.AddToAccessToken.ValueBool(),
				AddToUserinfo:    c.AddToUserinfo.ValueBool(),
			}
		}
		in.Claims = &mappers
	}
	return in
}

func applyClientScopeDTO(m *clientScopeModel, out *client.AdminClientScope) {
	m.ID = types.StringValue(out.ID)
	m.Name = types.StringValue(out.Name)
	m.Description = types.StringValue(out.Description)
	m.Protocol = types.StringValue(out.Protocol)
	m.AssignedType = types.StringValue(out.AssignedType)
	m.IncludeInTokenScope = types.BoolValue(out.IncludeInTokenScope)
	m.DisplayOnConsentScreen = types.BoolValue(out.DisplayOnConsentScreen)
	m.ConsentScreenText = types.StringValue(out.ConsentScreenText)
	m.BuiltIn = types.BoolValue(out.BuiltIn)
	elems := make([]attr.Value, len(out.Claims))
	for i, c := range out.Claims {
		elems[i] = types.ObjectValueMust(claimMapperObjectType.AttrTypes, map[string]attr.Value{
			"claim":               types.StringValue(c.Claim),
			"source":              types.StringValue(c.Source),
			"add_to_id_token":     types.BoolValue(c.AddToIDToken),
			"add_to_access_token": types.BoolValue(c.AddToAccessToken),
			"add_to_userinfo":     types.BoolValue(c.AddToUserinfo),
		})
	}
	m.Claims = types.ListValueMust(claimMapperObjectType, elems)
}

func (r *ClientScopeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan clientScopeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := clientScopeInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.CreateClientScope(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock client scope", err.Error())
		return
	}
	applyClientScopeDTO(&plan, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ClientScopeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state clientScopeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetClientScope(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock client scope", err.Error())
		return
	}
	applyClientScopeDTO(&state, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ClientScopeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state clientScopeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in := clientScopeInputFromModel(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateClientScope(ctx, state.ID.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock client scope", err.Error())
		return
	}
	applyClientScopeDTO(&plan, out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ClientScopeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state clientScopeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteClientScope(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock client scope", err.Error())
	}
}

func (r *ClientScopeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("client scope id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
