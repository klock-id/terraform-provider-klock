package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*UserResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*UserResource)(nil)
	_ resource.ResourceWithImportState = (*UserResource)(nil)
)

type UserResource struct {
	client *client.Client
}

type userModel struct {
	ID                types.String `tfsdk:"id"`
	Email             types.String `tfsdk:"email"`
	Name              types.String `tfsdk:"name"`
	FirstName         types.String `tfsdk:"first_name"`
	LastName          types.String `tfsdk:"last_name"`
	EmailVerified     types.Bool   `tfsdk:"email_verified"`
	RoleIDs           types.Set    `tfsdk:"role_ids"`
	SendSetupEmail    types.Bool   `tfsdk:"send_setup_email"`
	GenerateSetupLink types.Bool   `tfsdk:"generate_setup_link"`
	Status            types.String `tfsdk:"status"`
	SetupURL          types.String `tfsdk:"setup_url"`
}

func NewUserResource() resource.Resource {
	return &UserResource{}
}

func (r *UserResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (r *UserResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a tenant App User without storing passwords in Terraform state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"email": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "User email address. Immutable after creation.",
			},
			"name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Display name stored in publicMetadata.name.",
			},
			"first_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "First name stored in publicMetadata.firstName.",
			},
			"last_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Last name stored in publicMetadata.lastName.",
			},
			"email_verified": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"role_ids": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Description: "Tenant role UUIDs assigned to this user.",
			},
			"send_setup_email": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Send a one-time password setup email upon creation.",
			},
			"generate_setup_link": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Generate and return a one-time setup_url upon creation.",
			},
			"status": schema.StringAttribute{
				Computed: true,
			},
			"setup_url": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "One-time password setup link returned upon creation when generate_setup_link or send_setup_email is true.",
			},
		},
	}
}

func (r *UserResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *UserResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.SetupURL = state.SetupURL
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func applyAdminUserDTO(m *userModel, out *client.AdminUser, keepSetupURL types.String) {
	m.ID = types.StringValue(out.ID)
	m.Email = types.StringValue(out.Email)
	m.EmailVerified = types.BoolValue(out.EmailVerified)
	m.Status = types.StringValue(out.Status)
	m.RoleIDs = setFromStringSlice(out.RoleIDs)
	name, _ := out.PublicMetadata["name"].(string)
	firstName, _ := out.PublicMetadata["firstName"].(string)
	lastName, _ := out.PublicMetadata["lastName"].(string)
	m.Name = types.StringValue(name)
	m.FirstName = types.StringValue(firstName)
	m.LastName = types.StringValue(lastName)
	if out.SetupURL != "" {
		m.SetupURL = types.StringValue(out.SetupURL)
	} else if !keepSetupURL.IsNull() && !keepSetupURL.IsUnknown() {
		m.SetupURL = keepSetupURL
	} else {
		m.SetupURL = types.StringValue("")
	}
}

func (r *UserResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	roleIDs := stringSliceFromSet(ctx, plan.RoleIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	in := client.CreateUserInput{
		Email:             plan.Email.ValueString(),
		Name:              stringPtr(plan.Name),
		FirstName:         stringPtr(plan.FirstName),
		LastName:          stringPtr(plan.LastName),
		EmailVerified:     boolPtr(plan.EmailVerified),
		SendSetupEmail:    boolPtr(plan.SendSetupEmail),
		GenerateSetupLink: boolPtr(plan.GenerateSetupLink),
	}
	if roleIDs != nil {
		in.RoleIDs = &roleIDs
	}
	out, err := r.client.CreateUser(ctx, in)
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock user", err.Error())
		return
	}
	applyAdminUserDTO(&plan, out, types.StringNull())
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *UserResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetUser(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock user", err.Error())
		return
	}
	applyAdminUserDTO(&state, out, state.SetupURL)
	if state.SendSetupEmail.IsNull() || state.SendSetupEmail.IsUnknown() {
		state.SendSetupEmail = types.BoolValue(false)
	}
	if state.GenerateSetupLink.IsNull() || state.GenerateSetupLink.IsUnknown() {
		state.GenerateSetupLink = types.BoolValue(false)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *UserResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	roleIDs := stringSliceFromSet(ctx, plan.RoleIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if roleIDs == nil {
		roleIDs = []string{}
	}
	publicMeta := map[string]any{
		"name":      plan.Name.ValueString(),
		"firstName": plan.FirstName.ValueString(),
		"lastName":  plan.LastName.ValueString(),
	}
	out, err := r.client.UpdateUser(ctx, state.ID.ValueString(), client.UpdateUserInput{
		PublicMetadata: &publicMeta,
		RoleIDs:        &roleIDs,
	})
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock user", err.Error())
		return
	}
	applyAdminUserDTO(&plan, out, state.SetupURL)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *UserResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteUser(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock user", err.Error())
	}
}

func (r *UserResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
