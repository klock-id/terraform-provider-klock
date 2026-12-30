package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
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
				Validators: []validator.String{
					validateEmailString(),
				},
			},
			"name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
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
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"role_ids": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				PlanModifiers: []planmodifier.Set{
					setplanmodifier.UseStateForUnknown(),
				},
				Description: "Tenant role UUIDs assigned to this user.",
			},
			"send_setup_email": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Send a one-time password setup email upon creation. Immutable after creation.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"generate_setup_link": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Generate and return a one-time setup_url upon creation. Immutable after creation.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"status": schema.StringAttribute{
				Computed: true,
			},
			"setup_url": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "One-time password setup link returned upon creation when generate_setup_link or send_setup_email is true. Cleared from state after the first refresh so the one-time secret is not persisted.",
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
	// setup_url is a one-time secret; never carry it forward across updates.
	plan.SetupURL = types.StringNull()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func applyAdminUserDTO(m *userModel, out *client.AdminUser) {
	m.ID = types.StringValue(out.ID)
	m.Email = types.StringValue(out.Email)
	m.EmailVerified = types.BoolValue(out.EmailVerified)
	m.Status = types.StringValue(out.Status)
	m.RoleIDs = setFromStringSlice(out.RoleIDs)
	if name, ok := out.PublicMetadata["name"].(string); ok {
		m.Name = types.StringValue(name)
	} else if m.Name.IsNull() || m.Name.IsUnknown() {
		m.Name = types.StringNull()
	} else {
		m.Name = types.StringValue("")
	}
	firstName, _ := out.PublicMetadata["firstName"].(string)
	lastName, _ := out.PublicMetadata["lastName"].(string)
	m.FirstName = types.StringValue(firstName)
	m.LastName = types.StringValue(lastName)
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
	applyAdminUserDTO(&plan, out)
	if out.SetupURL != "" {
		plan.SetupURL = types.StringValue(out.SetupURL)
	} else {
		plan.SetupURL = types.StringNull()
	}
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
	applyAdminUserDTO(&state, out)
	// Never persist the one-time setup link in state after creation.
	state.SetupURL = types.StringNull()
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
	nameChanged := !plan.Name.Equal(state.Name) && !plan.Name.IsUnknown()
	firstNameChanged := !plan.FirstName.Equal(state.FirstName) && !plan.FirstName.IsUnknown()
	lastNameChanged := !plan.LastName.Equal(state.LastName) && !plan.LastName.IsUnknown()
	metaChanged := nameChanged || firstNameChanged || lastNameChanged
	roleIDsChanged := !plan.RoleIDs.Equal(state.RoleIDs) && !plan.RoleIDs.IsNull() && !plan.RoleIDs.IsUnknown()

	if !metaChanged && !roleIDsChanged {
		// Nothing mutable changed server-side (for example, clearing one-time
		// setup_url from Terraform state); refresh without sending an empty PATCH.
		out, err := r.client.GetUser(ctx, state.ID.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Error reading Klock user", err.Error())
			return
		}
		applyAdminUserDTO(&plan, out)
		plan.SetupURL = types.StringNull()
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}

	var in client.UpdateUserInput
	if metaChanged {
		// Merge only the managed keys that changed between prior state and plan
		// so unrelated or concurrently modified publicMetadata keys are preserved.
		current, err := r.client.GetUser(ctx, state.ID.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Error reading Klock user", err.Error())
			return
		}
		publicMeta := map[string]any{}
		if current.PublicMetadata != nil {
			for k, v := range current.PublicMetadata {
				publicMeta[k] = v
			}
		}
		if nameChanged {
			if !plan.Name.IsNull() && !plan.Name.IsUnknown() {
				publicMeta["name"] = plan.Name.ValueString()
			} else if plan.Name.IsNull() {
				delete(publicMeta, "name")
			}
		}
		if firstNameChanged && !plan.FirstName.IsNull() && !plan.FirstName.IsUnknown() {
			publicMeta["firstName"] = plan.FirstName.ValueString()
		}
		if lastNameChanged && !plan.LastName.IsNull() && !plan.LastName.IsUnknown() {
			publicMeta["lastName"] = plan.LastName.ValueString()
		}
		in.PublicMetadata = &publicMeta
	}
	if roleIDsChanged {
		roleIDs := stringSliceFromSet(ctx, plan.RoleIDs, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		if roleIDs == nil {
			roleIDs = []string{}
		}
		in.RoleIDs = &roleIDs
	}
	out, err := r.client.UpdateUser(ctx, state.ID.ValueString(), in)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock user", err.Error())
		return
	}
	applyAdminUserDTO(&plan, out)
	plan.SetupURL = types.StringNull()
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
	if err := validateImportID("user id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
