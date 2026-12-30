package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*OrganizationMemberResource)(nil)
	_ resource.ResourceWithImportState = (*OrganizationMemberResource)(nil)
)

type OrganizationMemberResource struct {
	client *client.Client
}

type organizationMemberModel struct {
	ID             types.String `tfsdk:"id"`
	OrganizationID types.String `tfsdk:"organization_id"`
	UserID         types.String `tfsdk:"user_id"`
	RoleID         types.String `tfsdk:"role_id"`
	Source         types.String `tfsdk:"source"`
}

func NewOrganizationMemberResource() resource.Resource {
	return &OrganizationMemberResource{}
}

func (r *OrganizationMemberResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_organization_member"
}

func (r *OrganizationMemberResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Assigns a user and role to a B2B organization.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"organization_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					validateUUIDString("organization_id"),
				},
			},
			"user_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					validateUUIDString("user_id"),
				},
			},
			"role_id": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					validateUUIDString("role_id"),
				},
			},
			"source": schema.StringAttribute{
				Computed: true,
			},
		},
	}
}

func (r *OrganizationMemberResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func applyOrgMemberToModel(orgID string, out *client.OrgMember, m *organizationMemberModel) {
	m.ID = types.StringValue(out.ID)
	m.OrganizationID = types.StringValue(orgID)
	m.UserID = types.StringValue(out.UserID)
	m.RoleID = types.StringValue(out.RoleID)
	if out.Source != nil {
		m.Source = types.StringValue(*out.Source)
	} else {
		m.Source = types.StringValue("manual")
	}
}

func (r *OrganizationMemberResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan organizationMemberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	orgID := plan.OrganizationID.ValueString()
	out, err := r.client.SetOrganizationMember(ctx, orgID, client.SetMemberInput{
		UserID: plan.UserID.ValueString(),
		RoleID: plan.RoleID.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error assigning organization member", err.Error())
		return
	}
	applyOrgMemberToModel(orgID, out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OrganizationMemberResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state organizationMemberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var (
		orgID = state.OrganizationID.ValueString()
		out   *client.OrgMember
		err   error
	)
	if orgID != "" && state.UserID.ValueString() != "" {
		out, err = r.client.GetOrganizationMember(ctx, orgID, state.UserID.ValueString())
	} else {
		orgID, out, err = r.client.GetOrganizationMemberByID(ctx, state.ID.ValueString())
	}
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading organization member", err.Error())
		return
	}
	applyOrgMemberToModel(orgID, out, &state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *OrganizationMemberResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan organizationMemberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	orgID := plan.OrganizationID.ValueString()
	out, err := r.client.SetOrganizationMember(ctx, orgID, client.SetMemberInput{
		UserID: plan.UserID.ValueString(),
		RoleID: plan.RoleID.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error updating organization member", err.Error())
		return
	}
	applyOrgMemberToModel(orgID, out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *OrganizationMemberResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state organizationMemberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.RemoveOrganizationMember(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error removing organization member", err.Error())
		return
	}
	// The API only removes manual memberships. Verify the member is actually
	// gone so group-managed memberships are not silently treated as deleted.
	orgID := state.OrganizationID.ValueString()
	userID := state.UserID.ValueString()
	if orgID != "" && userID != "" {
		if _, err := r.client.GetOrganizationMember(ctx, orgID, userID); err == nil {
			resp.Diagnostics.AddError(
				"Organization membership is not removable",
				"This membership is managed by a SCIM group or directory sync and cannot be removed by klock_organization_member. Remove the group assignment instead.",
			)
		} else if !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Error verifying organization member removal", err.Error())
		}
	}
}

func (r *OrganizationMemberResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if orgID, userID, ok := strings.Cut(req.ID, "/"); ok {
		if err := validateImportUUID("organization id", orgID); err != nil {
			resp.Diagnostics.AddError("Invalid Import ID", err.Error())
			return
		}
		if err := validateImportUUID("user id", userID); err != nil {
			resp.Diagnostics.AddError("Invalid Import ID", err.Error())
			return
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization_id"), orgID)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("user_id"), userID)...)
		return
	}
	if err := validateImportUUID("member id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	// Import by member UUID: resolve the owning organization directly instead
	// of scanning every organization during Read.
	orgID, member, err := r.client.GetOrganizationMemberByID(ctx, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Error importing organization member", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), member.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization_id"), orgID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("user_id"), member.UserID)...)
}
