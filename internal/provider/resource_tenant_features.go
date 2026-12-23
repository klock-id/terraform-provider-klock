package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*TenantFeaturesResource)(nil)
	_ resource.ResourceWithImportState = (*TenantFeaturesResource)(nil)
)

const tenantFeaturesSingletonID = "tenant-features"

type TenantFeaturesResource struct {
	client *client.Client
}

type tenantFeaturesModel struct {
	ID       types.String `tfsdk:"id"`
	Features types.Map    `tfsdk:"features"`
}

func NewTenantFeaturesResource() resource.Resource {
	return &TenantFeaturesResource{}
}

func (r *TenantFeaturesResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant_features"
}

func (r *TenantFeaturesResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages tenant feature flags (multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"features": schema.MapAttribute{
				Required:    true,
				ElementType: types.BoolType,
			},
		},
	}
}

func (r *TenantFeaturesResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *TenantFeaturesResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan tenantFeaturesModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	flags := boolMapFromMap(ctx, plan.Features, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateTenantFeatures(ctx, client.TenantFeatures{Features: flags})
	if err != nil {
		resp.Diagnostics.AddError("Error configuring Klock tenant features", err.Error())
		return
	}
	plan.ID = types.StringValue(tenantFeaturesSingletonID)
	plan.Features = mapFromBoolMap(out.Features)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TenantFeaturesResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state tenantFeaturesModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetTenantFeatures(ctx)
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock tenant features", err.Error())
		return
	}
	state.ID = types.StringValue(tenantFeaturesSingletonID)
	state.Features = mapFromBoolMap(out.Features)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *TenantFeaturesResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan tenantFeaturesModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	flags := boolMapFromMap(ctx, plan.Features, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateTenantFeatures(ctx, client.TenantFeatures{Features: flags})
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock tenant features", err.Error())
		return
	}
	plan.ID = types.StringValue(tenantFeaturesSingletonID)
	plan.Features = mapFromBoolMap(out.Features)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TenantFeaturesResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *TenantFeaturesResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), tenantFeaturesSingletonID)...)
}
