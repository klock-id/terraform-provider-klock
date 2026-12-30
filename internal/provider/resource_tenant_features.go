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

var allowedTenantFeatureKeys = map[string]bool{
	"multiTenancy":     true,
	"enterpriseSSO":    true,
	"accountLinking":   true,
	"mfa":              true,
	"m2m":              true,
	"attackProtection": true,
}

func validateTenantFeatureKeys(flags map[string]bool) error {
	for key := range flags {
		if !allowedTenantFeatureKeys[key] {
			return fmt.Errorf("unknown feature flag %q (allowed: multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection)", key)
		}
	}
	return nil
}

var (
	_ resource.Resource                = (*TenantFeaturesResource)(nil)
	_ resource.ResourceWithImportState = (*TenantFeaturesResource)(nil)
)

const tenantFeaturesSingletonID = "tenant-features"

type TenantFeaturesResource struct {
	client *client.Client
}

type tenantFeaturesModel struct {
	ID                types.String `tfsdk:"id"`
	Features          types.Map    `tfsdk:"features"`
	EffectiveFeatures types.Map    `tfsdk:"effective_features"`
}

func NewTenantFeaturesResource() resource.Resource {
	return &TenantFeaturesResource{}
}

func (r *TenantFeaturesResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant_features"
}

func (r *TenantFeaturesResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages tenant feature flags (multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection). Only keys present in features are modified; omitted flags remain unchanged on the server and are exposed via effective_features.",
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
				Description: "Subset of tenant feature flags managed by Terraform. On import with \"tenant-features\" (or \"default\"/\"tenant\"), all server flags are imported and the next apply narrows state to your configured keys without resetting omitted flags server-side. To import only specific keys without an initial diff, import with \"tenant-features:key1,key2\".",
				Validators: []validator.Map{
					mapKeysValidatorFunc{
						description: "Keys must be valid Klock tenant feature flags (multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection)",
						fn: func(key string) error {
							if !allowedTenantFeatureKeys[key] {
								return fmt.Errorf("unknown feature flag %q (allowed: multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection)", key)
							}
							return nil
						},
					},
				},
			},
			"effective_features": schema.MapAttribute{
				Computed:    true,
				ElementType: types.BoolType,
				Description: "All effective tenant feature flags (multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection).",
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

func filterFeatureMap(configured types.Map, server map[string]bool) types.Map {
	if configured.IsNull() || configured.IsUnknown() {
		return mapFromBoolMap(server)
	}
	elems := configured.Elements()
	filtered := make(map[string]bool, len(elems))
	for k := range elems {
		filtered[k] = server[k]
	}
	return mapFromBoolMap(filtered)
}

func effectiveFeaturesMap(server map[string]bool) types.Map {
	all := make(map[string]bool, len(allowedTenantFeatureKeys))
	for k := range allowedTenantFeatureKeys {
		all[k] = server[k]
	}
	for k, v := range server {
		all[k] = v
	}
	return mapFromBoolMap(all)
}

func (r *TenantFeaturesResource) mergeAndUpdateFeatures(ctx context.Context, flags map[string]bool) (*client.TenantFeatures, error) {
	// Read current server flags and merge supplied keys so omitted flags are
	// preserved identically on both Create and Update.
	current, err := r.client.GetTenantFeatures(ctx)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]bool, len(current.Features)+len(flags))
	for k, v := range current.Features {
		merged[k] = v
	}
	for k, v := range flags {
		merged[k] = v
	}
	return r.client.UpdateTenantFeatures(ctx, client.TenantFeatures{Features: merged})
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
	if err := validateTenantFeatureKeys(flags); err != nil {
		resp.Diagnostics.AddError("Invalid Klock tenant feature flag", err.Error())
		return
	}
	resp.Diagnostics.AddWarning(
		"Klock tenant features are a tenant singleton",
		"Creating klock_tenant_features updates the existing tenant feature flags in place.",
	)
	out, err := r.mergeAndUpdateFeatures(ctx, flags)
	if err != nil {
		resp.Diagnostics.AddError("Error configuring Klock tenant features", err.Error())
		return
	}
	plan.ID = types.StringValue(tenantFeaturesSingletonID)
	plan.Features = filterFeatureMap(plan.Features, out.Features)
	plan.EffectiveFeatures = effectiveFeaturesMap(out.Features)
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
	state.Features = filterFeatureMap(state.Features, out.Features)
	state.EffectiveFeatures = effectiveFeaturesMap(out.Features)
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
	if err := validateTenantFeatureKeys(flags); err != nil {
		resp.Diagnostics.AddError("Invalid Klock tenant feature flag", err.Error())
		return
	}
	out, err := r.mergeAndUpdateFeatures(ctx, flags)
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock tenant features", err.Error())
		return
	}
	plan.ID = types.StringValue(tenantFeaturesSingletonID)
	plan.Features = filterFeatureMap(plan.Features, out.Features)
	plan.EffectiveFeatures = effectiveFeaturesMap(out.Features)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TenantFeaturesResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Klock retains tenant feature flags",
		"Klock does not expose a feature flags delete endpoint; removing klock_tenant_features from Terraform state leaves the tenant flags unchanged.",
	)
}

func (r *TenantFeaturesResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if prefix, keysCSV, hasFilter := strings.Cut(req.ID, ":"); hasFilter {
		if err := validateSingletonImportID(tenantFeaturesSingletonID, prefix); err != nil {
			resp.Diagnostics.AddError("Invalid Import ID", err.Error())
			return
		}
		seed := make(map[string]bool)
		for _, rawKey := range strings.Split(keysCSV, ",") {
			key := strings.TrimSpace(rawKey)
			if key == "" || !allowedTenantFeatureKeys[key] {
				resp.Diagnostics.AddError(
					"Invalid Import ID",
					fmt.Sprintf("unknown or empty feature flag %q in import ID %q (allowed: multiTenancy, enterpriseSSO, accountLinking, mfa, m2m, attackProtection)", key, req.ID),
				)
				return
			}
			seed[key] = false
		}
		if len(seed) == 0 {
			resp.Diagnostics.AddError("Invalid Import ID", "feature key filter after ':' must specify at least one feature flag")
			return
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), tenantFeaturesSingletonID)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("features"), mapFromBoolMap(seed))...)
		return
	}
	if err := validateSingletonImportID(tenantFeaturesSingletonID, req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resp.Diagnostics.AddWarning(
		"Imported all effective tenant feature flags",
		"Importing with "+fmt.Sprintf("%q", req.ID)+" populates features with all server flags. If your Terraform configuration only specifies a subset of flags, the first apply will narrow Terraform state to your configured keys without resetting omitted flags on the server. To import only specific keys, use \"tenant-features:key1,key2\".",
	)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), tenantFeaturesSingletonID)...)
}
