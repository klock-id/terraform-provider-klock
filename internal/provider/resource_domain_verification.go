package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*DomainVerificationResource)(nil)
	_ resource.ResourceWithImportState = (*DomainVerificationResource)(nil)
)

type DomainVerificationResource struct {
	client *client.Client
}

type domainVerificationModel struct {
	ID         types.String `tfsdk:"id"`
	Domain     types.String `tfsdk:"domain"`
	BrokerSlug types.String `tfsdk:"broker_slug"`
	TxtName    types.String `tfsdk:"txt_name"`
	TxtValue   types.String `tfsdk:"txt_value"`
	Verified   types.Bool   `tfsdk:"verified"`
	VerifiedAt types.String `tfsdk:"verified_at"`
}

func NewDomainVerificationResource() resource.Resource {
	return &DomainVerificationResource{}
}

func (r *DomainVerificationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_domain_verification"
}

func (r *DomainVerificationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Creates and checks a DNS TXT ownership proof for an enterprise SSO email domain.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"domain": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"broker_slug": schema.StringAttribute{
				Optional:    true,
				Description: "Optional enterprise broker slug to bind once the domain is verified.",
			},
			"txt_name": schema.StringAttribute{
				Computed: true,
			},
			"txt_value": schema.StringAttribute{
				Computed: true,
			},
			"verified": schema.BoolAttribute{
				Computed: true,
			},
			"verified_at": schema.StringAttribute{
				Computed: true,
			},
		},
	}
}

func (r *DomainVerificationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func applyDomainVerificationToModel(out *client.DomainVerification, m *domainVerificationModel) {
	m.ID = types.StringValue(out.Domain)
	m.Domain = types.StringValue(out.Domain)
	if out.BrokerSlug != nil && *out.BrokerSlug != "" {
		m.BrokerSlug = types.StringValue(*out.BrokerSlug)
	} else {
		m.BrokerSlug = types.StringNull()
	}
	m.TxtName = types.StringValue(out.TxtName)
	m.TxtValue = types.StringValue(out.TxtValue)
	m.Verified = types.BoolValue(out.Verified)
	if out.VerifiedAt != nil {
		m.VerifiedAt = types.StringValue(out.VerifiedAt.UTC().Format(time.RFC3339))
	} else {
		m.VerifiedAt = types.StringNull()
	}
}

func (r *DomainVerificationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan domainVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.VerifyEmailDomain(ctx, client.DomainVerificationInput{
		Domain:     plan.Domain.ValueString(),
		BrokerSlug: stringPtr(plan.BrokerSlug),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error verifying Klock email domain", err.Error())
		return
	}
	applyDomainVerificationToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DomainVerificationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state domainVerificationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	domain := state.Domain.ValueString()
	if domain == "" {
		domain = state.ID.ValueString()
	}
	out, err := r.client.VerifyEmailDomain(ctx, client.DomainVerificationInput{
		Domain:     domain,
		BrokerSlug: stringPtr(state.BrokerSlug),
	})
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock domain verification", err.Error())
		return
	}
	applyDomainVerificationToModel(out, &state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *DomainVerificationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan domainVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.VerifyEmailDomain(ctx, client.DomainVerificationInput{
		Domain:     plan.Domain.ValueString(),
		BrokerSlug: stringPtr(plan.BrokerSlug),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock domain verification", err.Error())
		return
	}
	applyDomainVerificationToModel(out, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DomainVerificationResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *DomainVerificationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("domain"), req.ID)...)
}
