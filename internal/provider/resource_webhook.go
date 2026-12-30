package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	_ resource.Resource                = (*WebhookResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*WebhookResource)(nil)
	_ resource.ResourceWithImportState = (*WebhookResource)(nil)
)

type WebhookResource struct {
	client *client.Client
}

type webhookModel struct {
	ID            types.String `tfsdk:"id"`
	URL           types.String `tfsdk:"url"`
	EventTypes    types.List   `tfsdk:"event_types"`
	Status        types.String `tfsdk:"status"`
	SecretVersion types.Int64  `tfsdk:"secret_version"`
	SigningSecret types.String `tfsdk:"signing_secret"`
}

func NewWebhookResource() resource.Resource {
	return &WebhookResource{}
}

func (r *WebhookResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_webhook"
}

func (r *WebhookResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a tenant webhook endpoint for transactional outbox event delivery.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"url": schema.StringAttribute{
				Required:    true,
				Description: "HTTPS endpoint URL receiving signed webhook payloads.",
				Validators: []validator.String{
					validateHTTPSURLString("url"),
				},
			},
			"event_types": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Event names to subscribe to, or [\"*\"] for all events.",
				Validators: []validator.List{
					validateWebhookEventTypesList(),
				},
			},
			"status": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("active"),
				Description: "Webhook status: active or disabled.",
				Validators: []validator.String{
					validateOneOfString("status", "active", "disabled"),
				},
			},
			"secret_version": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Default:     int64default.StaticInt64(1),
				Description: "Increment to rotate the webhook signing secret.",
			},
			"signing_secret": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "HMAC signing secret (klk_wh_*) returned on creation or rotation. WARNING: This secret is stored in Terraform state until rotated or replaced; use an encrypted remote state backend with restricted access.",
			},
		},
	}
}

func (r *WebhookResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *WebhookResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state webhookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.SecretVersion.Equal(state.SecretVersion) {
		plan.SigningSecret = state.SigningSecret
	} else {
		plan.SigningSecret = types.StringUnknown()
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *WebhookResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan webhookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	events := stringSliceFromList(ctx, plan.EventTypes, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, secret, err := r.client.CreateWebhook(ctx, client.WebhookInput{
		URL:        plan.URL.ValueString(),
		EventTypes: events,
		Status:     plan.Status.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error creating Klock webhook", err.Error())
		return
	}
	plan.ID = types.StringValue(out.ID)
	plan.URL = types.StringValue(out.URL)
	plan.EventTypes = listFromStringSlice(out.EventTypes)
	plan.Status = types.StringValue(out.Status)
	plan.SigningSecret = types.StringValue(secret)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *WebhookResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state webhookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetWebhook(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Error reading Klock webhook", err.Error())
		return
	}
	state.ID = types.StringValue(out.ID)
	state.URL = types.StringValue(out.URL)
	state.EventTypes = listFromStringSlice(out.EventTypes)
	state.Status = types.StringValue(out.Status)
	if state.SecretVersion.IsNull() || state.SecretVersion.IsUnknown() {
		state.SecretVersion = types.Int64Value(1)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *WebhookResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state webhookModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	events := stringSliceFromList(ctx, plan.EventTypes, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.UpdateWebhook(ctx, state.ID.ValueString(), client.WebhookInput{
		URL:        plan.URL.ValueString(),
		EventTypes: events,
		Status:     plan.Status.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Error updating Klock webhook", err.Error())
		return
	}
	secret := state.SigningSecret
	if !plan.SecretVersion.Equal(state.SecretVersion) {
		rotated, err := r.client.RotateWebhookSecret(ctx, state.ID.ValueString())
		if err != nil {
			// The update already succeeded; re-read the webhook if possible and
			// persist the refreshed state with the prior secret_version so the
			// next apply retries rotation without repeating the config update.
			if refreshed, getErr := r.client.GetWebhook(ctx, state.ID.ValueString()); getErr == nil {
				out = refreshed
			}
			state.ID = types.StringValue(out.ID)
			state.URL = types.StringValue(out.URL)
			state.EventTypes = listFromStringSlice(out.EventTypes)
			state.Status = types.StringValue(out.Status)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			resp.Diagnostics.AddError(
				"Error rotating Klock webhook secret",
				fmt.Sprintf("%s — the webhook configuration update succeeded, but the signing secret rotation request failed or timed out. If the rotation committed server-side, the previous signing_secret in state is now invalid and the new secret was lost in transit; keep secret_version incremented and re-apply to rotate again and capture a valid secret.", err.Error()),
			)
			return
		}
		secret = types.StringValue(rotated)
	}
	plan.ID = types.StringValue(out.ID)
	plan.URL = types.StringValue(out.URL)
	plan.EventTypes = listFromStringSlice(out.EventTypes)
	plan.Status = types.StringValue(out.Status)
	plan.SigningSecret = secret
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *WebhookResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state webhookModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteWebhook(ctx, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error deleting Klock webhook", err.Error())
	}
}

func (r *WebhookResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := validateImportID("webhook id", req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid Import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
