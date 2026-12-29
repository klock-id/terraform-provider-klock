package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var _ provider.Provider = (*KlockProvider)(nil)

// KlockProvider implements the Terraform / OpenTofu provider for Klock.id.
type KlockProvider struct {
	version string
}

type klockProviderModel struct {
	Endpoint types.String `tfsdk:"endpoint"`
	APIKey   types.String `tfsdk:"api_key"`
}

// New returns a provider constructor bound to the build version.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &KlockProvider{version: version}
	}
}

func (p *KlockProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "klock"
	resp.Version = p.version
}

func (p *KlockProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage Klock.id OIDC clients, SAML 2.0 apps, client scopes, RBAC roles, webhooks, users, SCIM, brokers, domain verifications, API keys, organizations, and tenant policies.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Base URL of the Klock tenant or OSS instance (e.g. https://auth.klock.id/t/<tenant-id>). Defaults to KLOCK_ENDPOINT.",
				Validators: []validator.String{
					validateEndpointString(),
				},
			},
			"api_key": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Tenant Admin API key (klk_api_*) with klock.admin scope. Defaults to KLOCK_API_KEY.",
				Validators: []validator.String{
					validateNonEmptyString("api_key"),
				},
			},
		},
	}
}

func (p *KlockProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg klockProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if cfg.Endpoint.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("endpoint"),
			"Unknown Klock Endpoint",
			"The provider cannot create the Klock API client because endpoint is unknown.",
		)
	}
	if cfg.APIKey.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_key"),
			"Unknown Klock API Key",
			"The provider cannot create the Klock API client because api_key is unknown.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	endpoint := os.Getenv("KLOCK_ENDPOINT")
	if !cfg.Endpoint.IsNull() {
		endpoint = cfg.Endpoint.ValueString()
	}
	apiKey := os.Getenv("KLOCK_API_KEY")
	if !cfg.APIKey.IsNull() {
		apiKey = cfg.APIKey.ValueString()
	}

	if endpoint == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("endpoint"),
			"Missing Klock Endpoint",
			"Set endpoint in the provider block or via the KLOCK_ENDPOINT environment variable.",
		)
	}
	if apiKey == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_key"),
			"Missing Klock API Key",
			"Set api_key in the provider block or via the KLOCK_API_KEY environment variable.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	c, err := client.New(client.Config{
		Endpoint:  endpoint,
		APIKey:    apiKey,
		UserAgent: "terraform-provider-klock/" + p.version,
	})
	if err != nil {
		resp.Diagnostics.AddError("Unable to create Klock API client", err.Error())
		return
	}

	resp.DataSourceData = c
	resp.ResourceData = c
}

func (p *KlockProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewOIDCClientResource,
		NewSAMLAppResource,
		NewClientScopeResource,
		NewRoleResource,
		NewWebhookResource,
		NewUserResource,
		NewSCIMOutboundTargetResource,
		NewSCIMTokenResource,
		NewBrokerResource,
		NewDomainVerificationResource,
		NewAPIKeyResource,
		NewOrganizationResource,
		NewOrganizationMemberResource,
		NewSecurityPolicyResource,
		NewNotificationSettingsResource,
		NewTenantFeaturesResource,
	}
}

func (p *KlockProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewSAMLIdPMetadataDataSource,
	}
}
