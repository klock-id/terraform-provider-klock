package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var _ datasource.DataSource = (*SAMLIdPMetadataDataSource)(nil)

// SAMLIdPMetadataDataSource exposes the tenant's SAML 2.0 Identity Provider metadata.
type SAMLIdPMetadataDataSource struct {
	client *client.Client
}

type samlIdPMetadataModel struct {
	ID             types.String `tfsdk:"id"`
	EntityID       types.String `tfsdk:"entity_id"`
	SSOURL         types.String `tfsdk:"sso_url"`
	MetadataURL    types.String `tfsdk:"metadata_url"`
	CertificatePEM types.String `tfsdk:"certificate_pem"`
}

func NewSAMLIdPMetadataDataSource() datasource.DataSource {
	return &SAMLIdPMetadataDataSource{}
}

func (d *SAMLIdPMetadataDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_saml_idp_metadata"
}

func (d *SAMLIdPMetadataDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Fetches the SAML 2.0 Identity Provider metadata and signing certificate for the configured Klock tenant.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Identifier equal to entity_id.",
			},
			"entity_id": schema.StringAttribute{
				Computed:    true,
				Description: "SAML IdP Entity ID.",
			},
			"sso_url": schema.StringAttribute{
				Computed:    true,
				Description: "SAML IdP Single Sign-On endpoint URL.",
			},
			"metadata_url": schema.StringAttribute{
				Computed:    true,
				Description: "Public SAML IdP XML metadata URL.",
			},
			"certificate_pem": schema.StringAttribute{
				Computed:    true,
				Description: "PEM-encoded X.509 signing certificate for verifying SAML responses.",
			},
		},
	}
}

func (d *SAMLIdPMetadataDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type", fmt.Sprintf("Expected *client.Client, got %T", req.ProviderData))
		return
	}
	d.client = c
}

func (d *SAMLIdPMetadataDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	out, err := d.client.ListSAMLApps(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Error reading SAML IdP metadata", err.Error())
		return
	}
	state := samlIdPMetadataModel{
		ID:             types.StringValue(out.IdpEntityID),
		EntityID:       types.StringValue(out.IdpEntityID),
		SSOURL:         types.StringValue(out.IdpSSOURL),
		MetadataURL:    types.StringValue(out.IdpMetadataURL),
		CertificatePEM: types.StringValue(out.IdpCertPEM),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
