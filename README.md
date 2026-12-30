# terraform-provider-klock

Official Terraform / OpenTofu provider for **Klock.id** (both **Klock Cloud** multi-tenant SaaS and self-hosted **Klock OSS**).

## Authentication

Configure the provider with a tenant endpoint and a Tenant Admin API key (`klk_api_*` with `klock.admin` scope):

```hcl
provider "klock" {
  endpoint = "https://auth.klock.id/t/<tenant-id>"
  # Or export KLOCK_ENDPOINT and KLOCK_API_KEY
}
```

| Setting | Environment Variable | Description |
| --- | --- | --- |
| `endpoint` | `KLOCK_ENDPOINT` | Tenant issuer/base URL (`https://auth.klock.id/t/<tenant-id>` for Cloud, `https://auth.example.com` for OSS). |
| `api_key` | `KLOCK_API_KEY` | Tenant Admin API key (`klk_api_*`). Never commit to version control. |

## Local Development (`dev_overrides`)

Build the binary and point OpenTofu / Terraform to it:

```sh
GOWORK=off go build -o ./terraform-provider-klock .
```

Add to `~/.tofurc` or `~/.terraformrc`:

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/klock-id/klock" = "/path/to/terraform-provider-klock"
  }
  direct {}
}
```

## Resources & Data Sources

- `klock_oidc_client` — OIDC / OAuth 2.1 clients (supports `RS256` / `EdDSA`, PKCE, DPoP, `private_key_jwt`, access policies, and secret rotation via `secret_version`).
- `klock_saml_app` — SAML 2.0 Service Provider integrations.
- `klock_client_scope` — Custom OIDC client scopes and claim mappers.
- `klock_role` — Tenant RBAC roles and permissions.
- `klock_webhook` — Outbox webhook endpoints with secret rotation via `secret_version`.
- `klock_user` — Tenant App Users (supports one-time password setup links and emails without storing passwords in state).
- `klock_scim_outbound_target` — Outbound SCIM 2.0 provisioning targets (Bearer or OAuth2 `client_credentials`).
- `klock_scim_token` — Inbound SCIM 2.0 bearer tokens with rotation via `token_version`.
- `klock_broker` — External identity provider brokers (Google, GitHub, OIDC, OAuth2, SAML) and verified domain routing.
- `klock_domain_verification` — DNS TXT ownership proofs for enterprise SSO email domains.
- `klock_api_key` — Tenant Admin API keys (`klk_api_*`).
- `klock_organization` — B2B organizations.
- `klock_organization_member` — B2B organization user and role assignments.
- `klock_security_policy` — Tenant-wide security, CORS, rate-limit, BotGuard, MFA policy, and pre-token webhook settings.
- `klock_notification_settings` — Tenant SMTP, email templates, and SMS (Twilio / webhook) settings.
- `klock_tenant_features` — Tenant feature flags (`multiTenancy`, `enterpriseSSO`, `accountLinking`, `mfa`, `m2m`, `attackProtection`).
- `data.klock_saml_idp_metadata` — Tenant SAML IdP Entity ID, SSO URL, metadata URL, and X.509 certificate.

## State & Lifecycle Notes

- **Sensitive outputs:** One-time secrets returned at creation or rotation (`klock_oidc_client.client_secret`, `klock_webhook.secret`, `klock_api_key.key`, `klock_scim_token.token`) are stored in Terraform/OpenTofu state as `Sensitive` attributes. Always use an encrypted remote state backend (such as S3/GCS with KMS or Terraform Cloud) and restrict state access.
- **Secret rotation:** Write-only secret inputs (`client_secret`, `signing_secret`, `auth_token`, `idp_metadata_xml`, etc.) are applied when their paired `*_version` attribute is incremented.
- **Domain verification destroy:** Destroying `klock_domain_verification` unbinds the verified domain from its configured broker when `broker_slug` is set; DNS ownership records on the server are not deleted remotely and emit a warning diagnostic if removed from state.

## Example: Cloudflare Zero Trust OIDC

See [examples/cloudflare-oidc/main.tf](examples/cloudflare-oidc/main.tf) for an end-to-end example provisioning a `klock_oidc_client` (`RS256`) and wiring its `client_id` and `client_secret` directly into `cloudflare_zero_trust_access_identity_provider`.
