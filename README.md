# terraform-provider-klock

Official Terraform / OpenTofu provider for **Klock.id** (both **Klock Cloud** multi-tenant SaaS and self-hosted **Klock OSS**).

## Authentication

Configure the provider with a tenant endpoint and a Tenant Admin API key (`klk_api_*` with `klock.admin` scope):

```hcl
provider "klock" {
  endpoint = "https://auth.klock.id/t/01a29f14-53ac-7ad2-9459-682dca81660b"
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
GOWORK=off go build -o /Users/wayne/workspace/klock/terraform-provider-klock/terraform-provider-klock .
```

Add to `~/.tofurc` or `~/.terraformrc`:

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/klock-id/klock" = "/Users/wayne/workspace/klock/terraform-provider-klock"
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
- `data.klock_saml_idp_metadata` — Tenant SAML IdP Entity ID, SSO URL, metadata URL, and X.509 certificate.

## Example: Cloudflare Zero Trust OIDC

See [examples/cloudflare-oidc/main.tf](examples/cloudflare-oidc/main.tf) for an end-to-end example provisioning a `klock_oidc_client` (`RS256`) and wiring its `client_id` and `client_secret` directly into `cloudflare_zero_trust_access_identity_provider`.
