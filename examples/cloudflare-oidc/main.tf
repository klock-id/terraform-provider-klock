terraform {
  required_version = ">= 1.11.0"
  required_providers {
    klock = {
      source  = "registry.terraform.io/klock-id/klock"
      version = "~> 0.1"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5"
    }
  }
}

provider "klock" {
  # Configure via KLOCK_ENDPOINT and KLOCK_API_KEY
}

variable "cloudflare_account_id" {
  type = string
}

variable "cloudflare_team_domain" {
  type        = string
  description = "Cloudflare Zero Trust team domain (e.g. your-team.cloudflareaccess.com)"
}

variable "klock_issuer_url" {
  type        = string
  description = "Tenant issuer URL, e.g. https://auth.klock.id/t/<tenant-id>"
}

resource "klock_oidc_client" "cloudflare_access" {
  name                         = "Cloudflare Zero Trust"
  client_id                    = "cloudflare-access"
  confidential                 = true
  grant_types                  = ["authorization_code"]
  redirect_uris                = ["https://${var.cloudflare_team_domain}/cdn-cgi/access/callback"]
  scopes                       = ["openid", "profile", "email"]
  id_token_signed_response_alg = "RS256"
  require_pkce                 = true
}

resource "cloudflare_zero_trust_access_identity_provider" "klock_oidc" {
  account_id = var.cloudflare_account_id
  name       = "Klock.id"
  type       = "oidc"

  config = {
    client_id        = klock_oidc_client.cloudflare_access.client_id
    client_secret    = klock_oidc_client.cloudflare_access.client_secret
    auth_url         = "${var.klock_issuer_url}/oauth2/authorize"
    token_url        = "${var.klock_issuer_url}/oauth2/token"
    certs_url        = "${var.klock_issuer_url}/.well-known/jwks.json"
    pkce_enabled     = true
    scopes           = ["openid", "profile", "email"]
    email_claim_name = "email"
  }
}
