package client

import (
	"context"
	"fmt"
	"net/http"
)

// ListClients returns all OIDC/OAuth2 clients in the tenant.
func (c *Client) ListClients(ctx context.Context) ([]AdminClient, error) {
	var out []AdminClient
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/clients", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetClient looks up a client by its UUID primary key.
func (c *Client) GetClient(ctx context.Context, id string) (*AdminClient, error) {
	clients, err := c.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	for i := range clients {
		if clients[i].ID == id {
			return &clients[i], nil
		}
	}
	return nil, ErrNotFound
}

// GetClientByClientID looks up a client by its OAuth2 client_id.
func (c *Client) GetClientByClientID(ctx context.Context, clientID string) (*AdminClient, error) {
	clients, err := c.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	for i := range clients {
		if clients[i].ClientID == clientID {
			return &clients[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateClient creates an OIDC/OAuth2 client and returns the persisted client
// alongside its plaintext client secret (empty for public or private_key_jwt clients).
func (c *Client) CreateClient(ctx context.Context, in ClientInput) (*AdminClient, string, error) {
	var sec SecretResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/clients", in, &sec); err != nil {
		return nil, "", err
	}
	created, err := c.GetClientByClientID(ctx, in.ClientID)
	if err != nil {
		return nil, "", fmt.Errorf("klock: created client %q not found on follow-up read: %w", in.ClientID, err)
	}
	return created, sec.Secret, nil
}

// UpdateClient updates an OIDC/OAuth2 client and returns the refreshed representation.
func (c *Client) UpdateClient(ctx context.Context, id string, in ClientInput) (*AdminClient, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/clients/"+id, in, nil); err != nil {
		return nil, err
	}
	return c.GetClient(ctx, id)
}

// RotateClientSecret rotates the secret of a confidential client and returns the new secret.
func (c *Client) RotateClientSecret(ctx context.Context, id string) (string, error) {
	var sec SecretResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/clients/"+id+"/rotate", nil, &sec); err != nil {
		return "", err
	}
	return sec.Secret, nil
}

// DeleteClient deletes an OIDC/OAuth2 client (404 is treated as already deleted).
func (c *Client) DeleteClient(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/clients/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListSAMLApps returns the tenant's SAML IdP metadata and configured SAML SP apps.
func (c *Client) ListSAMLApps(ctx context.Context) (*AdminSAMLAppsResponse, error) {
	var out AdminSAMLAppsResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/saml-apps", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSAMLApp looks up a SAML SP app by its UUID.
func (c *Client) GetSAMLApp(ctx context.Context, id string) (*AdminSAMLApp, error) {
	resp, err := c.ListSAMLApps(ctx)
	if err != nil {
		return nil, err
	}
	for i := range resp.Apps {
		if resp.Apps[i].ID == id {
			return &resp.Apps[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateSAMLApp creates a SAML 2.0 Service Provider integration.
func (c *Client) CreateSAMLApp(ctx context.Context, in SAMLAppInput) (*AdminSAMLApp, error) {
	var out AdminSAMLApp
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/saml-apps", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSAMLApp updates a SAML 2.0 Service Provider integration.
func (c *Client) UpdateSAMLApp(ctx context.Context, id string, in SAMLAppInput) (*AdminSAMLApp, error) {
	var out AdminSAMLApp
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/saml-apps/"+id, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteSAMLApp deletes a SAML 2.0 Service Provider integration.
func (c *Client) DeleteSAMLApp(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/saml-apps/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListClientScopes returns all OIDC client scopes in the tenant.
func (c *Client) ListClientScopes(ctx context.Context) ([]AdminClientScope, error) {
	var out []AdminClientScope
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/client-scopes", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetClientScope looks up a client scope by its UUID.
func (c *Client) GetClientScope(ctx context.Context, id string) (*AdminClientScope, error) {
	scopes, err := c.ListClientScopes(ctx)
	if err != nil {
		return nil, err
	}
	for i := range scopes {
		if scopes[i].ID == id {
			return &scopes[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateClientScope creates a custom OIDC client scope.
func (c *Client) CreateClientScope(ctx context.Context, in ClientScopeInput) (*AdminClientScope, error) {
	var out AdminClientScope
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/client-scopes", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateClientScope updates an OIDC client scope.
func (c *Client) UpdateClientScope(ctx context.Context, id string, in ClientScopeInput) (*AdminClientScope, error) {
	var out AdminClientScope
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/client-scopes/"+id, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteClientScope deletes a custom OIDC client scope.
func (c *Client) DeleteClientScope(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/client-scopes/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListRoles returns all RBAC roles in the tenant.
func (c *Client) ListRoles(ctx context.Context) ([]AdminRole, error) {
	var out []AdminRole
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/roles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRole looks up a role by its UUID.
func (c *Client) GetRole(ctx context.Context, id string) (*AdminRole, error) {
	roles, err := c.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	for i := range roles {
		if roles[i].ID == id {
			return &roles[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateRole creates an RBAC role and returns the persisted record.
func (c *Client) CreateRole(ctx context.Context, in RoleInput) (*AdminRole, error) {
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/roles", in, nil); err != nil {
		return nil, err
	}
	roles, err := c.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	for i := range roles {
		if roles[i].Name == in.Name {
			return &roles[i], nil
		}
	}
	return nil, fmt.Errorf("klock: created role %q not found on follow-up read: %w", in.Name, ErrNotFound)
}

// UpdateRole updates an RBAC role and returns the refreshed record.
func (c *Client) UpdateRole(ctx context.Context, id string, in RoleInput) (*AdminRole, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/roles/"+id, in, nil); err != nil {
		return nil, err
	}
	return c.GetRole(ctx, id)
}

// DeleteRole deletes an RBAC role.
func (c *Client) DeleteRole(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/roles/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListWebhooks returns all webhook endpoints in the tenant.
func (c *Client) ListWebhooks(ctx context.Context) ([]AdminWebhook, error) {
	var out []AdminWebhook
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/webhooks", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetWebhook looks up a webhook endpoint by its UUID.
func (c *Client) GetWebhook(ctx context.Context, id string) (*AdminWebhook, error) {
	hooks, err := c.ListWebhooks(ctx)
	if err != nil {
		return nil, err
	}
	for i := range hooks {
		if hooks[i].ID == id {
			return &hooks[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateWebhook creates a webhook endpoint and returns the persisted record and signing secret.
func (c *Client) CreateWebhook(ctx context.Context, in WebhookInput) (*AdminWebhook, string, error) {
	before, err := c.ListWebhooks(ctx)
	if err != nil {
		return nil, "", err
	}
	existing := make(map[string]struct{}, len(before))
	for _, h := range before {
		existing[h.ID] = struct{}{}
	}
	var sec SecretResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/webhooks", in, &sec); err != nil {
		return nil, "", err
	}
	after, err := c.ListWebhooks(ctx)
	if err != nil {
		return nil, "", err
	}
	for i := range after {
		if _, seen := existing[after[i].ID]; !seen && after[i].URL == in.URL {
			return &after[i], sec.Secret, nil
		}
	}
	return nil, "", fmt.Errorf("klock: created webhook %q not found on follow-up read: %w", in.URL, ErrNotFound)
}

// UpdateWebhook updates a webhook endpoint and returns the refreshed record.
func (c *Client) UpdateWebhook(ctx context.Context, id string, in WebhookInput) (*AdminWebhook, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/webhooks/"+id, in, nil); err != nil {
		return nil, err
	}
	return c.GetWebhook(ctx, id)
}

// RotateWebhookSecret rotates the webhook signing secret and returns the new secret.
func (c *Client) RotateWebhookSecret(ctx context.Context, id string) (string, error) {
	var sec SecretResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/webhooks/"+id+"/rotate", nil, &sec); err != nil {
		return "", err
	}
	return sec.Secret, nil
}

// DeleteWebhook deletes a webhook endpoint.
func (c *Client) DeleteWebhook(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/webhooks/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// CreateUser creates a tenant user (without storing a password in state).
func (c *Client) CreateUser(ctx context.Context, in CreateUserInput) (*AdminUser, error) {
	var out AdminUser
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/users", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetUser reads a tenant user by UUID.
func (c *Client) GetUser(ctx context.Context, id string) (*AdminUser, error) {
	var out AdminUser
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/users/"+id, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateUser patches a tenant user's public metadata and role assignments.
func (c *Client) UpdateUser(ctx context.Context, id string, in UpdateUserInput) (*AdminUser, error) {
	if err := c.do(ctx, http.MethodPatch, "/api/v1/admin/users/"+id, in, nil); err != nil {
		return nil, err
	}
	return c.GetUser(ctx, id)
}

// DeleteUser deletes a tenant user.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/users/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListOutboundScimTargets returns all outbound SCIM 2.0 provisioning targets.
func (c *Client) ListOutboundScimTargets(ctx context.Context) ([]OutboundScimTarget, error) {
	var out []OutboundScimTarget
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/scim/outbound", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetOutboundScimTarget reads an outbound SCIM target by UUID.
func (c *Client) GetOutboundScimTarget(ctx context.Context, id string) (*OutboundScimTarget, error) {
	var out OutboundScimTarget
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/scim/outbound/"+id, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateOutboundScimTarget creates an outbound SCIM 2.0 target.
func (c *Client) CreateOutboundScimTarget(ctx context.Context, in OutboundScimTargetInput) (*OutboundScimTarget, error) {
	var out OutboundScimTarget
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/scim/outbound", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateOutboundScimTarget updates an outbound SCIM 2.0 target.
func (c *Client) UpdateOutboundScimTarget(ctx context.Context, id string, in OutboundScimTargetInput) (*OutboundScimTarget, error) {
	var out OutboundScimTarget
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/scim/outbound/"+id, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteOutboundScimTarget deletes an outbound SCIM 2.0 target.
func (c *Client) DeleteOutboundScimTarget(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/scim/outbound/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListScimTokens returns all inbound SCIM bearer tokens in the tenant.
func (c *Client) ListScimTokens(ctx context.Context) ([]ScimToken, error) {
	var out []ScimToken
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/scim/tokens", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetScimToken looks up an active (non-revoked) SCIM bearer token by UUID.
func (c *Client) GetScimToken(ctx context.Context, id string) (*ScimToken, error) {
	tokens, err := c.ListScimTokens(ctx)
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if tokens[i].ID == id {
			if tokens[i].RevokedAt != nil {
				return nil, ErrNotFound
			}
			return &tokens[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateScimToken creates an inbound SCIM bearer token and returns the secret once.
func (c *Client) CreateScimToken(ctx context.Context, in ScimTokenInput) (*ScimTokenSecret, error) {
	var out ScimTokenSecret
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/scim/tokens", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateScimToken mints a new SCIM bearer token with a new UUID and revokes the previous one.
func (c *Client) RotateScimToken(ctx context.Context, id string) (*ScimTokenSecret, error) {
	var out ScimTokenSecret
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/scim/tokens/"+id+"/rotate", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeScimToken revokes an inbound SCIM bearer token.
func (c *Client) RevokeScimToken(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/scim/tokens/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListBrokers returns all configured external identity provider brokers.
func (c *Client) ListBrokers(ctx context.Context) ([]Broker, error) {
	var out []Broker
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/brokers", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetBroker looks up a broker by its slug.
func (c *Client) GetBroker(ctx context.Context, slug string) (*Broker, error) {
	brokers, err := c.ListBrokers(ctx)
	if err != nil {
		return nil, err
	}
	for i := range brokers {
		if brokers[i].Slug == slug {
			return &brokers[i], nil
		}
	}
	return nil, ErrNotFound
}

// SaveBroker creates or updates an external identity provider broker and reads it back.
func (c *Client) SaveBroker(ctx context.Context, slug string, in Broker) (*Broker, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/brokers/"+slug, in, nil); err != nil {
		return nil, err
	}
	return c.GetBroker(ctx, slug)
}

// DeleteBroker deletes an external identity provider broker.
func (c *Client) DeleteBroker(ctx context.Context, slug string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/brokers/"+slug, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// VerifyEmailDomain creates or checks a DNS TXT ownership proof for an email domain.
func (c *Client) VerifyEmailDomain(ctx context.Context, in DomainVerificationInput) (*DomainVerification, error) {
	var out DomainVerification
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/domain-verifications", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAPIKeys returns all Tenant Admin API keys.
func (c *Client) ListAPIKeys(ctx context.Context) ([]AdminAPIKey, error) {
	var out []AdminAPIKey
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/api-keys", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetAPIKey looks up an active (non-revoked) Tenant Admin API key by UUID.
func (c *Client) GetAPIKey(ctx context.Context, id string) (*AdminAPIKey, error) {
	keys, err := c.ListAPIKeys(ctx)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].ID == id {
			if keys[i].RevokedAt != nil {
				return nil, ErrNotFound
			}
			return &keys[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateAPIKey creates a Tenant Admin API key and returns the persisted record and secret.
func (c *Client) CreateAPIKey(ctx context.Context, in CreateAPIKeyInput) (*AdminAPIKey, string, error) {
	var sec SecretResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/api-keys", in, &sec); err != nil {
		return nil, "", err
	}
	keys, err := c.ListAPIKeys(ctx)
	if err != nil {
		return nil, "", err
	}
	prefix := sec.Secret
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	for i := range keys {
		if keys[i].RevokedAt == nil && keys[i].Prefix == prefix && keys[i].Name == in.Name {
			return &keys[i], sec.Secret, nil
		}
	}
	for i := range keys {
		if keys[i].RevokedAt == nil && keys[i].Prefix == prefix {
			return &keys[i], sec.Secret, nil
		}
	}
	return nil, "", fmt.Errorf("klock: created api key %q not found on follow-up read: %w", in.Name, ErrNotFound)
}

// RevokeAPIKey revokes a Tenant Admin API key.
func (c *Client) RevokeAPIKey(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/api-keys/"+id, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ListOrganizations returns organizations in the tenant.
func (c *Client) ListOrganizations(ctx context.Context, summary bool) ([]AdminOrganization, error) {
	path := "/api/v1/admin/organizations"
	if summary {
		path += "?summary=true"
	}
	var out []AdminOrganization
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetOrganization looks up an organization by UUID.
func (c *Client) GetOrganization(ctx context.Context, id string) (*AdminOrganization, error) {
	orgs, err := c.ListOrganizations(ctx, true)
	if err != nil {
		return nil, err
	}
	for i := range orgs {
		if orgs[i].ID == id {
			return &orgs[i], nil
		}
	}
	return nil, ErrNotFound
}

// CreateOrganization creates an organization and returns the persisted record.
func (c *Client) CreateOrganization(ctx context.Context, in CreateOrganizationInput) (*AdminOrganization, error) {
	if err := c.do(ctx, http.MethodPost, "/api/v1/admin/organizations", in, nil); err != nil {
		return nil, err
	}
	orgs, err := c.ListOrganizations(ctx, true)
	if err != nil {
		return nil, err
	}
	for i := range orgs {
		if orgs[i].Slug == in.Slug {
			return &orgs[i], nil
		}
	}
	return nil, fmt.Errorf("klock: created organization %q not found on follow-up read: %w", in.Slug, ErrNotFound)
}

// GetOrganizationMember looks up a member in an organization by user UUID.
func (c *Client) GetOrganizationMember(ctx context.Context, orgID, userID string) (*OrgMember, error) {
	orgs, err := c.ListOrganizations(ctx, false)
	if err != nil {
		return nil, err
	}
	for i := range orgs {
		if orgs[i].ID != orgID {
			continue
		}
		for j := range orgs[i].Members {
			if orgs[i].Members[j].UserID == userID {
				m := orgs[i].Members[j]
				return &m, nil
			}
		}
		return nil, ErrNotFound
	}
	return nil, ErrNotFound
}

// GetOrganizationMemberByID looks up a member across all organizations by member UUID.
func (c *Client) GetOrganizationMemberByID(ctx context.Context, memberID string) (string, *OrgMember, error) {
	orgs, err := c.ListOrganizations(ctx, false)
	if err != nil {
		return "", nil, err
	}
	for i := range orgs {
		for j := range orgs[i].Members {
			if orgs[i].Members[j].ID == memberID {
				m := orgs[i].Members[j]
				return orgs[i].ID, &m, nil
			}
		}
	}
	return "", nil, ErrNotFound
}

// SetOrganizationMember assigns or updates a manual organization membership.
func (c *Client) SetOrganizationMember(ctx context.Context, orgID string, in SetMemberInput) (*OrgMember, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/organizations/"+orgID+"/members", in, nil); err != nil {
		return nil, err
	}
	return c.GetOrganizationMember(ctx, orgID, in.UserID)
}

// RemoveOrganizationMember removes an organization membership by member UUID.
func (c *Client) RemoveOrganizationMember(ctx context.Context, memberID string) error {
	err := c.do(ctx, http.MethodDelete, "/api/v1/admin/members/"+memberID, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// GetSecurityPolicy returns the tenant's security policy configuration.
func (c *Client) GetSecurityPolicy(ctx context.Context) (*SecurityPolicy, error) {
	var out SecurityPolicy
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/security", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSecurityPolicy updates the tenant's security policy and reads it back.
func (c *Client) UpdateSecurityPolicy(ctx context.Context, in SecurityPolicy) (*SecurityPolicy, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/security", in, nil); err != nil {
		return nil, err
	}
	return c.GetSecurityPolicy(ctx)
}

// GetNotificationSettings returns the tenant's email/SMS notification settings.
func (c *Client) GetNotificationSettings(ctx context.Context) (*NotificationSettings, error) {
	var out NotificationSettings
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/notifications", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateNotificationSettings updates the tenant's notification settings and reads them back.
func (c *Client) UpdateNotificationSettings(ctx context.Context, in NotificationSettingsInput) (*NotificationSettings, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/notifications", in, nil); err != nil {
		return nil, err
	}
	return c.GetNotificationSettings(ctx)
}

// GetTenantFeatures returns the tenant's feature flags.
func (c *Client) GetTenantFeatures(ctx context.Context) (*TenantFeatures, error) {
	var out TenantFeatures
	if err := c.do(ctx, http.MethodGet, "/api/v1/admin/features", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateTenantFeatures updates the tenant's feature flags and reads them back.
func (c *Client) UpdateTenantFeatures(ctx context.Context, in TenantFeatures) (*TenantFeatures, error) {
	if err := c.do(ctx, http.MethodPut, "/api/v1/admin/features", in, nil); err != nil {
		return nil, err
	}
	return c.GetTenantFeatures(ctx)
}
