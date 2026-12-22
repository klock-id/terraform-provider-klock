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
