package client

import "time"

// SecretResponse is returned by client creation and secret rotation endpoints.
type SecretResponse struct {
	Secret string `json:"secret"`
}

// AdminClient matches klock-core AdminClient JSON schema.
type AdminClient struct {
	ID                               string   `json:"id"`
	ClientID                         string   `json:"clientId"`
	Name                             string   `json:"name"`
	Confidential                     bool     `json:"confidential"`
	GrantTypes                       []string `json:"grantTypes"`
	RedirectURIs                     []string `json:"redirectUris"`
	Scopes                           []string `json:"scopes"`
	DefaultScopes                    []string `json:"defaultScopes,omitempty"`
	PostLogoutRedirectURIs           []string `json:"postLogoutRedirectUris,omitempty"`
	WebOrigins                       []string `json:"webOrigins,omitempty"`
	RequirePKCE                      bool     `json:"requirePkce"`
	Enabled                          bool     `json:"enabled"`
	ConsentRequired                  bool     `json:"consentRequired"`
	DisplayClientOnScreen            bool     `json:"displayClientOnScreen"`
	ConsentScreenText                string   `json:"consentScreenText"`
	Description                      string   `json:"description"`
	RootURL                          string   `json:"rootUrl"`
	HomeURL                          string   `json:"homeUrl"`
	AdminURL                         string   `json:"adminUrl"`
	LoginTheme                       string   `json:"loginTheme"`
	FrontChannelLogoutEnabled        bool     `json:"frontChannelLogoutEnabled"`
	BackchannelLogoutURL             string   `json:"backchannelLogoutUrl"`
	BackchannelLogoutSessionRequired bool     `json:"backchannelLogoutSessionRequired"`
	BackchannelLogoutRevokeOffline   bool     `json:"backchannelLogoutRevokeOffline"`
	LogoutConfirmation               bool     `json:"logoutConfirmation"`
	RequireDPoP                      bool     `json:"requireDpop"`
	AlwaysDisplayInUI                bool     `json:"alwaysDisplayInUi"`
	AccessPolicy                     string   `json:"accessPolicy"`
	AllowedRoles                     []string `json:"allowedRoles,omitempty"`
	AllowedUserIDs                   []string `json:"allowedUserIds,omitempty"`
	AccessTokenTTLSeconds            int      `json:"accessTokenTtlSeconds"`
	IDTokenTTLSeconds                int      `json:"idTokenTtlSeconds"`
	RefreshTokenTTLSeconds           int      `json:"refreshTokenTtlSeconds"`
	DefaultMaxAgeSeconds             int      `json:"defaultMaxAgeSeconds"`
	IDTokenSignedResponseAlg         string   `json:"idTokenSignedResponseAlg"`
	TokenEndpointAuthMethod          string   `json:"tokenEndpointAuthMethod"`
	JWKSURI                          string   `json:"jwksUri"`
	JWKSJSON                         string   `json:"jwksJson"`
}

// ClientInput matches klock-core ClientInput JSON schema.
type ClientInput struct {
	ClientID                         string    `json:"clientId"`
	Name                             string    `json:"name"`
	Confidential                     bool      `json:"confidential"`
	GrantTypes                       []string  `json:"grantTypes"`
	RedirectURIs                     []string  `json:"redirectUris"`
	Scopes                           []string  `json:"scopes"`
	DefaultScopes                    *[]string `json:"defaultScopes,omitempty"`
	PostLogoutRedirectURIs           *[]string `json:"postLogoutRedirectUris,omitempty"`
	WebOrigins                       *[]string `json:"webOrigins,omitempty"`
	RequirePKCE                      *bool     `json:"requirePkce,omitempty"`
	Enabled                          *bool     `json:"enabled,omitempty"`
	ConsentRequired                  *bool     `json:"consentRequired,omitempty"`
	DisplayClientOnScreen            *bool     `json:"displayClientOnScreen,omitempty"`
	ConsentScreenText                *string   `json:"consentScreenText,omitempty"`
	Description                      *string   `json:"description,omitempty"`
	RootURL                          *string   `json:"rootUrl,omitempty"`
	HomeURL                          *string   `json:"homeUrl,omitempty"`
	AdminURL                         *string   `json:"adminUrl,omitempty"`
	LoginTheme                       *string   `json:"loginTheme,omitempty"`
	FrontChannelLogoutEnabled        *bool     `json:"frontChannelLogoutEnabled,omitempty"`
	BackchannelLogoutURL             *string   `json:"backchannelLogoutUrl,omitempty"`
	BackchannelLogoutSessionRequired *bool     `json:"backchannelLogoutSessionRequired,omitempty"`
	BackchannelLogoutRevokeOffline   *bool     `json:"backchannelLogoutRevokeOffline,omitempty"`
	LogoutConfirmation               *bool     `json:"logoutConfirmation,omitempty"`
	RequireDPoP                      *bool     `json:"requireDpop,omitempty"`
	AlwaysDisplayInUI                *bool     `json:"alwaysDisplayInUi,omitempty"`
	AccessPolicy                     *string   `json:"accessPolicy,omitempty"`
	AllowedRoles                     *[]string `json:"allowedRoles,omitempty"`
	AllowedUserIDs                   *[]string `json:"allowedUserIds,omitempty"`
	AccessTokenTTLSeconds            *int      `json:"accessTokenTtlSeconds,omitempty"`
	IDTokenTTLSeconds                *int      `json:"idTokenTtlSeconds,omitempty"`
	RefreshTokenTTLSeconds           *int      `json:"refreshTokenTtlSeconds,omitempty"`
	DefaultMaxAgeSeconds             *int      `json:"defaultMaxAgeSeconds,omitempty"`
	IDTokenSignedResponseAlg         *string   `json:"idTokenSignedResponseAlg,omitempty"`
	TokenEndpointAuthMethod          *string   `json:"tokenEndpointAuthMethod,omitempty"`
	JWKSURI                          *string   `json:"jwksUri,omitempty"`
	JWKSJSON                         *string   `json:"jwksJson,omitempty"`
}

// AdminSAMLApp matches klock-core AdminSAMLApp JSON schema.
type AdminSAMLApp struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Slug              string            `json:"slug"`
	EntityID          string            `json:"entityId"`
	ACSURL            string            `json:"acsUrl"`
	NameIDFormat      string            `json:"nameIdFormat"`
	AttributeMapping  map[string]string `json:"attributeMapping"`
	SignAssertion     bool              `json:"signAssertion"`
	SignResponse      bool              `json:"signResponse"`
	Enabled           bool              `json:"enabled"`
	AccessPolicy      string            `json:"accessPolicy"`
	AllowedRoleIDs    []string          `json:"allowedRoleIds"`
	AllowedUserIDs    []string          `json:"allowedUserIds"`
	AlwaysDisplayInUI bool              `json:"alwaysDisplayInUi"`
	IdpInitURL        string            `json:"idpInitUrl"`
	LaunchURL         string            `json:"launchUrl,omitempty"`
	LogoURL           string            `json:"logoUrl,omitempty"`
	Description       string            `json:"description,omitempty"`
	CreatedAt         time.Time         `json:"createdAt"`
}

// AdminSAMLAppsResponse matches klock-core AdminSAMLAppsResponse JSON schema.
type AdminSAMLAppsResponse struct {
	IdpEntityID    string         `json:"idpEntityId"`
	IdpSSOURL      string         `json:"idpSsoUrl"`
	IdpMetadataURL string         `json:"idpMetadataUrl"`
	IdpCertPEM     string         `json:"idpCertPem"`
	Apps           []AdminSAMLApp `json:"apps"`
}

// SAMLAppInput matches klock-core SAMLAppInput JSON schema.
type SAMLAppInput struct {
	Name              string             `json:"name"`
	Slug              *string            `json:"slug,omitempty"`
	EntityID          string             `json:"entityId"`
	ACSURL            string             `json:"acsUrl"`
	NameIDFormat      *string            `json:"nameIdFormat,omitempty"`
	AttributeMapping  *map[string]string `json:"attributeMapping,omitempty"`
	SignAssertion     *bool              `json:"signAssertion,omitempty"`
	SignResponse      *bool              `json:"signResponse,omitempty"`
	Enabled           *bool              `json:"enabled,omitempty"`
	AccessPolicy      *string            `json:"accessPolicy,omitempty"`
	AllowedRoleIDs    *[]string          `json:"allowedRoleIds,omitempty"`
	AllowedUserIDs    *[]string          `json:"allowedUserIds,omitempty"`
	AlwaysDisplayInUI *bool              `json:"alwaysDisplayInUi,omitempty"`
	LaunchURL         *string            `json:"launchUrl,omitempty"`
	LogoURL           *string            `json:"logoUrl,omitempty"`
	Description       *string            `json:"description,omitempty"`
}

// ClientScopeClaimMapper matches klock-core ClientScopeClaimMapper JSON schema.
type ClientScopeClaimMapper struct {
	Claim            string `json:"claim"`
	Source           string `json:"source"`
	AddToIDToken     bool   `json:"addToIdToken"`
	AddToAccessToken bool   `json:"addToAccessToken"`
	AddToUserinfo    bool   `json:"addToUserinfo"`
}

// AdminClientScope matches klock-core AdminClientScope JSON schema.
type AdminClientScope struct {
	ID                     string                   `json:"id"`
	Name                   string                   `json:"name"`
	Description            string                   `json:"description"`
	Protocol               string                   `json:"protocol"`
	AssignedType           string                   `json:"assignedType"`
	IncludeInTokenScope    bool                     `json:"includeInTokenScope"`
	DisplayOnConsentScreen bool                     `json:"displayOnConsentScreen"`
	ConsentScreenText      string                   `json:"consentScreenText"`
	Claims                 []ClientScopeClaimMapper `json:"claims"`
	BuiltIn                bool                     `json:"builtIn"`
}

// ClientScopeInput matches klock-core ClientScopeInput JSON schema.
type ClientScopeInput struct {
	Name                   string                    `json:"name"`
	Description            *string                   `json:"description,omitempty"`
	Protocol               *string                   `json:"protocol,omitempty"`
	AssignedType           *string                   `json:"assignedType,omitempty"`
	IncludeInTokenScope    *bool                     `json:"includeInTokenScope,omitempty"`
	DisplayOnConsentScreen *bool                     `json:"displayOnConsentScreen,omitempty"`
	ConsentScreenText      *string                   `json:"consentScreenText,omitempty"`
	Claims                 *[]ClientScopeClaimMapper `json:"claims,omitempty"`
}

// AdminRole matches klock-core AdminRole JSON schema.
type AdminRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

// RoleInput matches klock-core RoleInput JSON schema.
type RoleInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

// AdminWebhook matches klock-core AdminWebhook JSON schema.
type AdminWebhook struct {
	ID         string   `json:"id"`
	URL        string   `json:"url"`
	EventTypes []string `json:"eventTypes"`
	Status     string   `json:"status"`
}

// WebhookInput matches klock-core WebhookInput JSON schema.
type WebhookInput struct {
	URL        string   `json:"url"`
	EventTypes []string `json:"eventTypes"`
	Status     string   `json:"status"`
}

// AdminUser matches klock-core AdminUser JSON schema.
type AdminUser struct {
	ID             string         `json:"id"`
	Email          string         `json:"email"`
	EmailVerified  bool           `json:"emailVerified"`
	Status         string         `json:"status"`
	CreatedAt      time.Time      `json:"createdAt"`
	PublicMetadata map[string]any `json:"publicMetadata"`
	RoleIDs        []string       `json:"roleIds"`
	SetupURL       string         `json:"setupUrl,omitempty"`
}

// CreateUserInput matches klock-core CreateUserRequest JSON schema.
type CreateUserInput struct {
	Email             string    `json:"email"`
	Name              *string   `json:"name,omitempty"`
	FirstName         *string   `json:"firstName,omitempty"`
	LastName          *string   `json:"lastName,omitempty"`
	EmailVerified     *bool     `json:"emailVerified,omitempty"`
	SendSetupEmail    *bool     `json:"sendSetupEmail,omitempty"`
	GenerateSetupLink *bool     `json:"generateSetupLink,omitempty"`
	RoleIDs           *[]string `json:"roleIds,omitempty"`
}

// UpdateUserInput matches klock-core UserPatch JSON schema.
type UpdateUserInput struct {
	PublicMetadata *map[string]any `json:"publicMetadata,omitempty"`
	RoleIDs        *[]string       `json:"roleIds,omitempty"`
}
