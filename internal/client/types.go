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

// OutboundScimTarget matches klock-core OutboundScimTarget JSON schema.
type OutboundScimTarget struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	BaseURL           string    `json:"baseUrl"`
	AuthType          string    `json:"authType"`
	OAuthTokenURL     string    `json:"oauthTokenUrl,omitempty"`
	OAuthClientID     string    `json:"oauthClientId,omitempty"`
	OAuthScopes       string    `json:"oauthScopes,omitempty"`
	Enabled           bool      `json:"enabled"`
	SyncUsers         bool      `json:"syncUsers"`
	SyncGroups        bool      `json:"syncGroups"`
	DeprovisionAction string    `json:"deprovisionAction"`
	ScopeMode         string    `json:"scopeMode"`
	AllowedRoleIDs    []string  `json:"allowedRoleIds"`
	OAuthClientIDRef  *string   `json:"oauthClientIdRef,omitempty"`
	SAMLAppIDRef      *string   `json:"samlAppIdRef,omitempty"`
	LinkedAppName     *string   `json:"linkedAppName,omitempty"`
	LinkedAppProtocol *string   `json:"linkedAppProtocol,omitempty"`
	LastSyncAt        *string   `json:"lastSyncAt,omitempty"`
	LastSyncStatus    string    `json:"lastSyncStatus"`
	LastSyncError     string    `json:"lastSyncError"`
	LinkedUsers       int       `json:"linkedUsers"`
	LinkedGroups      int       `json:"linkedGroups"`
	PendingJobs       int       `json:"pendingJobs"`
	FailedJobs        int       `json:"failedJobs"`
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

// OutboundScimTargetInput matches klock-core OutboundScimTargetInput JSON schema.
type OutboundScimTargetInput struct {
	Name              string    `json:"name"`
	BaseURL           string    `json:"baseUrl"`
	AuthType          *string   `json:"authType,omitempty"`
	Secret            *string   `json:"secret,omitempty"`
	OAuthTokenURL     *string   `json:"oauthTokenUrl,omitempty"`
	OAuthClientID     *string   `json:"oauthClientId,omitempty"`
	OAuthScopes       *string   `json:"oauthScopes,omitempty"`
	Enabled           *bool     `json:"enabled,omitempty"`
	SyncUsers         *bool     `json:"syncUsers,omitempty"`
	SyncGroups        *bool     `json:"syncGroups,omitempty"`
	DeprovisionAction *string   `json:"deprovisionAction,omitempty"`
	ScopeMode         *string   `json:"scopeMode,omitempty"`
	AllowedRoleIDs    *[]string `json:"allowedRoleIds,omitempty"`
	OAuthClientIDRef  *string   `json:"oauthClientIdRef,omitempty"`
	SAMLAppIDRef      *string   `json:"samlAppIdRef,omitempty"`
}

// ScimToken matches klock-core ScimToken JSON schema.
type ScimToken struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Prefix         string     `json:"prefix"`
	OrganizationID *string    `json:"organizationId,omitempty"`
	RoleID         *string    `json:"roleId,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

// ScimTokenInput matches klock-core ScimTokenInput JSON schema.
type ScimTokenInput struct {
	Name           string  `json:"name"`
	OrganizationID *string `json:"organizationId,omitempty"`
	RoleID         *string `json:"roleId,omitempty"`
	ExpiresAt      *string `json:"expiresAt,omitempty"`
}

// ScimTokenSecret matches klock-core ScimTokenSecret JSON schema.
type ScimTokenSecret struct {
	Secret string    `json:"secret"`
	Token  ScimToken `json:"token"`
}

// Broker matches klock-core Broker JSON schema.
type Broker struct {
	Slug             string    `json:"slug"`
	Protocol         string    `json:"protocol"`
	ClientID         string    `json:"clientId,omitempty"`
	ClientSecret     *string   `json:"clientSecret,omitempty"`
	Issuer           string    `json:"issuer,omitempty"`
	AuthorizationURL string    `json:"authorizationUrl,omitempty"`
	TokenURL         string    `json:"tokenUrl,omitempty"`
	JWKSURL          string    `json:"jwksUrl,omitempty"`
	UserInfoURL      string    `json:"userInfoUrl,omitempty"`
	Scopes           *[]string `json:"scopes,omitempty"`
	IDPMetadataXML   *string   `json:"idpMetadataXml,omitempty"`
	EmailDomains     *[]string `json:"emailDomains,omitempty"`
	Enabled          *bool     `json:"enabled,omitempty"`
	OrganizationID   *string   `json:"organizationId,omitempty"`
}

// DomainVerificationInput matches klock-core DomainVerificationInput JSON schema.
type DomainVerificationInput struct {
	Domain     string  `json:"domain"`
	BrokerSlug *string `json:"brokerSlug,omitempty"`
}

// DomainVerification matches klock-core DomainVerification JSON schema.
type DomainVerification struct {
	Domain     string     `json:"domain"`
	TxtName    string     `json:"txtName"`
	TxtValue   string     `json:"txtValue"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
	BrokerSlug *string    `json:"brokerSlug,omitempty"`
}

// AdminAPIKey matches klock-core AdminAPIKey JSON schema.
type AdminAPIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
	CreatedAt  *time.Time `json:"createdAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

// CreateAPIKeyInput matches the POST /api/v1/admin/api-keys request schema.
type CreateAPIKeyInput struct {
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt *string  `json:"expiresAt,omitempty"`
}

// OrgMember matches klock-core OrgMember JSON schema.
type OrgMember struct {
	ID     string  `json:"id"`
	UserID string  `json:"userId"`
	RoleID string  `json:"roleId"`
	Source *string `json:"source,omitempty"`
}

// AdminOrganization matches klock-core AdminOrganization JSON schema.
type AdminOrganization struct {
	ID      string      `json:"id"`
	Slug    string      `json:"slug"`
	Name    string      `json:"name"`
	Members []OrgMember `json:"members"`
}

// CreateOrganizationInput matches POST /api/v1/admin/organizations request schema.
type CreateOrganizationInput struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// SetMemberInput matches PUT /api/v1/admin/organizations/{id}/members request schema.
type SetMemberInput struct {
	UserID string `json:"userId"`
	RoleID string `json:"roleId"`
}

// SecurityPolicy matches klock-core SecurityPolicy JSON schema.
type SecurityPolicy struct {
	BlockBreachedPasswords        bool     `json:"blockBreachedPasswords"`
	MaxConcurrentSessions         int      `json:"maxConcurrentSessions"`
	SelfSignup                    bool     `json:"selfSignup"`
	AllowedOrigins                []string `json:"allowedOrigins"`
	BotProvider                   string   `json:"botProvider"`
	SiteKey                       string   `json:"siteKey"`
	BotSecret                     *string  `json:"botSecret,omitempty"`
	AutoLinkVerifiedEmails        *bool    `json:"autoLinkVerifiedEmails,omitempty"`
	MFAPolicy                     *string  `json:"mfaPolicy,omitempty"`
	SMSOtpEnabled                 *bool    `json:"smsOtpEnabled,omitempty"`
	FailedLoginLimit              *int     `json:"failedLoginLimit,omitempty"`
	FailedLoginWindowSeconds      *int     `json:"failedLoginWindowSeconds,omitempty"`
	LockoutSeconds                *int     `json:"lockoutSeconds,omitempty"`
	CredentialIPRateLimit         *int     `json:"credentialIpRateLimit,omitempty"`
	CredentialIPRateWindowSeconds *int     `json:"credentialIpRateWindowSeconds,omitempty"`
	PreTokenWebhookURL            *string  `json:"preTokenWebhookUrl,omitempty"`
	PreTokenWebhookSecret         *string  `json:"preTokenWebhookSecret,omitempty"`
	PreTokenWebhookFailOpen       *bool    `json:"preTokenWebhookFailOpen,omitempty"`
}

// EmailTemplate matches klock-core EmailTemplate JSON schema.
type EmailTemplate struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// NotificationSettings matches klock-core NotificationSettings JSON schema.
type NotificationSettings struct {
	FromAddress                  string                   `json:"fromAddress"`
	FromName                     string                   `json:"fromName"`
	SMTPHost                     string                   `json:"smtpHost"`
	SMTPPort                     int                      `json:"smtpPort"`
	SMTPUsername                 string                   `json:"smtpUsername"`
	SMTPPasswordConfigured       bool                     `json:"smtpPasswordConfigured"`
	SMTPTLSMode                  string                   `json:"smtpTlsMode"`
	Templates                    map[string]EmailTemplate `json:"templates"`
	SMSProvider                  string                   `json:"smsProvider"`
	SMSFromNumber                string                   `json:"smsFromNumber"`
	SMSTwilioAccountSID          string                   `json:"smsTwilioAccountSid"`
	SMSTwilioAuthTokenConfigured bool                     `json:"smsTwilioAuthTokenConfigured"`
	SMSWebhookURL                string                   `json:"smsWebhookUrl"`
	SMSWebhookSecretConfigured   bool                     `json:"smsWebhookSecretConfigured"`
}

// NotificationSettingsInput matches klock-core NotificationSettingsInput JSON schema.
type NotificationSettingsInput struct {
	FromAddress         string                   `json:"fromAddress"`
	FromName            string                   `json:"fromName"`
	SMTPHost            string                   `json:"smtpHost"`
	SMTPPort            int                      `json:"smtpPort"`
	SMTPUsername        string                   `json:"smtpUsername"`
	SMTPPassword        *string                  `json:"smtpPassword,omitempty"`
	SMTPTLSMode         string                   `json:"smtpTlsMode"`
	Templates           map[string]EmailTemplate `json:"templates"`
	SMSProvider         string                   `json:"smsProvider"`
	SMSFromNumber       string                   `json:"smsFromNumber"`
	SMSTwilioAccountSID string                   `json:"smsTwilioAccountSid"`
	SMSTwilioAuthToken  *string                  `json:"smsTwilioAuthToken,omitempty"`
	SMSWebhookURL       string                   `json:"smsWebhookUrl"`
	SMSWebhookSecret    *string                  `json:"smsWebhookSecret,omitempty"`
}

// TenantFeatures matches klock-core TenantFeatures JSON schema.
type TenantFeatures struct {
	Features map[string]bool `json:"features"`
}
