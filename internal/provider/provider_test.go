package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/klock-id/terraform-provider-klock/internal/client"
	"github.com/klock-id/terraform-provider-klock/internal/provider"
)

type mockAPI struct {
	mu       sync.Mutex
	seq      int
	clients  map[string]client.AdminClient
	samls    map[string]client.AdminSAMLApp
	scopes   map[string]client.AdminClientScope
	roles    map[string]client.AdminRole
	hooks    map[string]client.AdminWebhook
	users    map[string]client.AdminUser
	scimOut  map[string]client.OutboundScimTarget
	scimToks map[string]client.ScimToken
	brokers  map[string]client.Broker
	domains  map[string]client.DomainVerification
	apiKeys  map[string]client.AdminAPIKey
	orgs     map[string]client.AdminOrganization
	sec      client.SecurityPolicy
	notif    client.NotificationSettings
	features map[string]bool
}

func startMockKlock(t *testing.T) *httptest.Server {
	t.Helper()
	st := &mockAPI{
		clients:  make(map[string]client.AdminClient),
		samls:    make(map[string]client.AdminSAMLApp),
		scopes:   make(map[string]client.AdminClientScope),
		roles:    make(map[string]client.AdminRole),
		hooks:    make(map[string]client.AdminWebhook),
		users:    make(map[string]client.AdminUser),
		scimOut:  make(map[string]client.OutboundScimTarget),
		scimToks: make(map[string]client.ScimToken),
		brokers:  make(map[string]client.Broker),
		domains:  make(map[string]client.DomainVerification),
		apiKeys:  make(map[string]client.AdminAPIKey),
		orgs:     make(map[string]client.AdminOrganization),
		sec: client.SecurityPolicy{
			SelfSignup: true, AllowedOrigins: []string{},
		},
		notif: client.NotificationSettings{
			SMTPTLSMode: "starttls", SMSProvider: "none", Templates: map[string]client.EmailTemplate{},
		},
		features: map[string]bool{
			"multiTenancy": true, "enterpriseSSO": true, "mfa": true, "m2m": true,
		},
	}
	nextID := func(prefix string) string {
		st.seq++
		return fmt.Sprintf("%s-%04d", prefix, st.seq)
	}
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer klk_api_test" {
			writeJSON(w, http.StatusUnauthorized, client.APIError{Code: "unauthorized", Message: "invalid api key"})
			return
		}
		st.mu.Lock()
		defer st.mu.Unlock()

		p := r.URL.Path
		switch {
		case p == "/api/v1/admin/clients" && r.Method == http.MethodGet:
			out := make([]client.AdminClient, 0, len(st.clients))
			for _, v := range st.clients {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/clients" && r.Method == http.MethodPost:
			var in client.ClientInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("cli")
			method := "none"
			sec := ""
			if in.Confidential {
				method = "client_secret_basic"
				sec = "sec-" + id
			}
			if in.TokenEndpointAuthMethod != nil {
				method = *in.TokenEndpointAuthMethod
			}
			c := client.AdminClient{
				ID: id, ClientID: in.ClientID, Name: in.Name, Confidential: in.Confidential,
				GrantTypes: in.GrantTypes, RedirectURIs: in.RedirectURIs, Scopes: in.Scopes,
				DefaultScopes: []string{}, PostLogoutRedirectURIs: []string{}, WebOrigins: []string{},
				RequirePKCE: true, Enabled: true, AccessPolicy: "everyone", AllowedRoles: []string{},
				AllowedUserIDs: []string{}, LoginTheme: "klock.v1", LogoutConfirmation: true,
				BackchannelLogoutSessionRequired: true, TokenEndpointAuthMethod: method,
			}
			if in.IDTokenSignedResponseAlg != nil {
				c.IDTokenSignedResponseAlg = *in.IDTokenSignedResponseAlg
			}
			if in.RequirePKCE != nil {
				c.RequirePKCE = *in.RequirePKCE
			}
			st.clients[id] = c
			writeJSON(w, http.StatusCreated, client.SecretResponse{Secret: sec})
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && strings.HasSuffix(p, "/rotate") && r.Method == http.MethodPost:
			st.seq++
			writeJSON(w, http.StatusOK, client.SecretResponse{Secret: fmt.Sprintf("sec-rot-%d", st.seq)})
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/clients/")
			cur := st.clients[id]
			var in client.ClientInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
			cur.RedirectURIs = in.RedirectURIs
			cur.Scopes = in.Scopes
			if in.IDTokenSignedResponseAlg != nil {
				cur.IDTokenSignedResponseAlg = *in.IDTokenSignedResponseAlg
			}
			st.clients[id] = cur
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && r.Method == http.MethodDelete:
			delete(st.clients, strings.TrimPrefix(p, "/api/v1/admin/clients/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/saml-apps" && r.Method == http.MethodGet:
			out := make([]client.AdminSAMLApp, 0, len(st.samls))
			for _, v := range st.samls {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, client.AdminSAMLAppsResponse{
				IdpEntityID:    "https://auth.test/saml/idp/metadata",
				IdpSSOURL:      "https://auth.test/saml/idp/sso",
				IdpMetadataURL: "https://auth.test/saml/idp/metadata",
				IdpCertPEM:     "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
				Apps:           out,
			})
		case p == "/api/v1/admin/saml-apps" && r.Method == http.MethodPost:
			var in client.SAMLAppInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("saml")
			app := client.AdminSAMLApp{
				ID: id, Name: in.Name, Slug: "app-" + id, EntityID: in.EntityID, ACSURL: in.ACSURL,
				NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
				AttributeMapping: map[string]string{}, SignAssertion: true, SignResponse: true,
				Enabled: true, AccessPolicy: "everyone", AllowedRoleIDs: []string{}, AllowedUserIDs: []string{},
				IdpInitURL: "https://auth.test/saml/idp/sso?app=app-" + id, CreatedAt: time.Now(),
			}
			if in.Slug != nil && *in.Slug != "" {
				app.Slug = *in.Slug
			}
			st.samls[id] = app
			writeJSON(w, http.StatusCreated, app)
		case strings.HasPrefix(p, "/api/v1/admin/saml-apps/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/saml-apps/")
			cur := st.samls[id]
			var in client.SAMLAppInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
			cur.ACSURL = in.ACSURL
			st.samls[id] = cur
			writeJSON(w, http.StatusOK, cur)
		case strings.HasPrefix(p, "/api/v1/admin/saml-apps/") && r.Method == http.MethodDelete:
			delete(st.samls, strings.TrimPrefix(p, "/api/v1/admin/saml-apps/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/client-scopes" && r.Method == http.MethodGet:
			out := make([]client.AdminClientScope, 0, len(st.scopes))
			for _, v := range st.scopes {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/client-scopes" && r.Method == http.MethodPost:
			var in client.ClientScopeInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("scp")
			sc := client.AdminClientScope{
				ID: id, Name: in.Name, Protocol: "openid-connect", AssignedType: "optional",
				IncludeInTokenScope: true, DisplayOnConsentScreen: true,
			}
			if in.Description != nil {
				sc.Description = *in.Description
			}
			if in.Claims != nil {
				sc.Claims = *in.Claims
			}
			st.scopes[id] = sc
			writeJSON(w, http.StatusCreated, sc)
		case strings.HasPrefix(p, "/api/v1/admin/client-scopes/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/client-scopes/")
			cur := st.scopes[id]
			var in client.ClientScopeInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
			if in.Description != nil {
				cur.Description = *in.Description
			}
			if in.Claims != nil {
				cur.Claims = *in.Claims
			}
			st.scopes[id] = cur
			writeJSON(w, http.StatusOK, cur)
		case strings.HasPrefix(p, "/api/v1/admin/client-scopes/") && r.Method == http.MethodDelete:
			delete(st.scopes, strings.TrimPrefix(p, "/api/v1/admin/client-scopes/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/roles" && r.Method == http.MethodGet:
			out := make([]client.AdminRole, 0, len(st.roles))
			for _, v := range st.roles {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/roles" && r.Method == http.MethodPost:
			var in client.RoleInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("role")
			st.roles[id] = client.AdminRole{ID: id, Name: in.Name, Description: in.Description, Permissions: in.Permissions}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/roles/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/roles/")
			var in client.RoleInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			st.roles[id] = client.AdminRole{ID: id, Name: in.Name, Description: in.Description, Permissions: in.Permissions}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/roles/") && r.Method == http.MethodDelete:
			delete(st.roles, strings.TrimPrefix(p, "/api/v1/admin/roles/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/webhooks" && r.Method == http.MethodGet:
			out := make([]client.AdminWebhook, 0, len(st.hooks))
			for _, v := range st.hooks {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/webhooks" && r.Method == http.MethodPost:
			var in client.WebhookInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("wh")
			st.hooks[id] = client.AdminWebhook{ID: id, URL: in.URL, EventTypes: in.EventTypes, Status: in.Status}
			writeJSON(w, http.StatusCreated, client.SecretResponse{Secret: "klk_wh_" + id})
		case strings.HasPrefix(p, "/api/v1/admin/webhooks/") && strings.HasSuffix(p, "/rotate") && r.Method == http.MethodPost:
			st.seq++
			writeJSON(w, http.StatusOK, client.SecretResponse{Secret: fmt.Sprintf("klk_wh_rot_%d", st.seq)})
		case strings.HasPrefix(p, "/api/v1/admin/webhooks/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/webhooks/")
			var in client.WebhookInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			st.hooks[id] = client.AdminWebhook{ID: id, URL: in.URL, EventTypes: in.EventTypes, Status: in.Status}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/webhooks/") && r.Method == http.MethodDelete:
			delete(st.hooks, strings.TrimPrefix(p, "/api/v1/admin/webhooks/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/users" && r.Method == http.MethodPost:
			var in client.CreateUserInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("usr")
			meta := map[string]any{}
			if in.Name != nil && *in.Name != "" {
				meta["name"] = *in.Name
			}
			u := client.AdminUser{
				ID: id, Email: in.Email, EmailVerified: true, Status: "active",
				CreatedAt: time.Now(), PublicMetadata: meta, RoleIDs: []string{},
			}
			if in.GenerateSetupLink != nil && *in.GenerateSetupLink {
				u.SetupURL = "https://auth.test/auth/email/confirm#code=setup-" + id + "&purpose=password_reset"
			}
			st.users[id] = u
			writeJSON(w, http.StatusCreated, u)
		case strings.HasPrefix(p, "/api/v1/admin/users/") && r.Method == http.MethodGet:
			id := strings.TrimPrefix(p, "/api/v1/admin/users/")
			u, ok := st.users[id]
			if !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			writeJSON(w, http.StatusOK, u)
		case strings.HasPrefix(p, "/api/v1/admin/users/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(p, "/api/v1/admin/users/")
			cur := st.users[id]
			var in client.UpdateUserInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.PublicMetadata != nil {
				cur.PublicMetadata = *in.PublicMetadata
			}
			if in.RoleIDs != nil {
				cur.RoleIDs = *in.RoleIDs
			}
			st.users[id] = cur
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/users/") && r.Method == http.MethodDelete:
			delete(st.users, strings.TrimPrefix(p, "/api/v1/admin/users/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/scim/outbound" && r.Method == http.MethodGet:
			out := make([]client.OutboundScimTarget, 0, len(st.scimOut))
			for _, v := range st.scimOut {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/scim/outbound" && r.Method == http.MethodPost:
			var in client.OutboundScimTargetInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("scim")
			t := client.OutboundScimTarget{
				ID: id, Name: in.Name, BaseURL: in.BaseURL, AuthType: "bearer",
				Enabled: true, SyncUsers: true, SyncGroups: true,
				DeprovisionAction: "deactivate", ScopeMode: "all_users", AllowedRoleIDs: []string{},
				OAuthClientIDRef: in.OAuthClientIDRef, SAMLAppIDRef: in.SAMLAppIDRef,
				CreatedAt: time.Now(), UpdatedAt: time.Now(),
			}
			if in.AuthType != nil {
				t.AuthType = *in.AuthType
			}
			if in.ScopeMode != nil {
				t.ScopeMode = *in.ScopeMode
			}
			if in.DeprovisionAction != nil {
				t.DeprovisionAction = *in.DeprovisionAction
			}
			if in.Enabled != nil {
				t.Enabled = *in.Enabled
			}
			if in.SyncUsers != nil {
				t.SyncUsers = *in.SyncUsers
			}
			if in.SyncGroups != nil {
				t.SyncGroups = *in.SyncGroups
			}
			if in.AllowedRoleIDs != nil {
				t.AllowedRoleIDs = *in.AllowedRoleIDs
			}
			st.scimOut[id] = t
			writeJSON(w, http.StatusCreated, t)
		case strings.HasPrefix(p, "/api/v1/admin/scim/outbound/") && r.Method == http.MethodGet:
			id := strings.TrimPrefix(p, "/api/v1/admin/scim/outbound/")
			v, ok := st.scimOut[id]
			if !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			writeJSON(w, http.StatusOK, v)
		case strings.HasPrefix(p, "/api/v1/admin/scim/outbound/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/scim/outbound/")
			var in client.OutboundScimTargetInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur := st.scimOut[id]
			cur.Name = in.Name
			cur.BaseURL = in.BaseURL
			if in.Enabled != nil {
				cur.Enabled = *in.Enabled
			}
			st.scimOut[id] = cur
			writeJSON(w, http.StatusOK, cur)
		case strings.HasPrefix(p, "/api/v1/admin/scim/outbound/") && r.Method == http.MethodDelete:
			delete(st.scimOut, strings.TrimPrefix(p, "/api/v1/admin/scim/outbound/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/scim/tokens" && r.Method == http.MethodGet:
			out := make([]client.ScimToken, 0, len(st.scimToks))
			for _, v := range st.scimToks {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/scim/tokens" && r.Method == http.MethodPost:
			var in client.ScimTokenInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("stok")
			sec := "klk_scim_" + id
			tok := client.ScimToken{ID: id, Name: in.Name, Prefix: sec[:13], OrganizationID: in.OrganizationID, RoleID: in.RoleID, CreatedAt: time.Now()}
			st.scimToks[id] = tok
			writeJSON(w, http.StatusCreated, client.ScimTokenSecret{Secret: sec, Token: tok})
		case strings.HasPrefix(p, "/api/v1/admin/scim/tokens/") && strings.HasSuffix(p, "/rotate") && r.Method == http.MethodPost:
			oldID := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/admin/scim/tokens/"), "/rotate")
			old := st.scimToks[oldID]
			now := time.Now()
			old.RevokedAt = &now
			st.scimToks[oldID] = old
			newID := nextID("stok")
			sec := "klk_scim_" + newID
			tok := client.ScimToken{ID: newID, Name: old.Name, Prefix: sec[:13], OrganizationID: old.OrganizationID, RoleID: old.RoleID, CreatedAt: now}
			st.scimToks[newID] = tok
			writeJSON(w, http.StatusOK, client.ScimTokenSecret{Secret: sec, Token: tok})
		case strings.HasPrefix(p, "/api/v1/admin/scim/tokens/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/v1/admin/scim/tokens/")
			if tok, ok := st.scimToks[id]; ok {
				now := time.Now()
				tok.RevokedAt = &now
				st.scimToks[id] = tok
			}
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/brokers" && r.Method == http.MethodGet:
			out := make([]client.Broker, 0, len(st.brokers))
			for _, v := range st.brokers {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case strings.HasPrefix(p, "/api/v1/admin/brokers/") && r.Method == http.MethodPut:
			slug := strings.TrimPrefix(p, "/api/v1/admin/brokers/")
			var in client.Broker
			_ = json.NewDecoder(r.Body).Decode(&in)
			in.Slug = slug
			in.ClientSecret = nil
			in.IDPMetadataXML = nil
			if in.OrganizationID != nil && *in.OrganizationID == "00000000-0000-0000-0000-000000000000" {
				in.OrganizationID = nil
			}
			st.brokers[slug] = in
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/brokers/") && r.Method == http.MethodDelete:
			delete(st.brokers, strings.TrimPrefix(p, "/api/v1/admin/brokers/"))
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/domain-verifications" && r.Method == http.MethodPost:
			var in client.DomainVerificationInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			dv := client.DomainVerification{
				Domain: in.Domain, TxtName: "_klock-verify." + in.Domain, TxtValue: "klock-verify-tok",
				Verified: false, BrokerSlug: in.BrokerSlug,
			}
			st.domains[in.Domain] = dv
			writeJSON(w, http.StatusOK, dv)

		case p == "/api/v1/admin/api-keys" && r.Method == http.MethodGet:
			out := make([]client.AdminAPIKey, 0, len(st.apiKeys))
			for _, v := range st.apiKeys {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/api-keys" && r.Method == http.MethodPost:
			var in client.CreateAPIKeyInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("key")
			sec := "klk_api_" + id + "_abcdef1234"
			st.apiKeys[id] = client.AdminAPIKey{ID: id, Name: in.Name, Prefix: sec[:16], Scopes: in.Scopes}
			writeJSON(w, http.StatusCreated, client.SecretResponse{Secret: sec})
		case strings.HasPrefix(p, "/api/v1/admin/api-keys/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/v1/admin/api-keys/")
			if k, ok := st.apiKeys[id]; ok {
				now := time.Now()
				k.RevokedAt = &now
				st.apiKeys[id] = k
			}
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/organizations" && r.Method == http.MethodGet:
			out := make([]client.AdminOrganization, 0, len(st.orgs))
			for _, v := range st.orgs {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/organizations" && r.Method == http.MethodPost:
			var in client.CreateOrganizationInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := nextID("org")
			st.orgs[id] = client.AdminOrganization{ID: id, Name: in.Name, Slug: in.Slug, Members: []client.OrgMember{}}
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/organizations/") && strings.HasSuffix(p, "/members") && r.Method == http.MethodPut:
			orgID := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/admin/organizations/"), "/members")
			var in client.SetMemberInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			org := st.orgs[orgID]
			src := "manual"
			updated := false
			for i := range org.Members {
				if org.Members[i].UserID == in.UserID {
					org.Members[i].RoleID = in.RoleID
					updated = true
				}
			}
			if !updated {
				org.Members = append(org.Members, client.OrgMember{ID: nextID("mem"), UserID: in.UserID, RoleID: in.RoleID, Source: &src})
			}
			st.orgs[orgID] = org
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/members/") && r.Method == http.MethodDelete:
			memID := strings.TrimPrefix(p, "/api/v1/admin/members/")
			for orgID, org := range st.orgs {
				filtered := org.Members[:0]
				for _, m := range org.Members {
					if m.ID != memID {
						filtered = append(filtered, m)
					}
				}
				org.Members = filtered
				st.orgs[orgID] = org
			}
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/security" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, st.sec)
		case p == "/api/v1/admin/security" && r.Method == http.MethodPut:
			var in client.SecurityPolicy
			_ = json.NewDecoder(r.Body).Decode(&in)
			in.BotSecret = nil
			in.PreTokenWebhookSecret = nil
			st.sec = in
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/notifications" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, st.notif)
		case p == "/api/v1/admin/notifications" && r.Method == http.MethodPut:
			var in client.NotificationSettingsInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			st.notif = client.NotificationSettings{
				FromAddress: in.FromAddress, FromName: in.FromName, SMTPHost: in.SMTPHost, SMTPPort: in.SMTPPort,
				SMTPUsername: in.SMTPUsername, SMTPPasswordConfigured: in.SMTPPassword != nil && *in.SMTPPassword != "",
				SMTPTLSMode: in.SMTPTLSMode, Templates: in.Templates, SMSProvider: in.SMSProvider,
				SMSFromNumber: in.SMSFromNumber, SMSTwilioAccountSID: in.SMSTwilioAccountSID,
				SMSTwilioAuthTokenConfigured: in.SMSTwilioAuthToken != nil && *in.SMSTwilioAuthToken != "",
				SMSWebhookURL: in.SMSWebhookURL, SMSWebhookSecretConfigured: in.SMSWebhookSecret != nil && *in.SMSWebhookSecret != "",
			}
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/features" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, client.TenantFeatures{Features: st.features})
		case p == "/api/v1/admin/features" && r.Method == http.MethodPut:
			var in client.TenantFeatures
			_ = json.NewDecoder(r.Body).Decode(&in)
			for k, v := range in.Features {
				st.features[k] = v
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func checkDiags(t *testing.T, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected diagnostic error: %s: %s", d.Summary, d.Detail)
		}
	}
}

func dynamicVal(t *testing.T, typ tftypes.Type, v any) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, v))
	if err != nil {
		t.Fatalf("NewDynamicValue: %v", err)
	}
	return &dv
}

func decodeObj(t *testing.T, dv *tfprotov6.DynamicValue, typ tftypes.Type) map[string]tftypes.Value {
	t.Helper()
	val, err := dv.Unmarshal(typ)
	if err != nil {
		t.Fatalf("Unmarshal DynamicValue: %v", err)
	}
	var m map[string]tftypes.Value
	if err := val.As(&m); err != nil {
		t.Fatalf("As map: %v", err)
	}
	return m
}

func TestProviderProtocolLifecycle(t *testing.T) {
	srv := startMockKlock(t)
	ctx := context.Background()

	ps, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, schemaResp.Diagnostics)

	provType := schemaResp.Provider.Block.ValueType()
	cfgResp, err := ps.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{
		Config: dynamicVal(t, provType, map[string]tftypes.Value{
			"endpoint": tftypes.NewValue(tftypes.String, srv.URL),
			"api_key":  tftypes.NewValue(tftypes.String, "klk_api_test"),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, cfgResp.Diagnostics)

	// 1. Data source: klock_saml_idp_metadata
	dsType := schemaResp.DataSourceSchemas["klock_saml_idp_metadata"].Block.ValueType()
	dsRead, err := ps.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
		TypeName: "klock_saml_idp_metadata",
		Config: dynamicVal(t, dsType, map[string]tftypes.Value{
			"id":              tftypes.NewValue(tftypes.String, nil),
			"entity_id":       tftypes.NewValue(tftypes.String, nil),
			"sso_url":         tftypes.NewValue(tftypes.String, nil),
			"metadata_url":    tftypes.NewValue(tftypes.String, nil),
			"certificate_pem": tftypes.NewValue(tftypes.String, nil),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, dsRead.Diagnostics)
	dsState := decodeObj(t, dsRead.State, dsType)
	var entityID string
	_ = dsState["entity_id"].As(&entityID)
	if entityID != "https://auth.test/saml/idp/metadata" {
		t.Fatalf("unexpected IdP entity_id: %q", entityID)
	}

	// 2. Resource: klock_oidc_client (create -> update -> rotate -> import -> delete)
	oidcType := schemaResp.ResourceSchemas["klock_oidc_client"].Block.ValueType().(tftypes.Object)
	oidcNull := func() map[string]tftypes.Value {
		m := make(map[string]tftypes.Value, len(oidcType.AttributeTypes))
		for k, at := range oidcType.AttributeTypes {
			m[k] = tftypes.NewValue(at, nil)
		}
		return m
	}
	cfgMap := oidcNull()
	cfgMap["client_id"] = tftypes.NewValue(tftypes.String, "cloudflare-access")
	cfgMap["name"] = tftypes.NewValue(tftypes.String, "Cloudflare Zero Trust")
	cfgMap["confidential"] = tftypes.NewValue(tftypes.Bool, true)
	cfgMap["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "authorization_code")})
	cfgMap["redirect_uris"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "https://klockid2026.cloudflareaccess.com/cdn-cgi/access/callback")})
	cfgMap["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "openid"), tftypes.NewValue(tftypes.String, "email")})
	cfgMap["id_token_signed_response_alg"] = tftypes.NewValue(tftypes.String, "RS256")

	nullState := dynamicVal(t, oidcType, nil)
	plan1, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "klock_oidc_client",
		PriorState:       nullState,
		ProposedNewState: dynamicVal(t, oidcType, cfgMap),
		Config:           dynamicVal(t, oidcType, cfgMap),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, plan1.Diagnostics)

	apply1, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "klock_oidc_client",
		PriorState:   nullState,
		PlannedState: plan1.PlannedState,
		Config:       dynamicVal(t, oidcType, cfgMap),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, apply1.Diagnostics)
	st1 := decodeObj(t, apply1.NewState, oidcType)
	var clientIDUUID, secret1 string
	_ = st1["id"].As(&clientIDUUID)
	_ = st1["client_secret"].As(&secret1)
	if clientIDUUID == "" || secret1 == "" {
		t.Fatalf("expected id and client_secret, got id=%q secret=%q", clientIDUUID, secret1)
	}

	// Update with secret_version = 2 -> rotates client_secret.
	cfgMap["name"] = tftypes.NewValue(tftypes.String, "Cloudflare Zero Trust Prod")
	cfgMap["secret_version"] = tftypes.NewValue(tftypes.Number, 2)
	plan2, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "klock_oidc_client",
		PriorState:       apply1.NewState,
		ProposedNewState: dynamicVal(t, oidcType, cfgMap),
		Config:           dynamicVal(t, oidcType, cfgMap),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, plan2.Diagnostics)

	apply2, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "klock_oidc_client",
		PriorState:   apply1.NewState,
		PlannedState: plan2.PlannedState,
		Config:       dynamicVal(t, oidcType, cfgMap),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, apply2.Diagnostics)
	st2 := decodeObj(t, apply2.NewState, oidcType)
	var secret2 string
	_ = st2["client_secret"].As(&secret2)
	if secret2 == "" || secret2 == secret1 {
		t.Fatalf("expected rotated secret, got %q (prev %q)", secret2, secret1)
	}

	// ImportState + ReadResource
	impResp, err := ps.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{
		TypeName: "klock_oidc_client",
		ID:       clientIDUUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, impResp.Diagnostics)
	readResp, err := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName:     "klock_oidc_client",
		CurrentState: impResp.ImportedResources[0].State,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, readResp.Diagnostics)

	// Destroy
	delResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "klock_oidc_client",
		PriorState:   apply2.NewState,
		PlannedState: nullState,
		Config:       nullState,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, delResp.Diagnostics)

	// 3. Resource: klock_user (create with generate_setup_link -> read -> update -> delete)
	usrType := schemaResp.ResourceSchemas["klock_user"].Block.ValueType().(tftypes.Object)
	usrCfg := make(map[string]tftypes.Value, len(usrType.AttributeTypes))
	for k, at := range usrType.AttributeTypes {
		usrCfg[k] = tftypes.NewValue(at, nil)
	}
	usrCfg["email"] = tftypes.NewValue(tftypes.String, "wayne@klock.id")
	usrCfg["name"] = tftypes.NewValue(tftypes.String, "Wayne Huang")
	usrCfg["generate_setup_link"] = tftypes.NewValue(tftypes.Bool, true)
	usrNull := dynamicVal(t, usrType, nil)
	usrPlan, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrNull,
		ProposedNewState: dynamicVal(t, usrType, usrCfg), Config: dynamicVal(t, usrType, usrCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, usrPlan.Diagnostics)
	usrApply, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrNull,
		PlannedState: usrPlan.PlannedState, Config: dynamicVal(t, usrType, usrCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, usrApply.Diagnostics)
	usrSt := decodeObj(t, usrApply.NewState, usrType)
	var setupURL string
	_ = usrSt["setup_url"].As(&setupURL)
	if !strings.Contains(setupURL, "purpose=password_reset") {
		t.Fatalf("expected setup_url, got %q", setupURL)
	}
	usrDel, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrApply.NewState,
		PlannedState: usrNull, Config: usrNull,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, usrDel.Diagnostics)
}

func TestProviderExtendedResourcesLifecycle(t *testing.T) {
	srv := startMockKlock(t)
	ctx := context.Background()
	ps, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatal(err)
	}

	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, schemaResp.Diagnostics)

	provType := schemaResp.Provider.Block.ValueType().(tftypes.Object)
	cfgResp, err := ps.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{
		Config: dynamicVal(t, provType, map[string]tftypes.Value{
			"endpoint": tftypes.NewValue(tftypes.String, srv.URL),
			"api_key":  tftypes.NewValue(tftypes.String, "klk_api_test"),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, cfgResp.Diagnostics)

	nullObj := func(objType tftypes.Object) map[string]tftypes.Value {
		m := make(map[string]tftypes.Value, len(objType.AttributeTypes))
		for k, at := range objType.AttributeTypes {
			m[k] = tftypes.NewValue(at, nil)
		}
		return m
	}

	applyCreate := func(typeName string, objType tftypes.Object, cfg map[string]tftypes.Value) *tfprotov6.DynamicValue {
		t.Helper()
		nullSt := dynamicVal(t, objType, nil)
		val := dynamicVal(t, objType, cfg)
		pl, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName: typeName, PriorState: nullSt, ProposedNewState: val, Config: val,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, pl.Diagnostics)
		ap, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName: typeName, PriorState: nullSt, PlannedState: pl.PlannedState, Config: val,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, ap.Diagnostics)
		return ap.NewState
	}

	applyUpdate := func(typeName string, objType tftypes.Object, prior *tfprotov6.DynamicValue, cfg map[string]tftypes.Value) *tfprotov6.DynamicValue {
		t.Helper()
		val := dynamicVal(t, objType, cfg)
		pl, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName: typeName, PriorState: prior, ProposedNewState: val, Config: val,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, pl.Diagnostics)
		ap, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName: typeName, PriorState: prior, PlannedState: pl.PlannedState, Config: val,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, ap.Diagnostics)
		return ap.NewState
	}

	applyDelete := func(typeName string, objType tftypes.Object, prior *tfprotov6.DynamicValue) {
		t.Helper()
		nullSt := dynamicVal(t, objType, nil)
		ap, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName: typeName, PriorState: prior, PlannedState: nullSt, Config: nullSt,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, ap.Diagnostics)
	}

	importAndRead := func(typeName, id string) {
		t.Helper()
		imp, err := ps.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: typeName, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, imp.Diagnostics)
		rd, err := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: typeName, CurrentState: imp.ImportedResources[0].State})
		if err != nil {
			t.Fatal(err)
		}
		checkDiags(t, rd.Diagnostics)
	}

	// 1. klock_scim_outbound_target
	scimOutType := schemaResp.ResourceSchemas["klock_scim_outbound_target"].Block.ValueType().(tftypes.Object)
	scimOutCfg := nullObj(scimOutType)
	scimOutCfg["name"] = tftypes.NewValue(tftypes.String, "Cloudflare Zero Trust")
	scimOutCfg["base_url"] = tftypes.NewValue(tftypes.String, "https://cf.example/scim/1")
	scimOutCfg["secret"] = tftypes.NewValue(tftypes.String, "cf-secret-1")
	scimOutSt1 := applyCreate("klock_scim_outbound_target", scimOutType, scimOutCfg)
	var scimOutID string
	_ = decodeObj(t, scimOutSt1, scimOutType)["id"].As(&scimOutID)
	scimOutCfg["name"] = tftypes.NewValue(tftypes.String, "Cloudflare Zero Trust 2")
	scimOutSt2 := applyUpdate("klock_scim_outbound_target", scimOutType, scimOutSt1, scimOutCfg)
	importAndRead("klock_scim_outbound_target", scimOutID)
	applyDelete("klock_scim_outbound_target", scimOutType, scimOutSt2)

	// 2. klock_scim_token (including token_version rotation -> new id, prefix, secret)
	stokType := schemaResp.ResourceSchemas["klock_scim_token"].Block.ValueType().(tftypes.Object)
	stokCfg := nullObj(stokType)
	stokCfg["name"] = tftypes.NewValue(tftypes.String, "okta-scim")
	stokSt1 := applyCreate("klock_scim_token", stokType, stokCfg)
	d1 := decodeObj(t, stokSt1, stokType)
	var stokID1, stokSec1 string
	_ = d1["id"].As(&stokID1)
	_ = d1["secret"].As(&stokSec1)
	stokCfg["token_version"] = tftypes.NewValue(tftypes.Number, 2)
	stokSt2 := applyUpdate("klock_scim_token", stokType, stokSt1, stokCfg)
	d2 := decodeObj(t, stokSt2, stokType)
	var stokID2, stokSec2 string
	_ = d2["id"].As(&stokID2)
	_ = d2["secret"].As(&stokSec2)
	if stokID2 == "" || stokID2 == stokID1 || stokSec2 == "" || stokSec2 == stokSec1 {
		t.Fatalf("expected rotated scim token id/secret, got (%q,%q) vs (%q,%q)", stokID2, stokSec2, stokID1, stokSec1)
	}
	importAndRead("klock_scim_token", stokID2)
	applyDelete("klock_scim_token", stokType, stokSt2)

	// 3. klock_broker (including clearing organization_id)
	brkType := schemaResp.ResourceSchemas["klock_broker"].Block.ValueType().(tftypes.Object)
	brkCfg := nullObj(brkType)
	brkCfg["slug"] = tftypes.NewValue(tftypes.String, "okta")
	brkCfg["protocol"] = tftypes.NewValue(tftypes.String, "oidc")
	brkCfg["client_id"] = tftypes.NewValue(tftypes.String, "okta-cid")
	brkCfg["client_secret"] = tftypes.NewValue(tftypes.String, "okta-sec")
	brkCfg["organization_id"] = tftypes.NewValue(tftypes.String, "11111111-1111-1111-1111-111111111111")
	brkSt1 := applyCreate("klock_broker", brkType, brkCfg)
	brkCfg["organization_id"] = tftypes.NewValue(tftypes.String, nil)
	brkSt2 := applyUpdate("klock_broker", brkType, brkSt1, brkCfg)
	if !decodeObj(t, brkSt2, brkType)["organization_id"].IsNull() {
		t.Fatal("expected organization_id to be cleared on broker update")
	}
	importAndRead("klock_broker", "okta")
	applyDelete("klock_broker", brkType, brkSt2)

	// 4. klock_domain_verification
	dvType := schemaResp.ResourceSchemas["klock_domain_verification"].Block.ValueType().(tftypes.Object)
	dvCfg := nullObj(dvType)
	dvCfg["domain"] = tftypes.NewValue(tftypes.String, "acme.example")
	dvSt1 := applyCreate("klock_domain_verification", dvType, dvCfg)
	importAndRead("klock_domain_verification", "acme.example")
	applyDelete("klock_domain_verification", dvType, dvSt1)

	// 5. klock_api_key
	akType := schemaResp.ResourceSchemas["klock_api_key"].Block.ValueType().(tftypes.Object)
	akCfg := nullObj(akType)
	akCfg["name"] = tftypes.NewValue(tftypes.String, "ci-key")
	akCfg["scopes"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "klock.admin")})
	akSt1 := applyCreate("klock_api_key", akType, akCfg)
	var akID string
	_ = decodeObj(t, akSt1, akType)["id"].As(&akID)
	importAndRead("klock_api_key", akID)
	applyDelete("klock_api_key", akType, akSt1)

	// 6. klock_organization + 7. klock_organization_member
	orgType := schemaResp.ResourceSchemas["klock_organization"].Block.ValueType().(tftypes.Object)
	orgCfg := nullObj(orgType)
	orgCfg["name"] = tftypes.NewValue(tftypes.String, "Acme")
	orgCfg["slug"] = tftypes.NewValue(tftypes.String, "acme")
	orgSt1 := applyCreate("klock_organization", orgType, orgCfg)
	var orgID string
	_ = decodeObj(t, orgSt1, orgType)["id"].As(&orgID)
	importAndRead("klock_organization", orgID)

	memType := schemaResp.ResourceSchemas["klock_organization_member"].Block.ValueType().(tftypes.Object)
	memCfg := nullObj(memType)
	memCfg["organization_id"] = tftypes.NewValue(tftypes.String, orgID)
	memCfg["user_id"] = tftypes.NewValue(tftypes.String, "usr-1")
	memCfg["role_id"] = tftypes.NewValue(tftypes.String, "role-1")
	memSt1 := applyCreate("klock_organization_member", memType, memCfg)
	memCfg["role_id"] = tftypes.NewValue(tftypes.String, "role-2")
	memSt2 := applyUpdate("klock_organization_member", memType, memSt1, memCfg)
	importAndRead("klock_organization_member", orgID+"/usr-1")
	applyDelete("klock_organization_member", memType, memSt2)
	applyDelete("klock_organization", orgType, orgSt1)

	// 8. klock_security_policy
	secType := schemaResp.ResourceSchemas["klock_security_policy"].Block.ValueType().(tftypes.Object)
	secCfg := nullObj(secType)
	secCfg["self_signup"] = tftypes.NewValue(tftypes.Bool, false)
	secCfg["mfa_policy"] = tftypes.NewValue(tftypes.String, "required_all")
	secSt1 := applyCreate("klock_security_policy", secType, secCfg)
	secCfg["mfa_policy"] = tftypes.NewValue(tftypes.String, "optional")
	secSt2 := applyUpdate("klock_security_policy", secType, secSt1, secCfg)
	importAndRead("klock_security_policy", "tenant-security-policy")
	applyDelete("klock_security_policy", secType, secSt2)

	// 9. klock_notification_settings
	notType := schemaResp.ResourceSchemas["klock_notification_settings"].Block.ValueType().(tftypes.Object)
	notCfg := nullObj(notType)
	notCfg["from_address"] = tftypes.NewValue(tftypes.String, "no-reply@acme.example")
	notCfg["smtp_host"] = tftypes.NewValue(tftypes.String, "smtp.acme.example")
	notCfg["smtp_port"] = tftypes.NewValue(tftypes.Number, 587)
	notCfg["smtp_password"] = tftypes.NewValue(tftypes.String, "smtp-pass")
	notSt1 := applyCreate("klock_notification_settings", notType, notCfg)
	notCfg["from_name"] = tftypes.NewValue(tftypes.String, "Acme Auth")
	notSt2 := applyUpdate("klock_notification_settings", notType, notSt1, notCfg)
	importAndRead("klock_notification_settings", "tenant-notification-settings")
	applyDelete("klock_notification_settings", notType, notSt2)

	// 10. klock_tenant_features
	featType := schemaResp.ResourceSchemas["klock_tenant_features"].Block.ValueType().(tftypes.Object)
	featCfg := nullObj(featType)
	featCfg["features"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.Bool}, map[string]tftypes.Value{
		"mfa": tftypes.NewValue(tftypes.Bool, true),
	})
	featSt1 := applyCreate("klock_tenant_features", featType, featCfg)
	featCfg["features"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.Bool}, map[string]tftypes.Value{
		"mfa":            tftypes.NewValue(tftypes.Bool, true),
		"accountLinking": tftypes.NewValue(tftypes.Bool, true),
	})
	featSt2 := applyUpdate("klock_tenant_features", featType, featSt1, featCfg)
	importAndRead("klock_tenant_features", "tenant-features")
	applyDelete("klock_tenant_features", featType, featSt2)
}
