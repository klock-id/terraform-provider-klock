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
				NameIDFormat:     "email",
				AttributeMapping: map[string]string{}, SignAssertion: true, SignResponse: true,
				Enabled: true, AccessPolicy: "everyone", AllowedRoleIDs: []string{}, AllowedUserIDs: []string{},
				IdpInitURL: "https://auth.test/saml/idp/sso?app=app-" + id, CreatedAt: time.Now(),
			}
			if in.NameIDFormat != nil && *in.NameIDFormat != "" {
				app.NameIDFormat = *in.NameIDFormat
			}
			if in.AccessPolicy != nil && *in.AccessPolicy != "" {
				app.AccessPolicy = *in.AccessPolicy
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
		case strings.HasPrefix(p, "/api/v1/admin/domain-verifications/") && r.Method == http.MethodGet:
			dom := strings.TrimPrefix(p, "/api/v1/admin/domain-verifications/")
			dv, ok := st.domains[dom]
			if !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			writeJSON(w, http.StatusOK, dv)

		case p == "/api/v1/admin/api-keys" && r.Method == http.MethodGet:
			out := make([]client.AdminAPIKey, 0, len(st.apiKeys))
			for _, v := range st.apiKeys {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case p == "/api/v1/admin/scim/tokens" && r.Method == http.MethodGet:
			now := time.Now()
			_ = json.NewEncoder(w).Encode([]client.ScimToken{{
				ID: "stok-lost", Name: "lost", Prefix: "klk_scim_lost", RevokedAt: &now,
			}})
		case p == "/api/v1/admin/scim/tokens/stok-lost/rotate" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(client.APIError{Code: "bad_gateway", Message: "upstream timeout"})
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
				SMSWebhookURL:                in.SMSWebhookURL, SMSWebhookSecretConfigured: in.SMSWebhookSecret != nil && *in.SMSWebhookSecret != "",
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
	cfgMap["redirect_uris"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "https://example.cloudflareaccess.com/cdn-cgi/access/callback")})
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

func TestProviderSecurityAndValidationRegressions(t *testing.T) {
	ctx := context.Background()

	var secPutBodies []map[string]any
	var notifPutBodies []map[string]any
	var scimPutBodies []map[string]any
	notifState := client.NotificationSettings{
		SMTPTLSMode: "starttls", SMSProvider: "none", Templates: map[string]client.EmailTemplate{},
	}
	var scimTarget client.OutboundScimTarget
	var brokerState client.Broker
	var brokerExists bool
	var domainPostCalls int
	var userGetShouldFail bool
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/v1/admin/security" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(client.SecurityPolicy{
				SelfSignup: true, AllowedOrigins: []string{}, BotProvider: "turnstile", SiteKey: "site-1",
			})
		case p == "/api/v1/admin/security" && r.Method == http.MethodPut:
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			mu.Lock()
			secPutBodies = append(secPutBodies, raw)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case p == "/api/v1/admin/notifications" && r.Method == http.MethodGet:
			mu.Lock()
			cur := notifState
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cur)
		case p == "/api/v1/admin/notifications" && r.Method == http.MethodPut:
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			b, _ := json.Marshal(raw)
			var in client.NotificationSettingsInput
			_ = json.Unmarshal(b, &in)
			mu.Lock()
			notifPutBodies = append(notifPutBodies, raw)
			notifState = client.NotificationSettings{
				FromAddress: in.FromAddress, FromName: in.FromName, SMTPHost: in.SMTPHost, SMTPPort: in.SMTPPort,
				SMTPUsername: in.SMTPUsername, SMTPPasswordConfigured: in.SMTPPassword != nil && *in.SMTPPassword != "",
				SMTPTLSMode: in.SMTPTLSMode, Templates: in.Templates, SMSProvider: in.SMSProvider,
				SMSFromNumber: in.SMSFromNumber, SMSTwilioAccountSID: in.SMSTwilioAccountSID,
				SMSTwilioAuthTokenConfigured: in.SMSTwilioAuthToken != nil && *in.SMSTwilioAuthToken != "",
				SMSWebhookURL:                in.SMSWebhookURL, SMSWebhookSecretConfigured: in.SMSWebhookSecret != nil && *in.SMSWebhookSecret != "",
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case p == "/api/v1/admin/scim/outbound" && r.Method == http.MethodPost:
			var in client.OutboundScimTargetInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			scimTarget = client.OutboundScimTarget{
				ID: "scim-1", Name: in.Name, BaseURL: in.BaseURL, AuthType: "bearer",
				Enabled: true, SyncUsers: true, SyncGroups: true,
				DeprovisionAction: "deactivate", ScopeMode: "all_users", AllowedRoleIDs: []string{},
			}
			out := scimTarget
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(out)
		case p == "/api/v1/admin/scim/outbound/scim-1" && r.Method == http.MethodPut:
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			b, _ := json.Marshal(raw)
			var in client.OutboundScimTargetInput
			_ = json.Unmarshal(b, &in)
			mu.Lock()
			scimPutBodies = append(scimPutBodies, raw)
			scimTarget.Name = in.Name
			scimTarget.BaseURL = in.BaseURL
			out := scimTarget
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(out)
		case p == "/api/v1/admin/brokers" && r.Method == http.MethodGet:
			mu.Lock()
			out := []client.Broker{}
			if brokerExists {
				out = append(out, brokerState)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(out)
		case p == "/api/v1/admin/brokers/okta" && r.Method == http.MethodPut:
			var in client.Broker
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			in.Slug = "okta"
			in.ClientSecret = nil
			in.IDPMetadataXML = nil
			brokerState = in
			brokerExists = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case p == "/api/v1/admin/features" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(client.TenantFeatures{
				Features: map[string]bool{
					"multiTenancy": true, "enterpriseSSO": true, "accountLinking": false,
					"mfa": true, "m2m": true, "attackProtection": false,
				},
			})
		case p == "/api/v1/admin/features" && r.Method == http.MethodPut:
			_ = json.NewEncoder(w).Encode(client.TenantFeatures{
				Features: map[string]bool{
					"multiTenancy": true, "enterpriseSSO": true, "accountLinking": false,
					"mfa": true, "m2m": true, "attackProtection": false,
				},
			})
		case p == "/api/v1/admin/domain-verifications" && r.Method == http.MethodPost:
			mu.Lock()
			domainPostCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.DomainVerification{
				Domain: "acme.com", TxtName: "_klock.acme.com", TxtValue: "tok", Verified: true,
			})
		case p == "/api/v1/admin/domain-verifications/missing.example" && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.APIError{Code: "not_found", Message: "missing"})
		case strings.HasPrefix(p, "/api/v1/admin/domain-verifications/") && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(client.APIError{Code: "method_not_allowed", Message: "legacy"})
		case p == "/api/v1/admin/users" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(client.AdminUser{
				ID: "usr-1", Email: "alice@acme.com", EmailVerified: true, Status: "active",
				PublicMetadata: map[string]any{"name": "Alice"}, RoleIDs: []string{"role-1"},
			})
		case p == "/api/v1/admin/users/usr-1" && r.Method == http.MethodGet:
			mu.Lock()
			fail := userGetShouldFail
			mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(client.APIError{Code: "internal", Message: "db down"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.AdminUser{
				ID: "usr-1", Email: "alice@acme.com", EmailVerified: true, Status: "active",
				PublicMetadata: map[string]any{"name": "Alice"}, RoleIDs: []string{"role-1"},
			})
		case p == "/api/v1/admin/scim/tokens" && r.Method == http.MethodGet:
			now := time.Now()
			_ = json.NewEncoder(w).Encode([]client.ScimToken{{
				ID: "stok-lost", Name: "lost", Prefix: "klk_scim_lost", RevokedAt: &now,
			}})
		case p == "/api/v1/admin/scim/tokens/stok-lost/rotate" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(client.APIError{Code: "bad_gateway", Message: "upstream timeout"})
		case p == "/api/v1/admin/api-keys" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(client.SecretResponse{Secret: "klk_api_test_1234567890"})
		case p == "/api/v1/admin/api-keys" && r.Method == http.MethodGet:
			exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			_ = json.NewEncoder(w).Encode([]client.AdminAPIKey{{
				ID: "key-1", Name: "ci", Prefix: "klk_api_test_123", Scopes: []string{"klock.admin"}, ExpiresAt: &exp,
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ps, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	provType := schemaResp.Provider.Block.ValueType().(tftypes.Object)
	provVal := dynamicVal(t, provType, map[string]tftypes.Value{
		"endpoint": tftypes.NewValue(tftypes.String, srv.URL),
		"api_key":  tftypes.NewValue(tftypes.String, "klk_api_test"),
	})
	cfgResp, err := ps.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: provVal})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, cfgResp.Diagnostics)

	nullObj := func(ot tftypes.Object) map[string]tftypes.Value {
		m := make(map[string]tftypes.Value, len(ot.AttributeTypes))
		for k, at := range ot.AttributeTypes {
			m[k] = tftypes.NewValue(at, nil)
		}
		return m
	}

	hasDiagError := func(diags []*tfprotov6.Diagnostic) bool {
		for _, d := range diags {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				return true
			}
		}
		return false
	}

	// 1. P0-04: ImportState rejects traversal/invalid IDs.
	for _, tc := range []struct {
		typ string
		id  string
	}{
		{"klock_user", "../other"},
		{"klock_role", "a/b"},
		{"klock_broker", "../bad"},
		{"klock_domain_verification", "not a domain"},
		{"klock_organization_member", "../org/usr"},
	} {
		imp, err := ps.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: tc.typ, ID: tc.id})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagError(imp.Diagnostics) {
			t.Fatalf("expected ImportState error for %s id=%q", tc.typ, tc.id)
		}
	}

	// 2. Write-only *_version gating on klock_security_policy + empty pre_token_webhook_url.
	secType := schemaResp.ResourceSchemas["klock_security_policy"].Block.ValueType().(tftypes.Object)
	secCfg := nullObj(secType)
	secCfg["self_signup"] = tftypes.NewValue(tftypes.Bool, true)
	secCfg["bot_secret"] = tftypes.NewValue(tftypes.String, "bot-sec-1")
	secCfg["pre_token_webhook_secret"] = tftypes.NewValue(tftypes.String, "hook-sec-1")
	secCfg["pre_token_webhook_url"] = tftypes.NewValue(tftypes.String, "")
	secNull := dynamicVal(t, secType, nil)
	secPlan1, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secNull,
		ProposedNewState: dynamicVal(t, secType, secCfg), Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secPlan1.Diagnostics)
	secApply1, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secNull,
		PlannedState: secPlan1.PlannedState, Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secApply1.Diagnostics)

	// Update an unrelated field without incrementing *_version -> secrets must NOT be sent.
	secCfg["self_signup"] = tftypes.NewValue(tftypes.Bool, false)
	secPlan2, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply1.NewState,
		ProposedNewState: dynamicVal(t, secType, secCfg), Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secPlan2.Diagnostics)
	secApply2, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply1.NewState,
		PlannedState: secPlan2.PlannedState, Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secApply2.Diagnostics)

	// Now increment pre_token_webhook_secret_version -> preTokenWebhookSecret MUST be sent.
	secCfg["pre_token_webhook_secret_version"] = tftypes.NewValue(tftypes.Number, 2)
	secPlan3, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply2.NewState,
		ProposedNewState: dynamicVal(t, secType, secCfg), Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secPlan3.Diagnostics)
	secApply3, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply2.NewState,
		PlannedState: secPlan3.PlannedState, Config: dynamicVal(t, secType, secCfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, secApply3.Diagnostics)

	mu.Lock()
	if len(secPutBodies) != 3 {
		t.Fatalf("expected 3 security policy PUTs, got %d", len(secPutBodies))
	}
	if _, ok := secPutBodies[0]["botSecret"]; !ok {
		t.Fatalf("expected botSecret on Create")
	}
	if _, ok := secPutBodies[1]["botSecret"]; ok {
		t.Fatalf("did not expect botSecret on unrelated Update")
	}
	if _, ok := secPutBodies[1]["preTokenWebhookSecret"]; ok {
		t.Fatalf("did not expect preTokenWebhookSecret on unrelated Update")
	}
	if _, ok := secPutBodies[2]["preTokenWebhookSecret"]; !ok {
		t.Fatalf("expected preTokenWebhookSecret when version incremented")
	}
	if _, ok := secPutBodies[2]["botSecret"]; ok {
		t.Fatalf("did not expect botSecret when only pre_token_webhook_secret_version incremented")
	}
	mu.Unlock()

	// 3. klock_tenant_features filters state.features and populates effective_features with all 6 flags.
	featType := schemaResp.ResourceSchemas["klock_tenant_features"].Block.ValueType().(tftypes.Object)
	featCfg := nullObj(featType)
	featCfg["features"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.Bool}, map[string]tftypes.Value{
		"mfa": tftypes.NewValue(tftypes.Bool, true),
	})
	featNull := dynamicVal(t, featType, nil)
	featPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_tenant_features", PriorState: featNull,
		ProposedNewState: dynamicVal(t, featType, featCfg), Config: dynamicVal(t, featType, featCfg),
	})
	featApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_tenant_features", PriorState: featNull,
		PlannedState: featPlan.PlannedState, Config: dynamicVal(t, featType, featCfg),
	})
	checkDiags(t, featApply.Diagnostics)
	featVal, err := featApply.NewState.Unmarshal(featType)
	if err != nil {
		t.Fatal(err)
	}
	var featState map[string]tftypes.Value
	_ = featVal.As(&featState)
	var managedFlags, effectiveFlags map[string]tftypes.Value
	_ = featState["features"].As(&managedFlags)
	_ = featState["effective_features"].As(&effectiveFlags)
	if len(managedFlags) != 1 {
		t.Fatalf("expected 1 managed flag in features, got %d", len(managedFlags))
	}
	if len(effectiveFlags) != 6 {
		t.Fatalf("expected all 6 flags in effective_features, got %d", len(effectiveFlags))
	}

	// 4. klock_domain_verification: Read on ErrUnsupported is non-mutating and broker_slug RequiresReplace.
	dvType := schemaResp.ResourceSchemas["klock_domain_verification"].Block.ValueType().(tftypes.Object)
	dvCfg := nullObj(dvType)
	dvCfg["domain"] = tftypes.NewValue(tftypes.String, "acme.com")
	dvNull := dynamicVal(t, dvType, nil)
	dvPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_domain_verification", PriorState: dvNull,
		ProposedNewState: dynamicVal(t, dvType, dvCfg), Config: dynamicVal(t, dvType, dvCfg),
	})
	dvApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_domain_verification", PriorState: dvNull,
		PlannedState: dvPlan.PlannedState, Config: dynamicVal(t, dvType, dvCfg),
	})
	checkDiags(t, dvApply.Diagnostics)
	dvRead, _ := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName: "klock_domain_verification", CurrentState: dvApply.NewState,
	})
	checkDiags(t, dvRead.Diagnostics)
	mu.Lock()
	if domainPostCalls != 1 {
		t.Fatalf("expected Read on ErrUnsupported not to call POST, got %d POST calls", domainPostCalls)
	}
	mu.Unlock()
	dvCfg["broker_slug"] = tftypes.NewValue(tftypes.String, "okta")
	dvReplacePlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_domain_verification", PriorState: dvApply.NewState,
		ProposedNewState: dynamicVal(t, dvType, dvCfg), Config: dynamicVal(t, dvType, dvCfg),
	})
	if len(dvReplacePlan.RequiresReplace) == 0 {
		t.Fatalf("expected broker_slug change to require replace")
	}

	// 5. klock_user: non-lowercase email rejected, email_verified RequiresReplace, GetUser error in Update fails.
	usrType := schemaResp.ResourceSchemas["klock_user"].Block.ValueType().(tftypes.Object)
	badUsrCfg := nullObj(usrType)
	badUsrCfg["email"] = tftypes.NewValue(tftypes.String, "Alice@acme.com")
	badUsrVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_user", Config: dynamicVal(t, usrType, badUsrCfg),
	})
	if !hasDiagError(badUsrVal.Diagnostics) {
		t.Fatalf("expected non-lowercase email to fail validation")
	}
	usrCfg := nullObj(usrType)
	usrCfg["email"] = tftypes.NewValue(tftypes.String, "alice@acme.com")
	usrNull := dynamicVal(t, usrType, nil)
	usrPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrNull,
		ProposedNewState: dynamicVal(t, usrType, usrCfg), Config: dynamicVal(t, usrType, usrCfg),
	})
	usrApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrNull,
		PlannedState: usrPlan.PlannedState, Config: dynamicVal(t, usrType, usrCfg),
	})
	checkDiags(t, usrApply.Diagnostics)
	usrCfg["email_verified"] = tftypes.NewValue(tftypes.Bool, false)
	usrReplacePlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrApply.NewState,
		ProposedNewState: dynamicVal(t, usrType, usrCfg), Config: dynamicVal(t, usrType, usrCfg),
	})
	if len(usrReplacePlan.RequiresReplace) == 0 {
		t.Fatalf("expected email_verified change to require replace")
	}
	usrCfg["email_verified"] = tftypes.NewValue(tftypes.Bool, true)
	usrCfg["first_name"] = tftypes.NewValue(tftypes.String, "Alice")
	usrUpdPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrApply.NewState,
		ProposedNewState: dynamicVal(t, usrType, usrCfg), Config: dynamicVal(t, usrType, usrCfg),
	})
	mu.Lock()
	userGetShouldFail = true
	mu.Unlock()
	usrUpdApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_user", PriorState: usrApply.NewState,
		PlannedState: usrUpdPlan.PlannedState, Config: dynamicVal(t, usrType, usrCfg),
	})
	if !hasDiagError(usrUpdApply.Diagnostics) {
		t.Fatalf("expected Update to fail when GetUser fails")
	}

	// 6. klock_oidc_client: client_credentials with empty redirect_uris valid, authorization_code with empty invalid, client_secret_both valid.
	cliType := schemaResp.ResourceSchemas["klock_oidc_client"].Block.ValueType().(tftypes.Object)
	cliCfg := nullObj(cliType)
	cliCfg["client_id"] = tftypes.NewValue(tftypes.String, "m2m-svc")
	cliCfg["name"] = tftypes.NewValue(tftypes.String, "M2M")
	cliCfg["confidential"] = tftypes.NewValue(tftypes.Bool, true)
	cliCfg["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "client_credentials")})
	cliCfg["redirect_uris"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
	cliCfg["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "openid")})
	cliCfg["token_endpoint_auth_method"] = tftypes.NewValue(tftypes.String, "client_secret_both")
	cliVal1, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliCfg),
	})
	checkDiags(t, cliVal1.Diagnostics)

	cliCfg["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "authorization_code")})
	cliVal2, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliCfg),
	})
	if !hasDiagError(cliVal2.Diagnostics) {
		t.Fatalf("expected authorization_code with empty redirect_uris to fail validation")
	}

	// 7. klock_scim_outbound_target: reject trailing '/' on base_url.
	scimType := schemaResp.ResourceSchemas["klock_scim_outbound_target"].Block.ValueType().(tftypes.Object)
	scimCfg := nullObj(scimType)
	scimCfg["name"] = tftypes.NewValue(tftypes.String, "SCIM")
	scimCfg["base_url"] = tftypes.NewValue(tftypes.String, "https://scim.example.com/v2/")
	scimVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_scim_outbound_target", Config: dynamicVal(t, scimType, scimCfg),
	})
	if !hasDiagError(scimVal.Diagnostics) {
		t.Fatalf("expected trailing slash on base_url to fail validation")
	}

	// 8. klock_saml_app: reject invalid slug, name_id_format, access_policy.
	samlType := schemaResp.ResourceSchemas["klock_saml_app"].Block.ValueType().(tftypes.Object)
	samlCfg := nullObj(samlType)
	samlCfg["name"] = tftypes.NewValue(tftypes.String, "SAML")
	samlCfg["entity_id"] = tftypes.NewValue(tftypes.String, "urn:sp:1")
	samlCfg["acs_url"] = tftypes.NewValue(tftypes.String, "https://sp.example.com/acs")
	samlCfg["slug"] = tftypes.NewValue(tftypes.String, "bad slug!")
	samlVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_saml_app", Config: dynamicVal(t, samlType, samlCfg),
	})
	if !hasDiagError(samlVal.Diagnostics) {
		t.Fatalf("expected invalid SAML slug to fail validation")
	}

	// 9. klock_api_key: preserve configured expires_at timezone when t1.Equal(t2).
	akType := schemaResp.ResourceSchemas["klock_api_key"].Block.ValueType().(tftypes.Object)
	akCfg := nullObj(akType)
	akCfg["name"] = tftypes.NewValue(tftypes.String, "ci")
	akCfg["scopes"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "klock.admin")})
	akCfg["expires_at"] = tftypes.NewValue(tftypes.String, "2027-01-01T02:00:00+02:00")
	akNull := dynamicVal(t, akType, nil)
	akPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_api_key", PriorState: akNull,
		ProposedNewState: dynamicVal(t, akType, akCfg), Config: dynamicVal(t, akType, akCfg),
	})
	akApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_api_key", PriorState: akNull,
		PlannedState: akPlan.PlannedState, Config: dynamicVal(t, akType, akCfg),
	})
	checkDiags(t, akApply.Diagnostics)
	akVal, err := akApply.NewState.Unmarshal(akType)
	if err != nil {
		t.Fatal(err)
	}
	var akState map[string]tftypes.Value
	_ = akVal.As(&akState)
	var expOut string
	_ = akState["expires_at"].As(&expOut)
	if expOut != "2027-01-01T02:00:00+02:00" {
		t.Fatalf("expected configured expires_at to be preserved, got %q", expOut)
	}

	// 10. Blocker #1: Unknown list elements (e.g. interpolated https://${var.x}/callback) must not crash validation.
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	cliUnk := nullObj(cliType)
	cliUnk["client_id"] = tftypes.NewValue(tftypes.String, "cf-access")
	cliUnk["name"] = tftypes.NewValue(tftypes.String, "Cloudflare")
	cliUnk["confidential"] = tftypes.NewValue(tftypes.Bool, true)
	cliUnk["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "authorization_code")})
	cliUnk["redirect_uris"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{unkStr})
	cliUnk["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "openid"), unkStr})
	cliUnkVal, err := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliUnk),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, cliUnkVal.Diagnostics)

	// All-unknown grant_types and scopes also validate cleanly without crashing.
	cliUnk["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{unkStr})
	cliUnk["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{unkStr})
	cliUnkAll, err := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliUnk),
	})
	if err != nil {
		t.Fatal(err)
	}
	checkDiags(t, cliUnkAll.Diagnostics)

	// Mixed blank + unknown element in scopes or redirect_uris still fails validation.
	cliUnk["grant_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "authorization_code")})
	cliUnk["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "  "), unkStr})
	cliBadMix, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliUnk),
	})
	if !hasDiagError(cliBadMix.Diagnostics) {
		t.Fatalf("expected blank known element alongside unknown element in scopes to fail validation")
	}
	cliUnk["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "openid")})
	cliUnk["redirect_uris"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, ""), unkStr})
	cliBadURIMix, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliUnk),
	})
	if !hasDiagError(cliBadURIMix.Diagnostics) {
		t.Fatalf("expected empty known redirect_uri alongside unknown element to fail validation")
	}

	// Empty list [] still rejected by validateStringListNonEmpty.
	cliUnk["scopes"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{})
	cliEmptyScopes, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_oidc_client", Config: dynamicVal(t, cliType, cliUnk),
	})
	if !hasDiagError(cliEmptyScopes.Diagnostics) {
		t.Fatalf("expected empty scopes [] to fail validation")
	}

	// Unknown list element in klock_webhook.event_types also validates cleanly.
	whType := schemaResp.ResourceSchemas["klock_webhook"].Block.ValueType().(tftypes.Object)
	whUnk := nullObj(whType)
	whUnk["url"] = tftypes.NewValue(tftypes.String, "https://hooks.example.com/events")
	whUnk["event_types"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{unkStr})
	whUnkVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_webhook", Config: dynamicVal(t, whType, whUnk),
	})
	checkDiags(t, whUnkVal.Diagnostics)

	// 11. Blocker #2 & High #7: SAML name_id_format, access_policy, and lowercase samlSlugPattern.
	samlValid := nullObj(samlType)
	samlValid["name"] = tftypes.NewValue(tftypes.String, "SAML App")
	samlValid["slug"] = tftypes.NewValue(tftypes.String, "my-saml-app-1")
	samlValid["entity_id"] = tftypes.NewValue(tftypes.String, "urn:sp:1")
	samlValid["acs_url"] = tftypes.NewValue(tftypes.String, "https://sp.example.com/acs")
	samlValid["name_id_format"] = tftypes.NewValue(tftypes.String, "email")
	samlValid["access_policy"] = tftypes.NewValue(tftypes.String, "assigned_roles")
	samlOk, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_saml_app", Config: dynamicVal(t, samlType, samlValid),
	})
	checkDiags(t, samlOk.Diagnostics)

	for _, bad := range []struct {
		field string
		val   string
	}{
		{"name_id_format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
		{"access_policy", "assigned_only"},
		{"slug", "UpperSlug"},
		{"slug", "has_underscore"},
		{"slug", "-leading-hyphen"},
		{"slug", strings.Repeat("a", 49)},
	} {
		cfg := nullObj(samlType)
		cfg["name"] = tftypes.NewValue(tftypes.String, "SAML App")
		cfg["entity_id"] = tftypes.NewValue(tftypes.String, "urn:sp:1")
		cfg["acs_url"] = tftypes.NewValue(tftypes.String, "https://sp.example.com/acs")
		cfg[bad.field] = tftypes.NewValue(tftypes.String, bad.val)
		vr, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
			TypeName: "klock_saml_app", Config: dynamicVal(t, samlType, cfg),
		})
		if !hasDiagError(vr.Diagnostics) {
			t.Fatalf("expected SAML %s=%q to fail validation", bad.field, bad.val)
		}
	}

	// 12. High #4: klock_notification_settings.templates has no drift when omitting body.
	notType := schemaResp.ResourceSchemas["klock_notification_settings"].Block.ValueType().(tftypes.Object)
	tmplObjType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"subject": tftypes.String, "body": tftypes.String}}
	notCfg := nullObj(notType)
	notCfg["from_address"] = tftypes.NewValue(tftypes.String, "auth@acme.com")
	notCfg["smtp_host"] = tftypes.NewValue(tftypes.String, "smtp1.acme.com")
	notCfg["smtp_port"] = tftypes.NewValue(tftypes.Number, 587)
	notCfg["smtp_password"] = tftypes.NewValue(tftypes.String, "smtp-secret-1")
	notCfg["templates"] = tftypes.NewValue(tftypes.Map{ElementType: tmplObjType}, map[string]tftypes.Value{
		"welcome": tftypes.NewValue(tmplObjType, map[string]tftypes.Value{
			"subject": tftypes.NewValue(tftypes.String, "Welcome"),
			"body":    tftypes.NewValue(tftypes.String, nil),
		}),
	})
	notNull := dynamicVal(t, notType, nil)
	notPlan1, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notNull,
		ProposedNewState: dynamicVal(t, notType, notCfg), Config: dynamicVal(t, notType, notCfg),
	})
	checkDiags(t, notPlan1.Diagnostics)
	notApply1, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notNull,
		PlannedState: notPlan1.PlannedState, Config: dynamicVal(t, notType, notCfg),
	})
	checkDiags(t, notApply1.Diagnostics)
	// Second plan with identical config (body omitted -> null) must plan body == "" (no drift).
	notPlan2, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notApply1.NewState,
		ProposedNewState: dynamicVal(t, notType, notCfg), Config: dynamicVal(t, notType, notCfg),
	})
	checkDiags(t, notPlan2.Diagnostics)
	plannedNotif := decodeObj(t, notPlan2.PlannedState, notType)
	var plannedTmpls map[string]tftypes.Value
	_ = plannedNotif["templates"].As(&plannedTmpls)
	var welcomeAttrs map[string]tftypes.Value
	_ = plannedTmpls["welcome"].As(&welcomeAttrs)
	if !welcomeAttrs["body"].IsKnown() || welcomeAttrs["body"].IsNull() {
		t.Fatalf("expected templates.welcome.body to default to empty string without drift, got %v", welcomeAttrs["body"])
	}
	var bodyStr string
	_ = welcomeAttrs["body"].As(&bodyStr)
	if bodyStr != "" {
		t.Fatalf("expected empty string default for body, got %q", bodyStr)
	}

	// 13. High #5: klock_client_scope allows assigned_type = "none".
	scpType := schemaResp.ResourceSchemas["klock_client_scope"].Block.ValueType().(tftypes.Object)
	scpCfg := nullObj(scpType)
	scpCfg["name"] = tftypes.NewValue(tftypes.String, "internal")
	scpCfg["assigned_type"] = tftypes.NewValue(tftypes.String, "none")
	scpVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_client_scope", Config: dynamicVal(t, scpType, scpCfg),
	})
	checkDiags(t, scpVal.Diagnostics)

	// 14. High #6 & #7: klock_domain_verification import on 405 errors instead of blank state, 404 removes state, uppercase rejected.
	dvImp, _ := ps.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{
		TypeName: "klock_domain_verification", ID: "acme.com",
	})
	checkDiags(t, dvImp.Diagnostics)
	dvImpRead, _ := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName: "klock_domain_verification", CurrentState: dvImp.ImportedResources[0].State,
	})
	if !hasDiagError(dvImpRead.Diagnostics) {
		t.Fatalf("expected ImportState+Read on 405 ErrUnsupported to emit diagnostic error")
	}
	// 404 removes resource from state.
	dvMissingCfg := nullObj(dvType)
	dvMissingCfg["id"] = tftypes.NewValue(tftypes.String, "missing.example")
	dvMissingCfg["domain"] = tftypes.NewValue(tftypes.String, "missing.example")
	dvMissingCfg["txt_name"] = tftypes.NewValue(tftypes.String, "_klock.missing.example")
	dvMissingRead, _ := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName: "klock_domain_verification", CurrentState: dynamicVal(t, dvType, dvMissingCfg),
	})
	checkDiags(t, dvMissingRead.Diagnostics)
	dvMissingVal, _ := dvMissingRead.NewState.Unmarshal(dvType)
	if !dvMissingVal.IsNull() {
		t.Fatalf("expected 404 on Read to remove domain_verification from state")
	}
	// Uppercase domain rejected in config and ImportState.
	dvUpperCfg := nullObj(dvType)
	dvUpperCfg["domain"] = tftypes.NewValue(tftypes.String, "Acme.COM")
	dvUpperVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_domain_verification", Config: dynamicVal(t, dvType, dvUpperCfg),
	})
	if !hasDiagError(dvUpperVal.Diagnostics) {
		t.Fatalf("expected uppercase domain to fail validation")
	}
	dvUpperImp, _ := ps.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{
		TypeName: "klock_domain_verification", ID: "Acme.COM",
	})
	if !hasDiagError(dvUpperImp.Diagnostics) {
		t.Fatalf("expected uppercase domain to fail ImportState")
	}
	// Uppercase UUID rejected in validateUUIDString.
	memType := schemaResp.ResourceSchemas["klock_organization_member"].Block.ValueType().(tftypes.Object)
	memUpper := nullObj(memType)
	memUpper["organization_id"] = tftypes.NewValue(tftypes.String, "11111111-1111-1111-1111-1111111111AA")
	memUpper["user_id"] = tftypes.NewValue(tftypes.String, "11111111-1111-1111-1111-111111111111")
	memUpper["role_id"] = tftypes.NewValue(tftypes.String, "11111111-1111-1111-1111-111111111111")
	memUpperVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_organization_member", Config: dynamicVal(t, memType, memUpper),
	})
	if !hasDiagError(memUpperVal.Diagnostics) {
		t.Fatalf("expected uppercase UUID to fail validation")
	}

	// 15. Medium #10: Fractional-second RFC3339 expires_at rejected.
	akFrac := nullObj(akType)
	akFrac["name"] = tftypes.NewValue(tftypes.String, "ci")
	akFrac["scopes"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "klock.admin")})
	akFrac["expires_at"] = tftypes.NewValue(tftypes.String, "2027-01-01T00:00:00.5Z")
	akFracVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_api_key", Config: dynamicVal(t, akType, akFrac),
	})
	if !hasDiagError(akFracVal.Diagnostics) {
		t.Fatalf("expected fractional-second expires_at to fail validation")
	}

	// 16. Medium #11: Write-only *_version bump with null secret errors; host/endpoint change forwards configured secret.
	// 16a. klock_notification_settings: smtp_host change forwards smtp_password; version bump with null errors.
	notCfg["smtp_host"] = tftypes.NewValue(tftypes.String, "smtp2.acme.com")
	notHostPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notApply1.NewState,
		ProposedNewState: dynamicVal(t, notType, notCfg), Config: dynamicVal(t, notType, notCfg),
	})
	checkDiags(t, notHostPlan.Diagnostics)
	notHostApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notApply1.NewState,
		PlannedState: notHostPlan.PlannedState, Config: dynamicVal(t, notType, notCfg),
	})
	checkDiags(t, notHostApply.Diagnostics)
	mu.Lock()
	if len(notifPutBodies) < 2 || notifPutBodies[len(notifPutBodies)-1]["smtpPassword"] != "smtp-secret-1" {
		t.Fatalf("expected smtp_host change to forward smtpPassword, got %+v", notifPutBodies)
	}
	mu.Unlock()

	notCfg["smtp_password"] = tftypes.NewValue(tftypes.String, nil)
	notCfg["smtp_password_version"] = tftypes.NewValue(tftypes.Number, 2)
	notNullSecPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notHostApply.NewState,
		ProposedNewState: dynamicVal(t, notType, notCfg), Config: dynamicVal(t, notType, notCfg),
	})
	notNullSecApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_notification_settings", PriorState: notHostApply.NewState,
		PlannedState: notNullSecPlan.PlannedState, Config: dynamicVal(t, notType, notCfg),
	})
	if !hasDiagError(notNullSecApply.Diagnostics) {
		t.Fatalf("expected smtp_password_version bump with null smtp_password to error")
	}

	// 16b. klock_security_policy: site_key change forwards botSecret; bot_secret_version bump with null errors.
	secCfg["site_key"] = tftypes.NewValue(tftypes.String, "site-2")
	secHostPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply3.NewState,
		ProposedNewState: dynamicVal(t, secType, secCfg), Config: dynamicVal(t, secType, secCfg),
	})
	checkDiags(t, secHostPlan.Diagnostics)
	secHostApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secApply3.NewState,
		PlannedState: secHostPlan.PlannedState, Config: dynamicVal(t, secType, secCfg),
	})
	checkDiags(t, secHostApply.Diagnostics)
	mu.Lock()
	if secPutBodies[len(secPutBodies)-1]["botSecret"] != "bot-sec-1" {
		t.Fatalf("expected site_key change to forward botSecret, got %+v", secPutBodies[len(secPutBodies)-1])
	}
	mu.Unlock()

	secCfg["bot_secret"] = tftypes.NewValue(tftypes.String, nil)
	secCfg["bot_secret_version"] = tftypes.NewValue(tftypes.Number, 2)
	secNullPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secHostApply.NewState,
		ProposedNewState: dynamicVal(t, secType, secCfg), Config: dynamicVal(t, secType, secCfg),
	})
	secNullApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_security_policy", PriorState: secHostApply.NewState,
		PlannedState: secNullPlan.PlannedState, Config: dynamicVal(t, secType, secCfg),
	})
	if !hasDiagError(secNullApply.Diagnostics) {
		t.Fatalf("expected bot_secret_version bump with null bot_secret to error")
	}

	// 16c. klock_scim_outbound_target: base_url change forwards secret; secret_version bump with null errors.
	scimOutCfg := nullObj(scimType)
	scimOutCfg["name"] = tftypes.NewValue(tftypes.String, "SCIM")
	scimOutCfg["base_url"] = tftypes.NewValue(tftypes.String, "https://scim1.example.com/v2")
	scimOutCfg["secret"] = tftypes.NewValue(tftypes.String, "scim-tok-1")
	scimNull := dynamicVal(t, scimType, nil)
	scimP1, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimNull,
		ProposedNewState: dynamicVal(t, scimType, scimOutCfg), Config: dynamicVal(t, scimType, scimOutCfg),
	})
	scimA1, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimNull,
		PlannedState: scimP1.PlannedState, Config: dynamicVal(t, scimType, scimOutCfg),
	})
	checkDiags(t, scimA1.Diagnostics)
	scimOutCfg["base_url"] = tftypes.NewValue(tftypes.String, "https://scim2.example.com/v2")
	scimP2, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimA1.NewState,
		ProposedNewState: dynamicVal(t, scimType, scimOutCfg), Config: dynamicVal(t, scimType, scimOutCfg),
	})
	scimA2, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimA1.NewState,
		PlannedState: scimP2.PlannedState, Config: dynamicVal(t, scimType, scimOutCfg),
	})
	checkDiags(t, scimA2.Diagnostics)
	mu.Lock()
	if len(scimPutBodies) != 1 || scimPutBodies[0]["secret"] != "scim-tok-1" {
		t.Fatalf("expected base_url change to forward secret, got %+v", scimPutBodies)
	}
	mu.Unlock()
	scimOutCfg["secret"] = tftypes.NewValue(tftypes.String, nil)
	scimOutCfg["secret_version"] = tftypes.NewValue(tftypes.Number, 2)
	scimP3, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimA2.NewState,
		ProposedNewState: dynamicVal(t, scimType, scimOutCfg), Config: dynamicVal(t, scimType, scimOutCfg),
	})
	scimA3, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_scim_outbound_target", PriorState: scimA2.NewState,
		PlannedState: scimP3.PlannedState, Config: dynamicVal(t, scimType, scimOutCfg),
	})
	if !hasDiagError(scimA3.Diagnostics) {
		t.Fatalf("expected secret_version bump with null secret to error")
	}

	// 16d. klock_broker: client_secret_version bump with null client_secret errors.
	brkType := schemaResp.ResourceSchemas["klock_broker"].Block.ValueType().(tftypes.Object)
	brkCfg := nullObj(brkType)
	brkCfg["slug"] = tftypes.NewValue(tftypes.String, "okta")
	brkCfg["protocol"] = tftypes.NewValue(tftypes.String, "oidc")
	brkCfg["client_id"] = tftypes.NewValue(tftypes.String, "okta-cid")
	brkCfg["client_secret"] = tftypes.NewValue(tftypes.String, "okta-sec")
	brkNull := dynamicVal(t, brkType, nil)
	brkP1, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_broker", PriorState: brkNull,
		ProposedNewState: dynamicVal(t, brkType, brkCfg), Config: dynamicVal(t, brkType, brkCfg),
	})
	brkA1, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_broker", PriorState: brkNull,
		PlannedState: brkP1.PlannedState, Config: dynamicVal(t, brkType, brkCfg),
	})
	checkDiags(t, brkA1.Diagnostics)
	brkCfg["client_secret"] = tftypes.NewValue(tftypes.String, nil)
	brkCfg["client_secret_version"] = tftypes.NewValue(tftypes.Number, 2)
	brkP2, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_broker", PriorState: brkA1.NewState,
		ProposedNewState: dynamicVal(t, brkType, brkCfg), Config: dynamicVal(t, brkType, brkCfg),
	})
	brkA2, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_broker", PriorState: brkA1.NewState,
		PlannedState: brkP2.PlannedState, Config: dynamicVal(t, brkType, brkCfg),
	})
	if !hasDiagError(brkA2.Diagnostics) {
		t.Fatalf("expected client_secret_version bump with null client_secret to error")
	}

	// 17. Medium #13: provider endpoint validator uses client.ValidateEndpoint (rejects dot segments).
	badProvVal, _ := ps.ValidateProviderConfig(ctx, &tfprotov6.ValidateProviderConfigRequest{
		Config: dynamicVal(t, provType, map[string]tftypes.Value{
			"endpoint": tftypes.NewValue(tftypes.String, "https://auth.example.com/t/../admin"),
			"api_key":  tftypes.NewValue(tftypes.String, "klk_api_test"),
		}),
	})
	if !hasDiagError(badProvVal.Diagnostics) {
		t.Fatalf("expected endpoint with dot segments to fail provider validation")
	}

	// 18. Medium #14: klock_tenant_features validates feature keys at validate/plan time.
	badFeatCfg := nullObj(featType)
	badFeatCfg["features"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.Bool}, map[string]tftypes.Value{
		"nonExistentFlag": tftypes.NewValue(tftypes.Bool, true),
	})
	badFeatVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_tenant_features", Config: dynamicVal(t, featType, badFeatCfg),
	})
	if !hasDiagError(badFeatVal.Diagnostics) {
		t.Fatalf("expected unknown feature flag key to fail validation at plan time")
	}
	unkFeatCfg := nullObj(featType)
	unkFeatCfg["features"] = tftypes.NewValue(tftypes.Map{ElementType: tftypes.Bool}, map[string]tftypes.Value{
		"mfa": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	})
	unkFeatVal, _ := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "klock_tenant_features", Config: dynamicVal(t, featType, unkFeatCfg),
	})
	checkDiags(t, unkFeatVal.Diagnostics)

	// 19. Low #15: klock_scim_token rotation error when previous token is already revoked gives clear operator guidance.
	stokType := schemaResp.ResourceSchemas["klock_scim_token"].Block.ValueType().(tftypes.Object)
	stokPrior := nullObj(stokType)
	stokPrior["id"] = tftypes.NewValue(tftypes.String, "stok-lost")
	stokPrior["name"] = tftypes.NewValue(tftypes.String, "lost")
	stokPrior["prefix"] = tftypes.NewValue(tftypes.String, "klk_scim_lost")
	stokPrior["secret"] = tftypes.NewValue(tftypes.String, "klk_scim_lost_secret")
	stokPrior["token_version"] = tftypes.NewValue(tftypes.Number, 1)
	stokCfg := nullObj(stokType)
	stokCfg["name"] = tftypes.NewValue(tftypes.String, "lost")
	stokCfg["token_version"] = tftypes.NewValue(tftypes.Number, 2)
	stokPlan, _ := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: "klock_scim_token", PriorState: dynamicVal(t, stokType, stokPrior),
		ProposedNewState: dynamicVal(t, stokType, stokCfg), Config: dynamicVal(t, stokType, stokCfg),
	})
	checkDiags(t, stokPlan.Diagnostics)
	stokApply, _ := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "klock_scim_token", PriorState: dynamicVal(t, stokType, stokPrior),
		PlannedState: stokPlan.PlannedState, Config: dynamicVal(t, stokType, stokCfg),
	})
	foundGuidance := false
	for _, d := range stokApply.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Detail, "orphaned replacement token") {
			foundGuidance = true
		}
	}
	if !foundGuidance {
		t.Fatalf("expected clear operator guidance when rotated SCIM token is revoked/not-found, got %+v", stokApply.Diagnostics)
	}
}
