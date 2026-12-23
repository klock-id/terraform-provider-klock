package client_test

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

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

type mockState struct {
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

func newMockServer(t *testing.T, wantKey string) (*httptest.Server, *mockState) {
	t.Helper()
	st := &mockState{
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
		if r.Header.Get("Authorization") != "Bearer "+wantKey {
			writeJSON(w, http.StatusUnauthorized, client.APIError{Code: "unauthorized", Message: "bad key"})
			return
		}
		if !strings.HasPrefix(r.Header.Get("X-Klock-SDK"), "terraform-provider-klock/") {
			writeJSON(w, http.StatusBadRequest, client.APIError{Code: "missing_sdk", Message: "missing X-Klock-SDK"})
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
			alg := ""
			if in.IDTokenSignedResponseAlg != nil {
				alg = *in.IDTokenSignedResponseAlg
			}
			st.clients[id] = client.AdminClient{
				ID: id, ClientID: in.ClientID, Name: in.Name, Confidential: in.Confidential,
				GrantTypes: in.GrantTypes, RedirectURIs: in.RedirectURIs, Scopes: in.Scopes,
				RequirePKCE: true, Enabled: true, AccessPolicy: "everyone", LoginTheme: "klock.v1",
				LogoutConfirmation: true, BackchannelLogoutSessionRequired: true,
				IDTokenSignedResponseAlg: alg, TokenEndpointAuthMethod: method,
			}
			writeJSON(w, http.StatusCreated, client.SecretResponse{Secret: sec})
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && strings.HasSuffix(p, "/rotate") && r.Method == http.MethodPost:
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/admin/clients/"), "/rotate")
			if _, ok := st.clients[id]; !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			st.seq++
			writeJSON(w, http.StatusOK, client.SecretResponse{Secret: fmt.Sprintf("sec-rot-%d", st.seq)})
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/clients/")
			cur, ok := st.clients[id]
			if !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			var in client.ClientInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
			cur.RedirectURIs = in.RedirectURIs
			st.clients[id] = cur
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(p, "/api/v1/admin/clients/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(p, "/api/v1/admin/clients/")
			if _, ok := st.clients[id]; !ok {
				writeJSON(w, http.StatusNotFound, client.APIError{Code: "not_found", Message: "missing"})
				return
			}
			delete(st.clients, id)
			w.WriteHeader(http.StatusNoContent)

		case p == "/api/v1/admin/saml-apps" && r.Method == http.MethodGet:
			out := make([]client.AdminSAMLApp, 0, len(st.samls))
			for _, v := range st.samls {
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, client.AdminSAMLAppsResponse{
				IdpEntityID: "https://auth.test/saml/idp/metadata", IdpSSOURL: "https://auth.test/saml/idp/sso",
				IdpMetadataURL: "https://auth.test/saml/idp/metadata", IdpCertPEM: "CERT", Apps: out,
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
				IdpInitURL: "https://auth.test/saml/idp/sso?app=" + id, CreatedAt: time.Now(),
			}
			st.samls[id] = app
			writeJSON(w, http.StatusCreated, app)
		case strings.HasPrefix(p, "/api/v1/admin/saml-apps/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/saml-apps/")
			cur := st.samls[id]
			var in client.SAMLAppInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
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
				IncludeInTokenScope: true, DisplayOnConsentScreen: true, Claims: []client.ClientScopeClaimMapper{},
			}
			st.scopes[id] = sc
			writeJSON(w, http.StatusCreated, sc)
		case strings.HasPrefix(p, "/api/v1/admin/client-scopes/") && r.Method == http.MethodPut:
			id := strings.TrimPrefix(p, "/api/v1/admin/client-scopes/")
			cur := st.scopes[id]
			var in client.ClientScopeInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			cur.Name = in.Name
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
	return srv, st
}

func TestClientValidationAndCRUD(t *testing.T) {
	if _, err := client.New(client.Config{}); err == nil {
		t.Fatal("expected error for empty endpoint")
	}
	if _, err := client.New(client.Config{Endpoint: "https://auth.test"}); err == nil {
		t.Fatal("expected error for empty api key")
	}

	srv, _ := newMockServer(t, "klk_api_test")
	c, err := client.New(client.Config{Endpoint: srv.URL + "/", APIKey: "klk_api_test", UserAgent: "terraform-provider-klock/test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	alg := "RS256"
	cli, sec, err := c.CreateClient(ctx, client.ClientInput{
		ClientID: "cf", Name: "Cloudflare", Confidential: true,
		GrantTypes: []string{"authorization_code"}, RedirectURIs: []string{"https://team.cloudflareaccess.com/cdn-cgi/access/callback"},
		Scopes: []string{"openid", "email"}, IDTokenSignedResponseAlg: &alg,
	})
	if err != nil || sec == "" || cli.ID == "" {
		t.Fatalf("CreateClient failed: cli=%+v sec=%q err=%v", cli, sec, err)
	}
	rot, err := c.RotateClientSecret(ctx, cli.ID)
	if err != nil || rot == "" || rot == sec {
		t.Fatalf("RotateClientSecret failed: rot=%q err=%v", rot, err)
	}
	if err := c.DeleteClient(ctx, cli.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetClient(ctx, cli.ID); !client.IsNotFound(err) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	role, err := c.CreateRole(ctx, client.RoleInput{Name: "billing", Permissions: []string{"billing.read"}})
	if err != nil || role.ID == "" {
		t.Fatalf("CreateRole failed: %v", err)
	}
	if err := c.DeleteRole(ctx, role.ID); err != nil {
		t.Fatal(err)
	}

	wh, whSec, err := c.CreateWebhook(ctx, client.WebhookInput{URL: "https://hooks.test/a", EventTypes: []string{"*"}, Status: "active"})
	if err != nil || whSec == "" || wh.ID == "" {
		t.Fatalf("CreateWebhook failed: %v", err)
	}
	if err := c.DeleteWebhook(ctx, wh.ID); err != nil {
		t.Fatal(err)
	}

	gen := true
	name := "Wayne Huang"
	usr, err := c.CreateUser(ctx, client.CreateUserInput{Email: "wayne@klock.id", Name: &name, GenerateSetupLink: &gen})
	if err != nil || usr.ID == "" || usr.SetupURL == "" {
		t.Fatalf("CreateUser failed: usr=%+v err=%v", usr, err)
	}
	if err := c.DeleteUser(ctx, usr.ID); err != nil {
		t.Fatal(err)
	}
}

func TestClientExtendedResources(t *testing.T) {
	srv, _ := newMockServer(t, "klk_api_test")
	c, err := client.New(client.Config{Endpoint: srv.URL, APIKey: "klk_api_test", UserAgent: "terraform-provider-klock/test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Outbound SCIM
	scimTarget, err := c.CreateOutboundScimTarget(ctx, client.OutboundScimTargetInput{Name: "CF", BaseURL: "https://cf.example/scim"})
	if err != nil || scimTarget.ID == "" {
		t.Fatalf("CreateOutboundScimTarget failed: %v", err)
	}
	if _, err := c.UpdateOutboundScimTarget(ctx, scimTarget.ID, client.OutboundScimTargetInput{Name: "CF2", BaseURL: "https://cf.example/scim"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteOutboundScimTarget(ctx, scimTarget.ID); err != nil {
		t.Fatal(err)
	}

	// SCIM Token + Rotate + Revoke
	stok, err := c.CreateScimToken(ctx, client.ScimTokenInput{Name: "okta"})
	if err != nil || stok.Secret == "" || stok.Token.ID == "" {
		t.Fatalf("CreateScimToken failed: %v", err)
	}
	rotTok, err := c.RotateScimToken(ctx, stok.Token.ID)
	if err != nil || rotTok.Token.ID == stok.Token.ID || rotTok.Secret == stok.Secret {
		t.Fatalf("RotateScimToken failed: %+v err=%v", rotTok, err)
	}
	if _, err := c.GetScimToken(ctx, stok.Token.ID); !client.IsNotFound(err) {
		t.Fatalf("expected revoked old token ErrNotFound, got %v", err)
	}
	if err := c.RevokeScimToken(ctx, rotTok.Token.ID); err != nil {
		t.Fatal(err)
	}

	// Broker + Domain Verification
	sec := "bsec"
	brk, err := c.SaveBroker(ctx, "okta", client.Broker{Protocol: "oidc", ClientID: "cid", ClientSecret: &sec})
	if err != nil || brk.Slug != "okta" {
		t.Fatalf("SaveBroker failed: %v", err)
	}
	slug := "okta"
	if dv, err := c.VerifyEmailDomain(ctx, client.DomainVerificationInput{Domain: "acme.com", BrokerSlug: &slug}); err != nil || dv.TxtName == "" {
		t.Fatalf("VerifyEmailDomain failed: %v", err)
	}
	if err := c.DeleteBroker(ctx, "okta"); err != nil {
		t.Fatal(err)
	}

	// API Key
	ak, akSec, err := c.CreateAPIKey(ctx, client.CreateAPIKeyInput{Name: "ci", Scopes: []string{"klock.admin"}})
	if err != nil || ak.ID == "" || akSec == "" {
		t.Fatalf("CreateAPIKey failed: %v", err)
	}
	if err := c.RevokeAPIKey(ctx, ak.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAPIKey(ctx, ak.ID); !client.IsNotFound(err) {
		t.Fatalf("expected revoked api key ErrNotFound, got %v", err)
	}

	// Organization + Member
	org, err := c.CreateOrganization(ctx, client.CreateOrganizationInput{Name: "Acme", Slug: "acme"})
	if err != nil || org.ID == "" {
		t.Fatalf("CreateOrganization failed: %v", err)
	}
	mem, err := c.SetOrganizationMember(ctx, org.ID, client.SetMemberInput{UserID: "u1", RoleID: "r1"})
	if err != nil || mem.ID == "" {
		t.Fatalf("SetOrganizationMember failed: %v", err)
	}
	if err := c.RemoveOrganizationMember(ctx, mem.ID); err != nil {
		t.Fatal(err)
	}

	// Singletons
	if _, err := c.UpdateSecurityPolicy(ctx, client.SecurityPolicy{SelfSignup: false, AllowedOrigins: []string{"https://app.example"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateNotificationSettings(ctx, client.NotificationSettingsInput{SMTPTLSMode: "starttls", SMSProvider: "none", Templates: map[string]client.EmailTemplate{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateTenantFeatures(ctx, client.TenantFeatures{Features: map[string]bool{"mfa": true}}); err != nil {
		t.Fatal(err)
	}
}
