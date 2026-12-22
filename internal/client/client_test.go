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
	mu      sync.Mutex
	seq     int
	clients map[string]client.AdminClient
	samls   map[string]client.AdminSAMLApp
	scopes  map[string]client.AdminClientScope
	roles   map[string]client.AdminRole
	hooks   map[string]client.AdminWebhook
	users   map[string]client.AdminUser
}

func newMockServer(t *testing.T, wantKey string) (*httptest.Server, *mockState) {
	t.Helper()
	st := &mockState{
		clients: make(map[string]client.AdminClient),
		samls:   make(map[string]client.AdminSAMLApp),
		scopes:  make(map[string]client.AdminClientScope),
		roles:   make(map[string]client.AdminRole),
		hooks:   make(map[string]client.AdminWebhook),
		users:   make(map[string]client.AdminUser),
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
