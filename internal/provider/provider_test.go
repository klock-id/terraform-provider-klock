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
	mu      sync.Mutex
	seq     int
	clients map[string]client.AdminClient
	samls   map[string]client.AdminSAMLApp
	scopes  map[string]client.AdminClientScope
	roles   map[string]client.AdminRole
	hooks   map[string]client.AdminWebhook
	users   map[string]client.AdminUser
}

func startMockKlock(t *testing.T) *httptest.Server {
	t.Helper()
	st := &mockAPI{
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
