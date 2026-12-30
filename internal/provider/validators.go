package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	uuidPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	slugPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	samlSlugPattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$`)
	orgSlugPattern   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	domainPattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	emailPattern     = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	clientIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	eventTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$`)
)

type stringValidatorFunc struct {
	description string
	fn          func(string) error
}

func (v stringValidatorFunc) Description(_ context.Context) string { return v.description }
func (v stringValidatorFunc) MarkdownDescription(_ context.Context) string {
	return v.description
}
func (v stringValidatorFunc) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := v.fn(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
	}
}

func validateImportID(what, id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\\x00\r\n\t") {
		return fmt.Errorf("invalid %s %q: must be a non-empty single path segment", what, id)
	}
	return nil
}

func validateImportUUID(what, id string) error {
	if err := validateImportID(what, id); err != nil {
		return err
	}
	if !uuidPattern.MatchString(id) {
		return fmt.Errorf("invalid %s %q: must be a valid lowercase UUID", what, id)
	}
	return nil
}

func validateSingletonImportID(canonicalID, id string) error {
	switch id {
	case canonicalID, "default", "tenant":
		return nil
	default:
		return fmt.Errorf("invalid singleton import ID %q: use %q, \"default\", or \"tenant\"", id, canonicalID)
	}
}

func validateNonEmptyString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be a non-empty " + what,
		fn: func(s string) error {
			if strings.TrimSpace(s) == "" {
				return fmt.Errorf("%s must not be empty", what)
			}
			return nil
		},
	}
}

func validateUUIDString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be a lowercase UUID",
		fn: func(s string) error {
			if !uuidPattern.MatchString(s) {
				return fmt.Errorf("%s must be a valid lowercase UUID", what)
			}
			return nil
		},
	}
}

func validateSlugString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be a slug",
		fn: func(s string) error {
			if !slugPattern.MatchString(s) {
				return fmt.Errorf("%s must be 1-64 letters, digits, hyphens, or underscores", what)
			}
			return nil
		},
	}
}

func validateSAMLSlugString() validator.String {
	return stringValidatorFunc{
		description: "Must be a lowercase SAML app slug (1-48 lowercase letters, digits, or hyphens)",
		fn: func(s string) error {
			if !samlSlugPattern.MatchString(s) {
				return fmt.Errorf("slug must be 1-48 lowercase letters, digits, or hyphens, starting and ending with a letter or digit")
			}
			return nil
		},
	}
}

func validateOrgSlugString() validator.String {
	return stringValidatorFunc{
		description: "Must be a lowercase organization slug",
		fn: func(s string) error {
			if !orgSlugPattern.MatchString(s) {
				return fmt.Errorf("slug must be lowercase letters, numbers, and single hyphens")
			}
			return nil
		},
	}
}

func validateDomainValue(s string) error {
	if s != strings.ToLower(s) || len(s) > 253 || !domainPattern.MatchString(s) {
		return fmt.Errorf("domain must be a valid lowercase DNS domain (<= 253 chars) such as acmecorp.com")
	}
	return nil
}

func validateDomainString() validator.String {
	return stringValidatorFunc{
		description: "Must be a valid lowercase DNS domain",
		fn:          validateDomainValue,
	}
}

func validateEmailString() validator.String {
	return stringValidatorFunc{
		description: "Must be a valid lowercase email address",
		fn: func(s string) error {
			if s != strings.ToLower(s) {
				return fmt.Errorf("email must be lowercase")
			}
			if !emailPattern.MatchString(s) {
				return fmt.Errorf("email must be a valid email address")
			}
			return nil
		},
	}
}

func validateClientIDString() validator.String {
	return stringValidatorFunc{
		description: "Must be a valid OAuth2 client_id",
		fn: func(s string) error {
			if !clientIDPattern.MatchString(s) {
				return fmt.Errorf("client_id must be 1-128 letters, digits, dots, underscores, or hyphens")
			}
			return nil
		},
	}
}

func validateEndpointString() validator.String {
	return stringValidatorFunc{
		description: "Must be an HTTPS endpoint URL (http allowed only for loopback)",
		fn: func(s string) error {
			_, err := client.ValidateEndpoint(s)
			return err
		},
	}
}

func validateHTTPSURLString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be an HTTPS URL without credentials, query strings, or fragments",
		fn: func(s string) error {
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
				return fmt.Errorf("%s must be an HTTPS URL without credentials, query strings, or fragments", what)
			}
			return nil
		},
	}
}

func validateOptionalHTTPSURLString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string or an HTTPS URL without credentials, query strings, or fragments",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
				return fmt.Errorf("%s must be an HTTPS URL without credentials, query strings, or fragments", what)
			}
			return nil
		},
	}
}

func validateRedirectURIValue(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("redirect URI must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "*#\\ ") {
		return fmt.Errorf("redirect URI %q must be an exact HTTPS or loopback HTTP URL without credentials, fragments, wildcards, or spaces", raw)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("code") || q.Has("state") || q.Has("error") || q.Has("iss") {
		return fmt.Errorf("redirect URI %q must not contain reserved OAuth response query parameters (code, state, error, iss)", raw)
	}
	host := u.Hostname()
	if u.Scheme == "https" || (u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")) {
		return nil
	}
	return fmt.Errorf("redirect URI %q must use https (http is only allowed for loopback hosts)", raw)
}

func validateRedirectURIList() validator.List {
	return listValidatorFunc{
		description: "Must contain exact HTTPS or loopback HTTP redirect URIs without fragments, wildcards, or reserved OAuth query parameters",
		fn: func(vals []string) error {
			for _, v := range vals {
				if err := validateRedirectURIValue(v); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func validateOptionalJWKSURIString() validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string or an HTTPS (or loopback HTTP) JWKS URI without credentials, fragments, or wildcards",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			if err := validateRedirectURIValue(s); err != nil {
				return fmt.Errorf("jwks_uri must be an HTTPS or loopback HTTP URL without credentials, fragments, or wildcards")
			}
			return nil
		},
	}
}

func validateOptionalJWKSJSONString() validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string or a valid public JSON Web Key Set (JWKS) containing a non-empty keys array without private key parameters",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			var doc struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal([]byte(s), &doc); err != nil {
				return fmt.Errorf("jwks_json must be valid JSON: %w", err)
			}
			if len(doc.Keys) == 0 {
				return fmt.Errorf("jwks_json must contain a non-empty \"keys\" array")
			}
			for i, key := range doc.Keys {
				if len(key) == 0 {
					return fmt.Errorf("jwks_json key at index %d must be a non-empty JSON object", i)
				}
				for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
					if _, hasPriv := key[priv]; hasPriv {
						return fmt.Errorf("jwks_json key at index %d must contain only public key material (disallowed private parameter %q)", i, priv)
					}
				}
			}
			return nil
		},
	}
}

func validateOptionalLaunchURLString() validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string or an HTTPS URL (or http://localhost / http://127.0.0.1) without credentials, spaces, or wildcards",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			if strings.ContainsFunc(s, func(r rune) bool {
				return r == ';' || r == '*' || r == '\'' || r >= 0x7f || unicode.IsSpace(r) || unicode.IsControl(r)
			}) {
				return fmt.Errorf("launch_url contains invalid characters")
			}
			u, err := url.Parse(s)
			if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsRune(u.Host, ',') {
				return fmt.Errorf("launch_url must be an https:// URL (or http://localhost) without credentials or fragments")
			}
			if u.Scheme == "https" {
				return nil
			}
			if u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1") {
				return nil
			}
			return fmt.Errorf("launch_url must use https:// (or http://localhost)")
		},
	}
}

func validateOptionalLogoURLString() validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string, a PNG data URL (data:image/png;base64,...), or an HTTPS URL",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			const pngPrefix = "data:image/png;base64,"
			if strings.HasPrefix(s, pngPrefix) {
				encoded := strings.TrimPrefix(s, pngPrefix)
				if encoded == "" || strings.ContainsAny(encoded, "\r\n \t") {
					return fmt.Errorf("logo_url PNG data URL must contain non-empty base64 without whitespace")
				}
				if _, err := base64.StdEncoding.DecodeString(encoded); err != nil {
					return fmt.Errorf("logo_url PNG data URL contains invalid base64: %w", err)
				}
				return nil
			}
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsFunc(s, func(r rune) bool {
				return unicode.IsSpace(r) || unicode.IsControl(r)
			}) {
				return fmt.Errorf("logo_url must be an https:// URL or a data:image/png;base64,... PNG data URL")
			}
			return nil
		},
	}
}

func validateTokenElement(what, v string) error {
	if v == "" || strings.IndexFunc(v, unicode.IsSpace) >= 0 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s values must be non-empty and contain no whitespace or control characters", what)
	}
	return nil
}

func validateTokenStringsList(what string, allowEmpty bool) validator.List {
	return listValidatorFunc{
		description: "Must contain non-empty " + what + " strings without whitespace or control characters",
		fn: func(vals []string) error {
			if !allowEmpty && len(vals) == 0 {
				return fmt.Errorf("%s must contain at least one value", what)
			}
			for _, v := range vals {
				if err := validateTokenElement(what, v); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func validateWebhookEventTypesList() validator.List {
	return listValidatorFunc{
		description: "Must contain unique lowercase dot-separated event names, or [\"*\"] alone",
		fn: func(vals []string) error {
			if len(vals) == 0 {
				return fmt.Errorf("event_types must contain at least one event name or \"*\"")
			}
			seen := make(map[string]bool, len(vals))
			for _, name := range vals {
				if name == "*" {
					if len(vals) > 1 {
						return fmt.Errorf("event_types cannot combine \"*\" with other event names")
					}
					return nil
				}
				if !eventTypePattern.MatchString(name) {
					return fmt.Errorf("invalid event_type %q: must be lowercase letters, digits, hyphens, underscores, and dots (or \"*\" alone)", name)
				}
				if seen[name] {
					return fmt.Errorf("duplicate event_type %q: event names must be unique", name)
				}
				seen[name] = true
			}
			return nil
		},
	}
}

func validateTokenStringsSet(what string, allowEmpty bool) validator.Set {
	return setValidatorFunc{
		description: "Must contain non-empty " + what + " strings without whitespace or control characters",
		fn: func(vals []string) error {
			if !allowEmpty && len(vals) == 0 {
				return fmt.Errorf("%s must contain at least one value", what)
			}
			for _, v := range vals {
				if err := validateTokenElement(what, v); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func validateDomainSet() validator.Set {
	return setValidatorFunc{
		description: "Must contain valid lowercase DNS domains",
		fn: func(vals []string) error {
			for _, v := range vals {
				if err := validateDomainValue(v); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func validateNoTrailingSlash(what string) validator.String {
	return stringValidatorFunc{
		description: "Must not end with a trailing slash",
		fn: func(s string) error {
			if strings.HasSuffix(s, "/") {
				return fmt.Errorf("%s must not end with a trailing '/'", what)
			}
			return nil
		},
	}
}

func validateRFC3339String() validator.String {
	return stringValidatorFunc{
		description: "Must be an RFC3339 timestamp without fractional seconds",
		fn: func(s string) error {
			parsed, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return fmt.Errorf("value must be an RFC3339 timestamp such as 2026-01-02T15:04:05Z")
			}
			if !parsed.Truncate(time.Second).Equal(parsed) {
				return fmt.Errorf("value must not include fractional seconds (use whole-second RFC3339 such as 2026-01-02T15:04:05Z)")
			}
			return nil
		},
	}
}

func validateOneOfString(what string, allowed ...string) validator.String {
	return stringValidatorFunc{
		description: "Must be one of " + strings.Join(allowed, ", "),
		fn: func(s string) error {
			for _, a := range allowed {
				if s == a {
					return nil
				}
			}
			return fmt.Errorf("%s must be one of: %s", what, strings.Join(allowed, ", "))
		},
	}
}

func validateStringListNonEmpty(what string) validator.List {
	return listValidatorFunc{
		description: "Must contain at least one " + what,
		fn: func(vals []string) error {
			if len(vals) == 0 {
				return fmt.Errorf("%s must contain at least one value", what)
			}
			for _, v := range vals {
				if strings.TrimSpace(v) == "" {
					return fmt.Errorf("%s must not contain empty values", what)
				}
			}
			return nil
		},
	}
}

type listValidatorFunc struct {
	description string
	fn          func([]string) error
}

func (v listValidatorFunc) Description(_ context.Context) string { return v.description }
func (v listValidatorFunc) MarkdownDescription(_ context.Context) string {
	return v.description
}
func (v listValidatorFunc) ValidateList(ctx context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var elems []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &elems, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if len(elems) == 0 {
		if err := v.fn([]string{}); err != nil {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
		}
		return
	}
	known := make([]string, 0, len(elems))
	hasUnknown := false
	for _, e := range elems {
		if e.IsUnknown() {
			hasUnknown = true
			continue
		}
		if e.IsNull() {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", "list must not contain null values")
			return
		}
		known = append(known, e.ValueString())
	}
	if hasUnknown {
		for _, val := range known {
			if err := v.fn([]string{val}); err != nil {
				resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
				return
			}
		}
		return
	}
	if err := v.fn(known); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
	}
}

type setValidatorFunc struct {
	description string
	fn          func([]string) error
}

func (v setValidatorFunc) Description(_ context.Context) string         { return v.description }
func (v setValidatorFunc) MarkdownDescription(_ context.Context) string { return v.description }
func (v setValidatorFunc) ValidateSet(ctx context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var elems []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &elems, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if len(elems) == 0 {
		if err := v.fn([]string{}); err != nil {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
		}
		return
	}
	known := make([]string, 0, len(elems))
	hasUnknown := false
	for _, e := range elems {
		if e.IsUnknown() {
			hasUnknown = true
			continue
		}
		if e.IsNull() {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", "set must not contain null values")
			return
		}
		known = append(known, e.ValueString())
	}
	if hasUnknown {
		for _, val := range known {
			if err := v.fn([]string{val}); err != nil {
				resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
				return
			}
		}
		return
	}
	if err := v.fn(known); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
	}
}

type mapKeysValidatorFunc struct {
	description string
	fn          func(string) error
}

func (v mapKeysValidatorFunc) Description(_ context.Context) string         { return v.description }
func (v mapKeysValidatorFunc) MarkdownDescription(_ context.Context) string { return v.description }
func (v mapKeysValidatorFunc) ValidateMap(_ context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(req.ConfigValue.Elements())) {
		if err := v.fn(key); err != nil {
			resp.Diagnostics.AddAttributeError(req.Path.AtMapKey(key), "Invalid map key", err.Error())
		}
	}
}
