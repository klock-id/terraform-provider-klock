package provider

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

var (
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	slugPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	samlSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$`)
	orgSlugPattern  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	domainPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	emailPattern    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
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
		description: "Must be an HTTPS URL",
		fn: func(s string) error {
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
				return fmt.Errorf("%s must be an HTTPS URL without credentials or fragments", what)
			}
			return nil
		},
	}
}

func validateOptionalHTTPSURLString(what string) validator.String {
	return stringValidatorFunc{
		description: "Must be an empty string or an HTTPS URL",
		fn: func(s string) error {
			if s == "" {
				return nil
			}
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
				return fmt.Errorf("%s must be an HTTPS URL without credentials or fragments", what)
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
