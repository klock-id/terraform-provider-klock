package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ErrNotFound is returned when a requested resource does not exist.
var ErrNotFound = errors.New("klock: resource not found")

const (
	maxResponseBytes = 4 << 20
	maxAttempts      = 3
)

// Config configures the Klock Admin REST client.
type Config struct {
	Endpoint   string
	APIKey     string
	UserAgent  string
	HTTPClient *http.Client
}

// Client communicates with the Klock Admin API using a tenant API key.
type Client struct {
	endpoint   string
	apiKey     string
	userAgent  string
	httpClient *http.Client
	brokerMu   sync.Map
}

// APIError represents a structured error response returned by Klock.
type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	TraceID    string `json:"traceId"`
	Body       string `json:"-"`
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = e.Body
	}
	var b strings.Builder
	if msg != "" {
		if e.Code != "" {
			fmt.Fprintf(&b, "klock API error (%d %s): %s", e.StatusCode, e.Code, msg)
		} else {
			fmt.Fprintf(&b, "klock API error (%d): %s", e.StatusCode, msg)
		}
	} else {
		fmt.Fprintf(&b, "klock API error (%d)", e.StatusCode)
	}
	if e.TraceID != "" {
		fmt.Fprintf(&b, " (trace %s)", e.TraceID)
	}
	return b.String()
}

// IsNotFound reports whether the error is a 404 or ErrNotFound sentinel.
func (e *APIError) IsNotFound() bool {
	return e != nil && e.StatusCode == http.StatusNotFound
}

// IsNotFound reports whether err represents a missing resource.
func IsNotFound(err error) bool {
	if errors.Is(err, ErrNotFound) {
		return true
	}
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.IsNotFound()
}

// New constructs a validated Klock Admin API client.
func New(cfg Config) (*Client, error) {
	endpoint, err := ValidateEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("klock: api_key must not be empty")
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = "terraform-provider-klock/dev"
	}
	var hc *http.Client
	if cfg.HTTPClient != nil {
		clone := *cfg.HTTPClient
		hc = &clone
	} else {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{
		endpoint:   endpoint,
		apiKey:     apiKey,
		userAgent:  ua,
		httpClient: hc,
	}, nil
}

// ValidateEndpoint validates and normalizes a Klock base endpoint URL.
// It requires https (or http for loopback hosts) without userinfo, query,
// fragment, control characters, or dot path segments.
func ValidateEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("klock: endpoint must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("klock: invalid endpoint URL: %w", err)
	}
	if u.Opaque != "" {
		return "", errors.New("klock: endpoint must be an absolute URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("klock: endpoint must use https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("klock: endpoint must include a host")
	}
	if u.User != nil {
		return "", errors.New("klock: endpoint must not include userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errors.New("klock: endpoint must not include a query string")
	}
	if u.Fragment != "" {
		return "", errors.New("klock: endpoint must not include a fragment")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", errors.New("klock: endpoint must use https (http is only allowed for loopback hosts)")
	}
	if strings.ContainsAny(u.Path, "\\\x00\r\n\t") {
		return "", errors.New("klock: endpoint path contains invalid characters")
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("klock: endpoint path must not contain dot segments")
		}
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var payload []byte
	if in != nil {
		var err error
		payload, err = json.Marshal(in)
		if err != nil {
			return fmt.Errorf("klock: marshal request: %w", err)
		}
	}

	for attempt := 0; ; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, body)
		if err != nil {
			return fmt.Errorf("klock: build request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("X-Klock-SDK", c.userAgent)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt < maxAttempts-1 && retryableMethod(method) && ctx.Err() == nil {
				if sleepErr := sleepContext(ctx, retryDelay(attempt, "")); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("klock: request %s %s: %w", method, path, err)
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			if attempt < maxAttempts-1 && retryableMethod(method) && ctx.Err() == nil {
				if sleepErr := sleepContext(ctx, retryDelay(attempt, "")); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("klock: read response %s %s: %w", method, path, readErr)
		}
		if len(raw) > maxResponseBytes {
			return fmt.Errorf("klock: response %s %s exceeds %d bytes", method, path, maxResponseBytes)
		}

		hasIdempotencyKey := strings.TrimSpace(req.Header.Get("Idempotency-Key")) != ""
		if shouldRetryStatus(resp.StatusCode, method, hasIdempotencyKey) && attempt < maxAttempts-1 {
			if sleepErr := sleepContext(ctx, retryDelay(attempt, resp.Header.Get("Retry-After"))); sleepErr != nil {
				return sleepErr
			}
			continue
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return fmt.Errorf("klock: unexpected redirect (%d) for %s %s", resp.StatusCode, method, path)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return parseAPIError(resp.StatusCode, raw, resp.Header)
		}

		if out != nil {
			if len(bytes.TrimSpace(raw)) == 0 {
				return fmt.Errorf("klock: empty response body for %s %s", method, path)
			}
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("klock: decode response %s %s: %w", method, path, err)
			}
		}
		return nil
	}
}

func retryableMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func shouldRetryStatus(status int, method string, hasIdempotencyKey bool) bool {
	switch status {
	case http.StatusTooManyRequests:
		return retryableMethod(method) || hasIdempotencyKey
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return retryableMethod(method)
	default:
		return false
	}
}

func retryDelay(attempt int, retryAfter string) time.Duration {
	if trimmed := strings.TrimSpace(retryAfter); trimmed != "" {
		if seconds, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			if seconds == 0 {
				return 0
			}
			if seconds > 0 {
				if seconds >= 5 {
					return 5 * time.Second
				}
				return time.Duration(seconds) * time.Second
			}
		} else if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(trimmed, "-") {
			return 5 * time.Second
		}
		if t, err := http.ParseTime(trimmed); err == nil {
			delay := time.Until(t)
			if delay < 0 {
				return 0
			}
			if delay > 5*time.Second {
				return 5 * time.Second
			}
			return delay
		}
	}
	delay := 200 * time.Millisecond << attempt
	if delay > 2*time.Second {
		delay = 2 * time.Second
	}
	return delay
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

var (
	bearerTokenPattern = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*`)
	klkTokenPattern    = regexp.MustCompile(`\bklk_[A-Za-z0-9_-]+`)
	jsonSecretPattern  = regexp.MustCompile(`(?i)"(secret|clientSecret|client_secret|token|apiKey|api_key|password|smtpPassword|smtp_password|authToken|auth_token|signingSecret|signing_secret|botSecret|bot_secret|preTokenWebhookSecret|pre_token_webhook_secret|smsTwilioAuthToken|sms_twilio_auth_token|smsWebhookSecret|sms_webhook_secret|authorization|id_token|access_token|refresh_token)"\s*:\s*"(?:[^"\\]|\\.)*"`)
)

func sanitizeErrorText(s string) string {
	s = bearerTokenPattern.ReplaceAllString(s, "Bearer [REDACTED]")
	s = klkTokenPattern.ReplaceAllString(s, "[REDACTED]")
	s = jsonSecretPattern.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func parseAPIError(status int, raw []byte, header http.Header) *APIError {
	apiErr := &APIError{StatusCode: status}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, apiErr); err != nil || (apiErr.Code == "" && apiErr.Message == "") {
			apiErr.Body = truncateUTF8(sanitizeErrorText(string(trimmed)), 512)
		}
		if apiErr.Message != "" {
			apiErr.Message = truncateUTF8(sanitizeErrorText(apiErr.Message), 512)
		}
		if apiErr.Code != "" {
			apiErr.Code = truncateUTF8(sanitizeErrorText(apiErr.Code), 128)
		}
	}
	if apiErr.TraceID == "" {
		for _, name := range []string{"X-Trace-Id", "X-Request-Id", "X-Klock-Trace-Id"} {
			if value := strings.TrimSpace(header.Get(name)); value != "" {
				apiErr.TraceID = value
				break
			}
		}
	}
	if apiErr.TraceID != "" {
		apiErr.TraceID = truncateUTF8(sanitizeErrorText(apiErr.TraceID), 128)
	}
	return apiErr
}
