package jira

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const maxResponseBytes = 64 * 1024

var (
	ErrInvalidWebhookSignature = errors.New("invalid jira webhook HMAC signature")
	errRedirectBlocked         = errors.New("redirects are disabled for authenticated Jira API requests")
	errSSRFBlocked             = errors.New("connection to private or non-public IP address blocked")
)

// APIError classifies Jira REST API failures so River retries transient 5xx/429/network
// errors and cancels permanent 4xx configuration/auth errors.
type APIError struct {
	StatusCode int
	Retryable  bool
	Message    string
}

func (e *APIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("jira api error (status=%d, retryable=%t): %s", e.StatusCode, e.Retryable, e.Message)
	}
	return fmt.Sprintf("jira api error (retryable=%t): %s", e.Retryable, e.Message)
}

// IsRetryable reports whether err is a transient Jira/network error that River should retry.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Retryable
	}
	return true
}

// ValidateBaseURL requires an explicit public HTTPS Jira site URL (e.g. https://acme.atlassian.net)
// so Basic/Bearer API tokens are never transmitted in cleartext or directed to internal SSRF targets
// (Invariant #23 / CWE-319 / CWE-918). Loopback http:// is permitted ONLY in tests.
func ValidateBaseURL(rawURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("jira base_url is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid jira base_url: %w", err)
	}
	if parsed.User != nil {
		return errors.New("jira base_url must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("jira base_url must not contain query parameters or fragments")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return errors.New("jira base_url must include a host")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		if !allowInsecureLoopback && isDisallowedPublicHost(host) {
			return fmt.Errorf("refusing internal or non-public jira base_url host %q", host)
		}
		return nil
	case "http":
		if allowInsecureLoopback && isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing non-HTTPS jira base_url %q (cleartext credential transmission is forbidden)", trimmed)
	default:
		return fmt.Errorf("unsupported jira base_url scheme %q (expected https)", parsed.Scheme)
	}
}

// VerifyWebhookSignature validates HMAC-SHA256 against the exact raw webhook body bytes
// BEFORE JSON parsing (Invariant #19). Accepts "sha256=<hex>" or raw 64-char hex.
func VerifyWebhookSignature(secret string, signatureHeader string, rawBody []byte) error {
	sec := strings.TrimSpace(secret)
	sig := strings.TrimSpace(signatureHeader)
	if sec == "" || sig == "" {
		return ErrInvalidWebhookSignature
	}
	sig = strings.TrimPrefix(strings.ToLower(sig), "sha256=")
	provided, err := hex.DecodeString(sig)
	if err != nil || len(provided) != sha256.Size {
		return ErrInvalidWebhookSignature
	}
	mac := hmac.New(sha256.New, []byte(sec))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	if !hmac.Equal(provided, expected) {
		return ErrInvalidWebhookSignature
	}
	return nil
}

// ClientConfig configures a per-tenant Jira REST API v3 client.
type ClientConfig struct {
	BaseURL               string
	Email                 string
	APIToken              string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
}

// Client interacts with a single tenant's Jira Cloud / Server site.
type Client struct {
	baseURL    string
	authHeader string
	httpClient *http.Client
}

// NewClient constructs a validated Jira REST client.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if err := ValidateBaseURL(baseURL, cfg.AllowInsecureLoopback); err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.APIToken)
	if token == "" {
		return nil, errors.New("jira api_token is required")
	}
	email := strings.TrimSpace(cfg.Email)
	var authHeader string
	if email != "" {
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(email+":"+token))
	} else {
		authHeader = "Bearer " + token
	}
	return &Client{
		baseURL:    baseURL,
		authHeader: authHeader,
		httpClient: newSafeHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
	}, nil
}

// CreateIssueRequest holds core Jira ticket fields and optional tenant field_mappings.
type CreateIssueRequest struct {
	ProjectKey    string
	IssueType     string
	Summary       string
	Description   string
	FieldMappings map[string]any
	TemplateVars  map[string]string
}

// CreateIssueResult contains the created Jira issue identifiers and fallback metadata.
type CreateIssueResult struct {
	ID              string
	Key             string
	BrowseURL       string
	UsedFallback    bool
	FallbackWarning string
}

// CreateIssue creates a Jira issue via REST API v3. If tenant custom field_mappings cause
// Jira to reject the request with HTTP 400 validation errors, it automatically retries once
// with minimal core fields so quarantine tracking degrades gracefully instead of breaking.
func (c *Client) CreateIssue(ctx context.Context, req CreateIssueRequest) (CreateIssueResult, error) {
	projectKey := strings.TrimSpace(req.ProjectKey)
	if projectKey == "" {
		return CreateIssueResult{}, &APIError{Retryable: false, Message: "jira project_key is required"}
	}
	issueType := strings.TrimSpace(req.IssueType)
	if issueType == "" {
		issueType = "Bug"
	}

	minimalFields := map[string]any{
		"project":     map[string]any{"key": projectKey},
		"issuetype":   map[string]any{"name": issueType},
		"summary":     truncateString(strings.TrimSpace(req.Summary), 255),
		"description": buildADFDocument(req.Description),
	}

	if len(req.FieldMappings) == 0 {
		return c.postIssue(ctx, minimalFields, false, "")
	}

	replacer := buildTemplateReplacer(req.TemplateVars)
	mappedFields := make(map[string]any, len(minimalFields)+len(req.FieldMappings))
	for k, v := range minimalFields {
		mappedFields[k] = v
	}
	for k, v := range req.FieldMappings {
		key := strings.TrimSpace(k)
		if key == "" || isReservedCoreField(key) {
			continue
		}
		mappedFields[key] = renderTemplateValue(v, replacer)
	}

	res, err := c.postIssue(ctx, mappedFields, false, "")
	if err == nil {
		return res, nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
		// Graceful fallback: custom fields failed Jira screen/schema validation.
		// Retry once with minimal core fields only.
		return c.postIssue(ctx, minimalFields, true, apiErr.Message)
	}
	return CreateIssueResult{}, err
}

func (c *Client) postIssue(ctx context.Context, fields map[string]any, usedFallback bool, fallbackWarn string) (CreateIssueResult, error) {
	bodyBytes, err := json.Marshal(map[string]any{"fields": fields})
	if err != nil {
		return CreateIssueResult{}, fmt.Errorf("marshal jira issue: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/rest/api/3/issue", bytes.NewReader(bodyBytes))
	if err != nil {
		return CreateIssueResult{}, fmt.Errorf("build jira request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", c.authHeader)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return CreateIssueResult{}, classifyTransportError(err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return CreateIssueResult{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    summarizeJiraError(resp.StatusCode, respBody),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CreateIssueResult{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    summarizeJiraError(resp.StatusCode, respBody),
		}
	}

	var created struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal(respBody, &created); err != nil || strings.TrimSpace(created.Key) == "" {
		return CreateIssueResult{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    "unexpected jira create issue response payload",
		}
	}

	return CreateIssueResult{
		ID:              strings.TrimSpace(created.ID),
		Key:             strings.TrimSpace(created.Key),
		BrowseURL:       c.baseURL + "/browse/" + url.PathEscape(strings.TrimSpace(created.Key)),
		UsedFallback:    usedFallback,
		FallbackWarning: truncateString(fallbackWarn, 500),
	}, nil
}

// AddComment appends an ADF comment to an existing Jira issue.
func (c *Client) AddComment(ctx context.Context, issueKey string, text string) error {
	key := strings.TrimSpace(issueKey)
	if key == "" {
		return &APIError{Retryable: false, Message: "jira issue key is required"}
	}
	payload, err := json.Marshal(map[string]any{
		"body": buildADFDocument(text),
	})
	if err != nil {
		return fmt.Errorf("marshal jira comment: %w", err)
	}

	endpoint := c.baseURL + "/rest/api/3/issue/" + url.PathEscape(key) + "/comment"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build jira comment request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", c.authHeader)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return classifyTransportError(err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    summarizeJiraError(resp.StatusCode, respBody),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    summarizeJiraError(resp.StatusCode, respBody),
		}
	}
	return nil
}

func buildADFDocument(text string) map[string]any {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	content := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		content = append(content, map[string]any{
			"type": "paragraph",
			"content": []map[string]any{
				{"type": "text", "text": trimmed},
			},
		})
	}
	if len(content) == 0 {
		content = append(content, map[string]any{
			"type":    "paragraph",
			"content": []map[string]any{{"type": "text", "text": "Quarantine Platform notification."}},
		})
	}
	return map[string]any{
		"type":    "doc",
		"version": 1,
		"content": content,
	}
}

func isReservedCoreField(key string) bool {
	return strings.EqualFold(key, "project") ||
		strings.EqualFold(key, "issuetype") ||
		strings.EqualFold(key, "summary") ||
		strings.EqualFold(key, "description")
}

func buildTemplateReplacer(vars map[string]string) *strings.Replacer {
	if len(vars) == 0 {
		return strings.NewReplacer()
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		pairs = append(pairs, "{{"+k+"}}", vars[k])
	}
	return strings.NewReplacer(pairs...)
}

func renderTemplateValue(v any, replacer *strings.Replacer) any {
	switch typed := v.(type) {
	case string:
		return replacer.Replace(typed)
	case []any:
		res := make([]any, len(typed))
		for i, item := range typed {
			res[i] = renderTemplateValue(item, replacer)
		}
		return res
	case []string:
		res := make([]string, len(typed))
		for i, item := range typed {
			res[i] = replacer.Replace(item)
		}
		return res
	case map[string]any:
		res := make(map[string]any, len(typed))
		for k, item := range typed {
			res[k] = renderTemplateValue(item, replacer)
		}
		return res
	default:
		return v
	}
}

// summarizeJiraError produces deterministic, sanitized error metadata without echoing
// raw upstream error bodies or secrets into tenant-visible fields (CWE-201).
func summarizeJiraError(status int, body []byte) string {
	if status == http.StatusBadRequest {
		var parsed struct {
			Errors map[string]string `json:"errors"`
		}
		if err := json.Unmarshal(body, &parsed); err == nil && len(parsed.Errors) > 0 {
			keys := make([]string, 0, len(parsed.Errors))
			for k := range parsed.Errors {
				if trimmed := strings.TrimSpace(k); trimmed != "" {
					keys = append(keys, trimmed)
				}
			}
			sort.Strings(keys)
			if len(keys) > 0 {
				return truncateString(fmt.Sprintf("jira HTTP 400 validation error (fields: %s)", strings.Join(keys, ", ")), 300)
			}
		}
	}
	return fmt.Sprintf("jira HTTP %d", status)
}

func classifyTransportError(err error) error {
	if errors.Is(err, errRedirectBlocked) {
		return &APIError{Retryable: false, Message: "jira outbound redirect blocked"}
	}
	if errors.Is(err, errSSRFBlocked) {
		return &APIError{Retryable: false, Message: "jira outbound connection to non-public IP blocked"}
	}
	if errors.Is(err, context.Canceled) {
		return &APIError{Retryable: false, Message: "jira request canceled"}
	}
	return &APIError{Retryable: true, Message: "jira transport request failed"}
}

func truncateString(s string, maxChars int) string {
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars])
}

func newSafeHTTPClient(base *http.Client, allowLoopback bool) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	}
	if cloned.Timeout == 0 {
		cloned.Timeout = 10 * time.Second
	}
	// Always block redirects before any caller-provided CheckRedirect so Jira credentials never leak.
	cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errRedirectBlocked
	}
	if !allowLoopback && cloned.Transport == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialPublicOnly(ctx, dialer, network, addr)
		}
		cloned.Transport = tr
	}
	return &cloned
}

func dialPublicOnly(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ipAddr := range ips {
		if !isPublicUnicastIP(ipAddr.IP) {
			return nil, errSSRFBlocked
		}
	}
	if len(ips) == 0 {
		return nil, errSSRFBlocked
	}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
}

func isDisallowedPublicHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return !isPublicUnicastIP(ip)
	}
	return false
}

func isPublicUnicastIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
