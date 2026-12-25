package slack

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIBaseURL  = "https://slack.com"
	maxTimestampSkew   = 5 * time.Minute
	maxResponseBytes   = 64 * 1024
	signatureVersionV0 = "v0"
)

var (
	ErrInvalidSignature = errors.New("invalid slack webhook signature")
	ErrStaleTimestamp   = errors.New("stale or invalid slack webhook timestamp")
	errRedirectBlocked  = errors.New("redirects are disabled for authenticated Slack API requests")
	errSSRFBlocked      = errors.New("connection to private or non-public IP address blocked")
)

// APIError classifies Slack Web API failures so River retries transient 5xx/429/network
// errors and cancels permanent 4xx auth/config errors.
type APIError struct {
	StatusCode int
	SlackCode  string
	Retryable  bool
	Message    string
}

func (e *APIError) Error() string {
	if e.SlackCode != "" {
		return fmt.Sprintf("slack api error (status=%d, code=%s, retryable=%t): %s", e.StatusCode, e.SlackCode, e.Retryable, e.Message)
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("slack api error (status=%d, retryable=%t): %s", e.StatusCode, e.Retryable, e.Message)
	}
	return fmt.Sprintf("slack api error (retryable=%t): %s", e.Retryable, e.Message)
}

// IsRetryable reports whether err is transient and should be retried by River.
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

// ValidateAPIBaseURL enforces HTTPS and public Slack host binding so bot tokens
// are never sent in cleartext or redirected to arbitrary SSRF targets (CWE-319 / CWE-918).
// Loopback http:// is permitted only when allowInsecureLoopback is explicitly enabled in tests.
func ValidateAPIBaseURL(rawURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil // defaults to https://slack.com
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid slack base_url: %w", err)
	}
	if parsed.User != nil {
		return errors.New("slack base_url must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("slack base_url must not contain query parameters or fragments")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return errors.New("slack base_url must include a host")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		if !allowInsecureLoopback && !isAllowedSlackHost(host) {
			return fmt.Errorf("refusing untrusted slack base_url host %q (must be slack.com or *.slack.com)", host)
		}
		return nil
	case "http":
		if allowInsecureLoopback && isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing non-HTTPS slack base_url %q (cleartext credential transmission is forbidden)", trimmed)
	default:
		return fmt.Errorf("unsupported slack base_url scheme %q (expected https)", parsed.Scheme)
	}
}

func isAllowedSlackHost(host string) bool {
	return host == "slack.com" || strings.HasSuffix(host, ".slack.com")
}

// VerifySignature validates Slack's v0 HMAC-SHA256 signature and ±5 minute replay window
// against the exact raw HTTP request body bytes BEFORE parsing form/JSON (Invariant #19).
func VerifySignature(signingSecret, timestampHeader, signatureHeader string, rawBody []byte, now time.Time) error {
	secret := strings.TrimSpace(signingSecret)
	if secret == "" {
		return ErrInvalidSignature
	}
	tsStr := strings.TrimSpace(timestampHeader)
	sigStr := strings.TrimSpace(signatureHeader)
	if tsStr == "" || sigStr == "" {
		return ErrInvalidSignature
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsSec <= 0 {
		return ErrStaleTimestamp
	}
	skew := math.Abs(now.UTC().Sub(time.Unix(tsSec, 0).UTC()).Seconds())
	if skew > maxTimestampSkew.Seconds() {
		return ErrStaleTimestamp
	}
	if !strings.HasPrefix(sigStr, signatureVersionV0+"=") {
		return ErrInvalidSignature
	}
	providedHex := strings.TrimPrefix(sigStr, signatureVersionV0+"=")
	providedBytes, err := hex.DecodeString(providedHex)
	if err != nil || len(providedBytes) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signatureVersionV0))
	mac.Write([]byte(":"))
	mac.Write([]byte(tsStr))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	expected := mac.Sum(nil)

	if !hmac.Equal(providedBytes, expected) {
		return ErrInvalidSignature
	}
	return nil
}

// ClientConfig configures the Slack Web API HTTP client.
type ClientConfig struct {
	BaseURL               string
	BotToken              string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
}

// Client sends interactive Block Kit cards via Slack's Web API.
type Client struct {
	baseURL    string
	botToken   string
	httpClient *http.Client
}

// NewClient constructs a validated Slack Web API client.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	if err := ValidateAPIBaseURL(baseURL, cfg.AllowInsecureLoopback); err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.BotToken)
	if token == "" {
		return nil, errors.New("slack bot_token is required")
	}
	return &Client{
		baseURL:    baseURL,
		botToken:   token,
		httpClient: newSafeHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
	}, nil
}

// PostMessageRequest describes a chat.postMessage call.
type PostMessageRequest struct {
	Channel string           `json:"channel"`
	Text    string           `json:"text"`
	Blocks  []map[string]any `json:"blocks,omitempty"`
}

// PostMessageResponse captures Slack's chat.postMessage response.
type PostMessageResponse struct {
	OK      bool   `json:"ok"`
	Channel string `json:"channel"`
	TS      string `json:"ts"`
	Error   string `json:"error,omitempty"`
}

// AuthTestResponse captures Slack's auth.test workspace ownership verification response.
type AuthTestResponse struct {
	OK     bool   `json:"ok"`
	TeamID string `json:"team_id"`
	Team   string `json:"team"`
	UserID string `json:"user_id"`
	BotID  string `json:"bot_id"`
	Error  string `json:"error,omitempty"`
}

// AuthTest verifies that the configured bot token is valid and returns the provider-authoritative
// Slack workspace team_id (CWE-862: prevents claiming another org's Slack workspace ID).
func (c *Client) AuthTest(ctx context.Context) (AuthTestResponse, error) {
	endpoint := c.baseURL + "/api/auth.test"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return AuthTestResponse{}, fmt.Errorf("build slack auth.test request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.botToken)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, errRedirectBlocked) {
			return AuthTestResponse{}, &APIError{Retryable: false, Message: "slack outbound redirect blocked"}
		}
		if errors.Is(err, errSSRFBlocked) {
			return AuthTestResponse{}, &APIError{Retryable: false, Message: "slack outbound connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) {
			return AuthTestResponse{}, &APIError{Retryable: false, Message: "slack request canceled"}
		}
		return AuthTestResponse{}, &APIError{Retryable: true, Message: "slack auth.test transport request failed"}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return AuthTestResponse{}, &APIError{StatusCode: resp.StatusCode, Retryable: true, Message: fmt.Sprintf("slack HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return AuthTestResponse{}, &APIError{StatusCode: resp.StatusCode, Retryable: false, Message: fmt.Sprintf("slack HTTP %d", resp.StatusCode)}
	}
	var parsed AuthTestResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return AuthTestResponse{}, &APIError{StatusCode: resp.StatusCode, Retryable: true, Message: "invalid JSON response from Slack auth.test"}
	}
	if !parsed.OK || strings.TrimSpace(parsed.TeamID) == "" {
		return parsed, &APIError{
			StatusCode: resp.StatusCode,
			SlackCode:  parsed.Error,
			Retryable:  false,
			Message:    "slack auth.test failed to verify workspace ownership",
		}
	}
	parsed.TeamID = strings.TrimSpace(parsed.TeamID)
	return parsed, nil
}

// PostMessage sends a Block Kit card to a Slack channel strictly outside any DB transaction.
func (c *Client) PostMessage(ctx context.Context, req PostMessageRequest) (PostMessageResponse, error) {
	if strings.TrimSpace(req.Channel) == "" {
		return PostMessageResponse{}, &APIError{Retryable: false, Message: "slack channel is required"}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return PostMessageResponse{}, fmt.Errorf("marshal slack message: %w", err)
	}
	endpoint := c.baseURL + "/api/chat.postMessage"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return PostMessageResponse{}, fmt.Errorf("build slack request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	httpReq.Header.Set("Authorization", "Bearer "+c.botToken)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, errRedirectBlocked) {
			return PostMessageResponse{}, &APIError{
				Retryable: false,
				Message:   "slack outbound redirect blocked",
			}
		}
		if errors.Is(err, errSSRFBlocked) {
			return PostMessageResponse{}, &APIError{
				Retryable: false,
				Message:   "slack outbound connection to non-public IP blocked",
			}
		}
		if errors.Is(err, context.Canceled) {
			return PostMessageResponse{}, &APIError{
				Retryable: false,
				Message:   "slack request canceled",
			}
		}
		return PostMessageResponse{}, &APIError{
			Retryable: true,
			Message:   "slack transport request failed",
		}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return PostMessageResponse{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    fmt.Sprintf("slack HTTP %d", resp.StatusCode),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PostMessageResponse{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    fmt.Sprintf("slack HTTP %d", resp.StatusCode),
		}
	}

	var parsed PostMessageResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return PostMessageResponse{}, &APIError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    "invalid JSON response from Slack API",
		}
	}
	if !parsed.OK {
		retryable := parsed.Error == "ratelimited" || parsed.Error == "internal_error" || parsed.Error == "service_unavailable" || parsed.Error == "fatal_error"
		return parsed, &APIError{
			StatusCode: resp.StatusCode,
			SlackCode:  parsed.Error,
			Retryable:  retryable,
			Message:    "slack returned ok=false",
		}
	}
	return parsed, nil
}

func newSafeHTTPClient(base *http.Client, allowLoopback bool) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	}
	if cloned.Timeout == 0 {
		cloned.Timeout = 10 * time.Second
	}
	// Always block redirects before any caller-provided CheckRedirect so Bearer tokens never leak.
	cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errRedirectBlocked
	}
	if !allowLoopback && cloned.Transport == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		// Disable implicit environment proxy inheritance so dialPublicOnly enforces destination IPs
		// directly rather than validating a proxy host. Deployments requiring an egress proxy must
		// supply a custom HTTPClient.Transport with proxy-enforced destination policy.
		tr.Proxy = nil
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

func isPublicUnicastIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 as well.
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
