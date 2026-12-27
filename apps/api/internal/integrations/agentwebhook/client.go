package agentwebhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	HeaderEvent      = "X-Quarantine-Event"
	HeaderDeliveryID = "X-Quarantine-Delivery-Id"
	HeaderTimestamp  = "X-Quarantine-Timestamp"
	HeaderSignature  = "X-Quarantine-Signature"

	signatureVersionV1 = "v1"
	maxTimestampSkew   = 5 * time.Minute
	maxResponseBytes   = 16 * 1024
	defaultHTTPTimeout = 10 * time.Second
	secretPrefix       = "whsec_"
)

var (
	ErrInvalidSignature = errors.New("invalid agent webhook signature")
	ErrStaleTimestamp   = errors.New("stale or invalid agent webhook timestamp")
	errRedirectBlocked  = errors.New("redirects are disabled for signed outbound agent webhooks")
	errSSRFBlocked      = errors.New("connection to private or non-public IP address blocked")
)

// SpecPayload describes the quarantined test spec targeted by an agent dispatch.
type SpecPayload struct {
	Suite           string `json:"suite"`
	FilePath        string `json:"file_path"`
	CanonicalName   string `json:"canonical_name"`
	VariantKey      string `json:"variant_key"`
	Status          string `json:"status"`
	EnforcementMode string `json:"enforcement_mode"`
	OwnerHandle     string `json:"owner_handle,omitempty"`
	OwnerTeam       string `json:"owner_team,omitempty"`
	ReasonSummary   string `json:"reason_summary,omitempty"`
}

// ContextPayload carries trigger-specific context (drift incident, SLA breach, or manual reason).
type ContextPayload struct {
	DriftIncidentID *uuid.UUID `json:"drift_incident_id,omitempty"`
	DriftVerdict    string     `json:"drift_verdict,omitempty"`
	DriftSummary    string     `json:"drift_summary,omitempty"`
	SLATier         int16      `json:"sla_tier,omitempty"`
	SLATargetRole   string     `json:"sla_target_role,omitempty"`
	Reason          string     `json:"reason,omitempty"`
}

// MCPPayload points the external coding agent to the MCP server and bound resource URIs.
type MCPPayload struct {
	ResourceURI   string `json:"resource_uri"`
	RepoActiveURI string `json:"repo_active_uri"`
	EndpointPath  string `json:"endpoint_path"`
}

// AgentAuthPayload carries the short-lived, single-record-scoped agent bearer token.
type AgentAuthPayload struct {
	TokenType                string    `json:"token_type"`
	AccessToken              string    `json:"access_token"`
	TokenID                  uuid.UUID `json:"token_id"`
	ExpiresAt                time.Time `json:"expires_at"`
	Scopes                   []string  `json:"scopes"`
	ScopedQuarantineRecordID uuid.UUID `json:"scoped_quarantine_record_id"`
}

// Payload is the signed JSON body delivered to external coding agent webhook endpoints.
type Payload struct {
	DeliveryID         uuid.UUID        `json:"delivery_id"`
	EventType          string           `json:"event_type"`
	OccurredAt         time.Time        `json:"occurred_at"`
	OrgID              uuid.UUID        `json:"org_id"`
	RepoID             uuid.UUID        `json:"repo_id"`
	RepoGithubFullName string           `json:"repo_github_full_name"`
	QuarantineRecordID uuid.UUID        `json:"quarantine_record_id"`
	TestSpecID         uuid.UUID        `json:"test_spec_id"`
	Spec               SpecPayload      `json:"spec"`
	Context            ContextPayload   `json:"context"`
	MCP                MCPPayload       `json:"mcp"`
	AgentAuth          AgentAuthPayload `json:"agent_auth"`
}

// DeliveryError classifies outbound webhook failures so River retries transient 5xx/429/408/network
// errors and cancels permanent 4xx/SSRF/redirect errors (Invariant #23).
type DeliveryError struct {
	StatusCode int
	Retryable  bool
	Message    string
}

func (e *DeliveryError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("agent webhook delivery failed (status=%d, retryable=%t): %s", e.StatusCode, e.Retryable, e.Message)
	}
	return fmt.Sprintf("agent webhook delivery failed (retryable=%t): %s", e.Retryable, e.Message)
}

// IsRetryable reports whether err is transient and should be retried by River.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var de *DeliveryError
	if errors.As(err, &de) {
		return de.Retryable
	}
	return true
}

// GenerateSigningSecret creates a cryptographically random 32-byte HMAC signing secret (whsec_<hex>).
func GenerateSigningSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate webhook signing secret: %w", err)
	}
	return secretPrefix + hex.EncodeToString(buf), nil
}

// Sign computes the v1 HMAC-SHA256 signature header value over v1:<timestamp>:<rawBody>.
func Sign(signingSecret string, timestamp int64, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte(signatureVersionV1))
	mac.Write([]byte(":"))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	return signatureVersionV1 + "=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature validates X-Quarantine-Signature and ±5m replay window against rawBody bytes.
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
	if !strings.HasPrefix(sigStr, signatureVersionV1+"=") {
		return ErrInvalidSignature
	}
	providedHex := strings.TrimPrefix(sigStr, signatureVersionV1+"=")
	providedBytes, err := hex.DecodeString(providedHex)
	if err != nil || len(providedBytes) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signatureVersionV1))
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

// ValidateEndpointURL enforces HTTPS and blocks private/loopback/link-local literal IPs,
// userinfo, and fragments (Invariant #23 / CWE-319 / CWE-918).
// Loopback http:// is permitted only when allowInsecureLoopback is explicitly enabled in tests.
func ValidateEndpointURL(rawURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("endpoint_url is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid endpoint_url: %w", err)
	}
	if parsed.User != nil {
		return errors.New("endpoint_url must not contain userinfo")
	}
	if parsed.Fragment != "" {
		return errors.New("endpoint_url must not contain a URL fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return errors.New("endpoint_url must include a host")
	}

	switch strings.ToLower(parsed.Scheme) {
	case "https":
		if !allowInsecureLoopback {
			if isLoopbackHost(host) || isPrivateHostnameSuffix(host) {
				return fmt.Errorf("refusing local or internal endpoint_url host %q", host)
			}
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
				if !isPublicAddr(addr) {
					return fmt.Errorf("refusing non-public IP endpoint_url host %q", host)
				}
			}
		}
		return nil
	case "http":
		if allowInsecureLoopback && isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing non-HTTPS endpoint_url %q (cleartext credential transmission is forbidden)", trimmed)
	default:
		return fmt.Errorf("unsupported endpoint_url scheme %q (expected https)", parsed.Scheme)
	}
}

// ClientConfig configures the outbound signed agent webhook HTTP client.
type ClientConfig struct {
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
}

// Client delivers HMAC-signed outbound webhooks with SSRF dial-time guards and redirect blocking.
type Client struct {
	allowLoopback bool
	httpClient    *http.Client
}

// NewClient creates a hardened outbound webhook HTTP client.
func NewClient(cfg ClientConfig) *Client {
	return &Client{
		allowLoopback: cfg.AllowInsecureLoopback,
		httpClient:    newSafeHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
	}
}

// SendRequest specifies one signed outbound webhook delivery attempt.
type SendRequest struct {
	EndpointURL   string
	SigningSecret string
	Payload       Payload
	Now           time.Time
}

// SendResponse reports the HTTP result of a successful 2xx webhook delivery.
type SendResponse struct {
	StatusCode int
}

// Send marshals Payload, signs it with HMAC-SHA256, and POSTs it to EndpointURL with zero redirects
// and dial-time SSRF protection (Invariant #23).
func (c *Client) Send(ctx context.Context, req SendRequest) (SendResponse, error) {
	if err := ValidateEndpointURL(req.EndpointURL, c.allowLoopback); err != nil {
		return SendResponse{}, &DeliveryError{Retryable: false, Message: err.Error()}
	}
	if strings.TrimSpace(req.SigningSecret) == "" {
		return SendResponse{}, &DeliveryError{Retryable: false, Message: "signing secret is empty"}
	}

	rawBody, err := json.Marshal(req.Payload)
	if err != nil {
		return SendResponse{}, &DeliveryError{Retryable: false, Message: "marshal webhook payload failed"}
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Unix()
	sig := Sign(req.SigningSecret, ts, rawBody)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.EndpointURL, bytes.NewReader(rawBody))
	if err != nil {
		return SendResponse{}, &DeliveryError{Retryable: false, Message: "build outbound webhook request failed"}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "quarantine-platform-webhook/1.0")
	httpReq.Header.Set(HeaderEvent, req.Payload.EventType)
	httpReq.Header.Set(HeaderDeliveryID, req.Payload.DeliveryID.String())
	httpReq.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	httpReq.Header.Set(HeaderSignature, sig)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, errRedirectBlocked) {
			return SendResponse{}, &DeliveryError{Retryable: false, Message: "outbound agent webhook redirect blocked"}
		}
		if errors.Is(err, errSSRFBlocked) {
			return SendResponse{}, &DeliveryError{Retryable: false, Message: "outbound agent webhook connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) {
			return SendResponse{}, &DeliveryError{Retryable: true, Message: "outbound webhook request canceled"}
		}
		return SendResponse{}, &DeliveryError{Retryable: true, Message: "outbound agent webhook transport request failed"}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return SendResponse{StatusCode: resp.StatusCode}, nil
	}
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return SendResponse{}, &DeliveryError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    fmt.Sprintf("remote webhook returned HTTP %d", resp.StatusCode),
		}
	}
	return SendResponse{}, &DeliveryError{
		StatusCode: resp.StatusCode,
		Retryable:  false,
		Message:    fmt.Sprintf("remote webhook rejected delivery with HTTP %d", resp.StatusCode),
	}
}

func newSafeHTTPClient(base *http.Client, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	safeDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errSSRFBlocked
		}
		var allowedIP netip.Addr
		found := false
		for _, ip := range ips {
			ip = ip.Unmap()
			if allowLoopback && ip.IsLoopback() {
				if !found {
					allowedIP = ip
					found = true
				}
				continue
			}
			if !isPublicAddr(ip) {
				return nil, errSSRFBlocked
			}
			if !found {
				allowedIP = ip
				found = true
			}
		}
		if !found {
			return nil, errSSRFBlocked
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(allowedIP.String(), port))
	}

	var cloned http.Client
	if base != nil {
		cloned = *base
	}
	if cloned.Timeout <= 0 {
		cloned.Timeout = defaultHTTPTimeout
	}
	// Always chain redirect blocking ahead of any caller CheckRedirect (Invariant #23).
	cloned.CheckRedirect = blockRedirects

	// Always enforce SSRF public-IP dialer & disable ambient proxy env inheritance,
	// cloning caller-supplied *http.Transport when present rather than skipping guards.
	var tr *http.Transport
	switch existing := cloned.Transport.(type) {
	case nil:
		tr = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		tr = existing.Clone()
	default:
		// Custom RoundTripper supplied explicitly (e.g. unit test mock); keep transport.
		return &cloned
	}
	tr.Proxy = nil
	tr.DialContext = safeDial
	cloned.Transport = tr
	return &cloned
}

func blockRedirects(_ *http.Request, _ []*http.Request) error {
	return errRedirectBlocked
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Unmap().IsLoopback()
}

func isPrivateHostnameSuffix(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal")
}

var (
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),      // "this network" (routes to loopback on Unix)
		netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),    // reserved / broadcast
		netip.MustParsePrefix("64:ff9b::/96"),   // IPv6 NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"), // IPv6 NAT64 local-use prefix
		netip.MustParsePrefix("100::/64"),       // IPv6 discard-only prefix
	}
)

func isPublicAddr(addr netip.Addr) bool {
	ip := addr.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
