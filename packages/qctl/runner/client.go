package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// APIError captures a non-2xx HTTP response from the Quarantine Platform API.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("platform API returned HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("platform API returned HTTP %d", e.StatusCode)
}

// IsClientError reports whether the status code is an HTTP 4xx refusal.
func (e *APIError) IsClientError() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500
}

// ValidateSecureEndpoint requires HTTPS for all non-loopback API URLs so bearer
// credentials are never transmitted over cleartext HTTP on remote networks.
func ValidateSecureEndpoint(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("endpoint URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("endpoint URL %q must include a host", rawURL)
	}
	switch scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing to send credentials over plaintext http:// to non-loopback host %q; use https://", host)
	default:
		return fmt.Errorf("unsupported URL scheme %q (expected https)", scheme)
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newSafeHTTPClient(timeout time.Duration, baseClient *http.Client) *http.Client {
	client := &http.Client{Timeout: timeout}
	if baseClient != nil {
		copied := *baseClient
		copied.Timeout = timeout
		client = &copied
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return nil
		}
		orig := via[0].URL
		if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing redirect downgrade from https to %s", req.URL.Scheme)
		}
		if !strings.EqualFold(orig.Host, req.URL.Host) {
			return fmt.Errorf("refusing cross-host redirect from %q to %q", orig.Host, req.URL.Host)
		}
		if len(via) >= 5 {
			return fmt.Errorf("stopped after 5 redirects")
		}
		return nil
	}
	return client
}

// APIClient communicates with the Quarantine Platform REST API with strict timeouts,
// HTTPS enforcement, redirect-downgrade protection, and zero local quarantine caching (Invariants #6, #11).
type APIClient struct {
	baseURL    string
	apiKey     string
	timeout    time.Duration
	httpClient *http.Client
	initErr    error
}

// NewAPIClient constructs an APIClient with a strict per-request timeout.
func NewAPIClient(baseURL, apiKey string, timeout time.Duration, baseClient *http.Client) *APIClient {
	if timeout <= 0 {
		timeout = DefaultAPITimeout
	}
	trimmedURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return &APIClient{
		baseURL:    trimmedURL,
		apiKey:     strings.TrimSpace(apiKey),
		timeout:    timeout,
		httpClient: newSafeHTTPClient(timeout, baseClient),
		initErr:    ValidateSecureEndpoint(trimmedURL),
	}
}

// FetchSkipManifest fetches active skip-mode directives for a repository.
func (c *APIClient) FetchSkipManifest(ctx context.Context, repoID uuid.UUID) (*ManifestResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/api/v1/repos/%s/quarantine-manifest?mode=%s",
		c.baseURL, url.PathEscape(repoID.String()), url.QueryEscape("skip"))

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build manifest request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "qctl/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch skip manifest: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read manifest response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: truncateSnippet(string(body), 300)}
	}

	var manifest ManifestResponse
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, fmt.Errorf("decode manifest response: %w", err)
	}
	return &manifest, nil
}

// IngestRun uploads raw normalized observations and returns the server-authoritative verdict.
func (c *APIClient) IngestRun(ctx context.Context, payload IngestRunRequest) (*IngestRunResponse, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal ingest payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/api/v1/ingest/runs", c.baseURL)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("build ingest request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "qctl/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post ingest run: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read ingest response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: truncateSnippet(string(body), 300)}
	}

	var out IngestRunResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode ingest response: %w", err)
	}
	if out.CIVerdict != VerdictPass && out.CIVerdict != VerdictFail {
		return nil, fmt.Errorf("invalid or missing ci_verdict %q in ingest response", out.CIVerdict)
	}
	return &out, nil
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
