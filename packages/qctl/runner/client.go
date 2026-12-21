package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// APIClient communicates with the Quarantine Platform REST API with strict timeouts
// and zero local quarantine state caching (Invariants #6, #11).
type APIClient struct {
	baseURL    string
	apiKey     string
	timeout    time.Duration
	httpClient *http.Client
}

// NewAPIClient constructs an APIClient with a strict per-request timeout.
func NewAPIClient(baseURL, apiKey string, timeout time.Duration, baseClient *http.Client) *APIClient {
	if timeout <= 0 {
		timeout = DefaultAPITimeout
	}
	client := &http.Client{Timeout: timeout}
	if baseClient != nil {
		copied := *baseClient
		copied.Timeout = timeout
		client = &copied
	}
	return &APIClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:     strings.TrimSpace(apiKey),
		timeout:    timeout,
		httpClient: client,
	}
}

// FetchSkipManifest fetches active skip-mode directives for a repository.
func (c *APIClient) FetchSkipManifest(ctx context.Context, repoID uuid.UUID) (*ManifestResponse, error) {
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
	return &out, nil
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
