package github

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

const (
	// Cap each GitHub PR files response page at 5 MiB and 5 pages (500 files) against CWE-400.
	maxPRFilesPageBytes = 5 << 20
	maxPRFilesPages     = 5
	prFilesPerPage      = 100
)

// ErrPullRequestClientUnconfigured is returned when no GitHub PR client credentials are configured.
var ErrPullRequestClientUnconfigured = errors.New("github pull request client is not configured")

// ErrPRFileListTruncated is returned when a pull request contains more changed files than
// the client's bounded pagination ceiling (500 files), preventing incomplete rename/touch evaluation.
var ErrPRFileListTruncated = errors.New("github pull request changed files exceed supported limit of 500")

// VerifyWebhookSignature verifies GitHub's X-Hub-Signature-256 ("sha256=<64-hex>") header
// against the exact raw HTTP request body bytes BEFORE any JSON parsing (Invariant #19).
func VerifyWebhookSignature(secret, signatureHeader string, rawBody []byte) error {
	sec := strings.TrimSpace(secret)
	sig := strings.TrimSpace(signatureHeader)
	if sec == "" || sig == "" {
		return errors.New("missing github webhook secret or signature")
	}
	const prefix = "sha256="
	if !strings.HasPrefix(sig, prefix) {
		return errors.New("github webhook signature must use sha256= prefix")
	}
	gotBytes, err := hex.DecodeString(strings.TrimPrefix(sig, prefix))
	if err != nil || len(gotBytes) != sha256.Size {
		return errors.New("malformed github webhook sha256 signature")
	}
	mac := hmac.New(sha256.New, []byte(sec))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, gotBytes) {
		return errors.New("github webhook signature mismatch")
	}
	return nil
}

// PullRequestFilesRequest describes a tenant-bound GitHub pull-request files lookup.
type PullRequestFilesRequest struct {
	OrgID          uuid.UUID
	InstallationID int64
	RepoFullName   string
	PRNumber       int32
}

// PullRequestFile is a single file change entry returned by GitHub's List Pull Request Files API.
type PullRequestFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"` // "added" | "removed" | "modified" | "renamed" | "copied" | "changed" | "unchanged"
}

// PullRequestInfo describes the authoritative revision metadata for a GitHub pull request
// so callers can bind diff comparisons to the exact failing CI commit SHA.
type PullRequestInfo struct {
	Number         int32  `json:"number"`
	HeadSHA        string `json:"head_sha"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	BaseSHA        string `json:"base_sha"`
}

// PullRequestClient fetches pull request metadata and changed/renamed files from a tenant-bound GitHub repository.
// Calls MUST execute strictly outside any open PostgreSQL transaction (Invariant #12).
type PullRequestClient interface {
	GetPullRequest(ctx context.Context, req PullRequestFilesRequest) (PullRequestInfo, error)
	ListPullRequestFiles(ctx context.Context, req PullRequestFilesRequest) ([]PullRequestFile, error)
}

// PullRequestClientConfigured reports whether c is backed by configured credentials.
func PullRequestClientConfigured(c PullRequestClient) bool {
	if c == nil {
		return false
	}
	if _, ok := c.(UnconfiguredPullRequestClient); ok {
		return false
	}
	if _, ok := c.(*UnconfiguredPullRequestClient); ok {
		return false
	}
	return true
}

// PullRequestClientRequiresInstallationBinding reports whether c requires a verified
// org_github_installations row before querying GitHub (CWE-862).
func PullRequestClientRequiresInstallationBinding(c PullRequestClient) bool {
	if checker, ok := c.(InstallationBindingChecker); ok {
		return checker.RequiresInstallationBinding()
	}
	return false
}

// PullRequestClientConfig configures HTTPPullRequestClient.
type PullRequestClientConfig struct {
	BaseURL               string
	AllowInsecureLoopback bool

	TokenProvider TokenProvider

	Token        string
	AllowedOrgID uuid.UUID
	AllowedRepos []string

	// AllowAnyOrgForTest permits integration tests with multiple seeded orgs to share a stub server.
	// MUST NEVER be enabled in production server wiring.
	AllowAnyOrgForTest bool

	HTTPClient *http.Client
}

// HTTPPullRequestClient queries GitHub REST Pull Request Files with SSRF protection and
// redirect blocking (Invariant #23).
type HTTPPullRequestClient struct {
	baseURL             string
	tokenProvider       TokenProvider
	client              *http.Client
	initErr             error
	requireInstallation bool
}

// RequiresInstallationBinding reports whether every repo lookup requires a verified
// org_github_installations binding.
func (c *HTTPPullRequestClient) RequiresInstallationBinding() bool {
	return c.requireInstallation
}

// NewHTTPPullRequestClient builds an SSRF-safe, redirect-blocking GitHub PR files client.
func NewHTTPPullRequestClient(cfg PullRequestClientConfig) *HTTPPullRequestClient {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	initErr := ValidateAPIBaseURL(baseURL, cfg.AllowInsecureLoopback)

	tp := cfg.TokenProvider
	requireInstallation := true
	if tp == nil && strings.TrimSpace(cfg.Token) != "" {
		tp = &StaticScopedTokenProvider{
			Token:              strings.TrimSpace(cfg.Token),
			AllowedOrgID:       cfg.AllowedOrgID,
			AllowedRepos:       cfg.AllowedRepos,
			AllowAnyOrgForTest: cfg.AllowAnyOrgForTest,
		}
		requireInstallation = cfg.AllowAnyOrgForTest
	}

	return &HTTPPullRequestClient{
		baseURL:             baseURL,
		tokenProvider:       tp,
		client:              newStrictOwnershipHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
		initErr:             initErr,
		requireInstallation: requireInstallation,
	}
}

// GetPullRequest fetches authoritative pull request head/base/merge commit SHAs from GitHub.
func (c *HTTPPullRequestClient) GetPullRequest(ctx context.Context, req PullRequestFilesRequest) (PullRequestInfo, error) {
	if c.initErr != nil {
		return PullRequestInfo{}, &DispatchError{Retryable: false, Message: c.initErr.Error()}
	}
	if c.tokenProvider == nil {
		return PullRequestInfo{}, &DispatchError{Retryable: false, Message: "github pull request client token provider is not configured"}
	}
	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return PullRequestInfo{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}
	if req.PRNumber <= 0 {
		return PullRequestInfo{}, &DispatchError{Retryable: false, Message: "invalid pull request number"}
	}

	token, err := c.resolveToken(ctx, req)
	if err != nil {
		return PullRequestInfo{}, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		c.baseURL,
		url.PathEscape(owner),
		url.PathEscape(repo),
		req.PRNumber,
	)
	body, err := c.doGET(ctx, token, endpoint)
	if err != nil {
		return PullRequestInfo{}, err
	}

	var parsed struct {
		Number         int32  `json:"number"`
		MergeCommitSHA string `json:"merge_commit_sha"`
		Head           struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return PullRequestInfo{}, &DispatchError{Retryable: false, Message: "invalid JSON from GitHub pull request API"}
	}
	return PullRequestInfo{
		Number:         parsed.Number,
		HeadSHA:        strings.TrimSpace(parsed.Head.SHA),
		MergeCommitSHA: strings.TrimSpace(parsed.MergeCommitSHA),
		BaseSHA:        strings.TrimSpace(parsed.Base.SHA),
	}, nil
}

// ListPullRequestFiles returns changed and renamed files for a GitHub PR (paginated up to 500 files).
func (c *HTTPPullRequestClient) ListPullRequestFiles(ctx context.Context, req PullRequestFilesRequest) ([]PullRequestFile, error) {
	if c.initErr != nil {
		return nil, &DispatchError{Retryable: false, Message: c.initErr.Error()}
	}
	if c.tokenProvider == nil {
		return nil, &DispatchError{Retryable: false, Message: "github pull request client token provider is not configured"}
	}
	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return nil, &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}
	if req.PRNumber <= 0 {
		return nil, &DispatchError{Retryable: false, Message: "invalid pull request number"}
	}

	token, err := c.resolveToken(ctx, req)
	if err != nil {
		return nil, err
	}

	out := make([]PullRequestFile, 0, 32)
	fullLastPage := false
	for page := 1; page <= maxPRFilesPages; page++ {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files?per_page=%d&page=%d",
			c.baseURL,
			url.PathEscape(owner),
			url.PathEscape(repo),
			req.PRNumber,
			prFilesPerPage,
			page,
		)
		body, err := c.doGET(ctx, token, endpoint)
		if err != nil {
			return nil, err
		}
		var pageFiles []PullRequestFile
		if err := json.Unmarshal(body, &pageFiles); err != nil {
			return nil, &DispatchError{Retryable: false, Message: "invalid JSON from GitHub pull request files API"}
		}
		out = append(out, pageFiles...)
		if len(pageFiles) < prFilesPerPage {
			fullLastPage = false
			break
		}
		if page == maxPRFilesPages {
			fullLastPage = true
		}
	}

	// Probe one extra item beyond maxPRFilesPages so PRs with exactly 500 files succeed
	// while PRs with 501+ files fail explicitly instead of silently omitting unseen renames/touches.
	if fullLastPage {
		probeEndpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files?per_page=1&page=%d",
			c.baseURL,
			url.PathEscape(owner),
			url.PathEscape(repo),
			req.PRNumber,
			maxPRFilesPages*prFilesPerPage+1,
		)
		probeBody, err := c.doGET(ctx, token, probeEndpoint)
		if err != nil {
			return nil, err
		}
		var probeFiles []PullRequestFile
		if err := json.Unmarshal(probeBody, &probeFiles); err != nil {
			return nil, &DispatchError{Retryable: false, Message: "invalid JSON from GitHub pull request files probe API"}
		}
		if len(probeFiles) > 0 {
			return nil, ErrPRFileListTruncated
		}
	}
	return out, nil
}

func (c *HTTPPullRequestClient) resolveToken(ctx context.Context, req PullRequestFilesRequest) (string, error) {
	dispatchReq := WorkflowDispatchRequest{
		OrgID:          req.OrgID,
		InstallationID: req.InstallationID,
		RepoFullName:   req.RepoFullName,
	}
	if appTP, ok := c.tokenProvider.(*AppInstallationTokenProvider); ok {
		return appTP.TokenForPermissions(ctx, dispatchReq, map[string]string{"pull_requests": "read"})
	}
	return c.tokenProvider.TokenForDispatch(ctx, dispatchReq)
}

func (c *HTTPPullRequestClient) doGET(ctx context.Context, token, endpoint string) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &DispatchError{Retryable: false, Message: fmt.Sprintf("build github pull request files request: %v", err)}
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "quarantine-platform-api")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, errOwnershipRedirectBlocked) {
			return nil, &DispatchError{Retryable: false, Message: "github pull request API outbound redirect blocked"}
		}
		if errors.Is(err, errOwnershipSSRFBlocked) {
			return nil, &DispatchError{Retryable: false, Message: "github pull request API connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("github pull request API request canceled: %w", err)
		}
		return nil, &DispatchError{Retryable: true, Message: "github pull request API transport request failed"}
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPRFilesPageBytes+1))
	if readErr != nil {
		return nil, &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    "failed reading github pull request files response body",
		}
	}
	if len(body) > maxPRFilesPageBytes {
		return nil, &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    "github pull request files response exceeds maximum supported size",
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return body, nil
	}
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
		(resp.StatusCode == http.StatusForbidden && isRateLimited(resp, string(body)))
	return nil, &DispatchError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Message:    fmt.Sprintf("github pull request files API returned HTTP %d", resp.StatusCode),
	}
}

// UnconfiguredPullRequestClient fails closed when no GitHub PR credentials are configured (Invariant #23).
type UnconfiguredPullRequestClient struct {
	Logger *slog.Logger
}

func (u UnconfiguredPullRequestClient) GetPullRequest(_ context.Context, req PullRequestFilesRequest) (PullRequestInfo, error) {
	if u.Logger != nil {
		u.Logger.Warn("github pull request client is unconfigured; skipping PR metadata fetch",
			"org_id", req.OrgID,
			"repo", req.RepoFullName,
			"pr_number", req.PRNumber,
		)
	}
	return PullRequestInfo{}, ErrPullRequestClientUnconfigured
}

func (u UnconfiguredPullRequestClient) ListPullRequestFiles(_ context.Context, req PullRequestFilesRequest) ([]PullRequestFile, error) {
	if u.Logger != nil {
		u.Logger.Warn("github pull request client is unconfigured; skipping PR file fetch",
			"org_id", req.OrgID,
			"repo", req.RepoFullName,
			"pr_number", req.PRNumber,
		)
	}
	return nil, ErrPullRequestClientUnconfigured
}
