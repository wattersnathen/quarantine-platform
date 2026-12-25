package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const DefaultAPIBaseURL = "https://api.github.com"

var (
	githubOwnerRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	githubRepoRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// WorkflowDispatchRequest describes a tenant-bound GitHub Actions workflow_dispatch invocation.
type WorkflowDispatchRequest struct {
	OrgID          uuid.UUID
	InstallationID int64
	RepoFullName   string
	WorkflowFile   string
	Ref            string
	Inputs         map[string]string
}

// WorkflowDispatcher triggers GitHub Actions workflows for deliberate re-runs
// (HEARTBEAT, BURN_IN, DIAGNOSE). Calls MUST occur asynchronously in River workers
// outside any open Postgres transaction (Invariant #12).
type WorkflowDispatcher interface {
	DispatchWorkflow(ctx context.Context, req WorkflowDispatchRequest) error
}

// InstallationBindingChecker is optionally implemented by dispatchers that require
// every dispatched repository to be bound to a verified org_github_installations row.
type InstallationBindingChecker interface {
	RequiresInstallationBinding() bool
}

// DispatcherRequiresInstallationBinding reports whether d requires a verified
// org_github_installations row before dispatching (true for GitHub App per-installation
// dispatchers and multi-org test dispatchers; false for single-org-pinned static PATs).
func DispatcherRequiresInstallationBinding(d WorkflowDispatcher) bool {
	if checker, ok := d.(InstallationBindingChecker); ok {
		return checker.RequiresInstallationBinding()
	}
	return false
}

// TokenProvider resolves a scoped GitHub bearer token for a specific tenant + installation + repo.
type TokenProvider interface {
	TokenForDispatch(ctx context.Context, req WorkflowDispatchRequest) (string, error)
}

// DispatchError classifies GitHub workflow_dispatch failures so River retries transient
// 5xx/429/rate-limit/network errors and cancels permanent 4xx configuration/auth errors.
type DispatchError struct {
	StatusCode int
	Retryable  bool
	Message    string
}

func (e *DispatchError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("github workflow_dispatch failed (status=%d, retryable=%t): %s", e.StatusCode, e.Retryable, e.Message)
	}
	return fmt.Sprintf("github workflow_dispatch failed (retryable=%t): %s", e.Retryable, e.Message)
}

// IsRetryable reports whether err is a transient failure that River should retry.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var de *DispatchError
	if errors.As(err, &de) {
		return de.Retryable
	}
	// Network errors, timeouts, EOFs, etc. are retryable.
	return true
}

// ValidateAPIBaseURL requires HTTPS for GitHub API base URLs so bearer tokens are
// never transmitted in cleartext (CWE-319). Loopback http:// is allowed ONLY when
// allowInsecureLoopback is explicitly enabled for local test servers.
func ValidateAPIBaseURL(rawURL string, allowInsecureLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil // empty defaults to DefaultAPIBaseURL (https://api.github.com)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid GITHUB_API_URL %q: %w", rawURL, err)
	}
	if parsed.User != nil {
		return fmt.Errorf("GITHUB_API_URL %q must not contain userinfo", rawURL)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("GITHUB_API_URL %q must not contain query parameters or fragments", rawURL)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return fmt.Errorf("GITHUB_API_URL %q must include a host", rawURL)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return nil
	case "http":
		if allowInsecureLoopback && isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing non-HTTPS GITHUB_API_URL %q (cleartext token transmission is forbidden)", rawURL)
	default:
		return fmt.Errorf("unsupported GITHUB_API_URL scheme %q (expected https)", parsed.Scheme)
	}
}

// ValidateRepoFullName validates strict GitHub "owner/repo" syntax.
func ValidateRepoFullName(fullName string) (string, string, bool) {
	parts := strings.Split(strings.TrimSpace(fullName), "/")
	if len(parts) != 2 {
		return "", "", false
	}
	owner := parts[0]
	repo := parts[1]
	if !githubOwnerRe.MatchString(owner) || !githubRepoRe.MatchString(repo) || repo == "." || repo == ".." {
		return "", "", false
	}
	return owner, repo, true
}

// InstallationAuthorizesRepo verifies that an organization's bound GitHub installation
// is authorized to operate on githubFullName (owner matches account login, and if an
// explicit allowed_repositories list is present, the repo is listed).
func InstallationAuthorizesRepo(accountLogin string, allowedRepos []string, fullName string) bool {
	owner, repo, ok := ValidateRepoFullName(fullName)
	if !ok {
		return false
	}
	login := strings.TrimSpace(accountLogin)
	if login == "" || !strings.EqualFold(owner, login) {
		return false
	}
	if len(allowedRepos) == 0 {
		return true
	}
	normalized := strings.ToLower(owner + "/" + repo)
	for _, allowed := range allowedRepos {
		if strings.ToLower(strings.TrimSpace(allowed)) == normalized {
			return true
		}
	}
	return false
}

// WorkflowDispatcherConfig configures HTTPWorkflowDispatcher.
type WorkflowDispatcherConfig struct {
	BaseURL               string
	AllowInsecureLoopback bool

	// TokenProvider overrides Token/AllowedOrgID when using per-installation tokens (e.g. GitHub App).
	TokenProvider TokenProvider

	// Token + AllowedOrgID bind a single-org static dispatch token strictly to one organization
	// so no other tenant can exercise that token (CWE-862).
	Token        string
	AllowedOrgID uuid.UUID

	// AllowAnyOrgForTest permits tests with multiple seeded orgs to share a stub dispatcher.
	// MUST NEVER be enabled in production server wiring.
	AllowAnyOrgForTest bool

	HTTPClient *http.Client
}

// HTTPWorkflowDispatcher calls the GitHub REST API workflow_dispatch endpoint.
type HTTPWorkflowDispatcher struct {
	baseURL             string
	tokenProvider       TokenProvider
	client              *http.Client
	initErr             error
	requireInstallation bool
}

// RequiresInstallationBinding reports whether this dispatcher requires a verified
// org_github_installations binding for every target repository.
func (d *HTTPWorkflowDispatcher) RequiresInstallationBinding() bool {
	return d.requireInstallation
}

// NewHTTPWorkflowDispatcher builds a GitHub Actions workflow_dispatch REST client.
// Any invalid/insecure base URL is recorded and fails closed before attaching credentials.
func NewHTTPWorkflowDispatcher(cfg WorkflowDispatcherConfig) *HTTPWorkflowDispatcher {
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
			AllowAnyOrgForTest: cfg.AllowAnyOrgForTest,
		}
		// Single-org-pinned static tokens (Invariant #23) enforce tenant scope via AllowedOrgID
		// and do not require a GitHub App installation row; multi-org test stubs still require it.
		requireInstallation = cfg.AllowAnyOrgForTest
	}

	return &HTTPWorkflowDispatcher{
		baseURL:             baseURL,
		tokenProvider:       tp,
		client:              newSafeHTTPClient(cfg.HTTPClient),
		initErr:             initErr,
		requireInstallation: requireInstallation,
	}
}

// StaticScopedTokenProvider binds a static token to a single organization (CWE-862)
// and an optional explicit repository allowlist.
type StaticScopedTokenProvider struct {
	Token              string
	AllowedOrgID       uuid.UUID
	AllowedRepos       []string
	AllowAnyOrgForTest bool
}

func (p *StaticScopedTokenProvider) TokenForDispatch(_ context.Context, req WorkflowDispatchRequest) (string, error) {
	if strings.TrimSpace(p.Token) == "" {
		return "", &DispatchError{Retryable: false, Message: "github workflow dispatch token is not configured"}
	}
	if !p.AllowAnyOrgForTest {
		if p.AllowedOrgID == uuid.Nil || req.OrgID == uuid.Nil || req.OrgID != p.AllowedOrgID {
			return "", &DispatchError{
				StatusCode: http.StatusForbidden,
				Retryable:  false,
				Message:    "organization is not authorized to use the configured static GitHub token",
			}
		}
		if len(p.AllowedRepos) > 0 {
			allowed := false
			target := strings.ToLower(strings.TrimSpace(req.RepoFullName))
			for _, r := range p.AllowedRepos {
				if strings.ToLower(strings.TrimSpace(r)) == target {
					allowed = true
					break
				}
			}
			if !allowed {
				return "", &DispatchError{
					StatusCode: http.StatusForbidden,
					Retryable:  false,
					Message:    "repository is not in the configured static GitHub token allowlist",
				}
			}
		}
	}
	return p.Token, nil
}

// AppInstallationTokenProvider mints short-lived GitHub App installation tokens
// scoped strictly to the target installation ID and single target repository.
type AppInstallationTokenProvider struct {
	AppID                 string
	PrivateKey            *rsa.PrivateKey
	BaseURL               string
	AllowInsecureLoopback bool
	Client                *http.Client
}

// ParseRSAPrivateKeyPEM parses a PKCS#1 or PKCS#8 PEM-encoded RSA private key for a GitHub App.
func ParseRSAPrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM block for GitHub App private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse GitHub App private key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("GitHub App private key must be an RSA key")
	}
	return rsaKey, nil
}

func (p *AppInstallationTokenProvider) TokenForDispatch(ctx context.Context, req WorkflowDispatchRequest) (string, error) {
	return p.TokenForPermissions(ctx, req, map[string]string{
		"actions": "write",
	})
}

// TokenForPermissions mints a short-lived GitHub App installation token scoped strictly
// to the target installation ID, single target repository, and requested least-privilege permissions.
func (p *AppInstallationTokenProvider) TokenForPermissions(ctx context.Context, req WorkflowDispatchRequest, permissions map[string]string) (string, error) {
	if strings.TrimSpace(p.AppID) == "" || p.PrivateKey == nil {
		return "", &DispatchError{Retryable: false, Message: "github app credentials are not configured"}
	}
	if req.InstallationID <= 0 {
		return "", &DispatchError{StatusCode: http.StatusForbidden, Retryable: false, Message: "repository has no authorized GitHub installation ID"}
	}
	_, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return "", &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}

	appJWT, err := signGitHubAppJWT(p.AppID, p.PrivateKey, time.Now().UTC())
	if err != nil {
		return "", &DispatchError{Retryable: false, Message: fmt.Sprintf("sign github app JWT: %v", err)}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	if err := ValidateAPIBaseURL(baseURL, p.AllowInsecureLoopback); err != nil {
		return "", &DispatchError{Retryable: false, Message: err.Error()}
	}
	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", baseURL, req.InstallationID)
	bodyBytes, err := json.Marshal(map[string]any{
		"repositories": []string{repo},
		"permissions":  permissions,
	})
	if err != nil {
		return "", &DispatchError{Retryable: false, Message: fmt.Sprintf("marshal installation token request: %v", err)}
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", &DispatchError{Retryable: false, Message: fmt.Sprintf("build installation token request: %v", err)}
	}
	httpReq.Header.Set("Authorization", "Bearer "+appJWT)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "quarantine-platform-api")

	client := newStrictOwnershipHTTPClient(p.Client, p.AllowInsecureLoopback)
	resp, err := client.Do(httpReq)
	if err != nil {
		if errors.Is(err, errOwnershipRedirectBlocked) {
			return "", &DispatchError{Retryable: false, Message: "github installation token outbound redirect blocked"}
		}
		if errors.Is(err, errOwnershipSSRFBlocked) {
			return "", &DispatchError{Retryable: false, Message: "github installation token connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("github installation token request canceled: %w", err)
		}
		return "", &DispatchError{Retryable: true, Message: "github installation token transport request failed"}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
			(resp.StatusCode == http.StatusForbidden && isRateLimited(resp, string(rawBody)))
		return "", &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  retryable,
			Message:    fmt.Sprintf("github installation token API returned HTTP %d", resp.StatusCode),
		}
	}

	var tokenResp struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&tokenResp); err != nil || strings.TrimSpace(tokenResp.Token) == "" {
		return "", &DispatchError{Retryable: true, Message: "github installation access_tokens response missing token"}
	}
	return tokenResp.Token, nil
}

// DispatchWorkflow invokes POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches.
func (d *HTTPWorkflowDispatcher) DispatchWorkflow(ctx context.Context, req WorkflowDispatchRequest) error {
	if d.initErr != nil {
		return &DispatchError{
			Retryable: false,
			Message:   d.initErr.Error(),
		}
	}
	if d.tokenProvider == nil {
		return &DispatchError{
			Retryable: false,
			Message:   "github workflow dispatcher token provider is not configured",
		}
	}

	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return &DispatchError{
			Retryable: false,
			Message:   fmt.Sprintf("invalid github repository full name %q", req.RepoFullName),
		}
	}
	workflowFile := strings.TrimSpace(req.WorkflowFile)
	if workflowFile == "" {
		workflowFile = "quarantine-rerun.yml"
	}
	ref := strings.TrimSpace(req.Ref)
	if ref == "" {
		ref = "main"
	}

	token, err := d.tokenProvider.TokenForDispatch(ctx, req)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/workflows/%s/dispatches",
		d.baseURL,
		url.PathEscape(owner),
		url.PathEscape(repo),
		url.PathEscape(workflowFile),
	)

	payload := struct {
		Ref    string            `json:"ref"`
		Inputs map[string]string `json:"inputs,omitempty"`
	}{
		Ref:    ref,
		Inputs: req.Inputs,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return &DispatchError{Retryable: false, Message: fmt.Sprintf("marshal dispatch payload: %v", err)}
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return &DispatchError{Retryable: false, Message: fmt.Sprintf("build dispatch request: %v", err)}
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "quarantine-platform-api")

	resp, err := d.client.Do(httpReq)
	if err != nil {
		return &DispatchError{Retryable: true, Message: err.Error()}
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	msg := strings.TrimSpace(string(rawBody))
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
		(resp.StatusCode == http.StatusForbidden && isRateLimited(resp, msg))
	return &DispatchError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Message:    msg,
	}
}

// UnconfiguredWorkflowDispatcher fails closed with an explicit non-retryable error
// when no GitHub dispatch credentials are configured, ensuring skipped dispatches
// are NEVER falsely recorded as DISPATCHED.
type UnconfiguredWorkflowDispatcher struct {
	Logger *slog.Logger
}

func (u UnconfiguredWorkflowDispatcher) DispatchWorkflow(_ context.Context, req WorkflowDispatchRequest) error {
	if u.Logger != nil {
		u.Logger.Warn("github workflow dispatcher is unconfigured; failing rerun dispatch",
			"org_id", req.OrgID,
			"repo", req.RepoFullName,
			"mode", req.Inputs["mode"],
			"rerun_job_id", req.Inputs["rerun_job_id"],
		)
	}
	return &DispatchError{
		Retryable: false,
		Message:   "github workflow dispatcher is not configured (set GITHUB_APP_ID+GITHUB_APP_PRIVATE_KEY or GITHUB_DISPATCH_TOKEN+GITHUB_DISPATCH_ALLOWED_ORG_ID)",
	}
}

func isRateLimited(resp *http.Response, msg string) bool {
	if strings.TrimSpace(resp.Header.Get("Retry-After")) != "" {
		return true
	}
	if strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")) == "0" {
		return true
	}
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "rate limit") || strings.Contains(lower, "abuse")
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newSafeHTTPClient(base *http.Client) *http.Client {
	client := &http.Client{Timeout: 15 * time.Second}
	if base != nil {
		copied := *base
		if copied.Timeout == 0 {
			copied.Timeout = 15 * time.Second
		}
		client = &copied
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return nil
		}
		orig := via[0].URL
		if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return errors.New("refusing redirect downgrade from https to plaintext")
		}
		if !strings.EqualFold(orig.Host, req.URL.Host) {
			return fmt.Errorf("refusing cross-host redirect from %q to %q", orig.Host, req.URL.Host)
		}
		if len(via) >= 5 {
			return errors.New("stopped after 5 redirects")
		}
		return nil
	}
	return client
}

func signGitHubAppJWT(appID string, key *rsa.PrivateKey, now time.Time) (string, error) {
	headerBytes, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": appID,
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerBytes) + "." + enc.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}
