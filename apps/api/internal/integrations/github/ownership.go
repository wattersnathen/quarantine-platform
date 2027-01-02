package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/ownership"
)

const (
	// Cap GitHub Contents/Commits responses at 5 MiB (sufficient for GitHub's 3 MB base64-encoded CODEOWNERS).
	maxOwnershipResponseBytes = 5 << 20
	// Cap configured path_prefixes considered during ownership lookup to bound GitHub API probes.
	maxOwnershipPathPrefixes = 10
)

var (
	codeownersCandidatePaths = []string{
		".github/CODEOWNERS",
		"CODEOWNERS",
		"docs/CODEOWNERS",
	}
	// ErrOwnershipUnconfigured is returned when GitHub ownership credentials are not configured.
	ErrOwnershipUnconfigured    = errors.New("github ownership client is not configured")
	errOwnershipRedirectBlocked = errors.New("redirects are disabled for authenticated GitHub ownership requests")
	errOwnershipSSRFBlocked     = errors.New("connection to private or non-public IP address blocked")
)

// OwnershipRequest describes a tenant-bound GitHub ownership lookup (CODEOWNERS + git blame fallback).
type OwnershipRequest struct {
	OrgID          uuid.UUID
	InstallationID int64
	RepoFullName   string
	Ref            string
	FilePath       string
	PathPrefixes   []string
}

// OwnershipResult captures the resolved owner handle, team, and provenance source.
type OwnershipResult struct {
	Resolved    bool
	OwnerHandle string
	OwnerTeam   string
	Source      string // "codeowners" | "git_blame"
}

// OwnershipClient resolves test spec ownership from a tenant-bound GitHub repository.
// Calls MUST execute strictly outside any open PostgreSQL transaction (Invariant #12).
type OwnershipClient interface {
	ResolveOwnership(ctx context.Context, req OwnershipRequest) (OwnershipResult, error)
}

// OwnershipClientRequiresInstallationBinding reports whether c requires a verified
// org_github_installations row before querying GitHub (CWE-862).
func OwnershipClientRequiresInstallationBinding(c OwnershipClient) bool {
	if checker, ok := c.(InstallationBindingChecker); ok {
		return checker.RequiresInstallationBinding()
	}
	return false
}

// OwnershipClientConfigured reports whether c is backed by configured credentials
// (false for nil or UnconfiguredOwnershipClient).
func OwnershipClientConfigured(c OwnershipClient) bool {
	if c == nil {
		return false
	}
	if _, ok := c.(UnconfiguredOwnershipClient); ok {
		return false
	}
	if _, ok := c.(*UnconfiguredOwnershipClient); ok {
		return false
	}
	return true
}

// OwnershipClientConfig configures HTTPOwnershipClient.
type OwnershipClientConfig struct {
	BaseURL               string
	AllowInsecureLoopback bool

	// TokenProvider overrides Token/AllowedOrgID when using per-installation GitHub App tokens.
	TokenProvider TokenProvider

	// Token + AllowedOrgID (+ optional AllowedRepos) bind a single-org static token strictly
	// to one organization and optional repository allowlist (CWE-862).
	Token        string
	AllowedOrgID uuid.UUID
	AllowedRepos []string

	// AllowAnyOrgForTest permits integration tests with multiple seeded orgs to share a stub server.
	// MUST NEVER be enabled in production server wiring.
	AllowAnyOrgForTest bool

	HTTPClient *http.Client
}

// HTTPOwnershipClient resolves ownership via GitHub REST Contents (CODEOWNERS)
// with fallback to GitHub REST Commits (git blame equivalent for file path).
type HTTPOwnershipClient struct {
	baseURL             string
	tokenProvider       TokenProvider
	client              *http.Client
	initErr             error
	requireInstallation bool
}

// RequiresInstallationBinding reports whether every repo lookup requires a verified
// org_github_installations binding.
func (c *HTTPOwnershipClient) RequiresInstallationBinding() bool {
	return c.requireInstallation
}

// NewHTTPOwnershipClient builds an SSRF-safe, redirect-blocking GitHub ownership client.
func NewHTTPOwnershipClient(cfg OwnershipClientConfig) *HTTPOwnershipClient {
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

	return &HTTPOwnershipClient{
		baseURL:             baseURL,
		tokenProvider:       tp,
		client:              newStrictOwnershipHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
		initErr:             initErr,
		requireInstallation: requireInstallation,
	}
}

// ResolveOwnership attempts CODEOWNERS lookup first (.github/CODEOWNERS -> CODEOWNERS -> docs/CODEOWNERS),
// falling back to the most recent commit author touching FilePath (git blame equivalent).
func (c *HTTPOwnershipClient) ResolveOwnership(ctx context.Context, req OwnershipRequest) (OwnershipResult, error) {
	if c.initErr != nil {
		return OwnershipResult{}, &DispatchError{Retryable: false, Message: c.initErr.Error()}
	}
	if c.tokenProvider == nil {
		return OwnershipResult{}, &DispatchError{Retryable: false, Message: "github ownership client token provider is not configured"}
	}
	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return OwnershipResult{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}
	filePath := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(strings.ReplaceAll(req.FilePath, "\\", "/")), "./"), "/")
	if filePath == "" {
		return OwnershipResult{}, nil
	}
	ref := strings.TrimSpace(req.Ref)
	if ref == "" {
		ref = "main"
	}

	token, err := c.resolveToken(ctx, req)
	if err != nil {
		return OwnershipResult{}, err
	}

	candidatePaths := buildOwnershipCandidatePaths(filePath, req.PathPrefixes)

	type existsProbe struct {
		exists bool
	}
	existsCache := make(map[string]existsProbe, len(candidatePaths))
	probeExists := func(p string) (bool, error) {
		if cached, ok := existsCache[p]; ok {
			return cached.exists, nil
		}
		exists, err := c.pathExistsAtRef(ctx, token, owner, repo, p, ref)
		if err != nil {
			return false, err
		}
		existsCache[p] = existsProbe{exists: exists}
		return exists, nil
	}

	resolvedLivePath := ""

	// Step 1: Probe standard GitHub CODEOWNERS locations in canonical priority order.
	for _, candidate := range codeownersCandidatePaths {
		content, found, err := c.fetchFileContent(ctx, token, owner, repo, candidate, ref)
		if err != nil {
			return OwnershipResult{}, err
		}
		if !found {
			continue
		}
		co, parseErr := ownership.ParseCodeowners(content)
		if parseErr != nil {
			return OwnershipResult{}, &DispatchError{Retryable: false, Message: parseErr.Error()}
		}

		// Single candidate (no path_prefixes expansion): preserve zero-extra-call fast path.
		if len(candidatePaths) == 1 {
			if m := co.Match(candidatePaths[0]); m.Matched {
				return OwnershipResult{
					Resolved:    true,
					OwnerHandle: m.OwnerHandle,
					OwnerTeam:   m.OwnerTeam,
					Source:      ownership.SourceCodeowners,
				}, nil
			}
			break
		}

		// Multiple candidate paths: evaluate EVERY candidate (preserving explicitly ownerless /
		// unmatched candidates) so an ownerless live file is never overridden by a nonexistent
		// prefixed path matching `* @default`.
		type candidateEval struct {
			path  string
			match ownership.MatchResult
		}
		evals := make([]candidateEval, 0, len(candidatePaths))
		allMatchedAndAgree := true
		var agreedMatch ownership.MatchResult
		for i, candPath := range candidatePaths {
			m := co.Match(candPath)
			evals = append(evals, candidateEval{path: candPath, match: m})
			if !m.Matched {
				allMatchedAndAgree = false
				continue
			}
			if i == 0 {
				agreedMatch = m
			} else if m.OwnerHandle != agreedMatch.OwnerHandle || m.OwnerTeam != agreedMatch.OwnerTeam {
				allMatchedAndAgree = false
			}
		}
		if allMatchedAndAgree && agreedMatch.Matched {
			return OwnershipResult{
				Resolved:    true,
				OwnerHandle: agreedMatch.OwnerHandle,
				OwnerTeam:   agreedMatch.OwnerTeam,
				Source:      ownership.SourceCodeowners,
			}, nil
		}

		// Disambiguate by verifying which candidate path actually exists in the tree at `ref`
		// (using GitHub Contents API, NOT commit history, so deleted paths never win over live files).
		for _, ev := range evals {
			exists, err := probeExists(ev.path)
			if err != nil {
				return OwnershipResult{}, err
			}
			if !exists {
				continue
			}
			resolvedLivePath = ev.path
			if ev.match.Matched {
				return OwnershipResult{
					Resolved:    true,
					OwnerHandle: ev.match.OwnerHandle,
					OwnerTeam:   ev.match.OwnerTeam,
					Source:      ownership.SourceCodeowners,
				}, nil
			}
			// Live file exists at `ref` and is explicitly ownerless in CODEOWNERS -> fall through
			// directly to git blame for this verified live path.
			break
		}
		if resolvedLivePath == "" {
			// None of the candidate paths exist at `ref` -> fail closed without guessing from deleted files.
			return OwnershipResult{}, nil
		}
		break
	}

	// Step 2: Fallback to most recent commit author for the verified live repo path (git blame equivalent).
	if resolvedLivePath != "" {
		blameOwner, found, err := c.fetchLastCommitAuthor(ctx, token, owner, repo, resolvedLivePath, ref)
		if err != nil {
			return OwnershipResult{}, err
		}
		if found && blameOwner != "" {
			return OwnershipResult{
				Resolved:    true,
				OwnerHandle: blameOwner,
				Source:      ownership.SourceGitBlame,
			}, nil
		}
		return OwnershipResult{}, nil
	}
	if len(candidatePaths) == 1 {
		blameOwner, found, err := c.fetchLastCommitAuthor(ctx, token, owner, repo, candidatePaths[0], ref)
		if err != nil {
			return OwnershipResult{}, err
		}
		if found && blameOwner != "" {
			return OwnershipResult{
				Resolved:    true,
				OwnerHandle: blameOwner,
				Source:      ownership.SourceGitBlame,
			}, nil
		}
		return OwnershipResult{}, nil
	}
	for _, candPath := range candidatePaths {
		exists, err := probeExists(candPath)
		if err != nil {
			return OwnershipResult{}, err
		}
		if !exists {
			continue
		}
		blameOwner, found, err := c.fetchLastCommitAuthor(ctx, token, owner, repo, candPath, ref)
		if err != nil {
			return OwnershipResult{}, err
		}
		if found && blameOwner != "" {
			return OwnershipResult{
				Resolved:    true,
				OwnerHandle: blameOwner,
				Source:      ownership.SourceGitBlame,
			}, nil
		}
		return OwnershipResult{}, nil
	}
	return OwnershipResult{}, nil
}

// buildOwnershipCandidatePaths expands a runner-relative spec path using configured GitHub
// path_prefixes (e.g. ["tests", "apps/web/e2e"]) into ordered, deduplicated repo-relative
// candidate paths, preferring prefixed repo paths ahead of the raw runner-relative path.
func buildOwnershipCandidatePaths(filePath string, rawPrefixes []string) []string {
	cleanFile := cleanRelativeRepoPath(filePath)
	if cleanFile == "" {
		return nil
	}
	out := make([]string, 0, len(rawPrefixes)+1)
	seen := make(map[string]struct{}, len(rawPrefixes)+1)
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	prefixCount := 0
	for _, raw := range rawPrefixes {
		if prefixCount >= maxOwnershipPathPrefixes {
			break
		}
		pref := cleanRelativeRepoPath(raw)
		if pref == "" {
			continue
		}
		prefixCount++
		// Do not double-prefix paths that already start with this configured prefix.
		if cleanFile == pref || strings.HasPrefix(cleanFile, pref+"/") {
			continue
		}
		add(pref + "/" + cleanFile)
	}
	add(cleanFile)
	return out
}

func cleanRelativeRepoPath(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if s == "" {
		return ""
	}
	// Reject explicit traversal segments before path.Clean collapses them.
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return ""
		}
	}
	cleaned := path.Clean("/" + s)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return cleaned
}

func (c *HTTPOwnershipClient) resolveToken(ctx context.Context, req OwnershipRequest) (string, error) {
	dispatchReq := WorkflowDispatchRequest{
		OrgID:          req.OrgID,
		InstallationID: req.InstallationID,
		RepoFullName:   req.RepoFullName,
		Ref:            req.Ref,
	}
	if appTP, ok := c.tokenProvider.(*AppInstallationTokenProvider); ok {
		return appTP.TokenForPermissions(ctx, dispatchReq, map[string]string{"contents": "read"})
	}
	return c.tokenProvider.TokenForDispatch(ctx, dispatchReq)
}

func (c *HTTPOwnershipClient) pathExistsAtRef(ctx context.Context, token, owner, repo, filePath, ref string) (bool, error) {
	escapedSegments := make([]string, 0, 4)
	for _, seg := range strings.Split(filePath, "/") {
		escapedSegments = append(escapedSegments, url.PathEscape(seg))
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		c.baseURL,
		url.PathEscape(owner),
		url.PathEscape(repo),
		strings.Join(escapedSegments, "/"),
		url.QueryEscape(ref),
	)
	_, statusCode, err := c.doGET(ctx, token, endpoint)
	if err != nil {
		return false, err
	}
	return statusCode >= 200 && statusCode < 300, nil
}

func (c *HTTPOwnershipClient) fetchFileContent(ctx context.Context, token, owner, repo, filePath, ref string) (string, bool, error) {
	escapedSegments := make([]string, 0, 3)
	for _, seg := range strings.Split(filePath, "/") {
		escapedSegments = append(escapedSegments, url.PathEscape(seg))
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		c.baseURL,
		url.PathEscape(owner),
		url.PathEscape(repo),
		strings.Join(escapedSegments, "/"),
		url.QueryEscape(ref),
	)

	body, statusCode, err := c.doGET(ctx, token, endpoint)
	if err != nil {
		return "", false, err
	}
	if statusCode == http.StatusNotFound {
		return "", false, nil
	}

	var parsed struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", false, &DispatchError{StatusCode: statusCode, Retryable: false, Message: "invalid JSON from GitHub contents API"}
	}
	if parsed.Type != "" && parsed.Type != "file" {
		return "", false, nil
	}
	if strings.EqualFold(parsed.Encoding, "base64") {
		cleaned := strings.ReplaceAll(strings.ReplaceAll(parsed.Content, "\n", ""), "\r", "")
		decoded, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			return "", false, &DispatchError{StatusCode: statusCode, Retryable: false, Message: "invalid base64 content from GitHub contents API"}
		}
		return string(decoded), true, nil
	}
	return parsed.Content, true, nil
}

func (c *HTTPOwnershipClient) fetchLastCommitAuthor(ctx context.Context, token, owner, repo, filePath, ref string) (string, bool, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/commits?path=%s&sha=%s&per_page=1",
		c.baseURL,
		url.PathEscape(owner),
		url.PathEscape(repo),
		url.QueryEscape(filePath),
		url.QueryEscape(ref),
	)
	body, statusCode, err := c.doGET(ctx, token, endpoint)
	if err != nil {
		return "", false, err
	}
	if statusCode == http.StatusNotFound {
		return "", false, nil
	}

	var commits []struct {
		Author *struct {
			Login string `json:"login"`
		} `json:"author"`
		Commit struct {
			Author struct {
				Email string `json:"email"`
			} `json:"author"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &commits); err != nil {
		return "", false, &DispatchError{StatusCode: statusCode, Retryable: false, Message: "invalid JSON from GitHub commits API"}
	}
	if len(commits) == 0 {
		return "", false, nil
	}
	if commits[0].Author != nil {
		if login := strings.TrimSpace(commits[0].Author.Login); login != "" {
			if !strings.HasPrefix(login, "@") {
				login = "@" + login
			}
			return login, true, nil
		}
	}
	if email := strings.TrimSpace(commits[0].Commit.Author.Email); email != "" {
		return email, true, nil
	}
	return "", false, nil
}

func (c *HTTPOwnershipClient) doGET(ctx context.Context, token, endpoint string) ([]byte, int, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, &DispatchError{Retryable: false, Message: fmt.Sprintf("build github ownership request: %v", err)}
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "quarantine-platform-api")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, errOwnershipRedirectBlocked) {
			return nil, 0, &DispatchError{Retryable: false, Message: "github ownership outbound redirect blocked"}
		}
		if errors.Is(err, errOwnershipSSRFBlocked) {
			return nil, 0, &DispatchError{Retryable: false, Message: "github ownership connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, 0, fmt.Errorf("github ownership request canceled: %w", err)
		}
		return nil, 0, &DispatchError{Retryable: true, Message: "github ownership transport request failed"}
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOwnershipResponseBytes+1))
	if readErr != nil {
		return nil, resp.StatusCode, &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  true,
			Message:    "failed reading github ownership API response body",
		}
	}
	if len(body) > maxOwnershipResponseBytes {
		return nil, resp.StatusCode, &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  false,
			Message:    "github ownership API response exceeds maximum supported size",
		}
	}
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return body, resp.StatusCode, nil
	}

	// Inspect raw body strictly in memory for rate-limit classification; never persist
	// or log raw upstream error bodies into tenant/operator fields (CWE-201).
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
		(resp.StatusCode == http.StatusForbidden && isRateLimited(resp, string(body)))
	return nil, resp.StatusCode, &DispatchError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Message:    fmt.Sprintf("github ownership API returned HTTP %d", resp.StatusCode),
	}
}

// UnconfiguredOwnershipClient fails closed when no GitHub credentials are configured (Invariant #23).
type UnconfiguredOwnershipClient struct {
	Logger *slog.Logger
}

func (u UnconfiguredOwnershipClient) ResolveOwnership(_ context.Context, req OwnershipRequest) (OwnershipResult, error) {
	if u.Logger != nil {
		u.Logger.Warn("github ownership client is unconfigured; skipping resolution",
			"org_id", req.OrgID,
			"repo", req.RepoFullName,
		)
	}
	return OwnershipResult{}, ErrOwnershipUnconfigured
}

func newStrictOwnershipHTTPClient(base *http.Client, allowInsecureLoopback bool) *http.Client {
	client := &http.Client{Timeout: 15 * time.Second}
	if base != nil {
		copied := *base
		if copied.Timeout == 0 {
			copied.Timeout = 15 * time.Second
		}
		client = &copied
	}
	// Never follow redirects on authenticated outbound calls, unconditionally overriding
	// any caller-provided CheckRedirect (Invariant #23).
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errOwnershipRedirectBlocked
	}
	if !allowInsecureLoopback {
		var tr *http.Transport
		if existing, ok := client.Transport.(*http.Transport); ok && existing != nil {
			tr = existing.Clone()
		} else {
			tr = http.DefaultTransport.(*http.Transport).Clone()
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.Proxy = nil // Disable implicit env proxy bypass on public-IP dial guard.
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if !isPublicIP(ipAddr.IP) {
					return nil, errOwnershipSSRFBlocked
				}
			}
			for _, ipAddr := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				err = dialErr
			}
			return nil, err
		}
		client.Transport = tr
	}
	return client
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Block RFC 6598 CGNAT 100.64.0.0/10 and benchmark/reserved blocks.
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		if v4[0] == 0 || v4[0] >= 224 {
			return false
		}
	}
	return true
}
