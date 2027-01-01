package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	MaxCheckRunAnnotationsPerRequest = 50
	MaxCheckRunActions               = 3
	MaxCheckRunActionLabelLen        = 20
	MaxCheckRunActionDescriptionLen  = 40
	MaxCheckRunActionIdentifierLen   = 20
	MaxCheckRunAnnotationTitleLen    = 255
	MaxCheckRunFieldChars            = 65535
)

// CheckRunAnnotation represents a single inline GitHub Check Run annotation.
type CheckRunAnnotation struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	AnnotationLevel string `json:"annotation_level"` // "notice" | "warning" | "failure"
	Title           string `json:"title,omitempty"`
	Message         string `json:"message"`
}

// CheckRunAction represents a single GitHub App Check Run interactive button (max 3 per Check Run).
// GitHub enforces strict length limits: label <= 20, description <= 40, identifier <= 20.
type CheckRunAction struct {
	Label       string `json:"label"`
	Description string `json:"description"`
	Identifier  string `json:"identifier"`
}

// CheckRunOutput holds the Check Run summary, details text, and inline annotations.
type CheckRunOutput struct {
	Title       string               `json:"title"`
	Summary     string               `json:"summary"`
	Text        string               `json:"text,omitempty"`
	Annotations []CheckRunAnnotation `json:"annotations,omitempty"`
}

// CheckRunCreateRequest describes a tenant-bound POST /repos/{owner}/{repo}/check-runs call.
type CheckRunCreateRequest struct {
	OrgID          uuid.UUID
	InstallationID int64
	RepoFullName   string
	Name           string
	HeadSHA        string
	ExternalID     string
	DetailsURL     string
	Conclusion     string // "success" | "failure" | "neutral" | "action_required"
	Output         CheckRunOutput
	Actions        []CheckRunAction
}

// CheckRunUpdateRequest describes a tenant-bound PATCH /repos/{owner}/{repo}/check-runs/{id} call.
type CheckRunUpdateRequest struct {
	OrgID          uuid.UUID
	InstallationID int64
	RepoFullName   string
	CheckRunID     int64
	ExternalID     string
	DetailsURL     string
	Conclusion     string
	Output         CheckRunOutput
	Actions        []CheckRunAction
}

// CheckRunResult captures the GitHub-assigned check_run ID and HTML URL.
type CheckRunResult struct {
	ID      int64
	HTMLURL string
}

// CheckRunClient publishes and updates GitHub App Check Runs with interactive buttons.
// Calls MUST execute asynchronously in River workers outside any open DB tx (Invariant #12).
type CheckRunClient interface {
	CreateCheckRun(ctx context.Context, req CheckRunCreateRequest) (CheckRunResult, error)
	UpdateCheckRun(ctx context.Context, req CheckRunUpdateRequest) (CheckRunResult, error)
}

// CheckRunClientConfigured reports whether c is backed by configured credentials.
func CheckRunClientConfigured(c CheckRunClient) bool {
	if c == nil {
		return false
	}
	if _, ok := c.(UnconfiguredCheckRunClient); ok {
		return false
	}
	if _, ok := c.(*UnconfiguredCheckRunClient); ok {
		return false
	}
	return true
}

// CheckRunClientRequiresInstallationBinding reports whether every Check Run publish requires
// a verified org_github_installations row owned by the tenant (CWE-862).
func CheckRunClientRequiresInstallationBinding(c CheckRunClient) bool {
	if checker, ok := c.(InstallationBindingChecker); ok {
		return checker.RequiresInstallationBinding()
	}
	return false
}

// CheckRunClientConfig configures HTTPCheckRunClient.
type CheckRunClientConfig struct {
	BaseURL               string
	AllowInsecureLoopback bool

	// TokenProvider overrides Token/AllowedOrgID when using per-installation GitHub App tokens.
	TokenProvider TokenProvider

	// Token + AllowedOrgID (+ optional AllowedRepos) bind a single-org static token strictly
	// to one organization (CWE-862). Note: GitHub interactive requested_action buttons require
	// a GitHub App installation token; static token mode is primarily for tests.
	Token        string
	AllowedOrgID uuid.UUID
	AllowedRepos []string

	// AllowAnyOrgForTest permits integration tests with multiple seeded orgs to share a stub server.
	// MUST NEVER be enabled in production server wiring.
	AllowAnyOrgForTest bool

	HTTPClient *http.Client
}

// HTTPCheckRunClient calls the GitHub Checks REST API using SSRF-safe, redirect-blocking HTTP.
type HTTPCheckRunClient struct {
	baseURL             string
	tokenProvider       TokenProvider
	client              *http.Client
	initErr             error
	requireInstallation bool
}

// RequiresInstallationBinding reports whether every Check Run publish requires a verified
// org_github_installations binding.
func (c *HTTPCheckRunClient) RequiresInstallationBinding() bool {
	return c.requireInstallation
}

// NewHTTPCheckRunClient builds an SSRF-safe, redirect-blocking GitHub Checks REST client.
func NewHTTPCheckRunClient(cfg CheckRunClientConfig) *HTTPCheckRunClient {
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

	return &HTTPCheckRunClient{
		baseURL:             baseURL,
		tokenProvider:       tp,
		client:              newStrictOwnershipHTTPClient(cfg.HTTPClient, cfg.AllowInsecureLoopback),
		initErr:             initErr,
		requireInstallation: requireInstallation,
	}
}

// ValidateCheckRunActions validates GitHub's strict limits for interactive Check Run buttons.
func ValidateCheckRunActions(actions []CheckRunAction) error {
	if len(actions) > MaxCheckRunActions {
		return fmt.Errorf("github check run supports at most %d actions (got %d)", MaxCheckRunActions, len(actions))
	}
	seen := make(map[string]struct{}, len(actions))
	for i, a := range actions {
		label := strings.TrimSpace(a.Label)
		desc := strings.TrimSpace(a.Description)
		ident := strings.TrimSpace(a.Identifier)
		if label == "" || utf8.RuneCountInString(label) > MaxCheckRunActionLabelLen {
			return fmt.Errorf("check run action[%d] label %q must be 1..%d chars", i, a.Label, MaxCheckRunActionLabelLen)
		}
		if desc == "" || utf8.RuneCountInString(desc) > MaxCheckRunActionDescriptionLen {
			return fmt.Errorf("check run action[%d] description %q must be 1..%d chars", i, a.Description, MaxCheckRunActionDescriptionLen)
		}
		if ident == "" || utf8.RuneCountInString(ident) > MaxCheckRunActionIdentifierLen {
			return fmt.Errorf("check run action[%d] identifier %q must be 1..%d chars", i, a.Identifier, MaxCheckRunActionIdentifierLen)
		}
		if _, dup := seen[ident]; dup {
			return fmt.Errorf("duplicate check run action identifier %q", ident)
		}
		seen[ident] = struct{}{}
	}
	return nil
}

// CreateCheckRun creates a GitHub App Check Run (batching >50 annotations via PATCH chunks).
// If the initial POST succeeds and a subsequent annotation PATCH fails, the returned CheckRunResult
// still carries the created GitHub Check Run ID so callers can persist it and PATCH on retry.
func (c *HTTPCheckRunClient) CreateCheckRun(ctx context.Context, req CheckRunCreateRequest) (CheckRunResult, error) {
	if c.initErr != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: c.initErr.Error()}
	}
	if c.tokenProvider == nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: "github check run client token provider is not configured"}
	}
	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}
	headSHA := strings.TrimSpace(req.HeadSHA)
	if headSHA == "" {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: "check run head_sha is required"}
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Quarantine Platform"
	}
	if err := ValidateCheckRunActions(req.Actions); err != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: err.Error()}
	}

	token, err := c.mintChecksWriteToken(ctx, req.OrgID, req.InstallationID, req.RepoFullName)
	if err != nil {
		return CheckRunResult{}, err
	}

	allAnnotations := sanitizeCheckRunAnnotations(req.Output.Annotations)
	multiBatch := len(allAnnotations) > MaxCheckRunAnnotationsPerRequest
	firstAnnotations := allAnnotations
	if multiBatch {
		firstAnnotations = allAnnotations[:MaxCheckRunAnnotationsPerRequest]
	}

	// Publish Batch 1 as status="completed" with the authoritative conclusion and actions so a
	// transient or permanent failure on a subsequent >50 annotation PATCH chunk can never strand
	// the PR Check Run permanently in_progress.
	payload := map[string]any{
		"name":        name,
		"head_sha":    headSHA,
		"external_id": strings.TrimSpace(req.ExternalID),
		"status":      "completed",
		"output": CheckRunOutput{
			Title:       boundCheckRunRunes(req.Output.Title, MaxCheckRunAnnotationTitleLen),
			Summary:     boundCheckRunText(req.Output.Summary, MaxCheckRunFieldChars),
			Text:        boundCheckRunText(req.Output.Text, MaxCheckRunFieldChars),
			Annotations: firstAnnotations,
		},
	}
	if strings.TrimSpace(req.DetailsURL) != "" {
		payload["details_url"] = strings.TrimSpace(req.DetailsURL)
	}
	if strings.TrimSpace(req.Conclusion) != "" {
		payload["conclusion"] = strings.TrimSpace(req.Conclusion)
	}
	if len(req.Actions) > 0 {
		payload["actions"] = req.Actions
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/check-runs", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	created, err := c.sendCheckRunRequest(ctx, http.MethodPost, endpoint, token, payload)
	if err != nil {
		return CheckRunResult{}, err
	}
	if !multiBatch {
		return created, nil
	}

	// Append remaining annotations via PATCH in chunks of 50.
	patchEndpoint := fmt.Sprintf("%s/repos/%s/%s/check-runs/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), created.ID)
	for start := MaxCheckRunAnnotationsPerRequest; start < len(allAnnotations); start += MaxCheckRunAnnotationsPerRequest {
		end := start + MaxCheckRunAnnotationsPerRequest
		if end > len(allAnnotations) {
			end = len(allAnnotations)
		}
		patchBody := map[string]any{
			"output": CheckRunOutput{
				Title:       boundCheckRunRunes(req.Output.Title, MaxCheckRunAnnotationTitleLen),
				Summary:     boundCheckRunText(req.Output.Summary, MaxCheckRunFieldChars),
				Text:        boundCheckRunText(req.Output.Text, MaxCheckRunFieldChars),
				Annotations: allAnnotations[start:end],
			},
		}
		updated, err := c.sendCheckRunRequest(ctx, http.MethodPatch, patchEndpoint, token, patchBody)
		if err != nil {
			// Preserve created.ID so caller persists it and retries via PATCH.
			return created, err
		}
		if updated.HTMLURL != "" {
			created.HTMLURL = updated.HTMLURL
		}
	}
	return created, nil
}

// UpdateCheckRun updates an existing GitHub App Check Run in place via PATCH, clearing stale
// interactive buttons when Actions is empty.
func (c *HTTPCheckRunClient) UpdateCheckRun(ctx context.Context, req CheckRunUpdateRequest) (CheckRunResult, error) {
	if c.initErr != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: c.initErr.Error()}
	}
	if c.tokenProvider == nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: "github check run client token provider is not configured"}
	}
	if req.CheckRunID <= 0 {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: "check_run_id must be positive for update"}
	}
	owner, repo, ok := ValidateRepoFullName(req.RepoFullName)
	if !ok {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("invalid github repository full name %q", req.RepoFullName)}
	}
	if err := ValidateCheckRunActions(req.Actions); err != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: err.Error()}
	}

	token, err := c.mintChecksWriteToken(ctx, req.OrgID, req.InstallationID, req.RepoFullName)
	if err != nil {
		return CheckRunResult{}, err
	}

	allAnnotations := sanitizeCheckRunAnnotations(req.Output.Annotations)
	firstAnnotations := allAnnotations
	if len(allAnnotations) > MaxCheckRunAnnotationsPerRequest {
		firstAnnotations = allAnnotations[:MaxCheckRunAnnotationsPerRequest]
	}

	actions := req.Actions
	if actions == nil {
		actions = []CheckRunAction{}
	}

	patchEndpoint := fmt.Sprintf("%s/repos/%s/%s/check-runs/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), req.CheckRunID)
	payload := map[string]any{
		"status":  "completed",
		"actions": actions,
		"output": CheckRunOutput{
			Title:       boundCheckRunRunes(req.Output.Title, MaxCheckRunAnnotationTitleLen),
			Summary:     boundCheckRunText(req.Output.Summary, MaxCheckRunFieldChars),
			Text:        boundCheckRunText(req.Output.Text, MaxCheckRunFieldChars),
			Annotations: firstAnnotations,
		},
	}
	if strings.TrimSpace(req.ExternalID) != "" {
		payload["external_id"] = strings.TrimSpace(req.ExternalID)
	}
	if strings.TrimSpace(req.DetailsURL) != "" {
		payload["details_url"] = strings.TrimSpace(req.DetailsURL)
	}
	if strings.TrimSpace(req.Conclusion) != "" {
		payload["conclusion"] = strings.TrimSpace(req.Conclusion)
	}

	res, err := c.sendCheckRunRequest(ctx, http.MethodPatch, patchEndpoint, token, payload)
	if err != nil {
		return CheckRunResult{}, err
	}

	for start := MaxCheckRunAnnotationsPerRequest; start < len(allAnnotations); start += MaxCheckRunAnnotationsPerRequest {
		end := start + MaxCheckRunAnnotationsPerRequest
		if end > len(allAnnotations) {
			end = len(allAnnotations)
		}
		chunkBody := map[string]any{
			"output": CheckRunOutput{
				Title:       boundCheckRunRunes(req.Output.Title, MaxCheckRunAnnotationTitleLen),
				Summary:     boundCheckRunText(req.Output.Summary, MaxCheckRunFieldChars),
				Text:        boundCheckRunText(req.Output.Text, MaxCheckRunFieldChars),
				Annotations: allAnnotations[start:end],
			},
		}
		updated, err := c.sendCheckRunRequest(ctx, http.MethodPatch, patchEndpoint, token, chunkBody)
		if err != nil {
			return res, err
		}
		if updated.HTMLURL != "" {
			res.HTMLURL = updated.HTMLURL
		}
	}

	return res, nil
}

func (c *HTTPCheckRunClient) mintChecksWriteToken(ctx context.Context, orgID uuid.UUID, installationID int64, repoFullName string) (string, error) {
	req := WorkflowDispatchRequest{
		OrgID:          orgID,
		InstallationID: installationID,
		RepoFullName:   repoFullName,
	}
	if appTP, ok := c.tokenProvider.(*AppInstallationTokenProvider); ok {
		return appTP.TokenForPermissions(ctx, req, map[string]string{
			"checks": "write",
		})
	}
	return c.tokenProvider.TokenForDispatch(ctx, req)
}

func (c *HTTPCheckRunClient) sendCheckRunRequest(ctx context.Context, method, endpoint, token string, body any) (CheckRunResult, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("marshal check run request: %v", err)}
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return CheckRunResult{}, &DispatchError{Retryable: false, Message: fmt.Sprintf("build check run request: %v", err)}
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "quarantine-platform-api")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, errOwnershipRedirectBlocked) {
			return CheckRunResult{}, &DispatchError{Retryable: false, Message: "github check run outbound redirect blocked"}
		}
		if errors.Is(err, errOwnershipSSRFBlocked) {
			return CheckRunResult{}, &DispatchError{Retryable: false, Message: "github check run connection to non-public IP blocked"}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return CheckRunResult{}, fmt.Errorf("github check run request canceled: %w", err)
		}
		return CheckRunResult{}, &DispatchError{Retryable: true, Message: "github check run transport request failed"}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return CheckRunResult{}, &DispatchError{Retryable: true, Message: "failed reading github check run response"}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Inspect upstream body strictly in-memory for rate-limit detection; never persist
		// raw upstream error text into tenant-visible fields or operational logs (CWE-201).
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
			(resp.StatusCode == http.StatusForbidden && isRateLimited(resp, string(respBody)))
		statusText := http.StatusText(resp.StatusCode)
		if statusText == "" {
			statusText = "error"
		}
		return CheckRunResult{}, &DispatchError{
			StatusCode: resp.StatusCode,
			Retryable:  retryable,
			Message:    fmt.Sprintf("github checks API returned HTTP %d (%s)", resp.StatusCode, statusText),
		}
	}

	var parsed struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID <= 0 {
		return CheckRunResult{}, &DispatchError{Retryable: true, Message: "github checks API response missing positive check run id"}
	}
	return CheckRunResult{
		ID:      parsed.ID,
		HTMLURL: strings.TrimSpace(parsed.HTMLURL),
	}, nil
}

func boundCheckRunRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

func sanitizeCheckRunAnnotations(in []CheckRunAnnotation) []CheckRunAnnotation {
	if len(in) == 0 {
		return nil
	}
	out := make([]CheckRunAnnotation, len(in))
	for i, a := range in {
		a.Title = boundCheckRunRunes(strings.TrimSpace(a.Title), MaxCheckRunAnnotationTitleLen)
		a.Message = boundCheckRunText(a.Message, MaxCheckRunFieldChars)
		out[i] = a
	}
	return out
}

func boundCheckRunText(s string, maxChars int) string {
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	notice := "\n\n_Truncated to fit GitHub's 65,535-character Check Run limit._"
	budget := maxChars - utf8.RuneCountInString(notice)
	if budget < 0 {
		budget = 0
	}
	runes := []rune(s)
	return string(runes[:budget]) + notice
}

// UnconfiguredCheckRunClient fails closed when no GitHub App Check Run credentials are configured.
type UnconfiguredCheckRunClient struct {
	Logger *slog.Logger
}

func (u UnconfiguredCheckRunClient) CreateCheckRun(_ context.Context, req CheckRunCreateRequest) (CheckRunResult, error) {
	if u.Logger != nil {
		u.Logger.Warn("github check run client is unconfigured", "org_id", req.OrgID, "repo", req.RepoFullName)
	}
	return CheckRunResult{}, &DispatchError{
		Retryable: false,
		Message:   "github check run client is not configured (set GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY)",
	}
}

func (u UnconfiguredCheckRunClient) UpdateCheckRun(_ context.Context, req CheckRunUpdateRequest) (CheckRunResult, error) {
	if u.Logger != nil {
		u.Logger.Warn("github check run client is unconfigured", "org_id", req.OrgID, "repo", req.RepoFullName, "check_run_id", req.CheckRunID)
	}
	return CheckRunResult{}, &DispatchError{
		Retryable: false,
		Message:   "github check run client is not configured (set GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY)",
	}
}

// ValidGitHubUsername reports whether login matches GitHub's username format (1..39 alnum/hyphen, no leading/trailing hyphen).
func ValidGitHubUsername(login string) bool {
	trimmed := strings.TrimSpace(login)
	if trimmed == "" || strings.HasSuffix(trimmed, "-") || strings.Contains(trimmed, "--") {
		return false
	}
	return githubOwnerRe.MatchString(trimmed)
}
