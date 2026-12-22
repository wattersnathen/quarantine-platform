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
	"time"
)

const DefaultAPIBaseURL = "https://api.github.com"

// WorkflowDispatchRequest describes a GitHub Actions workflow_dispatch invocation.
type WorkflowDispatchRequest struct {
	RepoFullName string
	WorkflowFile string
	Ref          string
	Inputs       map[string]string
}

// WorkflowDispatcher triggers GitHub Actions workflows for deliberate re-runs
// (HEARTBEAT, BURN_IN, DIAGNOSE). Calls MUST occur asynchronously in River workers
// outside any open Postgres transaction (Invariant #12).
type WorkflowDispatcher interface {
	DispatchWorkflow(ctx context.Context, req WorkflowDispatchRequest) error
}

// DispatchError classifies GitHub workflow_dispatch failures so River retries transient
// 5xx/429/network errors and cancels permanent 4xx configuration errors.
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

// WorkflowDispatcherConfig configures HTTPWorkflowDispatcher.
type WorkflowDispatcherConfig struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// HTTPWorkflowDispatcher calls the GitHub REST API workflow_dispatch endpoint.
type HTTPWorkflowDispatcher struct {
	baseURL string
	token   string
	client  *http.Client
}

// NewHTTPWorkflowDispatcher builds a GitHub Actions workflow_dispatch REST client.
func NewHTTPWorkflowDispatcher(cfg WorkflowDispatcherConfig) *HTTPWorkflowDispatcher {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPWorkflowDispatcher{
		baseURL: baseURL,
		token:   strings.TrimSpace(cfg.Token),
		client:  client,
	}
}

// DispatchWorkflow invokes POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches.
func (d *HTTPWorkflowDispatcher) DispatchWorkflow(ctx context.Context, req WorkflowDispatchRequest) error {
	if d.token == "" {
		return &DispatchError{
			Retryable: false,
			Message:   "github workflow dispatch token is not configured",
		}
	}

	owner, repo, ok := splitRepoFullName(req.RepoFullName)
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
	httpReq.Header.Set("Authorization", "Bearer "+d.token)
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
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return &DispatchError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Message:    msg,
	}
}

// NoopWorkflowDispatcher logs dispatch intents without making network calls (local dev fallback).
type NoopWorkflowDispatcher struct {
	Logger *slog.Logger
}

func (n NoopWorkflowDispatcher) DispatchWorkflow(_ context.Context, req WorkflowDispatchRequest) error {
	if n.Logger != nil {
		n.Logger.Warn("github workflow_dispatch token unset; skipping outbound dispatch (noop)",
			"repo", req.RepoFullName,
			"workflow", req.WorkflowFile,
			"ref", req.Ref,
			"mode", req.Inputs["mode"],
			"rerun_job_id", req.Inputs["rerun_job_id"],
		)
	}
	return nil
}

func splitRepoFullName(fullName string) (string, string, bool) {
	parts := strings.Split(strings.TrimSpace(fullName), "/")
	if len(parts) != 2 {
		return "", "", false
	}
	owner := strings.TrimSpace(parts[0])
	repo := strings.TrimSpace(parts[1])
	if owner == "" || repo == "" {
		return "", "", false
	}
	return owner, repo, true
}
