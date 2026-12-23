package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestHTTPWorkflowDispatcher_SuccessAndErrorClassification(t *testing.T) {
	orgA := uuid.New()
	orgB := uuid.New()

	t.Run("204 success sends expected headers and payload for authorized org", func(t *testing.T) {
		var gotAuth, gotPath, gotRef string
		var gotInputs map[string]string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotPath = r.URL.Path
			var body struct {
				Ref    string            `json:"ref"`
				Inputs map[string]string `json:"inputs"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotRef = body.Ref
			gotInputs = body.Inputs
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		d := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{
			BaseURL:               srv.URL,
			AllowInsecureLoopback: true,
			Token:                 "ghs_secret_token",
			AllowedOrgID:          orgA,
		})
		err := d.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			OrgID:          orgA,
			InstallationID: 12345,
			RepoFullName:   "acme/web-e2e",
			WorkflowFile:   "quarantine-rerun.yml",
			Ref:            "main",
			Inputs:         map[string]string{"mode": "BURN_IN", "repeat_count": "10"},
		})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if gotAuth != "Bearer ghs_secret_token" {
			t.Fatalf("unexpected Authorization header: %q", gotAuth)
		}
		if gotPath != "/repos/acme/web-e2e/actions/workflows/quarantine-rerun.yml/dispatches" {
			t.Fatalf("unexpected path: %q", gotPath)
		}
		if gotRef != "main" || gotInputs["mode"] != "BURN_IN" || gotInputs["repeat_count"] != "10" {
			t.Fatalf("unexpected payload ref=%q inputs=%+v", gotRef, gotInputs)
		}

		// CWE-862: different org MUST be rejected by static token scope!
		err = d.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			OrgID:          orgB,
			InstallationID: 12345,
			RepoFullName:   "acme/web-e2e",
			WorkflowFile:   "quarantine-rerun.yml",
			Ref:            "main",
		})
		if err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable 403 for unauthorized org, got %v", err)
		}
	})

	t.Run("rejects plaintext http:// base URLs (CWE-319)", func(t *testing.T) {
		dRemoteHTTP := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{
			BaseURL:      "http://api.github.example",
			Token:        "secret",
			AllowedOrgID: orgA,
		})
		if err := dRemoteHTTP.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			OrgID:        orgA,
			RepoFullName: "acme/web",
		}); err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable error for non-HTTPS base URL, got %v", err)
		}

		// Loopback http:// MUST also be rejected unless AllowInsecureLoopback is explicitly set.
		dLoopbackWithoutFlag := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{
			BaseURL:      "http://127.0.0.1:9999",
			Token:        "secret",
			AllowedOrgID: orgA,
		})
		if err := dLoopbackWithoutFlag.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			OrgID:        orgA,
			RepoFullName: "acme/web",
		}); err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable error for loopback http:// without test flag, got %v", err)
		}
	})

	cases := []struct {
		name      string
		status    int
		headers   map[string]string
		body      string
		retryable bool
	}{
		{"500 is retryable", http.StatusInternalServerError, nil, `{"message":"error"}`, true},
		{"503 is retryable", http.StatusServiceUnavailable, nil, `{"message":"error"}`, true},
		{"429 is retryable", http.StatusTooManyRequests, nil, `{"message":"too many"}`, true},
		{"403 with Retry-After is retryable", http.StatusForbidden, map[string]string{"Retry-After": "60"}, `{"message":"forbidden"}`, true},
		{"403 with X-RateLimit-Remaining 0 is retryable", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0"}, `{"message":"forbidden"}`, true},
		{"403 with rate limit body is retryable", http.StatusForbidden, nil, `{"message":"API rate limit exceeded"}`, true},
		{"403 with abuse detection body is retryable", http.StatusForbidden, nil, `{"message":"You have triggered an abuse detection mechanism"}`, true},
		{"plain 403 permission error is non-retryable", http.StatusForbidden, nil, `{"message":"Resource not accessible by integration"}`, false},
		{"404 is non-retryable", http.StatusNotFound, nil, `{"message":"Not Found"}`, false},
		{"422 is non-retryable", http.StatusUnprocessableEntity, nil, `{"message":"Invalid ref"}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			d := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{
				BaseURL:               srv.URL,
				AllowInsecureLoopback: true,
				Token:                 "tok",
				AllowedOrgID:          orgA,
			})
			err := d.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
				OrgID:        orgA,
				RepoFullName: "acme/web",
				WorkflowFile: "quarantine-rerun.yml",
				Ref:          "main",
			})
			if err == nil {
				t.Fatalf("expected error for status %d", tc.status)
			}
			if IsRetryable(err) != tc.retryable {
				t.Fatalf("expected IsRetryable=%t for %s, got %t (%v)", tc.retryable, tc.name, IsRetryable(err), err)
			}
		})
	}

	t.Run("unconfigured dispatcher fails closed (never reports success)", func(t *testing.T) {
		err := (UnconfiguredWorkflowDispatcher{}).DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			OrgID:        orgA,
			RepoFullName: "acme/web",
		})
		if err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable error from UnconfiguredWorkflowDispatcher, got %v", err)
		}
	})

	t.Run("InstallationAuthorizesRepo enforces owner and optional allowlist", func(t *testing.T) {
		if !InstallationAuthorizesRepo("acme", nil, "acme/web-e2e") {
			t.Fatalf("expected acme installation to authorize acme/web-e2e")
		}
		if InstallationAuthorizesRepo("beta", nil, "acme/web-e2e") {
			t.Fatalf("expected beta installation to reject acme/web-e2e")
		}
		if !InstallationAuthorizesRepo("acme", []string{"acme/web-e2e"}, "ACME/web-e2e") {
			t.Fatalf("expected case-insensitive allowlist match")
		}
		if InstallationAuthorizesRepo("acme", []string{"acme/other"}, "acme/web-e2e") {
			t.Fatalf("expected repo outside allowlist to be rejected")
		}
	})
}
