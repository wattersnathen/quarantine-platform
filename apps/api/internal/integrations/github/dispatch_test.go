package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPWorkflowDispatcher_SuccessAndErrorClassification(t *testing.T) {
	t.Run("204 success sends expected headers and payload", func(t *testing.T) {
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
			BaseURL: srv.URL,
			Token:   "ghs_secret_token",
		})
		err := d.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
			RepoFullName: "acme/web-e2e",
			WorkflowFile: "quarantine-rerun.yml",
			Ref:          "main",
			Inputs:       map[string]string{"mode": "BURN_IN", "repeat_count": "10"},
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
	})

	cases := []struct {
		name      string
		status    int
		retryable bool
	}{
		{"500 is retryable", http.StatusInternalServerError, true},
		{"503 is retryable", http.StatusServiceUnavailable, true},
		{"429 is retryable", http.StatusTooManyRequests, true},
		{"404 is non-retryable", http.StatusNotFound, false},
		{"422 is non-retryable", http.StatusUnprocessableEntity, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"message":"error"}`))
			}))
			defer srv.Close()

			d := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{BaseURL: srv.URL, Token: "tok"})
			err := d.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
				RepoFullName: "acme/web",
				WorkflowFile: "quarantine-rerun.yml",
				Ref:          "main",
			})
			if err == nil {
				t.Fatalf("expected error for status %d", tc.status)
			}
			if IsRetryable(err) != tc.retryable {
				t.Fatalf("expected IsRetryable=%t for status %d, got %t (%v)", tc.retryable, tc.status, IsRetryable(err), err)
			}
		})
	}

	t.Run("missing token and bad repo name are non-retryable", func(t *testing.T) {
		dNoTok := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{BaseURL: "http://127.0.0.1:1"})
		err := dNoTok.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{RepoFullName: "acme/web"})
		if err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable error for missing token, got %v", err)
		}

		dBadRepo := NewHTTPWorkflowDispatcher(WorkflowDispatcherConfig{BaseURL: "http://127.0.0.1:1", Token: "tok"})
		err = dBadRepo.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{RepoFullName: "invalid-no-slash"})
		if err == nil || IsRetryable(err) {
			t.Fatalf("expected non-retryable error for invalid repo name, got %v", err)
		}
	})
}
