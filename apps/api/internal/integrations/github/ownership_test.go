package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestHTTPOwnershipClient_CodeownersAndGitBlameFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app/contents/.github/CODEOWNERS":
			content := "tests/checkout/** @acme/payments @alice\n"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":     "file",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case "/repos/acme/app/commits":
			if r.URL.Query().Get("path") == "tests/legacy/old.spec.ts" {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "bob"}},
				})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	orgID := uuid.New()
	client := NewHTTPOwnershipClient(OwnershipClientConfig{
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test",
		AllowedOrgID:          orgID,
	})

	// CODEOWNERS match
	res, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/app",
		Ref:          "main",
		FilePath:     "tests/checkout/pay.spec.ts",
	})
	if err != nil {
		t.Fatalf("ResolveOwnership CODEOWNERS failed: %v", err)
	}
	if !res.Resolved || res.OwnerHandle != "@alice" || res.OwnerTeam != "@acme/payments" || res.Source != "codeowners" {
		t.Fatalf("unexpected CODEOWNERS result: %+v", res)
	}

	// Git blame fallback
	res, err = client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/app",
		Ref:          "main",
		FilePath:     "tests/legacy/old.spec.ts",
	})
	if err != nil {
		t.Fatalf("ResolveOwnership git_blame failed: %v", err)
	}
	if !res.Resolved || res.OwnerHandle != "@bob" || res.Source != "git_blame" {
		t.Fatalf("unexpected git_blame result: %+v", res)
	}

	// Wrong org rejected by single-org static token pinning (CWE-862)
	_, err = client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        uuid.New(),
		RepoFullName: "acme/app",
		Ref:          "main",
		FilePath:     "tests/checkout/pay.spec.ts",
	})
	if err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable 403 error for unauthorized org, got %v", err)
	}
}

func TestHTTPOwnershipClient_BlocksRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/leak", http.StatusFound)
	}))
	defer srv.Close()

	orgID := uuid.New()
	client := NewHTTPOwnershipClient(OwnershipClientConfig{
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test",
		AllowedOrgID:          orgID,
	})
	_, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/app",
		Ref:          "main",
		FilePath:     "tests/a.spec.ts",
	})
	if err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable redirect block error, got %v", err)
	}
}

func TestHTTPOwnershipClient_SanitizesUpstreamErrorBodiesAndUnconfigured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("SENSITIVE_UPSTREAM_SECRET_ECHO"))
	}))
	defer srv.Close()

	orgID := uuid.New()
	client := NewHTTPOwnershipClient(OwnershipClientConfig{
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_test",
		AllowedOrgID:          orgID,
	})
	_, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/app",
		Ref:          "main",
		FilePath:     "tests/a.spec.ts",
	})
	if err == nil || !IsRetryable(err) {
		t.Fatalf("expected retryable 500 error, got %v", err)
	}
	if strings.Contains(err.Error(), "SENSITIVE_UPSTREAM_SECRET_ECHO") {
		t.Fatalf("upstream error body leaked into DispatchError: %v", err)
	}

	if OwnershipClientConfigured(UnconfiguredOwnershipClient{}) {
		t.Fatalf("expected UnconfiguredOwnershipClient to report configured=false")
	}
	if _, err := (UnconfiguredOwnershipClient{}).ResolveOwnership(context.Background(), OwnershipRequest{OrgID: orgID, RepoFullName: "acme/app"}); !errors.Is(err, ErrOwnershipUnconfigured) {
		t.Fatalf("expected ErrOwnershipUnconfigured, got %v", err)
	}
}
