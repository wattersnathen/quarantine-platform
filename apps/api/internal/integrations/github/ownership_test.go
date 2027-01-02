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

func TestHTTPOwnershipClient_PathPrefixesCodeownersAndGitBlame(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/monorepo/contents/.github/CODEOWNERS":
			content := strings.Join([]string{
				"* @acme/platform-default @default-owner",
				"/apps/admin/e2e/ @acme/admin-qa @admin-owner",
				"/tests/checkout/ @acme/payments @alice",
				"/tests/explicit-ownerless.spec.ts",
			}, "\n")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":     "file",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
		// Live files at ref: tests/checkout/pay.spec.ts and tests/explicit-ownerless.spec.ts exist;
		// apps/admin/e2e/checkout/pay.spec.ts was DELETED (404 on /contents, even though /commits has history!).
		case "/repos/acme/monorepo/contents/tests/checkout/pay.spec.ts",
			"/repos/acme/monorepo/contents/tests/explicit-ownerless.spec.ts":
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "file"})
		case "/repos/acme/monorepo/commits":
			switch r.URL.Query().Get("path") {
			case "apps/admin/e2e/checkout/pay.spec.ts":
				// Deleted file still has commit history (deletion commit) — MUST NOT beat live file (#3)!
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "deleted-file-author"}},
				})
			case "tests/checkout/pay.spec.ts":
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "alice"}},
				})
			case "tests/explicit-ownerless.spec.ts":
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "ownerless-author"}},
				})
			default:
				_, _ = w.Write([]byte(`[]`))
			}
		case "/repos/acme/blameonly/contents/.github/CODEOWNERS",
			"/repos/acme/blameonly/contents/CODEOWNERS",
			"/repos/acme/blameonly/contents/docs/CODEOWNERS":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/blameonly/contents/apps/web/e2e/checkout.spec.ts":
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "file"})
		case "/repos/acme/blameonly/commits":
			switch r.URL.Query().Get("path") {
			case "apps/admin/e2e/checkout.spec.ts":
				// Deleted file has commit history but 404 on /contents — MUST be skipped (#3)!
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "ghost-author"}},
				})
			case "apps/web/e2e/checkout.spec.ts":
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"author": map[string]any{"login": "dave"}},
				})
			default:
				_, _ = w.Write([]byte(`[]`))
			}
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

	// 1. Deleted prefixed path (`apps/admin/e2e/checkout/pay.spec.ts`, 404 on /contents with commit history)
	// MUST be skipped so live `tests/checkout/pay.spec.ts` resolves to @acme/payments @alice (#3).
	res, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/monorepo",
		Ref:          "main",
		FilePath:     "checkout/pay.spec.ts",
		PathPrefixes: []string{"apps/admin/e2e", "tests", "../escape"},
	})
	if err != nil {
		t.Fatalf("ResolveOwnership with path_prefixes failed: %v", err)
	}
	if !res.Resolved || res.OwnerHandle != "@alice" || res.OwnerTeam != "@acme/payments" || res.Source != "codeowners" {
		t.Fatalf("unexpected disambiguated CODEOWNERS result: %+v", res)
	}

	// 2. Explicitly ownerless live raw path (`tests/explicit-ownerless.spec.ts`) MUST NOT be overridden
	// by nonexistent prefixed path matching `* @default-owner` — falls back cleanly to git_blame (#2).
	resOwnerless, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/monorepo",
		Ref:          "main",
		FilePath:     "tests/explicit-ownerless.spec.ts",
		PathPrefixes: []string{"apps/admin/e2e"},
	})
	if err != nil {
		t.Fatalf("ResolveOwnership ownerless live path failed: %v", err)
	}
	if !resOwnerless.Resolved || resOwnerless.OwnerHandle != "@ownerless-author" || resOwnerless.Source != "git_blame" {
		t.Fatalf("expected ownerless live path to fall back to git_blame (@ownerless-author), got %+v", resOwnerless)
	}

	// 3. Git blame fallback with path_prefixes skips deleted path (`apps/admin/e2e/checkout.spec.ts`)
	// and resolves live `apps/web/e2e/checkout.spec.ts` -> @dave (#3).
	resBlame, err := client.ResolveOwnership(context.Background(), OwnershipRequest{
		OrgID:        orgID,
		RepoFullName: "acme/blameonly",
		Ref:          "main",
		FilePath:     "checkout.spec.ts",
		PathPrefixes: []string{"apps/admin/e2e", "apps/web/e2e"},
	})
	if err != nil {
		t.Fatalf("ResolveOwnership git_blame with path_prefixes failed: %v", err)
	}
	if !resBlame.Resolved || resBlame.OwnerHandle != "@dave" || resBlame.Source != "git_blame" {
		t.Fatalf("unexpected git_blame path_prefixes result: %+v", resBlame)
	}

	// 4. Candidate builder never double-prefixes an already prefixed path, cleans redundant slashes/dots, and drops traversal prefixes.
	cands := buildOwnershipCandidatePaths("tests/checkout/pay.spec.ts", []string{"tests", "../evil", "/./apps/web//e2e/"})
	if len(cands) != 2 || cands[0] != "apps/web/e2e/tests/checkout/pay.spec.ts" || cands[1] != "tests/checkout/pay.spec.ts" {
		t.Fatalf("unexpected candidate paths: %v", cands)
	}
}
