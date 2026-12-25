package github

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestVerifyWebhookSignature(t *testing.T) {
	secret := "super-secret-gh-key"
	body := []byte(`{"action":"closed","pull_request":{"merged":true}}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	validSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if err := VerifyWebhookSignature(secret, validSig, body); err != nil {
		t.Fatalf("expected valid signature to succeed, got %v", err)
	}
	if err := VerifyWebhookSignature(secret, "sha256=deadbeef", body); err == nil {
		t.Fatalf("expected short/invalid signature to fail")
	}
	if err := VerifyWebhookSignature(secret, "sha1="+hex.EncodeToString(mac.Sum(nil)), body); err == nil {
		t.Fatalf("expected non-sha256 prefix to fail")
	}
	if err := VerifyWebhookSignature("wrong", validSig, body); err == nil {
		t.Fatalf("expected mismatched secret to fail")
	}
	if err := VerifyWebhookSignature("", validSig, body); err == nil {
		t.Fatalf("expected empty secret to fail")
	}
}

func TestHTTPPullRequestClient_ListsFilesAndBlocksRedirects(t *testing.T) {
	orgID := uuid.New()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/redirect/pulls/1/files" {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-pr-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]PullRequestFile{
			{Status: "renamed", PreviousFilename: "tests/old.spec.ts", Filename: "tests/new.spec.ts"},
			{Status: "modified", Filename: "tests/other.spec.ts"},
		})
	}))
	defer srv.Close()

	client := NewHTTPPullRequestClient(PullRequestClientConfig{
		BaseURL:               srv.URL,
		Token:                 "tok-pr-1",
		AllowedOrgID:          orgID,
		AllowInsecureLoopback: true,
	})

	files, err := client.ListPullRequestFiles(context.Background(), PullRequestFilesRequest{
		OrgID:        orgID,
		RepoFullName: "acme/web",
		PRNumber:     42,
	})
	if err != nil {
		t.Fatalf("ListPullRequestFiles: %v", err)
	}
	if len(files) != 2 || files[0].PreviousFilename != "tests/old.spec.ts" || files[0].Filename != "tests/new.spec.ts" {
		t.Fatalf("unexpected files: %+v", files)
	}

	// Cross-tenant org check (CWE-862).
	if _, err := client.ListPullRequestFiles(context.Background(), PullRequestFilesRequest{
		OrgID:        uuid.New(),
		RepoFullName: "acme/web",
		PRNumber:     42,
	}); err == nil {
		t.Fatalf("expected cross-tenant org ID to be rejected")
	}

	// Redirect blocking check (Invariant #23).
	if _, err := client.ListPullRequestFiles(context.Background(), PullRequestFilesRequest{
		OrgID:        orgID,
		RepoFullName: "acme/redirect",
		PRNumber:     1,
	}); err == nil {
		t.Fatalf("expected outbound redirect to be blocked")
	}
}
