package jira

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestVerifyWebhookSignature(t *testing.T) {
	secret := "jira-wh-secret"
	body := []byte(`{"webhookEvent":"jira:issue_updated","issue":{"key":"QA-1"}}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	valid := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if err := VerifyWebhookSignature(secret, valid, body); err != nil {
		t.Fatalf("expected valid HMAC: %v", err)
	}
	if err := VerifyWebhookSignature(secret, "sha256=badbeef", body); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
	if err := VerifyWebhookSignature("other", valid, body); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature on wrong secret, got %v", err)
	}
}

func TestValidateBaseURL(t *testing.T) {
	if err := ValidateBaseURL("https://acme.atlassian.net", false); err != nil {
		t.Fatalf("https should pass: %v", err)
	}
	for _, bad := range []string{
		"http://acme.atlassian.net",
		"https://user:pass@acme.atlassian.net",
		"https://127.0.0.1",
		"https://169.254.169.254",
		"https://10.0.0.5",
		"https://localhost",
		"https://acme.atlassian.net?foo=bar",
		"https://acme.atlassian.net#frag",
	} {
		if err := ValidateBaseURL(bad, false); err == nil {
			t.Fatalf("expected %q to fail validation", bad)
		}
	}
	if err := ValidateBaseURL("http://127.0.0.1:8088", true); err != nil {
		t.Fatalf("loopback http with allowInsecureLoopback=true should pass: %v", err)
	}
}

func TestClient_BlocksRedirectsAsNonRetryable(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusCreated)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:               redirector.URL,
		Email:                 "bot@acme.io",
		APIToken:              "secret",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	_, err = client.CreateIssue(context.Background(), CreateIssueRequest{
		ProjectKey:  "QA",
		IssueType:   "Bug",
		Summary:     "test",
		Description: "test",
	})
	if err == nil {
		t.Fatalf("expected redirect error")
	}
	if IsRetryable(err) {
		t.Fatalf("blocked redirect must be non-retryable, got %v", err)
	}
	if targetHit.Load() {
		t.Fatalf("redirect target must never receive Basic/Bearer Authorization header")
	}
}

func TestCreateIssue_SinglePassInterpolationAndCoreFieldProtection(t *testing.T) {
	var gotFields map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Fields map[string]any `json:"fields"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotFields = body.Fields
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"1002","key":"QA-100"}`))
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:               srv.URL,
		APIToken:              "bearer-tok",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	_, err = client.CreateIssue(context.Background(), CreateIssueRequest{
		ProjectKey:  "QA",
		IssueType:   "Bug",
		Summary:     "Original summary",
		Description: "Original description",
		FieldMappings: map[string]any{
			"Description":       "plain string attempt",
			"summary":           "overridden summary",
			"customfield_10001": "{{reason_summary}}",
		},
		TemplateVars: map[string]string{
			"reason_summary": "failed with literal {{owner_handle}}",
			"owner_handle":   "@secret-owner",
		},
	})
	if err != nil {
		t.Fatalf("create issue: %v", err)
	}
	if gotFields["summary"] != "Original summary" {
		t.Fatalf("expected core summary to be protected, got %v", gotFields["summary"])
	}
	if _, ok := gotFields["description"].(map[string]any); !ok {
		t.Fatalf("expected core ADF description map to be protected, got %T", gotFields["description"])
	}
	if gotFields["customfield_10001"] != "failed with literal {{owner_handle}}" {
		t.Fatalf("single-pass replacer must not re-interpolate substituted values, got %v", gotFields["customfield_10001"])
	}
}

func TestCreateIssue_CustomField400Fallback(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		var body struct {
			Fields map[string]any `json:"fields"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, hasBad := body.Fields["customfield_10099"]; hasBad {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":{"customfield_10099":"not on screen"}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"1001","key":"QA-99"}`))
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:               srv.URL,
		Email:                 "bot@acme.io",
		APIToken:              "secret",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	res, err := client.CreateIssue(context.Background(), CreateIssueRequest{
		ProjectKey:    "QA",
		IssueType:     "Bug",
		Summary:       "Quarantined test",
		Description:   "Flaky timeout",
		FieldMappings: map[string]any{"customfield_10099": "{{owner_handle}}"},
		TemplateVars:  map[string]string{"owner_handle": "@payments"},
	})
	if err != nil {
		t.Fatalf("expected fallback success, got %v", err)
	}
	if !res.UsedFallback || res.Key != "QA-99" || attempts.Load() != 2 {
		t.Fatalf("unexpected fallback result: %+v attempts=%d", res, attempts.Load())
	}
}
