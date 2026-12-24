package drift

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateAPIBaseURL(t *testing.T) {
	tests := []struct {
		name      string
		url       string
		allowLoop bool
		expectErr bool
	}{
		{"empty_defaults_ok", "", false, false},
		{"https_ok", "https://generativelanguage.googleapis.com", false, false},
		{"http_remote_rejected", "http://generativelanguage.googleapis.com", false, true},
		{"http_loopback_rejected_without_flag", "http://127.0.0.1:8080", false, true},
		{"http_loopback_allowed_with_flag", "http://127.0.0.1:8080", true, false},
		{"http_localhost_allowed_with_flag", "http://localhost:8080", true, false},
		{"http_remote_rejected_even_with_flag", "http://example.com", true, true},
		{"userinfo_rejected", "https://user:pass@generativelanguage.googleapis.com", false, true},
		{"ftp_rejected", "ftp://generativelanguage.googleapis.com", false, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAPIBaseURL(tc.url, tc.allowLoop)
			if tc.expectErr && err == nil {
				t.Fatalf("expected error for %q (allowLoop=%v), got nil", tc.url, tc.allowLoop)
			}
			if !tc.expectErr && err != nil {
				t.Fatalf("expected nil for %q (allowLoop=%v), got %v", tc.url, tc.allowLoop, err)
			}
		})
	}
}

func TestUnconfiguredProvidersFailSafe(t *testing.T) {
	emb := UnconfiguredEmbedder{}
	if _, err := emb.Embed(context.Background(), "hello"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured from UnconfiguredEmbedder, got %v", err)
	}

	judge := UnconfiguredDriftJudge{}
	v, err := judge.Classify(context.Background(), DriftInput{})
	if err != nil {
		t.Fatalf("unexpected error from UnconfiguredDriftJudge: %v", err)
	}
	if v.Verdict != VerdictUncertain {
		t.Fatalf("expected VerdictUncertain from UnconfiguredDriftJudge, got %s", v.Verdict)
	}
}

func TestGeminiClient_EmbedAndClassify(t *testing.T) {
	vec := make([]float32, EmbeddingDimensions)
	vec[0] = 1.0

	var lastHeaderKey string
	var lastPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastHeaderKey = r.Header.Get("x-goog-api-key")
		lastPath = r.URL.Path
		if r.URL.RawQuery != "" {
			t.Errorf("API key must not be passed in URL query string, got %q", r.URL.RawQuery)
		}
		if strings.HasSuffix(r.URL.Path, ":embedContent") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"embedding": map[string]any{"values": vec},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, ":generateContent") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]string{
								{"text": `{"verdict":"NEW_FAILURE_SIGNATURE","confidence":1.25,"diff_summary":"Error changed from TimeoutError to AssertionError 500."}`},
							},
						},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client, err := NewGeminiClient(GeminiConfig{
		APIKey:                "test-gemini-secret",
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewGeminiClient: %v", err)
	}

	gotVec, err := client.EmbeddingProvider().Embed(context.Background(), "TimeoutError: #pay-btn")
	if err != nil {
		t.Fatalf("Embed failed: %v", err)
	}
	if len(gotVec) != EmbeddingDimensions || gotVec[0] != 1.0 {
		t.Fatalf("unexpected embedding length=%d v[0]=%f", len(gotVec), gotVec[0])
	}
	if lastHeaderKey != "test-gemini-secret" {
		t.Fatalf("expected x-goog-api-key header, got %q", lastHeaderKey)
	}
	if !strings.Contains(lastPath, DefaultGeminiEmbeddingModel) {
		t.Fatalf("expected default embedding model in path, got %q", lastPath)
	}

	verdict, err := client.JudgeProvider().Classify(context.Background(), DriftInput{
		SpecCanonicalName: "Checkout > submits order",
		ObservedFailure: ObservedFailureSnapshot{
			ErrorType:         "AssertionError",
			NormalizedMessage: "expected 200 got 500",
		},
	})
	if err != nil {
		t.Fatalf("Classify failed: %v", err)
	}
	if verdict.Verdict != VerdictNewFailureSignature {
		t.Fatalf("expected NEW_FAILURE_SIGNATURE, got %s", verdict.Verdict)
	}
	if verdict.Confidence != 1.0 {
		t.Fatalf("expected confidence clamped to 1.0, got %f", verdict.Confidence)
	}
	if verdict.Model != DefaultGeminiJudgeModel {
		t.Fatalf("expected model=%s, got %s", DefaultGeminiJudgeModel, verdict.Model)
	}
}

func TestGeminiClient_ErrorClassificationAndRedirectBlocking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "rate-limit"):
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"quota exceeded"}`))
		case strings.Contains(r.URL.Path, "bad-key"):
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
		case strings.Contains(r.URL.Path, "redirect"):
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		}
	}))
	defer srv.Close()

	cRetry, _ := NewGeminiClient(GeminiConfig{
		APIKey:                "k",
		BaseURL:               srv.URL,
		JudgeModel:            "rate-limit",
		AllowInsecureLoopback: true,
	})
	_, err := cRetry.Classify(context.Background(), DriftInput{})
	if err == nil || !IsRetryable(err) {
		t.Fatalf("expected retryable error for HTTP 429, got %v", err)
	}

	c401, _ := NewGeminiClient(GeminiConfig{
		APIKey:                "k",
		BaseURL:               srv.URL,
		JudgeModel:            "bad-key",
		AllowInsecureLoopback: true,
	})
	_, err = c401.Classify(context.Background(), DriftInput{})
	if err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable error for HTTP 401, got %v", err)
	}

	cRedirect, _ := NewGeminiClient(GeminiConfig{
		APIKey:                "k",
		BaseURL:               srv.URL,
		JudgeModel:            "redirect",
		AllowInsecureLoopback: true,
	})
	_, err = cRedirect.Classify(context.Background(), DriftInput{})
	if err == nil || !strings.Contains(err.Error(), "redirect") || IsRetryable(err) {
		t.Fatalf("expected non-retryable blocked redirect error, got err=%v retryable=%v", err, IsRetryable(err))
	}

	// Regression (CWE-201): a caller-supplied permissive CheckRedirect MUST NOT bypass noSecretRedirectPolicy.
	cCustomRedirect, _ := NewGeminiClient(GeminiConfig{
		APIKey:                "k",
		BaseURL:               srv.URL,
		JudgeModel:            "redirect",
		AllowInsecureLoopback: true,
		HTTPClient: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return nil
			},
		},
	})
	_, err = cCustomRedirect.Classify(context.Background(), DriftInput{})
	if err == nil || !strings.Contains(err.Error(), "redirect") || IsRetryable(err) {
		t.Fatalf("expected noSecretRedirectPolicy to override permissive caller CheckRedirect, got err=%v", err)
	}
}

func TestSanitizeDriftInput_RetainsClosestSignatureAndRedactsSecrets(t *testing.T) {
	simLow := 0.20
	simHigh := 0.96
	sigs := []SignatureSnapshot{
		{ID: "sig-primary", IsPrimary: true, CosineSimilarity: &simLow, NormalizedMessage: "primary"},
		{ID: "sig-2", CosineSimilarity: &simLow, NormalizedMessage: "alias 2"},
		{ID: "sig-3", CosineSimilarity: &simLow, NormalizedMessage: "alias 3"},
		{ID: "sig-4", CosineSimilarity: &simLow, NormalizedMessage: "alias 4"},
		{ID: "sig-5", CosineSimilarity: &simLow, NormalizedMessage: "alias 5"},
		{ID: "sig-6-closest", CosineSimilarity: &simHigh, NormalizedMessage: "closest match"},
	}

	out := sanitizeDriftInputForPrompt(DriftInput{
		SpecCanonicalName:  "Auth > refreshes session",
		BaselineSignatures: sigs,
		ObservedFailure: ObservedFailureSnapshot{
			ErrorType:         "AssertionError",
			NormalizedMessage: "Authorization: Bearer super_secret_token_12345 qtk_live_abcdef1234567890 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 password=mySecret99",
		},
		ClosestSimilarity: &simHigh,
	})

	if len(out.BaselineSignatures) != 5 {
		t.Fatalf("expected 5 baseline signatures, got %d", len(out.BaselineSignatures))
	}
	if out.BaselineSignatures[0].ID != "sig-6-closest" {
		t.Fatalf("expected closest signature sig-6-closest retained at index 0, got %s", out.BaselineSignatures[0].ID)
	}
	foundPrimary := false
	for _, s := range out.BaselineSignatures {
		if s.ID == "sig-primary" {
			foundPrimary = true
		}
	}
	if !foundPrimary {
		t.Fatalf("expected primary signature retained alongside closest match")
	}

	msg := out.ObservedFailure.NormalizedMessage
	for _, leaked := range []string{"super_secret_token_12345", "qtk_live_abcdef1234567890", "eyJhbGciOiJIUzI1NiJ9", "mySecret99"} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("expected secret %q redacted before LLM submission, got %q", leaked, msg)
		}
	}
}
