package relevance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
)

func TestEvaluateDeterministicOverlap_SpecAndStackAndRenames(t *testing.T) {
	t.Run("direct spec file overlap", func(t *testing.T) {
		res := EvaluateDeterministicOverlap(
			"tests/checkout.spec.ts",
			nil,
			nil,
			[]github.PullRequestFile{
				{Filename: "docs/readme.md", Status: "modified"},
				{Filename: "tests/checkout.spec.ts", Status: "modified"},
			},
		)
		if !res.HasOverlap || !res.SpecOverlap || res.StackOverlap {
			t.Fatalf("expected spec overlap only, got %+v", res)
		}
		if len(res.OverlappingSpecFiles) != 1 || res.OverlappingSpecFiles[0] != "tests/checkout.spec.ts" {
			t.Fatalf("unexpected overlapping spec files: %+v", res.OverlappingSpecFiles)
		}
	})

	t.Run("runner-relative spec path matches via path_prefixes", func(t *testing.T) {
		res := EvaluateDeterministicOverlap(
			"checkout.spec.ts",
			[]string{"apps/web/e2e"},
			nil,
			[]github.PullRequestFile{
				{Filename: "apps/web/e2e/checkout.spec.ts", Status: "modified"},
			},
		)
		if !res.HasOverlap || !res.SpecOverlap {
			t.Fatalf("expected path_prefixes spec overlap, got %+v", res)
		}
	})

	t.Run("renamed file PreviousFilename overlap", func(t *testing.T) {
		res := EvaluateDeterministicOverlap(
			"tests/old-checkout.spec.ts",
			nil,
			nil,
			[]github.PullRequestFile{
				{Filename: "tests/new-checkout.spec.ts", PreviousFilename: "tests/old-checkout.spec.ts", Status: "renamed"},
			},
		)
		if !res.HasOverlap || !res.SpecOverlap {
			t.Fatalf("expected PreviousFilename rename overlap, got %+v", res)
		}
	})

	t.Run("in-repo stack trace frame overlap across JS, Go, and Python while ignoring node_modules", func(t *testing.T) {
		stack := strings.Join([]string{
			"Error: boom",
			"    at Object.run (/home/runner/work/app/app/node_modules/playwright-core/lib/client/page.js:12:5)",
			"    at Gateway.charge (/home/runner/work/app/app/src/payments/gateway.ts:88:12)",
			"    at /home/runner/work/app/app/tests/checkout.spec.ts:42:5",
		}, "\n")

		res := EvaluateDeterministicOverlap(
			"tests/checkout.spec.ts",
			nil,
			[]string{stack},
			[]github.PullRequestFile{
				{Filename: "src/payments/gateway.ts", Status: "modified"},
			},
		)
		if !res.HasOverlap || !res.StackOverlap || res.SpecOverlap {
			t.Fatalf("expected stack overlap only, got %+v", res)
		}
		if len(res.OverlappingStackFiles) != 1 || res.OverlappingStackFiles[0] != "src/payments/gateway.ts" {
			t.Fatalf("unexpected overlapping stack files: %+v", res.OverlappingStackFiles)
		}
		for _, f := range res.CheckedStackFiles {
			if strings.Contains(f, "node_modules") {
				t.Fatalf("node_modules frame must be filtered out: %+v", res.CheckedStackFiles)
			}
		}
	})

	t.Run("does not false-match non-boundary filename suffix or unrelated PR files", func(t *testing.T) {
		stack := "    at Checkout.pay (/app/src/checkout/pay.ts:10:2)"
		res := EvaluateDeterministicOverlap(
			"tests/checkout.spec.ts",
			nil,
			[]string{stack},
			[]github.PullRequestFile{
				{Filename: "tests/my-checkout.spec.ts", Status: "modified"},
				{Filename: "src/checkout/repay.ts", Status: "modified"},
				{Filename: "docs/changelog.md", Status: "modified"},
			},
		)
		if res.HasOverlap {
			t.Fatalf("expected zero overlap for non-boundary filenames, got %+v", res)
		}
	})

	t.Run("handles Playwright/V8 async, new, and alias JS stack frames deterministically", func(t *testing.T) {
		stack := strings.Join([]string{
			"TimeoutError: locator failed",
			"    at async CheckoutPage.submit (/home/runner/work/app/app/src/payments/gateway.ts:88:12)",
			"    at new PaymentClient (/app/src/payments/client.ts:10:2)",
			"    at Proxy.click [as submit] (/app/src/payments/button.ts:12:3)",
			"    at async custom/helpers/retry.ts:42:5",
		}, "\n")

		for _, modified := range []string{
			"src/payments/gateway.ts",
			"src/payments/client.ts",
			"src/payments/button.ts",
			"custom/helpers/retry.ts",
		} {
			res := EvaluateDeterministicOverlap(
				"tests/checkout.spec.ts",
				nil,
				[]string{stack},
				[]github.PullRequestFile{{Filename: modified, Status: "modified"}},
			)
			if !res.HasOverlap || !res.StackOverlap {
				t.Fatalf("expected deterministic stack overlap for %s, got %+v", modified, res)
			}
		}
	})

	t.Run("does not discard repo files containing internal/process or internal/modules", func(t *testing.T) {
		stack := strings.Join([]string{
			"Error: worker crash",
			"    at run (/workspace/repo/src/internal/process/worker.ts:42:2)",
			"    at load (/workspace/repo/src/internal/modules/loader.ts:18:4)",
			"    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
			"    at Module._load (internal/modules/cjs/loader.js:800:12)",
		}, "\n")
		for _, file := range []string{"src/internal/process/worker.ts", "src/internal/modules/loader.ts"} {
			res := EvaluateDeterministicOverlap("tests/worker.spec.ts", nil, []string{stack}, []github.PullRequestFile{
				{Filename: file, Status: "modified"},
			})
			if !res.HasOverlap || !res.StackOverlap {
				t.Fatalf("expected deterministic overlap for %s, got %+v", file, res)
			}
		}
	})

	t.Run("analyzes stack frames beyond 50 recorded files without missing overlap", func(t *testing.T) {
		var lines []string
		for i := 0; i < 65; i++ {
			lines = append(lines, "    at fn (/app/src/filler/file"+string(rune('a'+i%26))+string(rune('0'+i/26))+".ts:10:2)")
		}
		lines = append(lines, "    at charge (/app/src/payments/deep_overlap.ts:99:4)")
		res := EvaluateDeterministicOverlap(
			"tests/deep.spec.ts",
			nil,
			[]string{strings.Join(lines, "\n")},
			[]github.PullRequestFile{{Filename: "src/payments/deep_overlap.ts", Status: "modified"}},
		)
		if !res.HasOverlap || !res.StackOverlap {
			t.Fatalf("expected deep stack overlap beyond 50 files to be detected, got %+v", res)
		}
		if len(res.CheckedStackFiles) > maxRecordedStackFiles {
			t.Fatalf("expected recorded CheckedStackFiles capped at %d, got %d", maxRecordedStackFiles, len(res.CheckedStackFiles))
		}
	})

	t.Run("matches root-level PR files against absolute CI and dev workspace stack paths", func(t *testing.T) {
		for _, stack := range []string{
			"/home/runner/work/repo/repo/main.go:42",
			"/Users/alice/projects/myrepo/main.go:42",
		} {
			res := EvaluateDeterministicOverlap(
				"tests/api.spec.ts",
				nil,
				[]string{stack},
				[]github.PullRequestFile{{Filename: "main.go", Status: "modified"}},
			)
			if !res.HasOverlap || !res.StackOverlap {
				t.Fatalf("expected root-level file overlap for stack %q, got %+v", stack, res)
			}
		}
	})

	t.Run("empty PR file list sets EmptyDiff=true", func(t *testing.T) {
		res := EvaluateDeterministicOverlap("tests/checkout.spec.ts", nil, nil, nil)
		if !res.EmptyDiff || res.HasOverlap {
			t.Fatalf("expected EmptyDiff=true and HasOverlap=false, got %+v", res)
		}
	})
}

func TestGeminiRelevanceJudge_EnforcesHTTPSRedactionAndStructuredVerdict(t *testing.T) {
	if _, err := NewGeminiRelevanceJudge(GeminiConfig{
		APIKey:  "test-key",
		BaseURL: "http://evil.example.com",
	}); err == nil {
		t.Fatalf("expected insecure non-loopback http:// base URL to be rejected")
	}
	if _, err := NewGeminiRelevanceJudge(GeminiConfig{
		APIKey:  "test-key",
		BaseURL: "https://generativelanguage.googleapis.com?foo=bar",
	}); err == nil {
		t.Fatalf("expected base URL with query parameters to be rejected")
	}

	// Verify redirects are blocked as non-retryable before leaking x-goog-api-key.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient, err := NewGeminiRelevanceJudge(GeminiConfig{
		APIKey:                "secret-api-key",
		BaseURL:               redirSrv.URL,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new redirect test client: %v", err)
	}
	if _, err := redirClient.Evaluate(context.Background(), RelevanceInput{TriggerPRNumber: 1}); err == nil {
		t.Fatalf("expected redirect to be blocked")
	} else if IsRetryable(err) {
		t.Fatalf("expected blocked redirect to be non-retryable, got %v", err)
	}

	var capturedPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "secret-api-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		capturedPrompt = string(raw)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{
					"content": map[string]any{
						"parts": []map[string]any{
							{
								"text": `{"verdict":"UNRELATED","confidence":0.91,"summary":"Docs-only PR does not touch checkout flow."}`,
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client, err := NewGeminiRelevanceJudge(GeminiConfig{
		APIKey:                "secret-api-key",
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new gemini relevance judge: %v", err)
	}

	rawJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	verdict, err := client.Evaluate(context.Background(), RelevanceInput{
		SpecCanonicalName: "e2e :: checkout",
		SpecFilePath:      "tests/checkout.spec.ts",
		ErrorType:         "TimeoutError",
		NormalizedMessage: "Bearer supersecrettoken12345 failed with api_key=sk-1234567890abcdef1234 password='my single quoted secret' secret=\"double quoted with spaces\" jwt=" + rawJWT,
		TriggerPRNumber:   42,
		TriggerPRFiles:    []string{"docs/faq.md"},
		DistinctPRCount:   2,
	})
	if err != nil {
		t.Fatalf("evaluate failed: %v", err)
	}
	if verdict.Verdict != VerdictUnrelated || verdict.Confidence != 0.91 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
	for _, leaked := range []string{
		"supersecrettoken12345",
		"sk-1234567890abcdef1234",
		"my single quoted secret",
		"double quoted with spaces",
		"dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	} {
		if strings.Contains(capturedPrompt, leaked) {
			t.Fatalf("secret %q was not redacted before Gemini egress: %s", leaked, capturedPrompt)
		}
	}
}
