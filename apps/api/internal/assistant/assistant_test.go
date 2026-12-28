package assistant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestNormalizeAndValidateMCPCall(t *testing.T) {
	validRecID := uuid.New()

	cases := []struct {
		name       string
		method     string
		target     string
		wantOK     bool
		wantTarget string
	}{
		{"allowed diagnose", "tools/call", "diagnose_repo_setup", true, "diagnose_repo_setup"},
		{"allowed analytics", "tools/call", "get_analytics_overview", true, "get_analytics_overview"},
		{"allowed approvals", "tools/call", "list_pending_approvals", true, "list_pending_approvals"},
		{"allowed draft policy", "tools/call", "draft_policy_change", true, "draft_policy_change"},
		{"blocked propose_quarantine", "tools/call", "propose_quarantine", false, "propose_quarantine"},
		{"blocked request_unquarantine", "tools/call", "request_unquarantine", false, "request_unquarantine"},
		{"blocked submit_drift_diagnosis", "tools/call", "submit_drift_diagnosis", false, "submit_drift_diagnosis"},
		{"blocked link_remediation_pr", "tools/call", "link_remediation_pr", false, "link_remediation_pr"},
		{"blocked trigger_diagnostic_rerun", "tools/call", "trigger_diagnostic_rerun", false, "trigger_diagnostic_rerun"},
		{"allowed repo policy", "resources/read", "quarantine://repos/acme%2Fapp/policy", true, "quarantine://repos/acme%2Fapp/policy"},
		{"allowed repo active", "resources/read", "quarantine://repos/" + validRecID.String() + "/active", true, "quarantine://repos/" + validRecID.String() + "/active"},
		{"record bundle forced to summary", "resources/read", "quarantine://records/" + validRecID.String() + "/bundle?detail=full", true, "quarantine://records/" + validRecID.String() + "/bundle?detail=summary"},
		{"record bundle bare normalized to summary", "resources/read", "quarantine://records/" + validRecID.String() + "/bundle", true, "quarantine://records/" + validRecID.String() + "/bundle?detail=summary"},
		{"blocked traversal", "resources/read", "quarantine://repos/../../etc/passwd/policy", false, ""},
		{"blocked invalid scheme", "resources/read", "https://evil.example/secret", false, ""},
		{"blocked bad record uuid", "resources/read", "quarantine://records/not-a-uuid/bundle", false, ""},
		{"blocked unknown method", "prompts/get", "anything", false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, gotTarget, ok, _ := NormalizeAndValidateMCPCall(tc.method, tc.target)
			if ok != tc.wantOK {
				t.Fatalf("NormalizeAndValidateMCPCall(%q, %q) ok=%v want %v", tc.method, tc.target, ok, tc.wantOK)
			}
			if tc.wantOK && gotTarget != tc.wantTarget {
				t.Fatalf("got target %q want %q", gotTarget, tc.wantTarget)
			}
		})
	}
}

func TestParseDeterministicPolicyDraft(t *testing.T) {
	ov, scope, ok := parseDeterministicPolicyDraft("draft a repo policy change to set burn_in_runs to 5 and sla_days to 10 and enable shadow mode")
	if !ok {
		t.Fatalf("expected deterministic policy draft match")
	}
	if scope != "repo" {
		t.Fatalf("expected scope=repo, got %q", scope)
	}
	if ov["burn_in_runs"] != 5 || ov["sla_days"] != 10 || ov["shadow_mode"] != true {
		t.Fatalf("unexpected overrides: %+v", ov)
	}

	if _, _, ok := parseDeterministicPolicyDraft("what is my current burn_in_runs setting?"); ok {
		t.Fatalf("read-only question without change verb should not trigger policy draft")
	}
}

func TestGeminiPlanner_RejectsInsecureURLAndBlocksRedirects(t *testing.T) {
	if _, err := NewGeminiPlanner(GeminiConfig{
		APIKey:  "test-key",
		BaseURL: "http://example.com",
	}); err == nil {
		t.Fatalf("expected non-HTTPS Gemini BaseURL to be rejected")
	}

	// Verify redirects are blocked so x-goog-api-key cannot leak to redirect targets.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	planner, err := NewGeminiPlanner(GeminiConfig{
		APIKey:                "test-secret-key",
		BaseURL:               redirSrv.URL,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewGeminiPlanner loopback: %v", err)
	}
	if _, err := planner.PlanTurn(context.Background(), PlanRequest{Message: "diagnose setup", Turn: 1, RemainingToolBudget: 2}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect to be blocked, got err=%v", err)
	}

	// Verify structured JSON parsing + usageMetadata capture (including thinking tokens).
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "test-secret-key" {
			t.Errorf("missing x-goog-api-key header")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"candidates": [{"content": {"parts": [{"text": "{\"answer\":\"\",\"tool_calls\":[{\"method\":\"tools/call\",\"target\":\"diagnose_repo_setup\",\"arguments_json\":\"{\\\"repo\\\":\\\"acme/app\\\"}\"}],\"suggested_followups\":[\"Inspect pending approvals\"]}"}]}}],
			"usageMetadata": {"promptTokenCount": 240, "cachedContentTokenCount": 40, "candidatesTokenCount": 55, "thoughtsTokenCount": 15, "totalTokenCount": 310}
		}`))
	}))
	defer okSrv.Close()

	okPlanner, err := NewGeminiPlanner(GeminiConfig{
		APIKey:                "test-secret-key",
		BaseURL:               okSrv.URL,
		Model:                 "gemini-flash-lite-latest",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewGeminiPlanner okSrv: %v", err)
	}
	res, err := okPlanner.PlanTurn(context.Background(), PlanRequest{Message: "diagnose setup", Turn: 1, RemainingToolBudget: 3})
	if err != nil {
		t.Fatalf("PlanTurn failed: %v", err)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].Target != "diagnose_repo_setup" || res.ToolCalls[0].Arguments["repo"] != "acme/app" {
		t.Fatalf("unexpected planned tool calls: %+v", res.ToolCalls)
	}
	if res.Usage.InputTokens != 240 || res.Usage.CachedInputTokens != 40 || res.Usage.OutputTokens != 55 || res.Usage.ThinkingTokens != 15 || res.Usage.TotalTokens != 310 {
		t.Fatalf("unexpected usageMetadata capture: %+v", res.Usage)
	}
}

func TestGeminiPlanner_SSRFBlocksLoopbackAndRedactsSecrets(t *testing.T) {
	// 1. Verify SSRF dial guard blocks https://127.0.0.1 when AllowInsecureLoopback == false (Finding #1).
	ssrfPlanner, err := NewGeminiPlanner(GeminiConfig{
		APIKey:                "test-key",
		BaseURL:               "https://127.0.0.1:443",
		AllowInsecureLoopback: false,
	})
	if err != nil {
		t.Fatalf("NewGeminiPlanner https loopback: %v", err)
	}
	if _, err := ssrfPlanner.PlanTurn(context.Background(), PlanRequest{Message: "hi", Turn: 1, RemainingToolBudget: 1}); err == nil || !strings.Contains(err.Error(), "non-public IP") {
		t.Fatalf("expected SSRF non-public IP block, got err=%v", err)
	}

	// 2. Verify secrets in Message, History, and SerializedToolOutputs are redacted before egress (Finding #2)
	// and non-2xx upstream error bodies are omitted from the returned error (Finding #10).
	var capturedBody string
	redactSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 16384)
		n, _ := r.Body.Read(buf)
		capturedBody = string(buf[:n])
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("RAW_UPSTREAM_SENSITIVE_ECHO_SECRET_999"))
	}))
	defer redactSrv.Close()

	redactPlanner, err := NewGeminiPlanner(GeminiConfig{
		APIKey:                "test-secret-key",
		BaseURL:               redactSrv.URL,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewGeminiPlanner redactSrv: %v", err)
	}
	_, err = redactPlanner.PlanTurn(context.Background(), PlanRequest{
		Message: "Check token Bearer secretTokenValue12345, postgresql://alice:pgDbSecret999@db.example.com/app, and https://alice:s3cr3tpass@db.example.com",
		History: []HistoryTurn{
			{Role: "user", Content: "prior key qtk_agt_AbCdEfGhIjKlMnOpQrSt redis://default:redisPass888@cache.internal:6379"},
		},
		SerializedToolOutputs: `[resources/read quarantine://records/1/bundle?detail=summary (ok)]: {"error_message":"password=\"escapedJsonPass777\" key=qtk_live_ZzYyXxWwVvUuTtSsRrQq"}`,
		Turn:                  1,
		RemainingToolBudget:   2,
	})
	if err == nil {
		t.Fatalf("expected error on HTTP 502")
	}
	if strings.Contains(err.Error(), "RAW_UPSTREAM_SENSITIVE_ECHO_SECRET_999") {
		t.Fatalf("raw upstream error body leaked into PlanTurn error: %v", err)
	}
	for _, secret := range []string{
		"secretTokenValue12345",
		"pgDbSecret999",
		"redisPass888",
		"s3cr3tpass",
		"qtk_agt_AbCdEfGhIjKlMnOpQrSt",
		"escapedJsonPass777",
		"qtk_live_ZzYyXxWwVvUuTtSsRrQq",
	} {
		if strings.Contains(capturedBody, secret) {
			t.Fatalf("SECRET LEAKED TO GEMINI EGRESS (%q): %s", secret, capturedBody)
		}
	}

	// 3. Verify usageMetadata is preserved even when HTTP body read fails with unexpected EOF (Inline #3).
	eofSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := `{"candidates":[],"usageMetadata":{"promptTokenCount":200,"candidatesTokenCount":50,"thoughtsTokenCount":10,"totalTokenCount":260}}`
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "9999")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hErr := hj.Hijack(); hErr == nil {
				_ = conn.Close()
			}
		}
	}))
	defer eofSrv.Close()

	eofPlanner, err := NewGeminiPlanner(GeminiConfig{
		APIKey:                "test-secret-key",
		BaseURL:               eofSrv.URL,
		Model:                 "gemini-flash-lite-latest",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewGeminiPlanner eofSrv: %v", err)
	}
	eofRes, eofErr := eofPlanner.PlanTurn(context.Background(), PlanRequest{Message: "test eof", Turn: 1, RemainingToolBudget: 1})
	if eofErr == nil {
		t.Fatalf("expected unexpected EOF read error")
	}
	if eofRes.Usage.TotalTokens != 260 || eofRes.Usage.InputTokens != 200 || eofRes.Usage.OutputTokens != 50 || eofRes.Usage.ThinkingTokens != 10 {
		t.Fatalf("expected usageMetadata preserved across readErr, got %+v", eofRes.Usage)
	}
}
