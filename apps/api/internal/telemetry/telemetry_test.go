package telemetry

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEstimateCostUSDMicrosAndPromptVersionHash(t *testing.T) {
	// gemini-flash-lite-latest: $0.10/1M input, $0.025/1M cached, $0.40/1M output+thinking.
	// 1000 uncached input ($100 micros) + 2000 cached ($50 micros) + 500 output + 200 thinking (700 * 0.40 = 280 micros) = 430 micros.
	got := EstimateCostUSDMicros("gemini-flash-lite-latest", 3000, 2000, 500, 200)
	if got != 430 {
		t.Fatalf("expected 430 usd micros, got %d", got)
	}

	v1 := PromptVersionHash("drift_judge_v1", "system prompt A")
	v2 := PromptVersionHash("drift_judge_v1", "system prompt B")
	if !strings.HasPrefix(v1, "drift_judge_v1:") || v1 == v2 {
		t.Fatalf("expected distinct prefixed prompt version hashes: v1=%q v2=%q", v1, v2)
	}
}

func TestValidateOTLPEndpoint_Invariant23(t *testing.T) {
	if _, err := ValidateOTLPEndpoint("http://collector.internal:4318", false); err == nil {
		t.Fatalf("expected error for insecure http:// OTLP endpoint without loopback override")
	}
	if _, err := ValidateOTLPEndpoint("https://user:pass@otel.example.com", false); err == nil {
		t.Fatalf("expected error for userinfo in OTLP endpoint")
	}
	if _, err := ValidateOTLPEndpoint("https://otel.example.com/v1/traces?api_key=abc", false); err == nil {
		t.Fatalf("expected error for query params in OTLP endpoint")
	}
	got, err := ValidateOTLPEndpoint("https://otel.example.com", false)
	if err != nil || got != "https://otel.example.com/v1/traces" {
		t.Fatalf("unexpected normalized endpoint: %q err=%v", got, err)
	}
	gotLocal, err := ValidateOTLPEndpoint("http://127.0.0.1:4318", true)
	if err != nil || gotLocal != "http://127.0.0.1:4318/v1/traces" {
		t.Fatalf("expected loopback http allowed with flag, got %q err=%v", gotLocal, err)
	}
}

func TestOTLPHTTPExporter_ExportsSanitizedSpans(t *testing.T) {
	var (
		mu       sync.Mutex
		received []string
		gotAuth  string
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		received = append(received, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	exp, err := NewOTLPHTTPExporter(OTLPConfig{
		Endpoint:              collector.URL,
		Headers:               ParseOTLPHeaders("Authorization=Bearer collector-secret"),
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	exp.ExportLLMSpan(LLMSpanEvent{
		Provider:       "gemini",
		Model:          "gemini-flash-lite-latest",
		Operation:      "drift_judge",
		PromptVersion:  "drift_judge_v1:abc123",
		InputTokens:    120,
		OutputTokens:   20,
		ThinkingTokens: 5,
		LatencyMs:      33,
		HTTPStatus:     200,
		ErrorCode:      "leaked qtk_live_1234567890abcdef",
	})
	exp.ExportMCPSpan(MCPSpanEvent{
		Method:                  "tools/call",
		TargetName:              "diagnose_repo_setup",
		Status:                  "ok",
		ResponseBytes:           420,
		EstimatedResponseTokens: 105,
		LatencyMs:               14,
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	exp.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer collector-secret" {
		t.Fatalf("expected OTLP auth header, got %q", gotAuth)
	}
	if len(received) < 2 {
		t.Fatalf("expected 2 OTLP payloads, got %d", len(received))
	}
	joined := strings.Join(received, "\n")
	if strings.Contains(joined, "qtk_live_1234567890abcdef") {
		t.Fatalf("OTLP exporter leaked secret token in span attributes: %s", joined)
	}
	for _, want := range []string{"gen_ai.usage.reasoning_tokens", "mcp.tool.name", "diagnose_repo_setup"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in OTLP spans: %s", want, joined)
		}
	}
	var probe map[string]any
	if err := json.Unmarshal([]byte(received[0]), &probe); err != nil {
		t.Fatalf("OTLP payload is not valid JSON: %v", err)
	}
}

func TestScrubOTLPString_UTF8AndSecretPatterns(t *testing.T) {
	// Multi-byte UTF-8 boundary check (3-byte runes '€').
	longUTF8 := strings.Repeat("€", 60)
	trimmed := scrubOTLPString(longUTF8)
	if len(trimmed) > 128 || !strings.HasPrefix(longUTF8, trimmed) {
		t.Fatalf("expected valid UTF-8 prefix <= 128 bytes, got len=%d", len(trimmed))
	}
	for _, secret := range []string{
		"Basic dXNlcjpwYXNzMTIz",
		"github_pat_1234567890abcdef",
		"https://alice:hunter2@db.example.com/path",
		"api_key=supersecret123",
	} {
		got := scrubOTLPString("err: " + secret)
		if strings.Contains(got, "hunter2") || strings.Contains(got, "supersecret123") || strings.Contains(got, "dXNlcjpwYXNzMTIz") || strings.Contains(got, "github_pat_") {
			t.Fatalf("failed to scrub secret %q -> %q", secret, got)
		}
	}
}

func TestPrometheusHandler_FailsClosedWithoutBearerToken(t *testing.T) {
	reg := NewMetricsRegistry()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	reg.PrometheusHandler("").ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when METRICS_BEARER_TOKEN is empty, got %d", rec.Code)
	}
}

func TestParseOTLPHeaders_PercentDecodingPreservesPlus(t *testing.T) {
	hdrs := ParseOTLPHeaders("Authorization=Bearer%20tok+123%25abc,X-Raw=bad%ZZval")
	if got := hdrs["Authorization"]; got != "Bearer tok+123%abc" {
		t.Fatalf("expected decoded Authorization with literal '+', got %q", got)
	}
	if got := hdrs["X-Raw"]; got != "bad%ZZval" {
		t.Fatalf("expected raw fallback on invalid percent-escape, got %q", got)
	}
}
