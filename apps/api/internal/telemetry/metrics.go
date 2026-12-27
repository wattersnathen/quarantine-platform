package telemetry

import (
	"crypto/subtle"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
)

var latencyBucketsMs = []float64{10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

type llmReqKey struct {
	provider  string
	model     string
	operation string
	status    string
}

type llmTokKey struct {
	provider  string
	model     string
	operation string
	tokenType string
}

type mcpCallKey struct {
	method string
	target string
	status string
}

type alertKey struct {
	detectorType string
	severity     string
}

type histogram struct {
	buckets []uint64
	sum     float64
	count   uint64
}

func newHistogram() *histogram {
	return &histogram{buckets: make([]uint64, len(latencyBucketsMs))}
}

func (h *histogram) observe(v float64) {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		v = 0
	}
	for i, b := range latencyBucketsMs {
		if v <= b {
			h.buckets[i]++
		}
	}
	h.sum += v
	h.count++
}

// MetricsRegistry tracks low-cardinality operational metrics rendered in Prometheus text format.
// Strictly forbids high-cardinality tenant/entity ID labels (org_id, repo_id, quarantine_record_id).
type MetricsRegistry struct {
	mu          sync.RWMutex
	llmRequests map[llmReqKey]uint64
	llmTokens   map[llmTokKey]uint64
	llmLatency  map[string]*histogram
	mcpCalls    map[mcpCallKey]uint64
	mcpLatency  map[string]*histogram
	wasteAlerts map[alertKey]uint64
}

// NewMetricsRegistry creates an initialized thread-safe low-cardinality Prometheus metrics registry.
func NewMetricsRegistry() *MetricsRegistry {
	return &MetricsRegistry{
		llmRequests: make(map[llmReqKey]uint64),
		llmTokens:   make(map[llmTokKey]uint64),
		llmLatency:  make(map[string]*histogram),
		mcpCalls:    make(map[mcpCallKey]uint64),
		mcpLatency:  make(map[string]*histogram),
		wasteAlerts: make(map[alertKey]uint64),
	}
}

// RecordLLMRequest increments low-cardinality LLM request, token, and latency metrics.
func (r *MetricsRegistry) RecordLLMRequest(provider, model, operation, status string, inputTokens, outputTokens, thinkingTokens, latencyMs int) {
	if r == nil {
		return
	}
	prov := sanitizeLabel(provider, 32, "unknown")
	mod := sanitizeLabel(model, 64, "unknown")
	op := sanitizeLabel(operation, 32, "unknown")
	st := sanitizeLabel(status, 24, "unknown")

	r.mu.Lock()
	defer r.mu.Unlock()

	r.llmRequests[llmReqKey{provider: prov, model: mod, operation: op, status: st}]++
	if inputTokens > 0 {
		r.llmTokens[llmTokKey{provider: prov, model: mod, operation: op, tokenType: "input"}] += uint64(inputTokens)
	}
	if outputTokens > 0 {
		r.llmTokens[llmTokKey{provider: prov, model: mod, operation: op, tokenType: "output"}] += uint64(outputTokens)
	}
	if thinkingTokens > 0 {
		r.llmTokens[llmTokKey{provider: prov, model: mod, operation: op, tokenType: "thinking"}] += uint64(thinkingTokens)
	}
	h, ok := r.llmLatency[op]
	if !ok {
		h = newHistogram()
		r.llmLatency[op] = h
	}
	h.observe(float64(latencyMs))
}

// RecordMCPCall increments low-cardinality MCP invocation and latency metrics.
func (r *MetricsRegistry) RecordMCPCall(method, target, status string, latencyMs int) {
	if r == nil {
		return
	}
	m := sanitizeLabel(method, 32, "unknown")
	t := sanitizeMCPTargetLabel(target)
	st := sanitizeLabel(status, 24, "unknown")

	r.mu.Lock()
	defer r.mu.Unlock()

	r.mcpCalls[mcpCallKey{method: m, target: t, status: st}]++
	h, ok := r.mcpLatency[m]
	if !ok {
		h = newHistogram()
		r.mcpLatency[m] = h
	}
	h.observe(float64(latencyMs))
}

// RecordWasteAlert increments the waste alert counter by detector_type and severity.
func (r *MetricsRegistry) RecordWasteAlert(detectorType, severity string) {
	if r == nil {
		return
	}
	dt := sanitizeLabel(detectorType, 40, "unknown")
	sev := sanitizeLabel(severity, 16, "warning")

	r.mu.Lock()
	defer r.mu.Unlock()

	r.wasteAlerts[alertKey{detectorType: dt, severity: sev}]++
}

// RenderPrometheus formats all metrics in standard Prometheus text exposition format (v0.0.4).
func (r *MetricsRegistry) RenderPrometheus() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	var b strings.Builder

	b.WriteString("# HELP quarantine_llm_requests_total Total internal LLM requests by provider, model, operation, and status.\n")
	b.WriteString("# TYPE quarantine_llm_requests_total counter\n")
	llmReqKeys := make([]llmReqKey, 0, len(r.llmRequests))
	for k := range r.llmRequests {
		llmReqKeys = append(llmReqKeys, k)
	}
	sort.Slice(llmReqKeys, func(i, j int) bool {
		a, c := llmReqKeys[i], llmReqKeys[j]
		if a.provider != c.provider {
			return a.provider < c.provider
		}
		if a.model != c.model {
			return a.model < c.model
		}
		if a.operation != c.operation {
			return a.operation < c.operation
		}
		return a.status < c.status
	})
	for _, k := range llmReqKeys {
		fmt.Fprintf(&b, "quarantine_llm_requests_total{provider=%q,model=%q,operation=%q,status=%q} %d\n",
			k.provider, k.model, k.operation, k.status, r.llmRequests[k])
	}

	b.WriteString("# HELP quarantine_llm_tokens_total Total internal LLM tokens by provider, model, operation, and token_type.\n")
	b.WriteString("# TYPE quarantine_llm_tokens_total counter\n")
	llmTokKeys := make([]llmTokKey, 0, len(r.llmTokens))
	for k := range r.llmTokens {
		llmTokKeys = append(llmTokKeys, k)
	}
	sort.Slice(llmTokKeys, func(i, j int) bool {
		a, c := llmTokKeys[i], llmTokKeys[j]
		if a.provider != c.provider {
			return a.provider < c.provider
		}
		if a.model != c.model {
			return a.model < c.model
		}
		if a.operation != c.operation {
			return a.operation < c.operation
		}
		return a.tokenType < c.tokenType
	})
	for _, k := range llmTokKeys {
		fmt.Fprintf(&b, "quarantine_llm_tokens_total{provider=%q,model=%q,operation=%q,token_type=%q} %d\n",
			k.provider, k.model, k.operation, k.tokenType, r.llmTokens[k])
	}

	b.WriteString("# HELP quarantine_llm_latency_ms Internal LLM request latency in milliseconds.\n")
	b.WriteString("# TYPE quarantine_llm_latency_ms histogram\n")
	llmOps := make([]string, 0, len(r.llmLatency))
	for k := range r.llmLatency {
		llmOps = append(llmOps, k)
	}
	sort.Strings(llmOps)
	for _, op := range llmOps {
		h := r.llmLatency[op]
		for i, bound := range latencyBucketsMs {
			fmt.Fprintf(&b, "quarantine_llm_latency_ms_bucket{operation=%q,le=\"%.0f\"} %d\n", op, bound, h.buckets[i])
		}
		fmt.Fprintf(&b, "quarantine_llm_latency_ms_bucket{operation=%q,le=\"+Inf\"} %d\n", op, h.count)
		fmt.Fprintf(&b, "quarantine_llm_latency_ms_sum{operation=%q} %.2f\n", op, h.sum)
		fmt.Fprintf(&b, "quarantine_llm_latency_ms_count{operation=%q} %d\n", op, h.count)
	}

	b.WriteString("# HELP quarantine_mcp_calls_total Total /mcp resource reads and tool calls by method, target, and status.\n")
	b.WriteString("# TYPE quarantine_mcp_calls_total counter\n")
	mcpKeys := make([]mcpCallKey, 0, len(r.mcpCalls))
	for k := range r.mcpCalls {
		mcpKeys = append(mcpKeys, k)
	}
	sort.Slice(mcpKeys, func(i, j int) bool {
		a, c := mcpKeys[i], mcpKeys[j]
		if a.method != c.method {
			return a.method < c.method
		}
		if a.target != c.target {
			return a.target < c.target
		}
		return a.status < c.status
	})
	for _, k := range mcpKeys {
		fmt.Fprintf(&b, "quarantine_mcp_calls_total{method=%q,target=%q,status=%q} %d\n",
			k.method, k.target, k.status, r.mcpCalls[k])
	}

	b.WriteString("# HELP quarantine_mcp_latency_ms /mcp request latency in milliseconds.\n")
	b.WriteString("# TYPE quarantine_mcp_latency_ms histogram\n")
	mcpMethods := make([]string, 0, len(r.mcpLatency))
	for k := range r.mcpLatency {
		mcpMethods = append(mcpMethods, k)
	}
	sort.Strings(mcpMethods)
	for _, m := range mcpMethods {
		h := r.mcpLatency[m]
		for i, bound := range latencyBucketsMs {
			fmt.Fprintf(&b, "quarantine_mcp_latency_ms_bucket{method=%q,le=\"%.0f\"} %d\n", m, bound, h.buckets[i])
		}
		fmt.Fprintf(&b, "quarantine_mcp_latency_ms_bucket{method=%q,le=\"+Inf\"} %d\n", m, h.count)
		fmt.Fprintf(&b, "quarantine_mcp_latency_ms_sum{method=%q} %.2f\n", m, h.sum)
		fmt.Fprintf(&b, "quarantine_mcp_latency_ms_count{method=%q} %d\n", m, h.count)
	}

	b.WriteString("# HELP quarantine_ai_waste_alerts_total Total AI/MCP wasteful-spend alerts raised by detector_type and severity.\n")
	b.WriteString("# TYPE quarantine_ai_waste_alerts_total counter\n")
	alertKeys := make([]alertKey, 0, len(r.wasteAlerts))
	for k := range r.wasteAlerts {
		alertKeys = append(alertKeys, k)
	}
	sort.Slice(alertKeys, func(i, j int) bool {
		a, c := alertKeys[i], alertKeys[j]
		if a.detectorType != c.detectorType {
			return a.detectorType < c.detectorType
		}
		return a.severity < c.severity
	})
	for _, k := range alertKeys {
		fmt.Fprintf(&b, "quarantine_ai_waste_alerts_total{detector_type=%q,severity=%q} %d\n",
			k.detectorType, k.severity, r.wasteAlerts[k])
	}

	return b.String()
}

// PrometheusHandler returns an http.Handler serving /metrics.
// Fails closed (503) if bearerToken is empty so /metrics can never be accidentally exposed
// unauthenticated; valid requests must present a matching Authorization: Bearer <token> header.
func (r *MetricsRegistry) PrometheusHandler(bearerToken string) http.Handler {
	expected := strings.TrimSpace(bearerToken)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if expected == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"metrics_unconfigured","error":"METRICS_BEARER_TOKEN must be configured to serve /metrics"}`))
			return
		}
		auth := req.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") ||
			subtle.ConstantTimeCompare([]byte(strings.TrimSpace(parts[1])), []byte(expected)) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthorized","error":"invalid metrics bearer token"}`))
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodGet {
			_, _ = w.Write([]byte(r.RenderPrometheus()))
		}
	})
}

func sanitizeMCPTargetLabel(target string) string {
	t := strings.TrimSpace(target)
	switch t {
	case "quarantine://repos/{repo}/active",
		"quarantine://repos/{repo}/policy",
		"quarantine://records/{id}/bundle",
		"propose_quarantine",
		"submit_drift_diagnosis",
		"trigger_diagnostic_rerun",
		"link_remediation_pr",
		"request_unquarantine",
		"diagnose_repo_setup",
		"get_analytics_overview",
		"list_pending_approvals",
		"draft_policy_change":
		return t
	default:
		return "other"
	}
}

func sanitizeLabel(s string, maxLen int, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	var b strings.Builder
	for _, ch := range s {
		if b.Len() >= maxLen {
			break
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == '/' {
			b.WriteRune(ch)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}
