package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// OTLPConfig configures the optional OpenTelemetry OTLP/HTTP JSON trace exporter.
// Enforces Invariant #23: HTTPS-only outside explicit dev/test loopback flag, no URL userinfo,
// dial-time SSRF public-IP protection, redirect blocking, and strict attribute scrubbing.
type OTLPConfig struct {
	Endpoint              string
	Headers               map[string]string
	ServiceName           string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
	Logger                *slog.Logger
}

// SpanExporter exports sanitized gen_ai.* and mcp.* spans asynchronously without blocking callers.
type SpanExporter interface {
	ExportLLMSpan(ev LLMSpanEvent)
	ExportMCPSpan(ev MCPSpanEvent)
	Close()
}

// LLMSpanEvent carries strictly non-sensitive gen_ai.* span attributes (zero raw prompts/logs).
type LLMSpanEvent struct {
	Provider       string
	Model          string
	Operation      string
	PromptVersion  string
	InputTokens    int
	OutputTokens   int
	ThinkingTokens int
	LatencyMs      int
	HTTPStatus     int
	CircuitBroken  bool
	ErrorCode      string
	StartTime      time.Time
}

// MCPSpanEvent carries strictly non-sensitive mcp.* span attributes.
type MCPSpanEvent struct {
	Method                  string
	TargetName              string
	DetailLevel             string
	Status                  string
	ErrorCode               string
	ResponseBytes           int
	EstimatedResponseTokens int
	LatencyMs               int
	ProductiveTransition    bool
	StartTime               time.Time
}

// NoopSpanExporter discards spans when OTLP export is not configured.
type NoopSpanExporter struct{}

func (NoopSpanExporter) ExportLLMSpan(LLMSpanEvent) {}
func (NoopSpanExporter) ExportMCPSpan(MCPSpanEvent) {}
func (NoopSpanExporter) Close()                     {}

// OTLPHTTPExporter sends OTLP/HTTP JSON spans on a bounded background queue.
type OTLPHTTPExporter struct {
	endpoint    string
	headers     map[string]string
	serviceName string
	client      *http.Client
	logger      *slog.Logger
	ch          chan otlpSpan
	done        chan struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

var (
	errOTLPBlockedRedirect = errors.New("refusing redirect on OTLP telemetry export")
	errOTLPSSRFBlocked     = errors.New("refusing OTLP export connection to non-public IP address")
)

// ValidateOTLPEndpoint enforces Invariant #23 on OTEL_EXPORTER_OTLP_ENDPOINT.
func ValidateOTLPEndpoint(rawURL string, allowInsecureLoopback bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("OTLP endpoint URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid OTLP endpoint URL: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("OTLP endpoint URL must include a host")
	}
	if u.User != nil {
		return "", errors.New("OTLP endpoint URL must not embed userinfo credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("OTLP endpoint URL must not contain query parameters or fragments")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// OK; public-IP dialer enforces non-private target at connection time when !allowInsecureLoopback.
	case "http":
		if !allowInsecureLoopback {
			return "", fmt.Errorf("insecure http:// OTLP endpoint %q is forbidden (must use https://)", trimmed)
		}
		host := u.Hostname()
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return "", fmt.Errorf("insecure http:// OTLP endpoint %q is allowed only for loopback hosts", trimmed)
			}
		}
	default:
		return "", fmt.Errorf("unsupported OTLP endpoint scheme %q (must be https)", u.Scheme)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	} else if !strings.HasSuffix(u.Path, "/v1/traces") {
		u.Path = strings.TrimRight(u.Path, "/") + "/v1/traces"
	}
	return u.String(), nil
}

// ParseOTLPHeaders parses standard OTEL_EXPORTER_OTLP_HEADERS format ("k1=v1,k2=v2"),
// percent-decoding values via url.PathUnescape (preserving literal '+'; falling back to raw
// value if invalid percent-encoding is encountered).
func ParseOTLPHeaders(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if decoded, err := url.PathUnescape(v); err == nil {
			v = decoded
		}
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

// NewOTLPHTTPExporter validates cfg and starts a bounded async OTLP/HTTP JSON exporter.
func NewOTLPHTTPExporter(cfg OTLPConfig) (*OTLPHTTPExporter, error) {
	endpoint, err := ValidateOTLPEndpoint(cfg.Endpoint, cfg.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	svcName := strings.TrimSpace(cfg.ServiceName)
	if svcName == "" {
		svcName = "quarantine-platform-api"
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errOTLPBlockedRedirect
			},
		}
		if !cfg.AllowInsecureLoopback {
			httpClient.Transport = wrapPublicDialer(nil)
		}
	} else {
		copied := *httpClient
		copied.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return errOTLPBlockedRedirect
		}
		if !cfg.AllowInsecureLoopback {
			copied.Transport = wrapPublicDialer(copied.Transport)
		}
		httpClient = &copied
	}

	hdrs := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}

	exp := &OTLPHTTPExporter{
		endpoint:    endpoint,
		headers:     hdrs,
		serviceName: svcName,
		client:      httpClient,
		logger:      cfg.Logger,
		ch:          make(chan otlpSpan, 256),
		done:        make(chan struct{}),
	}
	exp.wg.Add(1)
	go func() {
		defer exp.wg.Done()
		exp.loop()
	}()
	return exp, nil
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes"`
}

func strAttr(k, v string) otlpKeyValue {
	clean := scrubOTLPString(v)
	return otlpKeyValue{Key: k, Value: otlpAnyValue{StringValue: &clean}}
}

func intAttr(k string, v int) otlpKeyValue {
	s := fmt.Sprintf("%d", v)
	return otlpKeyValue{Key: k, Value: otlpAnyValue{IntValue: &s}}
}

func boolAttr(k string, v bool) otlpKeyValue {
	b := v
	return otlpKeyValue{Key: k, Value: otlpAnyValue{BoolValue: &b}}
}

func (e *OTLPHTTPExporter) ExportLLMSpan(ev LLMSpanEvent) {
	if e == nil {
		return
	}
	start := ev.StartTime
	if start.IsZero() {
		start = time.Now().UTC().Add(-time.Duration(ev.LatencyMs) * time.Millisecond)
	}
	end := start.Add(time.Duration(max(ev.LatencyMs, 0)) * time.Millisecond)
	attrs := []otlpKeyValue{
		strAttr("gen_ai.system", ev.Provider),
		strAttr("gen_ai.request.model", ev.Model),
		strAttr("gen_ai.operation.name", ev.Operation),
		intAttr("gen_ai.usage.input_tokens", ev.InputTokens),
		intAttr("gen_ai.usage.output_tokens", ev.OutputTokens),
		intAttr("gen_ai.usage.reasoning_tokens", ev.ThinkingTokens),
		intAttr("http.response.status_code", ev.HTTPStatus),
		boolAttr("quarantine.circuit_broken", ev.CircuitBroken),
	}
	if ev.PromptVersion != "" {
		attrs = append(attrs, strAttr("quarantine.prompt_version", ev.PromptVersion))
	}
	if ev.ErrorCode != "" {
		attrs = append(attrs, strAttr("error.type", ev.ErrorCode))
	}
	e.enqueue(otlpSpan{
		TraceID:           randomHexID(16),
		SpanID:            randomHexID(8),
		Name:              "gen_ai." + sanitizeLabel(ev.Operation, 32, "call"),
		Kind:              3, // SPAN_KIND_CLIENT
		StartTimeUnixNano: fmt.Sprintf("%d", start.UnixNano()),
		EndTimeUnixNano:   fmt.Sprintf("%d", end.UnixNano()),
		Attributes:        attrs,
	})
}

func (e *OTLPHTTPExporter) ExportMCPSpan(ev MCPSpanEvent) {
	if e == nil {
		return
	}
	start := ev.StartTime
	if start.IsZero() {
		start = time.Now().UTC().Add(-time.Duration(ev.LatencyMs) * time.Millisecond)
	}
	end := start.Add(time.Duration(max(ev.LatencyMs, 0)) * time.Millisecond)
	attrs := []otlpKeyValue{
		strAttr("mcp.method.name", ev.Method),
		strAttr("mcp.tool.name", sanitizeMCPTargetLabel(ev.TargetName)),
		strAttr("mcp.status", ev.Status),
		intAttr("mcp.response_bytes", ev.ResponseBytes),
		intAttr("mcp.estimated_response_tokens", ev.EstimatedResponseTokens),
		boolAttr("mcp.productive_transition", ev.ProductiveTransition),
	}
	if ev.DetailLevel != "" {
		attrs = append(attrs, strAttr("mcp.detail_level", ev.DetailLevel))
	}
	if ev.ErrorCode != "" {
		attrs = append(attrs, strAttr("error.type", ev.ErrorCode))
	}
	e.enqueue(otlpSpan{
		TraceID:           randomHexID(16),
		SpanID:            randomHexID(8),
		Name:              "mcp." + sanitizeMCPTargetLabel(ev.TargetName),
		Kind:              2, // SPAN_KIND_SERVER
		StartTimeUnixNano: fmt.Sprintf("%d", start.UnixNano()),
		EndTimeUnixNano:   fmt.Sprintf("%d", end.UnixNano()),
		Attributes:        attrs,
	})
}

func (e *OTLPHTTPExporter) enqueue(span otlpSpan) {
	select {
	case <-e.done:
		return
	default:
	}
	select {
	case e.ch <- span:
	default:
		// Drop non-blockingly under backpressure so telemetry export never degrades API/CI latency.
	}
}

// Close flushes queued spans (bounded timeout) and stops the background sender cleanly.
func (e *OTLPHTTPExporter) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		close(e.done)
	})
	finished := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
	}
}

func (e *OTLPHTTPExporter) loop() {
	for {
		select {
		case span := <-e.ch:
			e.sendBatch([]otlpSpan{span})
		case <-e.done:
			// Drain the entire remaining bounded queue in successive batches within the shutdown budget.
			shutdownDeadline := time.Now().Add(4500 * time.Millisecond)
			for time.Now().Before(shutdownDeadline) {
				var batch []otlpSpan
				for len(batch) < 32 {
					select {
					case span := <-e.ch:
						batch = append(batch, span)
					default:
						goto sendNow
					}
				}
			sendNow:
				if len(batch) == 0 {
					return
				}
				e.sendBatch(batch)
			}
			return
		}
	}
}

func (e *OTLPHTTPExporter) sendBatch(spans []otlpSpan) {
	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []otlpKeyValue{
						strAttr("service.name", e.serviceName),
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{
							"name": "quarantine-platform/telemetry",
						},
						"spans": spans,
					},
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("otlp span export failed", "error", err)
		}
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

var otlpSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(https?://)([^/\s:@]+):([^/\s@]+)@`),
	regexp.MustCompile(`(?i)\b(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`\b(?:qtk_(?:live|agt|test)_[A-Za-z0-9_-]{8,}|pk_(?:live|test)_[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b`),
	regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|authorization|cookie|set-cookie|client[_-]?secret|private[_-]?key)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;'"&}\]]+)`),
}

func scrubOTLPString(s string) string {
	clean := strings.TrimSpace(s)
	for i, re := range otlpSecretPatterns {
		if i == 0 {
			clean = re.ReplaceAllString(clean, "${1}<REDACTED>:<REDACTED>@")
		} else {
			clean = re.ReplaceAllString(clean, "<REDACTED>")
		}
	}
	return truncateUTF8(clean, 128)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func randomHexID(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return strings.Repeat("0", nBytes*2)
	}
	return hex.EncodeToString(buf)
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	} else if addr.Is6() {
		nat64Prefix := netip.MustParsePrefix("64:ff9b::/96")
		if nat64Prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func wrapPublicDialer(base http.RoundTripper) http.RoundTripper {
	var tr *http.Transport
	if existing, ok := base.(*http.Transport); ok && existing != nil {
		tr = existing.Clone()
	} else if base != nil {
		return base
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tr.Proxy = nil
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip != nil {
			if !isPublicIP(ip) {
				return nil, errOTLPSSRFBlocked
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve OTLP host: %w", err)
		}
		for _, ipa := range ips {
			if !isPublicIP(ipa.IP) {
				return nil, errOTLPSSRFBlocked
			}
		}
		var lastErr error
		for _, ipa := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return tr
}
