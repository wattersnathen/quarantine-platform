package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
)

// LLMUsage captures non-sensitive metering metadata from a single LLM or embedding API call.
// Strictly excludes raw prompts, raw CI logs, and unredacted stack traces (Invariant #23).
type LLMUsage struct {
	Provider               string `json:"provider"`
	Model                  string `json:"model"`
	PromptVersion          string `json:"prompt_version,omitempty"`
	InputTokens            int    `json:"input_tokens"`
	CachedInputTokens      int    `json:"cached_input_tokens"`
	OutputTokens           int    `json:"output_tokens"`
	ThinkingTokens         int    `json:"thinking_tokens"`
	TotalTokens            int    `json:"total_tokens"`
	LatencyMs              int    `json:"latency_ms"`
	HTTPStatus             int    `json:"http_status"`
	EstimatedCostUSDMicros int64  `json:"estimated_cost_usd_micros"`
	UsageReported          bool   `json:"usage_reported,omitempty"`
}

// Normalize computes total tokens (when omitted) and estimated cost in USD micro-dollars.
func (u LLMUsage) Normalize() LLMUsage {
	if u.InputTokens < 0 {
		u.InputTokens = 0
	}
	if u.CachedInputTokens < 0 {
		u.CachedInputTokens = 0
	}
	if u.CachedInputTokens > u.InputTokens {
		u.CachedInputTokens = u.InputTokens
	}
	if u.OutputTokens < 0 {
		u.OutputTokens = 0
	}
	if u.ThinkingTokens < 0 {
		u.ThinkingTokens = 0
	}
	if u.LatencyMs < 0 {
		u.LatencyMs = 0
	}
	if u.HTTPStatus < 0 {
		u.HTTPStatus = 0
	}
	minTotal := u.InputTokens + u.OutputTokens + u.ThinkingTokens
	if u.TotalTokens < minTotal {
		u.TotalTokens = minTotal
	}
	if u.EstimatedCostUSDMicros <= 0 && u.TotalTokens > 0 {
		u.EstimatedCostUSDMicros = EstimateCostUSDMicros(
			u.Model,
			u.InputTokens,
			u.CachedInputTokens,
			u.OutputTokens,
			u.ThinkingTokens,
		)
	}
	return u
}

type modelPricingPerMillionUSD struct {
	inputUSD       float64
	cachedInputUSD float64
	outputUSD      float64 // applies to both output and thinking/reasoning tokens
}

// EstimateCostUSDMicros deterministically computes estimated LLM cost in USD micro-dollars
// (1 USD = 1,000,000 micros). Thinking tokens are billed at output rates.
func EstimateCostUSDMicros(model string, inputTokens, cachedInputTokens, outputTokens, thinkingTokens int) int64 {
	m := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(model), "models/"))
	p := pricingForModel(m)

	if inputTokens < 0 {
		inputTokens = 0
	}
	if cachedInputTokens < 0 {
		cachedInputTokens = 0
	}
	if cachedInputTokens > inputTokens {
		cachedInputTokens = inputTokens
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	if thinkingTokens < 0 {
		thinkingTokens = 0
	}

	uncachedInput := inputTokens - cachedInputTokens
	// 1 token at $X per 1M tokens == X micro-dollars!
	micros := float64(uncachedInput)*p.inputUSD +
		float64(cachedInputTokens)*p.cachedInputUSD +
		float64(outputTokens+thinkingTokens)*p.outputUSD

	if micros <= 0 || math.IsNaN(micros) || math.IsInf(micros, 0) {
		return 0
	}
	return int64(math.Round(micros))
}

func pricingForModel(normalizedModel string) modelPricingPerMillionUSD {
	switch {
	case strings.Contains(normalizedModel, "embedding"):
		return modelPricingPerMillionUSD{inputUSD: 0.15, cachedInputUSD: 0.15, outputUSD: 0.0}
	case strings.Contains(normalizedModel, "flash-lite"):
		return modelPricingPerMillionUSD{inputUSD: 0.10, cachedInputUSD: 0.025, outputUSD: 0.40}
	case strings.Contains(normalizedModel, "flash"):
		return modelPricingPerMillionUSD{inputUSD: 0.30, cachedInputUSD: 0.075, outputUSD: 2.50}
	case strings.Contains(normalizedModel, "pro"):
		return modelPricingPerMillionUSD{inputUSD: 1.25, cachedInputUSD: 0.3125, outputUSD: 10.00}
	default:
		// Conservative default for unknown models so budget caps never silently estimate $0.
		return modelPricingPerMillionUSD{inputUSD: 0.50, cachedInputUSD: 0.125, outputUSD: 2.00}
	}
}

// EstimateTextTokens approximates token count from serialized byte length (~4 bytes/token).
func EstimateTextTokens(byteLen int) int {
	if byteLen <= 0 {
		return 0
	}
	return (byteLen + 3) / 4
}

// PromptVersionHash computes a short deterministic identifier "<prefix>:<sha256_12>"
// so telemetry records prompt revisions without persisting raw prompt text.
func PromptVersionHash(prefix, promptText string) string {
	sum := sha256.Sum256([]byte(promptText))
	short := hex.EncodeToString(sum[:6])
	p := strings.TrimSpace(prefix)
	if p == "" {
		return short
	}
	return p + ":" + short
}
