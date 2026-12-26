package relevance

import "context"

// UnconfiguredRelevanceJudge is the safe default when no semantic LLM provider is configured.
// Proposals still strictly enforce the deterministic PR-diff overlap guardrail (Invariant #17).
type UnconfiguredRelevanceJudge struct{}

func (UnconfiguredRelevanceJudge) Model() string { return "" }

func (UnconfiguredRelevanceJudge) Evaluate(_ context.Context, _ RelevanceInput) (RelevanceVerdict, error) {
	return RelevanceVerdict{}, ErrNotConfigured
}
