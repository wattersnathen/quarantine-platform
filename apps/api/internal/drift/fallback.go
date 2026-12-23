package drift

import "context"

// UnconfiguredEmbedder is the safe default when no embedding provider key is configured.
// Callers treat ErrNotConfigured as "skip vector similarity" and rely on the DriftJudge.
type UnconfiguredEmbedder struct{}

func (UnconfiguredEmbedder) Model() string { return "" }

func (UnconfiguredEmbedder) Embed(_ context.Context, _ string) ([]float32, error) {
	return nil, ErrNotConfigured
}

// UnconfiguredDriftJudge is the fail-safe default when no LLM provider key is configured.
// It NEVER fakes SAME_FAILURE_SIGNATURE; instead it returns UNCERTAIN so Stage 1 misses
// surface in the Drift Diagnosis Workbench for human triage (Invariants #16 & #23).
type UnconfiguredDriftJudge struct{}

func (UnconfiguredDriftJudge) Model() string { return "unconfigured" }

func (UnconfiguredDriftJudge) Classify(_ context.Context, _ DriftInput) (JudgeVerdict, error) {
	return JudgeVerdict{
		Verdict:     VerdictUncertain,
		Confidence:  0.0,
		DiffSummary: "Stage 2 LLM drift judge is not configured; flagged for human review in Drift Diagnosis Workbench.",
		Model:       "unconfigured",
	}, nil
}
