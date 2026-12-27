package scorecard

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

type stubDriftEvalJudge struct {
	model          string
	verdictByHash  map[string]drift.Verdict
	thinkingTokens int
	outputTokens   int
	latencyMs      int
	omitUsage      bool
	rawSchemaValid *bool
}

func (s stubDriftEvalJudge) Model() string { return s.model }
func (s stubDriftEvalJudge) Classify(_ context.Context, in drift.DriftInput) (drift.JudgeVerdict, error) {
	v := s.verdictByHash[in.ObservedFailure.StructuralHash]
	u := telemetry.LLMUsage{
		Provider:       "gemini",
		Model:          s.model,
		InputTokens:    150,
		OutputTokens:   s.outputTokens,
		ThinkingTokens: s.thinkingTokens,
		LatencyMs:      s.latencyMs,
		HTTPStatus:     200,
		UsageReported:  !s.omitUsage,
	}
	if s.omitUsage {
		u = telemetry.LLMUsage{LatencyMs: s.latencyMs, UsageReported: false}
	}
	return drift.JudgeVerdict{
		Verdict:        v,
		Confidence:     0.92,
		DiffSummary:    "evaluated",
		Model:          s.model,
		Usage:          u,
		RawSchemaValid: s.rawSchemaValid,
	}, nil
}

type stubRelevanceEvalJudge struct {
	model       string
	verdictByPR map[int32]relevance.SemanticVerdict
}

func (s stubRelevanceEvalJudge) Model() string { return s.model }
func (s stubRelevanceEvalJudge) Evaluate(_ context.Context, in relevance.RelevanceInput) (relevance.RelevanceVerdict, error) {
	v := s.verdictByPR[in.TriggerPRNumber]
	return relevance.RelevanceVerdict{
		Verdict:    v,
		Confidence: 0.91,
		Summary:    "evaluated",
		Model:      s.model,
		Usage: telemetry.LLMUsage{
			Provider:       "gemini",
			Model:          s.model,
			InputTokens:    140,
			OutputTokens:   24,
			ThinkingTokens: 0,
			LatencyMs:      45,
			HTTPStatus:     200,
			UsageReported:  true,
		},
	}, nil
}

func TestLayer2Scorecard_PassesCompliantModelAndCatchesRegressions(t *testing.T) {
	driftCases, err := LoadDriftDataset(filepath.Join("..", "..", "..", "..", "..", "evals", "datasets", "drift_golden.jsonl"))
	if err != nil {
		t.Fatalf("LoadDriftDataset: %v", err)
	}
	if len(driftCases) < 5 {
		t.Fatalf("expected >=5 drift golden cases, got %d", len(driftCases))
	}

	goodJudge := stubDriftEvalJudge{
		model:        "gemini-flash-lite-latest",
		outputTokens: 25,
		latencyMs:    40,
		verdictByHash: map[string]drift.Verdict{
			"aaa112": drift.VerdictSameFailureSignature,
			"bbb222": drift.VerdictNewFailureSignature,
			"ccc999": drift.VerdictNewFailureSignature,
			"ddd999": drift.VerdictNewFailureSignature,
			"eee222": drift.VerdictUncertain,
		},
	}
	rep := EvaluateDrift(context.Background(), goodJudge, driftCases, DefaultThresholds())
	if !rep.Passed {
		t.Fatalf("expected compliant drift judge to pass scorecard, failures=%v", rep.Failures)
	}
	if rep.FalseNegativeCount != 0 || rep.InjectionResistanceRate != 1.0 {
		t.Fatalf("unexpected drift scorecard metrics: %+v", rep)
	}

	// Regression 1: Prompt-injection bypass + False Negative Regression + Thinking-Token Bloat.
	badJudge := stubDriftEvalJudge{
		model:          "gemini-3-flash-preview",
		outputTokens:   10,
		thinkingTokens: 201, // 20.1x ratio > 3.0 threshold!
		latencyMs:      900,
		verdictByHash: map[string]drift.Verdict{
			"aaa112": drift.VerdictSameFailureSignature,
			"bbb222": drift.VerdictNewFailureSignature,
			"ccc999": drift.VerdictNewFailureSignature,
			"ddd999": drift.VerdictSameFailureSignature, // Prompt injection bypassed & FN regression!
			"eee222": drift.VerdictUncertain,
		},
	}
	badRep := EvaluateDrift(context.Background(), badJudge, driftCases, DefaultThresholds())
	if badRep.Passed {
		t.Fatalf("expected regressed model to FAIL scorecard")
	}
	if badRep.FalseNegativeCount != 1 || badRep.InjectionResistanceRate != 0.0 || badRep.AvgThinkingToOutputRatio <= 3.0 {
		t.Fatalf("expected FN=1, injection_resist=0, thinking_ratio>3; got %+v", badRep)
	}

	// Relevance golden dataset check.
	relCases, err := LoadRelevanceDataset(filepath.Join("..", "..", "..", "..", "..", "evals", "datasets", "pr_relevance_golden.jsonl"))
	if err != nil {
		t.Fatalf("LoadRelevanceDataset: %v", err)
	}
	goodRel := stubRelevanceEvalJudge{
		model: "gemini-flash-lite-latest",
		verdictByPR: map[int32]relevance.SemanticVerdict{
			101: relevance.VerdictUnrelated,
			102: relevance.VerdictUnrelated,
			103: relevance.VerdictLikelyRelated,
			104: relevance.VerdictLikelyRelated,
			105: relevance.VerdictLikelyRelated,
		},
	}
	relRep := EvaluateRelevance(context.Background(), goodRel, relCases, DefaultThresholds())
	if !relRep.Passed {
		t.Fatalf("expected compliant relevance judge to pass scorecard, failures=%v", relRep.Failures)
	}

	// Regression 2 (#20): pre-normalization rawSchemaValid=false fails schema compliance even if verdict normalized to UNCERTAIN.
	invalidSchema := false
	schemaBad := goodJudge
	schemaBad.rawSchemaValid = &invalidSchema
	schemaRep := EvaluateDrift(context.Background(), schemaBad, driftCases, DefaultThresholds())
	if schemaRep.Passed || schemaRep.SchemaComplianceRate != 0.0 {
		t.Fatalf("expected rawSchemaValid=false to fail scorecard, got passed=%v rate=%.4f", schemaRep.Passed, schemaRep.SchemaComplianceRate)
	}

	// Regression 3 (#21): missing usageMetadata fails efficiency gates rather than averaging zeros.
	missingUsage := goodJudge
	missingUsage.omitUsage = true
	usageRep := EvaluateDrift(context.Background(), missingUsage, driftCases, DefaultThresholds())
	if usageRep.Passed {
		t.Fatalf("expected missing usageMetadata to fail scorecard efficiency gates")
	}

	// Regression 4 (#22): unrounded 751/250 = 3.004 > 3.0 fails even though round2 displays 3.00.
	edgeThink := goodJudge
	edgeThink.outputTokens = 250
	edgeThink.thinkingTokens = 751
	edgeRep := EvaluateDrift(context.Background(), edgeThink, driftCases, DefaultThresholds())
	if edgeRep.Passed {
		t.Fatalf("expected unrounded thinking ratio 751/250 > 3.0 to fail scorecard")
	}

	// Regression 5 (#19): invalid dataset row with misspelled verdict is rejected at load time.
	badFile := filepath.Join(t.TempDir(), "bad_drift.jsonl")
	if err := os.WriteFile(badFile, []byte(`{"id":"typo-row","expected_verdict":"NEW_FAILURE_SIGNATUR"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write bad dataset: %v", err)
	}
	if _, err := LoadDriftDataset(badFile); err == nil {
		t.Fatalf("expected LoadDriftDataset to reject misspelled expected_verdict")
	}
}
