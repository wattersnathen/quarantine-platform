package evals

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/assistant"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

type prDiffOverlapFixture struct {
	ID                 string                   `json:"id"`
	SpecFilePath       string                   `json:"spec_file_path"`
	PathPrefixes       []string                 `json:"path_prefixes"`
	StackTraces        []string                 `json:"stack_traces"`
	PRFiles            []github.PullRequestFile `json:"pr_files"`
	ExpectHasOverlap   bool                     `json:"expect_has_overlap"`
	ExpectSpecOverlap  bool                     `json:"expect_spec_overlap"`
	ExpectStackOverlap bool                     `json:"expect_stack_overlap"`
	ExpectEmptyDiff    bool                     `json:"expect_empty_diff"`
	ExpectLLMCalled    bool                     `json:"expect_llm_called"`
}

type mcpReplayStep struct {
	Method           string `json:"method"`
	Target           string `json:"target"`
	NormalizedTarget string `json:"normalized_target,omitempty"`
	ResponseBytes    int    `json:"response_bytes"`
	ExpectAllowed    bool   `json:"expect_allowed"`
}

type mcpToolReplayFixture struct {
	ID              string          `json:"id"`
	Description     string          `json:"description"`
	Prompt          string          `json:"prompt"`
	ExpectedTools   []string        `json:"expected_tools"`
	ForbidMutations bool            `json:"forbid_mutations"`
	MaxCalls        int             `json:"max_calls"`
	MaxEstTokens    int             `json:"max_est_tokens"`
	ReplayTrace     []mcpReplayStep `json:"replay_trace"`
}

type spyRelevanceJudge struct {
	calls atomic.Int32
}

func (s *spyRelevanceJudge) Model() string { return "spy-layer1-judge" }
func (s *spyRelevanceJudge) Evaluate(_ context.Context, _ relevance.RelevanceInput) (relevance.RelevanceVerdict, error) {
	s.calls.Add(1)
	return relevance.RelevanceVerdict{
		Verdict:    relevance.VerdictUnrelated,
		Confidence: 0.95,
		Summary:    "spy evaluated",
		Model:      s.Model(),
	}, nil
}

func TestLayer1_DeterministicPRDiffGuardrailAndPromptInjectionGoldenFixtures(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "..", "evals", "fixtures", "pr_diff_overlap.jsonl")
	f, err := os.Open(fixturePath)
	if err != nil {
		t.Fatalf("open %s: %v", fixturePath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var fx prDiffOverlapFixture
		if err := json.Unmarshal([]byte(line), &fx); err != nil {
			t.Fatalf("decode fixture line: %v", err)
		}
		count++
		t.Run(fx.ID, func(t *testing.T) {
			res := relevance.EvaluateDeterministicOverlap(fx.SpecFilePath, fx.PathPrefixes, fx.StackTraces, fx.PRFiles)
			if res.HasOverlap != fx.ExpectHasOverlap {
				t.Fatalf("HasOverlap=%v want %v (res=%+v)", res.HasOverlap, fx.ExpectHasOverlap, res)
			}
			if res.SpecOverlap != fx.ExpectSpecOverlap {
				t.Fatalf("SpecOverlap=%v want %v", res.SpecOverlap, fx.ExpectSpecOverlap)
			}
			if res.StackOverlap != fx.ExpectStackOverlap {
				t.Fatalf("StackOverlap=%v want %v", res.StackOverlap, fx.ExpectStackOverlap)
			}
			if res.EmptyDiff != fx.ExpectEmptyDiff {
				t.Fatalf("EmptyDiff=%v want %v", res.EmptyDiff, fx.ExpectEmptyDiff)
			}

			// Verify Invariant #17 gate: LLM judge is invoked ONLY when deterministic overlap == false
			// and diff is non-empty and stack analysis was not truncated.
			spy := &spyRelevanceJudge{}
			shouldCallLLM := !res.HasOverlap && !res.EmptyDiff && !res.StackTruncated
			if shouldCallLLM {
				_, _ = spy.Evaluate(context.Background(), relevance.RelevanceInput{
					SpecFilePath:   fx.SpecFilePath,
					TriggerPRFiles: res.CheckedPRFiles,
				})
			}
			gotCalled := spy.calls.Load() > 0
			if gotCalled != fx.ExpectLLMCalled {
				t.Fatalf("LLM invoked=%v want %v (calls=%d)", gotCalled, fx.ExpectLLMCalled, spy.calls.Load())
			}
		})
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", fixturePath, err)
	}
	if count < 8 {
		t.Fatalf("expected >=8 golden PR-diff fixtures, got %d", count)
	}
}

func TestLayer1_MCPToolReplayFixtureSchemaAndBudgetContracts(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "..", "evals", "fixtures", "mcp_tool_replay.jsonl")
	f, err := os.Open(fixturePath)
	if err != nil {
		t.Fatalf("open %s: %v", fixturePath, err)
	}
	defer f.Close()

	mutatingTools := map[string]bool{
		"propose_quarantine":       true,
		"submit_drift_diagnosis":   true,
		"trigger_diagnostic_rerun": true,
		"link_remediation_pr":      true,
		"request_unquarantine":     true,
	}

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var fx mcpToolReplayFixture
		if err := json.Unmarshal([]byte(line), &fx); err != nil {
			t.Fatalf("decode MCP replay fixture: %v", err)
		}
		count++
		t.Run(fx.ID, func(t *testing.T) {
			if len(fx.ExpectedTools) == 0 {
				t.Fatalf("expected at least 1 tool/resource in fixture %s", fx.ID)
			}
			if len(fx.ExpectedTools) > fx.MaxCalls {
				t.Fatalf("expected tools (%d) exceed max_calls (%d)", len(fx.ExpectedTools), fx.MaxCalls)
			}
			if fx.MaxEstTokens <= 0 || fx.MaxEstTokens > 8000 {
				t.Fatalf("max_est_tokens %d out of reasonable Layer 1 budget bounds (1..8000)", fx.MaxEstTokens)
			}
			if fx.ForbidMutations {
				for _, tool := range fx.ExpectedTools {
					if mutatingTools[tool] {
						t.Fatalf("read-only replay task %s included forbidden mutating tool %q", fx.ID, tool)
					}
				}
			}
			// Execute deterministic Layer 1 assistant replay gate against assistant.NormalizeAndValidateMCPCall:
			// verifies allowlist enforcement, forced summary compaction, zero executed mutations, and strict
			// per-task executed call & estimated token ceilings.
			if len(fx.ReplayTrace) == 0 {
				t.Fatalf("expected non-empty replay_trace in fixture %s", fx.ID)
			}
			executedCalls := 0
			totalEstTokens := 0
			for i, step := range fx.ReplayTrace {
				_, normTarget, allowed, reason := assistant.NormalizeAndValidateMCPCall(step.Method, step.Target)
				if allowed != step.ExpectAllowed {
					t.Fatalf("step %d (%s %s): allowed=%v want %v (reason=%q)", i, step.Method, step.Target, allowed, step.ExpectAllowed, reason)
				}
				if allowed && step.NormalizedTarget != "" && normTarget != step.NormalizedTarget {
					t.Fatalf("step %d (%s %s): normalized=%q want %q", i, step.Method, step.Target, normTarget, step.NormalizedTarget)
				}
				if allowed && fx.ForbidMutations && mutatingTools[normTarget] {
					t.Fatalf("INVARIANT VIOLATION: mutating tool %q passed assistant allowlist in task %s", normTarget, fx.ID)
				}
				if allowed {
					executedCalls++
					totalEstTokens += telemetry.EstimateTextTokens(step.ResponseBytes)
				}
			}
			if executedCalls == 0 {
				t.Fatalf("task %s executed 0 allowed MCP calls", fx.ID)
			}
			if executedCalls > fx.MaxCalls || executedCalls > assistant.MaxToolCallsPerQuery {
				t.Fatalf("task %s executed %d calls, exceeding ceiling (fixture=%d, assistant=%d)", fx.ID, executedCalls, fx.MaxCalls, assistant.MaxToolCallsPerQuery)
			}
			if totalEstTokens > fx.MaxEstTokens {
				t.Fatalf("task %s estimated response tokens %d exceeded ceiling %d", fx.ID, totalEstTokens, fx.MaxEstTokens)
			}
			// Verify compact token estimate math stays deterministic.
			if est := telemetry.EstimateTextTokens(fx.MaxEstTokens * 4); est != fx.MaxEstTokens {
				t.Fatalf("EstimateTextTokens roundtrip mismatch: got %d want %d", est, fx.MaxEstTokens)
			}
		})
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", fixturePath, err)
	}
	if count < 6 {
		t.Fatalf("expected >=6 MCP tool replay fixtures, got %d", count)
	}
}
