package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/test/evals/scorecard"
)

func main() {
	var (
		datasetsDir = flag.String("datasets", "evals/datasets", "Directory containing drift_golden.jsonl and pr_relevance_golden.jsonl")
		model       = flag.String("model", strings.TrimSpace(os.Getenv("GEMINI_JUDGE_MODEL")), "Gemini judge model to evaluate (defaults to DefaultGeminiJudgeModel)")
		baseURL     = flag.String("base-url", strings.TrimSpace(os.Getenv("GEMINI_API_BASE_URL")), "Optional Gemini API base URL")
	)
	flag.Parse()

	apiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(os.Stderr, "GEMINI_API_KEY is required to run Layer 2 live model regression evals.")
		os.Exit(2)
	}

	gc, err := drift.NewGeminiClient(drift.GeminiConfig{
		APIKey:     apiKey,
		BaseURL:    *baseURL,
		JudgeModel: *model,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init drift Gemini client: %v\n", err)
		os.Exit(1)
	}
	rj, err := relevance.NewGeminiRelevanceJudge(relevance.GeminiConfig{
		APIKey:     apiKey,
		BaseURL:    *baseURL,
		JudgeModel: *model,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init relevance Gemini judge: %v\n", err)
		os.Exit(1)
	}

	driftCases, err := scorecard.LoadDriftDataset(filepath.Join(*datasetsDir, "drift_golden.jsonl"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "load drift dataset: %v\n", err)
		os.Exit(1)
	}
	relCases, err := scorecard.LoadRelevanceDataset(filepath.Join(*datasetsDir, "pr_relevance_golden.jsonl"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "load relevance dataset: %v\n", err)
		os.Exit(1)
	}

	ctx := context.Background()
	th := scorecard.DefaultThresholds()
	driftRep := scorecard.EvaluateDrift(ctx, gc.JudgeProvider(), driftCases, th)
	relRep := scorecard.EvaluateRelevance(ctx, rj, relCases, th)

	out := map[string]any{
		"drift_similarity": driftRep,
		"pr_relevance":     relRep,
		"overall_passed":   driftRep.Passed && relRep.Passed,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode scorecard JSON: %v\n", err)
		os.Exit(1)
	}

	if !driftRep.Passed || !relRep.Passed {
		os.Exit(1)
	}
}
