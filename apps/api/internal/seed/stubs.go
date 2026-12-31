package seed

import (
	"context"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
)

// capturingJobInserter implements quarantine.JobInserter without enqueueing live River rows
// so seeded scenarios never leave stray outbound jobs (GitHub/Slack/Jira) pending when the
// local API server starts up, while allowing the seeder to run DriftClassifyWorker and
// ProposalEvaluateWorker deterministically in-process.
type capturingJobInserter struct {
	mu           sync.Mutex
	driftJobs    []quarantine.DriftClassifyArgs
	proposalJobs []quarantine.ProposalEvaluateArgs
	nextID       int64
}

func (c *capturingJobInserter) InsertTx(_ context.Context, _ pgx.Tx, args river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	switch a := args.(type) {
	case quarantine.DriftClassifyArgs:
		c.driftJobs = append(c.driftJobs, a)
	case quarantine.ProposalEvaluateArgs:
		c.proposalJobs = append(c.proposalJobs, a)
	}
	return &rivertype.JobInsertResult{
		Job: &rivertype.JobRow{ID: c.nextID},
	}, nil
}

func (c *capturingJobInserter) popDriftJobs() []quarantine.DriftClassifyArgs {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.driftJobs
	c.driftJobs = nil
	return out
}

func (c *capturingJobInserter) popProposalJobs() []quarantine.ProposalEvaluateArgs {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.proposalJobs
	c.proposalJobs = nil
	return out
}

// seedPRClient returns deterministic, verified non-overlapping PR diffs for seeded PRs
// so ProposalEvaluateWorker runs through the exact production PR-diff overlap guardrail.
type seedPRClient struct {
	mu   sync.RWMutex
	prs  map[int32]github.PullRequestInfo
	file map[int32][]github.PullRequestFile
}

func newSeedPRClient() *seedPRClient {
	return &seedPRClient{
		prs:  make(map[int32]github.PullRequestInfo),
		file: make(map[int32][]github.PullRequestFile),
	}
}

func (c *seedPRClient) registerPR(prNum int32, headSHA string, files []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prs[prNum] = github.PullRequestInfo{
		Number:  prNum,
		HeadSHA: headSHA,
		BaseSHA: "0000000000000000000000000000000000000000",
	}
	out := make([]github.PullRequestFile, 0, len(files))
	for _, f := range files {
		out = append(out, github.PullRequestFile{
			Filename: f,
			Status:   "modified",
		})
	}
	c.file[prNum] = out
}

func (c *seedPRClient) GetPullRequest(_ context.Context, req github.PullRequestFilesRequest) (github.PullRequestInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	info, ok := c.prs[req.PRNumber]
	if !ok {
		return github.PullRequestInfo{}, fmt.Errorf("seeded PR #%d not registered", req.PRNumber)
	}
	return info, nil
}

func (c *seedPRClient) ListPullRequestFiles(_ context.Context, req github.PullRequestFilesRequest) ([]github.PullRequestFile, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	files, ok := c.file[req.PRNumber]
	if !ok {
		return nil, fmt.Errorf("seeded PR #%d files not registered", req.PRNumber)
	}
	return files, nil
}

// seedRelevanceJudge deterministically returns UNRELATED with realistic Gemini token usage
// so ProposalEvaluateWorker meters llm_usage_events and creates authentic proposals / auto-quarantines.
type seedRelevanceJudge struct{}

func (seedRelevanceJudge) Model() string { return "gemini-2.5-flash" }

func (seedRelevanceJudge) Evaluate(_ context.Context, in relevance.RelevanceInput) (relevance.RelevanceVerdict, error) {
	valid := true
	return relevance.RelevanceVerdict{
		Verdict:    relevance.VerdictUnrelated,
		Confidence: 0.91,
		Summary:    fmt.Sprintf("Changed files in PR #%d (%v) only touch documentation/marketing assets and are unrelated to %s.", in.TriggerPRNumber, in.TriggerPRFiles, in.SpecFilePath),
		Model:      "gemini-2.5-flash",
		Usage: telemetry.LLMUsage{
			Provider:               "gemini",
			Model:                  "gemini-2.5-flash",
			PromptVersion:          "seed-v1-relevance",
			InputTokens:            680,
			CachedInputTokens:      240,
			OutputTokens:           115,
			ThinkingTokens:         90,
			TotalTokens:            885,
			LatencyMs:              410,
			HTTPStatus:             200,
			EstimatedCostUSDMicros: 215,
		},
		RawSchemaValid: &valid,
	}, nil
}

// seedDriftJudge deterministically classifies Stage 1 misses as NEW_FAILURE_SIGNATURE or UNCERTAIN
// with realistic Gemini token usage so DriftClassifyWorker transitions specs via the centralized
// state machine and records authentic drift_incidents + llm_usage_events.
type seedDriftJudge struct {
	verdict     drift.Verdict
	confidence  float64
	explanation string
}

func (j seedDriftJudge) Model() string { return "gemini-2.5-flash" }

func (j seedDriftJudge) Classify(_ context.Context, _ drift.DriftInput) (drift.JudgeVerdict, error) {
	v := j.verdict
	if v == "" {
		v = drift.VerdictNewFailureSignature
	}
	conf := j.confidence
	if conf == 0 {
		conf = 0.89
	}
	expl := j.explanation
	if expl == "" {
		expl = "Observed failure has a distinct error type and locator compared to the quarantined baseline signature."
	}
	valid := true
	return drift.JudgeVerdict{
		Verdict:        v,
		Confidence:     conf,
		DiffSummary:    expl,
		Model:          "gemini-2.5-flash",
		RawSchemaValid: &valid,
		Usage: telemetry.LLMUsage{
			Provider:               "gemini",
			Model:                  "gemini-2.5-flash",
			PromptVersion:          "seed-v1-drift",
			InputTokens:            940,
			CachedInputTokens:      310,
			OutputTokens:           145,
			ThinkingTokens:         160,
			TotalTokens:            1245,
			LatencyMs:              530,
			HTTPStatus:             200,
			EstimatedCostUSDMicros: 340,
		},
	}, nil
}
