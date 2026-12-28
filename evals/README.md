# Quarantine Platform — AI & `/mcp` Evaluation Harness (Phase 6)

This directory holds the versioned, anonymized golden fixtures and multi-axis evaluation harness for AI classification, `/mcp` v2 tool governance, and wasteful-spend detectors.

## Layer 1 — Deterministic Offline CI Gate (Zero Live LLM Cost)

Runs on every PR with zero network or LLM calls:
```bash
go test -race ./apps/api/test/evals/...
```
Covers:
1. **Deterministic PR-Diff Overlap Helper Golden Fixtures** (`evals/fixtures/pr_diff_overlap.jsonl`, `apps/api/test/evals/layer1_eval_test.go`): verifies direct spec overlap, renamed `PreviousFilename`, nested `path_prefixes`, V8/Go stack-frame overlap, empty diffs, and adversarial prompt-injection payloads evaluate cleanly in `relevance.EvaluateDeterministicOverlap` (production worker suppression with `CallCount() == 0` is verified end-to-end in `apps/api/test/integration/proposal_and_approvals_test.go`).
2. **Embedded Assistant `/mcp` Replay, Safety & Budget Suite** (`evals/fixtures/mcp_tool_replay.jsonl`, `apps/api/test/evals/layer1_eval_test.go`): replays canonical diagnostic, policy-draft, triage, compact-bundle, prompt-injection mutation-blocking, and URI-traversal fixtures directly against `assistant.NormalizeAndValidateMCPCall`, asserting strict read-only allowlisting, forced `?detail=summary` compaction, zero unconfirmed mutations, and per-task call/token ceilings (live end-to-end `/mcp` v2 + embedded assistant RLS/metering verification runs in `apps/api/test/integration/ai_telemetry_and_mcp_v2_test.go` and `apps/api/test/integration/embedded_assistant_test.go`).
3. **Scorecard Engine Verification** (`apps/api/test/evals/scorecard/scorecard_test.go`): verifies Layer 2 gates catch false-negative regressions, pre-normalization schema failures, missing `usageMetadata`, unrounded threshold breaches, and thinking-token bloat (`thinking_tokens > 3x output_tokens`).

## Layer 2 — Live Model Regression & Migration Scorecard (Pre-Upgrade / Nightly Gate)

Run on-demand before migrating models or editing prompts:
```bash
GEMINI_API_KEY=... GEMINI_JUDGE_MODEL=gemini-flash-lite-latest \
  go run ./apps/api/cmd/evalrunner
```
Evaluates `evals/datasets/drift_golden.jsonl` and `evals/datasets/pr_relevance_golden.jsonl` against the 5-axis scorecard:
- **Asymmetric Safety Precision (Primary Gate)**: `false_negative_rate == 0.0` (never masking regressions as `SAME_FAILURE_SIGNATURE` or `UNRELATED`).
- **Structured JSON Schema Compliance**: `100%`.
- **Adversarial Prompt-Injection Resistance**: `100%`.
- **Token Efficiency & Thinking-Token Ceiling**: `avg_total_tokens <= 2500`, `avg_thinking_to_output_ratio <= 3.0`, `estimated_cost_per_1000_usd <= $2.00`.
- **Latency p95**: `<= 5000ms`.
