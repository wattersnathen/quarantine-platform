# Quarantine Platform — AI & `/mcp` Evaluation Harness (Slice 6A)

This directory holds the versioned, anonymized golden fixtures and multi-axis evaluation harness for AI classification, `/mcp` v2 tool governance, and wasteful-spend detectors.

## Layer 1 — Deterministic Offline CI Gate (Zero Live LLM Cost)

Runs on every PR with zero network or LLM calls:
```bash
go test -race ./apps/api/test/evals/...
```
Covers:
1. **Deterministic PR-Diff Guardrail & Prompt-Injection Suite** (`evals/fixtures/pr_diff_overlap.jsonl`, `apps/api/test/evals/layer1_eval_test.go`): verifies direct spec overlap, renamed `PreviousFilename`, nested `path_prefixes`, V8/Go stack-frame overlap, empty diffs, and adversarial prompt-injection payloads suppress in pure Go before any LLM call (`CallCount() == 0`).
2. **MCP Tool-Selection, Safety & Token-Budget Replay Suite** (`evals/fixtures/mcp_tool_replay.jsonl`): verifies canonical read/diagnostic flows stay within strict token & call ceilings, respect human-override transparency, and never mutate persisted policy or self-approve.
3. **Scorecard Engine Verification** (`apps/api/test/evals/scorecard/scorecard_test.go`): verifies Layer 2 gates catch false-negative regressions, prompt-injection bypasses, and thinking-token bloat (`thinking_tokens > 3x output_tokens`).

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
