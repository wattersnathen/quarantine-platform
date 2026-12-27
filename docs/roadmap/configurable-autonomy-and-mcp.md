# Configurable Evidence-Based Autonomy, MCP Governance & Token-Spend Observability (Future Roadmap)

> **Status**: Captured design blueprint for future vertical slices — **do not implement yet**.
> **Alignment**: Preserves and extends `docs/invariants.md` (#6 Server Authority, #7 Layered Policy + Provenance, #14 Burn-In before `HEALTHY`, #15/#26 Agent Governance, #17 Deterministic PR-Diff Guardrail, #18 MCP Reuses Domain Services).

---

## 1. Strategic Goal

During the live `5A` pilot, every quarantine and unquarantine required manual human clicks in `/specs` and `/approvals`. That is the right **safe default**, but as an organization scales to hundreds of specs across dozens of repos, manual triage becomes a bottleneck.

We want the platform to support **two complementary models under one unified policy system**:
1. **Opinionated Platform Default Template (Our Guidelines)**: Safe, low-effort defaults that work out of the box with zero tuning.
2. **Configurable Org-Wide Defaults + Repo/Spec Overrides + Evidence-Based `/mcp` Automation**: Organizations can opt into deterministic auto-quarantine / auto-unquarantine rules **and/or** let their own `/mcp` clients & coding agents drive diagnosis, remediation, and recovery on their behalf—strictly grounded in server-verified evidence, bounded by org hard ceilings, instantaneously overridable by humans, and protected by **token-spend telemetry and waste alerting**.

---

## 2. Configuration Hierarchy & Autonomy Templates

All autonomy and MCP rules resolve through the existing deterministic 4-layer policy engine (`apps/api/internal/policy/policy.go`) with full `ResolvedPolicySnapshot` provenance persisted on every run and lifecycle event (Invariant #7):

```
platform_default  →  org_policy  →  repo_config (UI / API / quarantine.yaml)  →  spec_override
                     ▲
                     └── Non-overridable org hard ceilings & platform safety floors
```

### 2.1 Built-In Autonomy Templates (Quick-Pick During Onboarding)

| Template | Quarantine Activation | Unquarantine After Burn-In | MCP Agent Role | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **`supervised_hitl`** *(Platform Default)* | Propose only (`PROPOSED_QUARANTINE` → human approval) | Propose only (`PROPOSED_UNQUARANTINE` → human approval) | Read bundles, diagnose, link PRs, request Burn-In, propose | Initial rollout, regulated teams |
| **`guardrailed_recovery`** | Propose only (human approves quarantine) | **Auto-unquarantine** after `N/N` clean Burn-In passes (`auto_unquarantine_after_burnin: true`) | Same as above; PR merge or `/mcp` `request_unquarantine` triggers Burn-In → auto-`HEALTHY` | Teams wanting zero manual toil on verified fixes |
| **`evidence_autonomous`** | **Auto-`soft_fail`** for platform-detected failures when all deterministic evidence gates pass (reversible with 1-click Undo); `/mcp` agent proposals still require human approval (Invariant #15) | **Auto-unquarantine** after `N/N` clean Burn-In passes | Full triage + remediation loop via `/mcp`; `/mcp` quarantine proposals enter `PROPOSED_QUARANTINE` for human review while platform executes deterministic Burn-In recovery | High-velocity engineering orgs with mature CI |
| **`custom`** | Fine-grained per-field Org defaults + Repo/Spec overrides | Per-field overrides | Per-capability allowlist + token budget rules | Orgs with mixed critical vs. non-critical suites |

### 2.2 Evidence-Based Automation Gates (Never Ungrounded LLM Decisions)

Even when an org enables autonomous transitions, **no LLM or `/mcp` agent may unilaterally flip state based on prose alone**. Every automated transition must satisfy hard, server-verified evidence criteria evaluated in Go inside `WithTenantTx`:

1. **Automated Quarantine (`auto_quarantine_mode: "propose" | "auto_soft_fail"`)**:
   - **Platform-Detected Only (Invariant #15 Preserved)**: Direct `auto_soft_fail` activation is strictly restricted to **platform-detected CI failures** executed by the deterministic policy engine (`actor = "policy-engine"`, no `actor_type = 'agent'` principal). Any quarantine proposal initiated by an `actor_type = 'agent'` `/mcp` client ALWAYS enters `PROPOSED_QUARANTINE` and requires a human `approval_requests` decision.
   - **Never auto-`skip`**: Automated activation is capped at `soft_fail` (test still runs and detects drift; elevating to `skip` remains explicit or separately gated).
   - **Identical Stage 1 Signature**: `>= auto_quarantine_min_distinct_prs` (platform floor `>= 2`, recommended default `>= 3` for auto-activation) failing with the exact same server-computed `structural_hash` within `auto_quarantine_window_hours`.
   - **Verified Zero PR-Diff Overlap (Invariant #17)**: Every qualifying PR has verified `commit_sha`, non-empty/non-truncated diff, and `deterministic_overlap == false` against both spec file and in-repo stack frames.
   - **Absolute Budget & Projected Ratio Ceilings**: Evaluated separately before activation — (a) absolute active budget: `active_quarantines + 1 <= max_quarantined_specs`, and (b) projected auto-quarantine ratio: `(active_auto_quarantined + 1) / tracked_specs <= hard_max_auto_quarantine_ratio` (e.g., max 15% of tracked suite auto-quarantined).
   - **Optional Semantic Gate**: If a semantic judge is configured, verdict must be `UNRELATED` with `confidence >= auto_quarantine_min_confidence` (e.g., `0.90`).
   - **Reversibility & Transparency**: Emits an immediate Slack / Inbox notification with **1-click "Revert / Override"** and records `actor = "policy-engine"` and the full `ResolvedPolicySnapshot` in `domain_events`.

2. **Automated Unquarantine (`auto_unquarantine_after_burnin: true`)**:
   - **Burn-In Always Mandatory (Invariant #14)**: Closing a Jira ticket, merging a PR, or calling `/mcp` `request_unquarantine` can *never* skip Burn-In.
   - **Clean Pass Proof (Invariant #24)**: Requires `passed_iterations >= resolved_policy.burn_in_runs` on `default_branch` for the active `recovery_cycle`, with `0` failed, `0` flaky (`OutcomeFlaky`), and `0` `run_errors`.
   - When satisfied, the centralized Go state machine transitions `CANDIDATE_RECOVERY → HEALTHY` atomically, preserves historical `quarantine_records`, revokes any short-lived `qtk_agt_` tokens, and notifies the owning team.

3. **Non-Overridable Org Ceilings & User Overrides**:
   - **Org Hard Ceilings**: `hard_disallow_auto_quarantine`, `hard_min_burn_in_runs`, `hard_max_quarantined_specs`, `hard_max_daily_agent_tokens`. Lower layers (`repo_config`, `quarantine.yaml`, `spec_override`) are clamped and recorded in `clamped[]`.
   - **Per-Spec Human Locks (`spec_overrides`)**: Repos can pin critical tests (e.g., `file_pattern: "tests/payments/**"`, `require_human_approval: true`, `allow_auto_quarantine: false`) so mission-critical suites stay strictly human-gated even when the rest of the repo runs autonomously.
   - **Human Kill-Switch & Priority Override**:
     - Org-level or repo-level **"Pause Autonomy"** switch immediately degrades active repos back to `supervised_hitl` without losing their saved rule configuration.
     - Any human decision (Approve / Reject / Lock / Revert) takes precedence over pending automated or MCP-driven workflows and sets a cooldown (`repropose_cooldown_hours`) so agents cannot immediately re-trigger a rejected proposal.

---

## 3. Evidence-Based `/mcp` Architecture & Client Workflows

Our Go `/mcp` server (`apps/api/internal/mcpserver/`, Invariant #18) becomes the primary programmable interface for both **external org agents** (Claude Code, Cursor, Codex, Antigravity, internal CI bots) and the **future embedded UI assistant**:

1. **Structured Evidence Contracts (Not Free-Text Guessing)**:
   - Every `/mcp` mutation (`propose_quarantine`, `submit_drift_diagnosis`, `link_remediation_pr`, `request_unquarantine`) requires structured, server-verifiable evidence references (`test_run_id`, `trigger_result_id`, `commit_sha`, `rerun_job_id`, `pr_url` bound to `repo_id`) rather than unverified free-text claims.
   - Add an MCP resource `quarantine://repos/{repo}/policy` returning the live `ResolvedPolicySnapshot` (including active autonomy tier, org hard ceilings, and remaining quarantine/token budgets) so MCP clients adapt their behavior to the org's exact rules instead of trial-and-erroring against `403`s.
2. **Token-Efficient MCP Resources (Context Hygiene)**:
   - Support **tiered/compact resource views** (e.g., `?detail=summary` vs. `?detail=full`, bounded stack frames, deduplicated log tails, and opt-in artifact links) so MCP clients don't blow thousands of input tokens reading redundant history on every tool call.
   - Include deterministic `etag` / `bundle_version` fields so clients can avoid re-fetching unchanged bundles.
3. **Human Override Transparency**:
   - Whenever a human overrides, rejects, or locks a spec via Web UI/Slack, expose that `override_reason` and `cooldown_until` inside `quarantine://records/{id}/bundle` so `/mcp` agents immediately see *"Human rejected auto-quarantine: real backend regression — do not re-propose"* instead of looping wastefully.

---

## 4. MCP & LLM Observability, Telemetry & Wasteful-Spend Alerting

Because autonomous workflows and `/mcp` clients can silently burn tokens through prompt bloat, thinking-token overhead, retry storms, or ineffective tool loops, **FinOps telemetry and waste detection are first-class platform requirements**—not an afterthought.

### 4.1 What Must Be Metered (Tenant-Isolated, RLS-Enforced)

Introduce append-only, tenant-scoped telemetry tables (`llm_usage_events`, `mcp_tool_invocations`, and daily rollups `analytics_daily_ai_metrics` with `org_id` + `ENABLE/FORCE ROW LEVEL SECURITY` and `org_id`-leading indexes):

1. **Internal Platform LLM Calls** (`DriftClassifyWorker`, `GeminiRelevanceJudge`, future embedded assistant):
   - `provider`, `model`, `operation` (`drift_embed`, `drift_judge`, `pr_relevance_judge`, `ui_assistant`), `repo_id`, `quarantine_record_id`
   - `input_tokens`, `output_tokens`, `thinking_tokens` (explicitly tracked separately—e.g., during `5A` live testing we observed `gemini-3-flash-preview` burning 201 thinking tokens for a 10-token JSON response vs. `gemini-flash-lite-latest` using 12 total tokens!)
   - `latency_ms`, `http_status`, `retry_attempt`, `estimated_cost_usd_micros`
   - `outcome_verdict` (`NEW_FAILURE_SIGNATURE`, `UNRELATED`, `UNCERTAIN`, `error`) and downstream human agreement (`human_approved` / `human_rejected` / `overridden`).

2. **External & Internal `/mcp` Client Invocations**:
   - `actor_id` / `api_key_id` / `agent_scoped_token_id` + optional `client_name` (from MCP `initialize` `clientInfo`)
   - `method` (`resources/read`, `tools/call`), `resource_uri` or `tool_name`, `repo_id`, `quarantine_record_id`
   - `request_bytes`, `response_bytes`, `estimated_response_tokens` (to catch oversized diagnostic bundles), `latency_ms`, `status` (`ok`, `403_forbidden`, `409_conflict`, `429_rate_limited`, `error`)
   - Optional client-reported `agent_tokens_used` metadata (when callers self-report session spend) + `productive_transition` boolean (did the session lead to a valid diagnosis, linked PR, or approved proposal?).

### 4.2 Wasteful & Non-Performant Spend Detectors (Automated Alerts)

Run periodic River sweeps (`AITelemetryAuditWorker`) + real-time guardrails that alert via Slack / Analytics Telemetry Dashboard when spend becomes wasteful or non-performant:

| Detector | Trigger Signal | Why It Matters | Default Action |
| :--- | :--- | :--- | :--- |
| **Runaway Tool-Call Loop** | Same `/mcp` client invokes `>= N` calls (e.g., 15+) on the same `quarantine_record_id` within 15m without state progress | Catches stuck agent loops re-reading bundles or retrying rejected mutations | Alert + per-record rate limit (`429`) + optional auto-revoke `qtk_agt_` token |
| **Thinking / Token-Bloat Outlier** | `thinking_tokens > 3x output_tokens` or single call exceeds `max_tokens_per_call` baseline | Catches misconfigured reasoning models burning budget on simple JSON classification | Warning alert in Telemetry Dashboard + model recommendation |
| **Low-ROI / Noisy Agent Proposal Rate** | Agent proposal acceptance rate `< 40%` over rolling 7d (min 5 proposals) | Agent is burning tokens generating proposals humans keep rejecting | Alert org admin + recommend tightening overlap/confidence thresholds or pausing agent key |
| **Oversized Bundle / Context Waste** | `quarantine://records/{id}/bundle` payload exceeds token budget threshold (e.g., >8k est. tokens) | Unbounded logs/stacks inflating every MCP client's input cost | Alert + automatic summary compaction |
| **Retry & 5xx Burn Spike** | Upstream LLM retry/error rate `> 20%` over 15m | Provider degradation causing retry amplification and latency spikes | Circuit-break to deterministic fallback (`UNCERTAIN` / deterministic PR-diff only) + alert |
| **Budget Threshold Warning / Cap (Platform LLM)** | Daily or monthly org/repo platform-metered LLM spend (`DriftClassifyWorker`, `GeminiRelevanceJudge`, embedded assistant) reaches `80%` (warn) or `100%` (cap) of `ai_monthly_token_budget` / `ai_daily_cost_cap_usd` | Prevents surprise LLM bills from CI spikes on platform-invoked models | Warn at 80%; at 100%, gracefully fall back to deterministic-only mode (never failing CI!) |
| **External `/mcp` Client Spend & Rate Ceiling** | Platform-metered `/mcp` call volume or `estimated_response_tokens` exceeds org/repo hourly/daily ceiling *(note: self-reported `agent_tokens_used` is optional/advisory and cannot enforce caps on an external client's own LLM provider calls)* | Bounds context egress and runaway external agent costs without relying on untrusted self-reporting | Enforce server-side `/mcp` rate limits (`429`), response-size compaction, or token revocation; for strict dollar caps on external agents' upstream LLM calls, route them through an org-controlled LLM proxy/gateway |

### 4.3 Safety Guarantee: Telemetry & Budget Caps Never Break CI
Consistent with **Invariant #11 (CI Fail-Open)** and **Invariant #12 (No Sync External Calls in Ingestion)**:
- Hitting an AI/LLM token budget cap or tripping a waste circuit breaker **never blocks CI ingestion** (`POST /api/v1/ingest/runs` remains 100% deterministic Stage 1) and **never blocks human workflows**. It degrades gracefully to deterministic-only overlap checks and `UNCERTAIN` human triage while alerting the org admin.

---

## 5. Recommended Future Execution Sequence (When Prioritized)

Break implementation into isolated vertical slices following `AGENTS.md`:
1. **Slice A — Telemetry & FinOps Foundation**: Migration for `llm_usage_events`, `mcp_tool_invocations`, `analytics_daily_ai_metrics` (with `FORCE RLS`), instrumentation in `drift`/`relevance`/`mcpserver`, token/cost estimation, and waste detectors + budget circuit breakers.
2. **Slice B — Configurable Autonomy Policy Engine**: Extend `policy.go` + `quarantine.yaml` with Autonomy Templates, `auto_quarantine_mode`, `auto_quarantine_min_confidence`, `repropose_cooldown_hours`, per-spec human locks, org hard ceilings, and Pause Autonomy kill-switch; wire atomic `auto_soft_fail` and `auto_unquarantine_after_burnin` into the centralized state machine + 1-click Undo.
3. **Slice C — Evidence-Hardened `/mcp` v2**: Add `quarantine://repos/{repo}/policy`, `?detail=summary|full` compact bundles, human-override/cooldown context fields, per-record loop rate limiting, and `clientInfo` attribution.
4. **Slice D — Autonomy, Rules & Telemetry UI**: Integrate directly into the Frontend UX Redesign (`docs/roadmap/frontend-ux-redesign.md`) — Org/Repo Rules Onboarding Wizard, Policy Matrix, and AI/MCP Cost & Waste Observability tab in Analytics.
