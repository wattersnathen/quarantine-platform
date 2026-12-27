# ADR 004: Agentic HITL Governance, Revision-Bound PR-Diff Guardrails, Stateless Go MCP Server & Single-Record Agent Tokens

- **Status**: Accepted
- **Date**: 2026-12-26
- **Phase**: Phase 4 Checkpoint (`4A` – `4C`)

---

## Context

Phases 1–3 built a multi-tenant PostgreSQL RLS foundation, River transactional job engine, Stage 2 semantic drift detection, Playwright Tier 1 artifact uploads, Slack/Jira integrations, ownership/policy/SLA automation, rename resilience, and executive analytics rollups. Phase 4 opens the platform to **autonomous and external AI coding agents** while preserving strict human-in-the-loop (HITL) governance and multi-tenant defense-in-depth across three slices:

1. **PR-Diff Relevance & Built-In Proposal Worker (`4A`)**: Pure-Go deterministic PR-diff file/stack overlap guardrail + optional semantic relevance check + `ProposalEvaluateWorker` creating `PROPOSED_QUARANTINE` + `approval_requests` + periodic `ProposalExpireSweepWorker`.
2. **Tenant-Scoped Go MCP Server & Signed Outbound Agent Webhooks (`4B`)**: Stateless `/mcp` Streamable HTTP server reusing `quarantine.Service` + `WithTenantTx`, HMAC-SHA256 signed outbound webhooks with AES-256-GCM per-webhook AAD secrets, and short-lived single-record `qtk_agt_...` bearer tokens.
3. **Approvals Inbox & End-to-End Agentic Smoke Verification (`4C`)**: Next.js `/approvals` HITL inbox surfacing PR diff-overlap proof, Burn-In proof, resolved policy provenance, and full human/agent audit trails, verified end-to-end across Go integration tests and live Playwright E2E tests.

Agentic workflows introduce severe new threat vectors that traditional REST RBAC does not address: prompt injection hidden inside untrusted CI test failure logs, runaway coding agents mutating unrelated specs or looping webhook dispatches to mint fresh credentials, stale/unverified PR diffs masking real regressions, and split-brain approval state across REST, Slack, and web surfaces.

---

## Decisions

### 1. Deterministic Revision-Bound PR-Diff Guardrail Before Any LLM Call
- Automated quarantine proposals (`ProposalEvaluateWorker`) evaluate PR diffs strictly in pure Go (`apps/api/internal/relevance/overlap.go`) **before** any optional semantic LLM judge is invoked (Invariant #17).
- **Revision Binding**: Before and after paginating PR files, the worker fetches `GetPullRequest` and verifies `commit_sha` matches `head.sha` / `merge_commit_sha`. Missing SHAs, mutated PR heads, empty diffs, truncated diffs (>500 files), or truncated stack traces (>2,000 frames) fail closed (`pr_revision_unverified`, `pr_revision_mismatch`, `deterministic_pr_diff_overlap`) with `RelevanceJudge.CallCount() == 0`.
- **Cross-PR Noise Floor**: Every candidate PR counting toward `auto_propose_min_distinct_prs` (bounded `[2, 20]`, dynamically scaling DB fetch cap to `min(max(2*min_distinct_prs, 10), 40)`) must independently pass zero spec/stack overlap, and spec identity + policy parameters are revalidated under lock before committing `PROPOSED_QUARANTINE`.
- **Prompt Isolation**: Untrusted test failure logs and stack traces are redacted for credentials/JWTs and wrapped in `<EVIDENCE_JSON>` delimiters in semantic prompts, while MCP diagnostic bundles carry an explicit `untrusted_data_notice`. Authorization and overlap suppression are enforced purely in Go code and PostgreSQL constraints—never delegated to an LLM prompt.

### 2. Unified `approval_requests` Lifecycle & Human-Only Approval Authority
- Both `QUARANTINE_PROPOSAL` (from `ProposalEvaluateWorker`, `/mcp` `propose_quarantine`, or API) and Burn-In `UNQUARANTINE_PROPOSAL` flow through a single tenant-isolated `approval_requests` table (`ENABLE + FORCE ROW LEVEL SECURITY`, zero `DELETE` privilege for `app_user`, partial unique index on `(org_id, quarantine_record_id, request_type) WHERE decision = 'PENDING'`, DB `CHECK` enforcing non-empty `decided_by_user` on `APPROVED`/`REJECTED`).
- **Defense-in-Depth Against Agent Self-Approval (Invariant #15)**:
  - API key creation and DB constraint `chk_agent_scoped_token_cannot_approve` forbid `quarantine:approve` on `actor_type = 'agent'` credentials.
  - `ValidateApprovalAuthority` rejects non-user principals (`403 Forbidden`) across `DecideApprovalRequest`, `PATCH /quarantines/{id}` approval transitions, `append_signature`, `escalate_regression`, and agent webhook CRUD (`Create/Update/DeleteAgentWebhook`), while `DispatchAgentForQuarantine` explicitly enforces `actor_type == 'user'` (`!tc.IsAgent()`) and `ListAgentWebhookDeliveriesByQuarantine` blocks single-record-scoped `qtk_agt_` tokens (`tc.IsRecordScoped()`).
  - Caller-driven `PATCH -> DRIFT_DETECTED` requires human approval (while real drift detection uses `ValidateSystemTransition`) and `enqueueAgentWebhooksTx` guards on `!tc.IsAgent()`, closing any compromised-agent token-renewal loop.
- **Cross-Surface TTL & Cycle Scoping**: `expires_at` TTL is enforced consistently in both `DecideApprovalRequest` and `TransitionQuarantine` (closing race windows before `ProposalExpireSweepWorker` runs), and `UNQUARANTINE_PROPOSAL` rows are scoped to `recovery_cycle` (Invariant #24) with stale proposals expired automatically on cycle supersession.

### 3. Stateless Tenant-Scoped Go MCP Server Reusing Domain Services
- `/mcp` uses the official Go MCP SDK (`github.com/modelcontextprotocol/go-sdk/mcp`) configured with `Stateless: true, JSONResponse: true` behind `tenant.AuthMiddlewareWithVerifier`. Stateless per-request authentication eliminates cross-request session caching and guarantees immediate enforcement of API key or single-record token revocation.
- Every MCP resource (`quarantine://repos/{repo}/active`, `quarantine://records/{id}/bundle`) and tool (`propose_quarantine`, `submit_drift_diagnosis`, `trigger_diagnostic_rerun`, `link_remediation_pr`, `request_unquarantine`) delegates directly to `quarantine.Service` inside `WithTenantTx`—zero raw SQL in `apps/api/internal/mcpserver/` (Invariant #18).
- **Wildcard (`variant = '*'`) Parity**: Diagnostic bundles and presigned artifact ownership checks match concrete browser runs by `(repo_id, suite, file_path, canonical_name)` when a quarantine covers `variant_key = '*'`.
- **SDK Reflection Safety**: Because `uuid.UUID` is `type UUID [16]byte`, generic `Out` struct reflection emits `"type": "array"` in MCP output schemas; using `Out = any` with explicit `jsonToolResult` (`TextContent`) avoids schema crashes across MCP clients.

### 4. Signed Outbound Agent Webhooks & Short-Lived Single-Record Agent Tokens
- Outbound agent webhooks (`agent_webhooks`, `agent_webhook_deliveries`, `agent_scoped_tokens`) encrypt per-webhook signing secrets via AES-256-GCM with per-webhook AAD `<org_id>:agent_webhook:<webhook_id>`, sign deliveries via `X-Quarantine-Signature: v1=<hex>` over `v1:<timestamp>:<raw_body>`, enforce HTTPS + dial-time SSRF/DNS-rebinding protection (`tr.Proxy = nil`) + non-retryable redirect blocking, and redact secrets/tokens (`qtk_agt_`, `whsec_`, `authToken`, `client_secret`, etc.) before egress (Invariant #23).
- `AgentWebhookDeliverWorker` locks `quarantine_records FOR UPDATE` and re-verifies `webhook.repo_id` *before* minting a single-record `qtk_agt_...` bearer token (`5–240` min TTL, `actor_type = 'agent'`, hardcoded read/propose scopes only, bound to `(org_id, repo_id, quarantine_record_id)`).
- **Token Revocation & Retry Safety**: Single-record tokens are automatically revoked on terminal `HEALTHY`/`RETIRED` transitions (`RevokeAgentScopedTokensByRecord`), definitive HTTP rejections, pre-egress blocks, terminal delivery failure, and `HeartbeatSweepWorker` orphaned-pending repair (using detached `context.WithoutCancel` + 5s timeout for post-HTTP persistence/revocation), while preserving receiver authority across ambiguous transport retries.

### 5. Next.js Approvals Inbox & Untrusted Evidence UI Hardening
- `/approvals` (`ApprovalsInboxView.tsx`) provides a unified human governance queue across `QUARANTINE_PROPOSAL` and `UNQUARANTINE_PROPOSAL` with live nav pending badge, repo/decision/type filters, deterministic PR-diff zero-overlap proof table, semantic check readout, Burn-In verification proof, resolved policy provenance, and full chronological human + agent `domain_events` and outbound webhook delivery history.
- Decision drafts (`notes`, `enforcementMode`) are strictly keyed by `approval.id` with in-flight selection ref guards to prevent cross-item form bleed; all user/agent-supplied links (`evidence_links`) pass strict `https://`-only sanitization (blocking `javascript:`, `data:`, `http:`, and userinfo URLs).

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Delegating PR-diff relevance or approval authority to an LLM prompt** | Vulnerable to prompt injection embedded in CI failure logs and non-deterministic hallucination; violates Invariants #15 and #17. |
| **Stateful MCP SSE sessions caching org/actor context in memory** | Risks cross-request auth drift and delays revocation when a single-record token is revoked upon `HEALTHY`/`RETIRED` transition or API key deletion. |
| **Org-wide long-lived bearer tokens inside outbound agent webhooks** | Violates least privilege: a compromised webhook receiver or prompt-injected external agent could inspect or mutate every spec across the organization. |
| **Direct SQL queries inside `/mcp` handlers** | Duplicates tenancy, repo-scope, state-machine, and analytics rollup logic and invites RLS or lock-ordering bugs (violates Invariant #18). |
| **Revoking newly minted tokens on ambiguous network timeout retries** | If the receiver accepted the webhook just before the TCP response dropped, revoking the token on an ambiguous transport error would break the receiver's in-flight remediation; revoking strictly on definitive rejections, terminal failure, or record resolution preserves safety without flakiness. |

---

## Consequences

- **Positive**: External coding agents and internal triage bots can participate safely in the full drift-diagnosis and remediation loop via standard `/mcp` + HMAC-signed webhooks without ever gaining self-approval or cross-record/cross-tenant authority; engineering teams have a single auditable Approvals Inbox showing exact PR-diff zero-overlap proof, Burn-In verification results, and human vs. agent provenance; all Phase 4 guarantees are continuously verified under `go test -race ./...` (real Postgres + River + MCP SDK) and live Playwright E2E (`make test-web-e2e`).
- **Trade-offs**: Requiring revision-verified PR diffs and strict fail-closed overlap checks means force-pushed PR branches or >500-file PRs suppress automated proposals rather than guessing, trading slightly fewer auto-proposals for zero false-positive quarantining of real product regressions.
