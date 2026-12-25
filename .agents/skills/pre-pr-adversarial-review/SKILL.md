---
name: pre-pr-adversarial-review
description: >-
  Run an adversarial security, concurrency, Postgres transaction, frontend state,
  and CI workflow audit over `git diff main...HEAD` before pushing a branch or
  opening a GitHub PR. Use at Step 2 of the Mandatory Session End Protocol (or
  whenever preparing a PR for external review such as CodeRabbit).
---

# Pre-PR Adversarial Security & Concurrency Review

Execute this procedure **before** committing/pushing a feature branch or opening/updating
a GitHub Pull Request. Its goal is to catch multi-tenant security, concurrency,
PostgreSQL, state-machine, frontend workbench state, and CI workflow defects before
external automated review runs.

## Step 1: Collect the Exact Diff & Delegate Fresh-Eyes Audit

1. Run `git diff main...HEAD --stat` (plus `git status -s` for untracked files) to list every changed/added file.
2. For non-trivial diffs (>3 files or any migration/worker/auth/workflow/UI-state change), invoke a read-only `research` subagent (role: `"Adversarial PR Auditor"`) with the diff scope and the checklist below so an independent context audits the code with zero author bias.
3. For small diffs, execute the full checklist directly by reading every changed hunk.

## Step 2: Mandatory 8-Domain Adversarial Checklist

Audit every changed/added file against all 8 domains. Record PASS, N/A, or a concrete `file:line` finding for each.

### 1. Outbound External Authority & Provisioning (CWE-862)
- RLS isolates DB rows, **not** process-wide API tokens. For every outbound call (GitHub, Slack, Jira, LLMs, webhooks, S3):
  - Verify target resource ownership is bound to a tenant-owned installation/credential at **both** registration AND dispatch time.
  - Verify no fallback to an unscoped shared env token (e.g., `GITHUB_TOKEN`) exists; static tokens MUST be pinned to a single org UUID.
  - Verify any new authorization/binding table (e.g., `org_github_installations`) has a real production API/CLI provisioning path AND does not break other documented auth modes (e.g., single-org pinned token).
- **Org-Wide Mutation Scope Check (`tc.RepoID != nil`)**: Every org-wide write endpoint (org policy, integrations, org-level settings) MUST explicitly reject repo-scoped credentials (`if tc.RepoID != nil { return ErrRepoScopeMismatch }`) in addition to RBAC/approval checks so a single-repo key cannot alter org-wide settings or ceilings.

### 2. Transport Security, Data Redaction, UTF-8 Encoding & Injection Hardening (CWE-201 / CWE-319 / SQLSTATE 22021)
- External base URLs (`*_API_URL`, webhooks, Jira/Slack/LLM URLs) reject non-`https://` at startup/construction; loopback `http://` is permitted ONLY behind an explicit test flag (`AllowInsecureLoopback`).
- Base URL validation rejects embedded `userinfo` (`parsed.User != nil`), queries, and fragments; SSRF public-IP dial guards (`tr.Proxy = nil` + `DialContext`) MUST clone/wrap any caller-supplied `*http.Transport` rather than skipping when `client.Transport != nil`.
- HTTP clients block `https://` → `http://` and cross-host redirects AND **chain the redirect guard ahead of any caller-supplied `HTTPClient.CheckRedirect`** (never skipping the guard when a caller sets `CheckRedirect`); mark blocked redirects non-retryable.
- **Pre-egress redaction & error-log hygiene**: Before sending tenant failure evidence (logs, errors, stack frames) to external LLM/third-party providers, transmit normalized/redacted text (stripping `Bearer`/`Basic`, JWTs, API keys, passwords, cookies) rather than raw error text. Never persist raw upstream HTTP error bodies into tenant-visible fields OR log raw upstream error text that could echo tenant payloads into operational logs (log structured status code / attempt / retryability metadata only).
- Untrusted YAML/JSON config endpoints inspect YAML via `yaml.Node` AST first to reject `null`/`~` wipeouts, anchors/aliases (CWE-776), duplicate keys, unknown/state-override keys, spoofed provenance prefixes (e.g., `quarantine.yaml@`), and unbounded glob lengths (CWE-400/CWE-1333); match `**` globs with iterative DP (never exponential recursive backtracking).
- Any string truncated before writing to PostgreSQL `TEXT` columns cuts at a UTF-8 rune boundary (`utf8.RuneStart`), never mid-rune by raw byte slice; when truncating line-oriented inputs (e.g., `CODEOWNERS`), also drop any partial trailing line so half-sliced handles are never persisted.
- SQL `LIKE`/`ILIKE` filters escape `\`, `%`, `_` with `ESCAPE '\'`.
- Shell/workflow scripts use `--` option terminators before untrusted inputs (e.g., `node -e '...' -- "$INPUT"`), bind GitHub `${{ inputs.* }}` via `env:`, and never leave `${EXIT:-1}` able to exit `0` when `EXIT=0` on a failure branch.

### 3. PostgreSQL Concurrency, Lock Ordering, Vector Search & Transaction Semantics
- **Canonical Lock Order**: Every transaction locking multiple tables acquires locks in strict order (`repositories` → `test_specs` → `quarantine_records` → `rerun_jobs` / `drift_incidents`). Never run an `UPDATE` on a child table (`quarantine_records`) before locking its parent (`test_specs`) if another transaction locks parent → child.
- **Multi-Writer State Guards**: When both a background worker and an HTTP handler update the same row, guard worker SQL updates with expected prior status (`WHERE ... AND status = 'PENDING'`) and treat `pgx.ErrNoRows` as a clean no-op so late bookkeeping never overwrites newer state.
- **Savepoints on Recoverable Conflicts**: Any `INSERT` whose `23505` unique violation is caught and suppressed inside a multi-item transaction MUST execute inside a `pgx` savepoint (`tx.Begin(ctx)`) so PostgreSQL does not abort the enclosing transaction.
- **Error Persistence Before Cancellation & Retry-Budget Exhaustion**: In River workers, propagate DB persistence errors **before** returning `river.JobCancel`, ensure terminal-state repair exists if retry exhaustion hits a DB blip, and execute any fail-safe fallback (e.g., persisting an `UNCERTAIN` incident for human review) on `job.Attempt >= job.MaxAttempts` for retryable errors as well—not only non-retryable errors—so sustained provider outages never silently drop work with zero audit record.
- **Tenant-Filtered `pgvector` Search**: Never rely on a global approximate HNSW/IVFFlat index scan when ranking a small tenant/entity-scoped subset (post-filtering after global ANN search can return 0 rows under multi-tenant scale). Use a `MATERIALIZED` CTE filtered by a tenant-leading B-tree index for exact per-entity similarity ranking, clamp cosine similarity to `[-1.0, 1.0]` before SQL `CHECK` writes, and fail closed when required similarity evidence is missing instead of treating `nil` as passing a similarity floor.

### 4. Lifecycle Cycles, Stale Async Writes, Idempotency & Contract Parity
- Every verification gate, counter, or callback enforces a DB-backed idempotency key (`UNIQUE` constraint) so replays never double-credit.
- **Originating Cycle / Epoch Guards on Async Workers**: Every async job that can mutate or cancel lifecycle state (e.g., `DriftClassifyArgs`, Slack/Jira/Agent workers) MUST carry the originating `recovery_cycle` (or state epoch) from enqueue time and reject stale writes under lock if the aggregate has moved to a newer cycle or terminal/escalated state.
- Verification evidence (e.g., Burn-In, Heartbeat) is scoped to the current lifecycle cycle (`recovery_cycle`), and abandoning or restarting a cycle transactionally cancels stale active jobs (and closes stranded child incidents when leaving diagnosis) so partial unique indexes or open child rows never wedge future cycles.
- Recovery verification (`BURN_IN`, `HEARTBEAT`) pins to `default_branch` (arbitrary `ref` overrides permitted only for `DIAGNOSE`). External remediation links (e.g., `fix_pr_url`) MUST bind to the exact repository (`https://github.com/<repo>/pull/<n>`), and workflows MUST NOT auto-trigger Burn-In against unmerged `default_branch` unless explicitly confirmed.
- Mid-flight policy changes (e.g., raising `burn_in_runs` while a job is in flight) release the job slot cleanly instead of wedging `RUNNING` forever.
- **Layered Policy (`spec_overrides`) Runtime Parity**: Every policy field permitted in `spec_overrides` MUST be resolved via the spec-scoped resolver across *all* runtime consumers (ingestion, reruns, periodic sweeps, drift workers) — never silently falling back to repo-only resolution.
- Every new HTTP status/error code (e.g., `409`, `503`) and endpoint added in handlers is documented in `pkg/api/openapi.yaml`.

### 5. Fail-Closed Defaults & Graceful Degradation Boundaries
- Unconfigured outbound adapters (`Unconfigured*`) and absent queues on required async enqueue paths or explicit opt-ins (`CreateRerun`, Stage 2 drift classification enqueue, explicit `trigger_burn_in=true`) MUST fail closed with explicit errors (`ErrJobQueueUnavailable` / `503`) — never silently skip with `if s.hasJobInserter()` and commit partial state.
- **Unconfigured Sentinel vs. Background Enqueue Spam**: When wiring non-nil `Unconfigured*` fallback adapters into `Service`, guard optional background job enqueues with an explicit `*Configured(c)` helper (never `c != nil`) so unconfigured deployments do not spam cancelled River jobs, while explicit user-triggered endpoints still fail closed with `503`.
- Distinguish genuinely optional background hooks from required workflow steps, and keep CI runner clients (`qctl`) failing open on `5xx` per Invariant #11.
- When truncating/capping evidence sent to an LLM judge (e.g., max 5 baseline signatures), rank by relevance/similarity first so the closest match is never dropped while its similarity score is still reported.
- CI workflows fail loudly on missing binaries, checksum mismatch, or unconfirmed API uploads (never mask failures with `|| true`).

### 6. Edge-Case Outcome & Multi-Variant Semantics
- Distinguish clean `passed` from `flaky` (retried) outcomes — flaky executions MUST fail Burn-In and reset passive recovery counters.
- Propagate `run_errors` into bound rerun/job failure outcomes even when observation counts are zero or passing.
- Verify wildcard (`variant = "*"`) multi-project aggregation cannot over-credit multiple browser projects in 1 shard as multiple iterations, and verify async workers validate wildcard spec bindings cleanly (`suite` + `file_path` + `canonical_name`).
- **Wildcard (`variant = "*"`) Side-Effect Parity**: Any ingestion/lifecycle timestamp or counter updated for `spec.ID` (e.g., `last_seen_on_default_branch_at`) MUST also propagate to the matched wildcard quarantine's `activeRec.TestSpecID` when concrete browser variants execute, preventing false auto-retirement or stale heartbeats.
- Verify mixed runs (pass + failure/drift/flaky in the same run) cannot advance passive recovery counters.
- When multi-incident records resolve one distinct failure (e.g., `append_signature`), verify aggregate state only transitions out of `DIAGNOSING` when zero active child incidents remain; when exiting diagnosis altogether, resolve all remaining active child incidents.

### 7. Deterministic Async & Concurrency Tests
- Never use `time.Sleep` to assert "no side effects" for River workers — retain the inserted job ID and wait until `river.river_job.state` reaches `completed` or `cancelled` before asserting counts.
- In Playwright/frontend E2E tests that trigger async River jobs before navigating to a UI view, use deterministic `expect.poll(...)` against the API until the async row is committed rather than racing a single mount fetch.
- For blocking-hook race tests (`httptest.Server` stub blocking mid-request or stub worker blocking mid-classification):
  - Signal a `hookEntered` channel from inside the handler/worker and wait for it before sending the concurrent request.
  - Register a `sync.Once` release function in `t.Cleanup` immediately after creating the unblock channel so an assertion failure can never deadlock shutdown.

### 8. Frontend Stateful Workbench & TanStack Query Hygiene (`apps/web`)
- **Entity-Scoped Draft State**: Never store editable resolution/form drafts (`notes`, URLs, checkboxes) in component-wide state that persists across entity selection or filter changes — key drafts by active entity ID (`Record<string, Draft>`) and clear only the submitted entity's draft on success.
- **Stale-Mutation Selection Guards**: Always update the TanStack Query cache for the completed entity ID independently, but guard selection updates, status banners, and draft resets with a ref check confirming the user's current selection and active filters still match the mutation's origin.
- **Server-State-Accurate Feedback & Conflict Recovery**: Build success banners from the actual state returned by the server (never hardcoding an assumed target state when multi-item records can stay in an intermediate state). Wire Refresh buttons to refetch BOTH list and pinned detail queries, and invalidate both on `409` conflict errors so stale controls disappear immediately.
- **Pagination, URL Safety & Empty-State Fallbacks**: Consume `has_more`/`next_offset` with pagination controls and include `offset` in the query key; validate external links strictly to `https://` (`new URL(...)`) and `encodeURIComponent` path params; provide a usable record-level fallback when a queue links into a workbench for a legacy/manually-transitioned record that has 0 child rows.

## Step 3: Fix, Re-Verify, and Report

1. Fix every confirmed finding before pushing.
2. Add a targeted unit or `testcontainers-go` integration regression test for each non-trivial fix.
3. Re-run `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`, and any touched frontend build/E2E checks.
4. Include the concise 8-domain audit result in the PR description / Session End debrief.
