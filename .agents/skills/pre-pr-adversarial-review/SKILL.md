---
name: pre-pr-adversarial-review
description: >-
  Run an adversarial security, concurrency, Postgres transaction, and CI workflow
  audit over `git diff main...HEAD` before pushing a branch or opening a GitHub PR.
  Use at Step 2 of the Mandatory Session End Protocol (or whenever preparing a PR
  for external review such as CodeRabbit).
---

# Pre-PR Adversarial Security & Concurrency Review

Execute this procedure **before** committing/pushing a feature branch or opening/updating
a GitHub Pull Request. Its goal is to catch multi-tenant security, concurrency,
PostgreSQL, state-machine, and CI workflow defects before external automated review runs.

## Step 1: Collect the Exact Diff & Delegate Fresh-Eyes Audit

1. Run `git diff main...HEAD --stat` (plus `git status -s` for untracked files) to list every changed/added file.
2. For non-trivial diffs (>3 files or any migration/worker/auth/workflow change), invoke a read-only `research` subagent (role: `"Adversarial PR Auditor"`) with the diff scope and the checklist below so an independent context audits the code with zero author bias.
3. For small diffs, execute the full checklist directly by reading every changed hunk.

## Step 2: Mandatory 7-Domain Adversarial Checklist

Audit every changed/added file against all 7 domains. Record PASS, N/A, or a concrete `file:line` finding for each.

### 1. Outbound External Authority & Provisioning (CWE-862)
- RLS isolates DB rows, **not** process-wide API tokens. For every outbound call (GitHub, Slack, Jira, webhooks, S3):
  - Verify target resource ownership is bound to a tenant-owned installation/credential at **both** registration AND dispatch time.
  - Verify no fallback to an unscoped shared env token (e.g., `GITHUB_TOKEN`) exists; static tokens MUST be pinned to a single org UUID.
  - Verify any new authorization/binding table (e.g., `org_github_installations`) has a real production API/CLI provisioning path AND does not break other documented auth modes (e.g., single-org pinned token).

### 2. Transport Security, UTF-8 Encoding & Injection Hardening (CWE-319 / SQLSTATE 22021)
- External base URLs (`*_API_URL`, webhooks, Jira/Slack URLs) reject non-`https://` at startup/construction; loopback `http://` is permitted ONLY behind an explicit test flag (`AllowInsecureLoopback`).
- HTTP clients block `https://` → `http://` and cross-host redirects.
- Any string truncated before writing to PostgreSQL `TEXT` columns cuts at a UTF-8 rune boundary (`utf8.RuneStart`), never mid-rune by raw byte slice.
- SQL `LIKE`/`ILIKE` filters escape `\`, `%`, `_` with `ESCAPE '\'`.
- Shell/workflow scripts use `--` option terminators before untrusted inputs (e.g., `node -e '...' -- "$INPUT"`), bind GitHub `${{ inputs.* }}` via `env:`, and never leave `${EXIT:-1}` able to exit `0` when `EXIT=0` on a failure branch.

### 3. PostgreSQL Concurrency, Lock Ordering & Transaction Semantics
- **Canonical Lock Order**: Every transaction locking multiple tables acquires locks in strict order (`repositories` → `test_specs` → `quarantine_records` → `rerun_jobs`). Never run an `UPDATE` on a child table (`quarantine_records`) before locking its parent (`test_specs`) if another transaction locks parent → child.
- **Multi-Writer State Guards**: When both a background worker and an HTTP handler update the same row, guard worker SQL updates with expected prior status (`WHERE ... AND status = 'PENDING'`) and treat `pgx.ErrNoRows` as a clean no-op so late bookkeeping never overwrites newer state.
- **Savepoints on Recoverable Conflicts**: Any `INSERT` whose `23505` unique violation is caught and suppressed inside a multi-item transaction MUST execute inside a `pgx` savepoint (`tx.Begin(ctx)`) so PostgreSQL does not abort the enclosing transaction.
- **Error Persistence Before Cancellation**: In River workers, propagate DB persistence errors **before** returning `river.JobCancel`, and ensure terminal-state repair exists if retry exhaustion hits a DB blip.

### 4. Lifecycle Cycles, Idempotency & Contract Parity
- Every verification gate, counter, or callback enforces a DB-backed idempotency key (`UNIQUE` constraint) so replays never double-credit.
- Verification evidence (e.g., Burn-In, Heartbeat) is scoped to the current lifecycle cycle (`recovery_cycle`), and abandoning or restarting a cycle transactionally cancels stale active jobs so partial unique indexes never block the new cycle.
- Recovery verification (`BURN_IN`, `HEARTBEAT`) pins to `default_branch` (arbitrary `ref` overrides permitted only for `DIAGNOSE`).
- Mid-flight policy changes (e.g., raising `burn_in_runs` while a job is in flight) release the job slot cleanly instead of wedging `RUNNING` forever.
- Every new HTTP status/error code (e.g., `409`, `503`) and endpoint added in handlers is documented in `pkg/api/openapi.yaml`.

### 5. Fail-Closed Defaults & Graceful Degradation Boundaries
- Unconfigured outbound adapters (`Unconfigured*`) and absent queues on explicit mutation endpoints (`CreateRerun`) fail closed with explicit errors — never return `nil` and record fake success.
- Ordinary CI ingestion (`POST /api/v1/ingest/runs`) must NOT break developer CI verdicts when an optional background queue is unattached.
- CI workflows fail loudly on missing binaries, checksum mismatch, or unconfirmed API uploads (never mask failures with `|| true`).

### 6. Edge-Case Outcome & Multi-Variant Semantics
- Distinguish clean `passed` from `flaky` (retried) outcomes — flaky executions MUST fail Burn-In and reset passive recovery counters.
- Propagate `run_errors` into bound rerun/job failure outcomes even when observation counts are zero or passing.
- Verify wildcard (`variant = "*"`) multi-project aggregation cannot over-credit multiple browser projects in 1 shard as multiple iterations.
- Verify mixed runs (pass + failure/drift/flaky in the same run) cannot advance passive recovery counters.

### 7. Deterministic Async & Concurrency Tests
- Never use `time.Sleep` to assert "no side effects" for River workers — retain the inserted job ID and wait until `river.river_job.state` reaches `completed` or `cancelled` before asserting counts.
- For blocking-hook race tests (`httptest.Server` stub blocking mid-request):
  - Signal a `hookEntered` channel from inside the handler and wait for it before sending the concurrent request.
  - Register a `sync.Once` release function in `t.Cleanup` immediately after creating the unblock channel so an assertion failure can never deadlock `server.Close()`.

## Step 3: Fix, Re-Verify, and Report

1. Fix every confirmed finding before pushing.
2. Add a targeted unit or `testcontainers-go` integration regression test for each non-trivial fix.
3. Re-run `gofmt -l .`, `go vet ./...`, and `go test -race -count=1 ./...`.
4. Include the concise 7-domain audit result in the PR description / Session End debrief.
