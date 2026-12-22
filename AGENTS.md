---
description: Mandatory session isolation, multi-tenant invariant enforcement, and 'Train the Human' protocol for quarantine-platform.
---

# Quarantine Platform — Agent Operating Rules

These rules are **always active** for every session in this repository. They exist to prevent cross-session regressions, enforce architectural invariants, and ensure the human owner maintains full understanding of the codebase.

---

## 1. Mandatory Session Start Protocol (Before Any Code Changes)

At the start of every session, BEFORE writing code or proposing edits:
1. Read `docs/invariants.md` and `docs/sessions/PROGRESS.md`.
2. Identify the **single active vertical slice** from `docs/sessions/PROGRESS.md` (e.g., `1A`, `1B`, `1C`, `1D`) and confirm it with the user.
3. **Enforce One Slice Per Session**:
   - Do NOT combine multiple slices or phases in a single session (for example, do not mix DB schema/RLS setup, GitHub Actions CLI work, and Next.js UI in one session).
   - If the user asks for work that crosses into another slice mid-session, **politely pause and remind them of the single-slice rule**, offering to either record it in `docs/sessions/PROGRESS.md` for the next session or explicitly agree to re-scope the current slice.
   - Keep context clean: recommend starting a fresh session once the active slice is verified and handed off.
4. **Git Flow Branch-Per-Slice Isolation (No Direct Commits to `main`)**:
   - **NEVER** commit implementation work directly to `main`.
   - Once the active slice is confirmed, ensure `main` is up to date and create a dedicated Git Flow branch before writing any code using standard prefixes (`feature/`, `bugfix/`, `hotfix/`, `chore/`, `docs/`, `release/`), e.g., `feature/1b-core-quarantine-domain`, `feature/1c-qctl-ci-loop`.

---

## 2. Engineering Execution Protocol

For every implementation slice:
1. **Contract & Schema First**:
   - Write/update SQL migrations (`goose`), `sqlc` queries, and OpenAPI definitions BEFORE writing Go HTTP handlers or TypeScript UI code.
   - Regenerate `sqlc` / OpenAPI code so the Go and TypeScript compilers catch type/schema mismatches immediately.
2. **Integration-Test-First for Go APIs**:
   - Before implementing a new Go endpoint, state-machine transition, or River worker, write the **`testcontainers-go` + `httptest.NewServer`** integration test first—including at least one **negative cross-tenant RLS test** (Org A vs. Org B) and invalid-state test where applicable.
   - Show the test assertions to the user for quick sign-off before implementing the production code to make them pass.
3. **Hard Stop Invariants (Summary — full list in `docs/invariants.md`)**:
   - **NEVER** connect app/test queries as Postgres superuser or disable/weaken `FORCE ROW LEVEL SECURITY` to make a test pass.
   - **NEVER** use session-level `SET app.current_org_id`—always use transaction-local `set_config('app.current_org_id', $1, true)` inside `WithTenantTx`.
   - **NEVER** replace `testcontainers-go` Postgres integration tests with mocked DB interfaces.
   - **NEVER** make synchronous calls to LLMs, Jira, Slack, or GitHub `workflow_dispatch` inside `POST /api/v1/ingest/runs` or inside an open DB transaction.
   - **NEVER** bypass the centralized Go state-machine transition function with ad-hoc `UPDATE ... SET status = ...` queries.
   - **NEVER** let clients (`qctl`, Playwright reporter/fixture, MCP agents) decide quarantine locally, cache quarantine state across runs, or supply authoritative `test_key`, `structural_hash`, or CI exit decisions—the platform computes identity/fingerprints and returns authoritative `ci_verdict`, and every policy-governed run/decision MUST record resolved-policy provenance.
   - **NEVER** allow `actor_type = 'agent'` principals to self-approve (`quarantine:approve`), or let Jira "Done" webhooks transition specs directly to `HEALTHY` without Burn-In.

If you encounter a blocker that tempts you to violate any invariant, **STOP immediately**, explain the exact conflict to the user, and wait for direction.

---

## 3. Mandatory Session End Protocol ("Train the Human" Gate)

Before declaring a slice complete, you MUST complete all five steps—do not skip them even if tests are green:

1. **Automated Verification**:
   - Run `go test -race ./...` (including `testcontainers-go` integration tests), `gofmt -l .`, `go vet ./...`, and any touched frontend/plugin tests. Report exact results.
2. **Pre-PR Adversarial Security & Concurrency Self-Review (Before Pushing/Opening PR)**:
   - Inspect the full `git diff main...HEAD` with adversarial eyes (or delegate a fresh read-only `research` subagent to audit the diff) specifically checking all 7 high-risk classes before triggering external PR review:
     1. **Outbound External Authority (CWE-862)**: RLS isolates DB rows, NOT shared server tokens. Verify every outbound API call (GitHub, Slack, Jira, webhooks, S3) is bound to a tenant-owned installation/credential verified at registration AND re-checked before dispatch—never let a process-wide token target an unverified tenant-supplied resource.
     2. **Transport Security & Input Hardening (CWE-319 / Injection)**: Reject non-`https://` external base URLs at startup/construction (allow loopback `http://` ONLY behind an explicit test flag), block HTTPS→HTTP and cross-host redirects, escape SQL `LIKE`/`ILIKE` wildcards, and use `--` option terminators in shell/CLI scripts before untrusted inputs.
     3. **Concurrent Writers & Transaction Semantics**: Whenever both a worker and an HTTP handler update the same row, guard SQL updates with expected prior status (`WHERE ... AND status = 'PENDING'`) and treat `pgx.ErrNoRows` as a no-op so late bookkeeping never overwrites newer state. Wrap recoverable `23505` inserts inside a `pgx` savepoint (`tx.Begin`) when inside a multi-item transaction. Propagate DB persistence errors before returning `river.JobCancel`.
     4. **Idempotency & Lifecycle Cycle Scoping**: Every counter, verification gate, or callback must enforce a DB-backed idempotency key (`UNIQUE` constraint) so replays never double-credit, and verification evidence (e.g., Burn-In) must be scoped to the current lifecycle cycle (`recovery_cycle`) so historical runs cannot authorize future cycles.
     5. **Fail-Closed Defaults & Honest Failures**: Unconfigured adapters (`Unconfigured*`) and missing job inserters (`ErrJobQueueUnavailable`) MUST fail closed with an explicit error—never return `nil` and record fake success. CI workflows MUST fail loudly on missing binaries or unconfirmed uploads rather than masking them with `|| true`.
     6. **Edge-Case Outcome & Multi-Variant Semantics**: Distinguish clean passes from `flaky` retries, propagate `run_errors` into bound job outcomes, verify multi-project/wildcard (`variant = "*"`) aggregation cannot over-credit iterations, and check mixed pass+fail/drift runs cannot advance recovery counters.
     7. **Deterministic Async Tests**: Never use `time.Sleep` to assert "no side effects" for background jobs—wait for the inserted River job row to reach its exact terminal state (`completed` / `cancelled`) before asserting counts.
3. **"Train the Human" Debrief**:
   - Walk through the key architectural fundamentals introduced or modified in this slice (matching the phase checkpoint in `docs/architecture.md`).
   - Run an explicit **Red-Flag Self-Audit** confirming none of the phase's red flags or `docs/invariants.md` rules were violated, pointing to exact file/line references.
   - Ask **1–2 concise verification questions** (or highlight 1 specific assertion/query for the user to inspect) so the user can validate their own mental model before moving on.
4. **Handoff & Memory Persistence**:
   - Update `docs/sessions/PROGRESS.md`: mark the slice status, summarize what was built, list any gotchas/edge cases discovered, and name the exact next slice.
   - If the slice completes a Phase (e.g., `1D`, `2D`, `3C`, `4C`), draft the phase's ADR in `docs/adr/` and update `docs/invariants.md` with any newly learned rules before starting the next phase.
5. **GitHub Pull Request & Formal Code Review Gate**:
   - Verify no `.env` files, secrets, or unformatted code are staged, then commit and push the Git Flow branch (`feature/...`, `bugfix/...`, `chore/...`, etc.) to `origin`.
   - Open a **GitHub Pull Request** into `main` using a proper Conventional Commit PR title (e.g., `feat(quarantine): implement core domain and ingestion (Slice 1B)`, `chore(workflow): ...`, `fix(rls): ...`) summarizing the slice, `go test -race ./...` verification results, and the `docs/invariants.md` Red-Flag Self-Audit.
   - **NEVER** merge the PR automatically or push directly to `main`—every slice requires a formal code review and approval in GitHub before merging and starting the next slice.
