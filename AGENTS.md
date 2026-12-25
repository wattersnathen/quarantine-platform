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
   - Activate and execute the workspace skill `.agents/skills/pre-pr-adversarial-review/SKILL.md` on `git diff main...HEAD` (delegating a fresh read-only `research` subagent for non-trivial diffs) and fix every confirmed finding before committing, pushing, or opening/updating a PR.
3. **"Train the Human" Debrief**:
   - Walk through the key architectural fundamentals and **decision rationale** for this slice: for each non-trivial design choice, explain the alternatives considered, why they were rejected, the failure modes/invariants that drove the chosen design, and point to exact file/line references. (Educate the human on *how and why* the decisions were made—do **not** quiz the user with test questions.)
   - Run an explicit **Red-Flag Self-Audit** confirming none of the phase's red flags or `docs/invariants.md` rules were violated, pointing to exact file/line references.
4. **Handoff & Memory Persistence**:
   - Update `docs/sessions/PROGRESS.md`: mark the slice status, summarize what was built, list any gotchas/edge cases discovered, and name the exact next slice.
   - If the slice completes a Phase (e.g., `1D`, `2D`, `3C`, `4C`), draft the phase's ADR in `docs/adr/` and update `docs/invariants.md` with any newly learned rules before starting the next phase.
5. **GitHub Pull Request & Formal Code Review Gate**:
   - Verify no `.env` files, secrets, or unformatted code are staged, then commit and push the Git Flow branch (`feature/...`, `bugfix/...`, `chore/...`, etc.) to `origin`.
   - Open a **GitHub Pull Request** into `main` using a proper Conventional Commit PR title (e.g., `feat(quarantine): implement core domain and ingestion (Slice 1B)`, `chore(workflow): ...`, `fix(rls): ...`) summarizing the slice, `go test -race ./...` verification results, and the `docs/invariants.md` Red-Flag Self-Audit.
   - **NEVER** merge the PR automatically or push directly to `main`—every slice requires a formal code review and approval in GitHub before merging and starting the next slice.
