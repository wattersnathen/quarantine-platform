# Build Progress & Isolated Session Tracker

> Updated at the end of every working session. Every new session starts by reading `AGENTS.md`, `docs/invariants.md`, and this file to pick up **exactly one vertical slice**.

## Current State
- **Active Phase**: Phase 1 — Multi-Tenant Foundation (`1C` Complete — Ready for Session `1D`)
- **Next Recommended Slice**: `1D — Web UI + Phase 1 Checkpoint`
- **Completed ADRs**: None yet (ADR 001 scheduled at `1D` Phase 1 Checkpoint)

---

## Vertical Slice Roadmap

### Phase 1 — Multi-Tenant Foundation, Go API + Integration Tests & Playwright Tier 0
- [x] **`1A` — Tenancy & Go Test Harness**: Monorepo bootstrap (`apps/api`, `infra/docker-compose.yml`), Postgres 16 (`pgvector`) + `app_user` non-superuser role, `goose` migrations (`organizations`, `org_memberships`, `api_keys`, `repositories`) with `FORCE ROW LEVEL SECURITY`, `sqlc`, `WithTenantTx`, auth/tenant middleware, and first `testcontainers-go` + `httptest` cross-tenant RLS isolation tests.
- [x] **`1B` — Core Quarantine Domain & Ingestion**: Migrations (`test_specs`, `quarantine_records`, `failure_signatures`, `test_runs` with `ci_verdict`/`resolved_policy`/`manifest_version`, `test_run_results`, `domain_events`) with RLS, shared `pkg/report` (Playwright JSON + JUnit parsers) & server-authoritative `pkg/fingerprint` (Stage 1 normalizer) + baseline policy resolver with platform defaults & provenance, centralized Go state machine, `/quarantine-manifest`, `/effective-policy`, `/ingest/runs` (returning authoritative `ci_verdict` + policy override metadata), `/quarantines` handlers + integration tests.
- [x] **`1C` — Zero-Friction Playwright CI Loop**: `packages/qctl` Go CLI binary (raw observation upload, obeys authoritative `ci_verdict` from `/ingest/runs` with fail-open fallback, logs active policy overrides, clean end-of-run summary separating blocking vs. masked `soft_fail` failures, and pre-run discovery-time exclusion for `skip` mode so excluded specs do NOT clutter native Playwright reports with hundreds of `skipped` rows while still reporting `skipped_by_manifest` + `manifest_version` to `/ingest/runs`), `packages/gha-action`, GitHub App Check Run annotations (collapsed masked-flake section), verified against live sandbox Playwright repo.
- [ ] **`1D` — Web UI + Phase 1 Checkpoint**: Next.js scaffold (Clerk org switcher, API key setup, Quarantine Queue, Spec Detail), Playwright E2E smoke test, Phase 1 "Train the Human" checkpoint, and `docs/adr/001-multitenant-rls-and-go-stack.md`.

### Phase 2 — River Orchestration, Stage 2 Drift, Playwright Tier 1 & Integrations
- [ ] **`2A` — River Queue & Re-Run Orchestrator**: Integrate `River` on existing `pgx/v5` pool, transactional `InsertTx` job dispatch, GitHub `workflow_dispatch` Heartbeat & Burn-In orchestration + `infra/workflows/quarantine-rerun.yml`, bind `CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE` to verified `rerun_jobs` (`passed_iterations >= resolved_policy.burn_in_runs`), integration tests.
- [ ] **`2B` — Stage 2 Drift Detection & Workbench**: Async `DriftClassifyJob` (`pgvector` similarity + structured LLM judge), `drift_incidents` schema + endpoints, Next.js Drift Diagnosis Workbench.
- [ ] **`2C` — Playwright Tier 1 Plugin & Artifacts**: `@quarantine/playwright-reporter` (pure observation, muted `[QUARANTINED]` output formatting to reduce `soft_fail` console noise, and presigned S3/R2 upload for `trace.zip` and failure screenshots) + discovery-time per-project `grepInvert` config helper for `skip` mode (zero native `skipped` report clutter; reports `skipped_by_manifest` with `manifest_version`).
- [ ] **`2D` — Slack & Resilient Jira Adapters + Phase 2 Checkpoint**: Per-tenant Slack Block Kit approval/drift cards, async Jira River worker with fallback & Jira-Done → Burn-In webhook, Phase 2 checkpoint, and `docs/adr/002-river-transactional-jobs-and-drift-engine.md`.

### Phase 3 — Event-Driven Unquarantine Engine, Ownership & Analytics
- [ ] **`3A` — Ownership, Budgets & SLA Sweeps**: `CODEOWNERS` + `git blame` resolver, layered policy engine (`platform_default` → `org_policy` → `repo_config`/optional `quarantine.yaml` → `spec_override` with hard-limit clamping & provenance audit), River periodic SLA escalation sweeps & stale-spec `RETIRED` transitions.
- [ ] **`3B` — Rename Resilience & Multi-Runner Parsers**: PR-merge `git diff --find-renames` `test_key` migration, PR-merge → Burn-In loop, additional `qctl` parsers (`ctrf`, `go-test-json`, `xcresult`).
- [ ] **`3C` — Analytics Dashboard + Phase 3 Checkpoint**: Multi-tenant CI noise-saved & MTTU analytics endpoints/UI, Phase 3 checkpoint, and `docs/adr/003-state-machine-and-sla-automation.md`.

### Phase 4 — Agentic Ecosystem, Go MCP Server & HITL Governance
- [ ] **`4A` — PR-Diff Relevance & Built-In Proposal Worker**: Deterministic PR-diff file/stack overlap guardrail + semantic relevance check + built-in Agent Quarantine Proposal River worker (`PROPOSED_QUARANTINE` + `approval_requests`).
- [ ] **`4B` — Tenant-Scoped Go MCP Server & Agent Webhooks**: `/mcp` resources & tools reusing Go domain services + `WithTenantTx`, signed outbound webhooks with short-lived single-record agent tokens, negative agent-RBAC integration tests.
- [ ] **`4C` — Approvals Inbox + Phase 4 Checkpoint**: Next.js Approvals Inbox (diff-overlap evidence + audit trail), end-to-end agentic smoke test, Phase 4 checkpoint, and `docs/adr/004-agent-governance-and-mcp.md`.

---

## Last Session Handoff
- **Date**: 2026-12-20
- **Completed (`1C`)**:
  - Extended `IngestResultItem` in `pkg/api/openapi.yaml` and `apps/api/internal/quarantine/service.go` with additive server-normalized `file_path` so CLI summaries and GitHub Check Run annotations are self-contained.
  - Implemented `packages/qctl` Go CLI binary (`packages/qctl/cmd/qctl/main.go`) and orchestration package (`packages/qctl/runner/`):
    - `client.go`: strict-timeout (`3s` default) HTTP client for `GET /api/v1/repos/{id}/quarantine-manifest?mode=skip` and `POST /api/v1/ingest/runs` with zero local quarantine caching (Invariants #6, #11).
    - `skipfilter.go`: discovery-time Playwright `--grep-invert` injection with regex metacharacter escaping, trailing `@tag` tolerance (`(?:\s+@\S+)*$`), merging with existing user `--grep-invert` flags without duplication, single-project vs. multi-project safety (never over-excluding other browser projects), and deduplicated `skipped_by_manifest` observation synthesis.
    - `runner.go`: pre-run stale report removal, automatic `PLAYWRIGHT_JSON_OUTPUT_NAME` injection for zero-config Playwright JSON runs, live stdout/stderr streaming, shared `pkg/report` parsing (`playwright-json` + `junit`), server-authoritative `ci_verdict` exit code obedience, strict fail-open fallback on API timeout/5xx/missing report, plus `$GITHUB_STEP_SUMMARY` and `$GITHUB_OUTPUT` emission.
    - `summary.go` & `ghchecks.go`: clean terminal + GitHub Markdown summaries separating Blocking Failures, Drift Warnings, Masked `soft_fail` Failures, Skipped-by-Manifest specs (with `manifest_version`), and active policy overrides; GitHub Checks API publisher (`Quarantine Guard`) with `failure` annotations only for blocking failures, `warning` annotations for drift, collapsed `<details>` masked-flake section, 50-annotation PATCH batching, and fail-open error handling (never called synchronously inside `/ingest/runs` — Invariant #12).
    - `cmdsplit.go`: quote-aware command string tokenizer powering `--command` / `QUARANTINE_COMMAND` with zero shell `eval` injection while preserving direct `--grep-invert` argv rewriting.
  - Implemented `packages/gha-action/action.yml` (composite GitHub Action wrapping `qctl` with safe `env:` input binding and action outputs) and `packages/gha-action/README.md`, plus updated `Makefile` (`build-qctl`, `test-unit`).
  - Added full-stack `testcontainers-go` + `httptest.NewServer` + stub GitHub Checks integration tests (`apps/api/test/integration/qctl_ci_loop_test.go`) covering `soft_fail` masking, blocking unquarantined failures, discovery-time `skip` exclusion + `manifest_version` validation, active policy override logging (`drift_blocks_ci: true`), all fail-open guarantees, and negative cross-tenant RLS isolation (`Org A` vs. `Org B`), plus unit tests in `packages/qctl/runner/*_test.go`.
  - Verified live end-to-end against a real temporary Playwright 1.66.1 sandbox project + live `apps/api` binary (`app_user`) + Postgres 16 (`pgvector`): confirmed Scenario A (unquarantined failures exit `1`), Scenario B (`soft_fail` masked + `skip` excluded at discovery time with `0` native `skipped` rows in Playwright JSON, exit `0`), and Scenario C (unreachable API fails open preserving native exit `1`).
- **Gotchas / Edge Cases Discovered**:
  - **Shell wrapper opacity vs. discovery-time `--grep-invert`**: Wrapping `inputs.command` inside `bash -c "$INPUT_COMMAND"` in `action.yml` would prevent `qctl` from inspecting `--project` / `--grep-invert` flags and injecting discovery-time exclusions. Solved cleanly with a quote-aware `SplitCommandLine` parser via `--command` / `QUARANTINE_COMMAND` (zero `eval`, full argv visibility).
  - **Playwright `--grep-invert` trailing `@tags` and relative `file_path`**: Real Playwright 1.66.1 reports `spec.file` relative to `testDir` (`checkout.spec.mjs`) and matches `--grep-invert` against `<file> <describe...> <title> [@tags...]`. Escaping both full path and basename plus anchoring with `(?:\s+@\S+)*$` excludes targeted specs accurately without substring collisions.
  - **Stale report file hygiene**: Removing any pre-existing file at `--report-path` before spawning the child runner guarantees a runner crash before report generation always fails open rather than accidentally ingesting a stale passing report from an earlier run.
  - **Playwright `Error` vs. `TimeoutError` extraction**: `pkg/report/playwright.go`'s `extractPlaywrightErrorType` intentionally ignores bare `Error:` prefixes and classifies timeout+exceeded messages as `TimeoutError`; when creating quarantines via API from an observed run in `1D` Web UI, the UI should copy the recorded `test_run_results.error_type` (or supply `test_spec_id` + observed failure fields directly) so primary signatures always match Stage 1.
- **Next Session Prompt Suggestion**: *"Start Slice 1D from docs/sessions/PROGRESS.md."*

### Previous Session (`1B`) Summary
- **Date**: 2026-12-20
- **Completed (`1B`)**:
  - Added migration `apps/api/internal/db/migrations/00002_core_quarantine_domain.sql` creating `test_specs`, `quarantine_records`, `failure_signatures`, `test_runs`, `test_run_results`, and `domain_events` — all with `ENABLE + FORCE ROW LEVEL SECURITY`, composite `(org_id, ...)` foreign keys, `org_id`-first indexes (including hot-path partial manifest index and partial unique active-record-per-spec index), and least-privilege grants omitting `DELETE` on historical/audit tables for `app_user`.
  - Added `sqlc` queries (`apps/api/internal/db/queries/quarantine.sql`), regenerated `apps/api/internal/db/sqlc/` (adding `github.com/pgvector/pgvector-go`), and extended OpenAPI 3.1 contract (`pkg/api/openapi.yaml` v0.2.0).
  - Implemented shared pure Go packages `pkg/report` (Playwright JSON + JUnit XML parsers) and `pkg/fingerprint` (server-authoritative canonical `test_key` + deterministic Stage 1 normalizer/hasher running in ~21µs/op).
  - Implemented `apps/api/internal/policy` (`platform_default` → `org_policy` → `repo_config` → `spec_override` with hard-limit clamping and per-field provenance) and `apps/api/internal/quarantine` (centralized state-machine transition authority with Invariant #15/#16 agent boundaries + atomic `WithTenantTx` domain service with Playwright `variant = "*"` wildcard quarantine fallback).
  - Wired HTTP endpoints in `apps/api/internal/httpapi` (`/api/v1/repos/{id}/quarantine-manifest` with ETag/304, `/api/v1/repos/{id}/effective-policy`, `/api/v1/ingest/runs` supporting both raw observations and raw Playwright JSON/JUnit reports, and `/api/v1/quarantines` CRUD/transitions) plus repo-scoped API key enforcement (`tenant.Context.AllowsRepo`).
  - Also included the local `docs/architecture.md` and `docs/invariants.md` updates (Invariant #16: *Platform Detects Drift, Tenant Owns Root-Cause Diagnosis*).
  - Verified full unit + `testcontainers-go` + `httptest.NewServer` suite under `go test -v -race -count=1 ./...` (100% green).
- **Gotchas / Edge Cases Discovered**:
  - **`ON CONFLICT DO UPDATE` privilege requirement on `failure_signatures`**: Even when omitting `DELETE` from `app_user` to reinforce Invariant #10, PostgreSQL requires `UPDATE` privilege on a table to execute `INSERT ... ON CONFLICT DO UPDATE` (used to promote `is_primary` idempotently). Granted `SELECT, INSERT, UPDATE` on `failure_signatures` while keeping `DELETE` revoked across all history/audit tables.
  - **`-race` regex overhead vs. CI latency assertions**: Stage 1 fingerprinting averages ~21µs/op in production (`BenchmarkComputeStage1`), but `-race` instrumentation plus parallel package execution adds ~5–8x overhead (~600µs). Added fast substring pre-checks before regex passes in `pkg/fingerprint/stage1.go` and gave the unit test a 5ms `-race` headroom guard alongside the real Go benchmark so CI never flakes on timing.
  - **Playwright root suite title duplication**: Playwright's JSON reporter sets the top-level suite's `title` equal to `file`; `walkPlaywrightSuite` skips appending that title into `describe_hierarchy` so `canonical_name` stays clean (`Checkout > completes payment`).
  - **Discovery-time `skip` exclusion & `soft_fail` noise UX (Carry into `1C` & `2C`)**: Avoid runtime `test.skip()` in `skip` mode so Playwright native reports aren't flooded with hundreds of yellow `skipped` rows; instead exclude server-manifested `skip` specs at discovery time (CLI `--grep-invert` / per-project `grepInvert` helper) and have `qctl` synthesize `skipped_by_manifest` observations with `manifest_version` on `/ingest/runs`. In `soft_fail` mode, clearly separate masked known-flake failures from blocking failures in `qctl` summaries, GitHub Check Runs, and the Tier 1 reporter.
- **Next Session Prompt Suggestion**: *"Start Slice 1C from docs/sessions/PROGRESS.md."*

### Previous Session (`1A`) Summary
- Bootstrapped Go monorepo, Postgres 16 (`pgvector`) + passwordless `app_user` role, `00001_init_tenancy.sql`, `sqlc v1.31.1`, `WithTenantTx` + `current_app_org_id()` empty-GUC guard, auth middleware, and initial RLS integration tests.
