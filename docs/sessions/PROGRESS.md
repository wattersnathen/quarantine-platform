# Build Progress & Isolated Session Tracker

> Updated at the end of every working session. Every new session starts by reading `AGENTS.md`, `docs/invariants.md`, and this file to pick up **exactly one vertical slice**.

## Current State
- **Active Phase**: Phase 1 — Multi-Tenant Foundation (`1A` Complete — Ready for Session `1B`)
- **Next Recommended Slice**: `1B — Core Quarantine Domain & Ingestion`
- **Completed ADRs**: None yet (ADR 001 scheduled at `1D` Phase 1 Checkpoint)

---

## Vertical Slice Roadmap

### Phase 1 — Multi-Tenant Foundation, Go API + Integration Tests & Playwright Tier 0
- [x] **`1A` — Tenancy & Go Test Harness**: Monorepo bootstrap (`apps/api`, `infra/docker-compose.yml`), Postgres 16 (`pgvector`) + `app_user` non-superuser role, `goose` migrations (`organizations`, `org_memberships`, `api_keys`, `repositories`) with `FORCE ROW LEVEL SECURITY`, `sqlc`, `WithTenantTx`, auth/tenant middleware, and first `testcontainers-go` + `httptest` cross-tenant RLS isolation tests.
- [ ] **`1B` — Core Quarantine Domain & Ingestion**: Migrations (`test_specs`, `quarantine_records`, `failure_signatures`, `test_runs` with `ci_verdict`/`resolved_policy`/`manifest_version`, `test_run_results`, `domain_events`) with RLS, shared `pkg/report` (Playwright JSON + JUnit parsers) & server-authoritative `pkg/fingerprint` (Stage 1 normalizer) + baseline policy resolver with platform defaults & provenance, centralized Go state machine, `/quarantine-manifest`, `/effective-policy`, `/ingest/runs` (returning authoritative `ci_verdict` + policy override metadata), `/quarantines` handlers + integration tests.
- [ ] **`1C` — Zero-Friction Playwright CI Loop**: `packages/qctl` Go CLI binary (raw observation upload, obeys authoritative `ci_verdict` from `/ingest/runs` with fail-open fallback, logs active policy overrides, optional pre-run manifest for `skip` mode), `packages/gha-action`, GitHub App Check Run annotations, verified against live sandbox Playwright repo.
- [ ] **`1D` — Web UI + Phase 1 Checkpoint**: Next.js scaffold (Clerk org switcher, API key setup, Quarantine Queue, Spec Detail), Playwright E2E smoke test, Phase 1 "Train the Human" checkpoint, and `docs/adr/001-multitenant-rls-and-go-stack.md`.

### Phase 2 — River Orchestration, Stage 2 Drift, Playwright Tier 1 & Integrations
- [ ] **`2A` — River Queue & Re-Run Orchestrator**: Integrate `River` on existing `pgx/v5` pool, transactional `InsertTx` job dispatch, GitHub `workflow_dispatch` Heartbeat & Burn-In orchestration + `infra/workflows/quarantine-rerun.yml`, integration tests.
- [ ] **`2B` — Stage 2 Drift Detection & Workbench**: Async `DriftClassifyJob` (`pgvector` similarity + structured LLM judge), `drift_incidents` schema + endpoints, Next.js Drift Diagnosis Workbench.
- [ ] **`2C` — Playwright Tier 1 Plugin & Artifacts**: `@quarantine/playwright-reporter` (pure observation + presigned S3/R2 upload for `trace.zip` and failure screenshots) + thin server-directed runtime `skip` fixture/filter (reporting `skipped_by_manifest` with `manifest_version`).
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
- **Completed (`1A`)**:
  - Bootstrapped Go monorepo (`github.com/wattersnathen/quarantine-platform`), git repo attached to `git@github.com:wattersnathen/quarantine-platform.git`, `Makefile`, and `infra/docker-compose.yml` (`pgvector/pgvector:pg16` + MinIO + `init-roles.sql`).
  - Added embedded `goose` migration `apps/api/internal/db/migrations/00001_init_tenancy.sql` (`pgvector`, `app_user` non-superuser `NOLOGIN`/`NOBYPASSRLS` with zero embedded passwords, `organizations`, `org_memberships`, `repositories`, `api_keys` with `ENABLE` + `FORCE ROW LEVEL SECURITY`, `org_id`-first composite indexes, composite `(org_id, repo_id)` FK, `chk_agent_cannot_approve` DB check constraint, and narrow `SECURITY DEFINER` `auth_lookup_api_key`).
  - Generated compile-time type-safe `sqlc v1.31.1` bindings (`apps/api/internal/db/sqlc/`) and OpenAPI 3.1 contract (`pkg/api/openapi.yaml`).
  - Implemented `apps/api/internal/tenant` (`Context`, `WithTenantTx` using transaction-local `set_config('app.current_org_id', $1, true)`, `GenerateAPIKey`/`ValidateActorAndScopes`, fail-closed `AuthMiddleware` & `RequireScope`), `apps/api/internal/httpapi` (`chi` router + `/healthz`, `/api/v1/orgs/current`, `/api/v1/api-keys`, `/api/v1/repos`), and `apps/api/cmd/server` (with startup privilege guard refusing superuser/`BYPASSRLS`).
  - Verified full unit + `testcontainers-go` + `httptest.NewServer` suite under `go test -v -race -count=1 ./...` (100% green in ~2.7s).
- **Gotchas / Edge Cases Discovered**:
  - **Pooled `current_setting` empty-string reset**: After `set_config('app.current_org_id', $1, true)` commits, PostgreSQL resets the custom GUC to `''` (not `NULL`) on that pooled connection; casting `''::uuid` raises an error. Solved via `current_app_org_id()` using `NULLIF(current_setting('app.current_org_id', true), '')::UUID` so both unset and post-tx states fail closed to `NULL`.
  - **`sqlc` macOS SDK compatibility**: `sqlc@v1.28.0` fails CGO compilation on macOS 15.4+ SDK (`strchrnul` conflict in `pg_query_go/v5`). Pinned `sqlc@v1.31.1` (`pg_query_go/v6`) in `Makefile`, and typed `auth_lookup_api_key` as `RETURNS SETOF api_keys` so `sqlc` resolves column types statically.
  - **PostgreSQL aborted tx on RLS violation**: Any statement rejected by RLS (`SQLSTATE 42501`) aborts the active `pgx.Tx`; negative write tests must run in their own `WithTenantTx` (or savepoint) rather than sharing a read transaction.
  - **Passwordless `app_user` provisioning**: Migration `00001_init_tenancy.sql` creates `app_user` as `NOLOGIN` (fails closed if not pre-provisioned in prod). Staging/prod must provision `app_user` with a managed secret password prior to deploy (local Docker uses `infra/postgres/init-roles.sql`; integration tests assign an ephemeral random password per testcontainer run).
- **Next Session Prompt Suggestion**: *"Start Slice 1B from docs/sessions/PROGRESS.md."*
