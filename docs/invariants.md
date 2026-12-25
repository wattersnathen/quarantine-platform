# Architectural Invariants — Quarantine Platform

> **Read this file at the start of every engineering or AI-assisted session.**
> Violating any invariant below is a stop-the-line defect. Never bypass or weaken an invariant to "make a test pass."

---

## 1. Multi-Tenancy & PostgreSQL Row-Level Security (RLS)
1. **Every tenant-owned table MUST include `org_id UUID NOT NULL REFERENCES organizations(id)`** and enable **`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`**.
2. **Application & integration-test queries MUST connect as a non-superuser role (`app_user`, without `BYPASSRLS`)**. Only schema migrations (`goose`) may run as the migration/owner role. Migrations MUST NEVER embed a plaintext password for `app_user` (default to `NOLOGIN` if absent); `app_user` login credentials are provisioned via IaC/secret manager in staging/prod, `infra/postgres/init-roles.sql` in local dev, or an ephemeral random password per `testcontainers-go` run.
3. **Every DB operation MUST use `WithTenantTx(ctx, pool, fn)`**, setting transaction-local context via `SELECT set_config('app.current_org_id', $1, true)` — **NEVER** session-level `SET` (which leaks tenants across pooled `pgxpool` connections).
4. **Fail closed on missing tenant context**: Any HTTP handler, MCP tool, or River worker missing a validated `TenantContext{OrgID}` MUST reject immediately (`401`/`403` or job error).
5. **Every secondary index on tenant tables leads with `org_id`**, and all object-storage paths are prefixed with `orgs/{org_id}/`.

## 2. Authority Separation, State Machine & Transactional Event Integrity
6. **Platform Owns State, Framework Supplies Observations (No Split-Brain)**: Clients (`qctl`, Playwright reporter/fixture, MCP agents) MUST ONLY report raw test observations and request transitions—they MUST NEVER decide quarantine locally, persist cross-run local quarantine caches, or supply authoritative `test_key`, `structural_hash`, or CI exit decisions. `POST /api/v1/ingest/runs` computes canonical identity and Stage 1 fingerprints server-side and returns the single authoritative `ci_verdict` (`pass` | `fail`) and per-spec effective outcomes. Pre-run manifest fetch (`GET /quarantine-manifest`) is strictly a server-issued execution directive for `skip` mode, carrying a `manifest_version` that the client reports back with any `skipped_by_manifest` observations.
7. **Config Owns Policy with Deterministic Precedence & Provenance**: Platform ships safe defaults first; optional overrides resolve strictly in order `platform_default` → `org_policy` → `repo_config` (UI/API or optional checked-in `quarantine.yaml`) → `spec_override`, bounded by non-overridable platform/org hard limits. Every policy-governed run or decision MUST record a **Resolved Policy Snapshot** with per-field provenance (`source`, `config_revision`/`commit_sha`, and any `clamped_by` limit) on `test_runs` / `domain_events` and structured logs so customized behavior is always debuggable.
8. **Single Transition Authority**: All `test_specs` / `quarantine_records` state changes MUST pass through the centralized Go domain state-machine transition method—never ad-hoc `UPDATE ... SET status = ...` in handlers or workers.
9. **Atomic State + Event + Job Writes**: State mutations, `domain_events` inserts, and `River` job inserts (`riverClient.InsertTx`) MUST execute inside the **same `pgx.Tx`** so zero dual-write drift can occur.
10. **Never delete quarantine history**: Stale specs transition to `RETIRED`; historical `quarantine_records` and `domain_events` are preserved for auditability and MTTU metrics.

## 3. CI Hot-Path Performance & Zero-Friction Safety
11. **CI Fail-Open Guarantee**: If the Quarantine Platform API times out (>3s) or returns 5xx, `qctl` and `@quarantine/playwright-reporter` MUST fail open (preserve the test runner's native exit code, never guess from stale local state, and never crash a developer's CI pipeline due to platform downtime).
12. **No Synchronous External Calls in Ingestion**: `POST /api/v1/ingest/runs` MUST NEVER call LLMs, Jira, Slack, or GitHub `workflow_dispatch` synchronously. Stage 1 fingerprinting is deterministic & local (<1ms server-side); Stage 2 drift classification and all third-party syncs run asynchronously in River workers.
13. **Quarantine Never Blocks on Jira**: Activating a quarantine succeeds immediately even if Jira is unreachable or misconfigured; Jira sync runs via idempotent River retries (max 1 ticket per active `QuarantineRecord`).
14. **Closing Jira Never Blindly Unquarantines**: Inbound Jira "Done" webhooks MUST enqueue a Burn-In verification job, never transition a spec straight to `HEALTHY`.

## 4. Agentic & Human-in-the-Loop (HITL) Governance
15. **Agents Cannot Self-Approve**: Principals with `actor_type = 'agent'` MUST NEVER hold `quarantine:approve` permissions. Agent quarantine proposals enter `PROPOSED_QUARANTINE` and require a human `approval_requests` decision (`actor_type = 'user'`).
16. **Platform Detects Drift, Tenant Owns Root-Cause Diagnosis**: Built-in Stage 2 triage MUST stay scoped to failure-signature similarity (`SAME_FAILURE_SIGNATURE` vs. `NEW_FAILURE_SIGNATURE` vs. `UNCERTAIN`) and evidence packaging—never unilaterally declaring product bugs or auto-escalating/auto-resolving root causes without tenant human or tenant-authorized diagnostic tooling input.
17. **Deterministic PR-Diff Guardrail**: Automated agent quarantine proposals MUST be suppressed when the PR's changed files directly overlap the failing spec file or in-repo stack frames—never delegate authorization or this hard guardrail solely to an LLM prompt.
18. **MCP Reuses Domain Services**: Every MCP tool/resource handler MUST go through the exact same auth middleware, `WithTenantTx`, and domain service layer as REST handlers—never direct raw SQL.
19. **Webhook Verification Before Parsing**: All GitHub, Slack, and Jira inbound webhooks MUST verify HMAC signatures against the raw request body before trusting any payload or resolving `org_id`.

## 5. Go Testing & Verification Standards
20. **Real Postgres for Integration Tests**: Go API integration tests (`apps/api/test/integration`) MUST run against real PostgreSQL (`pgvector/pgvector:pg16`) via `testcontainers-go` and `httptest.NewServer`—never replace DB/RLS integration tests with mocked DB interfaces.
21. **Mandatory Cross-Tenant Negative Tests**: Every new tenant-scoped API endpoint and River worker MUST have an automated integration test proving Org A cannot read, mutate, or trigger actions on Org B's data.
22. **Race Detector Always On**: Go unit and integration tests MUST pass under `go test -race ./...`.

## 6. Outbound Integrations, Idempotency & Async Safety
23. **Bind Outbound External Authority, Encrypt Secrets with Tenant AAD & Block SSRF/Redirects (CWE-862, CWE-319, CWE-918)**: RLS protects DB rows, not process-wide API tokens or outbound network egress. Outbound dispatches/syncs (GitHub, Slack, Jira, webhooks) MUST verify at both registration and execution time that the target external resource belongs to a verified tenant-owned installation/credential (or explicitly single-org-pinned token), store per-tenant credentials envelope-encrypted at rest with tenant+provider AAD (`<org_id>:<provider>`), reject non-`https://` or private/link-local/loopback endpoints (plus DNS-rebinding at dial time; loopback `http://` allowed only via explicit test config), block HTTP redirects as non-retryable before attaching secrets, redact sensitive tokens prior to third-party egress, never let a global webhook secret bypass a distinct per-tenant signing secret, and fail closed when unconfigured (never reporting fake success).
24. **Idempotent, Cycle-Scoped, State-Guarded Async Lifecycle Writes**: Re-run/callback progress writes MUST enforce DB-backed idempotency keys (`rerun_execution_key`) and recovery-cycle scoping (`recovery_cycle`) so replays or historical passes/interactive button clicks never falsely mutate a newer cycle; only clean passes count toward recovery (`OutcomeFlaky` and `RunErrors` fail Burn-In); async worker bookkeeping MUST guard on prior status (`WHERE status = 'PENDING'` / `WHERE external_key = ''`) so late writes never overwrite newer progress, and DB persistence failures MUST propagate before returning `river.JobCancel`.
