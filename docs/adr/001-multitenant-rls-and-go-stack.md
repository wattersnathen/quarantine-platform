# ADR 001: Multi-Tenant PostgreSQL RLS, Unified Go Stack, Server-Authoritative CI Ingestion & Clerk BFF

- **Status**: Accepted
- **Date**: 2026-12-20
- **Phase**: Phase 1 Checkpoint (`1A` – `1D`)

---

## Context

Quarantine Platform is a multi-tenant B2B SaaS product that governs CI/CD test quarantine state, failure fingerprinting, and enforcement verdicts across tenant organizations and repositories. Two failure modes are catastrophic in this domain:
1. **Cross-tenant data leaks** caused by a missing `WHERE org_id = $1` clause or leaked connection-pool session state.
2. **Split-brain CI state** caused by test runners or CLIs caching stale quarantine lists locally, computing divergent test identities/fingerprints across client versions, or crashing developer CI pipelines when the control plane is unreachable.

We needed a Phase 1 foundation that provides defense-in-depth tenant isolation, zero-friction Playwright adoption, compile-time SQL/API safety, and a clean Next.js + Clerk web experience without introducing extra stateful infrastructure before Phase 2.

---

## Decisions

### 1. Defense-in-Depth Multi-Tenancy with PostgreSQL `FORCE ROW LEVEL SECURITY`
- Every tenant-owned table includes `org_id UUID NOT NULL REFERENCES organizations(id)` (with `org_id`-first secondary indexes) and enables both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- Application runtime and `testcontainers-go` integration tests connect strictly as a **non-superuser** role (`app_user`, `NOBYPASSRLS`). `cmd/server/main.go` enforces a startup guard refusing to boot if connected as a superuser or `BYPASSRLS` role.
- Migrations create `app_user` as `NOLOGIN` with zero embedded passwords (fail-closed); credentials are injected via secret management in staging/prod, `infra/postgres/init-roles.sql` in local dev, or ephemeral random passwords per test container.
- Every tenant query executes inside `tenant.WithTenantTx` / `WithTenantQueries`, which opens a `pgx.Tx` and sets `SELECT set_config('app.current_org_id', $1, true)` (**transaction-local**, never session-level `SET`). A helper `current_app_org_id()` converts empty/unset GUCs to `NULL` so policies fail closed.
- Only two narrow `SECURITY DEFINER` functions cross the auth boundary before `app.current_org_id` is known: `auth_lookup_api_key(hash)` and `auth_resolve_external_org(external_org_id, slug, name)` (invoked strictly *after* cryptographic RS256 JWKS verification).

### 2. Unified Go Backend (`chi` + `pgx/v5` + `sqlc` + `goose`) & Shared Go `qctl` CLI
- Backend API (`apps/api`) and CI wrapper CLI (`packages/qctl`) share `pkg/report` (Playwright JSON + JUnit XML parsers) directly in Go, compiling `qctl` to a single zero-dependency static binary for GitHub Actions (`packages/gha-action`).
- `sqlc` compiles raw SQL queries against `goose` migrations into typed Go structs, catching schema drift and `LEFT JOIN` nullability mismatches at compile time.
- Integration tests run exclusively against real `pgvector/pgvector:pg16` containers via `testcontainers-go` + `httptest.NewServer` under `go test -race ./...` (never mocked DB interfaces).

### 3. Platform Owns State, Framework Supplies Observations, Config Owns Policy
- `pkg/fingerprint` runs **authoritatively on the server** during `POST /api/v1/ingest/runs` (<1ms deterministic Stage 1 normalization/hashing; zero synchronous external API calls).
- Clients (`qctl`) upload raw observations, never cache quarantine state across runs, obey the server's `ci_verdict` (`pass` | `fail`), and **fail open** to the runner's native exit code on API timeout (>3s), 5xx, or missing reports.
- For `skip` mode, `qctl` applies discovery-time Playwright `--grep-invert` exclusions from server-issued manifests (`GET /api/v1/repos/{id}/quarantine-manifest?mode=skip`) and reports `skipped_by_manifest` + `manifest_version` back to `/ingest/runs`, avoiding native Playwright `skipped` report clutter while validating skipped keys against immutable `quarantine_manifest_snapshots`.
- Policy resolves deterministically (`platform_default` -> `org_policy` -> `repo_config` -> `spec_override`) with non-overridable hard-limit clamping and per-field provenance persisted on `test_runs.resolved_policy`.

### 4. Clerk Organizations + Next.js Server-Side API Proxy (BFF)
- `apps/web` (Next.js 16 App Router, TypeScript, Tailwind CSS, TanStack Query, `@clerk/nextjs` v7) proxies all browser API calls through `/api/platform/[...path]/route.ts`, attaching a verified RS256 Bearer JWT (`await auth().getToken()`) server-side to `apps/api`.
- `apps/api/internal/tenant/jwt.go` verifies RS256 signatures against JWKS (`CLERK_JWKS_URL`), enforces `alg == "RS256"`, `exp`/`nbf`, `iss`, and supports both Clerk v1 (`org_id`, `org_slug`, `org_role`) and Clerk v2 compact `o` (`o.id`, `o.slg`, `o.rol`) claims, failing closed with `403 org_required` if no org is active.
- On organization switches in the UI, TanStack Query cancels in-flight requests and resets cache (`cancelQueries` + `resetQueries`) so previous-tenant responses can never race or flicker into view.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Application-only `WHERE org_id = $1` without Postgres RLS** | A single omitted predicate in a handler or future LLM-generated query silently exposes cross-tenant records. |
| **Session-level `SET app.current_org_id` on `pgxpool`** | Pooled connections reuse sessions across requests; any skipped reset or panic leaks Tenant A's context to Tenant B. |
| **Client-side quarantine decisions / local cache in `qctl`** | Causes split-brain between platform state and CI, version-skewed fingerprints, and un-auditable CI verdicts. |
| **Runtime `test.skip()` for Playwright `skip` mode** | Floods native Playwright HTML/JSON reports with hundreds of yellow `skipped` entries and requires test code changes on Day 1. |
| **Mocked Go DB repositories in API tests** | Cannot test PostgreSQL RLS policies, composite tenant foreign keys, `app_user` grants, or `ON CONFLICT` privilege semantics. |
| **Browser calling Go API directly with CORS + client-exposed tokens** | Server-side Next.js proxy avoids browser CORS complexity, keeps auth token handling uniform, and fails closed centrally. |

---

## Consequences

- **Positive**: Any cross-tenant bug is blocked at both Go middleware and PostgreSQL RLS; single-binary `qctl` gives 5-minute Playwright onboarding; Phase 2 `River` transactional jobs can share the exact same `pgxpool` and `WithTenantTx` transaction boundary with zero new infrastructure.
- **Trade-offs**: Every new tenant table must remember `ENABLE + FORCE ROW LEVEL SECURITY`, composite `(org_id, ...)` FKs, and least-privilege `app_user` grants; integration tests require Docker (`testcontainers-go`). Both are automated and enforced by `docs/invariants.md` and `go test -race ./...`.
