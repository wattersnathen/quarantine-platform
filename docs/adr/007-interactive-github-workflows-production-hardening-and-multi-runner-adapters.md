# ADR 007: Interactive GitHub Check Runs, Production Container Hardening & Multi-Runner Tier 1 Adapters

- **Status**: Accepted
- **Date**: 2027-01-01
- **Phase**: Phase 8 Checkpoint (`8A` – `8C`)

---

## Context

After completing the Phase 7 Web Control Plane, Triage Workbench, and Local Dev Seeder (`7A`–`7D`) and validating Mode B GitHub App workflows live (`5B`), three production adoption gaps remained before broader multi-team deployment:

1. **Developer Triage Friction Inside GitHub PRs (`8A`)**: Approving or rejecting quarantine proposals, triggering Burn-In/Heartbeat re-runs, or undoing an automated `policy_engine` quarantine required leaving the GitHub PR UI to open the Quarantine Platform web dashboard. Meanwhile, publishing Check Runs synchronously during `POST /api/v1/ingest/runs` would violate Invariant #12.
2. **Production Packaging, Readiness & Supply-Chain Hardening (`8B`)**: The repository lacked non-root distroless/standalone production Dockerfiles, advisory-locked migration tooling decoupled from `app_user` runtime containers, readiness probes verifying complete Goose + River migration state and non-superuser role policy, graceful HTTP/River shutdown draining, and SHA-pinned GitHub Actions CI/CD & multi-arch `qctl` release automation.
3. **Ecosystem Coverage Beyond Playwright (`8C`)**: While Tier 0 (`qctl`) already supported 5 report formats (`playwright-json`, `junit`, `ctrf`, `go-test-json`, `xcresult`), native Tier 1 capabilities (discovery-time `skip` mode via `/quarantine-manifest`, muted `[QUARANTINED]` console summaries, and presigned S3/R2 failure artifact upload) existed only for Playwright (`@quarantine/playwright-reporter`), leaving Vitest (JS/TS) and Pytest (Python) teams without first-class native adapters and leaving Python/Vitest stack frames unparsed in Stage 1 fingerprinting.

---

## Decisions

### 1. Async GitHub App Check Runs & Fail-Closed Interactive `requested_action` Buttons (`8A`)
- **Tenant-Isolated Check Run State & Single-Flight Lease (`00016_github_check_runs.sql`, `apps/api/internal/quarantine/github_check_runs.go`)**: Added `github_check_runs` with `FORCE ROW LEVEL SECURITY`, `org_id`-leading indexes, zero `DELETE` for `app_user`, monotonic `revision`/`published_revision` tracking, `sync_lease_until` single-flight publishing leases (preventing duplicate Check Run `POST`s or out-of-order `PATCH`es across concurrent River workers via `river.JobSnooze`), and cycle-scoped `action_targets` JSONB.
- **Zero Synchronous GitHub Calls in CI Ingestion (Invariant #12)**: `POST /api/v1/ingest/runs` inserts the `github_check_runs` row and enqueues `PublishCheckRunArgs` inside the same `WithTenantTx` (Invariant #9). `PublishCheckRunWorker` mints single-repo `checks: write` Mode B GitHub App installation tokens, applies pre-egress secret redaction (`Bearer`, JWTs, `ghp_`/`ghs_`/`qtk_live_`/`qtk_agt_`/`AIza`/`xox-`, URL userinfo), batches >50 annotations cleanly while completing Batch 1 immediately, and omits interactive buttons in `shadow_mode` (Invariant #27).
- **Fail-Closed Human Governance on `check_run.requested_action` (`apps/api/internal/quarantine/renames.go`)**: Inbound webhooks verify HMAC signatures before parsing (Invariant #19), enforce CWE-862 installation parity, reject Bot senders (Invariant #15), require explicit per-tenant `allowed_approver_github_logins` (failing closed when empty), deduplicate deliveries atomically via `processed_webhook_events`, validate `expected_state` + `recovery_cycle` (Invariant #24), route all 7 buttons (`approve_q`, `reject_q`, `approve_unq`, `reject_unq`, `trigger_burnin`, `trigger_heartbeat`, `undo_auto_q`) through centralized Go domain services (Invariant #8), and refresh the Check Run in place.

### 2. Non-Root Production Containers, Split-Role Advisory Migrations & Release CI/CD (`8B`)
- **Distroless Go API + Advisory-Locked Migration CLI (`apps/api/Dockerfile`, `apps/api/cmd/migrate`, `apps/api/internal/db/migrate.go`)**: Shipped both `quarantine-api` and `quarantine-migrate` (`0555`) on `gcr.io/distroless/static-debian12:nonroot` with an in-binary loopback-only `quarantine-api healthcheck` subcommand (no shell in container). `quarantine-migrate` strictly requires `MIGRATION_DATABASE_URL` (refusing `DATABASE_URL` fallback per Invariant #2) and serializes concurrent pod startups with a PostgreSQL session advisory lock on a dedicated `pgx.Conn`.
- **Fail-Closed Readiness Probes & Independent Shutdown Budgets (`apps/api/internal/httpapi/health.go`, `apps/api/cmd/server/main.go`)**: Separated `GET`/`HEAD /healthz` (pure process liveness) from `/readyz` (fails closed `503` on graceful shutdown drain, DB outage, `rolsuper`/`rolbypassrls` violation, or incomplete Goose/River migrations while scrubbing DSNs/SQL errors). Started River with `context.Background()` so `SIGTERM` triggers `SHUTDOWN_DRAIN_DELAY` followed by independent bounded HTTP and River drain budgets.
- **Runtime-Configurable Standalone Next.js Image (`apps/web/Dockerfile`, `apps/web/src/lib/auth-mode.ts`)**: Enabled `output: 'standalone'`, added `/api/healthz` and `/api/readyz` probes, and resolved public Clerk/API env vars at runtime so one immutable multi-arch GHCR image deploys across staging and production without rebuilds.
- **SHA-Pinned CI/CD & Multi-Arch `qctl` Releases (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/build-qctl-release.sh`, `pkg/api/openapi_test.go`)**: Enforced `permissions: {}` top-level least privilege, SHA-pinned GitHub Actions, OpenAPI 3.1 `$ref` contract tests, `sqlc` drift checks, non-root image verification, and 5-target static `qctl` binaries with `SHA256SUMS.txt`.

### 3. Multi-Runner Tier 1 Adapters (Vitest & Pytest) & Cross-Language Stage 1 Fingerprinting (`8C`)
- **Python/Pytest & Vitest Stage 1 Fingerprinting (`pkg/fingerprint/stage1.go`)**: Extended server-side Stage 1 stack parsing (`File "...", line N, in func` standard Python tracebacks and `file.py:N: in func` Pytest short tracebacks), added framework frame filters (`site-packages/`, `dist-packages/`, `_pytest/`, `pluggy/`, `importlib/`, `/lib/python`, `@vitest/`, `vitest/dist/`, `tinypool/`), added `/test/` workspace path stripping, and added Pytest `E       <Error|Exception>:` extraction after existing `*Error:` matching—preserving 100% backwards-compatible hashes for JS/Playwright/Go while guaranteeing identical Stage 1 hashes for Python failures across CI and developer machines.
- **Vitest Tier 1 Adapter (`packages/vitest-reporter` — `@quarantine/vitest-reporter`)**:
  - Pure-observation Vitest 3+ `Reporter` collecting results, retries/flakiness, module/unhandled errors, and failure attachments from both native Vitest `ctx.annotate(msg, type, attachment)` and `attachQuarantineArtifact(ctx, ...)`.
  - **Exact Per-File Discovery-Time Skipping (`QuarantineVitestRunner`)**: Rather than relying on Vitest's `testNamePattern` (which evaluates `getTaskFullName(task)` without the file path and risks cross-file collisions), `withQuarantineSkip` / `applyQuarantineSkip` wires a lightweight `VitestTestRunner` subclass (`dist/runner.js`) that reads the ephemeral in-memory `skipPlan` from `test.env` (zero disk cache) and skips exact `(suite, normalized file_path, describe_hierarchy, test_title, project variant)` matches in `onCollected(files)` before `runFiles` runs—preventing skipped test bodies/hooks from executing while tagging `task.meta.__quarantineSkippedByManifest` for exact `skipped_by_manifest` reporting.
  - Updates `process.exitCode` in `onTestRunEnd` (which Vitest invokes after evaluating native status) strictly from authoritative `ci_verdict`, and strictly fails open on API outage/timeout/5xx/malformed payload.
- **Pytest Tier 1 Adapter (`packages/pytest-quarantine` — `pytest-quarantine`)**:
  - Zero third-party runtime dependencies beyond `pytest>=7.4` (pure Python stdlib `urllib.request` with custom `_NoRedirectHandler`, `os.lstat` + `O_NOFOLLOW` symlink rejection, bounded file reads, SHA-256 checksums, and strict HTTPS/loopback opt-in).
  - Auto-discovered via `[project.entry-points.pytest11]`, walks `item.listchain()` for nested `Class` hierarchies so parametrized titles containing `::` (`test_parse[a::b]`) never split ambiguously.
  - **True Discovery-Time Deselection (`pytest_collection_modifyitems` + `pytest_deselected`)**: Removes manifest-skipped items from `items[:]` before fixture setup or execution—yielding **zero native `skipped` rows** in console output and `--junitxml` reports while recording exact deselected items in ephemeral session memory for `skipped_by_manifest` + `manifest_version` reporting.
  - Exposes the `quarantine_attach` fixture for file and in-memory failure evidence uploads, obeys authoritative `ci_verdict` in `pytest_sessionfinish` without masking `INTERRUPTED`/`INTERNAL_ERROR`/`USAGE_ERROR`, and prints muted `[QUARANTINED]` summaries in `pytest_terminal_summary`.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Publishing GitHub Check Runs synchronously inside `POST /api/v1/ingest/runs`** | Violates Invariant #12 (no sync external calls on the CI hot path), couples ingestion latency/reliability to GitHub API outages, and breaks fail-open 3s budgets. Async transactional River dispatch (`PublishCheckRunWorker`) with a DB single-flight lease (`sync_lease_until`) keeps ingestion <50ms and prevents duplicate Check Runs. |
| **Running Goose migrations inside `quarantine-api` startup using `DATABASE_URL`** | Violates Invariant #2 (`app_user` must never own tables or hold DDL/superuser privileges) and risks racing multi-replica pod startups. Isolating `quarantine-migrate` with mandatory `MIGRATION_DATABASE_URL` + PostgreSQL advisory locks preserves least privilege. |
| **Using Vitest `test.testNamePattern` alone for discovery-time `skip` mode** | Vitest's `@vitest/runner` matches `testNamePattern` against `getTaskFullName(task)` without the file path, so two files with identical `describe` + `test` names would collide. Subclassing `VitestTestRunner.onCollected` evaluates exact `(file_path, describe_hierarchy, test_title, project)` per file with zero cross-file collisions and zero interference with user `-t` filters. |
| **Using `pytest.mark.skip` instead of `pytest_deselected` in `pytest-quarantine`** | `pytest.mark.skip` clutters native Pytest output and `--junitxml` with `SKIPPED` rows (the exact noise `skip` mode is designed to eliminate). `pytest_collection_modifyitems` + `pytest_deselected` removes excluded tests cleanly at discovery time with `skipped="0"` in JUnit XML. |
| **Adding `requests`/`httpx` as runtime dependencies in `pytest-quarantine`** | Introduces transitive dependency version conflicts in customer Python test suites (`urllib3`, `certifi`, `idna`). Pure Python stdlib transport with explicit `_NoRedirectHandler` keeps `pytest-quarantine` conflict-free and auditable. |

---

## Consequences

- **Positive**: Developers can now approve/reject proposals, trigger Burn-In/Heartbeat, and undo auto-quarantines directly inside GitHub PR Check Runs under fail-closed human allowlists; operators can deploy immutable non-root containers with advisory-locked migrations, fail-closed readiness probes, and SHA-pinned release pipelines; and Playwright, Vitest, and Pytest teams all share identical server-authoritative Tier 1 quarantine semantics (`soft_fail` masking, discovery-time `skip`, failure-only presigned artifact uploads, and strict 3s fail-open guarantees), verified by real Postgres RLS tests and live runner E2E suites in CI.
- **Trade-offs**: `@quarantine/vitest-reporter`'s discovery-time skip runner (`QuarantineVitestRunner`) skips wiring itself when a user already supplies a custom `test.runner` in `vitest.config.ts` (falling back safely to pure observation without overwriting custom runners). Similarly, `pytest-quarantine` skips manifest fetching inside `pytest-xdist` worker subprocesses (`PYTEST_XDIST_WORKER`) to avoid duplicate API calls and ingestion per worker.
