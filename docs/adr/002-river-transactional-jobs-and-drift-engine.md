# ADR 002: Postgres-Native River Transactional Jobs, Async Stage 2 Drift Engine, Tier 1 Playwright Artifacts & Resilient Per-Tenant Integrations

- **Status**: Accepted
- **Date**: 2026-12-24
- **Phase**: Phase 2 Checkpoint (`2A` – `2D`)

---

## Context

Phase 1 established multi-tenant PostgreSQL `FORCE ROW LEVEL SECURITY`, server-authoritative CI ingestion (`POST /api/v1/ingest/runs`), `qctl`, and the Next.js + Clerk web application. Phase 2 introduced four asynchronous and third-party capabilities that could easily violate CI hot-path latency, multi-tenant isolation, or transactional consistency if built carelessly:
1. **Deliberate Re-Run & Burn-In Orchestration (`2A`)**: Heartbeat probes for `skip`-mode specs and parallel Burn-In verification runs on GitHub Actions.
2. **Stage 2 Semantic Drift Detection & Diagnosis Workbench (`2B`)**: Asynchronous `pgvector` similarity + structured LLM triage on Stage 1 fingerprint misses.
3. **Tier 1 Playwright Plugin & Presigned Artifacts (`2C`)**: Native `@quarantine/playwright-reporter` observation, discovery-time per-project `grepInvert` skip mode, and tenant-isolated S3/R2 trace/screenshot uploads.
4. **Per-Tenant Slack & Resilient Jira Adapters (`2D`)**: Interactive Block Kit approval/drift/unquarantine cards, non-blocking Jira ticket syncing with custom-field fallback, and HMAC-verified inbound webhooks.

We needed all async orchestration, vector search, and outbound integrations to preserve atomic transactional outbox semantics, zero synchronous external calls on the CI hot path, strict per-tenant isolation, and human-in-the-loop (HITL) authority.

---

## Decisions

### 1. Postgres-Native Transactional Outbox with `River` on the Existing `app_user` Pool
- Adopted **River** (`github.com/riverqueue/river` + `riverpgxv5`) in a dedicated `river` PostgreSQL schema sharing the exact same `pgx/v5` `app_user` pool — requiring **zero** external broker infrastructure (no Redis, Kafka, or SQS).
- Every domain mutation (`CreateOrProposeQuarantine`, `TransitionQuarantine`, `CreateRerun`, `IngestRun`, `transitionRecordSystemTx`, `ResolveDriftIncident`) inserts River jobs via `riverClient.InsertTx(ctx, tx, ...)` inside the **exact same `pgx.Tx`** as state updates and `domain_events` inserts (Invariant #9). Rollbacks leak zero jobs; commits guarantee at-least-once delivery.
- Every River job arg struct embeds `OrgID`, and every worker executes in a strict **3-phase pattern**:
  1. Short `WithTenantTx` read (`FORCE ROW LEVEL SECURITY`) + idempotency/state guard.
  2. Outbound HTTP call (GitHub, Gemini, Slack, Jira) strictly **outside** any open Postgres transaction (Invariant #12).
  3. Short `WithTenantTx` write with state-guarded SQL (`WHERE status = 'PENDING'` / `WHERE external_key = ''`) so late bookkeeping never overwrites newer ingestion progress, propagating DB errors **before** returning `river.JobCancel` (Invariant #24).
- Periodic cross-tenant sweeps (`HeartbeatSweepWorker`) discover org UUIDs through a narrow `SECURITY DEFINER` function (`river_list_org_ids()`) returning UUIDs only, then enter `WithTenantTx` per org.

### 2. Cycle-Scoped Burn-In Verification & Clean-Pass Semantics
- `CANDIDATE_RECOVERY -> PROPOSED_UNQUARANTINE` is bound strictly to a verified `BURN_IN` `rerun_jobs` row in the **current `recovery_cycle`** with `passed_iterations >= resolved_policy.burn_in_runs` and `failed_iterations == 0`.
- Re-run ingestion enforces DB-backed `rerun_execution_key` idempotency (`UNIQUE (org_id, rerun_job_id, rerun_execution_key)`), fails Burn-In on `OutcomeFlaky` or `RunErrors`, pins `BURN_IN`/`HEARTBEAT` strictly to `default_branch`, and cancels superseded active Burn-In jobs when starting a new cycle.

### 3. Strictly Scoped Stage 2 Semantic Drift Engine (`pgvector` + Provider-Agnostic Judge)
- Stage 1 structural fingerprinting remains synchronous (<1ms) inside `/ingest/runs`; only Stage 1 misses on active quarantined records transactionally enqueue `drift.classify`.
- Stage 2 sits behind provider-agnostic `Embedder` and `DriftJudge` interfaces (defaulting to Gemini REST with `Unconfigured*` fail-safe fallback flagging `UNCERTAIN` for human Workbench review) and is strictly scoped to **failure-signature similarity** (`SAME_FAILURE_SIGNATURE` | `NEW_FAILURE_SIGNATURE` | `UNCERTAIN`) — never unilaterally declaring product regressions (Invariant #16).
- Similarity search uses an exact `MATERIALIZED` CTE filtered by tenant/record (`org_id`, `quarantine_record_id`) rather than an unfiltered global ANN post-filter, clamps cosine similarity to `[-1.0, 1.0]`, redacts secrets before egress, requires both LLM confidence (`>= 0.85`) and a `pgvector` cosine similarity floor (`>= 0.70`) to auto-alias, and carries `OriginRecoveryCycle` so delayed retries can never cancel a newer Burn-In.

### 4. Pure-Observation Tier 1 Playwright Reporter & Tenant-Prefixed SigV4 Artifacts
- `@quarantine/playwright-reporter` keeps observation and discovery-time `skip` mode cleanly separated: `withQuarantineSkip` merges per-project `grepInvert` (inheriting top-level `config.grepInvert`) for `0` native `skipped` clutter, while `QuarantinePlaywrightReporter` uploads `trace.zip`/screenshots via short-lived stdlib AWS SigV4 presigned PUT URLs (strict `orgs/{org_id}/repos/{repo_id}/...` DB `CHECK` constraint, fail-closed `UnconfiguredPresigner`, one-time atomic `PENDING -> ATTACHED` binding on `/ingest/runs`, and 3s fail-open CI verdict obedience).

### 5. Per-Tenant Encrypted Slack & Resilient Jira Adapters ("Quarantine-First, Ticket-Second")
- Per-org Slack/Jira credentials are stored in `integration_configs` (`FORCE ROW LEVEL SECURITY`) with **AES-256-GCM envelope encryption** whose AAD is bound to `<org_id>:<provider>` (preventing cross-tenant/cross-provider ciphertext transplantation) and globally unique `(provider, external_tenant_id)` (preventing workspace/site hijacking, CWE-862).
- Outbound Slack/Jira HTTP clients enforce HTTPS, reject private/loopback/link-local IPs and DNS-rebinding at dial time (CWE-918), block redirects as non-retryable (CWE-319), redact sensitive tokens before egress (CWE-201), and protect Jira core fields with single-pass template interpolation.
- **Jira Resilience**: Activating a quarantine never blocks on Jira (`jira.sync` runs asynchronously in River with `UNIQUE (org_id, quarantine_record_id, provider)` enforcing max 1 ticket per active `QuarantineRecord`, automatic minimal-field fallback on `400` custom-field errors, and automatic River retries on `5xx`/`429` outages).
- **Inbound Webhooks**: Both `/api/v1/webhooks/slack/interactions[/{team_id}]` and `/api/v1/webhooks/jira[/{external_tenant_id}]` verify raw-body HMAC-SHA256 (plus Slack's ±5m replay window and global-vs-per-tenant secret equivalence check) **before** parsing JSON/form data or trusting any payload (Invariant #19). Slack button actions reject bots/unauthorized users, verify `ExpectedFromState` / `ExpectedRecoveryCycle`, and route strictly through centralized Go domain services. Jira "Done" webhooks transition eligible records to `CANDIDATE_RECOVERY` and atomically enqueue a `BURN_IN` rerun job — **never** transitioning directly to `HEALTHY` (Invariant #14).

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Separate Redis/BullMQ or SQS job queue** | Re-introduces the dual-write bug ("DB committed, queue enqueue failed") and adds extra stateful infrastructure to secure per tenant. |
| **Synchronous Jira / Slack / LLM calls inside `/ingest/runs` or `POST /quarantines`** | Couples CI build latency and availability to third-party outages, violating Invariants #11–#13. |
| **Allowing Jira "Done" webhooks to transition specs straight to `HEALTHY`** | Re-introduces still-flaky specs into developer PRs without proof of stability (violates Invariant #14). |
| **Unfiltered global `pgvector` HNSW search with post-filtering by `org_id`** | Under multi-tenant scale, top-K global candidates can belong to other tenants, returning 0 rows after post-filtering. |
| **Global `SLACK_SIGNING_SECRET` bypassing per-tenant `signing_secret`** | Allows a shared app secret to execute approval actions in orgs configured with private Slack App secrets (CWE-287). |
| **Raw `base_url` dialing without SSRF/redirect guards** | Tenant-configured Jira/Slack URLs would allow background workers to probe internal metadata endpoints (`169.254.169.254`) or leak `Authorization` headers across HTTP redirects. |

---

## Consequences

- **Positive**: Single-datastore Postgres 16 + `pgvector` + `River` gives atomic outbox guarantees, deterministic retries, vector similarity, and RLS isolation with zero extra brokers; third-party outages (Jira 500, Gemini outage, S3 unconfigured, Slack rate limit) degrade gracefully without blocking CI or quarantines; Phase 3 periodic SLA sweeps and rename jobs can reuse the exact same `River` + `river_list_org_ids()` + `WithTenantTx` pattern immediately.
- **Trade-offs**: Credential encryption currently supports one active `key_version` per `AESGCMCipher` instance (multi-key keyring decryption can be added transparently without schema changes because `integration_configs.key_version` is already persisted per row).
