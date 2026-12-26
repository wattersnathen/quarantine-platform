# ADR 003: Centralized State Machine Integrity, Layered Policy Provenance, Idempotent SLA/Retirement Sweeps, Rename Resilience & Multi-Tenant Analytics Rollups

- **Status**: Accepted
- **Date**: 2026-12-25
- **Phase**: Phase 3 Checkpoint (`3A` – `3C`)

---

## Context

Phase 2 introduced Postgres-native River background orchestration, Stage 2 semantic drift detection, Tier 1 Playwright artifact uploads, and resilient per-tenant Slack/Jira adapters. Phase 3 closed the full autonomous governance and observability loop across three slices:
1. **Ownership Routing, Layered Policy Engine & Periodic Sweeps (`3A`)**: Automated `CODEOWNERS` + `git blame` owner resolution, multi-layer policy resolution with `quarantine.yaml` sync and `spec_overrides`, monotonic SLA breach escalation (`Owner -> Team -> EM`), and stale-spec auto-retirement.
2. **Rename Resilience, PR-Merge Burn-In & Multi-Runner Parsers (`3B`)**: Server-authoritative `file_path`/`test_key` migration across file renames, GitHub PR-merge webhooks triggering automatic Burn-In verification, and `ctrf`, `go-test-json`, and `xcresult` parsers in `pkg/report` and `qctl`.
3. **Executive & Team Health Analytics Dashboard (`3C`)**: Multi-tenant CI noise-saved, Mean-Time-To-Unquarantine (MTTU), active debt vs. budget, and team SLA breach heatmap endpoints and Next.js UI.

Without strict discipline, periodic sweeps, concurrent rename migrations, and executive aggregate dashboards are notorious sources of AB-BA database deadlocks, duplicate alerts across API replicas, deleted audit history, cross-tenant data leaks, and full-table scans on high-cardinality CI result tables.

---

## Decisions

### 1. Single Centralized State Machine & Exhaustive 9×9 Transition Verification
- All `test_specs` and `quarantine_records` lifecycle mutations pass strictly through the centralized Go state machine (`ValidateTransition` / `ValidateSystemTransition` in `apps/api/internal/quarantine/state_machine.go`) via only three transactional entry points: `CreateOrProposeQuarantine`, `TransitionQuarantine`, and `transitionRecordSystemTx`. Zero handlers or River workers execute ad-hoc `UPDATE ... SET status = ...` queries (Invariant #8).
- `TestValidateTransition_AllowedAndForbiddenGraphEdges` enforces an **exhaustive 9×9 (81-pair) matrix** verifying all 20 permitted edges succeed for authorized human approvers and all 61 forbidden edges (including `HEALTHY -> PROPOSED_UNQUARANTINE`, `QUARANTINED -> HEALTHY`, and all self-transitions) return `ErrInvalidTransition`.
- Stale specs transition through `transitionRecordSystemTx` (`QUARANTINED -> RETIRED`) while preserving historical `quarantine_records` and `domain_events` (zero `DELETE` privileges for `app_user` — Invariant #10).

### 2. Layered Policy Resolution (`spec_overrides`) with Strict AST Validation & Hard-Limit Clamping
- Policy resolution evaluates strictly in precedence order `platform_default -> org_policy -> repo_config (API/UI or synced quarantine.yaml) -> spec_override`, bounded by non-overridable platform and organization hard ceilings, and records per-field provenance (`source`, `ref`, `clamped_by`, `spec_overrides_applied`) on every `test_runs` and `domain_events` row (Invariant #7).
- Untrusted `quarantine.yaml` and policy JSON payloads are validated via strict `yaml.Node` AST and strict JSON decoders rejecting unknown/state-override keys, explicit `null` wipeouts, YAML anchors/aliases (CWE-776), duplicate keys, and reserved `quarantine.yaml@` provenance spoofing. Invalid YAML syncs preserve the last valid `policy_config` and record `quarantine_yaml_error`.
- `spec_overrides` glob matching uses iterative dynamic programming (`matchGlobDP`) with bounded pattern/path budgets (immune to CWE-1333 ReDoS) and is evaluated uniformly across **all** runtime consumers (`IngestRun`, `CreateRerun`, `HeartbeatSweepWorker`, `Drift`, `SLASweepWorker`, `StaleSpecRetireSweepWorker`).

### 3. Idempotent Multi-Replica Periodic Sweeps & Canonical Lock Ordering
- Both `SLASweepWorker` (`sla.sweep`) and `StaleSpecRetireSweepWorker` (`spec.retire_sweep`) discover org UUIDs via the narrow `SECURITY DEFINER` function `river_list_org_ids()`, then execute per-org inside `WithTenantTx` under `FORCE ROW LEVEL SECURITY` — never running cross-tenant queries without tenant context.
- **Exactly-Once Escalation Semantics**: `AdvanceSLANotifiedTier` uses state-guarded SQL (`WHERE resolved_at IS NULL AND (sla_notified_tier < $3 OR (sla_notified_tier = $3 AND sla_delivery_status = 'FAILED'))`), guaranteeing that across multiple Go API replicas each escalation tier (`1=Owner`, `2=Team`, `3=EM`) fires at most once while still self-healing if a previous Slack notification hit a terminal delivery failure.
- **Default-Branch Staleness Safety**: `StaleSpecRetireSweepWorker` relies on `last_seen_on_default_branch_at` (updated only on real default-branch executions, excluding native/manifest skips, and propagated to matched wildcard `variant = "*"` records) and requires a completed `HEARTBEAT` rerun (`HasCompletedHeartbeatSince`) before retiring `skip`-mode specs.
- **Canonical Lock Order**: All multi-table transactions acquire row locks in strict top-down order (`repositories -> test_specs -> quarantine_records -> rerun_jobs / drift_incidents -> analytics_daily_repo_metrics`) to eliminate AB-BA deadlocks between HTTP handlers, ingestion, ownership resolution, renames, and background sweeps.

### 4. Server-Authoritative Rename Resilience & PR-Merge Burn-In Loop
- File renames (`POST /api/v1/repos/{id}/renames` from `qctl migrate-renames` or `POST /api/v1/webhooks/github[/{external_tenant_id}]`) pre-lock `repositories` and all affected source/target `test_specs` in deterministic `ORDER BY id ASC FOR UPDATE` order, prune blocked multi-hop chains to a fixed point, stage moving rows through temporary `rename-staging:<id>` keys so simultaneous chained (`a->b, b->c`) and swap (`a<->b`) renames succeed atomically, supersede colliding `HEALTHY`/`RETIRED` target rows to `RETIRED` (`superseded:<id>`) without deleting history, attach rewritten Stage 1 stack-anchor alias signatures so post-rename failures remain `QUARANTINED_KNOWN`, and write append-only `test_spec_renames` + `spec.renamed` `domain_events`.
- Merged GitHub PR webhooks verify raw-body `X-Hub-Signature-256` before JSON parsing (Invariant #19), fetch PR files strictly outside DB transactions (Invariant #12) using least-privilege per-installation tokens (`pull_requests: read`) or a dedicated single-org pinned token, migrate renamed paths *before* matching Burn-In targets, and enqueue transactional River `BURN_IN` jobs for specs linked via canonical `fix_pr_url` or modified spec files — never bypassing Burn-In directly to `HEALTHY`.
- Multi-runner parsers (`ctrf`, `go-test-json`, `xcresult`) normalize runner identity into deterministic `FilePath` keys identical across pass and fail so quarantine matching and recovery counters stay stable across all 5 supported formats.

### 5. Pre-Computed Multi-Tenant Daily Analytics Rollups (`analytics_daily_repo_metrics`)
- Executive and team health dashboards (`GET /api/v1/analytics/overview` and Next.js `/analytics`) do **not** run full-table scans over high-cardinality `test_run_results`.
- Migration `00011` introduces tenant-isolated `analytics_daily_repo_metrics` (`PRIMARY KEY (org_id, repo_id, bucket_date)`, `ENABLE + FORCE ROW LEVEL SECURITY`, `idx_analytics_daily_org_date`, zero `DELETE` for `app_user`) backfilled from historical runs and quarantine records.
- Rollup increments execute atomically at the leaf of the exact same `WithTenantTx` as `IngestRun` (strictly `run_type = 'ci'`) and the three centralized state-machine entry points (activation, unquarantine with exact duration seconds, retirement).
- **MTTU Integrity**: Mean and median MTTU (median backed by partial index `idx_quarantine_records_org_resolved`) strictly measure `status = 'HEALTHY' AND quarantined_at IS NOT NULL`. Rejected quarantine proposals (`quarantined_at IS NULL`) and retired specs (`status = 'RETIRED'`) are tracked separately and never distort MTTU.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Live `GROUP BY` / `COUNT` scans over `test_run_results` on every dashboard load** | `test_run_results` grows unboundedly with CI volume; unindexed or wide scans degrade both dashboard latency and hot-path CI ingestion I/O. |
| **Deleting `quarantine_records` on stale-spec retirement or rename superseding** | Permanently destroys MTTU history, audit compliance, and incident provenance (violates Invariant #10). |
| **Sequential one-by-one rename updates without staging keys** | Chained renames (`a->b, b->c`) double-migrate `a` onto `c`, and swap renames (`a<->b`) fail with `23505` unique key violations on `(org_id, test_key)`. |
| **Counting `RETIRED` specs or rejected `PROPOSED_QUARANTINE` rows in MTTU** | Artificially lowers or skews Mean-Time-To-Unquarantine with specs that were deleted or never actually quarantined. |
| **Cron polling outside `WithTenantTx` with an unscoped admin pool** | Bypasses `FORCE ROW LEVEL SECURITY` and creates catastrophic cross-tenant leakage risk in background workers (violates Invariants #2–#4). |

---

## Consequences

- **Positive**: Executive dashboards answer CI noise-saved, MTTU, budget utilization, and team SLA heatmap queries in single-digit milliseconds under strict `FORCE RLS`; periodic SLA/retirement sweeps and rename migrations are idempotent, deadlock-free, and replica-safe; the platform is now ready for Phase 4's agentic PR-diff relevance guardrails, Go MCP server (`/mcp`), and Approvals Inbox without revisiting state-machine or tenancy fundamentals.
- **Trade-offs**: Maintaining pre-computed rollups requires every new future state transition or CI run writer to route through the centralized domain service (already mandated by Invariant #8). To prevent silent 0-row backfills when source tables enforce `FORCE ROW LEVEL SECURITY` and to close any rolling-deploy writer cutover or application-rollback gap, migration `00011` exposes an idempotent `reconcile_analytics_daily_repo_metrics(p_from_date, p_to_date)` SQL function (`REVOKE ALL ... FROM PUBLIC`, enforcing `rolsuper OR rolbypassrls` before reading source tables) that powers both the initial migration backfill and post-cutover reconciliation (`SELECT reconcile_analytics_daily_repo_metrics(CURRENT_DATE - 1, CURRENT_DATE);`) without ever double-counting.
