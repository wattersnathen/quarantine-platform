# Test Automation Quarantine Platform — Multi-Tenant System Design & Feature Specification

## Goal Description

Engineering teams lose significant velocity to CI/CD test automation noise: flaky E2E specs, transient infrastructure errors, and environmental regressions block pull requests unrelated to the author's changes. Existing third-party quarantine products often suffer from high adoption friction (mandatory per-framework SDK rewrites, heavy vendor lock-in), brittle project management integrations (rigid bidirectional Jira syncs, ticket spam), and lack first-class support for **root-cause drift detection** or **agentic remediation workflows**.

This document defines the complete **multi-tenant SaaS architecture**, data model, PostgreSQL-native event/job backbone, Playwright-first pilot path, agentic governance model, Go integration testing strategy, and **phase-by-phase "Train the Human" checkpoints** so you maintain deep architectural mastery and can immediately spot and halt LLM drift or regressions in future build sessions.

### Core Design Principles
1. **Platform Owns State, Framework Supplies Observations, Config Owns Policy**: The platform is the single source of truth for quarantine state, canonical test identity (`test_key`), failure fingerprints, and CI verdicts. Clients/reporters only report raw observations and request transitions—they never decide quarantine locally or cache stale state across runs (eliminating split-brain). Policy starts with sane platform defaults and supports observable, layered overrides via config.
2. **Zero-Friction Day-1 Adoption**: Any GitHub Actions repo can adopt soft-fail quarantining in under 5 minutes by wrapping its existing test command with a single drop-in Go CLI/Action (`qctl`)—zero test code modifications and zero config files required.
3. **Quarantine Without Losing Signal**: Specs default to `soft_fail` (continue running on PRs with masked CI failure) and optionally switch to `skip` (for slow/expensive suites), paired with deliberate re-run workflows so quarantined tests never turn into silent blind spots.
4. **Failure Drift Awareness**: Quarantining binds a test to *why* it failed (structured + semantic failure signatures). If a quarantined spec later fails for a *different* reason, the system detects the drift and triggers human or agentic diagnosis instead of silently hiding a new bug.
5. **Multi-Tenant Defense-in-Depth**: Tenant isolation is enforced at **both** the Go API middleware layer and the PostgreSQL database layer via **Row-Level Security (RLS)** so a buggy query can never leak cross-tenant data.
6. **Quarantine Is Temporary Debt**: An event-driven lifecycle engine drives every quarantined spec toward recovery via ownership routing, SLA policies, automated burn-in verification, Slack nudges, and coding-agent hooks.
7. **Human-First, Agent-Native & Human-Verified**: Every workflow works cleanly for humans on Day 1, exposes MCP/webhooks for AI agents under human approval gates, and pairs every implementation phase with explicit architectural invariants and human verification rituals.

---

## Locked Architectural Decisions

> [!IMPORTANT]
> **Finalized Tech Stack (Unified Go + PostgreSQL + Next.js)**:
> - **Frontend**: **Next.js** (App Router, React, TypeScript, Tailwind CSS, TanStack Query, Clerk Organizations for multi-tenant auth & org switching).
> - **Backend API, Workers & MCP Server**: **Go 1.23+** (`net/http` + `chi`, `pgx/v5`, `sqlc` compile-time type-safe SQL, `goose` migrations, OpenAPI schema/client generation via `oapi-codegen`, official Go MCP SDK).
> - **CI Wrapper CLI (`qctl`)**: **Go** — shares the pure Go report-parsing package (`pkg/report`) directly with the backend and compiles to a single zero-dependency static binary for GitHub Actions runners. (`pkg/fingerprint` runs **authoritatively on the server** during ingestion so client/server version skew can never cause split-brain.)
> - **Single-Datastore Event, Job & Vector Backbone**: **PostgreSQL 16+ with `pgvector`** + **`River`** (Go's Postgres-native transactional job queue & periodic scheduler). River inserts jobs inside the **same `pgx.Tx` transaction** as state mutations—giving atomic Transactional Outbox semantics, retries, uniqueness constraints, and periodic schedules with **zero infrastructure beyond PostgreSQL**.
> - **First Pilot Target**: **Playwright** (Tier 0 `playwright-json` + `junit` parser in Phase 1; Tier 1 `@quarantine/playwright-reporter` plugin for runtime `skip` & trace/screenshot upload in Phase 2).
> - **Go Integration Testing Stack**: **`testcontainers-go`** (ephemeral `pgvector/pgvector:pg16` containers), `httptest.NewServer` (full middleware + RLS + HTTP contract tests), and local stub HTTP servers for GitHub/Slack/Jira webhooks.

> [!NOTE]
> **Jira Philosophy ("Quarantine-First, Async Ticket-Second")**:
> Quarantining a test **never blocks on Jira** and never enforces brittle bidirectional field sync. Our platform is the source of truth for quarantine state; a River worker asynchronously creates/updates Jira issues with graceful fallback, while closing a Jira ticket enqueues a **Burn-In Verification** job rather than blindly unquarantining an unverified test.

---

## High-Level System Architecture

```mermaid
flowchart LR
    subgraph CI["CI/CD & Developer Surface (Per-Tenant Repos)"]
        GHA["GitHub Actions Runners"]
        QCTL["qctl CLI Wrapper (Go)"]
        PW["Tier 1 Plugin: @quarantine/playwright-reporter"]
        GHA --> QCTL
        GHA --> PW
    end

    subgraph CORE["Multi-Tenant Go Backend (apps/api)"]
        AUTH["Auth & Tenant Context Middleware (JWT / Scoped API Key)"]
        API["REST & Webhook Handlers (chi + OpenAPI)"]
        ING["Result Ingestion & Identity Normalizer"]
        DRIFT["2-Stage Fingerprint & Drift Engine"]
        SM["Quarantine State Machine"]
        RIVER["River Workers & Periodic Scheduler (Postgres-Native)"]
        MCP["Go MCP Server (Tenant-Scoped Agent Interface)"]

        AUTH --> API
        API --> ING
        ING --> DRIFT
        DRIFT --> SM
        SM --> RIVER
        MCP --> AUTH
    end

    subgraph DATA["Persistence (Single Stateful Engine)"]
        PG["PostgreSQL 16 + pgvector + RLS (State, River Jobs, Timers, Embeddings)"]
        OBJ["Object Storage (S3/R2 Tenant-Prefixed Traces & Logs)"]
        SM --> PG
        RIVER --> PG
        ING --> OBJ
    end

    subgraph UI["Multi-Tenant Web Application"]
        NEXT["Next.js Web App (Org Switcher, Dashboard, Queue, Drift Workbench, Approvals)"]
        NEXT --> AUTH
    end

    subgraph EXT["Per-Tenant Integrations & Agents"]
        GH["GitHub App (Per-Org Installation: Checks, Diffs, CODEOWNERS, Dispatch)"]
        SLACK["Slack App (Per-Org Workspace: Approvals, Drift Alerts, Nudges)"]
        JIRA["Jira Adapter (Per-Org Site: Async Tickets & Webhooks)"]
        AGENTS["External Coding Agents (via MCP & Signed Webhooks)"]
    end

    QCTL --> AUTH
    PW --> AUTH
    RIVER --> GH
    RIVER --> SLACK
    RIVER --> JIRA
    RIVER --> AGENTS
    GH --> API
    SLACK --> API
    JIRA --> API
    AGENTS --> MCP
```

---

## Multi-Tenancy Architecture (Defense-in-Depth)

Because this platform is designed as a multi-tenant SaaS from Day 1, every request, database query, background job, cache key, and stored artifact is strictly scoped to an `organization_id` (`org_id`).

### 1. Three Layers of Tenant Isolation
1. **Identity & Request Layer (Go Middleware)**:
   - **Web UI Users**: Authenticated via JWT (e.g., Clerk Organizations) carrying `user_id`, `org_id`, and `org_role` (`owner`, `admin`, `member`, `viewer`).
   - **CI Runners (`qctl` / Plugins)**: Authenticated via hashed, prefix-identifiable API keys (`qtk_live_...`) mapped to a single `(org_id, optional repo_id, scopes)`.
   - **Inbound Webhooks (GitHub / Slack / Jira)**: Verified via HMAC signature first, then resolved to `org_id` via installation/workspace lookup (`github_installation_id`, `slack_team_id`, `jira_cloud_id`).
   - Middleware attaches an immutable `TenantContext{OrgID, ActorID, ActorType, Role}` to `context.Context`. Any handler executing without a verified `TenantContext` fails closed (`401`/`403`).
2. **Database Layer — PostgreSQL Row-Level Security (RLS)**:
   - Every tenant-owned table includes a non-null `org_id UUID NOT NULL REFERENCES organizations(id)`.
   - The application connects using a **non-superuser** DB role (`app_user`, without `BYPASSRLS`). Migrations create `app_user` as `NOLOGIN` with zero embedded passwords (fail-closed); staging/production must pre-provision `app_user` with a managed secret password via IaC/secret manager, local Docker dev uses `infra/postgres/init-roles.sql`, and integration tests assign an ephemeral random password per `testcontainers-go` run.
   - Every database unit-of-work runs through a shared Go helper `WithTenantTx(ctx, pool, fn)` that opens a `pgx.Tx` and executes:
     ```sql
     SELECT set_config('app.current_org_id', $1, true); -- transaction-local!
     ```
   - Every tenant table enforces:
     ```sql
     ALTER TABLE quarantine_records ENABLE ROW LEVEL SECURITY;
     ALTER TABLE quarantine_records FORCE ROW LEVEL SECURITY;
     CREATE POLICY tenant_isolation ON quarantine_records
       USING (org_id = current_setting('app.current_org_id', true)::uuid)
       WITH CHECK (org_id = current_setting('app.current_org_id', true)::uuid);
     ```
   - **Why this matters for LLM-assisted coding**: Even if a future AI session accidentally forgets `AND org_id = $1` in a SQL query, PostgreSQL itself refuses to return or modify another tenant's rows!
3. **Async Jobs, Artifacts & Secrets Isolation**:
   - **River Jobs**: Every River job arg struct embeds `OrgID uuid.UUID`. Workers must enter `WithTenantTx` using `job.Args.OrgID` before touching any domain table.
   - **Object Storage**: Playwright traces/screenshots are stored under `s3://{bucket}/orgs/{org_id}/repos/{repo_id}/runs/{run_id}/...` and served only via short-lived presigned URLs after tenant authorization.
   - **Integration Credentials**: Per-org Slack OAuth tokens and Jira API tokens are envelope-encrypted at rest (AES-256-GCM with rotatable KEK) in `integration_configs`.

---

## Quarantine Lifecycle State Machine

Every tracked test spec moves through an explicit, auditable state machine. State transitions are only triggered by validated commands inside a `WithTenantTx` transaction that atomically updates the state, writes an immutable audit row, and inserts any downstream **River** job.

```mermaid
stateDiagram-v2
    [*] --> HEALTHY

    HEALTHY --> PROPOSED_QUARANTINE: Failure unrelated to PR diff (Agent or User proposes)
    HEALTHY --> QUARANTINED: Authorized User direct 1-click quarantine

    PROPOSED_QUARANTINE --> QUARANTINED: Human approves proposal
    PROPOSED_QUARANTINE --> HEALTHY: Human rejects proposal or TTL expires

    QUARANTINED --> DRIFT_DETECTED: Failure matches NO known signature (New Root Cause)
    QUARANTINED --> CANDIDATE_RECOVERY: Passes M consecutive runs or fix PR merges
    QUARANTINED --> RETIRED: Spec absent from main branch beyond TTL

    DRIFT_DETECTED --> DIAGNOSING: Human claims or Coding Agent dispatched
    DIAGNOSING --> QUARANTINED: New signature appended or deemed transient noise
    DIAGNOSING --> REGRESSION_ESCALATED: Confirmed real product bug (re-enables CI blocking or P1 alert)
    DIAGNOSING --> CANDIDATE_RECOVERY: Fix PR merged for new failure

    REGRESSION_ESCALATED --> HEALTHY: Bug fixed and verified
    REGRESSION_ESCALATED --> QUARANTINED: Explicitly re-quarantined with new reason

    CANDIDATE_RECOVERY --> PROPOSED_UNQUARANTINE: Passes Burn-In (e.g. 10/10 runs)
    CANDIDATE_RECOVERY --> QUARANTINED: Fails Burn-In with known signature
    CANDIDATE_RECOVERY --> DRIFT_DETECTED: Fails Burn-In with NEW signature

    PROPOSED_UNQUARANTINE --> HEALTHY: Human approves (or auto-unquarantine policy enabled)
    PROPOSED_UNQUARANTINE --> QUARANTINED: Human rejects or pre-approval flake occurs

    RETIRED --> HEALTHY: Spec re-introduced in codebase
```

### Quarantine Enforcement Modes (Configurable per Spec or Suite)

| Mode | Behavior on Developer PRs | Signal Generation | Best Used For |
| :--- | :--- | :--- | :--- |
| **`soft_fail` (Default)** | Test runs normally; `qctl` masks failure exit code if failure is quarantined (still captures telemetry & checks for drift). | Continuous passive signal on every PR run (detects drift and spontaneous recovery for free). | Unit tests, API tests, fast Playwright E2E specs (< 60s). |
| **`skip`** | Test is excluded before execution (via `@quarantine/playwright-reporter` or runner filter flags). | Zero PR signal; relies on scheduled & on-demand **Quarantine Re-Run Workflows**. | Slow/flaky Playwright E2E specs, costly mobile XCTest/Espresso suites, destructive shared-env tests. |

> [!TIP]
> **Safety Net for `DRIFT_DETECTED` on Unrelated PRs**: By default, when a quarantined spec enters `DRIFT_DETECTED`, it **continues not blocking unrelated PRs** while loudly annotating the GitHub Check Run and launching a Diagnosis Workflow. Only when escalated to `REGRESSION_ESCALATED` does it re-block PRs.

---

## Core Subsystems & Technical Design

### 1. Zero-Friction Adoption Layer (Playwright First, Multi-Framework Ready)

#### Tier 0: Drop-in `qctl` Go CLI & GitHub Action (Zero Test Code Changes)
Engineers wrap their existing Playwright (or any runner) command in GitHub Actions:

```yaml
- name: Run Playwright Tests with Quarantine Guard
  uses: your-org/quarantine-action@v1
  with:
    quarantine-api-key: ${{ secrets.QUARANTINE_API_KEY }}
    report-format: playwright-json # playwright-json | junit | ctrf | go-test-json | xcresult
    report-path: test-results/results.json
    suite: web-e2e
    command: npx playwright test --reporter=json
```

**What `qctl` executes at runtime (strictly observation + obeying server verdicts):**
1. **Optional Pre-Run Skip Directive (`GET /api/v1/repos/{id}/quarantine-manifest`, only when `skip` mode is enabled)**: Fetches the server-issued `skip` directive list + `manifest_version` (ETag) with a strict 3s timeout and **fail-open** fallback (on outage, runs all tests—never reads stale local quarantine caches). In default `soft_fail` mode, no pre-run manifest is needed to decide CI exit codes.
2. **Transparent Test Execution**: Streams stdout/stderr live while recording raw exit code and wall-clock duration.
3. **Report Parsing (Shared Go `pkg/report` Package)**:
   - **Phase 1 Pilot (`playwright-json` + `junit`)**: Parses Playwright's nested `suites -> specs -> tests -> results` tree into raw observations, preserving Playwright **project/browser** (`chromium`, `firefox`, `webkit`), retry count, error message/stack/locator, and attachment paths (`trace.zip`, `test-failed-1.png`).
   - **Future Parsers**: `ctrf`, `go-test-json`, `xcresult` (all producing the exact same normalized `TestExecutionReport` observation struct).
4. **Authoritative Ingestion & Verdict (`POST /api/v1/ingest/runs`)**: Uploads raw normalized observations (plus optional `manifest_version` and any `skipped_by_manifest` facts). The **platform authoritatively computes `test_key` and Stage 1 `structural_hash`**, evaluates policy, and returns exact per-spec verdicts (`QUARANTINED_KNOWN`, `QUARANTINED_DRIFT`, `UNQUARANTINED_FAILURE`) alongside a single authoritative `ci_verdict: "pass" | "fail"` and summary of any active policy overrides.
5. **Authoritative Exit Code Handling**: `qctl` never decides quarantine locally—it obeys `ci_verdict` from the server response (failing open to the test runner's native exit code only if the API is unreachable/5xx or the runner crashed before producing a report) and prints a concise summary (including any non-default policy overrides applied to the run).

#### Tier 1: `@quarantine/playwright-reporter` + Skip Fixture/Filter (Phase 2 Native Plugin)
A lightweight TypeScript Playwright package that keeps **observation** and **server-directed skipping** cleanly separated:
- **Pure Observation Reporter (`@quarantine/playwright-reporter`)**: Captures exact Playwright annotations, tags (`@smoke`, `@checkout`), browser versions, and requests tenant-scoped presigned S3/R2 URLs to upload `trace.zip` and failure screenshots *only* for failed specs (or on-demand diagnostic runs). Never decides quarantine state locally.
- **Server-Directed Runtime `skip` Mode**: Because Playwright `Reporter` hooks are read-only, runtime `skip` enforcement uses a thin Playwright fixture/hook (or pre-run test-list filter) that fetches the server-issued `skip` manifest (`manifest_version` + spec identities) pre-run, skips only those exact server-directed spec + project combinations, and reports them back to `/ingest/runs` as `raw_outcome = 'skipped_by_manifest'`—never via local `@quarantine` code annotations or local allowlists that could split-brain with the platform.

#### Deterministic Canonical Test Identity (`test_key`) — Server-Owned
```text
canonical_key = "{org_id}::{repo_id}::{suite}::{normalized_file_path}::{describe_hierarchy}::{test_title}::{variant_or_project}"
test_key      = sha256(canonical_key)
```
- **Server-Computed Identity**: Clients submit raw identity fields (`suite`, `file_path`, `describe_hierarchy`, `test_title`, `variant`); the backend derives `org_id`/`repo_id` from authenticated context and computes `test_key` authoritatively.
- **Playwright Project Granularity**: Teams can quarantine a spec for a single browser project (`webkit`) or across all projects (`variant = "*"`).
- **Rename Resilience**: On PR merges, a lightweight git rename check (`git diff --find-renames`) migrates `normalized_file_path` bindings for moved spec files so quarantines survive refactors.

#### Policy Configuration, Precedence & Observability ("Config Owns Policy")
Policy is strictly separated from both quarantine *state* (platform-owned) and test-runner *observations* (framework-owned). The platform ships safe, opinionated defaults out of the box, while letting orgs and repos customize behavior cleanly without creating debugging blind spots:

1. **Deterministic Precedence Stack**:
   ```text
   platform_default  <  org_policy  <  repo_config (DB/UI or optional git quarantine.yaml)  <  spec_override
   ```
   - **Hard Safety Bounds**: Non-overridable platform/org guardrails (e.g., `agents_cannot_self_approve`, `jira_done_requires_burnin`, max SLA ceiling, max quarantine budget cap) clamp lower layers and record why a setting was clamped.
   - **Zero-Config Day 1**: Repos without a `quarantine.yaml` or custom UI overrides automatically inherit `platform_default` → `org_policy`.
   - **Optional Repo `quarantine.yaml`**: Repos that prefer policy-as-code in git can check in `quarantine.yaml` (controlling repo defaults like `default_enforcement_mode`, `sla_days`, `burn_in_runs`, `auto_unquarantine_after_burnin`, `drift_blocks_ci`, `max_quarantined_specs`). Changes are validated and synced to the platform on push/PR/ingest (recording `config_commit_sha` and schema validation errors)—never parsed to override quarantine *state*.
2. **First-Class Policy Observability & Provenance**:
   - Every policy resolution returns a **Resolved Policy Snapshot** containing both the effective values and per-field provenance:
     ```json
     {
       "effective": { "default_enforcement_mode": "soft_fail", "burn_in_runs": 5, "drift_blocks_ci": true },
       "provenance": {
         "default_enforcement_mode": { "source": "platform_default" },
         "burn_in_runs": { "source": "repo_config", "ref": "quarantine.yaml@a1b2c3d", "default_value": 10 },
         "drift_blocks_ci": { "source": "repo_config", "ref": "quarantine.yaml@a1b2c3d", "default_value": false }
       },
       "non_default_keys": ["burn_in_runs", "drift_blocks_ci"],
       "clamped": []
     }
     ```
   - **Persisted on Runs & Events**: `test_runs.resolved_policy` stores the exact policy snapshot active when a run was evaluated, and policy-driven `domain_events` embed the provenance of the rule that fired (e.g., why an SLA breached or why a run auto-unquarantined).
   - **Debuggable Everywhere**:
     - `GET /api/v1/repos/{id}/effective-policy` returns the live merged policy, provenance per key, and diff against platform defaults.
     - `POST /api/v1/ingest/runs` returns `policy_overrides_active` (list of non-default keys + `config_revision`) so `qctl` logs a single diagnostic line in CI whenever custom policy changed default behavior.
     - Structured API/River logs tag `policy_override_count` and `policy_non_default_keys`, and the Next.js UI highlights any customized policy key with an **"Overridden from default"** badge and source link.

---

### 2. Two-Stage Failure Fingerprinting & Root-Cause Drift Detection Engine

```mermaid
flowchart TD
    FAIL["Quarantined Test Fails"] --> NORM["1. Log & Stack Normalizer (Go pkg/fingerprint: strip UUIDs, timestamps, ports, volatile DOM IDs)"]
    NORM --> HASH["2. Compute Structural Fingerprint (error_type + msg_template + top app stack frames + Playwright locator)"]
    HASH --> MATCH{"Exact match in active Quarantine Signatures?"}

    MATCH -->|Yes| KNOWN["Classify: KNOWN_REASON (Increment masked_ci_hits, zero LLM cost)"]
    MATCH -->|No| ENQUEUE["Enqueue Async River Job: DriftClassifyJob (Never blocks CI ingestion!)"]

    ENQUEUE --> SEM["3. Stage 2: pgvector Cosine Similarity + LLM Drift Judge"]
    SEM --> COMPARE{"Compare vs Baseline Reason + Signatures + Playwright Trace/Error"}
    COMPARE -->|Same root cause / minor phrasing shift| ALIAS["Auto-attach Alias Signature -> KNOWN_REASON"]
    COMPARE -->|Different error / new stack / new assertion| DRIFT["Transition -> DRIFT_DETECTED (Enqueue Slack Alert & Agent Hook)"]
    COMPARE -->|Low confidence| UNCERTAIN["Transition -> DRIFT_DETECTED (Flag Needs Human Review)"]
```

- **Stage 1 (Synchronous, Deterministic, Pure Go `pkg/fingerprint`)**:
  - Strips ISO timestamps, UUIDs, ephemeral ports, memory addresses, dynamic React/Playwright IDs, and ANSI color codes.
  - Hashes `(error_type, normalized_message_template, top_3_to_5_app_stack_frames, failed_locator_or_step)`.
  - Runs in <1ms during CI ingestion with zero external API calls.
- **Stage 2 (Asynchronous River Job — Semantic Drift Triage Only)**:
  - Runs **only on fingerprint miss** for an already-quarantined spec, so CI latency is never impacted and LLM costs stay tiny.
  - **Strict Liability & Scope Boundary**: Stage 2 answers *only* **"Does this unrecognized failure look like the same quarantined failure (minor phrasing/stack shift), or a different failure?"** It produces structured JSON: `{ verdict: "SAME_FAILURE_SIGNATURE" | "NEW_FAILURE_SIGNATURE" | "UNCERTAIN", confidence: 0.0-1.0, diff_summary: "..." }`. The platform intentionally does **not** decide whether a failure is a "true product regression" vs. a flake/env issue—deep root-cause diagnosis belongs exclusively to the tenant (human engineers or the tenant's custom diagnostic tooling/agents) who have full context into their codebase, telemetry, and business logic.
  - **Provider-Agnostic Go Interfaces (`internal/drift`)**: All LLM and embedding calls sit behind two minimal interfaces (`DriftJudge.Classify(ctx, DriftInput)` and `Embedder.Embed(ctx, text)`). Default implementation uses **Gemini** (`google.golang.org/genai`, Flash-tier structured JSON + large context for verbose Playwright logs), while remaining trivially swappable for Anthropic, OpenAI, local Ollama/vLLM, or future per-tenant BYOK. Every stored vector records `embedding_model` so changing embedding models later can cleanly trigger a River backfill re-embed job.
- **PR-Diff Relevance Check (Before Agent Quarantine Proposals)**:
  - Compares the PR's changed files against the failing spec file and in-repo stack frames.
  - **Hard Guardrail**: If the PR modifies the failing spec or stack-trace source files, automated agent quarantine proposals are suppressed so deliberate product regressions aren't accidentally quarantined.

---

### 3. Deliberate Re-Run & Burn-In Orchestrator

```mermaid
sequenceDiagram
    participant River as River Periodic Scheduler & Workers (Go + Postgres)
    participant GH as GitHub Actions (quarantine-rerun.yml)
    participant QCTL as qctl Wrapper
    participant API as Go API Backend
    participant Drift as Fingerprint & Drift Engine
    participant Slack as Slack / Coding Agent

    River->>GH: workflow_dispatch (mode=HEARTBEAT | BURN_IN | DIAGNOSE, spec_list, repeat_count, ref=main)
    GH->>QCTL: Execute targeted Playwright specs (matrix shard)
    QCTL->>API: POST /api/v1/ingest/runs (run_type=quarantine_rerun, rerun_job_id)
    API->>Drift: Evaluate each result against QuarantineRecord

    alt Passed (meets recovery threshold)
        Drift->>River: Transactional Job: StartBurnInJob
        River->>GH: Trigger BURN_IN (10x parallel matrix runs)
        GH->>API: 10/10 Passed
        River->>Slack: Propose Unquarantine Card (1-click Approve)
    else Failed with KNOWN signature
        Drift->>API: Update last_confirmed_at heartbeat
    else Failed with NEW signature (Drift!)
        Drift->>River: Transactional Job: DriftClassifyJob -> AlertDriftJob
        River->>Slack: Alert Owner + Offer Dispatch Coding Agent
    end
```

1. **Heartbeat / Drift Probe** (Scheduled via River periodic job): Re-runs `skip`-mode quarantined specs (and stale `soft_fail` specs) on `main` to check whether they still fail for the known reason, drifted to a new failure, or started passing.
2. **Burn-In / Recovery Verification**: Triggered automatically when a spec passes `K` consecutive runs, a linked Fix PR merges, a linked Jira ticket closes, or a human clicks **"Test Recovery"**. Runs the spec `N` times (default `10x` parallel GHA matrix) before proposing unquarantine.
3. **Diagnostic / Reproduction Run**: Triggered on-demand by a human or external coding agent (via UI/API/MCP) with Playwright tracing (`--trace=on`) against a specific commit SHA or branch.

---

### 4. Event-Driven System & Unquarantine Engine (`River` on PostgreSQL)

Every state change executes inside `WithTenantTx(ctx, pool, ...)` and atomically:
1. Mutates the aggregate row (`test_specs`, `quarantine_records`, etc.).
2. Appends an immutable audit row to `domain_events` (for timeline history, analytics, and outbound webhooks).
3. Enqueues downstream **River** jobs via `riverClient.InsertTx(ctx, tx, jobArgs, opts)`.

If the transaction rolls back, **zero** events or jobs leak; if it commits, River guarantees at-least-once delivery with configurable retries and dead-letter visibility.

#### Core Domain Events & River Jobs

| Event / Job | Trigger | Downstream Actions |
| :--- | :--- | :--- |
| `spec.failure.ingested` | Any test failure received via `qctl`/plugin | Diff-relevance analysis; detects repeated cross-PR noise for Agent Quarantine Proposals. |
| `quarantine.proposed` | User or Agent submits proposal | Sends interactive Slack approval card + GitHub PR Check note. |
| `quarantine.activated` | Approved or direct 1-click quarantine | Invalidates manifest cache; enqueues async Jira creation (`SyncJiraTicketJob`); sets `sla_due_at`. |
| `quarantine.drift.detected` | Stage 2 confirms unseen failure root cause | Pauses recovery counters; alerts owner in Slack; comments on Jira; optionally dispatches Coding Agent webhook. |
| `quarantine.diagnosis.completed` | Human or Agent resolves drift | Appends alias signature (`QUARANTINED`), escalates regression (`REGRESSION_ESCALATED`), or links fix PR. |
| `quarantine.recovery.detected` | `K` consecutive passes, fix PR merge, or Jira Done | Enqueues `TriggerBurnInJob` (`N` parallel GHA matrix runs). |
| `quarantine.burnin.passed` | `N/N` burn-in runs succeed | Moves to `PROPOSED_UNQUARANTINE`; sends 1-click Slack/UI approval (or auto-unquarantines per policy). |
| `quarantine.unquarantined` | Spec returned to `HEALTHY` | Clears manifest cache; posts summary to Jira/Slack; records Mean-Time-To-Unquarantine (MTTU). |
| `quarantine.sla.breached` | River periodic SLA sweep detects `sla_due_at < now()` | Escalating Slack nudges (Owner → Team → EM); boosts priority for agent remediation queue. |
| `quarantine.spec.retired` | Spec unseen on `main` beyond TTL | Archives quarantine record; cleans up stale debt; comments on Jira. |

---

### 5. Tenant-Owned Diagnosis, Agentic Integration & HITL Governance

> [!NOTE]
> **Diagnosis Boundary (Platform Packages Evidence; Tenant Owns Root-Cause Judgment)**:
> The platform detects *drift* (when a quarantined spec fails differently than its known signature), packages evidence (normalized errors, run history, Playwright traces, and tenant-supplied `diagnostic_context` links), and orchestrates lifecycle state (`DRIFT_DETECTED` → `DIAGNOSING`). **Deep root-cause diagnosis—deciding whether a failure is a real product bug, an infra glitch, or a flaky test—is intentionally owned by the tenant** (via human engineers or the tenant's own custom diagnostic tooling/coding agents plugged into `/mcp` and outbound webhooks). The platform never assumes liability for diagnosing tenant business/application failures without access to their internal observability and source code (though we can later publish optional documentation/blueprints helping tenants build their own internal diagnostic tools against our MCP/webhook contracts).

1. **Built-In Drift Triage & Proposal Worker (River Worker)**: Proposes quarantines for repeated cross-PR noise (with PR-diff overlap evidence) and runs Stage 2 drift similarity checks (`SAME_FAILURE_SIGNATURE` vs. `NEW_FAILURE_SIGNATURE`). **Never self-approves and never unilaterally declares a product regression.**
2. **Tenant-Scoped Go MCP Server (`/mcp`)**: Allows the tenant's own custom diagnostic tooling and external coding agents (Antigravity, Claude Code, Cursor, Devin, internal triage bots) to pull evidence and submit tenant-owned diagnosis findings using scoped org/repo agent tokens:
   - Resources: `quarantine://repos/{repo}/active`, `quarantine://records/{id}/bundle` (logs, normalized stacks, presigned Playwright trace URLs, tenant `diagnostic_context` links, drift history).
   - Tools: `propose_quarantine`, `submit_drift_diagnosis`, `trigger_diagnostic_rerun`, `link_remediation_pr`, `request_unquarantine`.
3. **Signed Outbound Webhooks**: HMAC-SHA256 webhooks fire on `quarantine.drift.detected`, `quarantine.sla.breached`, or **"Dispatch Agent"** button clicks, issuing a short-lived token scoped strictly to that `(org_id, quarantine_record_id)`.
4. **Hard Governance Invariant**: Every `actor_type = 'agent'` principal lacks direct `quarantine:approve` permissions. Transitions into `QUARANTINED` or `HEALTHY` via agent actions **always** require an `approval_requests` row signed off by a human (`actor_type = 'user'`) unless an org admin explicitly enables opt-in auto-unquarantine after burn-in.

---

### 6. Low-Friction Integrations (Per-Tenant GitHub, Slack, Jira)

- **GitHub App**: Per-org installation; single sticky Check Run (`Quarantine Guard`) + optional single updated-in-place PR comment with 1-click quarantine deep links and `/quarantine` comment command; automatic `CODEOWNERS` → `git blame` ownership lookup.
- **Slack App**: Per-org OAuth workspace; Block Kit interactive approval cards (`[Approve Soft-Fail]` `[Approve Skip]` `[Reject]`), drift triage cards (`[Claim]` `[Dispatch Agent]` `[Append Known Flake]`), burn-in approval cards, and batched weekly team digests.
- **Jira Adapter**: Per-org site & configurable JSON field-mapping templates; non-blocking River worker with idempotent 1-ticket-per-quarantine deduplication, graceful fallback if custom fields fail validation, and safe inbound webhook (closing Jira triggers **Burn-In**, never blind unquarantine).

---

## Multi-Tenant Core Data Model

Every tenant-scoped table carries `org_id` and enforces PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`).

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ ORG_MEMBERSHIPS : has_users
    ORGANIZATIONS ||--o{ API_KEYS : issues
    ORGANIZATIONS ||--o{ REPOSITORIES : owns
    ORGANIZATIONS ||--o{ INTEGRATION_CONFIGS : configures
    REPOSITORIES ||--o{ TEST_SPECS : contains
    TEST_SPECS ||--o{ QUARANTINE_RECORDS : has_history
    TEST_SPECS ||--o{ TEST_RUN_RESULTS : produces
    QUARANTINE_RECORDS ||--o{ FAILURE_SIGNATURES : expects
    QUARANTINE_RECORDS ||--o{ DRIFT_INCIDENTS : detects
    QUARANTINE_RECORDS ||--o{ APPROVAL_REQUESTS : requires
    QUARANTINE_RECORDS ||--o{ RERUN_JOBS : triggers
    QUARANTINE_RECORDS ||--o{ EXTERNAL_TICKETS : links
    TEST_RUNS ||--o{ TEST_RUN_RESULTS : contains
    ORGANIZATIONS ||--o{ DOMAIN_EVENTS : audits

    ORGANIZATIONS {
        uuid id PK
        string slug UK
        string name
        string external_auth_org_id UK
        jsonb plan_limits
        timestamp created_at
    }
    ORG_MEMBERSHIPS {
        uuid id PK
        uuid org_id FK
        string external_user_id
        string role
        timestamp created_at
    }
    API_KEYS {
        uuid id PK
        uuid org_id FK
        uuid repo_id FK
        string key_prefix
        string key_hash UK
        string actor_type
        string[] scopes
        timestamp last_used_at
        timestamp revoked_at
    }
    INTEGRATION_CONFIGS {
        uuid id PK
        uuid org_id FK
        string provider
        string external_tenant_id
        bytea encrypted_credentials
        jsonb field_mappings
        timestamp updated_at
    }
    REPOSITORIES {
        uuid id PK
        uuid org_id FK
        string github_full_name
        bigint github_installation_id
        jsonb policy_config
        timestamp created_at
    }
    TEST_SPECS {
        uuid id PK
        uuid org_id FK
        uuid repo_id FK
        string test_key UK
        string suite
        string file_path
        string canonical_name
        string variant_key
        string owner_team
        string current_state
        timestamp last_seen_at
    }
    QUARANTINE_RECORDS {
        uuid id PK
        uuid org_id FK
        uuid test_spec_id FK
        string status
        string enforcement_mode
        text reason_summary
        string owner_handle
        string created_by_actor
        string approved_by_user
        int masked_ci_hits
        timestamp sla_due_at
        timestamp quarantined_at
        timestamp resolved_at
    }
    FAILURE_SIGNATURES {
        uuid id PK
        uuid org_id FK
        uuid quarantine_record_id FK
        string structural_hash
        string error_type
        text normalized_message
        jsonb stack_anchor
        vector embedding_1536
        string embedding_model
        boolean is_primary
        timestamp created_at
    }
    DRIFT_INCIDENTS {
        uuid id PK
        uuid org_id FK
        uuid quarantine_record_id FK
        uuid trigger_result_id FK
        string observed_hash
        string llm_verdict
        float confidence
        text explanation
        string diagnosis_status
        string assigned_actor
        string resolution_action
        timestamp created_at
    }
    TEST_RUNS {
        uuid id PK
        uuid org_id FK
        uuid repo_id FK
        string run_type
        string github_run_id
        string branch
        string commit_sha
        int pr_number
        string manifest_version
        string ci_verdict
        jsonb resolved_policy
        timestamp created_at
    }
    TEST_RUN_RESULTS {
        uuid id PK
        uuid org_id FK
        uuid test_run_id FK
        uuid test_spec_id FK
        string raw_outcome
        string effective_outcome
        string structural_hash
        text error_message
        text stack_trace
        jsonb artifact_urls
        jsonb diagnostic_context
        int duration_ms
    }
    APPROVAL_REQUESTS {
        uuid id PK
        uuid org_id FK
        uuid quarantine_record_id FK
        string request_type
        string proposed_by_actor
        jsonb evidence_payload
        string decision
        string decided_by_user
        string decision_surface
        timestamp decided_at
    }
    RERUN_JOBS {
        uuid id PK
        uuid org_id FK
        uuid quarantine_record_id FK
        string mode
        int target_iterations
        int passed_iterations
        int failed_iterations
        string github_workflow_run_id
        string status
        timestamp created_at
    }
    EXTERNAL_TICKETS {
        uuid id PK
        uuid org_id FK
        uuid quarantine_record_id FK
        string provider
        string external_key
        string external_url
        string sync_status
        timestamp last_synced_at
    }
    DOMAIN_EVENTS {
        bigserial seq PK
        uuid org_id FK
        uuid event_id UK
        string event_type
        uuid aggregate_id
        jsonb payload
        timestamp occurred_at
    }
```

### Indexing & Scale Considerations
- **Composite Tenant-First Indexes**: Every secondary index leads with `org_id` (e.g., `(org_id, repo_id, current_state)` and `(org_id, sla_due_at)`) so PostgreSQL index scans stay tightly partitioned per tenant.
- **Hot Path (`GET /api/v1/repos/{id}/quarantine-manifest`)**: Partial index `WHERE current_state IN ('QUARANTINED', 'DRIFT_DETECTED', 'DIAGNOSING', 'CANDIDATE_RECOVERY', 'PROPOSED_UNQUARANTINE')` + ETag / in-process TTL cache keyed by `(org_id, repo_id)` → **< 15ms p99** in Go.
- **Vector Search**: `HNSW` index on `failure_signatures(embedding_1536)` filtered by `(org_id, quarantine_record_id)`.
- **High-Volume Results**: Monthly range partitioning on `test_run_results(created_at)` with configurable tenant retention.

---

## REST API & Web Application Feature Set

### Go REST API Surface (`/api/v1`, OpenAPI 3.1 Contract-First)
- **Tenancy & Admin**: `GET/POST /orgs/current`, `GET/POST/DELETE /api-keys`, `GET/PUT /integrations/{provider}`
- **CI / Ingestion**: `GET /repos/{repo_id}/quarantine-manifest`, `GET /repos/{repo_id}/effective-policy`, `POST /ingest/runs`, `POST /artifacts/presign`
- **Quarantine Lifecycle**: `GET/POST /quarantines`, `GET/PATCH /quarantines/{id}`, `POST /quarantines/{id}/approvals/{approval_id}`, `POST /quarantines/{id}/reruns`, `POST /quarantines/{id}/drift/{incident_id}/resolve`
- **Webhooks**: `POST /webhooks/github`, `POST /webhooks/slack/interactions`, `POST /webhooks/jira`
- **Agent MCP Endpoint**: `/mcp` (Streamable HTTP / SSE MCP server authenticated via scoped agent API keys)

### Next.js Web Application Views
1. **Org Switcher & Tenant Onboarding**: Create/switch organizations, install GitHub App, mint repo-scoped CI API keys (`qctl`), copy-paste 6-line GitHub Actions Playwright snippet.
2. **Executive & Team Health Dashboard**: CI builds unblocked (noise saved), active quarantine debt vs. budget, Mean-Time-To-Unquarantine (MTTU), SLA breach heatmap.
3. **Quarantine Queue**: Filterable by repo, suite, Playwright project, owner, state (`DRIFT_DETECTED` pinned at top), `soft_fail`/`skip` toggle, SLA countdown, quick actions.
4. **Spec Detail & Failure Timeline**: Run-by-run strip (Pass / Known Fail / Drift Fail), attached failure signatures, Playwright trace/screenshot viewer, linked PRs & Jira ticket.
5. **Drift Diagnosis Workbench**: Side-by-side diff of Baseline Signature vs. New Observed Failure, Stage 2 similarity summary, tenant-supplied `diagnostic_context` links (e.g., Datadog/Sentry/trace URLs), and 1-click resolution (*Append Signature*, *Escalate Regression*, *Link Fix PR*, *Dispatch Tenant Tool/Agent*).
6. **Approvals Inbox**: Unified HITL queue for Agent Quarantine Proposals (with PR diff-overlap proof) and Burn-In Unquarantine Proposals.
7. **Policy & Integrations Settings**: Layered policy inspector (showing effective values, source layer, and diff vs. platform defaults), per-repo budgets, SLA tiers, heartbeat cron cadence, burn-in iteration count, `quarantine.yaml` sync status, Slack routing, Jira JSON field-mapping tester, and agent webhook keys.

---

## Human-in-the-Loop Engineering Protocol ("Train the Human" & Session Isolation)

To ensure you never have to remember process discipline manually—and to keep every future LLM session focused, consistent, and regression-free—the repository enforces isolation and verification automatically through three files:
- **`AGENTS.md` (Auto-Loaded Workspace Rule)**: Automatically read at the start of every session in this repository. Enforces **one vertical slice per session** (`1A`–`4C`), schema/contract-first + `testcontainers-go` test-first execution, hard stops on invariant violations, and a mandatory end-of-session **"Train the Human" debrief**.
- **`docs/invariants.md`**: The 22 non-negotiable architectural guardrails checked at the start and end of every session.
- **`docs/sessions/PROGRESS.md`**: The vertical-slice checklist (`1A`–`4C`) and handoff ledger so every fresh session knows exactly what was completed, any discovered gotchas, and which single slice comes next.
- **`docs/adr/NNN-*.md`**: One-page Architecture Decision Records written at the end of each phase capturing *why* we chose each pattern and what alternatives we rejected.

---

## Proposed Repository Structure & Phased Roadmap

```text
quarantine-platform/
├── apps/
│   ├── api/                      # Go 1.23+ backend (chi, pgx/v5, sqlc, River, MCP server)
│   │   ├── cmd/server/           # API + River worker entrypoint
│   │   ├── internal/
│   │   │   ├── tenant/           # Auth middleware, TenantContext, WithTenantTx (RLS)
│   │   │   ├── quarantine/       # State machine, services, River workers
│   │   │   ├── drift/            # Stage 2 pgvector + LLM drift judge
│   │   │   ├── integrations/     # GitHub App, Slack, Jira adapters
│   │   │   ├── mcp/              # Tenant-scoped MCP server
│   │   │   └── db/               # goose migrations + sqlc generated queries
│   │   └── test/integration/     # testcontainers-go + httptest full-stack API tests
│   └── web/                      # Next.js (App Router, TS, Tailwind, TanStack Query, Clerk)
├── pkg/                          # Shared pure Go packages
│   ├── fingerprint/              # Stage 1 normalizer & structural hashing (authoritative on server)
│   ├── report/                   # Normalized TestExecutionReport + Playwright/JUnit parsers (shared by api & qctl)
│   └── api/                      # OpenAPI spec & generated Go types
├── packages/
│   ├── qctl/                     # Go CLI wrapper binary
│   ├── gha-action/               # GitHub Action wrapping qctl
│   └── playwright-reporter/      # Tier 1 @quarantine/playwright-reporter plugin (TS)
├── infra/
│   ├── docker-compose.yml        # Postgres 16 (pgvector) + MinIO (local S3)
│   └── workflows/                # Reusable .github/workflows/quarantine-rerun.yml template
├── AGENTS.md                     # Auto-loaded session isolation, test-first & Train-the-Human rules
└── docs/
    ├── architecture.md           # This system design & feature specification
    ├── invariants.md             # Non-negotiable architectural guardrails
    ├── sessions/
    │   └── PROGRESS.md           # Vertical slice tracker (1A-4C) & session handoff ledger
    └── adr/                      # Phase-by-phase Architecture Decision Records
```

---

### Phase 1 — Multi-Tenant Foundation, Go API + Integration Tests & Playwright Tier 0
**Build Deliverables:**
- Monorepo setup (`apps/api`, `apps/web`, `pkg/`, `packages/qctl`, `infra/docker-compose.yml` with Postgres 16 `pgvector`).
- Multi-tenant schema (`organizations`, `org_memberships`, `api_keys`, `repositories`, `test_specs`, `quarantine_records`, `failure_signatures`, `test_runs`, `test_run_results`, `domain_events`) with **`FORCE ROW LEVEL SECURITY`** enforced on `app_user`.
- Go API (`chi` + `pgx/v5` + `sqlc` + `WithTenantTx`) covering skip manifest fetch, authoritative run ingestion (`ci_verdict` + `resolved_policy` provenance snapshot + server-side `test_key` & Stage 1 `pkg/fingerprint`), effective-policy inspection, and 1-click quarantine.
- **`testcontainers-go` + `httptest` Integration Test Harness**: Real Postgres container tests verifying multi-tenant RLS isolation, state transitions, and ingestion verdicts.
- `qctl` Go CLI + GitHub Action with **Playwright JSON** & **JUnit XML** parsers and `soft_fail` exit-code masking + GitHub App Check Run annotations.
- Next.js Web UI: Clerk org auth, API key setup, Quarantine Queue, and Spec Detail view.

> [!IMPORTANT]
> **Phase 1 — "Train the Human" Checkpoint**
> - **Fundamentals to Master**:
>   1. *PostgreSQL RLS & Transaction Scoping*: How `SET LOCAL app.current_org_id` works inside `pgx.Tx` with connection pooling (`pgxpool`), and why `SET` (session-level) instead of `SET LOCAL` (tx-level) causes catastrophic cross-tenant leaks across pooled connections!
>   2. *Go API Integration Testing*: Structuring `testcontainers-go` + `httptest.NewServer` with real migrations, isolated test transactions/schemas, and table-driven HTTP contract assertions.
>   3. *`sqlc` & Compile-Time SQL Safety*: How `sqlc` turns raw SQL into typed Go structs so schema drift breaks at `go test` compile time rather than in production.
>   4. *Canonical Test Identity & Playwright JSON Parsing*: Why `test_key` hashes file + describe + title + browser project instead of line numbers.
> - **LLM Red Flags — Stop the Session Immediately If You See**:
>   - The agent connects to Postgres as `postgres` (superuser) in app/test code or disables/removes `FORCE ROW LEVEL SECURITY` to "fix a failing permission test".
>   - The agent uses session-level `SET app.current_org_id` instead of transaction-local `set_config(..., true)`.
>   - The agent replaces `testcontainers-go` Postgres tests with mocked Go database interfaces (`gomock`/fake structs) to avoid debugging SQL or RLS.
>   - `qctl` fails *closed* (blocks CI with non-zero exit) when the Quarantine API times out or returns 5xx, OR decides quarantine/exit-code masking from a local cache instead of obeying `POST /api/v1/ingest/runs`'s authoritative `ci_verdict`.
>   - The backend trusts client-supplied `test_key` or `structural_hash` values instead of computing them authoritatively server-side, OR evaluates custom repo policy without recording resolved-policy provenance on `test_runs` / `domain_events`.
> - **Hands-On Verification Ritual (15 min)**:
>   - Deliberately write a raw SQL query inside a test *without* a `WHERE org_id = ...` clause under Tenant A's `WithTenantTx` and watch PostgreSQL RLS return 0 rows from Tenant B.
>   - Update `docs/invariants.md` and write `docs/adr/001-multitenant-rls-and-go-stack.md` before moving to Phase 2.

---

### Phase 2 — River Orchestration, Stage 2 Drift Detection, Playwright Tier 1 Plugin & Integrations
**Build Deliverables:**
- Integrate **River** (Postgres-native transactional job queue & periodic scheduler) into `apps/api` using the existing `pgx/v5` pool.
- Deliberate GitHub Actions re-run orchestration (`workflow_dispatch` for Heartbeat, Burn-In, and Diagnostic runs) + reusable `quarantine-rerun.yml`.
- Stage 2 Async Drift Engine (`DriftClassifyJob` using `pgvector` + structured LLM judge) + Next.js **Drift Diagnosis Workbench**.
- Tier 1 **`@quarantine/playwright-reporter`** plugin supporting runtime `skip` mode and presigned S3/R2 upload of Playwright `trace.zip` and screenshots.
- Per-tenant **Slack App** (interactive approval & drift cards) and resilient async **Jira Adapter** (River worker + field-mapping fallback + inbound webhook → Burn-In).

> [!IMPORTANT]
> **Phase 2 — "Train the Human" Checkpoint**
> - **Fundamentals to Master**:
>   1. *Transactional Outbox with River*: Why `riverClient.InsertTx(ctx, tx, ...)` inside the same Postgres transaction eliminates the "DB saved, message lost" dual-write bug—and how idempotency keys prevent duplicate Jira tickets on job retries.
>   2. *Async Drift Pipeline Separation*: Why Stage 1 fingerprinting is synchronous/free in CI ingestion while Stage 2 (`pgvector` + LLM) runs strictly asynchronously in River workers.
>   3. *Playwright Reporter Lifecycle*: How Playwright's `onBegin` / `onTestEnd` / `onEnd` hooks work and how test skipping & attachment capture integrate cleanly without breaking sharding or retries.
>   4. *Webhook Security & Tenant Resolution*: HMAC signature verification (raw body bytes before JSON unmarshaling) + mapping external IDs (`github_installation_id`, `slack_team_id`) to `org_id`.
> - **LLM Red Flags — Stop the Session Immediately If You See**:
>   - The agent makes synchronous HTTP calls to Jira, Slack, GitHub, or an LLM *inside* the `POST /api/v1/ingest/runs` request handler or inside an open Postgres DB transaction.
>   - A River worker executes DB queries without reading `job.Args.OrgID` and entering `WithTenantTx`.
>   - A Jira "Done" webhook transitions a spec directly to `HEALTHY` instead of enqueuing a Burn-In verification job.
>   - Webhook handlers skip raw-body HMAC verification or accept `org_id` directly from an untrusted webhook payload header.
> - **Hands-On Verification Ritual (15 min)**:
>   - Run a `testcontainers-go` integration test that kills a stub Jira server (HTTP 500), verifies `POST /quarantines` still succeeds in <100ms, then restarts the stub server and watches River retry and create exactly 1 ticket.
>   - Record `docs/adr/002-river-transactional-jobs-and-drift-engine.md`.

---

### Phase 3 — Event-Driven Unquarantine Engine, Ownership Routing & Analytics
**Build Deliverables:**
- Automated `CODEOWNERS` + `git blame` ownership resolver and per-repo policy engine (quarantine caps/budgets, SLA tiers, opt-in auto-unquarantine).
- River periodic SLA timer sweeps (`sla_due_at` escalation: Owner → Team → EM) and stale-spec auto-retirement (`RETIRED`).
- Git rename detector (`git diff --find-renames`) migrating `test_key` bindings on PR merges.
- PR-merge → automatic Burn-In verification loop + Executive & Team Analytics Dashboard (CI noise saved, MTTU, team debt trends).
- Additional `qctl` parsers for broader org adoption (`ctrf`, `go-test-json`, `xcresult`).

> [!IMPORTANT]
> **Phase 3 — "Train the Human" Checkpoint**
> - **Fundamentals to Master**:
>   1. *Idempotent Periodic Sweeps*: How River's periodic jobs + state-guarded SQL updates (`WHERE sla_notified_tier < $1`) guarantee an SLA alert fires exactly once even across multiple Go API replicas.
>   2. *State Machine Integrity*: Understanding every valid edge in the Quarantine State Machine and why all transitions must pass through a single Go domain transition function (never ad-hoc `UPDATE quarantine_records SET status = ...` scattered across handlers).
>   3. *Multi-Tenant Analytics & Partitioning*: Why aggregate dashboards query pre-computed/indexed summaries or partitioned `test_run_results` scoped by `org_id` rather than full-table scans.
> - **LLM Red Flags — Stop the Session Immediately If You See**:
>   - The agent bypasses the centralized state machine transition method and writes raw `UPDATE ... SET status = ...` queries in handlers or workers.
>   - Periodic sweep jobs query across all tenants without setting per-tenant RLS context (or silently fail because `app.current_org_id` isn't set).
>   - Spec retirement deletes historical `quarantine_records` instead of transitioning to `RETIRED` (destroying audit & MTTU history).
> - **Hands-On Verification Ritual (15 min)**:
>   - Review the Go table-driven state machine test matrix verifying every *invalid* transition (e.g., `HEALTHY -> PROPOSED_UNQUARANTINE`) returns a typed domain error.
>   - Record `docs/adr/003-state-machine-and-sla-automation.md`.

---

### Phase 4 — Agentic Ecosystem, Go MCP Server & HITL Governance
**Build Deliverables:**
- PR-diff relevance classifier (file overlap + stack overlap + semantic check) + built-in Agent Quarantine Proposal River worker (strictly creating `PROPOSED_QUARANTINE` + `approval_requests`).
- Tenant-scoped **Go MCP Server (`/mcp`)** exposing active quarantine resources, diagnostic bundles (with presigned Playwright trace links), and remediation tools (`propose_quarantine`, `submit_drift_diagnosis`, `trigger_diagnostic_rerun`, `link_remediation_pr`, `request_unquarantine`).
- Signed outbound webhooks with short-lived, single-record-scoped agent bearer tokens for dispatching external coding agents on `DRIFT_DETECTED` and SLA breaches.
- Next.js **Approvals Inbox** with diff-overlap evidence and full human/agent audit trail.

> [!IMPORTANT]
> **Phase 4 — "Train the Human" Checkpoint**
> - **Fundamentals to Master**:
>   1. *Least-Privilege Agent Authorization*: How scoped tokens (`actor_type = 'agent'`, restricted to a single `(org_id, quarantine_record_id)`) prevent a runaway or prompt-injected coding agent from mutating unrelated specs or approving its own proposals.
>   2. *MCP Protocol Internals in Go*: Understanding MCP Resources (read-only context) vs. Tools (validated state-changing actions) and how MCP handlers reuse the exact same Go service layer + `WithTenantTx` RLS checks as REST handlers.
>   3. *Prompt Injection & Guardrail Boundaries*: Why untrusted CI log strings (which could contain adversarial text inside a test failure message) are strictly isolated from agent authorization decisions—permissions are enforced in Go code and Postgres, never by LLM prompt instructions.
> - **LLM Red Flags — Stop the Session Immediately If You See**:
>   - An MCP tool handler calls SQL queries directly instead of routing through the validated domain service + RBAC/HITL guardrails.
>   - An agent token is granted `quarantine:approve` or wildcard repo/org access.
>   - The PR-diff relevance check trusts the LLM alone without enforcing the deterministic hard guardrail when the PR modifies the failing spec or stack-trace files.
> - **Hands-On Verification Ritual (15 min)**:
>   - Run a Go integration test where an `actor_type = 'agent'` API key attempts to call `POST /quarantines/{id}/approvals/{approval_id}` or access another org's MCP resource and verify it fails closed with `403 Forbidden`.
>   - Record `docs/adr/004-agent-governance-and-mcp.md`.

---

## Verification Plan (For Future Implementation Sessions)

### Automated Go Integration & Unit Tests (Primary Quality Bar)
- **Go API Integration Suite (`apps/api/test/integration`)**:
  - `go test -v -race ./test/integration/...` using **`testcontainers-go`** (`pgvector/pgvector:pg16`) + `httptest.NewServer`.
  - Mandatory test categories in every PR:
    1. **Cross-Tenant RLS Isolation Tests**: Seed Org A and Org B; assert every endpoint & River job enforces strict isolation.
    2. **State Machine & Transactional Outbox Tests**: Verify state updates + River job inserts commit/rollback atomically.
    3. **Webhook & Integration Stub Tests**: Full round-trip tests against local `httptest` GitHub/Slack/Jira stubs (including HMAC verification and Jira 500 retry/fallback).
    4. **Agent Governance Tests**: Assert agent principals cannot self-approve or cross tenant/record boundaries.
- **Shared Go Packages & CLI (`pkg/...`, `packages/qctl`)**:
  - `go test -v -race ./pkg/... ./packages/qctl/...` against golden Playwright JSON and JUnit XML fixtures, verifying deterministic `test_key` stability, fingerprint normalization, exit-code masking, and fail-open behavior on API timeout.
- **Frontend & Playwright Plugin (`apps/web`, `packages/playwright-reporter`)**:
  - Vitest unit tests + Playwright E2E tests running against a live local Go API + Postgres container.

### End-to-End Pilot Verification (Live Sandbox Repo)
- Pilot against a real GitHub repository running Playwright in GitHub Actions:
  1. Introduce flaky Playwright spec → fails PR → 1-click quarantine → re-run PR passes green via `soft_fail` with annotated Check Run.
  2. Mutate spec to fail with a *different* assertion → `DRIFT_DETECTED` → Slack alert + Drift Workbench resolution.
  3. Toggle spec to `skip` via `@quarantine/playwright-reporter` → PR skips spec → nightly Heartbeat re-run still executes it on `main`.
  4. Merge fix PR → automatic 10x Burn-In matrix passes → Slack 1-click Unquarantine → spec returns to `HEALTHY`.
