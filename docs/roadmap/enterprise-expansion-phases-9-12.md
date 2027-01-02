# Enterprise Expansion Roadmap — Phases 9–12

> **Status**: Draft planning blueprint (**under review** — awaiting additional ideation notes before PR sign-off; **do not implement yet**).
> **Origin**: Post-Phase 8 (`8A`–`8C` + ADR 007) enterprise readiness & onboarding audit.
> **Invariant Alignment**: Every slice preserves `docs/invariants.md` (#1–#28), including `FORCE ROW LEVEL SECURITY`, non-superuser `app_user`, server-authoritative identity/fingerprinting/verdicts, fail-open CI safety, zero sync external calls on CI ingestion, tenant-AAD secret encryption, SSRF/redirect blocking, and human-in-the-loop agent governance.

---

## 1. Strategic Sequencing & Rationale

Through Phase 8, the platform has a hardened multi-tenant core, full 9-state quarantine lifecycle, 2-stage drift detection, configurable evidence-based autonomy + Shadow Mode, `/mcp` v2 + AI/MCP FinOps telemetry, redesigned control plane & triage UI, interactive GitHub App Check Runs, production containers/CI/CD, and Tier 1 adapters for Playwright, Vitest, and Pytest.

To graduate from **design-partner pilot ready** to **broad multi-language enterprise GA**, Phases 9–12 follow a deliberate sequence:

1. **Phase 9 — Multi-Language Ecosystem (`RSpec`, `Go`, `Rust`, `Java`, `C#`)**: Expand test runner coverage across major backend/polyglot enterprise stacks using server-side Stage 1 fingerprinting, `pkg/report` parsers, and universal `qctl` discovery-time `skip` mode (avoiding unnecessary SDK fragmentation across 6+ package registries).
2. **Phase 10 — Observability, Telemetry & Audit Logs**: Close enterprise security/SRE review checklists with an org-wide Audit Log Explorer & SIEM export, full platform RED/River/OTel observability + Grafana dashboards, per-org rate limiting, API key expiration, and data-retention telemetry.
3. **Phase 11 — Slack & Collaboration Ecosystem**: Build on the existing Phase `2D` Slack backend (`apps/api/internal/integrations/slack/`) with 1-click Slack OAuth v2 install, live workspace validation, `CODEOWNERS`-aware channel/DM routing, threaded lifecycle cards, slash commands, and optional PagerDuty/MS Teams/Linear escalation hooks.
4. **Phase 12 — Rethinking Onboarding ("Easing Teams In")**: Dedicate an entire phase—once the full language, observability, and collaboration surface is in place—to making Day-1 adoption effortless for a brand-new user with zero tribal knowledge (GitHub App OAuth install + live repo picker, stack auto-detection, secretless GitHub Actions OIDC, progressive disclosure, plain-English UX, and interactive first-run simulation).

---

## 2. Phase 9 — Multi-Language Ecosystem (`RSpec`, `Go`, `Rust`, `Java`, `C#`)

### Current Baseline
- **Existing Tier 0 Parsers (`pkg/report/`)**: `playwright-json`, `junit` (covers basic Maven/Gradle/NUnit JUnit XML), `ctrf`, `go-test-json`, `xcresult`.
- **Existing Tier 1 Native Plugins**: `@quarantine/playwright-reporter`, `@quarantine/vitest-reporter`, `pytest-quarantine`.
- **Existing Stage 1 Fingerprinting (`pkg/fingerprint/stage1.go`)**: JS/TS (Playwright/Vitest), Python/Pytest, and generic `file:line` fallback.
- **Known Gap from `5B`**: `ResolveQuarantineOwnership` does not yet apply GitHub integration `path_prefixes` when mapping runner-relative spec paths to repo paths.

### Architectural Principle: Universal `qctl` First, Native SDKs Selectively
Maintaining 8 separate native language SDKs across npm, PyPI, RubyGems, Maven Central, NuGet, and crates.io creates steep ongoing maintenance cost. Instead:
- Put **parsing and Stage 1 fingerprinting** in Go (`pkg/report` + `pkg/fingerprint`) so every language immediately inherits server-authoritative identity and <1ms fingerprinting (Invariant #6).
- Teach **`qctl`** to translate server-issued `/quarantine-manifest` directives into each runner's native discovery-time exclusion flags (zero local state, exact `skipped_by_manifest` + `manifest_version` reporting, strict 3s fail-open per Invariants #6 & #11).
- Build **native Tier 1 plugins** selectively only where in-process artifact capture or richer runtime hooks add clear value.

### Vertical Slices

#### Slice `9A` — Cross-Language Stage 1 Fingerprinting, Report Parsers & Ownership `path_prefixes`
- **New `pkg/report` Parsers** (feeding the same normalized `TestExecutionReport` struct):
  - **`rspec-json`**: Parses RSpec's native `--format json` (`examples[]`, `file_path`, `full_description`, `exception.class`/`message`/`backtrace`, `pending_message`).
  - **`trx`**: Parses .NET / C# Visual Studio Test Results (`dotnet test --logger trx`) for xUnit, NUnit, and MSTest suites (`UnitTestResult`, `ErrorInfo/Message`, `ErrorInfo/StackTrace`, class/method identity).
  - **`rust-nextest` / `cargo-test-json`**: Parses `cargo-nextest` JUnit/libtest JSON and `cargo test` JSON event streams (`type: "test"`, `event: "failed"`, `stdout` panic extraction).
- **Server-Side Stage 1 Fingerprinting (`pkg/fingerprint/stage1.go`)**:
  - **Ruby / RSpec**: Parse `path.rb:N:in 'method'` frames; filter `/gems/`, `/ruby/`, `rspec-core`, `rspec-expectations`; extract Ruby exception class names (`RSpec::Expectations::ExpectationNotMetError`, `NoMethodError`, etc.).
  - **Go**: Parse Go stack/panic traces (`func(...)` + `\t/path/file_test.go:N +0x...`); filter `testing.tRunner`, `runtime/`, `/pkg/mod/`; normalize goroutine IDs and hex pointers.
  - **Rust**: Parse `thread '...' panicked at path/file.rs:N:M` and backtrace frames; filter `std::`, `core::`, `test::`, `tokio::`, `/cargo/registry/`; extract panic/assertion error types.
  - **Java**: Parse `at com.pkg.Class.method(File.java:N)` frames; filter `org.junit.`, `java.base/`, `java.lang.`, `jdk.internal.`, `sun.reflect.`, `org.apache.maven.surefire.`; extract exception classes (`AssertionError`, `NullPointerException`, etc.).
  - **C# / .NET**: Parse `at Namespace.Type.Method(...) in C:\repo\File.cs:line N` (POSIX & Windows paths); filter `System.`, `Microsoft.TestPlatform.`, `Xunit.`, `NUnit.`, `Microsoft.VisualStudio.TestTools.`; extract exception classes.
  - **Strict Backwards-Compatibility**: Preserve 100% hash parity for existing Playwright, Vitest, Pytest, and Go test vectors; add cross-platform fixture matrices and Postgres RLS integration tests.
- **Ownership `path_prefixes` Fix**: Update `ResolveQuarantineOwnership` to consult configured GitHub `path_prefixes` when resolving `CODEOWNERS` / `git blame` for runner-relative spec paths (resolving the `5B` gotcha).

#### Slice `9B` — Universal `qctl` Multi-Runner Discovery-Time `skip` Mode
- Extend `packages/qctl` (`--skip-manifest=true`) with pluggable, runner-aware skip translators that convert the server-issued `/quarantine-manifest` into native exclusion arguments while preserving user-supplied test filters and reporting exact `skipped_by_manifest` + `manifest_version` back to `POST /api/v1/ingest/runs`:
  - **Go**: `go test -skip '^(TestFoo|TestBar/subtest)$'` (with safe regex escaping and command-line length guards).
  - **Rust**: `cargo nextest run -E 'not (test(=...) | test(=...))'` (and `cargo test -- --skip ...` fallback).
  - **C# / .NET**: `dotnet test --filter 'FullyQualifiedName!=Namespace.Class.TestMethod&...'`.
  - **Java**: Maven Surefire (`-Dtest=!Class#method,...` / excludesFile) and Gradle (`--tests` / generated init-script exclude filter).
  - **Ruby / RSpec**: Lightweight generated temporary exclude-filter `--require` hook (ephemeral per-run temp file deleted on exit, never persisted across runs per Invariant #6) so individual examples exclude cleanly without native `pending`/`skipped` clutter.
- Update `packages/gha-action/action.yml` inputs and `pkg/api/openapi.yaml` documentation for all newly supported report formats.
- Verify with hermetic integration tests (real runner invocations or deterministic runner harnesses + real Postgres RLS tests) proving `soft_fail`, discovery-time `skip`, and 3s fail-open parity.

#### Slice `9C` — Selective Native Tier 1 Plugins, Registry Publishing & Phase 9 Checkpoint
- Evaluate and ship focused native Tier 1 support where in-process evidence/hooks add disproportionate value (e.g., `rspec-quarantine` Ruby gem for Capybara screenshot/HTML artifact upload, and/or JUnit 5 `ExecutionCondition` extension).
- Add automated, SHA-pinned package publishing workflows (tag-triggered with provenance/OIDC where supported):
  - npm: `@quarantine/playwright-reporter`, `@quarantine/vitest-reporter`
  - PyPI: `pytest-quarantine`
  - Versioned GitHub Action release tags for `packages/gha-action`
- Author Phase 9 Checkpoint ADR (`docs/adr/008-multi-language-ecosystem-and-universal-skip.md`) and update `docs/invariants.md` with any newly learned rules.

---

## 3. Phase 10 — Observability, Telemetry & Audit Logs

### Current Baseline
- Immutable `domain_events` exist in Postgres (`FORCE RLS`, no `DELETE` for `app_user`), but there is no org-wide query/export API or Audit Log UI.
- Phase `6A` added AI/MCP FinOps tables (`llm_usage_events`, `mcp_tool_invocations`, `ai_waste_alerts`), optional OTLP/HTTP export for `gen_ai.*`/`mcp.*`, and fail-closed Prometheus `/metrics` (AI/MCP counters only).
- `router.go` has no per-org HTTP/ingest rate limiting, `api_keys` has no `expires_at`, and `test_run_results` / S3 artifacts have no automated retention policy.

### Vertical Slices

#### Slice `10A` — Org-Wide Audit Log Explorer & Compliance Export
- **Backend API (`GET /api/v1/audit-events` & `GET /api/v1/audit-events/export`)**:
  - Cursor-paginated, `FORCE RLS`-isolated query over `domain_events` (backed by `org_id`-leading composite indexes on `(org_id, created_at DESC, id DESC)` and `(org_id, event_type, created_at DESC)`).
  - Filterable by `event_type`, `actor_type`, `actor_id`, `repo_id`, `spec_id`, `quarantine_record_id`, `from`/`to` timestamps, and `decision_surface`.
  - Streaming CSV and NDJSON export endpoints with strict row/byte bounds and sanitized formula-injection protection for CSV cells (`=`, `+`, `-`, `@` prefix escaping).
  - Optional async **SIEM Webhook / S3 NDJSON Sink** via River worker (Invariant #23 HTTPS/SSRF/redirect blocking + tenant-AAD encrypted credentials + pre-egress secret scrubbing).
- **Web UI (`/settings?tab=audit` or top-level Governance → Audit Log)**:
  - Scannable tabular audit explorer with filter chips, expandable payload/policy-provenance inspection drawer, actor badges (`user` / `ci` / `agent` / `policy-engine` / `system`), and 1-click CSV/JSON export.

#### Slice `10B` — Full Platform Observability (RED Metrics, River, OTel Traces & Dashboards)
- **Expanded Fail-Closed Prometheus `/metrics`** (strictly low-cardinality — zero `org_id`, `repo_id`, or `spec_id` labels per Invariant #27):
  - HTTP RED metrics (`quarantine_http_requests_total`, `quarantine_http_request_duration_seconds` keyed by `chi` route pattern + method + status class).
  - CI Ingestion hot-path metrics (`quarantine_ingest_runs_total`, `quarantine_ingest_duration_seconds`, `quarantine_stage1_match_total`, `quarantine_ci_verdict_total`).
  - River queue health (`quarantine_river_jobs_completed_total`, `quarantine_river_jobs_failed_total`, `quarantine_river_job_duration_seconds`, queue depth/lag gauges).
  - Database pool health (`quarantine_db_pool_acquired_conns`, `quarantine_db_pool_idle_conns`, `quarantine_db_pool_acquire_duration_seconds`).
- **End-to-End OpenTelemetry Distributed Tracing**:
  - Propagate W3C `traceparent` across HTTP middleware → `WithTenantTx` → River job args/metadata → outbound integrations & LLM calls (reusing Invariant #23 safe OTLP exporter with PII/secret scrubbing).
- **Operator Observability Pack (`infra/observability/`)**:
  - Versioned Grafana dashboard JSONs (API & CI Ingest SLOs, River Worker Health, AI/MCP FinOps & Waste Alerts) and Prometheus alerting rules (5xx burn rate, `/readyz` down, ingest P99 > 1.5s, River dead-letter spikes, LLM circuit breaker open).

#### Slice `10C` — Multi-Tenant Rate Limits, API Key Lifecycle, Retention Telemetry & Phase 10 Checkpoint
- **Per-Tenant Rate Limiting & Noisy-Neighbor Protection**:
  - Configurable per-org / per-key token-bucket rate limits on `/api/v1/ingest/runs`, `/mcp`, `/api/v1/assistant/query`, and general API routes (`429 Too Many Requests` + `Retry-After` header), backed by low-cardinality Prometheus throttling counters.
- **API Key Expiration & Hygiene**:
  - Migration adding optional `expires_at TIMESTAMPTZ` to `api_keys` (enforced fail-closed inside `auth_lookup_api_key`), expiry picker & visual status badges in `APIKeysManager.tsx`, and periodic River warning events for keys expiring within 14 days.
- **Data Retention & Storage Lifecycle Telemetry**:
  - Org-configurable retention policies (e.g., prune raw `test_run_results` payloads / S3 failure artifacts older than `N` days while strictly preserving `quarantine_records`, `domain_events`, and daily analytics rollups per Invariant #10) via periodic River retention sweep + storage usage telemetry.
- Author Phase 10 Checkpoint ADR (`docs/adr/009-platform-observability-audit-compliance-and-quotas.md`).

---

## 4. Phase 11 — Slack & Collaboration Ecosystem (OAuth, Owner Routing & Live Validation)

### Current Baseline (Built in Slice `2D`)
- Per-tenant Slack Block Kit approval/drift/SLA cards (`apps/api/internal/integrations/slack/`), HMAC-SHA256 raw-body verification (`/api/v1/webhooks/slack/interactions[/{team_id}]`), River delivery workers, and manual token/secret configuration in `/settings?tab=integrations`.
- **What Is Missing**: 1-click OAuth install (no manual Slack app creation/token pasting), live Slack workspace validation, owner/team-specific channel & DM routing, threaded updates on existing cards, interactive slash commands, and additional enterprise notification channels.

### Vertical Slices

#### Slice `11A` — 1-Click Slack OAuth v2 Install & Live Workspace Validation
- **Slack OAuth v2 Flow**:
  - `GET /api/v1/integrations/slack/oauth/start` (human admin `repos:write` + `quarantine:approve`, signed short-lived CSRF `state` bound to `(org_id, user_id, nonce)`) → Slack OAuth consent → `GET /api/v1/integrations/slack/oauth/callback` exchanging code over SSRF/redirect-hardened HTTPS, encrypting `bot_token` with tenant+provider AAD (`<org_id>:slack`), binding `team_id`, and recording an immutable `domain_events` entry.
  - Add **"Connect Slack"** button, live channel picker (`conversations.list` scoped to joined/public channels), and **"Send Test Notification"** action in `/settings?tab=integrations`.
- **Live Slack Workspace Validation**:
  - Execute and document a live end-to-end Slack pilot (approval card → interactive Approve/Reject click → drift alert → SLA nudge) against a real Slack workspace, closing any live Block Kit or payload edge cases.

#### Slice `11B` — Owner-Aware Routing, Threaded Lifecycle Cards & Slack Commands
- **Owner & Team Routing Rules**:
  - Map resolved `CODEOWNERS` teams/GitHub handles/emails (and repo-level overrides) to specific Slack channels or direct user mentions/DMs (with graceful fallback to the default org/repo channel).
  - Deduplicate & thread updates: persist `slack_channel_id` + `slack_message_ts` per active `quarantine_record` / `drift_incident` so subsequent transitions (`DRIFT_DETECTED → DIAGNOSING → CANDIDATE_RECOVERY → HEALTHY`) update or reply in-thread instead of spamming channels.
- **Slack Slash Commands & App Home**:
  - HMAC-verified `/quarantine` slash command (`status`, `list [repo]`, `budget`) reusing Go domain services under verified Slack-workspace → org mapping (read-only or allowlisted-approver gated).
  - Optional Slack App Home tab surfacing the team's pending approvals, open drift incidents, and SLA countdowns.

#### Slice `11C` — Notification & Escalation Expansion + Phase 11 Checkpoint
- Generalize outbound notification/escalation routing to support high-demand enterprise channels alongside Slack & Jira:
  - **PagerDuty / Incident Escalation** (strictly for `REGRESSION_ESCALATED` P1 events or critical-path drift).
  - **Microsoft Teams** (Adaptive Cards via verified webhook/app) and/or **Linear** (async resilient ticket creation mirroring Jira's "Quarantine-First, Async Ticket-Second" Invariant #13/#14).
- Author Phase 11 Checkpoint ADR (`docs/adr/010-slack-oauth-owner-routing-and-collaboration-ecosystem.md`).

---

## 5. Phase 12 — Rethinking Onboarding ("Easing Teams In")

### Core Diagnosis
The Phase `7B` [OnboardingWizard.tsx](file:///Users/nathenw/projects/quarantine-platform/apps/web/src/components/settings/OnboardingWizard.tsx) removed `curl` requirements, **but it was designed from the builder's mental model**:
- It exposes internal concepts on Screen 1 (`Autonomy Templates`, `Org Hard Ceilings`, `Daily AI Cost Cap`, `Mode A vs. Mode B`, `External Tenant ID`, `path_prefixes`, `spec_overrides`).
- Mode B still forces admins to install the GitHub App externally, hunt for numeric Installation IDs, and type `owner/repo` strings manually.
- Step 4 still assumes Playwright and requires manually copying static `QUARANTINE_API_KEY` secrets.
- A first-time engineering manager or developer landing on an empty org doesn't yet have an intuitive, low-cognitive-load path from *"What does this tool actually do to my PRs?"* to *"My first repo is live and proving ROI in Shadow Mode."*

### Design Principles for Phase 12
1. **Zero Tribal Knowledge**: Replace internal terminology (`Mode A/B`, `External Tenant ID`, `path_prefixes`, `structural_hash`) with plain-English language and visual previews of what happens on a PR.
2. **Progressive Disclosure ("Day 1 → Day 7 → Day 30")**:
   - **Day 1**: Connect GitHub (1 click) → Select Repo(s) → Add CI integration (or click "Open Setup PR") with **Shadow Mode ON by default** (zero risk to CI exit codes).
   - **Day 7**: Surface Shadow ROI banner (*"Shadow Mode would have unblocked 9 PRs this week with 0 missed regressions — Ready to switch to Live `soft_fail`?"*).
   - **Day 30**: Unlock Autonomy Templates, Org Hard Ceilings, `quarantine.yaml`, Slack owner routing, and `/mcp` Agent Hub once the team understands the core loop.
3. **Zero Static Secrets Where Possible**: Prefer GitHub Actions OIDC token exchange so teams don't even have to create or rotate `QUARANTINE_API_KEY` secrets to try their first repo.

### Vertical Slices

#### Slice `12A` — 1-Click GitHub App OAuth Install, Live Repo Picker & Stack Auto-Detection
- **GitHub App OAuth Install & Setup Callback**:
  - `GET /api/v1/integrations/github/install/start` → GitHub App installation flow → `GET /api/v1/integrations/github/install/callback` verifying signed CSRF `state`, querying GitHub API to verify user access to `installation_id` (preserving CWE-862 anti-squatting), auto-binding `org_github_installations` + webhook config, and redirecting cleanly back into the onboarding flow.
- **Live Searchable Repo Picker & Bulk Onboarding**:
  - Fetch accessible repositories from the bound installation (`GET /api/v1/integrations/github/installations/{id}/repositories`) so admins check boxes to connect 1 or 20 repos at once—zero manual typing of `owner/repo` or numeric installation IDs.
- **Automatic Test Stack Detection & 1-Click "Open Setup PR"**:
  - Inspect selected repo root files (via short-lived `contents: read` App token) to auto-detect runner & `path_prefixes` (`playwright.config.*`, `vitest.config.*`, `pyproject.toml`/`pytest.ini`, `Gemfile`/`spec/`, `go.mod`, `Cargo.toml`, `pom.xml`/`build.gradle`, `*.csproj`).
  - Pre-render the exact runner snippet (Playwright, Vitest, Pytest, RSpec, Go, Rust, Java, C#) and optionally open a ready-to-review **Setup PR** adding the CI guard step and `.github/workflows/quarantine-rerun.yml` (strictly user-initiated, never pushing directly to `main`).

#### Slice `12B` — Secretless GitHub Actions OIDC Auth & Day-1 Progressive UI
- **GitHub Actions OIDC Federation (`POST /api/v1/auth/oidc/github`)**:
  - Verify GitHub's signed OIDC JWT (`https://token.actions.githubusercontent.com/.well-known/openid-configuration`), validate `aud`, `repository`, `repository_owner_id`, and `ref`/`workflow_ref` against a bound repository's `org_id` + `github_installation_id` (fail closed on unverified/unbound repos), and mint an ephemeral (~15-minute), repo-scoped `actor_type = 'ci'` token (`runs:ingest`, `quarantine:read`, `repos:read`)—eliminating static `QUARANTINE_API_KEY` secrets in GitHub Actions!
  - Support automatic OIDC token exchange inside `packages/gha-action`, `qctl`, and Tier 1 adapters when `QUARANTINE_API_KEY` is omitted and `ACTIONS_ID_TOKEN_REQUEST_URL` is present (with strict HTTPS/redirect guards per Invariant #23).
- **Reimagined "Ease-In" Onboarding Flow & Progressive Shell**:
  - Replace the dense 4-step wizard with a calm, uncluttered **3-step Day-1 Kickoff** (*1. Connect GitHub → 2. Pick Repo & Detected Runner → 3. Verify First Run in Shadow Mode*).
  - Defer Autonomy Templates, Hard Ceilings, `spec_overrides`, and Agent/MCP config into contextual "Next Milestone" unlock cards once a repo has ingested runs (while remaining 1 click away in Settings for power users).
  - Add plain-English **"What happens on your next PR?"** visual explainers (Shadow Mode vs. `soft_fail` vs. `skip`) and an in-app **Shadow → Live Graduation** checklist banner driven by live Shadow ROI data.

#### Slice `12C` — Interactive First-Run Walkthrough, Guided Sample Simulation & Phase 12 Checkpoint
- **1-Click Guided Sample Simulation (Zero-CI Sandbox Experience)**:
  - For empty orgs evaluating the platform before wiring CI, provide an isolated **"Try with a Sample Flaky Test"** walkthrough (clearly tagged synthetic demo data with 1-click cleanup) that lets a new user experience the full 60-second mental model: a flaky failure arrives → 1-click Quarantine (`soft_fail`) → Drift alert fires with inline screenshot → Fix PR merges → `3/3` Burn-In → Restored to `HEALTHY`.
- **Contextual Empty States & Plain-English Micro-Guides**:
  - Upgrade empty states across `/approvals`, `/drift`, `/specs`, `/analytics`, and `/settings` with concise, action-oriented explanations of *when* items appear here and *why* it matters.
- **Playwright E2E Onboarding Verification & Phase 12 Checkpoint**:
  - Add hermetic Playwright E2E tests covering the full Day-1 ease-in flow (new empty org → GitHub OAuth mock callback → repo picker → stack detection → first run → Shadow-to-Live graduation).
  - Author Phase 12 Checkpoint ADR (`docs/adr/011-guided-ease-in-onboarding-oauth-and-oidc.md`) and refresh `docs/local/HOW_TO_SELL.md` Proof Points.

---

## 6. Ideation Parking Lot (Pending Review)

> *Placeholder for additional feature ideas from external ideation sessions (e.g., Grok brainstorm) to evaluate, prioritize, and fold into Phases 9–12 (or Phase 13+ / Non-Goals) before signing off on this roadmap PR.*

| Idea | Evaluation / Fit | Proposed Target Phase | Status |
| :--- | :--- | :--- | :--- |
| *(Awaiting user input)* | — | — | Pending |
