# Enterprise Expansion Roadmap — Phases 9–13

> **Status**: Captured planning blueprint for future isolated vertical slices — **do not implement yet**.
> **Origin**: Post-Phase 8 (`8A`–`8C` + ADR 007) enterprise readiness audit + user-story ideation triage (`US-01`–`US-25`).
> **Invariant Alignment**: Every slice preserves `docs/invariants.md` (#1–#28), including `FORCE ROW LEVEL SECURITY`, non-superuser `app_user`, server-authoritative identity/fingerprinting/verdicts (#6), layered policy with provenance (#7), single centralized state-machine authority (#8), atomic state/event/job writes (#9), fail-open CI safety (#11), zero sync external calls on CI ingestion (#12), mandatory Burn-In before `HEALTHY` (#14), human-in-the-loop agent governance (#15/#17/#26), tenant-AAD secret encryption & SSRF/redirect blocking (#23), canonical lock ordering (#25), and redacted AI/MCP telemetry (#27).

---

## 1. Strategic Sequencing & Rationale

Through Phase 8, the platform has a hardened multi-tenant core, full 9-state quarantine lifecycle, 2-stage drift detection, configurable evidence-based autonomy + Shadow Mode, `/mcp` v2 + AI/MCP FinOps telemetry, redesigned control plane & triage UI, interactive GitHub App Check Runs, production containers/CI/CD, and Tier 1 adapters for Playwright, Vitest, and Pytest.

To graduate from **design-partner pilot ready** to **broad multi-language enterprise GA**, Phases 9–13 follow a deliberate five-phase sequence:

1. **Phase 9 — Multi-Language Ecosystem (`RSpec`, `Go`, `Rust`, `Java`, `C#`)**: Expand test runner coverage across major backend/polyglot enterprise stacks using server-side Stage 1 fingerprinting (including safe declarative RE2 scrubbers), `pkg/report` parsers, and universal `qctl` discovery-time `skip` mode—avoiding unnecessary SDK fragmentation across 6+ package registries.
2. **Phase 10 — Observability, Telemetry & Audit Logs**: Close enterprise security/SRE review checklists with an org-wide Audit Log Explorer & SIEM export (including secret-redacted agent decision traces), full platform RED/River/OTel observability + Grafana dashboards, rule effectiveness & explicit human feedback analytics, per-org rate limiting, API key expiration, and data-retention telemetry.
3. **Phase 11 — Slack & Collaboration Ecosystem**: Build on the existing Phase `2D` Slack backend (`apps/api/internal/integrations/slack/`) with 1-click Slack OAuth v2 install, live workspace validation, `CODEOWNERS`-aware channel/DM routing, unowned-spec escalation, customizable notification templates/digests, Watch Lists, threaded lifecycle cards, slash commands, and optional PagerDuty/MS Teams/Linear escalation hooks.
4. **Phase 12 — Rethinking Onboarding ("Easing Teams In")**: Dedicate an entire phase—once the full language, observability, and collaboration surface is in place—to making Day-1 adoption effortless for a brand-new user with zero tribal knowledge (GitHub App OAuth install + live repo picker, stack auto-detection, secretless GitHub Actions OIDC, progressive disclosure, inline Blast-Radius Estimator, Shadow-Mode Policy Recommender, and interactive first-run simulation).
5. **Phase 13 — Governance Engine v2, Policy Packs & Scale Operations**: Layer high-scale enterprise governance cleanly on top—declarative agent transition rules, read-only dry-run simulation & `/mcp` v3, exportable/versioned Org Policy Packs, Adaptive Burn-In, guardrailed bulk actions, multi-level approval chains, custom workflow tags, and generalized async post-transition lifecycle webhooks.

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

#### Slice `9A` — Cross-Language Stage 1 Fingerprinting, Report Parsers, Declarative Scrubbers & Ownership `path_prefixes`
- **New `pkg/report` Parsers** (`US-24`, feeding the same normalized `TestExecutionReport` struct):
  - **`rspec-json`**: Parses RSpec's native `--format json` (`examples[]`, `file_path`, `full_description`, `exception.class`/`message`/`backtrace`, `pending_message`).
  - **`trx`**: Parses .NET / C# Visual Studio Test Results (`dotnet test --logger trx`) for xUnit, NUnit, and MSTest suites (`UnitTestResult`, `ErrorInfo/Message`, `ErrorInfo/StackTrace`, class/method identity).
  - **`rust-nextest` / `cargo-test-json`**: Parses `cargo-nextest` JUnit/libtest JSON and `cargo test` JSON event streams (`type: "test"`, `event: "failed"`, `stdout` panic extraction).
- **Server-Side Stage 1 Fingerprinting (`pkg/fingerprint/stage1.go`)**:
  - **Ruby / RSpec**: Parse `path.rb:N:in 'method'` frames; filter `/gems/`, `/ruby/`, `rspec-core`, `rspec-expectations`; extract Ruby exception class names (`RSpec::Expectations::ExpectationNotMetError`, `NoMethodError`, etc.).
  - **Go**: Parse Go stack/panic traces (`func(...)` + `\t/path/file_test.go:N +0x...`); filter `testing.tRunner`, `runtime/`, `/pkg/mod/`; normalize goroutine IDs and hex pointers.
  - **Rust**: Parse `thread '...' panicked at path/file.rs:N:M` and backtrace frames; filter `std::`, `core::`, `test::`, `tokio::`, `/cargo/registry/`; extract panic/assertion error types.
  - **Java**: Parse `at com.pkg.Class.method(File.java:N)` frames; filter `org.junit.`, `java.base/`, `java.lang.`, `jdk.internal.`, `sun.reflect.`, `org.apache.maven.surefire.`; extract exception classes (`AssertionError`, `NullPointerException`, etc.).
  - **C# / .NET**: Parse `at Namespace.Type.Method(...) in C:\repo\File.cs:line N` (POSIX & Windows paths); filter `System.`, `Microsoft.TestPlatform.`, `Xunit.`, `NUnit.`, `Microsoft.VisualStudio.TestTools.`; extract exception classes.
  - **Constrained Declarative Fingerprint Rules (`US-10`)**: Allow per-repo declarative, bounded server-side normalization config—strictly linear-time Go **RE2** message scrubbers (e.g., replace tenant-specific `acct_[0-9]+` with `<ACCT_ID>`) and custom framework stack-frame ignore prefixes, bounded by max rule count/pattern length and recorded in `ResolvedPolicySnapshot` (zero client-computed hashes or untrusted scripts per Invariant #6). **Active-quarantine signature preservation**: when a repo enables or updates scrubber/ignore rules while quarantines are active, preserve matching via **versioned signature matching** (evaluating incoming failures against the active rule revision and each stored signature's recorded rule revision) or a **transactional signature migration** (recomputing/appending migrated `structural_hash` values inside `WithTenantTx` alongside an immutable audit event) so rule changes never trigger false `DRIFT_DETECTED` alerts or CI failures when `drift_blocks_ci` is enabled; require an integration test proving an active quarantine stays `QUARANTINED_KNOWN` immediately after enabling a new scrubber rule.
  - **Strict Backwards-Compatibility**: Preserve 100% hash parity for existing Playwright, Vitest, Pytest, and Go test vectors; add cross-platform fixture matrices and Postgres RLS integration tests.
- **Ownership `path_prefixes` Fix (`US-14` parity)**: Update `ResolveQuarantineOwnership` to consult configured GitHub `path_prefixes` when resolving `CODEOWNERS` / `git blame` for runner-relative spec paths (resolving the `5B` gotcha).

#### Slice `9B` — Universal `qctl` Multi-Runner Discovery-Time `skip` Mode
- Extend `packages/qctl` (`--skip-manifest=true`) with pluggable, runner-aware skip translators that convert the server-issued `/quarantine-manifest` into native exclusion arguments while preserving user-supplied test filters and reporting exact `skipped_by_manifest` + `manifest_version` back to `POST /api/v1/ingest/runs`:
  - **Go**: Use top-level alternation with every test/subtest path component individually anchored and regex-escaped—e.g. `go test -skip '^TestFoo$|^TestBar$/^subtest$'` (per Go `testing.splitRegexp`, wrapping `/` inside `(...)` breaks per-level subtest matching)—with command-line length guards. **Preserve package identity**: because `go test -skip` applies uniformly across all selected packages (`go test ./...`), plan package-scoped `go test` invocations per distinct package skip mask, and refuse to skip (falling back safely to executing the test under server-authoritative `soft_fail` observation) whenever a test name cannot be targeted unambiguously across selected packages. Add unit/integration tests covering mixed top-level tests, nested subtests, and identical test names across two packages.
  - **Rust**: Prefer `cargo nextest run -E 'not (package(=pkg) & binary(=bin) & test(=exact_name))'` (composable with user `-E` filters and unambiguous across packages/test binaries). For plain `cargo test` fallback: because `cargo test -- --skip NAME` defaults to substring matching and `--exact` also changes user-supplied positive filter semantics (while still colliding across separate test binaries), only emit `-- --exact --skip <exact_name>` when targeting an unambiguous single crate/test binary (`-p <pkg> --lib|--bin|--test <target>`) with no incompatible user-supplied substring positive filter; otherwise refuse to skip that entry and fall back safely to executing it under server-authoritative `soft_fail` verdict.
  - **C# / .NET**: `dotnet test --filter 'FullyQualifiedName!=Namespace.Class.TestMethod&...'`.
  - **Java**: Maven Surefire (`-Dtest=!Class#method,...` / excludesFile) and Gradle (`--tests` / generated init-script exclude filter).
  - **Ruby / RSpec**: Lightweight generated ephemeral exclude-filter `--require` hook (per-run temp file deleted on exit, never persisted across runs per Invariant #6) so individual examples exclude cleanly without native `pending`/`skipped` clutter.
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
- Phase `6B` added implicit `llm_human_feedback` (`agreed`/`disagreed`) on approve/reject/revert actions.
- `router.go` has no per-org HTTP/ingest rate limiting, `api_keys` has no `expires_at`, and `test_run_results` / S3 artifacts have no automated retention policy.

### Vertical Slices

#### Slice `10A` — Org-Wide Audit Log Explorer, Redacted Agent Reasoning Audit & Compliance Export
- **Backend API (`GET /api/v1/audit-events` & `GET /api/v1/audit-events/export`, `US-20`)**:
  - Cursor-paginated, `FORCE RLS`-isolated query over `domain_events` (backed by `org_id`-leading composite indexes on `(org_id, created_at DESC, id DESC)` and `(org_id, event_type, created_at DESC)`).
  - Filterable by `event_type`, `actor_type`, `actor_id`, `repo_id`, `spec_id`, `quarantine_record_id`, `from`/`to` timestamps, and `decision_surface`.
  - Streaming CSV and NDJSON export endpoints with strict row/byte bounds and sanitized formula-injection protection for CSV cells (`=`, `+`, `-`, `@` prefix escaping).
  - Optional async **SIEM Webhook / S3 NDJSON Sink** via River worker (Invariant #23 HTTPS/SSRF/redirect blocking + tenant-AAD encrypted credentials + pre-egress secret scrubbing).
- **Structured, Redacted Agent Reasoning Audit (`US-06`, Invariant #27 compliant)**:
  - Attach structured, secret-redacted `rule_evaluations[]`, bounded evidence references/IDs, `mcp_tool_invocations` trace IDs, hashed `prompt_version`, and redacted decision rationale to `approval_requests` and `domain_events`—never persisting raw unredacted LLM prompt dumps or raw CI logs.
- **Web UI (`/settings?tab=audit` or Governance → Audit Log)**:
  - Scannable tabular audit explorer with filter chips, expandable payload/policy-provenance/reasoning inspection drawer, actor badges (`user` / `ci` / `agent` / `policy-engine` / `system`), and 1-click CSV/JSON export.

#### Slice `10B` — Full Platform Observability (RED Metrics, River, OTel Traces), Rule Effectiveness & Explicit Human Feedback
- **Expanded Fail-Closed Prometheus `/metrics`** (strictly low-cardinality — zero `org_id`, `repo_id`, or `spec_id` labels per Invariant #27):
  - HTTP RED metrics (`quarantine_http_requests_total`, `quarantine_http_request_duration_seconds` keyed by `chi` route pattern + method + status class).
  - CI Ingestion hot-path metrics (`quarantine_ingest_runs_total`, `quarantine_ingest_duration_seconds`, `quarantine_stage1_match_total`, `quarantine_ci_verdict_total`).
  - River queue health (`quarantine_river_jobs_completed_total`, `quarantine_river_jobs_failed_total`, `quarantine_river_job_duration_seconds`, queue depth/lag gauges).
  - Database pool health (`quarantine_db_pool_acquired_conns`, `quarantine_db_pool_idle_conns`, `quarantine_db_pool_acquire_duration_seconds`).
- **End-to-End OpenTelemetry Distributed Tracing**:
  - Propagate W3C `traceparent` across HTTP middleware → `WithTenantTx` → River job args/metadata → outbound integrations & LLM calls (reusing Invariant #23 safe OTLP exporter with PII/secret scrubbing).
- **Health, Rule Effectiveness & Explicit Human Feedback Analytics (`US-17`, `US-18`, `US-19`)**:
  - Extend Analytics UI & rollups with **Time-to-Quarantine (TTQ)**, **Drift Frequency trend**, and **Agent Proposal Acceptance Rate trend** (`US-17`).
  - Add **Rule Effectiveness Insights** (`US-18`): tenant-isolated analytics summarizing which policy rules, org hard ceilings (`clamped[]`), and PR-diff guardrails most frequently block, clamp, or allow proposals.
  - Upgrade `llm_human_feedback` (`US-19`) with an explicit 3-tier UI rating (**Good / Partially Correct / Incorrect** + optional reason code/note) on Approvals Inbox & Drift Workbench cards to track calibration over time.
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
- **What Is Missing**: 1-click OAuth install (no manual Slack app creation/token pasting), live Slack workspace validation, owner/team-specific channel & DM routing, unowned-spec escalation, customizable templates/quiet hours/digests, user Watch Lists, threaded updates on existing cards, interactive slash commands, and additional enterprise notification channels.

### Vertical Slices

#### Slice `11A` — 1-Click Slack OAuth v2 Install & Live Workspace Validation
- **Slack OAuth v2 Flow**:
  - `GET /api/v1/integrations/slack/oauth/start` (human admin `repos:write` + `quarantine:approve`, signed short-lived CSRF `state` bound to `(org_id, user_id, nonce)`) → Slack OAuth consent → `GET /api/v1/integrations/slack/oauth/callback` exchanging code over SSRF/redirect-hardened HTTPS, encrypting `bot_token` with tenant+provider AAD (`<org_id>:slack`), binding `team_id`, and recording an immutable `domain_events` entry.
  - Add **"Connect Slack"** button, live channel picker (`conversations.list` scoped to joined/public channels), and **"Send Test Notification"** action in `/settings?tab=integrations`.
- **Live Slack Workspace Validation**:
  - Execute and document a live end-to-end Slack pilot (approval card → interactive Approve/Reject click → drift alert → SLA nudge) against a real Slack workspace, closing any live Block Kit or payload edge cases.

#### Slice `11B` — Owner-Aware Routing, Templates/Digests, Watch Lists, Threaded Cards & Slack Commands
- **Owner, Fallback & Unowned-Spec Escalation (`US-14`)**:
  - Map resolved `CODEOWNERS` teams/GitHub handles/emails (and repo/glob fallback team rules when `CODEOWNERS` is absent) to specific Slack channels or direct user mentions/DMs, plus explicit escalation to an org fallback channel when a quarantined spec remains unowned past a configurable SLA window.
- **Customizable Templates, Quiet Hours & Digests (`US-11`)**:
  - Configurable per-org/repo notification schedules (real-time vs. daily/weekly team digest, quiet hours in org timezone) and safe variable-interpolated message templates (strictly escaped, zero arbitrary template execution).
- **Watch Lists / Subscriptions (`US-15`)**:
  - Tenant-isolated `spec_subscriptions` table (`FORCE RLS`, `org_id`-leading index) allowing users to Watch specific specs, repos, or failure signatures and receive prioritized Slack/in-app notifications on drift, burn-in completion, or escalation.
- **Threaded Lifecycle Cards, Slash Commands & App Home**:
  - Persist `slack_channel_id` + `slack_message_ts` per active `quarantine_record` / `drift_incident` so subsequent transitions (`DRIFT_DETECTED → DIAGNOSING → CANDIDATE_RECOVERY → HEALTHY`) update or reply in-thread instead of spamming channels.
  - HMAC-verified `/quarantine` slash command (`status`, `list [repo]`, `budget`) reusing Go domain services under verified Slack-workspace → org mapping, plus optional Slack App Home triage view.

#### Slice `11C` — Notification & Escalation Expansion + Phase 11 Checkpoint
- Generalize outbound notification/escalation routing to support high-demand enterprise channels alongside Slack & Jira:
  - **PagerDuty / Incident Escalation** (strictly for `REGRESSION_ESCALATED` P1 events or critical-path drift).
  - **Microsoft Teams** (Adaptive Cards via verified webhook/app) and/or **Linear** (async resilient ticket creation mirroring Jira's "Quarantine-First, Async Ticket-Second" Invariant #13/#14).
  - Optional **sticky GitHub PR summary comment** (`US-22` opt-in alongside Check Runs for teams preferring PR conversation visibility).
- Author Phase 11 Checkpoint ADR (`docs/adr/010-slack-oauth-owner-routing-and-collaboration-ecosystem.md`).

---

## 5. Phase 12 — Rethinking Onboarding ("Easing Teams In")

### Core Diagnosis
The Phase `7B` [OnboardingWizard.tsx](../../apps/web/src/components/settings/OnboardingWizard.tsx) removed `curl` requirements, **but it was designed from the builder's mental model**:
- It exposes internal concepts on Screen 1 (`Autonomy Templates`, `Org Hard Ceilings`, `Daily AI Cost Cap`, `Mode A vs. Mode B`, `External Tenant ID`, `path_prefixes`, `spec_overrides`).
- Mode B still forces admins to install the GitHub App externally, hunt for numeric Installation IDs, and type `owner/repo` strings manually.
- Step 4 still assumes Playwright and requires manually copying static `QUARANTINE_API_KEY` secrets.
- A first-time engineering manager or developer landing on an empty org doesn't yet have an intuitive, low-cognitive-load path from *"What does this tool actually do to my PRs?"* to *"My first repo is live and proving ROI in Shadow Mode."*

### Design Principles for Phase 12
1. **Zero Tribal Knowledge**: Replace internal terminology (`Mode A/B`, `External Tenant ID`, `path_prefixes`, `structural_hash`) with plain-English language and visual previews of what happens on a PR.
2. **Progressive Disclosure ("Day 1 → Day 7 → Day 30")**:
   - **Day 1**: Connect GitHub (1 click) → Select Repo(s) → Add CI integration (or click "Open Setup PR") with **Shadow Mode ON by default** (zero risk to CI exit codes).
   - **Day 7**: Surface Shadow ROI + **Policy Recommender** banner (*"Shadow Mode would have unblocked 9 PRs this week with 0 missed regressions — Review recommended rules & switch to Live `soft_fail`"*).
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

#### Slice `12B` — Secretless GitHub Actions OIDC Auth, Day-1 Progressive UI & Blast-Radius Estimator
- **GitHub Actions OIDC Federation (`POST /api/v1/auth/oidc/github`)**:
  - Verify GitHub's signed OIDC JWT (`https://token.actions.githubusercontent.com/.well-known/openid-configuration`), validate `aud`, `repository`, `repository_owner_id`, and `ref`/`workflow_ref` against a bound repository's `org_id` + `github_installation_id` (fail closed on unverified/unbound repos), and mint an ephemeral (~15-minute), repo-scoped `actor_type = 'ci'` token (`runs:ingest`, `quarantine:read`, `repos:read`)—eliminating static `QUARANTINE_API_KEY` secrets in GitHub Actions!
  - Support automatic OIDC token exchange inside `packages/gha-action`, `qctl`, and Tier 1 adapters when `QUARANTINE_API_KEY` is omitted and `ACTIONS_ID_TOKEN_REQUEST_URL` is present (with strict HTTPS/redirect guards per Invariant #23).
- **Reimagined "Ease-In" Onboarding Flow & Progressive Shell**:
  - Replace the dense 4-step wizard with a calm, uncluttered **3-step Day-1 Kickoff** (*1. Connect GitHub → 2. Pick Repo & Detected Runner → 3. Verify First Run in Shadow Mode*).
  - Defer Autonomy Templates, Hard Ceilings, `spec_overrides`, and Agent/MCP config into contextual "Next Milestone" unlock cards once a repo has ingested runs (while remaining 1 click away in Settings for power users).
  - Add plain-English **"What happens on your next PR?"** visual explainers (Shadow Mode vs. `soft_fail` vs. `skip`).
- **Inline Blast-Radius / Impact Estimator (`US-23`)**:
  - Add `GET /api/v1/specs/{id}/impact` computing a compact pre-confirmation **Impact Card** from existing `test_run_results` & daily rollups (*"Failed on 14 of last 30 PRs (47%), ~6 PRs/wk affected, 42s avg runtime, uses 1 of 4 remaining repo budget slots"*) displayed directly inside Quarantine, Unquarantine, and `skip`-mode confirmation dialogs.

#### Slice `12C` — Shadow-Mode Policy Recommender, Guided Sample Simulation & Phase 12 Checkpoint
- **Data-Driven Onboarding & Policy Recommender (`US-25`)**:
  - Add `GET /api/v1/repos/{id}/policy-recommendations` analyzing a repo's ingested run history (Shadow Mode / recent CI runs: spec runtimes, failure frequencies, cross-PR flake rates, CI minutes saved) to recommend initial `burn_in_runs`, `default_enforcement_mode` (`soft_fail` vs. `skip` for slow specs), `max_quarantined_specs` budget, and critical-path locks—surfaced in a **Shadow → Live Graduation** banner with 1-click preview & Apply.
- **1-Click Guided Sample Simulation (Zero-CI Sandbox Experience)**:
  - For empty orgs evaluating the platform before wiring CI, provide an isolated **"Try with a Sample Flaky Test"** walkthrough (clearly tagged synthetic demo data with 1-click cleanup) that lets a new user experience the full 60-second mental model: a flaky failure arrives → 1-click Quarantine (`soft_fail`) → Drift alert fires with inline screenshot → Fix PR merges → `3/3` Burn-In → Restored to `HEALTHY`.
- **Contextual Empty States & Plain-English Micro-Guides**:
  - Upgrade empty states across `/approvals`, `/drift`, `/specs`, `/analytics`, and `/settings` with concise, action-oriented explanations of *when* items appear here and *why* it matters.
- **Playwright E2E Onboarding Verification & Phase 12 Checkpoint**:
  - Add hermetic Playwright E2E tests covering the full Day-1 ease-in flow (new empty org → GitHub OAuth mock callback → repo picker → stack detection → first run → Policy Recommender → Shadow-to-Live graduation).
  - Author Phase 12 Checkpoint ADR (`docs/adr/011-guided-ease-in-onboarding-oauth-and-oidc.md`) and refresh `docs/local/HOW_TO_SELL.md` Proof Points.

---

## 6. Phase 13 — Governance Engine v2, Policy Packs & Scale Operations

> Groups the advanced HITL rule engine, dry-run simulation, policy-as-code distribution, adaptive burn-in, and multi-stage approval workflows so Phases 9–12 stay focused while giving large enterprises full programmable governance.

### Vertical Slices

#### Slice `13A` — Declarative Agent Rules, Dry-Run Simulation & `/mcp` v3 (`US-01`, `US-02`, `US-03`, `US-05`, `US-21`)
- **Declarative Agent Transition Permissions (`US-01`) & Versioned Rule Evaluation (`US-02`)**:
  - Extend the 4-layer policy engine (`apps/api/internal/policy/`) with declarative, deterministic per-org/repo **agent transition rules** (e.g., allow `actor_type = 'agent'` to propose `QUARANTINE` on `web-e2e`, block agent proposals on `REGRESSION_ESCALATED` or `tests/payments/**`, enforce minimum failure age/distinct-PR count/severity constraints) — evaluated strictly in-process in Go (never arbitrary untrusted scripts) and emitting structured `rule_evaluations[]` into `ResolvedPolicySnapshot` and `domain_events`.
- **Confidence-Based Routing (`US-05`)**:
  - Route agent or LLM-assisted proposals whose confidence falls below a configurable `extra_evidence_confidence_threshold` into an explicit **"Needs Extra Evidence"** tier on `approval_requests` (requiring attached trace/repro run or elevated reviewer sign-off before approval).
- **Read-Only Dry-Run Simulation & Expanded `/mcp` v3 (`US-03`, `US-21`)**:
  - Add `POST /api/v1/quarantines/simulate` + `/mcp` tools **`simulate_transition`**, **`explain_policy`**, and **`query_failure_signatures`**.
  - `simulate_transition` executes the exact centralized Go state machine, policy engine, budget/ratio checks, and Blast-Radius Estimator (`US-23`) in read-only mode (zero DB mutations), returning `allowed`, `resulting_state`, `blocking_rules`, `clamped_by`, and predicted impact so both agents and humans preview consequences before acting.

#### Slice `13B` — Org Policy Packs, Feature Flags, Adaptive Burn-In & Guardrailed Bulk Actions (`US-07`, `US-12`, `US-13`, `US-16`)
- **Versioned Organization Policy Packs (`US-07`)**:
  - Export/import/diff/rollback versioned JSON/YAML **Org Policy Packs** (bundling `org_policy`, hard ceilings, agent rules, notification defaults, and feature flags) with schema validation, dry-run diff preview, and atomic `domain_events` audit entries so enterprises can GitOps-promote policy across staging → prod orgs.
- **Gradual Feature Rollout Flags (`US-12`)**:
  - Unified `feature_flags` capability map across `org_policy` and `repo_config` (e.g., `mcp_enabled`, `drift_llm_enabled`, `interactive_check_runs`, `oidc_enabled`, `adaptive_burnin`, `bulk_actions_enabled`) with full provenance and org-level hard disable switches.
- **Adaptive Burn-In Policies (`US-13`)**:
  - Deterministic, policy-driven Burn-In calculator scaling required clean passes by spec characteristics (average execution runtime, 30-day historical flake rate, critical-path `spec_overrides`)—strictly clamped by `hard_min_burn_in_runs` and persisted in `ResolvedPolicySnapshot` so fast unit tests run strictly (`10+`) while 5-minute E2E specs avoid wasted CI spend without weakening recovery safety (Invariant #14).
- **Guardrailed Bulk Actions (`US-16`)**:
  - Human-only (`actor_type = 'user'`, never `agent`) multi-select bulk Approve, Reject, Trigger Burn-In, and `soft_fail`↔`skip` toggles in `/approvals` and `/specs`.
  - Protected by hard max batch size (e.g., ≤25 records), pre-flight budget & blast-radius summary modal, explicit confirmation, canonical top-down lock ordering (Invariant #25), and centralized per-record state-machine validation (Invariant #8) with per-item result reporting.

#### Slice `13C` — Multi-Level Approval Chains, Custom Workflow Tags, Lifecycle Webhooks & Phase 13 Checkpoint (`US-04`, safe `US-08`, async `US-09`)
- **Multi-Level Approval Chains (`US-04`)**:
  - Optional multi-stage approval workflows (`stage 1: team member → stage 2: CODEOWNER / QA lead`) configured via `org_policy` / `spec_overrides` (especially for critical-path specs or `REGRESSION_ESCALATED` overrides), with per-stage timeout, River SLA escalation, and distinct-approver enforcement (same user cannot satisfy both Stage 1 and Stage 2).
- **Tenant-Defined Custom Workflow Tags (Safe Alternative to `US-08`)**:
  - Attach org-defined structured tags/labels (e.g., `waiting_on_vendor`, `blocked_by_infra`, `triaged_by_security`) to `quarantine_records` / `drift_incidents` with filterable UI chips and API/MCP support—delivering internal workflow modeling without mutating the 9 canonical platform states.
- **Generalized Async Post-Transition Lifecycle Webhooks (Safe `US-09`)**:
  - Generalize `agent_webhooks` into org-configurable **Lifecycle Event Webhooks** subscribing to arbitrary post-commit transition events (`quarantine.activated`, `drift.detected`, `burnin.passed`, `spec.restored`, etc.), dispatched strictly asynchronously via River after `WithTenantTx` commits under full Invariant #23 protections (HTTPS, DNS-rebinding SSRF guard, redirect blocking, HMAC-SHA256 signing, tenant-AAD encrypted secrets).
- Author Phase 13 Checkpoint ADR (`docs/adr/012-governance-engine-policy-packs-and-scale-operations.md`).

---

## 7. Architectural Guardrails & Explicit Non-Goals

Several ideation proposals would violate `docs/invariants.md` if implemented literally. The table below locks the exact boundary for all future sessions:

| Proposal | Rejected Pattern (Violation) | Approved Safe Design |
| :--- | :--- | :--- |
| **`US-08` Custom State-Machine States** | Allowing tenants to add/rename states in the core 9-state machine breaks server-authoritative `ci_verdict` (Invariant #6), single transition authority (#8), mandatory Burn-In before `HEALTHY` (#14), and pre-computed MTTU analytics rollups (#25). | Keep the **9 canonical states strictly immutable**. Provide **custom workflow tags/labels (`13C`)** + **async post-transition lifecycle webhooks** for internal process modeling. |
| **`US-09` Synchronous "Before-Transition" External Webhooks** | Making synchronous HTTP calls to tenant webhooks inside `POST /api/v1/ingest/runs` or inside an open `WithTenantTx` violates Invariant #12 (CI hot-path safety/latency) and Invariant #25 (holding DB row locks across network I/O). | Evaluate all synchronous pre-transition gates strictly **in-process via declarative Go policy rules (`13A`)**. Execute external webhooks **asynchronously after commit via River (`13C`)** under Invariant #23. |
| **`US-10` Arbitrary Scripted/Client Fingerprinting** | Running untrusted tenant JS/WASM on the CI ingestion hot path risks DoS/ReDoS and breaks <1ms Stage 1 SLOs; computing `test_key` or hashes client-side violates Invariant #6. | Support **bounded, server-side declarative RE2 scrubbers and framework stack-frame ignore lists (`9A`)** inside `pkg/fingerprint`, recorded in `ResolvedPolicySnapshot`. |
| **`US-06` Raw Unredacted LLM Prompt / Log Dumps in Audit Tables** | Storing raw unredacted prompts, CI logs, or secrets in telemetry/audit ledgers violates Invariant #27 and creates cross-compliance secret exposure. | Store **structured, secret-redacted `rule_evaluations[]`, evidence reference IDs, hashed `prompt_version`, and MCP trace IDs (`10A`)**. |

---

## 8. Appendix — Ideation User Story Traceability Matrix (`US-01`–`US-25`)

| Story | Title | Status / Target Slice |
| :--- | :--- | :--- |
| **US-01** | Declarative Agent Permissions | Phase **`13A`** (builds on `1A`/`4B`/`6B` scopes & `spec_overrides`) |
| **US-02** | Policy-as-Code Evaluation | Phase **`13A`** (builds on `3A`/`6B` 4-layer policy engine) |
| **US-03** | Agent Dry-Run / Simulation | Phase **`13A`** (`POST /api/v1/quarantines/simulate` + `/mcp`) |
| **US-04** | Multi-Level Approval Chains | Phase **`13C`** |
| **US-05** | Confidence-Based Routing | Phase **`13A`** (builds on `6B` confidence gates) |
| **US-06** | Full Agent Reasoning Audit *(redacted)* | Phase **`10A`** (constrained per Invariant #27) |
| **US-07** | Organization Policy Packs | Phase **`13B`** |
| **US-08** | Custom State Extensions *(safe alternative)* | Phase **`13C`** (custom workflow tags; core 9 states immutable) |
| **US-09** | Pluggable Decision Hooks *(async post-hooks)* | Phase **`13C`** (async River webhooks; pre-checks in-process in `13A`) |
| **US-10** | Custom Identity & Fingerprint Logic *(RE2 rules)* | Phase **`9A`** (server-side declarative RE2 scrubbers + ignore frames) |
| **US-11** | Customizable Notifications | Phase **`11B`** (templates, quiet hours, digest schedules) |
| **US-12** | Gradual Feature Rollout | Phase **`13B`** (unified per-org/repo `feature_flags`) |
| **US-13** | Adaptive Burn-In Policies | Phase **`13B`** (runtime/flake/criticality scaling, clamped by hard floor) |
| **US-14** | Ownership Resolution & Escalation | Core built in **`3A`**; `path_prefixes` in **`9A`**, fallback/unowned escalation in **`11B`** |
| **US-15** | Watch Lists / Subscriptions | Phase **`11B`** |
| **US-16** | Guardrailed Bulk Actions | Phase **`13B`** |
| **US-17** | Quarantine Health Dashboard | Core built in **`3C`/`6A`/`6B`/`7B`**; TTQ, drift & acceptance trends in **`10B`** |
| **US-18** | Rule Effectiveness Insights | Phase **`10B`** |
| **US-19** | Human Feedback on Agent Proposals | Core built in **`6B`**; explicit 3-tier UI rating in **`10B`** |
| **US-20** | Compliance & Audit Reports | Phase **`10A`** |
| **US-21** | Expanded MCP Tooling | Core built in **`4B`/`6A`**; `simulate_transition`, `explain_policy`, `query_failure_signatures` in **`13A`** |
| **US-22** | Enhanced CI Annotations | Core built in **`1C`/`7C`/`8A`**; optional sticky PR comment in **`11C`** |
| **US-23** | Blast-Radius Estimator | Phase **`12B`** (also surfaced in `13A` simulation & `13B` bulk preview) |
| **US-24** | Multi-Framework Ingestion | Phase **`9A`–`9C`** (`RSpec`, `Go`, `Rust`, `Java`, `C#`) |
| **US-25** | Onboarding & Policy Recommender | Phase **`12C`** |
