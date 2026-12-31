# ADR 006: Formal Frontend Design System, Self-Serve Control Plane & Triage Workbench

- **Status**: Accepted
- **Date**: 2026-12-31
- **Phase**: Phase 7 Checkpoint (`7A` – `7C`)

---

## Context

Live pilot verification (`5A`) against `wattersnathen/quarantine-pilot-sandbox` validated every backend invariant end-to-end, but exposed four adoption blockers in the Phase 1–4 MVP frontend (`apps/web`):

1. **Prototypical Visual Polish**: Heavy dark-slate Tailwind boilerplate (`bg-slate-950`, uniform bordered cards, dense prose dumps) lacked visual hierarchy, whitespace rhythm, and intentional Light/Dark theming.
2. **Tribal Knowledge Barrier on Day 1 & Day 2**: Onboarding a new repository, configuring Mode A/B GitHub webhooks, `path_prefixes`, Slack/Jira integrations, repo policy overrides, and outbound HMAC agent webhooks still required `curl` calls and hand-minted API keys.
3. **Slow Triage Loops**: Inspecting Drift Incidents and Approvals required downloading screenshots/`error-context.md` files manually, scanning raw JSON payloads, and switching across pages to check Burn-In progress or undo an automated policy-engine quarantine.
4. **Noisy CI Check Run Output**: Raw Playwright ANSI escape sequences (`\x1b[...m`) leaked into `qctl` summaries and GitHub Check Run annotations, and Check Runs did not surface pending approval proposals awaiting human review.

---

## Decisions

### 1. Neutral Monochrome Design System, Accessible Shell & Org-Scoped Command Palette (`7A`)
- **Semantic Token Architecture (`apps/web/src/app/globals.css`, `ThemeProvider.tsx`)**: Established a Linear/Stripe-inspired neutral monochrome palette with **Light Mode as default** and a refined carbon Dark Mode toggle persisted via both `localStorage` (`qg-theme`) and an SSR-readable cookie (eliminating dark-mode SSR FOUC without `dangerouslySetInnerHTML`). Every lifecycle state uses dedicated `--status-*` background/border/ink/dot tokens with WCAG-AA contrast and tabular numerals (`tabular-nums`).
- **Incremental Migration & Full Bridge Retirement**: Introduced a scoped `:root:not(.dark) [data-legacy-surface="true"]` bridge in `7A` so pre-redesign views stayed legible in Light Mode while `7B` and `7C` migrated every screen onto shared primitives (`apps/web/src/components/ui/`: `PageHeader`, `Panel`, `MetricTile`, `KeyValueRail`, `Badge`, `Button`, `EmptyState`, `Kbd`, `StateBadge`). In `7C`, the last legacy `slate-*` classes were removed and `[data-legacy-surface="true"]` was deleted completely.
- **Task-Oriented Workspace Shell (`AppShell.tsx`) & `Cmd+K` Palette (`CommandPalette.tsx`)**: Reorganized navigation into **Triage** (`Inbox` + `Drift Workbench` with live org-scoped badge counts), **Lifecycle** (`Quarantines` + `Specs & Flake Radar`), **Insights** (`Analytics`), and **Workspace** (`Rules & Setup`), paired with a collapsible desktop sidebar, native `<dialog>` mobile drawer, and an org-scoped `Cmd+K` / `Ctrl+K` palette with `AbortSignal`-cancelled live spec search and strict tenant cache reset (`ClerkOrgCacheGuard` calling `removeQueries`/`resetQueries` on org transitions).

### 2. Self-Serve Onboarding Wizard, Control Plane & FinOps Analytics (`7B`)
- **Zero-`curl` Control Plane (`apps/web/src/components/settings/`)**: Replaced the raw `/settings` page with a 5-tab accessible Control Plane (`?tab=policy|onboarding|integrations|agents|keys`, `key={org.id}` tenant isolation on every tab):
  - **Onboarding Wizard**: 4-step guided flow covering Org Posture & Starter Templates (including Shadow Mode trial), Mode B GitHub App / Mode A webhook + `path_prefixes` binding, inherited vs. repo overrides & critical-path `spec_overrides`, and inline repo-scoped CI key minting + Tier 0/Tier 1 snippets + live first-run polling.
  - **Policy Provenance Editor**: Visual matrix with provenance badges (`Platform Default`, `Org Policy`, `Repo Override`, `quarantine.yaml`, `Clamped by Org Ceiling`, `Autonomy Paused`), per-repo draft isolation, monotonic edit-generation counters, optimistic concurrency via deterministic `policy_revision` (`If-Match` / `409 policy_revision_conflict`), Org/Repo Pause Autonomy kill-switches preserved across `PUT` and `sync-yaml`, and `spec_overrides` rule builder.
  - **Integrations Manager & Agents/MCP Hub**: Self-serve GitHub Mode B/Mode A, Slack (fail-closed approver allowlist), Jira (preserving `field_mappings`/`done_status_categories` + Invariant #14 callout), outbound HMAC agent webhook CRUD + secret rotation + delivery logs, and copyable `/mcp` v2 client configs (Claude Code, Cursor, Antigravity, Streamable HTTP).
- **FinOps & Shadow Mode Analytics (`apps/web/src/components/analytics/`)**: Extended `/analytics` with **AI & MCP FinOps Telemetry** (pre-call monthly token budget, daily USD cap, daily MCP egress ceiling bars, paginated AI Waste Alerts with 1-click Acknowledge, thinking-token & `/mcp` breakdowns, Layer 3 human-agreement calibration) and **Shadow Mode & Autonomy ROI** tabs.

### 3. Action-First Triage Surfaces, Pre-Quarantine Flake Radar & `qctl` CI Polish (`7C`)
- **3-Second Lifecycle Orientation (`LifecycleStepper.tsx`)**: Shared horizontal lifecycle stepper mapping `HEALTHY → PROPOSED_QUARANTINE → QUARANTINED → CANDIDATE_RECOVERY → PROPOSED_UNQUARANTINE → HEALTHY` plus explicit side branches for `DRIFT_DETECTED → DIAGNOSING → REGRESSION_ESCALATED` and terminal `RETIRED`, paired with plain-language *Why it's here* and *Recommended next action* guidance on Spec Detail, Drift Workbench, and Approvals Inbox.
- **Inline Artifact Evidence without CORS/XSS Risk (`GET /api/v1/artifacts/{id}/content`, `ArtifactLinkList.tsx`)**:
  - Failure screenshots (`image/png`, `image/jpeg`, `image/webp`) render inline via short-lived presigned `Content-Disposition: inline` URLs with a native `<dialog>` lightbox zoom modal.
  - Text/DOM snapshots (`error-context.md`, `text/markdown`, `text/plain`, `application/json`) load via a dedicated tenant-scoped, redirect-blocked, 128 KiB-bounded server proxy endpoint (`GET /api/v1/artifacts/{id}/content`) enforcing `WithTenantTx` RLS, repo/record scope, `orgs/{org_id}/repos/{repo_id}/` key-prefix verification, and a strict text MIME allowlist (rejecting HTML/SVG/JS/binary with `415 Unsupported Media Type`) and rendered strictly as plain text `<pre>` (zero `dangerouslySetInnerHTML`).
  - `trace.zip` artifacts provide 1-click presigned download alongside a Playwright Trace Viewer helper.
- **Streamlined Governance & Live Re-Run Tracking (`ApprovalsInboxView.tsx`, `DriftWorkbenchView.tsx`, `SpecDetailView.tsx`)**:
  - **Approvals Inbox**: Visual Zero-Overlap Proof Strip (verified-SHA chips per evaluated PR), visual Burn-In Proof Bar, **Recent Autonomous Transitions 1-Click Undo** banner (`POST /api/v1/quarantines/{id}/revert`), and guarded keyboard triage (`j`/`k`/`a`/`r`).
  - **Drift Workbench**: Inline evidence alongside baseline-vs-observed diffs, plain-language consequence cards, 1-click **Dispatch Agent**, and `j`/`k` navigation.
  - **Spec Detail**: Auto-polling (5s while active) **Live Re-Run Tracker** (`HEARTBEAT` / `BURN_IN` / `DIAGNOSE` + manual triggers + GitHub Actions run links), per-spec **Human Lock** toggle (`PUT /api/v1/specs/{id}/human-lock`), and 1-Click Undo for `policy_engine` quarantines.
- **Pre-Quarantine Flake Radar (`GET /api/v1/specs/flake-radar`, `SpecsList.tsx`) & Owner Team Filtering (`QuarantineQueue.tsx`)**: Added an `org_id`-scoped Flake Radar query ranking `HEALTHY` specs by distinct failing PRs, failed/flaky-retry runs, and total retries over 7/14/30-day windows, alongside Owner Team filtering on the Quarantine Queue.
- **`qctl` ANSI Stripping & Check Run Polish (`packages/qctl/runner/summary.go`, `ghchecks.go`, `IngestRunResponse.pending_approvals_count`)**: Stripped CSI/OSC/2-byte ANSI escape sequences before rendering terminal summaries, `$GITHUB_STEP_SUMMARY`, and GitHub Check Run annotations; added a repo-scoped `pending_approvals_count` to `POST /api/v1/ingest/runs` so Check Runs surface a direct `/approvals` deep link whenever proposals await human review.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| :--- | :--- |
| **Fetching `error-context.md` directly from S3/MinIO via browser `fetch(presignedUrl)`** | Fails on browser CORS unless every customer's S3/R2/MinIO bucket is manually configured with exact Web UI CORS origins, and offers no server-side 128 KiB UTF-8 truncation cap. Proxying strictly allowlisted text MIME types via `GET /api/v1/artifacts/{id}/content` solves CORS uniformly while preserving RLS and preventing stored XSS. |
| **Computing Flake Radar client-side by paginating `GET /api/v1/specs`** | `ListSpecs` returns only the single latest run outcome per spec and cannot compute cross-PR failure counts or retry rates across a 14-day window; a dedicated tenant-isolated SQL aggregation query computes exact pre-quarantine rankings in one round-trip. |
| **Keeping `[data-legacy-surface="true"]` indefinitely after Phase 7** | CSS variable overrides on Tailwind color utilities create subtle contrast surprises whenever new utility classes are added; retiring the bridge in `7C` guarantees every view consumes semantic design tokens directly. |
| **Rendering `error-context.md` through a raw HTML Markdown compiler** | Playwright DOM/ARIA snapshots contain untrusted page content from tested applications; rendering as structured plain text inside `<pre>` eliminates stored XSS attack surface (Invariant #26). |

---

## Consequences

- **Positive**: Every user-facing screen in `apps/web` now shares a cohesive Light/Dark design system with zero legacy CSS shims, self-serve onboarding and policy/integration management, <3-second lifecycle visibility, inline Playwright evidence inspection, pre-quarantine Flake Radar, 1-click Undo / Human Lock controls, and clean ANSI-free `qctl` Check Runs—verified end-to-end under `go test -race ./...`, `next build`, and live Playwright E2E (`make test-web-e2e`).
- **Trade-offs**: `GET /api/v1/artifacts/{id}/content` routes bounded text previews (max 128 KiB) through the Go API rather than directly from object storage, trading negligible server bandwidth on text files for zero-CORS reliability, strict MIME enforcement, and unified RLS/record-scope auditing.
