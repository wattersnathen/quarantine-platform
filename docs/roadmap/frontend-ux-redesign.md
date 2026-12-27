# Frontend UI/UX Refactor & Redesign Blueprint (Future Roadmap)

> **Status**: Captured for future execution — **do not implement yet**.
> **Origin**: Post-MVP live pilot (`5A`) first-hand evaluation against `wattersnathen/quarantine-pilot-sandbox`.

---

## 1. Core Diagnosis — Why the MVP UI Needs a Ground-Up Design Pass

The Phase 1–4 Next.js UI (`apps/web`) proved every backend capability end-to-end, but live pilot usage surfaced four structural UX flaws that must be solved before rolling out to broader engineering teams:

1. **Unmistakably "LLM-Generated" Visual Aesthetic**:
   - Heavy default dark-slate/indigo Tailwind boilerplate (`bg-slate-950`, generic bordered cards, uniform pill badges, emoji/icon clutter) makes the product look prototypical rather than a crafted internal developer platform.
2. **Text-Heavy Pages & Poor Whitespace Rhythm**:
   - Key pages (`/specs`, `/drift`, `/approvals`, `/settings`) rely on dense blocks of prose, raw JSON/metadata strings, and cramped card grids with little visual hierarchy, breathing room, or scannable structure.
3. **High Tribal Knowledge Required (Non-Intuitive Workflows)**:
   - During live pilot execution, knowing *what to do next* (e.g., mint an org-wide `user` key with both `repos:write` and `quarantine:approve`, register `path_prefixes`, toggle `soft_fail` vs. `skip`, trigger Heartbeat, inspect Drift vs. Approvals) was only obvious because the builder walked through the process step by step. A first-time engineer or EM landing on the app would not intuitively understand the lifecycle or next action.
4. **CLI/`curl` Gaps for Day-1 Setup & Day-2 Rule Changes**:
   - Because this is an internal developer-productivity platform, adoption lives or dies on **low effort, low friction, easy onboarding, and easy rule adjustments**. Today, configuring GitHub/Slack/Jira integrations, `path_prefixes`, repo policy overrides (`burn_in_runs`, SLA windows, autonomy tiers), and outbound agent webhooks still requires `curl` calls.

---

## 2. Design Principles for the Formal Redesign

1. **Formal, Intentional Design System (Anti-"LLM-Slop")**:
   - Establish a deliberate design token system (typography scale, 8px spatial grid, disciplined surface elevation, semantic status tokens, and intentional **light mode default + optional dark mode**—or a refined neutral monochrome surface with sparing, high-signal color reserved strictly for state and urgency).
   - Draw inspiration from high-craft engineering tools (Linear, Stripe Workbench, Vercel, Buildkite): crisp hairline borders, generous whitespace, tabular numerals (`font-variant-numeric: tabular-nums`) for counts/MTTU/percentages, and clear typographic contrast between primary identifiers, secondary metadata, and actions.
   - Replace generic text-filled cards with **scannable tables, structured key-value inspection rails, visual state steppers, and progressive disclosure** (raw JSON and deep technical metadata stay tucked behind drawers/tabs, never dumped inline).
2. **Action-First, Self-Explanatory Screens (Zero Tribal Knowledge)**:
   - Every detail view answers three questions in under 3 seconds:
     1. **Where is this spec right now?** (Visual lifecycle stepper covering the main recovery path `HEALTHY → PROPOSED_QUARANTINE → QUARANTINED → CANDIDATE_RECOVERY (Burn-In) → PROPOSED_UNQUARANTINE → HEALTHY` plus explicit side branches for `DRIFT_DETECTED → DIAGNOSING → REGRESSION_ESCALATED` and terminal `RETIRED`.)
     2. **Why is it here?** (Concise visual evidence summary: inline screenshot, error diff, PR-overlap badge, or `3/3` Burn-In progress bar.)
     3. **What is the single recommended next action, and what will happen if I click it?** (One clear primary CTA with plain-language consequence text; secondary actions grouped cleanly.)
3. **Zero-Friction Internal Onboarding & Live Rule Editing**:
   - No engineer should ever need to mint an API key or run `curl` to connect a repo or adjust org/repo quarantine policies. Authenticated Clerk admins configure everything directly through guided UI flows.
4. **Progressive Complexity (Safe Defaults First, Power Controls One Click Away)**:
   - Teams can adopt the platform with our **Opinionated Default Template** in under 3 minutes, then layer Org Defaults → Repo Overrides → Spec Rules whenever they need custom behavior.

---

## 3. Guided Onboarding Experience (Org & Repo Rules First)

Replace the current raw `/settings` form dump with a **First-Run Guided Setup & Rules Onboarding Flow** (re-enterable anytime from Settings):

1. **Step 1 — Organization Posture & Starter Template**:
   - Pick an opinionated starter template for the org (see `docs/roadmap/configurable-autonomy-and-mcp.md`):
     - *Shadow / Observe-Only (Optional 1–2 Week Trial)*: Compute noise-saved ROI and zero-missed-regression proof without changing native CI exit codes.
     - *Supervised (Default)*: Humans approve all quarantine & unquarantine proposals.
     - *Guardrailed Auto-Recovery*: Humans approve quarantines; clean `N/N` Burn-In auto-restores `HEALTHY`.
     - *Evidence-Based Autonomy / MCP-Driven*: Org-configured deterministic rules + connected `/mcp` client with hard ceilings & human override locks.
   - Set org-wide safety ceilings (max quarantine budget cap, min Burn-In runs, SLA escalation thresholds, token-spend alert ceiling).
2. **Step 2 — Connect Repository & Integration**:
   - Connect GitHub via **Mode B (GitHub App installation picker)** or **Mode A (repo webhook)** with one-click HMAC secret generation, copyable webhook URL, and auto-detected Playwright `testDir` (`path_prefixes`, e.g., `tests`).
   - Optionally connect Slack (channel + approval cards) and Jira (project + issue type) with live **"Send Test Event"** verification.
3. **Step 3 — Repository Rules & Overrides**:
   - Clean side-by-side table showing **Org Default** vs. **This Repo Override** (e.g., `burn_in_runs`, `default_enforcement_mode`, `max_quarantined_specs`, critical-path `spec_overrides` like `tests/payments/** -> always require human approval`) plus live `quarantine.yaml` sync status.
4. **Step 4 — Copy CI Snippet & Verify First Run**:
   - Choose Tier 0 (`qctl` GitHub Action) or Tier 1 (`@quarantine/playwright-reporter`), mint a single repo-scoped CI key inline, copy the exact YAML snippet, and show a live **"Waiting for first test run..."** status indicator that turns green as soon as `POST /api/v1/ingest/runs` arrives.

---

## 4. Screen-by-Screen UX Refactor Plan

### A. Navigation & Global Shell
- Simplify top-level nav around clear mental models:
  - **Inbox** (`/approvals` + open Drift Incidents needing attention — unified "Needs Your Action" queue with live count badge)
  - **Quarantines** (active quarantined/recovering specs, filterable by **Owner Team** from `CODEOWNERS` / `git blame`, state, SLA urgency)
  - **Specs & Flake Radar** (all tracked specs + pre-quarantine "Top Noisy Healthy Specs" leaderboard showing cross-PR failures & flaky retry rates)
  - **Analytics & Telemetry** (CI Noise Saved, MTTU, Team SLA Heatmap, **MCP & LLM Token Spend / Efficiency**)
  - **Rules & Setup** (Org Policy, Repo Policies, Integrations, API Keys, Agent Webhooks & MCP Setup)
- Support global `Cmd+K` command palette (jump to spec, repo, PR, or trigger action) and keyboard triage (`j`/`k`, `a`, `r`) in Inbox & Drift views.

### B. Drift Workbench (`/drift`) & Spec Detail (`/specs/[id]`)
- **Inline Evidence Viewers** (no mandatory file downloads):
  - Render MinIO presigned failure screenshots (`image/png`) directly beside the baseline-vs-observed error diff with lightbox zoom.
  - Render Playwright `error-context.md` (ARIA/DOM snapshot) in a structured collapsible viewer and provide a 1-click **"Download trace.zip"** + **"Open in Playwright Trace Viewer"** helper.
- **Visual Lifecycle Stepper & Live Re-Run Tracker**:
  - Replace text status badges with a clean horizontal lifecycle bar showing current stage and completed gates.
  - Auto-poll in-flight `HEARTBEAT` / `BURN_IN` / `DIAGNOSE` jobs (`PENDING → DISPATCHED → 2/3 shards passed`) with direct links to GitHub Actions runs.
- **Plain-Language Resolution Cards**:
  - Explain clearly what each Drift resolution does before clicking (*"Append Signature: keeps spec quarantined and masks this new error too"* vs. *"Escalate Regression: moves to `REGRESSION_ESCALATED` and blocks CI until fixed"* vs. *"Link Fix PR: moves to `CANDIDATE_RECOVERY`; automatically starts Burn-In on merge when GitHub merge automation is enabled and the PR targets the repo's default branch—or immediately starts Burn-In for an already-merged PR via `trigger_burn_in` / manual Burn-In trigger"*).

### C. Approvals Inbox (`/approvals`)
- Scannable 2-pane layout with generous whitespace and visual proof chips:
  - **Zero-Overlap Proof Strip**: green verified-SHA checkmarks per evaluated PR (`PR #2 README.md`, `PR #3 docs/pilot-note.md`) rather than dense text tables.
  - **Burn-In Proof Bar**: visual `3 / 3 clean passes (cycle 1)` progress indicator with link to the rerun workflow.
  - **1-Click Undo / Human Override** banner on recent automated transitions (once autonomy tiers are enabled).

### D. Self-Serve Integrations, Policy & Agent/MCP Control Plane (`/settings`)
- **Policy & Autonomy Matrix**: Visual table of all policy fields with clear provenance pills (`Platform Default`, `Org Policy`, `Repo Override`, `quarantine.yaml`, `Clamped by Org Ceiling`) and instant inline editing + reset-to-inherited controls.
- **Agent Webhooks & MCP Hub**:
  - Register/rotate/test outbound HMAC-signed agent webhooks, inspect delivery logs & scoped token revocations.
  - One-click **"Dispatch Agent"** button on Drift Incidents and SLA-breached specs.
  - Copyable `/mcp` client configuration snippets (Claude Code, Cursor, Antigravity, custom HTTP MCP clients) with scope previews.

### E. Embedded MCP-Powered Assistant (Contextual Sidekick)
- Add an optional, collapsible **Platform Assistant** drawer (powered directly by our own tenant-scoped `/mcp` server under the logged-in user's RBAC & RLS—never bypassing domain services or Invariant #18):
  - **Contextual Help for New Users**: *"What should I do on this page?"*, *"Why was this spec flagged as drift?"*, *"Walk me through fixing and unquarantining this test."*
  - **Guided Policy & Rule Changes**: *"Set Burn-In to 5 runs for `web-e2e` and require human approval on `tests/payments/**`"* → assistant previews the exact policy diff & provenance impact for 1-click human confirmation.
  - **Strict Token & Telemetry Hygiene**: Assistant calls are metered under the same MCP/LLM observability pipeline (see `docs/roadmap/configurable-autonomy-and-mcp.md`) and never auto-execute destructive or approval actions without explicit human confirmation.

### F. CI Surface Polish (`qctl` Check Runs & GitHub App Actions)
- Strip raw ANSI escape codes (`\x1b[...m`) from Playwright JSON error messages before rendering `qctl` summaries and GitHub Check Run annotations (`packages/qctl/runner/summary.go`, `ghchecks.go`).
- Add a collapsed `<details>` section for `Skipped by Manifest` specs and a direct link to `/approvals` whenever pending proposals exist for the repo.
- Once **Mode B (GitHub App)** is validated, support native GitHub Check Run `requested_action` buttons (e.g., *"Propose Quarantine"*, *"Run Diagnose with Trace"*) directly inside the GitHub PR Checks tab.

---

## 5. Recommended Future Execution Sequence (Aligned with Phase 6 & Phase 7)

When we execute this redesign, break it into isolated single-slice phases per `AGENTS.md`:
1. **`6C` (Early High-Leverage Win)** — Embedded `/mcp`-Powered Assistant Drawer backed by `6A`'s metered `/mcp` server (`diagnose_repo_setup`, policy-diff drafting, contextual triage guidance).
2. **Phase 7A — Design Foundations & Shell**: Formal design tokens (light/dark), typography/spacing scale, new navigation shell, and `Cmd+K` palette.
3. **Phase 7B — Self-Serve Onboarding & Control Plane**: Org/Repo Rules Onboarding Wizard (including Shadow Mode toggle), Policy Provenance Editor, Integrations Manager (Mode A + Mode B GitHub App), Agent/MCP Hub, and AI/MCP FinOps & Eval Telemetry tab.
4. **Phase 7C — Triage Surfaces Refactor & CI Polish**: Visual Lifecycle Stepper, Inline Screenshot/`error-context.md` Drift Workbench, streamlined Approvals Inbox, Flake Radar, and `qctl` ANSI stripping / Check Run polish.
