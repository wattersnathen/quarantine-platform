# Live Sandbox Pilot Runbook (`5A — Live Pilot Verification`)

This runbook proves the Quarantine Platform end-to-end against a real GitHub repository running Playwright in GitHub Actions, connected to your local Docker Compose Postgres/MinIO + Go API + Next.js Web UI.

> [!IMPORTANT]
> **Security Invariants Preserved Throughout This Pilot**:
> - `apps/api` always connects to PostgreSQL as non-superuser `app_user` (`NOBYPASSRLS`, Invariant #2).
> - All remote CI, webhook, and presigned S3 traffic uses **`https://`** (Invariant #23).
> - Never commit `.env` files, PATs, PEM keys, or `qtk_live_*` tokens to Git. Revoke temporary pilot tokens and stop tunnels immediately after verification.

---

## 1. Prerequisites & Safe Local Tool Setup

### 1.1 Safe Setup of `cloudflared` (HTTPS Quick Tunnels)
GitHub Actions runners and GitHub webhooks cannot reach `127.0.0.1`, and `qctl`, `@quarantine/playwright-reporter`, and `S3Presigner` enforce `https://` for non-loopback endpoints (Invariant #23). Cloudflare Quick Tunnels provide free, zero-account, ephemeral `https://*.trycloudflare.com` URLs that terminate as soon as you press `Ctrl+C`.

1. **Install via Homebrew**:
   ```bash
   brew install cloudflared
   cloudflared --version
   ```
2. **Start two separate tunnels in two dedicated terminals** (only while actively running the pilot):
   ```bash
   # Terminal A — Go API tunnel (for CI ingestion, manifests, presigning, and GitHub webhooks)
   cloudflared tunnel --url http://127.0.0.1:8080

   # Terminal B — Local MinIO tunnel (for HTTPS presigned PUT/GET of Playwright traces & screenshots)
   cloudflared tunnel --url http://127.0.0.1:9000
   ```
3. **Record the two generated HTTPS URLs**:
   - `API_TUNNEL_URL="https://<api-random>.trycloudflare.com"`
   - `MINIO_TUNNEL_URL="https://<minio-random>.trycloudflare.com"`
4. **Safety notes**:
   - Never expose port `5434` (Postgres) or `9001` (MinIO Admin Console) via a tunnel.
   - MinIO port `9000` stays private by default: uploads/downloads succeed **only** with short-lived AWS SigV4 presigned URLs minted by `apps/api` under `orgs/{org_id}/...`.
   - Quick tunnel URLs rotate every restart; stop both `cloudflared` processes when done so nothing remains publicly reachable.

### 1.2 Safe Setup of `GEMINI_API_KEY` (Optional Stage 2 LLM Drift & PR-Diff Semantic Check)
- **What it enables**: Live `pgvector` embeddings + Gemini classification in `DriftClassifyWorker` (`NEW_FAILURE_SIGNATURE` vs `SAME_FAILURE_SIGNATURE`) and `ProposalEvaluateWorker` (`LIKELY_UNRELATED` semantic check after the deterministic Go PR-diff overlap guardrail).
- **If left unset**: Both workers fail safe—Stage 2 flags unrecognized failures as `UNCERTAIN` (still opening `DRIFT_DETECTED` in the Drift Workbench), and Step 4 runs purely on the deterministic PR-diff overlap guardrail (`semantic_check.status = "unconfigured"`).
- **How to create & store safely**:
  1. Visit [Google AI Studio](https://aistudio.google.com/apikey) and create a dedicated API key in a non-production/pilot Google Cloud project (with a low daily spend/rate limit).
  2. Put `GEMINI_API_KEY=...` **only** inside your untracked `apps/api/.env` (never in `apps/web/.env.local`, never in GitHub Actions secrets, and never committed to git).
  3. Confirm `apps/api` logs `"gemini Stage 2 drift & PR-diff relevance classifiers enabled"` on startup.
  4. Delete or rotate the key in Google AI Studio after the pilot if you no longer need it.

---

## 2. Boot the Local Dev Stack

### 2.1 Start PostgreSQL 16 (`pgvector`) + MinIO + Auto-Create Artifact Bucket
```bash
make up-storage
docker ps --filter "name=quarantine-"
```
`minio-init` automatically creates the `quarantine-artifacts` bucket on startup (`docker ps -a --filter "name=quarantine-minio-init"` should show `Exited (0)`).

### 2.2 Configure `apps/api/.env`
Copy [apps/api/.env.example](../apps/api/.env.example) to `apps/api/.env` (gitignored):
```bash
cp apps/api/.env.example apps/api/.env
```
Populate the local values:
- `INTEGRATION_ENCRYPTION_KEY`: generate a 32-byte key with `openssl rand -hex 32`.
- `CLERK_JWKS_URL` & `CLERK_ISSUER`: match the Clerk Frontend API domain corresponding to your `apps/web/.env.local` publishable key (`https://<your-clerk-frontend-api>/.well-known/jwks.json` and `https://<your-clerk-frontend-api>`).
- `ARTIFACT_S3_PUBLIC_ENDPOINT`: set to `$MINIO_TUNNEL_URL` (from Section 1.1).
- `GEMINI_API_KEY`: optional key from Section 1.2.
- Leave the `GITHUB_*` token fields blank for the first boot until you grab your `org_id` from the UI/API in Step 2.4.

### 2.3 Start the Go API and Next.js Web UI
```bash
# Terminal C — Go API (runs goose migrations as owner, serves traffic as non-superuser app_user)
set -a && source apps/api/.env && set +a
go run ./apps/api/cmd/server

# Terminal D — Next.js Web UI (port 3000)
pnpm --dir apps/web dev
```
Verify health:
```bash
curl -sf http://127.0.0.1:8080/healthz
curl -sf "$API_TUNNEL_URL/healthz"
```

### 2.4 Sign In & Bootstrap Org, Repo, and Scoped API Keys
1. Open `http://localhost:3000` and sign in with Clerk, selecting (or creating) your pilot Clerk Organization.
2. Navigate to **Settings** (`/settings`):
   - Copy your **Organization UUID** (`ORG_ID`) shown on the Settings page.
   - Register your sandbox repository (`<owner>/<sandbox-repo>`) and copy its **Repository UUID** (`REPO_ID`).
   - Mint a **repo-scoped CI API key** (`actor_type = ci`, scopes: `runs:ingest`, `quarantine:read`, `repos:read`) → save as `SANDBOX_CI_KEY`.
   - Mint an **agent API key** (`actor_type = agent`, scopes: `quarantine:read`, `quarantine:propose`; note `quarantine:approve` is strictly disabled per Invariant #15) → save as `SANDBOX_AGENT_KEY`.

---

## 3. GitHub Integration Setup (Mode A: Single-Org-Pinned PAT vs. Mode B: GitHub App)

Choose **Mode A** for fast single-tenant local pilot verification, or **Mode B** for multi-tenant production validation.

### Mode A — Pilot Quickstart: Single-Org-Pinned Fine-Grained PAT + Repo Webhook

1. **Create a Fine-Grained Personal Access Token** in GitHub (**Settings → Developer settings → Personal access tokens → Fine-grained tokens**):
   - **Expiration**: Short (e.g., 7 days).
   - **Repository access**: *Only select repositories* → select ONLY `<owner>/<sandbox-repo>`.
   - **Repository permissions**:
     - `Actions`: **Read and write** (required for `workflow_dispatch` Heartbeat & Burn-In)
     - `Pull requests`: **Read-only** (required for Step 4 PR-diff overlap & Step 5 PR-merge Burn-In)
     - `Contents`: **Read-only** (optional, for `CODEOWNERS` / `git blame` ownership resolution)
     - `Metadata`: **Read-only** (auto-selected)
2. **Pin the PAT strictly to your single Org UUID & Repo in `apps/api/.env`** (Invariant #23 / CWE-862), then restart `apps/api`:
   ```bash
   GITHUB_DISPATCH_TOKEN=github_pat_...
   GITHUB_DISPATCH_ALLOWED_ORG_ID=<ORG_ID>
   GITHUB_PR_TOKEN=github_pat_...
   GITHUB_PR_ALLOWED_ORG_ID=<ORG_ID>
   GITHUB_PR_ALLOWED_REPOS=<owner>/<sandbox-repo>
   GITHUB_OWNERSHIP_TOKEN=github_pat_...
   GITHUB_OWNERSHIP_ALLOWED_ORG_ID=<ORG_ID>
   GITHUB_OWNERSHIP_ALLOWED_REPOS=<owner>/<sandbox-repo>
   ```
3. **Register per-tenant GitHub webhook config with `path_prefixes: ["tests"]`** (maps Git paths like `tests/flaky.spec.ts` to Playwright `testDir`-relative `flaky.spec.ts`). Mint a short-lived **org-wide** (`Repository Scope: All org repositories`) human `user` API key with **both** `repos:write` and `quarantine:approve` in `/settings` (or use a Clerk admin session token):
   ```bash
   WEBHOOK_SECRET="$(openssl rand -hex 32)"
   curl -sf -X PUT http://127.0.0.1:8080/api/v1/integrations/github \
     -H "Authorization: Bearer <HUMAN_USER_API_KEY>" \
     -H "Content-Type: application/json" \
     -d "{
       \"external_tenant_id\": \"pilot-sandbox\",
       \"enabled\": true,
       \"credentials\": { \"webhook_secret\": \"${WEBHOOK_SECRET}\" },
       \"settings\": {
         \"auto_migrate_renames\": true,
         \"auto_burn_in_on_pr_merge\": true,
         \"trigger_burn_in_on_spec_touch\": true,
         \"path_prefixes\": [\"tests\"]
       }
     }"
   ```
4. **Create the GitHub Repository Webhook** on `<owner>/<sandbox-repo>` (**Settings → Webhooks → Add webhook**, or via `gh api`):
   - **Payload URL**: `${API_TUNNEL_URL}/api/v1/webhooks/github/pilot-sandbox`
   - **Content type**: `application/json`
   - **Secret**: `${WEBHOOK_SECRET}`
   - **Events**: *Let me select individual events* → check **Pull requests** only.

---

### Mode B — Future Production / Multi-Tenant Validation: GitHub App

Use this mode to validate full multi-tenant per-installation authority (CWE-862) without any static PATs.

1. **Create a GitHub App** (**GitHub Settings → Developer settings → GitHub Apps → New GitHub App**):
   - **Webhook**: Active, URL = `https://<your-api-domain>/api/v1/webhooks/github/<installation_id>` (preferred per-tenant route verifying against the encrypted secret stored via `PUT /api/v1/integrations/github`; if using the unscoped `/api/v1/webhooks/github` route instead, you must also set `GITHUB_WEBHOOK_SECRET` in `apps/api/.env` matching the App's webhook secret).
   - **Repository permissions (least privilege)**:
     - `Actions`: **Read and write** (`workflow_dispatch` for Heartbeat / Burn-In / Diagnose)
     - `Checks`: **Read and write** (Server-published GitHub App Check Runs & interactive `requested_action` buttons)
     - `Contents`: **Read-only** (`CODEOWNERS`, `quarantine.yaml` sync, blame ownership)
     - `Pull requests`: **Read-only** (PR-diff overlap verification & PR-merge file lists)
     - `Metadata`: **Read-only** (required by GitHub)
   - **Subscribe to events**: `Pull request`, `Check run`.
   - Generate and download a **Private key (`.pem`)** and note the numeric **App ID**.
2. **Install the GitHub App** on your target GitHub account/org (selecting the target repo(s)) and note the numeric **Installation ID** from the installation URL (`/settings/installations/<INSTALLATION_ID>`).
3. **Configure `apps/api/.env`** (remove or clear `GITHUB_DISPATCH_TOKEN` / `GITHUB_PR_TOKEN` / `GITHUB_OWNERSHIP_TOKEN` — `GITHUB_APP_ID` takes precedence automatically):
   ```bash
   GITHUB_APP_ID=<numeric-app-id>
   GITHUB_APP_PRIVATE_KEY="$(cat /path/to/app.private-key.pem)"
   ```
   *(Because `apps/api` passes `GITHUB_APP_PRIVATE_KEY` directly to `encoding/pem.Decode`, it MUST contain real newlines—do not replace newlines with literal `\n` characters.)*
4. **Bind the Installation to Your Organization (Anti-Squatting Ownership Gate)**:
   ```bash
   curl -sf -X POST http://127.0.0.1:8080/api/v1/integrations/github/installations \
     -H "Authorization: Bearer <HUMAN_USER_API_KEY>" \
     -H "Content-Type: application/json" \
     -d '{
       "github_installation_id": 12345678,
       "github_account_login": "<github-owner>",
       "allowed_repositories": ["<github-owner>/<sandbox-repo>"]
     }'
   ```
5. **Register or Upgrade the Repository with `github_installation_id`**:
   - For a **new repository**: `POST /api/v1/repos` with `"github_installation_id": 12345678` (or via `/settings?tab=onboarding`).
   - For an **existing Mode A repository**: upgrade in-place via `/settings?tab=integrations` (**Repository Installation Bindings**) or:
     ```bash
     curl -sf -X PATCH http://127.0.0.1:8080/api/v1/repos/<REPO_ID>/github-installation \
       -H "Authorization: Bearer <HUMAN_USER_API_KEY>" \
       -H "Content-Type: application/json" \
       -d '{"github_installation_id": 12345678}'
     ```
     *(Requires human approval authority: `actor_type = user`, `repos:write` + `quarantine:approve`. Passing `null` only removes the repository's installation binding—it does **not** fall back to PAT-based Mode A while `GITHUB_APP_ID` is configured; new dispatches fail closed until rebound or until the server is switched to [Mode A](#mode-a--pilot-quickstart-single-org-pinned-fine-grained-pat--repo-webhook).)*
   - Configure `PUT /api/v1/integrations/github` (or `/settings?tab=integrations`) with `"external_tenant_id": "12345678"` (matching the numeric installation ID), the App's `webhook_secret`, and optionally `"publish_check_runs": true`, `"check_run_name": "Quarantine Platform"`, `"app_base_url": "https://<your-web-domain>"`, and `"allowed_approver_github_logins": ["<your-github-login>"]` (fail-closed human approver allowlist for interactive Check Run buttons; Shadow Mode repos automatically omit mutating buttons).
6. **Verify CWE-862 & Check Run `requested_action` isolation**: Attempting to register a repository owned by a different GitHub account/org under that installation ID returns `403 github_installation_unauthorized`, `DispatchRerunWorker` / `ProposalEvaluateWorker` / `PublishCheckRunWorker` mint short-lived tokens scoped strictly to that single repository, and clicking an interactive Check Run button as a GitHub user not listed in `allowed_approver_github_logins` (or as any `Bot` sender) returns `403 Forbidden`.

---

## 4. Prepare Pilot Artifacts & Sandbox GitHub Repository

### 4.1 Build Pinned Linux `qctl` Binary & Pack `@quarantine/playwright-reporter`
From this monorepo root:
```bash
make build-qctl-linux
# Outputs bin/qctl-linux-amd64 and prints its 64-char SHA-256 checksum!

make pack-reporter
# Outputs bin/quarantine-playwright-reporter-0.1.0.tgz
```

### 4.2 Create & Seed the Sandbox Repository
1. Create a fresh sandbox repo (e.g., `gh repo create <owner>/quarantine-pilot-sandbox --private --clone`).
2. Upload `bin/qctl-linux-amd64` as a GitHub Release asset on the sandbox repo (e.g., tag `pilot-tools-v1`) so `quarantine-rerun.yml` and `ci.yml` can download it over HTTPS with SHA-256 verification:
   - **Important**: If the sandbox repo is private, `curl` against a private release asset URL requires auth; either make the sandbox repo **public** (recommended for a zero-secret test sandbox containing only toy Playwright specs) or host the `qctl` asset in a public release / download via `gh release download` in your workflow.
3. Configure Sandbox Repository **Secrets & Variables** (**Settings → Secrets and variables → Actions**):
   - **Secret** `QUARANTINE_API_KEY`: `<SANDBOX_CI_KEY>`
   - **Variable** `QUARANTINE_API_URL`: `${API_TUNNEL_URL}`
   - **Variable** `QUARANTINE_REPO_ID`: `<REPO_ID>`
   - **Variable** `QUARANTINE_DASHBOARD_URL`: `http://localhost:3000`
   - **Variable** `QCTL_DOWNLOAD_URL`: `https://github.com/<owner>/quarantine-pilot-sandbox/releases/download/pilot-tools-v1/qctl-linux-amd64`
   - **Variable** `QCTL_SHA256`: `<64-char sha256 from make build-qctl-linux>`
4. Copy [infra/workflows/quarantine-rerun.yml](../infra/workflows/quarantine-rerun.yml) into the sandbox repo at `.github/workflows/quarantine-rerun.yml` and push to `main`.
5. Vendor `quarantine-playwright-reporter-0.1.0.tgz` into the sandbox repo (e.g., `vendor/quarantine-playwright-reporter-0.1.0.tgz`) and reference `"@quarantine/playwright-reporter": "file:./vendor/quarantine-playwright-reporter-0.1.0.tgz"` in the sandbox's `package.json`.
6. Lower `burn_in_runs` to `3` on the sandbox repo (via `PUT /api/v1/repos/{REPO_ID}/policy` with `{"burn_in_runs": 3}`) if you want fast ~1-minute Burn-In loops during the pilot (or keep default `10` to exercise full 5-shard parallel Burn-In).

---

## 5. End-to-End 5-Step Pilot Verification Checklist

### Step 1 — Tier 0 `qctl` Soft-Fail Quarantine & Annotated Check Run
1. Open a PR adding a failing Playwright spec (`tests/flaky.spec.ts` throwing a deterministic error/timeout) with Tier 0 `.github/workflows/ci.yml` running `qctl run` (with `--github-checks` and `permissions: { contents: read, checks: write }`).
2. Confirm CI fails red, `Quarantine Guard` Check Run posts a blocking failure annotation + deep link (`/specs/<spec_id>`), and the spec appears in **Specs Explorer** (`/specs`).
3. Click **1-click Quarantine** (`soft_fail`) on the spec in the Web UI.
4. Re-run the PR workflow → confirm `qctl` obeys server `ci_verdict = pass`, exits `0` (green PR), and the `Quarantine Guard` Check Run shows 0 blocking failures with the masked failure collapsed under `<details>`.

### Step 2 — Tier 1 `@quarantine/playwright-reporter`, MinIO Artifacts & Stage 2 Drift
1. Switch the PR workflow to Tier 1 (`@quarantine/playwright-reporter` + `withQuarantineSkip` in `playwright.config.ts`, `trace: 'retain-on-failure'`, `screenshot: 'only-on-failure'`, running `npx playwright test` directly without `qctl` so runs aren't double-ingested).
2. Mutate `tests/flaky.spec.ts` to fail with a **different** assertion/error type and push to the PR.
3. Confirm:
   - Reporter uploads `trace.zip` and failure screenshot to MinIO via `$MINIO_TUNNEL_URL` (`artifacts uploaded: 2`).
   - Stage 1 fingerprint misses → River `DriftClassifyWorker` runs → spec transitions to **`DRIFT_DETECTED`** (Gemini verdict `NEW_FAILURE_SIGNATURE`, or `UNCERTAIN` if unconfigured).
   - Open **Drift Diagnosis Workbench** (`/drift`), verify side-by-side baseline vs. observed diff, download the presigned `trace.zip` / screenshot from MinIO, and resolve the incident (e.g., *Append Signature* → back to `QUARANTINED`, or resolve via `/mcp` `submit_drift_diagnosis`).

### Step 3 — Discovery-Time `skip` Mode & Heartbeat Re-Run on `main`
1. In the Web UI, toggle the quarantined spec from `soft_fail` to **`skip`**.
2. Re-run the PR workflow → confirm `withQuarantineSkip` excludes the spec at discovery time, native Playwright report shows **zero** native `skipped` clutter, and platform ingests `skipped_by_manifest` + `manifest_version`.
3. Trigger a **Heartbeat** re-run (`POST /api/v1/quarantines/{record_id}/reruns` with `{"mode": "HEARTBEAT"}` or click **Run Heartbeat** in Spec Detail) → confirm River `DispatchRerunWorker` dispatches `.github/workflows/quarantine-rerun.yml` on `main`, executes the skipped spec cleanly (`QUARANTINE_SKIP_MANIFEST=false`), and updates `last_confirmed_at`.

### Step 4 — Agent Proposal, Blocked Self-Approval (`403`) & Approvals Inbox
1. Add a second healthy spec (`tests/cross-pr-flake.spec.ts`) on `main` that fails deterministically in CI (or trigger via `/mcp` `propose_quarantine`).
2. **Built-in PR-diff Proposal Worker path**: Open **2 separate PRs** that touch only unrelated files (e.g., `README.md`, `docs/note.md` — zero overlap with `tests/cross-pr-flake.spec.ts`). After both PR CI runs ingest `UNQUARANTINED_FAILURE`, confirm River `ProposalEvaluateWorker` verifies `commit_sha` + zero PR-diff overlap and creates `PROPOSED_QUARANTINE` + a `PENDING` `QUARANTINE_PROPOSAL` in `approval_requests`. *(Alternatively, invoke `/mcp` `propose_quarantine` with `SANDBOX_AGENT_KEY`.)*
3. **Negative Agent Self-Approval Check (Invariant #15)**: Attempt to approve the proposal using `SANDBOX_AGENT_KEY`:
   ```bash
   curl -i -X POST "http://127.0.0.1:8080/api/v1/quarantines/${RECORD_ID}/approvals/${APPROVAL_ID}" \
     -H "Authorization: Bearer ${SANDBOX_AGENT_KEY}" \
     -H "Content-Type: application/json" \
     -d '{"decision":"approve","surface":"api"}'
   ```
   Confirm HTTP **`403 Forbidden`** (`agent_approval_forbidden`).
4. Open **Approvals Inbox** (`/approvals`) in Next.js as your Clerk human user, inspect the PR diff-overlap proof & audit trail, and click **Approve** → confirm spec activates to `QUARANTINED`.

### Step 5 — Fix PR Merge → Automatic Burn-In → Unquarantine → Analytics
1. Open a fix PR that fixes `tests/flaky.spec.ts` so it passes reliably, and **merge it into `main`**.
2. Confirm GitHub delivers the `pull_request` (`closed`, `merged: true`) webhook to `${API_TUNNEL_URL}/api/v1/webhooks/github/pilot-sandbox`:
   - `apps/api` verifies HMAC-SHA256 (`X-Hub-Signature-256`), matches `tests/flaky.spec.ts` via `path_prefixes: ["tests"]`, transitions the spec to **`CANDIDATE_RECOVERY`**, and atomically enqueues a **`BURN_IN`** River job.
   - `.github/workflows/quarantine-rerun.yml` runs the Burn-In matrix shards on `main` and ingests `N/N` clean passes → spec transitions to **`PROPOSED_UNQUARANTINE`** with a `PENDING` `UNQUARANTINE_PROPOSAL`.
3. Open **Approvals Inbox** (`/approvals`), verify the Burn-In proof (`passed_iterations / required_burn_in`, `recovery_cycle`), and approve **Unquarantine**.
4. Confirm:
   - Spec returns to **`HEALTHY`**.
   - **Analytics Dashboard** (`/analytics`) displays incremented **CI Builds Unblocked (noise saved)**, **Masked Known Failures**, **Skipped by Manifest**, and **MTTU** sample count.

---

## 6. Post-Pilot Cleanup Checklist

- [ ] Stop both `cloudflared` tunnel processes (`Ctrl+C`).
- [ ] Revoke the temporary Fine-Grained GitHub PAT (and delete/disable the GitHub webhook on the sandbox repo).
- [ ] Revoke or rotate the pilot `GEMINI_API_KEY` if no longer needed.
- [ ] Run `make down` to stop local Docker containers (or keep volumes if continuing development).
