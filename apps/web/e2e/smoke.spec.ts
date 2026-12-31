import { expect, test } from '@playwright/test';

const API_URL = process.env.E2E_API_URL ?? 'http://127.0.0.1:18080';

test.describe('Phase 1D Web UI E2E Smoke (Live Go API + Postgres RLS)', () => {
  test('onboarding, API key minting, ingestion, 1-click quarantine, mode toggle, and multi-tenant org switching', async ({
    page,
    request,
  }) => {
    const uniqueSuffix = Date.now().toString(36);
    const repoName = `acme/shop-${uniqueSuffix}`;

    // 1. Navigate to Rules & Setup under Acme Engineering and verify Phase 7A Design Shell
    // defaults to Light Mode, persists Dark Mode toggle across reload, and collapses sidebar cleanly.
    await page.goto('/settings');
    await expect(page.getByTestId('org-summary')).toContainText('Acme Engineering');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('html')).not.toHaveClass(/dark/);

    // Toggle Dark Mode -> verify persistence across reload -> toggle back to Light Mode
    await page.getByTestId('theme-toggle-btn').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('html')).toHaveClass(/dark/);
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('html')).toHaveClass(/dark/);
    await page.getByTestId('theme-toggle-btn').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');

    // Toggle collapsible desktop sidebar
    await expect(page.getByTestId('app-sidebar')).toHaveAttribute('data-collapsed', 'false');
    await page.getByTestId('sidebar-collapse-btn').click();
    await expect(page.getByTestId('app-sidebar')).toHaveAttribute('data-collapsed', 'true');
    await page.getByTestId('sidebar-collapse-btn').click();
    await expect(page.getByTestId('app-sidebar')).toHaveAttribute('data-collapsed', 'false');

    // 2. Register a new repository and verify Effective Policy Inspector renders platform defaults
    await page.getByTestId('repo-name-input').fill(repoName);
    await page.getByTestId('register-repo-btn').click();
    await expect(page.getByTestId('effective-policy-panel')).toContainText('soft_fail');
    await expect(page.getByTestId('effective-policy-panel')).toContainText('platform_default');

    // 3. Mint a CI API key on the API Keys tab and capture its one-time plaintext token
    await page.getByTestId('settings-tab-keys').click();
    await page.getByTestId('api-key-name-input').fill(`Playwright CI ${uniqueSuffix}`);
    await page.getByTestId('mint-api-key-btn').click();
    const keyBanner = page.getByTestId('minted-api-key-banner');
    await expect(keyBanner).toBeVisible();
    const plaintextKey = (await page.getByTestId('minted-api-key-value').innerText()).trim();
    expect(plaintextKey.startsWith('qtk_live_')).toBe(true);

    // Fetch repo ID via the freshly minted CI key directly against Go API
    const reposResp = await request.get(`${API_URL}/api/v1/repos`, {
      headers: { Authorization: `Bearer ${plaintextKey}` },
    });
    expect(reposResp.status()).toBe(200);
    const reposJson = (await reposResp.json()) as {
      items: Array<{ id: string; github_full_name: string }>;
    };
    const createdRepo = reposJson.items.find((r) => r.github_full_name === repoName);
    expect(createdRepo).toBeDefined();

    // 4. Ingest Run #1 via minted API key: failing checkout spec + passing login spec -> ci_verdict: fail
    const ingest1 = await request.post(`${API_URL}/api/v1/ingest/runs`, {
      headers: { Authorization: `Bearer ${plaintextKey}` },
      data: {
        repo_id: createdRepo!.id,
        branch: 'feat/e2e-smoke',
        commit_sha: '111aaaa',
        pr_number: 101,
        observations: [
          {
            suite: 'web-e2e',
            file_path: 'tests/checkout.spec.ts',
            describe_hierarchy: ['Checkout'],
            test_title: 'completes payment',
            variant: 'chromium',
            raw_outcome: 'failed',
            duration_ms: 3400,
            error_type: 'TimeoutError',
            error_message: 'locator.click: Timeout 30000ms exceeded',
            stack_trace: 'at tests/checkout.spec.ts:24:11',
            failed_locator: "getByTestId('pay-btn')",
          },
          {
            suite: 'web-e2e',
            file_path: 'tests/login.spec.ts',
            test_title: 'signs in cleanly',
            variant: 'chromium',
            raw_outcome: 'passed',
            duration_ms: 600,
          },
        ],
      },
    });
    expect(ingest1.status()).toBe(201);
    const ingest1Body = (await ingest1.json()) as { ci_verdict: string };
    expect(ingest1Body.ci_verdict).toBe('fail');

    // 5. Browse Specs & Flake Radar -> verify noisy HEALTHY spec appears on Flake Radar -> open Spec Detail
    await page.getByTestId('nav-item-specs').click();
    await page.getByTestId('specs-tab-flake-radar').click();
    await expect(page.getByTestId('flake-radar-table')).toContainText('Checkout > completes payment');
    await expect(page.getByTestId('flake-radar-table')).toContainText('TimeoutError');
    await page.getByTestId('specs-tab-all').click();
    await expect(page.getByTestId('specs-table')).toContainText('Checkout > completes payment');
    await page.getByRole('link', { name: 'Checkout > completes payment' }).click();

    await expect(page.getByTestId('spec-title')).toHaveText('Checkout > completes payment');
    await expect(page.getByTestId('lifecycle-stepper')).toHaveAttribute('data-state', 'HEALTHY');
    await expect(page.getByTestId('run-timeline-strip')).toContainText('UNQUARANTINED_FAILURE');
    await expect(page.getByTestId('selected-run-inspector')).toContainText('TimeoutError');
    await expect(page.getByTestId('selected-run-inspector')).toContainText("getByTestId('pay-btn')");

    // Toggle per-spec Human Lock ON -> verify badge -> toggle OFF
    await page.getByTestId('spec-human-lock-btn').click();
    await expect(page.getByText('Human Locked')).toBeVisible();
    await page.getByTestId('spec-human-lock-btn').click();
    await expect(page.getByText('Human Locked')).toBeHidden();

    // 6. 1-Click Quarantine using observed failure signature -> verify Lifecycle Stepper & Live Re-Run Tracker
    await page
      .getByTestId('quarantine-reason-input')
      .fill('Known Stripe iframe hydration flake');
    await page.getByTestId('quarantine-submit-btn').click();

    await expect(page.getByTestId('lifecycle-stepper')).toHaveAttribute('data-state', 'QUARANTINED');
    await expect(page.getByTestId('live-rerun-tracker')).toBeVisible();
    await expect(page.getByTestId('signatures-list')).toContainText('TimeoutError');
    await expect(page.getByTestId('signatures-list')).toContainText('PRIMARY');
    await expect(page.getByTestId('audit-events-list')).toContainText('quarantine.activated');

    // 7. Ingest Run #2 with the same failure -> server masks it (ci_verdict: pass)
    const ingest2 = await request.post(`${API_URL}/api/v1/ingest/runs`, {
      headers: { Authorization: `Bearer ${plaintextKey}` },
      data: {
        repo_id: createdRepo!.id,
        branch: 'feat/e2e-smoke',
        commit_sha: '222bbbb',
        pr_number: 101,
        observations: [
          {
            suite: 'web-e2e',
            file_path: 'tests/checkout.spec.ts',
            describe_hierarchy: ['Checkout'],
            test_title: 'completes payment',
            variant: 'chromium',
            raw_outcome: 'failed',
            duration_ms: 2900,
            error_type: 'TimeoutError',
            error_message: 'locator.click: Timeout 30000ms exceeded',
            stack_trace: 'at tests/checkout.spec.ts:24:11',
            failed_locator: "getByTestId('pay-btn')",
          },
        ],
      },
    });
    expect(ingest2.status()).toBe(201);
    const ingest2Body = (await ingest2.json()) as { ci_verdict: string };
    expect(ingest2Body.ci_verdict).toBe('pass');

    await page.reload();
    await expect(page.getByTestId('run-timeline-strip')).toContainText('QUARANTINED_KNOWN');

    // 8. Quarantines queue: verify spec appears with 1 masked hit, Owner Team filter is visible, & toggle soft_fail -> skip
    await page.getByTestId('nav-item-quarantines').click();
    await expect(page.getByTestId('quarantine-team-filter')).toBeVisible();
    await expect(page.getByTestId('quarantine-table')).toContainText('Checkout > completes payment');
    await expect(page.getByTestId('quarantine-table')).toContainText('1 masked hit');
    await expect(page.getByTestId('quarantine-table')).toContainText('soft_fail');

    await page.getByRole('button', { name: 'Switch to skip' }).first().click();
    await expect(page.getByTestId('quarantine-table')).toContainText('skip');

    // 8b. Stage 2 Drift Detection & Drift Diagnosis Workbench E2E:
    // Ingest a NEW failure signature on the quarantined spec -> live River DriftClassifyWorker
    // creates an OPEN UNCERTAIN incident and transitions the spec to DRIFT_DETECTED.
    const ingestDrift = await request.post(`${API_URL}/api/v1/ingest/runs`, {
      headers: { Authorization: `Bearer ${plaintextKey}` },
      data: {
        repo_id: createdRepo!.id,
        branch: 'feat/e2e-drift',
        commit_sha: '333cccc',
        pr_number: 102,
        observations: [
          {
            suite: 'web-e2e',
            file_path: 'tests/checkout.spec.ts',
            describe_hierarchy: ['Checkout'],
            test_title: 'completes payment',
            variant: 'chromium',
            raw_outcome: 'failed',
            duration_ms: 1200,
            error_type: 'AssertionError',
            error_message: 'expect(response.status()).toBe(200) // Received 502 Bad Gateway',
            stack_trace: 'at tests/checkout.spec.ts:58:9',
            failed_locator: 'POST /api/payments',
            diagnostic_context: {
              datadog_trace: 'https://app.datadoghq.com/logs?trace=e2e-999',
            },
          },
        ],
      },
    });
    expect(ingestDrift.status()).toBe(201);

    // Deterministically wait for the async River drift.classify worker to commit the OPEN incident
    // before navigating to the Drift Workbench so slower CI runners never race a single fetch.
    await expect
      .poll(
        async () => {
          const driftListResp = await request.get(`${API_URL}/api/v1/drift-incidents?active_only=true`, {
            headers: { Authorization: `Bearer ${plaintextKey}` },
          });
          if (driftListResp.status() !== 200) return 0;
          const body = (await driftListResp.json()) as { items: Array<{ id: string }> };
          return body.items.length;
        },
        { timeout: 15000, intervals: [100, 250, 500] },
      )
      .toBeGreaterThanOrEqual(1);

    // Navigate to Drift Diagnosis Workbench and inspect the committed incident + Drift Lifecycle branch
    await page.getByTestId('nav-item-drift').click();
    await expect(page.getByTestId('drift-detail-workbench')).toBeVisible({ timeout: 15000 });
    await expect(page.getByTestId('lifecycle-drift-branch')).toBeVisible();
    await expect(page.getByTestId('drift-side-by-side-diff')).toContainText('TimeoutError');
    await expect(page.getByTestId('drift-side-by-side-diff')).toContainText('AssertionError');
    await expect(page.getByTestId('drift-side-by-side-diff')).toContainText('502 Bad Gateway');
    await expect(page.getByTestId('drift-detail-workbench')).toContainText(
      'https://app.datadoghq.com/logs?trace=e2e-999',
    );

    // Claim diagnosis then resolve via Append Known Signature -> returns to QUARANTINED
    await page.getByTestId('claim-drift-btn').click();
    await expect(page.getByTestId('drift-detail-workbench')).toContainText('DIAGNOSING');
    await page.getByTestId('resolve-append-signature-btn').click();
    await expect(page.getByTestId('drift-detail-workbench')).toContainText('RESOLVED');
    await expect(page.getByTestId('drift-detail-workbench')).toContainText('QUARANTINED');

    // Return to Quarantines before analytics + org-switch check
    await page.getByTestId('nav-item-quarantines').click();
    await expect(page.getByTestId('quarantine-table')).toContainText('Checkout > completes payment');

    // 8c. Executive & Team Health Analytics Dashboard E2E:
    // Verify pre-computed CI noise-saved rollup reflects both unblocked runs (Run #2 masked known
    // flake + Run #3 non-blocking drift under default drift_blocks_ci=false => 2 unblocked CI runs,
    // 1 masked known failure), repo budget row for our newly registered repo, and active team debt row.
    await page.getByTestId('nav-item-analytics').click();
    await expect(page.getByTestId('analytics-dashboard')).toBeVisible();
    await expect(page.getByTestId('kpi-ci-unblocked-count')).toHaveText('2');
    await expect(page.getByTestId('kpi-ci-noise-saved-count')).toHaveText('1');
    await expect(page.getByTestId('kpi-ci-masked-count')).toHaveText('1');
    await expect(page.getByTestId('repo-budgets-table')).toContainText(repoName);
    await expect(page.getByTestId('team-sla-heatmap')).toContainText('Unassigned');

    // 8d. Phase 4 Agentic Governance, Go MCP Server (/mcp) & Approvals Inbox E2E:
    // Mint a scoped actor_type="agent" API key (verifying quarantine:approve is disabled in UI),
    // submit a quarantine proposal via /mcp propose_quarantine, assert agent self-approval is
    // rejected with 403 Forbidden (Invariant #15), then inspect evidence + audit trail and approve
    // as a human user in the Approvals Inbox.
    await page.getByTestId('nav-item-settings').click();
    await page.getByTestId('settings-tab-keys').click();
    await page.locator('#api-key-actor-select').selectOption('agent');
    await expect(
      page.getByLabel('quarantine:approve (human-only)'),
    ).toBeDisabled();
    const proposeCheckbox = page.getByLabel('quarantine:propose (proposals)');
    if (!(await proposeCheckbox.isChecked())) {
      await proposeCheckbox.check();
    }
    await page.getByTestId('api-key-name-input').fill(`MCP Agent ${uniqueSuffix}`);
    await page.getByTestId('mint-api-key-btn').click();
    await expect(page.getByTestId('minted-api-key-banner')).toBeVisible();
    const agentKey = (await page.getByTestId('minted-api-key-value').innerText()).trim();
    expect(agentKey.startsWith('qtk_live_')).toBe(true);
    expect(agentKey).not.toBe(plaintextKey);

    // Call Go MCP server (/mcp) tool propose_quarantine as actor_type="agent"
    const mcpResp = await request.post(`${API_URL}/mcp`, {
      headers: {
        Authorization: `Bearer ${agentKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      data: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'propose_quarantine',
          arguments: {
            repo_id: createdRepo!.id,
            suite: 'web-e2e',
            file_path: 'tests/billing/invoice.spec.ts',
            describe_hierarchy: ['Billing'],
            test_title: 'renders PDF invoice',
            variant: 'chromium',
            enforcement_mode: 'soft_fail',
            reason_summary: 'Headless PDF font renderer intermittently times out across unrelated PRs',
            error_type: 'TimeoutError',
            error_message: 'page.pdf: Font loading timed out after 15000ms',
            stack_trace: 'at tests/billing/invoice.spec.ts:31:7',
            failed_locator: 'button.download-pdf',
          },
        },
      },
    });
    expect(mcpResp.status()).toBe(200);
    const mcpJson = (await mcpResp.json()) as {
      result?: { isError?: boolean; content?: Array<{ type: string; text?: string }> };
    };
    expect(mcpJson.result?.isError).toBeFalsy();
    const mcpToolText = mcpJson.result?.content?.[0]?.text ?? '{}';
    const proposedDetail = JSON.parse(mcpToolText) as {
      id: string;
      status: string;
    };
    expect(proposedDetail.status).toBe('PROPOSED_QUARANTINE');

    // Fetch the pending approval ID via agent key (read-only allowed)
    const pendingApprovalsResp = await request.get(
      `${API_URL}/api/v1/quarantines/${proposedDetail.id}/approvals`,
      { headers: { Authorization: `Bearer ${agentKey}` } },
    );
    expect(pendingApprovalsResp.status()).toBe(200);
    const pendingApprovalsJson = (await pendingApprovalsResp.json()) as {
      items: Array<{ id: string; decision: string; request_type: string }>;
    };
    expect(pendingApprovalsJson.items.length).toBe(1);
    const pendingApproval = pendingApprovalsJson.items[0];
    expect(pendingApproval.decision).toBe('PENDING');
    expect(pendingApproval.request_type).toBe('QUARANTINE_PROPOSAL');

    // Negative Agent-RBAC Check (Invariant #15): agent self-approval MUST fail closed with 403
    const agentSelfApproveResp = await request.post(
      `${API_URL}/api/v1/quarantines/${proposedDetail.id}/approvals/${pendingApproval.id}`,
      {
        headers: { Authorization: `Bearer ${agentKey}` },
        data: { decision: 'approve', surface: 'api' },
      },
    );
    expect(agentSelfApproveResp.status()).toBe(403);

    // Navigate to Next.js Inbox as human user -> inspect evidence + audit trail -> approve
    await page.getByTestId('nav-item-inbox').click();
    await expect(page.getByTestId('approvals-inbox')).toBeVisible();
    await expect(page.getByTestId('approvals-list')).toContainText('Billing > renders PDF invoice');
    await expect(page.getByTestId('approvals-list')).toContainText('QUARANTINE PROPOSAL');
    await expect(page.getByTestId('approval-detail-panel')).toContainText(
      'Headless PDF font renderer intermittently times out across unrelated PRs',
    );
    await expect(page.getByTestId('approval-evidence-panel')).toContainText('api_proposal');
    await expect(page.getByTestId('approval-audit-trail')).toContainText('quarantine.proposed');
    await expect(page.getByTestId('approval-audit-trail')).toContainText('agent');

    await page
      .getByTestId('approval-notes-input')
      .fill('Verified agent proposal in Approvals Inbox; approving soft_fail');
    await page.getByTestId('approve-proposal-btn').click();
    await expect(page.getByTestId('approval-action-success')).toContainText('QUARANTINED');

    // Verify Approved filter shows human decision & updated human+agent audit trail
    await page.getByTestId('decision-filter-APPROVED').click();
    await expect(page.getByTestId('approvals-list')).toContainText('Billing > renders PDF invoice');
    await expect(page.getByTestId('approval-resolved-banner')).toContainText('APPROVED via web');
    await expect(page.getByTestId('approval-resolved-banner')).toContainText('user_e2e_alice');
    await expect(page.getByTestId('approval-audit-trail')).toContainText('quarantine.activated');

    // 8e. Phase 6C Embedded /mcp-Powered Assistant Drawer E2E:
    // Verify contextual repo diagnostics, metered /mcp tool trace, read-only policy draft
    // (confirming zero mutation before human click), 1-click human-confirmed policy apply,
    // and strict conversation reset across multi-tenant org switching.
    await page.getByTestId('nav-item-settings').click();
    await expect(page.getByTestId('org-summary')).toContainText('Acme Engineering');
    await page.getByTestId('open-assistant-btn').click();
    await expect(page.getByTestId('assistant-drawer')).toBeVisible();
    await page.getByTestId('assistant-repo-select').selectOption(createdRepo!.id);

    // 1) Contextual setup diagnostics backed by live /mcp diagnose_repo_setup
    await page.getByTestId('assistant-input').fill('Diagnose repo setup and webhook readiness');
    await page.getByTestId('assistant-send-btn').click();
    await expect(page.getByTestId('assistant-message').last()).toContainText(repoName, {
      timeout: 15000,
    });
    await page.getByTestId('assistant-trace-toggle').last().click();
    await expect(page.getByTestId('assistant-trace-panel').last()).toContainText(
      'diagnose_repo_setup',
    );

    // 2) Dry-run policy draft -> assert persisted policy NOT mutated -> click Apply -> verify updated
    await page
      .getByTestId('assistant-input')
      .fill('Draft repo policy change to set burn_in_runs to 5');
    await page.getByTestId('assistant-send-btn').click();
    const draftCard = page.getByTestId('assistant-policy-draft-card').last();
    await expect(draftCard).toBeVisible({ timeout: 15000 });
    await expect(draftCard).toContainText('Dry-Run Only');
    await expect(draftCard).toContainText('burn_in_runs');

    const effBeforeApplyResp = await request.get(
      `${API_URL}/api/v1/repos/${createdRepo!.id}/effective-policy`,
      { headers: { Authorization: `Bearer ${plaintextKey}` } },
    );
    expect(effBeforeApplyResp.status()).toBe(200);
    const effBeforeApply = (await effBeforeApplyResp.json()) as {
      effective: { burn_in_runs: number };
    };
    expect(effBeforeApply.effective.burn_in_runs).not.toBe(5);

    await draftCard.getByTestId('assistant-apply-policy-btn').click();
    await expect(draftCard.getByTestId('assistant-policy-applied-badge')).toBeVisible({
      timeout: 10000,
    });

    const effAfterApplyResp = await request.get(
      `${API_URL}/api/v1/repos/${createdRepo!.id}/effective-policy`,
      { headers: { Authorization: `Bearer ${plaintextKey}` } },
    );
    expect(effAfterApplyResp.status()).toBe(200);
    const effAfterApply = (await effAfterApplyResp.json()) as {
      effective: { burn_in_runs: number };
    };
    expect(effAfterApply.effective.burn_in_runs).toBe(5);

    // 8f. Phase 7A Global Cmd+K Command Palette E2E (org-scoped suite/spec jump & repo selection):
    // Open via Ctrl+K, search by suite ('web-e2e') to verify suite parity with API search,
    // verify StateBadge + spec entry, and jump directly to /specs/{id}.
    await page.keyboard.press('Control+k');
    await expect(page.getByTestId('command-palette')).toBeVisible();
    await page.getByTestId('cmd-palette-input').fill('web-e2e');
    const checkoutOption = page
      .getByTestId('command-palette')
      .getByRole('option', { name: /Checkout > completes payment/ });
    await expect(checkoutOption).toBeVisible({ timeout: 10000 });
    await checkoutOption.click();
    await expect(page.getByTestId('command-palette')).toBeHidden();
    await expect(page.getByTestId('spec-title')).toHaveText('Checkout > completes payment');

    // Also verify selecting a repository from Cmd+K carries repo_id into Rules & Setup
    await page.getByTestId('cmd-palette-trigger').click();
    await expect(page.getByTestId('command-palette')).toBeVisible();
    await page.getByTestId('cmd-palette-input').fill(repoName);
    const repoOption = page.getByTestId(`cmd-option-repo-${createdRepo!.id}`);
    await expect(repoOption).toBeVisible({ timeout: 10000 });
    await repoOption.click();
    await expect(page).toHaveURL(new RegExp(`/settings\\?repo_id=${createdRepo!.id}`));
    await expect(page.locator('#policy-repo-select')).toHaveValue(createdRepo!.id);

    // 8g. Phase 7B Self-Serve Onboarding Wizard, Policy Provenance Editor, Integrations Manager,
    // Agents & MCP Hub, and AI/MCP FinOps + Shadow ROI Telemetry Tabs E2E:
    // Temporarily close the right-hand Assistant Drawer while interacting with right-column controls,
    // then re-open it before Step 9 to keep testing live cross-org conversation reset.
    await page.getByTestId('close-assistant-btn').click();
    await expect(page.getByTestId('assistant-drawer')).toBeHidden();

    // 1) Policy Provenance Editor: set org hard ceiling (hard_min_burn_in_runs=4), set repo burn_in_runs=2
    //    and verify backend clamping disclosure + Pause Autonomy kill-switch toggle.
    await page.getByTestId('policy-scope-org-btn').click();
    await page.getByTestId('org-ceiling-hard_min_burn_in_runs').fill('4');
    await page.getByTestId('save-org-policy-btn').click();
    await expect(page.getByTestId('policy-editor-notice')).toContainText('Organization policy');

    await page.getByTestId('policy-scope-repo-btn').click();
    await page.getByTestId('policy-input-repo-burn_in_runs').fill('2');
    await page.getByTestId('save-repo-policy-btn').click();
    await expect(page.getByTestId('policy-clamped-banner')).toContainText('burn_in_runs');
    await expect(page.getByTestId('effective-policy-panel')).toContainText('Clamped by Org Ceiling');

    // Toggle Org Autonomy Kill-Switch Pause -> Resume
    await page.getByTestId('toggle-org-autonomy-pause-btn').click();
    await expect(page.getByTestId('org-summary')).toContainText('Autonomy Paused');
    await page.getByTestId('toggle-org-autonomy-pause-btn').click();
    await expect(page.getByTestId('org-summary')).not.toContainText('Autonomy Paused');

    // 2) Onboarding Wizard: enable Shadow Mode on Step 1 -> verify org summary badge -> step through to Step 4
    await page.getByTestId('settings-tab-onboarding').click();
    await expect(page.getByTestId('onboarding-wizard')).toBeVisible();
    await page.getByTestId('wizard-shadow-mode-toggle').check();
    await page.getByTestId('wizard-save-step-1').click();
    await expect(page.getByTestId('org-summary')).toContainText('Org Shadow Mode');
    await expect(page.getByTestId('wizard-step-2-panel')).toBeVisible();
    await page.getByTestId('wizard-continue-step-3').click();
    await expect(page.getByTestId('wizard-step-3-panel')).toBeVisible();
    await page.getByTestId('wizard-step-4-tab').click();
    await expect(page.getByTestId('wizard-first-run-status')).toContainText('First run received', {
      timeout: 10000,
    });

    // 3) Integrations Manager: bind Mode B GitHub App installation + save Mode A webhook with path_prefixes
    await page.getByTestId('settings-tab-integrations').click();
    await expect(page.getByTestId('integrations-manager')).toBeVisible();
    await page.getByTestId('gh-install-id-input').fill('99112233');
    await page.getByTestId('gh-install-login-input').fill('acme');
    await page.getByTestId('bind-gh-installation-btn').click();
    await expect(page.getByTestId('github-installations-list')).toContainText('#99112233');

    await page.getByTestId('gh-webhook-tenant-input').fill('99112233');
    await page.getByTestId('gh-webhook-secret-input').fill('super-secret-e2e-webhook-token-1234');
    await page.getByTestId('gh-path-prefixes-input').fill('tests, apps/web/e2e');
    await page.getByTestId('save-gh-integration-btn').click();
    await expect(page.getByTestId('integrations-notice')).toContainText('GitHub webhook integration saved');

    // 4) Agents & MCP Hub: register outbound HMAC agent webhook, verify one-time secret banner, rotate secret, then delete
    await page.getByTestId('settings-tab-agents').click();
    await expect(page.getByTestId('agent-mcp-hub')).toBeVisible();
    await page.getByTestId('agent-webhook-name-input').fill(`Triage Bot ${uniqueSuffix}`);
    await page
      .getByTestId('agent-webhook-url-input')
      .fill('https://agents.example.com/hooks/quarantine');
    await page.getByTestId('create-agent-webhook-btn').click();
    await expect(page.getByTestId('agent-webhook-secret-banner')).toBeVisible();
    const initialWebhookSecret = (
      await page.getByTestId('agent-webhook-secret-value').innerText()
    ).trim();
    expect(initialWebhookSecret.length).toBeGreaterThanOrEqual(16);
    await expect(page.getByTestId('agent-webhooks-table')).toContainText(
      `Triage Bot ${uniqueSuffix}`,
    );

    // Rotate signing secret and verify a fresh secret is returned
    const whRow = page.getByTestId('agent-webhooks-table').locator('tr', {
      hasText: `Triage Bot ${uniqueSuffix}`,
    });
    await whRow.getByRole('button', { name: 'Rotate' }).click();
    await expect(page.getByTestId('agent-hub-notice')).toContainText('Rotated HMAC signing secret');
    const rotatedWebhookSecret = (
      await page.getByTestId('agent-webhook-secret-value').innerText()
    ).trim();
    expect(rotatedWebhookSecret).not.toBe(initialWebhookSecret);

    // Register a second webhook to verify delete (204 No Content proxy path!) while keeping the first for Globex isolation check
    await page.getByTestId('agent-webhook-name-input').fill(`Temp Bot ${uniqueSuffix}`);
    await page
      .getByTestId('agent-webhook-url-input')
      .fill('https://agents.example.com/hooks/temp');
    await page.getByTestId('create-agent-webhook-btn').click();
    const tempRow = page.getByTestId('agent-webhooks-table').locator('tr', {
      hasText: `Temp Bot ${uniqueSuffix}`,
    });
    await expect(tempRow).toBeVisible();
    await tempRow.locator('[data-testid^="delete-agent-webhook-"]').click();
    await expect(page.getByTestId('agent-hub-notice')).toContainText('Deleted agent webhook');
    await expect(page.getByTestId('agent-webhooks-table')).not.toContainText(
      `Temp Bot ${uniqueSuffix}`,
    );
    await expect(page.getByTestId('mcp-client-hub')).toContainText('/mcp');

    // Verify Cmd+K navigation back to the initial default tab ('policy') updates the visible tab cleanly
    await page.getByTestId('cmd-palette-trigger').click();
    await expect(page.getByTestId('command-palette')).toBeVisible();
    await page.getByTestId('cmd-palette-input').fill('Rules & Setup');
    await page.getByTestId('command-palette').getByRole('option', { name: /Rules & Setup/ }).click();
    await expect(page.getByTestId('policy-provenance-editor')).toBeVisible();

    // 5) Analytics: inspect AI & MCP FinOps Telemetry (verifying live /mcp calls from Step 8d/8e!)
    //    and Shadow Mode & Autonomy ROI tab (verifying repo Shadow Mode active).
    await page.getByTestId('nav-item-analytics').click();
    await expect(page.getByTestId('analytics-dashboard')).toBeVisible();
    await page.getByTestId('analytics-tab-ai-finops').click();
    await expect(page.getByTestId('ai-finops-telemetry-tab')).toBeVisible();
    await expect(page.getByTestId('ai-mcp-targets-table')).toContainText('propose_quarantine');
    await expect(page.getByTestId('ai-budget-guardrails')).toContainText('Monthly LLM Token Budget');

    await page.getByTestId('analytics-tab-shadow-roi').click();
    await expect(page.getByTestId('shadow-roi-tab')).toBeVisible();
    await expect(page.getByTestId('shadow-repo-rollups-table')).toContainText(repoName);
    await expect(page.getByTestId('shadow-repo-rollups-table')).toContainText('Shadow');

    // Return to CI & Team Health tab and re-open Assistant Drawer before Step 9 org-switch check!
    await page.getByTestId('analytics-tab-overview').click();
    await expect(page.getByTestId('kpi-ci-unblocked-count')).toHaveText('2');
    await page.getByTestId('open-assistant-btn').click();
    await expect(page.getByTestId('assistant-drawer')).toBeVisible();

    // 9. Multi-tenant Org Switcher: switch to Globex Corp -> zero Acme records, approvals, analytics, drift incidents, or Assistant Drawer history leak (RLS verified)
    const switcher = page.getByTestId('org-switcher');
    const globexOption = await switcher.locator('option', { hasText: 'Globex Corp' }).getAttribute('value');
    expect(globexOption).toBeTruthy();
    await switcher.selectOption(globexOption!);

    await expect(page.getByTestId('assistant-drawer')).toContainText('Globex Corp');
    await expect(page.getByTestId('assistant-drawer')).not.toContainText(repoName);
    await page.getByTestId('close-assistant-btn').click();
    await expect(page.getByTestId('assistant-drawer')).toBeHidden();

    await expect(page.getByTestId('kpi-ci-unblocked-count')).toHaveText('0');
    await expect(page.getByTestId('kpi-ci-noise-saved-count')).toHaveText('0');
    await expect(page.getByTestId('kpi-ci-masked-count')).toHaveText('0');
    await expect(page.getByTestId('repo-budgets-table')).toBeVisible();
    await expect(page.getByTestId('repo-budgets-table')).not.toContainText(repoName);

    // Verify Cmd+K Command Palette isolates tenants cleanly (zero Acme repos or specs under Globex Corp).
    // Wait for Globex's repository query to finish while the query is empty before asserting absence.
    await page.getByTestId('cmd-palette-trigger').click();
    await expect(page.getByTestId('command-palette')).toBeVisible();
    await expect(page.getByTestId('command-palette')).toContainText('Globex Corp');
    await expect(page.getByTestId('command-palette')).toHaveAttribute('data-repos-ready', 'true', {
      timeout: 10000,
    });
    await expect(page.getByTestId('command-palette')).not.toContainText(repoName);
    await page.getByTestId('cmd-palette-input').fill('completes payment');
    await expect(page.getByTestId('command-palette')).toContainText(
      'No commands, repositories, or specs match',
      { timeout: 10000 },
    );
    await expect(page.getByTestId('command-palette')).not.toContainText(
      'Checkout > completes payment',
    );
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('command-palette')).toBeHidden();

    await page.getByTestId('nav-item-inbox').click();
    await expect(page.getByText('No approval requests match your filters')).toBeVisible();
    await page.getByTestId('decision-filter-all').click();
    await expect(page.getByText('No approval requests match your filters')).toBeVisible();

    await page.getByTestId('nav-item-quarantines').click();
    await expect(page.getByText('No quarantine records match your filters.')).toBeVisible();

    await page.getByTestId('nav-item-drift').click();
    await expect(page.getByText('No drift incidents here')).toBeVisible();

    await page.getByTestId('nav-item-specs').click();
    await page.getByTestId('specs-tab-flake-radar').click();
    await expect(page.getByText('No noisy healthy specs detected')).toBeVisible({ timeout: 10000 });
    await expect(page.getByText('Checkout > completes payment')).toBeHidden();

    await page.getByTestId('nav-item-settings').click();
    await expect(page.getByTestId('org-summary')).toContainText('Globex Corp');
    await expect(page.getByTestId('org-summary')).not.toContainText('Org Shadow Mode');

    // Verify Globex Corp cross-tenant isolation across Integrations, Agents & MCP, and API Keys tabs
    // Deterministically await post-fetch loaded/empty states before asserting absence!
    await page.getByTestId('settings-tab-integrations').click();
    await expect(page.getByTestId('integrations-manager')).toHaveAttribute('data-loaded', 'true', {
      timeout: 10000,
    });
    await expect(page.getByTestId('integrations-manager')).toContainText(
      'No GitHub App installations bound yet.',
    );
    await expect(page.getByTestId('integrations-manager')).not.toContainText('#99112233');

    await page.getByTestId('settings-tab-agents').click();
    await expect(page.getByTestId('agent-mcp-hub')).toContainText(
      'No outbound agent webhooks yet',
      { timeout: 10000 },
    );
    await expect(page.getByTestId('agent-mcp-hub')).not.toContainText(`Triage Bot ${uniqueSuffix}`);

    await page.getByTestId('settings-tab-keys').click();
    await expect(page.getByTestId('api-keys-table')).toContainText('No API keys minted yet.', {
      timeout: 10000,
    });
    await expect(page.getByTestId('api-keys-table')).not.toContainText(`Playwright CI ${uniqueSuffix}`);

    // Also verify Globex Corp AI FinOps & Shadow ROI tabs leak zero Acme telemetry
    await page.getByTestId('nav-item-analytics').click();
    await page.getByTestId('analytics-tab-ai-finops').click();
    await expect(page.getByTestId('ai-kpi-mcp-calls')).toHaveText('0', { timeout: 10000 });
    await page.getByTestId('analytics-tab-shadow-roi').click();
    await expect(page.getByTestId('shadow-repo-rollups-table')).toContainText(
      'No repositories registered in this organization yet.',
      { timeout: 10000 },
    );
    await expect(page.getByTestId('shadow-repo-rollups-table')).not.toContainText(repoName);

    // 10. Switch back to Acme Engineering and revoke the minted API key
    await page.getByTestId('nav-item-settings').click();
    const acmeOption = await switcher.locator('option', { hasText: 'Acme Engineering' }).getAttribute('value');
    expect(acmeOption).toBeTruthy();
    await switcher.selectOption(acmeOption!);
    await expect(page.getByTestId('org-summary')).toContainText('Acme Engineering');

    await page.getByTestId('settings-tab-keys').click();
    const keyRow = page.getByTestId('api-keys-table').locator('tr', {
      hasText: `Playwright CI ${uniqueSuffix}`,
    });
    await expect(keyRow).toContainText('Active');
    await keyRow.getByRole('button', { name: 'Revoke' }).click();
    await expect(keyRow).toContainText('Revoked');
  });
});
