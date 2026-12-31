import { expect, test, type Page } from '@playwright/test';

async function switchOrg(page: Page, orgDisplayName: string) {
  const switcher = page.getByTestId('org-switcher');
  await expect(switcher).toBeVisible();
  await expect(switcher).toBeEnabled();
  const value = await switcher.locator('option', { hasText: orgDisplayName }).getAttribute('value');
  expect(value, `Expected org option containing "${orgDisplayName}"`).toBeTruthy();
  if ((await switcher.inputValue()) !== value) {
    await Promise.all([
      page.waitForResponse((res) => res.url().includes('/api/local-auth/switch-org') && res.ok()),
      switcher.selectOption(value!),
    ]);
  }
  await expect(switcher).toHaveValue(value!);
  await expect(switcher).toBeEnabled();
}

test.describe('Slice 7D Modular Scenario Harness (Seeder CLI Profiles + Live Stack)', () => {
  test('full profile: all 9 states, Flake Radar, Approvals proof strips & 1-Click Undo', async ({ page }) => {
    await page.goto('/specs');
    await switchOrg(page, 'Acme Engineering');

    // All 9 lifecycle states visible in All Tracked Specs
    const specsTable = page.getByTestId('specs-table');
    await expect(specsTable).toBeVisible();
    for (const expectedSpec of [
      'signs in with valid credentials',
      'sorts storefront catalog by price descending',
      'updates item quantity in slide-over mini-cart',
      'completes guest checkout order submission',
      'paginates customer order history table',
      'issues partial refund from order detail modal',
      'selects suggested postal address from autocomplete',
      'opens zoom lightbox on product gallery image click',
      'redirects legacy v1 checkout URL to v2',
    ]) {
      await expect(specsTable).toContainText(expectedSpec);
    }

    // Flake Radar displays ranked pre-quarantine noisy HEALTHY specs
    await page.getByTestId('specs-tab-flake-radar').click();
    const radarTable = page.getByTestId('flake-radar-table');
    await expect(radarTable).toContainText('applies seasonal discount promo code');
    await expect(radarTable).toContainText('calculates expedited international shipping rates');

    // Approvals Inbox displays 1-Click Undo banner, PR Zero-Overlap Proof Strip, and Burn-In Proof Bar
    await page.goto('/approvals');
    await expect(page.getByTestId('autonomy-undo-banner')).toContainText('computes multi-jurisdiction sales tax quote');

    const approvalsList = page.getByTestId('approvals-list');
    await approvalsList.getByText('sorts storefront catalog by price descending').click();
    await expect(page.getByTestId('zero-overlap-proof-strip')).toBeVisible();
    await expect(page.getByTestId('zero-overlap-proof-strip')).toContainText('README.md');

    await approvalsList.getByText('opens zoom lightbox on product gallery image click').click();
    await expect(page.getByTestId('burnin-proof-bar')).toBeVisible();
    await expect(page.getByTestId('burnin-proof-bar')).toContainText('3 / 3');
  });

  test('full profile: Drift Workbench inline screenshot & error-context.md preview + paginated 30+ AI waste alerts', async ({
    page,
  }) => {
    await page.goto('/drift');
    await switchOrg(page, 'Acme Engineering');

    // Select the DRIFT_DETECTED checkout order incident and verify inline PNG + error-context.md preview
    const driftList = page.getByTestId('drift-incidents-list');
    await expect(driftList).toContainText('completes guest checkout order submission');
    await driftList.getByText('completes guest checkout order submission').click();

    await expect(page.getByTestId('drift-detail-workbench')).toBeVisible();
    await expect(page.getByTestId('artifact-link-list')).toBeVisible();
    await expect(page.getByTestId('inline-text-artifact-body')).toContainText(
      'Payment gateway returned HTTP 502 Bad Gateway',
    );
    const screenshotImg = page.locator('[data-testid^="inline-screenshot-"] img').first();
    await expect(screenshotImg).toBeVisible();
    await expect
      .poll(() =>
        screenshotImg.evaluate((el) => {
          const img = el as HTMLImageElement;
          return img.complete && img.naturalWidth > 0;
        }),
      )
      .toBe(true);

    // AI/MCP FinOps tab: Layer 3 Human Agreement + 30+ paginated Waste Alerts (Page 1 -> Page 2)
    await page.goto('/analytics?tab=ai-finops');
    await expect(page.getByTestId('ai-finops-telemetry-tab')).toBeVisible();
    await expect(page.getByTestId('ai-human-agreement-table')).toContainText('gemini-2.5-flash');

    const alertsPanel = page.getByTestId('ai-waste-alerts-panel');
    await alertsPanel.getByRole('button', { name: 'All', exact: true }).click();
    await expect(alertsPanel).toContainText('Showing 1–25');
    await alertsPanel.getByRole('button', { name: /Next/i }).click();
    await expect(alertsPanel).toContainText('Showing 26–32');
  });

  test('cross-tenant RLS isolation: switching from Acme to Globex drops all Acme data', async ({ page }) => {
    await page.goto('/specs');
    await switchOrg(page, 'Acme Engineering');
    await expect(page.getByTestId('specs-table')).toContainText('completes guest checkout order submission');

    await switchOrg(page, 'Globex Corp');
    await expect(page.getByTestId('specs-table')).toContainText('retries failed card dunning webhook');
    await expect(page.getByTestId('specs-table')).not.toContainText('completes guest checkout order submission');
    await expect(page.getByTestId('specs-table')).not.toContainText('acme/web-storefront');
  });

  test('onboarding-empty profile: clean org renders 0 repos and ready-to-run Onboarding Wizard', async ({ page }) => {
    await page.goto('/settings?tab=onboarding');
    await switchOrg(page, 'Empty Onboarding Org');

    await expect(page.getByTestId('org-summary')).toContainText('Empty Onboarding Org');
    await page.getByTestId('nav-item-specs').click();
    await expect(page.getByText('No observed specs match your filters')).toBeVisible();
  });

  test('shadow-trial profile: Shadow Mode ROI tab displays counterfactual unblocked runs', async ({ page }) => {
    await page.goto('/analytics?tab=shadow-roi');
    await switchOrg(page, 'Shadow Trial Org');

    const shadowTab = page.getByTestId('shadow-roi-tab');
    await expect(shadowTab).toBeVisible();
    await expect(page.getByTestId('shadow-repo-rollups-table')).toContainText('acme/web-storefront');
    await expect(page.getByTestId('shadow-repo-rollups-table')).toContainText(/Shadow/i);
  });

  test('high-debt profile: SLA breaches, near-ceiling budget utilization, and critical waste alerts', async ({
    page,
  }) => {
    await page.goto('/analytics');
    await switchOrg(page, 'High Debt Org');

    const repoBudgets = page.getByTestId('repo-budgets-table');
    await expect(repoBudgets).toContainText('acme/web-storefront');
    await expect(repoBudgets).toContainText(/87\.5%|88%/);

    await page.goto('/analytics?tab=ai-finops');
    const alertsPanel = page.getByTestId('ai-waste-alerts-panel');
    await expect(alertsPanel).toContainText(/critical/i);
  });
});
