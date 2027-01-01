package seed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

type orgRunner struct {
	opts      Options
	orgID     uuid.UUID
	extOrgID  string
	slug      string
	name      string
	now       time.Time
	svc       *quarantine.Service
	jobCap    *capturingJobInserter
	prClient  *seedPRClient
	userCtx   context.Context
	ciCtx     context.Context
	agentCtx  context.Context
	artifacts int
	keys      map[string]string
}

func newOrgRunner(baseCtx context.Context, opts Options, orgID uuid.UUID, extOrgID, slug, name string) *orgRunner {
	jobCap := &capturingJobInserter{}
	prClient := newSeedPRClient()

	svc := quarantine.NewServiceWithJobs(opts.AppPool, jobCap)
	svc.SetPullRequestClient(prClient)
	if opts.ArtifactPresigner != nil {
		svc.SetArtifactPresigner(opts.ArtifactPresigner)
	}
	if opts.IntegrationCipher != nil && opts.IntegrationCipher.Configured() {
		svc.SetIntegrationCipher(opts.IntegrationCipher)
	}

	userTC := tenant.Context{
		OrgID:     orgID,
		ActorID:   "user:seed_alice",
		ActorType: tenant.ActorTypeUser,
		Scopes: []string{
			quarantine.ScopeQuarantineRead,
			quarantine.ScopeQuarantinePropose,
			quarantine.ScopeQuarantineApprove,
			quarantine.ScopeRunsIngest,
			quarantine.ScopeSpecsMigrate,
			"repos:read",
			"repos:write",
		},
	}
	ciTC := tenant.Context{
		OrgID:     orgID,
		ActorID:   "ci:github-actions",
		ActorType: tenant.ActorTypeCI,
		Scopes: []string{
			quarantine.ScopeQuarantineRead,
			quarantine.ScopeRunsIngest,
		},
	}
	agentTC := tenant.Context{
		OrgID:     orgID,
		ActorID:   "agent:seed-triage-bot",
		ActorType: tenant.ActorTypeAgent,
		Scopes: []string{
			quarantine.ScopeQuarantineRead,
			quarantine.ScopeQuarantinePropose,
		},
	}

	return &orgRunner{
		opts:     opts,
		orgID:    orgID,
		extOrgID: extOrgID,
		slug:     slug,
		name:     name,
		now:      opts.Now().UTC(),
		svc:      svc,
		jobCap:   jobCap,
		prClient: prClient,
		userCtx:  tenant.WithContext(baseCtx, userTC),
		ciCtx:    tenant.WithContext(baseCtx, ciTC),
		agentCtx: tenant.WithContext(baseCtx, agentTC),
		keys:     make(map[string]string),
	}
}

func seedPrimaryOrg(ctx context.Context, opts Options, orgID uuid.UUID) (OrgSummary, error) {
	r := newOrgRunner(ctx, opts, orgID, opts.PrimaryClerkOrgID, opts.PrimaryOrgSlug, opts.PrimaryOrgName)

	switch opts.Profile {
	case ProfileOnboardingEmpty:
		// Intentionally leave the org empty for the 4-step Onboarding Wizard.
		return r.collectSummary(ctx)
	case ProfileFull:
		if err := r.seedFull(ctx); err != nil {
			return OrgSummary{}, err
		}
	case ProfileShadowTrial:
		if err := r.seedShadowTrial(ctx); err != nil {
			return OrgSummary{}, err
		}
	case ProfileHighDebt:
		if err := r.seedHighDebt(ctx); err != nil {
			return OrgSummary{}, err
		}
	default:
		return OrgSummary{}, fmt.Errorf("unsupported profile %q", opts.Profile)
	}

	return r.collectSummary(ctx)
}

func seedSecondaryOrg(ctx context.Context, opts Options, orgID uuid.UUID) (OrgSummary, error) {
	r := newOrgRunner(ctx, opts, orgID, opts.SecondaryClerkOrgID, opts.SecondaryOrgSlug, opts.SecondaryOrgName)

	orgPolicy := map[string]any{
		"burn_in_runs":               3,
		"sla_days":                   14,
		"hard_max_quarantined_specs": 20,
		"autonomy_template":          policy.TemplateSupervisedHITL,
	}
	if err := r.applyOrgPolicy(orgPolicy); err != nil {
		return OrgSummary{}, err
	}

	repoID, err := r.ensureRepo("globex/billing-portal", map[string]any{
		"burn_in_runs":             3,
		"default_enforcement_mode": policy.ModeSoftFail,
		"max_quarantined_specs":    10,
	})
	if err != nil {
		return OrgSummary{}, err
	}

	// Clean healthy spec
	if err := r.ensurePassingSpec(repoID, "billing-e2e", "tests/invoices/render.spec.ts", "renders monthly invoice PDF", "chromium", "@team-billing"); err != nil {
		return OrgSummary{}, err
	}

	// Quarantined spec
	if _, err := r.ensureQuarantinedSpec(
		repoID, "billing-e2e", "tests/billing/dunning-retry.spec.ts", "retries failed card dunning webhook", "chromium",
		policy.ModeSoftFail, "@team-billing", "Intermittent Stripe sandbox webhook race",
		"TimeoutError", "locator.waitFor: Timeout 15000ms exceeded waiting for [data-testid='dunning-badge']", "[data-testid='dunning-badge']",
	); err != nil {
		return OrgSummary{}, err
	}

	// Proposed quarantine spec
	if err := r.ensureProposedQuarantineSpec(
		ctx, repoID, "billing-e2e", "tests/billing/tax-export.spec.ts", "exports quarterly VAT CSV", "chromium",
		"@team-billing", 901, 902,
		"AssertionError", "expected CSV row count 42 to equal 43", "[data-testid='export-csv-btn']",
	); err != nil {
		return OrgSummary{}, err
	}

	// 7-day rollups + 2 distinct Globex waste alerts
	if err := r.seedDailyCIRollups(ctx, repoID, 7, false, 18, 4, 9); err != nil {
		return OrgSummary{}, err
	}
	if err := r.seedDailyAIRollups(ctx, repoID, 7, 12_000, 1200, 8_000); err != nil {
		return OrgSummary{}, err
	}
	if err := r.seedWasteAlerts(ctx, repoID, nil, 2, false); err != nil {
		return OrgSummary{}, err
	}

	return r.collectSummary(ctx)
}

func (r *orgRunner) seedFull(ctx context.Context) error {
	// 1. Organization posture & hard ceilings.
	if err := r.applyOrgPolicy(map[string]any{
		"burn_in_runs":                     3,
		"sla_days":                         14,
		"max_quarantined_specs":            20,
		"hard_max_quarantined_specs":       30,
		"hard_max_auto_quarantine_ratio":   0.40,
		"ai_monthly_token_budget":          2_500_000,
		"ai_daily_cost_cap_usd":            25.0,
		"mcp_daily_response_token_ceiling": 1_000_000,
		"autonomy_template":                policy.TemplateSupervisedHITL,
	}); err != nil {
		return err
	}

	// 2. Three repositories illustrating distinct policies & autonomy tiers.
	storefrontID, err := r.ensureRepo("acme/web-storefront", map[string]any{
		"autonomy_template":        policy.TemplateSupervisedHITL,
		"burn_in_runs":             3,
		"default_enforcement_mode": policy.ModeSoftFail,
		"max_quarantined_specs":    15,
		"spec_overrides": []map[string]any{
			{
				"file_pattern":           "tests/payments/**",
				"require_human_approval": true,
				"allow_auto_quarantine":  false,
				"burn_in_runs":           5,
			},
		},
	})
	if err != nil {
		return err
	}

	checkoutAPIID, err := r.ensureRepo("acme/checkout-api", map[string]any{
		"autonomy_template":                policy.TemplateEvidenceAutonomous,
		"auto_quarantine_mode":             policy.AutoQuarantineModeSoftFail,
		"auto_quarantine_min_distinct_prs": 2,
		"auto_quarantine_min_confidence":   0.70,
		"burn_in_runs":                     3,
		"default_enforcement_mode":         policy.ModeSoftFail,
		"max_quarantined_specs":            12,
	})
	if err != nil {
		return err
	}

	shadowRepoID, err := r.ensureRepo("acme/marketing-shadow", map[string]any{
		"autonomy_template":        policy.TemplateGuardrailedRecovery,
		"shadow_mode":              true,
		"burn_in_runs":             3,
		"default_enforcement_mode": policy.ModeSoftFail,
		"max_quarantined_specs":    10,
	})
	if err != nil {
		return err
	}

	// 3. acme/web-storefront — All 9 lifecycle states + Flake Radar + Human Lock + Artifacts + Live Reruns.

	// 3a. Clean HEALTHY baseline specs + 1 Human-Locked critical-path spec.
	if err := r.ensurePassingSpec(storefrontID, "web-e2e", "tests/auth/login.spec.ts", "signs in with valid credentials", "chromium", "@team-identity"); err != nil {
		return err
	}
	if err := r.ensurePassingSpec(storefrontID, "web-e2e", "tests/catalog/search.spec.ts", "filters products by keyword", "chromium", "@team-discovery"); err != nil {
		return err
	}
	if err := r.ensureHumanLockedHealthySpec(
		storefrontID, "web-e2e", "tests/payments/stripe-charge.spec.ts", "authorizes 3DS credit card charge", "chromium",
		"@team-payments", "Revenue-critical checkout path — requires explicit Staff Eng approval before any quarantine.",
	); err != nil {
		return err
	}

	// 3b. Flake Radar: 3 ranked noisy HEALTHY specs (cross-PR failures & flaky retries).
	if err := r.ensureFlakeRadarSpec(
		storefrontID, "web-e2e", "tests/cart/promo-code.spec.ts", "applies seasonal discount promo code", "chromium",
		"@team-checkout", []int32{201, 202, 203, 204},
		"TimeoutError", "locator.click: Timeout 30000ms exceeded waiting for [data-testid='apply-promo-btn']",
	); err != nil {
		return err
	}
	if err := r.ensureFlakeRadarSpec(
		storefrontID, "web-e2e", "tests/checkout/shipping-rate.spec.ts", "calculates expedited international shipping rates", "chromium",
		"@team-logistics", []int32{201, 202, 205},
		"AssertionError", "expect(locator).toContainText('$24.99') received '$0.00' due to async carrier quote",
	); err != nil {
		return err
	}
	if err := r.ensureFlakeRadarSpec(
		storefrontID, "web-e2e", "tests/catalog/wishlist-sync.spec.ts", "persists wishlist items across browser tabs", "firefox",
		"@team-discovery", []int32{203, 206},
		"TimeoutError", "page.waitForResponse: Timeout 10000ms exceeded for /api/wishlist",
	); err != nil {
		return err
	}

	// 3c. PROPOSED_QUARANTINE with verified PR Zero-Overlap Proof Strip (via ProposalEvaluateWorker).
	if err := r.ensureProposedQuarantineSpec(
		ctx, storefrontID, "web-e2e", "tests/catalog/filters.spec.ts", "sorts storefront catalog by price descending", "chromium",
		"@team-discovery", 211, 212,
		"TimeoutError", "locator.click: Timeout 30000ms exceeded waiting for [data-testid='sort-price-desc']", "[data-testid='sort-price-desc']",
	); err != nil {
		return err
	}

	// 3d. QUARANTINED (soft_fail with SLA approaching/breached + skip mode).
	softFailRecID, err := r.ensureQuarantinedSpec(
		storefrontID, "web-e2e", "tests/cart/mini-cart-drawer.spec.ts", "updates item quantity in slide-over mini-cart", "chromium",
		policy.ModeSoftFail, "@team-checkout", "Debounced cart mutation intermittently races with drawer animation",
		"AssertionError", "expect(locator).toHaveText('2 items') failed: received '1 item'", "[data-testid='mini-cart-count']",
	)
	if err != nil {
		return err
	}
	if err := r.setSeedSLAMetadata(ctx, softFailRecID, r.now.Add(-36*time.Hour), 2, 19); err != nil {
		return err
	}

	skipRecID, err := r.ensureQuarantinedSpec(
		storefrontID, "web-e2e", "tests/banners/promo-carousel.spec.ts", "auto-advances homepage hero carousel slides", "chromium",
		policy.ModeSkip, "@team-growth", "CSS transition timer flake in headless Chromium; skipped via server manifest",
		"AssertionError", "expected active slide index 2 to equal 1", "[data-testid='hero-slide-2']",
	)
	if err != nil {
		return err
	}
	if err := r.setSeedSLAMetadata(ctx, skipRecID, r.now.Add(5*24*time.Hour), 0, 14); err != nil {
		return err
	}

	// 3e. DRIFT_DETECTED (with uploaded MinIO/S3 PNG screenshot, error-context.md, and trace.zip!).
	driftRecID, _, err := r.ensureDriftSpec(
		ctx, storefrontID, "web-e2e", "tests/checkout/submit-order.spec.ts", "completes guest checkout order submission", "chromium",
		"@team-checkout", true,
		"TimeoutError", "locator.click: Timeout 30000ms exceeded waiting for [data-testid='order-confirmation']", "[data-testid='order-confirmation']",
		"AssertionError", "expect(page.getByRole('alert')).toBeHidden() failed: Payment gateway returned HTTP 502 Bad Gateway", "[data-testid='confirm-pay-btn']",
		drift.VerdictNewFailureSignature, 0.92,
		"Observed failure shifted from confirmation-page timeout to an explicit HTTP 502 Bad Gateway payment alert banner on Confirm & Pay.",
	)
	if err != nil {
		return err
	}

	// 3f. DIAGNOSING (drift claimed + in-flight DIAGNOSE rerun job + inline artifacts).
	if err := r.ensureDiagnosingSpec(
		ctx, storefrontID, "web-e2e", "tests/account/order-history.spec.ts", "paginates customer order history table", "chromium",
		"@team-identity",
		"TimeoutError", "locator.waitFor: Timeout 15000ms exceeded for [data-testid='order-row-20']", "[data-testid='order-row-20']",
		"TypeError", "Cannot read properties of undefined (reading 'formattedTotal') in OrderHistoryRow.tsx:84", "[data-testid='order-history-table']",
	); err != nil {
		return err
	}

	// 3g. REGRESSION_ESCALATED (drift claimed & resolved via escalate_regression).
	if err := r.ensureRegressionEscalatedSpec(
		ctx, storefrontID, "web-e2e", "tests/payments/refund-flow.spec.ts", "issues partial refund from order detail modal", "chromium",
		"@team-payments",
		"TimeoutError", "locator.click: Timeout 15000ms exceeded on [data-testid='refund-submit']", "[data-testid='refund-submit']",
		"AssertionError", "POST /api/v1/refunds returned HTTP 500 Internal Server Error: ledger rounding mismatch", "[data-testid='refund-status']",
	); err != nil {
		return err
	}

	// 3h. CANDIDATE_RECOVERY (in-flight BURN_IN rerun with 2/3 passes ingested).
	if err := r.ensureCandidateRecoverySpec(
		storefrontID, "web-e2e", "tests/checkout/address-autocomplete.spec.ts", "selects suggested postal address from autocomplete", "chromium",
		"@team-checkout", 3, 2,
	); err != nil {
		return err
	}

	// 3i. PROPOSED_UNQUARANTINE (completed 3/3 BURN_IN rerun -> PENDING UNQUARANTINE_PROPOSAL).
	if err := r.ensureProposedUnquarantineSpec(
		storefrontID, "web-e2e", "tests/catalog/product-gallery.spec.ts", "opens zoom lightbox on product gallery image click", "chromium",
		"@team-discovery", 3,
	); err != nil {
		return err
	}

	// 3j. RETIRED (stale spec moved cleanly to RETIRED via centralized state machine).
	if err := r.ensureRetiredSpec(
		storefrontID, "web-e2e", "tests/legacy/v1-checkout-redirect.spec.ts", "redirects legacy v1 checkout URL to v2", "chromium",
		"@team-checkout",
	); err != nil {
		return err
	}

	// 4. acme/checkout-api — Evidence-based autonomy (active policy_engine auto-quarantine for 1-Click Undo + 1 reverted auto-quarantine).
	for i := 1; i <= 6; i++ {
		if err := r.ensurePassingSpec(
			checkoutAPIID, "api-e2e", fmt.Sprintf("tests/api/baseline-%02d.spec.ts", i),
			fmt.Sprintf("validates checkout contract scenario %d", i), "node", "@team-payments",
		); err != nil {
			return err
		}
	}
	autoActiveRecID, err := r.ensurePolicyEngineAutoQuarantineSpec(
		ctx, checkoutAPIID, "api-e2e", "tests/api/tax-quote.spec.ts", "computes multi-jurisdiction sales tax quote", "node",
		"@team-payments", 301, 302, false,
	)
	if err != nil {
		return err
	}
	if _, err := r.ensurePolicyEngineAutoQuarantineSpec(
		ctx, checkoutAPIID, "api-e2e", "tests/api/coupon-apply.spec.ts", "validates stacked loyalty coupon expiration", "node",
		"@team-payments", 303, 304, true,
	); err != nil {
		return err
	}

	// 5. acme/marketing-shadow — Shadow Mode counterfactual runs.
	if err := r.ensureShadowModeScenario(shadowRepoID, "marketing-e2e"); err != nil {
		return err
	}

	// 6. 30-day CI, Shadow ROI, & AI/MCP FinOps rollups (idempotent ON CONFLICT DO NOTHING).
	if err := r.seedDailyCIRollups(ctx, storefrontID, 30, false, 42, 11, 24); err != nil {
		return err
	}
	if err := r.seedDailyCIRollups(ctx, checkoutAPIID, 30, false, 31, 6, 12); err != nil {
		return err
	}
	if err := r.seedDailyCIRollups(ctx, shadowRepoID, 30, true, 22, 8, 15); err != nil {
		return err
	}
	if err := r.seedDailyAIRollups(ctx, storefrontID, 30, 38_000, 3_600, 19_500); err != nil {
		return err
	}
	if err := r.seedDailyAIRollups(ctx, checkoutAPIID, 30, 21_000, 2_100, 11_200); err != nil {
		return err
	}

	// 7. Rich LLM usage events, MCP invocations, Layer 3 human feedback, and 32 paginated waste alerts.
	if err := r.seedTelemetryAndFeedback(ctx, storefrontID, driftRecID, autoActiveRecID); err != nil {
		return err
	}
	if err := r.seedWasteAlerts(ctx, storefrontID, nilableUUID(driftRecID), 32, false); err != nil {
		return err
	}

	// 8. Sample GitHub Mode B installation, outbound Agent Webhook (if cipher configured), and scoped API keys.
	if err := r.seedControlPlaneArtifacts(ctx, storefrontID, "acme"); err != nil {
		return err
	}

	return nil
}

func (r *orgRunner) seedShadowTrial(ctx context.Context) error {
	if err := r.applyOrgPolicy(map[string]any{
		"autonomy_template":          policy.TemplateGuardrailedRecovery,
		"shadow_mode":                true,
		"burn_in_runs":               3,
		"sla_days":                   14,
		"hard_max_quarantined_specs": 25,
	}); err != nil {
		return err
	}

	webID, err := r.ensureRepo("acme/web-storefront", map[string]any{
		"autonomy_template":        policy.TemplateGuardrailedRecovery,
		"shadow_mode":              true,
		"burn_in_runs":             3,
		"default_enforcement_mode": policy.ModeSoftFail,
		"max_quarantined_specs":    15,
	})
	if err != nil {
		return err
	}

	if err := r.ensureShadowModeScenario(webID, "web-e2e"); err != nil {
		return err
	}
	if err := r.seedDailyCIRollups(ctx, webID, 30, true, 36, 12, 27); err != nil {
		return err
	}
	if err := r.seedDailyAIRollups(ctx, webID, 14, 9_500, 900, 5_000); err != nil {
		return err
	}
	return nil
}

func (r *orgRunner) seedHighDebt(ctx context.Context) error {
	if err := r.applyOrgPolicy(map[string]any{
		"autonomy_template":                policy.TemplateSupervisedHITL,
		"burn_in_runs":                     5,
		"sla_days":                         7,
		"hard_max_sla_days":                7,
		"hard_max_quarantined_specs":       8,
		"max_quarantined_specs":            8,
		"ai_monthly_token_budget":          500_000,
		"ai_daily_cost_cap_usd":            5.0,
		"mcp_daily_response_token_ceiling": 200_000,
	}); err != nil {
		return err
	}

	repoID, err := r.ensureRepo("acme/web-storefront", map[string]any{
		"autonomy_template":        policy.TemplateSupervisedHITL,
		"burn_in_runs":             5,
		"default_enforcement_mode": policy.ModeSoftFail,
		"max_quarantined_specs":    8,
	})
	if err != nil {
		return err
	}

	// 5 QUARANTINED specs (4 SLA-breached at Tier 2/3) + 2 DRIFT_DETECTED = 7/8 (87.5% budget utilization!).
	debtSpecs := []struct {
		file    string
		title   string
		team    string
		slaOff  time.Duration
		slaTier int16
		hits    int32
	}{
		{"tests/debt/checkout-timeout.spec.ts", "completes multi-item checkout", "@team-checkout", -96 * time.Hour, 3, 44},
		{"tests/debt/cart-sync.spec.ts", "syncs cart across logged-in devices", "@team-checkout", -72 * time.Hour, 2, 38},
		{"tests/debt/search-facet.spec.ts", "combines price and brand facet filters", "@team-discovery", -54 * time.Hour, 2, 29},
		{"tests/debt/inventory-badge.spec.ts", "updates low-stock badge in realtime", "@team-logistics", -26 * time.Hour, 1, 21},
		{"tests/debt/profile-avatar.spec.ts", "uploads and crops profile avatar", "@team-identity", 18 * time.Hour, 0, 12},
	}
	var sampleRecID uuid.UUID
	for _, ds := range debtSpecs {
		recID, err := r.ensureQuarantinedSpec(
			repoID, "web-e2e", ds.file, ds.title, "chromium",
			policy.ModeSoftFail, ds.team, "Chronic CI flake contributing to high quarantine debt",
			"TimeoutError", "locator.click: Timeout 30000ms exceeded on "+ds.file, "[data-testid='primary-cta']",
		)
		if err != nil {
			return err
		}
		if sampleRecID == uuid.Nil {
			sampleRecID = recID
		}
		if err := r.setSeedSLAMetadata(ctx, recID, r.now.Add(ds.slaOff), ds.slaTier, ds.hits); err != nil {
			return err
		}
	}

	// 2 open DRIFT_DETECTED specs (bringing active quarantined count to 7/8).
	for i := 1; i <= 2; i++ {
		_, _, err := r.ensureDriftSpec(
			ctx, repoID, "web-e2e",
			fmt.Sprintf("tests/debt/drift-payment-%d.spec.ts", i),
			fmt.Sprintf("handles payment webhook retry #%d", i),
			"chromium", "@team-payments", i == 1,
			"TimeoutError", "locator.waitFor: Timeout 15000ms exceeded", "[data-testid='payment-spinner']",
			"AssertionError", fmt.Sprintf("HTTP 503 Service Unavailable on payment gateway shard %d", i), "[data-testid='payment-error']",
			drift.VerdictNewFailureSignature, 0.88,
			"Failure signature drifted from spinner timeout to HTTP 503 Service Unavailable.",
		)
		if err != nil {
			return err
		}
	}

	// 1 REGRESSION_ESCALATED spec.
	if err := r.ensureRegressionEscalatedSpec(
		ctx, repoID, "web-e2e", "tests/debt/order-cancel.spec.ts", "cancels pending order before fulfillment", "chromium",
		"@team-checkout",
		"TimeoutError", "locator.click timeout on cancel button", "[data-testid='cancel-order']",
		"AssertionError", "HTTP 500 Internal Server Error on POST /api/orders/cancel", "[data-testid='cancel-error']",
	); err != nil {
		return err
	}

	if err := r.seedDailyCIRollups(ctx, repoID, 30, false, 58, 19, 47); err != nil {
		return err
	}
	// Near-budget AI spend rollups + critical budget/runaway waste alerts.
	if err := r.seedDailyAIRollups(ctx, repoID, 30, 16_000, 1_500, 6_500); err != nil {
		return err
	}
	if err := r.seedWasteAlerts(ctx, repoID, nilableUUID(sampleRecID), 12, true); err != nil {
		return err
	}
	return nil
}

// --- Idempotent Domain Helpers (strictly app_user + WithTenantTx + quarantine.Service) ---

func (r *orgRunner) applyOrgPolicy(cfg map[string]any) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = r.svc.UpdateOrganizationPolicy(r.userCtx, raw)
	return err
}

func (r *orgRunner) ensureRepo(fullName string, policyCfg map[string]any) (uuid.UUID, error) {
	var repoID uuid.UUID
	err := tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		existing, err := q.GetRepositoryByFullName(r.userCtx, sqlcdb.GetRepositoryByFullNameParams{
			OrgID: r.orgID,
			Lower: fullName,
		})
		if err == nil {
			repoID = existing.ID
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		created, err := q.CreateRepository(r.userCtx, sqlcdb.CreateRepositoryParams{
			OrgID:          r.orgID,
			GithubFullName: fullName,
			PolicyConfig:   []byte("{}"),
		})
		if err != nil {
			return err
		}
		repoID = created.ID
		return nil
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("ensure repo %s: %w", fullName, err)
	}

	if len(policyCfg) > 0 {
		raw, err := json.Marshal(policyCfg)
		if err != nil {
			return uuid.Nil, err
		}
		if _, err := r.svc.UpdateRepositoryPolicy(r.userCtx, repoID, raw); err != nil {
			return uuid.Nil, fmt.Errorf("update policy for %s: %w", fullName, err)
		}
	}
	return repoID, nil
}

func (r *orgRunner) findSpec(repoID uuid.UUID, suite, filePath, title, variant string) (*sqlcdb.TestSpec, error) {
	key := fingerprint.ComputeTestKey(r.orgID, repoID, fingerprint.TestIdentity{
		Suite:     suite,
		FilePath:  filePath,
		TestTitle: title,
		Variant:   variant,
	})
	var found *sqlcdb.TestSpec
	err := tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		row, err := q.GetTestSpecByKey(r.userCtx, sqlcdb.GetTestSpecByKeyParams{
			OrgID:   r.orgID,
			TestKey: key,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if row.RepoID == repoID {
			copyRow := row
			found = &copyRow
		}
		return nil
	})
	return found, err
}

func (r *orgRunner) setSpecOwnerTeam(ctx context.Context, specID uuid.UUID, ownerTeam string) error {
	if strings.TrimSpace(ownerTeam) == "" {
		return nil
	}
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`UPDATE test_specs SET owner_team = $3, owner_source = 'codeowners' WHERE org_id = $1 AND id = $2`,
			r.orgID, specID, ownerTeam,
		)
		return err
	})
}

func (r *orgRunner) scenarioCompleted(ctx context.Context, specID uuid.UUID, scenarioKey string) (bool, error) {
	if specID == uuid.Nil {
		return false, nil
	}
	var done bool
	err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM domain_events
				WHERE org_id = $1
				  AND event_type = 'seed.scenario.completed'
				  AND aggregate_id = $2
				  AND payload->>'scenario' = $3
			)`,
			r.orgID, specID, scenarioKey,
		).Scan(&done)
	})
	return done, err
}

func (r *orgRunner) markScenarioCompleted(ctx context.Context, specID uuid.UUID, scenarioKey string) error {
	if specID == uuid.Nil {
		return nil
	}
	payload, err := json.Marshal(map[string]any{"scenario": scenarioKey})
	if err != nil {
		return err
	}
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO domain_events (org_id, event_type, aggregate_id, actor_id, actor_type, payload)
			VALUES ($1, 'seed.scenario.completed', $2, 'seed:cli', 'system', $3::jsonb)`,
			r.orgID, specID, string(payload),
		)
		return err
	})
}

func (r *orgRunner) runCommitExists(ctx context.Context, repoID uuid.UUID, commitSHA string) (bool, error) {
	var exists bool
	err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM test_runs
				WHERE org_id = $1 AND repo_id = $2 AND commit_sha = $3
			)`,
			r.orgID, repoID, commitSHA,
		).Scan(&exists)
	})
	return exists, err
}

func (r *orgRunner) rerunExecKeyExists(ctx context.Context, rerunJobID uuid.UUID, execKey string) (bool, error) {
	var exists bool
	err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM test_runs
				WHERE org_id = $1 AND rerun_job_id = $2 AND rerun_execution_key = $3
			)`,
			r.orgID, rerunJobID, execKey,
		).Scan(&exists)
	})
	return exists, err
}

func (r *orgRunner) verifySpecAttachedArtifacts(ctx context.Context, specID uuid.UUID, filePath string, minCount int) error {
	var count int
	err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COUNT(*)
			FROM artifacts a
			JOIN test_run_results trr
			  ON trr.org_id = a.org_id AND trr.id = a.test_run_result_id
			WHERE a.org_id = $1
			  AND trr.test_spec_id = $2
			  AND a.status = 'ATTACHED'`,
			r.orgID, specID,
		).Scan(&count)
	})
	if err != nil {
		return err
	}
	if count < minCount {
		return fmt.Errorf(
			"existing seeded scenario %s has %d attached artifacts (expected >= %d with --require-artifacts); re-run with --reset to upload required artifacts",
			filePath, count, minCount,
		)
	}
	return nil
}

func (r *orgRunner) setSeedSLAMetadata(ctx context.Context, recordID uuid.UUID, slaDue time.Time, tier int16, maskedHits int32) error {
	if recordID == uuid.Nil {
		return nil
	}
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		var notifiedAt *time.Time
		if tier > 0 {
			t := r.now.Add(-2 * time.Hour)
			notifiedAt = &t
		}
		_, err := tx.Exec(ctx,
			`UPDATE quarantine_records
			 SET sla_due_at = $3,
			     sla_notified_tier = $4,
			     sla_last_notified_at = $5,
			     masked_ci_hits = GREATEST(masked_ci_hits, $6),
			     owner_source = CASE WHEN owner_handle <> '' THEN 'codeowners' ELSE owner_source END
			 WHERE org_id = $1 AND id = $2`,
			r.orgID, recordID, slaDue, tier, notifiedAt, maskedHits,
		)
		return err
	})
}

func (r *orgRunner) ensurePassingSpec(repoID uuid.UUID, suite, filePath, title, variant, ownerTeam string) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		return nil
	}
	resp, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
		RepoID:    repoID,
		RunType:   "ci",
		Branch:    "main",
		CommitSHA: deterministicSHA("pass:" + filePath),
		Observations: []report.TestObservation{
			{
				Suite:      suite,
				FilePath:   filePath,
				TestTitle:  title,
				Variant:    variant,
				RawOutcome: report.OutcomePassed,
				DurationMs: 640,
			},
		},
	})
	if err != nil {
		return err
	}
	if len(resp.Results) > 0 {
		return r.setSpecOwnerTeam(r.userCtx, resp.Results[0].TestSpecID, ownerTeam)
	}
	return nil
}

func (r *orgRunner) ensureHumanLockedHealthySpec(repoID uuid.UUID, suite, filePath, title, variant, ownerTeam, lockReason string) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	var specID uuid.UUID
	if existing == nil {
		resp, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:    repoID,
			RunType:   "ci",
			Branch:    "main",
			CommitSHA: deterministicSHA("lock:" + filePath),
			Observations: []report.TestObservation{
				{
					Suite:      suite,
					FilePath:   filePath,
					TestTitle:  title,
					Variant:    variant,
					RawOutcome: report.OutcomePassed,
					DurationMs: 1120,
				},
			},
		})
		if err != nil {
			return err
		}
		specID = resp.Results[0].TestSpecID
		if err := r.setSpecOwnerTeam(r.userCtx, specID, ownerTeam); err != nil {
			return err
		}
	} else {
		specID = existing.ID
		if existing.HumanLocked {
			return nil
		}
	}
	_, err = r.svc.SetSpecHumanLock(r.userCtx, quarantine.UpdateSpecHumanLockInput{
		SpecID:      specID,
		HumanLocked: true,
		Reason:      lockReason,
	})
	return err
}

func (r *orgRunner) ensureFlakeRadarSpec(repoID uuid.UUID, suite, filePath, title, variant, ownerTeam string, prs []int32, errType, errMsg string) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(r.userCtx, existing.ID, "flake_radar")
		if err != nil || done {
			return err
		}
	}
	var specID uuid.UUID
	if existing != nil {
		specID = existing.ID
	}
	for idx, prNum := range prs {
		commitSHA := deterministicSHA(fmt.Sprintf("radar:%s:%d", filePath, prNum))
		alreadyIngested, err := r.runCommitExists(r.userCtx, repoID, commitSHA)
		if err != nil {
			return err
		}
		if alreadyIngested {
			continue
		}
		pr := prNum
		obs := report.TestObservation{
			Suite:      suite,
			FilePath:   filePath,
			TestTitle:  title,
			Variant:    variant,
			DurationMs: 2400 + idx*350,
		}
		switch {
		case idx < 2:
			obs.RawOutcome = report.OutcomeFailed
			obs.ErrorType = errType
			obs.ErrorMessage = errMsg
			obs.RetryCount = 1
		case idx == 2:
			obs.RawOutcome = report.OutcomePassed
			obs.RetryCount = 2
		default:
			obs.RawOutcome = report.OutcomePassed
			obs.RetryCount = 0
		}
		resp, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:       repoID,
			RunType:      "ci",
			Branch:       fmt.Sprintf("feat/pr-%d", prNum),
			CommitSHA:    commitSHA,
			PRNumber:     &pr,
			Observations: []report.TestObservation{obs},
		})
		if err != nil {
			return err
		}
		if specID == uuid.Nil && len(resp.Results) > 0 {
			specID = resp.Results[0].TestSpecID
		}
	}
	if specID != uuid.Nil {
		if err := r.setSpecOwnerTeam(r.userCtx, specID, ownerTeam); err != nil {
			return err
		}
		return r.markScenarioCompleted(r.userCtx, specID, "flake_radar")
	}
	return nil
}

func (r *orgRunner) ensureQuarantinedSpec(
	repoID uuid.UUID, suite, filePath, title, variant, mode, owner, reason, errType, errMsg, locator string,
) (uuid.UUID, error) {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return uuid.Nil, err
	}
	var specID, recID uuid.UUID
	if existing != nil {
		specID = existing.ID
		done, err := r.scenarioCompleted(r.userCtx, existing.ID, "quarantined")
		if err != nil {
			return uuid.Nil, err
		}
		err = tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			rec, qErr := q.GetActiveQuarantineBySpecID(r.userCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
				OrgID:      r.orgID,
				TestSpecID: existing.ID,
			})
			if qErr != nil {
				if errors.Is(qErr, pgx.ErrNoRows) {
					return nil
				}
				return qErr
			}
			recID = rec.ID
			return nil
		})
		if err != nil {
			return uuid.Nil, err
		}
		if done {
			return recID, nil
		}
	}

	if recID == uuid.Nil {
		detail, err := r.svc.CreateOrProposeQuarantine(r.userCtx, quarantine.CreateQuarantineInput{
			Action: "quarantine",
			RepoID: &repoID,
			Identity: &fingerprint.TestIdentity{
				Suite:     suite,
				FilePath:  filePath,
				TestTitle: title,
				Variant:   variant,
			},
			EnforcementMode: mode,
			ReasonSummary:   reason,
			OwnerHandle:     owner,
			Failure: &fingerprint.FailureInput{
				ErrorType:     errType,
				ErrorMessage:  errMsg,
				FailedLocator: locator,
			},
		})
		if err != nil {
			return uuid.Nil, err
		}
		specID = detail.TestSpecID
		recID = detail.ID
		if err := r.setSpecOwnerTeam(r.userCtx, specID, owner); err != nil {
			return uuid.Nil, err
		}
	}

	// Ingest one masked CI observation so masked_ci_hits and today's CI analytics reflect active masking.
	maskedSHA := deterministicSHA("masked:" + filePath)
	maskedIngested, err := r.runCommitExists(r.userCtx, repoID, maskedSHA)
	if err != nil {
		return uuid.Nil, err
	}
	if !maskedIngested {
		pr := int32(250)
		obs := report.TestObservation{
			Suite:         suite,
			FilePath:      filePath,
			TestTitle:     title,
			Variant:       variant,
			RawOutcome:    report.OutcomeFailed,
			ErrorType:     errType,
			ErrorMessage:  errMsg,
			FailedLocator: locator,
			DurationMs:    1850,
		}
		manifestVer := ""
		if mode == policy.ModeSkip {
			man, err := r.svc.GetQuarantineManifest(r.ciCtx, repoID, "")
			if err != nil {
				return uuid.Nil, err
			}
			manifestVer = man.ManifestVersion
			obs.RawOutcome = report.OutcomeSkippedByManifest
			obs.ErrorType = ""
			obs.ErrorMessage = ""
			obs.FailedLocator = ""
			obs.DurationMs = 0
		}
		if _, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:          repoID,
			RunType:         "ci",
			Branch:          "feat/masked-ci-run",
			CommitSHA:       maskedSHA,
			PRNumber:        &pr,
			ManifestVersion: manifestVer,
			Observations:    []report.TestObservation{obs},
		}); err != nil {
			return uuid.Nil, err
		}
	}
	if err := r.markScenarioCompleted(r.userCtx, specID, "quarantined"); err != nil {
		return uuid.Nil, err
	}
	return recID, nil
}

func (r *orgRunner) ensureProposedQuarantineSpec(
	ctx context.Context,
	repoID uuid.UUID, suite, filePath, title, variant, ownerTeam string, pr1, pr2 int32, errType, errMsg, locator string,
) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	var specID uuid.UUID
	if existing != nil {
		specID = existing.ID
		done, err := r.scenarioCompleted(ctx, existing.ID, "proposed_quarantine")
		if err != nil || done {
			return err
		}
	}

	sha1 := deterministicSHA(fmt.Sprintf("prop:%s:%d", filePath, pr1))
	sha2 := deterministicSHA(fmt.Sprintf("prop:%s:%d", filePath, pr2))
	r.prClient.registerPR(pr1, sha1, []string{"README.md", "docs/onboarding.md"})
	r.prClient.registerPR(pr2, sha2, []string{"CHANGELOG.md", "docs/release-notes.md"})

	r.jobCap.popProposalJobs()
	for _, pair := range []struct {
		pr  int32
		sha string
	}{{pr1, sha1}, {pr2, sha2}} {
		alreadyIngested, err := r.runCommitExists(ctx, repoID, pair.sha)
		if err != nil {
			return err
		}
		if alreadyIngested {
			continue
		}
		p := pair.pr
		resp, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:    repoID,
			RunType:   "ci",
			Branch:    fmt.Sprintf("docs/pr-%d", pair.pr),
			CommitSHA: pair.sha,
			PRNumber:  &p,
			Observations: []report.TestObservation{
				{
					Suite:         suite,
					FilePath:      filePath,
					TestTitle:     title,
					Variant:       variant,
					RawOutcome:    report.OutcomeFailed,
					ErrorType:     errType,
					ErrorMessage:  errMsg,
					FailedLocator: locator,
					DurationMs:    4100,
				},
			},
		})
		if err != nil {
			return err
		}
		if specID == uuid.Nil && len(resp.Results) > 0 {
			specID = resp.Results[0].TestSpecID
		}
	}
	if specID != uuid.Nil {
		if err := r.setSpecOwnerTeam(r.userCtx, specID, ownerTeam); err != nil {
			return err
		}
	}

	// Re-check current spec state before evaluating proposal so partial reruns resume cleanly.
	curSpec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || curSpec == nil {
		return fmt.Errorf("spec %s missing after proposal PR ingest: %w", filePath, err)
	}
	specID = curSpec.ID
	if quarantine.State(curSpec.CurrentState) == quarantine.StateHealthy {
		var evalArgs quarantine.ProposalEvaluateArgs
		jobs := r.jobCap.popProposalJobs()
		if len(jobs) > 0 {
			evalArgs = jobs[len(jobs)-1]
		} else {
			// Resuming a prior run where both PR runs already committed before ProposalEvaluateWorker ran.
			var latestResultID uuid.UUID
			if err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `
					SELECT id FROM test_run_results
					WHERE org_id = $1 AND test_spec_id = $2
					ORDER BY created_at DESC LIMIT 1`,
					r.orgID, specID,
				).Scan(&latestResultID)
			}); err != nil {
				return fmt.Errorf("lookup latest test_run_result for %s: %w", filePath, err)
			}
			evalArgs = quarantine.ProposalEvaluateArgs{
				OrgID:           r.orgID,
				TestSpecID:      specID,
				TestRunResultID: latestResultID,
			}
		}
		worker := quarantine.NewProposalEvaluateWorker(r.opts.AppPool, r.svc, r.prClient, seedRelevanceJudge{}, r.opts.Logger)
		if err := worker.Work(ctx, &river.Job[quarantine.ProposalEvaluateArgs]{
			JobRow: &rivertype.JobRow{Attempt: 1, MaxAttempts: 4},
			Args:   evalArgs,
		}); err != nil {
			return err
		}
	}
	return r.markScenarioCompleted(ctx, specID, "proposed_quarantine")
}

func (r *orgRunner) ensurePolicyEngineAutoQuarantineSpec(
	ctx context.Context,
	repoID uuid.UUID, suite, filePath, title, variant, ownerTeam string, pr1, pr2 int32, revertAfter bool,
) (uuid.UUID, error) {
	scenarioKey := "policy_engine_auto"
	if revertAfter {
		scenarioKey = "policy_engine_auto_reverted"
	}
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return uuid.Nil, err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(ctx, existing.ID, scenarioKey)
		if err != nil {
			return uuid.Nil, err
		}
		if done {
			if revertAfter {
				return uuid.Nil, nil
			}
			var recID uuid.UUID
			err := tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
				rec, qErr := q.GetActiveQuarantineBySpecID(r.userCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
					OrgID:      r.orgID,
					TestSpecID: existing.ID,
				})
				if qErr != nil {
					if errors.Is(qErr, pgx.ErrNoRows) {
						return nil
					}
					return qErr
				}
				recID = rec.ID
				return nil
			})
			return recID, err
		}
	}

	if err := r.ensureProposedQuarantineSpec(
		ctx, repoID, suite, filePath, title, variant, ownerTeam, pr1, pr2,
		"TimeoutError", "upstream tax engine sandbox timed out after 10000ms", "POST /v1/tax/quote",
	); err != nil {
		return uuid.Nil, err
	}

	spec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || spec == nil {
		return uuid.Nil, fmt.Errorf("spec %s missing after proposal evaluate: %w", filePath, err)
	}
	var recID uuid.UUID
	err = tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		rec, qErr := q.GetActiveQuarantineBySpecID(r.userCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      r.orgID,
			TestSpecID: spec.ID,
		})
		if qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) && revertAfter {
				return nil
			}
			return qErr
		}
		recID = rec.ID
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}

	if revertAfter && recID != uuid.Nil {
		if _, err := r.svc.RevertQuarantine(r.userCtx, quarantine.RevertQuarantineInput{
			RecordID: recID,
			Reason:   "Reverted via 1-Click Undo during seed — real coupon stacking bug found in staging.",
			Surface:  "web",
		}); err != nil {
			return uuid.Nil, err
		}
		recID = uuid.Nil
	}
	if err := r.markScenarioCompleted(ctx, spec.ID, scenarioKey); err != nil {
		return uuid.Nil, err
	}
	return recID, nil
}

func (r *orgRunner) ensureDriftSpec(
	ctx context.Context,
	repoID uuid.UUID, suite, filePath, title, variant, owner string,
	attachArtifacts bool,
	baseErrType, baseErrMsg, baseLocator string,
	driftErrType, driftErrMsg, driftLocator string,
	verdict drift.Verdict, confidence float64, explanation string,
) (uuid.UUID, uuid.UUID, error) {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	var specID, recID, incID uuid.UUID
	if existing != nil {
		specID = existing.ID
		done, err := r.scenarioCompleted(ctx, existing.ID, "drift_detected")
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		err = tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			rec, qErr := q.GetActiveQuarantineBySpecID(r.userCtx, sqlcdb.GetActiveQuarantineBySpecIDParams{
				OrgID:      r.orgID,
				TestSpecID: existing.ID,
			})
			if qErr != nil {
				if errors.Is(qErr, pgx.ErrNoRows) {
					return nil
				}
				return qErr
			}
			recID = rec.ID
			incs, iErr := q.ListDriftIncidents(r.userCtx, sqlcdb.ListDriftIncidentsParams{
				OrgID:              r.orgID,
				QuarantineRecordID: &rec.ID,
				Limit:              5,
				Offset:             0,
			})
			if iErr != nil {
				return iErr
			}
			if len(incs) > 0 {
				incID = incs[0].ID
			}
			return nil
		})
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		if done {
			if attachArtifacts && r.opts.RequireArtifacts {
				if err := r.verifySpecAttachedArtifacts(ctx, existing.ID, filePath, 3); err != nil {
					return uuid.Nil, uuid.Nil, err
				}
			}
			return recID, incID, nil
		}
	}

	// Upload sample artifacts BEFORE creating the quarantine spec so a --require-artifacts
	// storage failure never leaves a half-seeded QUARANTINED spec behind.
	var attRefs []report.AttachmentRef
	if attachArtifacts && incID == uuid.Nil {
		payloads, err := buildDriftSampleArtifacts(title, driftLocator, driftErrType+": "+driftErrMsg)
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		refs, uploaded, err := uploadSampleArtifacts(
			r.ciCtx, r.svc, r.opts.ArtifactPresigner, r.opts.ArtifactHTTPClient,
			repoID, payloads, r.opts.RequireArtifacts, r.opts.Logger,
		)
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		attRefs = refs
		r.artifacts += uploaded
	}

	if recID == uuid.Nil {
		detail, err := r.svc.CreateOrProposeQuarantine(r.userCtx, quarantine.CreateQuarantineInput{
			Action: "quarantine",
			RepoID: &repoID,
			Identity: &fingerprint.TestIdentity{
				Suite:     suite,
				FilePath:  filePath,
				TestTitle: title,
				Variant:   variant,
			},
			EnforcementMode: policy.ModeSoftFail,
			ReasonSummary:   "Quarantined for known baseline timeout while checkout team stabilizes retry loop",
			OwnerHandle:     owner,
			Failure: &fingerprint.FailureInput{
				ErrorType:     baseErrType,
				ErrorMessage:  baseErrMsg,
				FailedLocator: baseLocator,
			},
		})
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		specID = detail.TestSpecID
		recID = detail.ID
		if err := r.setSpecOwnerTeam(ctx, specID, owner); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
	}

	if incID == uuid.Nil {
		r.jobCap.popDriftJobs()
		driftSHA := deterministicSHA("drift:" + filePath)
		driftIngested, err := r.runCommitExists(ctx, repoID, driftSHA)
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		if !driftIngested {
			pr := int32(284)
			if _, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
				RepoID:      repoID,
				RunType:     "ci",
				GithubRunID: "9876543210",
				Branch:      "feat/payment-gateway-v2",
				CommitSHA:   driftSHA,
				PRNumber:    &pr,
				Observations: []report.TestObservation{
					{
						Suite:         suite,
						FilePath:      filePath,
						TestTitle:     title,
						Variant:       variant,
						RawOutcome:    report.OutcomeFailed,
						ErrorType:     driftErrType,
						ErrorMessage:  driftErrMsg,
						StackTrace:    fmt.Sprintf("    at %s:42:17\n    at CheckoutPage.submit (src/pages/checkout.ts:118:9)", filePath),
						FailedLocator: driftLocator,
						DurationMs:    4820,
						Artifacts:     attRefs,
						DiagnosticContext: map[string]any{
							"browser":     variant,
							"http_status": 502,
							"route":       "/checkout/confirm",
						},
					},
				},
			}); err != nil {
				return uuid.Nil, uuid.Nil, err
			}
		}

		var driftArgs quarantine.DriftClassifyArgs
		driftJobs := r.jobCap.popDriftJobs()
		if len(driftJobs) > 0 {
			driftArgs = driftJobs[0]
		} else {
			var triggerResID uuid.UUID
			if err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `
					SELECT id FROM test_run_results
					WHERE org_id = $1 AND test_spec_id = $2
					ORDER BY created_at DESC LIMIT 1`,
					r.orgID, specID,
				).Scan(&triggerResID)
			}); err != nil {
				return uuid.Nil, uuid.Nil, fmt.Errorf("lookup drift trigger result for %s: %w", filePath, err)
			}
			driftArgs = quarantine.DriftClassifyArgs{
				OrgID:              r.orgID,
				QuarantineRecordID: recID,
				TestRunResultID:    triggerResID,
			}
		}

		judge := seedDriftJudge{
			verdict:     verdict,
			confidence:  confidence,
			explanation: explanation,
		}
		worker := quarantine.NewDriftClassifyWorker(r.opts.AppPool, r.svc, drift.UnconfiguredEmbedder{}, judge, r.opts.Logger)
		if err := worker.Work(ctx, &river.Job[quarantine.DriftClassifyArgs]{
			JobRow: &rivertype.JobRow{Attempt: 1, MaxAttempts: 5},
			Args:   driftArgs,
		}); err != nil {
			return uuid.Nil, uuid.Nil, fmt.Errorf("run DriftClassifyWorker for %s: %w", filePath, err)
		}

		err = tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			incs, iErr := q.ListDriftIncidents(r.userCtx, sqlcdb.ListDriftIncidentsParams{
				OrgID:              r.orgID,
				QuarantineRecordID: &recID,
				Limit:              5,
				Offset:             0,
			})
			if iErr != nil {
				return iErr
			}
			if len(incs) == 0 {
				return fmt.Errorf("no drift incident created for %s", filePath)
			}
			incID = incs[0].ID
			return nil
		})
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
	}

	if attachArtifacts && r.opts.RequireArtifacts {
		if err := r.verifySpecAttachedArtifacts(ctx, specID, filePath, 3); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
	}
	if err := r.markScenarioCompleted(ctx, specID, "drift_detected"); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return recID, incID, nil
}

func (r *orgRunner) ensureDiagnosingSpec(
	ctx context.Context,
	repoID uuid.UUID, suite, filePath, title, variant, owner string,
	baseErrType, baseErrMsg, baseLocator, driftErrType, driftErrMsg, driftLocator string,
) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(ctx, existing.ID, "diagnosing")
		if err != nil {
			return err
		}
		if done {
			if r.opts.RequireArtifacts {
				return r.verifySpecAttachedArtifacts(ctx, existing.ID, filePath, 3)
			}
			return nil
		}
	}
	recID, incID, err := r.ensureDriftSpec(
		ctx, repoID, suite, filePath, title, variant, owner, true,
		baseErrType, baseErrMsg, baseLocator,
		driftErrType, driftErrMsg, driftLocator,
		drift.VerdictUncertain, 0.64,
		"Observed TypeError in OrderHistoryRow.tsx is semantically ambiguous compared to the prior pagination timeout; human or agent diagnosis recommended.",
	)
	if err != nil {
		return err
	}
	spec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || spec == nil {
		return fmt.Errorf("spec %s missing in diagnosing scenario: %w", filePath, err)
	}
	if quarantine.State(spec.CurrentState) == quarantine.StateDriftDetected && recID != uuid.Nil && incID != uuid.Nil {
		if _, err := r.svc.ClaimDriftIncident(r.userCtx, recID, incID); err != nil {
			return err
		}
	}
	if recID != uuid.Nil {
		var hasDiagRerun bool
		if err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM rerun_jobs
					WHERE org_id = $1 AND quarantine_record_id = $2 AND mode = 'DIAGNOSE'
				)`,
				r.orgID, recID,
			).Scan(&hasDiagRerun)
		}); err != nil {
			return err
		}
		if !hasDiagRerun {
			iters := int32(1)
			if _, err := r.svc.CreateRerun(r.userCtx, quarantine.CreateRerunInput{
				QuarantineRecordID: recID,
				Mode:               quarantine.RerunModeDiagnose,
				Ref:                "main",
				TargetIterations:   &iters,
				TriggerReason:      "seed_diagnose_trace_capture",
			}); err != nil {
				return err
			}
		}
	}
	return r.markScenarioCompleted(ctx, spec.ID, "diagnosing")
}

func (r *orgRunner) ensureRegressionEscalatedSpec(
	ctx context.Context,
	repoID uuid.UUID, suite, filePath, title, variant, owner string,
	baseErrType, baseErrMsg, baseLocator, driftErrType, driftErrMsg, driftLocator string,
) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(ctx, existing.ID, "regression_escalated")
		if err != nil || done {
			return err
		}
	}
	recID, incID, err := r.ensureDriftSpec(
		ctx, repoID, suite, filePath, title, variant, owner, false,
		baseErrType, baseErrMsg, baseLocator,
		driftErrType, driftErrMsg, driftLocator,
		drift.VerdictNewFailureSignature, 0.95,
		"Observed HTTP 500 ledger rounding mismatch is distinct from the quarantined timeout.",
	)
	if err != nil {
		return err
	}
	spec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || spec == nil {
		return fmt.Errorf("spec %s missing in regression_escalated scenario: %w", filePath, err)
	}
	if quarantine.State(spec.CurrentState) == quarantine.StateDriftDetected && recID != uuid.Nil && incID != uuid.Nil {
		if _, err := r.svc.ClaimDriftIncident(r.userCtx, recID, incID); err != nil {
			return err
		}
	}
	if quarantine.State(spec.CurrentState) != quarantine.StateRegressionEscalated && recID != uuid.Nil && incID != uuid.Nil {
		if _, err := r.svc.ResolveDriftIncident(r.userCtx, quarantine.ResolveDriftIncidentInput{
			QuarantineRecordID: recID,
			IncidentID:         incID,
			Action:             quarantine.DriftActionEscalateRegression,
			Notes:              "Confirmed real partial-refund rounding regression; escalating to block CI until hotfix merges.",
		}); err != nil {
			return err
		}
	}
	return r.markScenarioCompleted(ctx, spec.ID, "regression_escalated")
}

func (r *orgRunner) ensureCandidateRecoverySpec(
	repoID uuid.UUID, suite, filePath, title, variant, owner string, targetBurnIn, completedPasses int32,
) error {
	scenarioKey := fmt.Sprintf("burnin_%d_of_%d", completedPasses, targetBurnIn)
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(r.userCtx, existing.ID, scenarioKey)
		if err != nil || done {
			return err
		}
	}

	recID, err := r.ensureQuarantinedSpec(
		repoID, suite, filePath, title, variant, policy.ModeSoftFail, owner,
		"Google Places mock debounce flake; fix PR merged and burn-in running",
		"TimeoutError", "locator.click: Timeout 10000ms on [data-testid='addr-option-0']", "[data-testid='addr-option-0']",
	)
	if err != nil {
		return err
	}
	spec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || spec == nil {
		return fmt.Errorf("spec %s missing in burn-in scenario: %w", filePath, err)
	}

	// Resume an existing BURN_IN rerun job if a prior run stopped after CreateRerun or partial passes.
	var rerunID uuid.UUID
	if err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.userCtx, `
			SELECT id FROM rerun_jobs
			WHERE org_id = $1 AND quarantine_record_id = $2 AND mode = 'BURN_IN'
			ORDER BY created_at DESC LIMIT 1`,
			r.orgID, recID,
		).Scan(&rerunID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		return err
	}

	if rerunID == uuid.Nil {
		rerun, err := r.svc.CreateRerun(r.userCtx, quarantine.CreateRerunInput{
			QuarantineRecordID: recID,
			Mode:               quarantine.RerunModeBurnIn,
			Ref:                "main",
			TargetIterations:   &targetBurnIn,
			TriggerReason:      "fix_pr_merged",
		})
		if err != nil {
			return err
		}
		rerunID = rerun.ID
	}

	for i := int32(1); i <= completedPasses; i++ {
		execKey := fmt.Sprintf("seed-burnin-%s-iter-%d", filePath, i)
		exists, err := r.rerunExecKeyExists(r.userCtx, rerunID, execKey)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:            repoID,
			RunType:           "burn_in",
			GithubRunID:       fmt.Sprintf("burnin-%s-%d", rerunID.String()[:8], i),
			Branch:            "main",
			CommitSHA:         deterministicSHA(fmt.Sprintf("burnin:%s:%d", filePath, i)),
			RerunJobID:        &rerunID,
			RerunExecutionKey: execKey,
			Observations: []report.TestObservation{
				{
					Suite:      suite,
					FilePath:   filePath,
					TestTitle:  title,
					Variant:    variant,
					RawOutcome: report.OutcomePassed,
					DurationMs: 780,
				},
			},
		}); err != nil {
			return err
		}
	}
	return r.markScenarioCompleted(r.userCtx, spec.ID, scenarioKey)
}

func (r *orgRunner) ensureProposedUnquarantineSpec(
	repoID uuid.UUID, suite, filePath, title, variant, owner string, targetBurnIn int32,
) error {
	return r.ensureCandidateRecoverySpec(repoID, suite, filePath, title, variant, owner, targetBurnIn, targetBurnIn)
}

func (r *orgRunner) ensureRetiredSpec(repoID uuid.UUID, suite, filePath, title, variant, owner string) error {
	existing, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil {
		return err
	}
	if existing != nil {
		done, err := r.scenarioCompleted(r.userCtx, existing.ID, "retired")
		if err != nil || done {
			return err
		}
		if quarantine.State(existing.CurrentState) == quarantine.StateRetired {
			return r.markScenarioCompleted(r.userCtx, existing.ID, "retired")
		}
	}
	recID, err := r.ensureQuarantinedSpec(
		repoID, suite, filePath, title, variant, policy.ModeSkip, owner,
		"Legacy v1 checkout route removed after migration to v2",
		"AssertionError", "404 Not Found on /v1/checkout", "body",
	)
	if err != nil {
		return err
	}
	spec, err := r.findSpec(repoID, suite, filePath, title, variant)
	if err != nil || spec == nil {
		return fmt.Errorf("spec %s missing in retired scenario: %w", filePath, err)
	}
	if quarantine.State(spec.CurrentState) != quarantine.StateRetired && recID != uuid.Nil {
		target := quarantine.StateRetired
		reason := "Spec retired after v1 checkout route deprecation"
		if _, err := r.svc.TransitionQuarantine(r.userCtx, quarantine.TransitionQuarantineInput{
			RecordID:      recID,
			TargetState:   &target,
			ReasonSummary: &reason,
		}); err != nil {
			return err
		}
	}
	return r.markScenarioCompleted(r.userCtx, spec.ID, "retired")
}

func (r *orgRunner) ensureShadowModeScenario(repoID uuid.UUID, suite string) error {
	if err := r.ensurePassingSpec(repoID, suite, "tests/marketing/landing-hero.spec.ts", "renders hero CTA above the fold", "chromium", "@team-growth"); err != nil {
		return err
	}
	existing, err := r.findSpec(repoID, suite, "tests/marketing/newsletter-modal.spec.ts", "submits footer newsletter signup modal", "chromium")
	if err != nil {
		return err
	}
	var specID uuid.UUID
	if existing != nil {
		specID = existing.ID
		done, err := r.scenarioCompleted(r.userCtx, existing.ID, "shadow_mode")
		if err != nil || done {
			return err
		}
	}
	if specID == uuid.Nil {
		detail, err := r.svc.CreateOrProposeQuarantine(r.userCtx, quarantine.CreateQuarantineInput{
			Action: "quarantine",
			RepoID: &repoID,
			Identity: &fingerprint.TestIdentity{
				Suite:     suite,
				FilePath:  "tests/marketing/newsletter-modal.spec.ts",
				TestTitle: "submits footer newsletter signup modal",
				Variant:   "chromium",
			},
			EnforcementMode: policy.ModeSoftFail,
			ReasonSummary:   "Evaluating shadow-mode counterfactual ROI on newsletter modal flake",
			OwnerHandle:     "@team-growth",
			Failure: &fingerprint.FailureInput{
				ErrorType:     "TimeoutError",
				ErrorMessage:  "locator.click: Timeout 15000ms exceeded waiting for [data-testid='newsletter-submit']",
				FailedLocator: "[data-testid='newsletter-submit']",
			},
		})
		if err != nil {
			return err
		}
		specID = detail.TestSpecID
		if err := r.setSpecOwnerTeam(r.userCtx, specID, "@team-growth"); err != nil {
			return err
		}
	}

	// Ingest 3 shadow-mode CI runs where the quarantined spec fails -> shadow_verdict='pass', ci_verdict='fail'.
	for i := int32(1); i <= 3; i++ {
		pr := int32(410) + i
		shadowSHA := deterministicSHA(fmt.Sprintf("shadow:%d", pr))
		alreadyIngested, err := r.runCommitExists(r.userCtx, repoID, shadowSHA)
		if err != nil {
			return err
		}
		if alreadyIngested {
			continue
		}
		exitCode := 1
		if _, err := r.svc.IngestRun(r.ciCtx, quarantine.IngestRunInput{
			RepoID:         repoID,
			RunType:        "ci",
			Branch:         fmt.Sprintf("feat/shadow-pr-%d", pr),
			CommitSHA:      shadowSHA,
			PRNumber:       &pr,
			NativeExitCode: &exitCode,
			Observations: []report.TestObservation{
				{
					Suite:      suite,
					FilePath:   "tests/marketing/landing-hero.spec.ts",
					TestTitle:  "renders hero CTA above the fold",
					Variant:    "chromium",
					RawOutcome: report.OutcomePassed,
					DurationMs: 520,
				},
				{
					Suite:         suite,
					FilePath:      "tests/marketing/newsletter-modal.spec.ts",
					TestTitle:     "submits footer newsletter signup modal",
					Variant:       "chromium",
					RawOutcome:    report.OutcomeFailed,
					ErrorType:     "TimeoutError",
					ErrorMessage:  "locator.click: Timeout 15000ms exceeded waiting for [data-testid='newsletter-submit']",
					FailedLocator: "[data-testid='newsletter-submit']",
					DurationMs:    15040,
				},
			},
		}); err != nil {
			return err
		}
	}
	return r.markScenarioCompleted(r.userCtx, specID, "shadow_mode")
}

// --- Idempotent Historical Rollups, Telemetry, Layer 3 Feedback & 32 Paginated Waste Alerts ---

func (r *orgRunner) seedDailyCIRollups(
	ctx context.Context,
	repoID uuid.UUID,
	days int,
	shadowOnly bool,
	baseRuns int,
	baseUnblocked int,
	baseMasked int,
) error {
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		today := time.Date(r.now.Year(), r.now.Month(), r.now.Day(), 0, 0, 0, 0, time.UTC)
		// Populate historical past days [today-(days-1) .. today-1] via ON CONFLICT DO NOTHING
		// so today's live ingested runs stay authentic and re-seeding never double-counts.
		for offset := days - 1; offset >= 1; offset-- {
			bucketDate := today.AddDate(0, 0, -offset)
			wave := int(math.Round(math.Sin(float64(offset)/3.5) * 4))
			runs := maxInt(6, baseRuns+wave)
			unblocked := maxInt(2, baseUnblocked+wave/2)
			masked := maxInt(4, baseMasked+wave)
			skipped := maxInt(1, masked/3)
			driftCnt := offset % 3
			unqFail := maxInt(1, (offset%4)+1)

			if shadowOnly {
				_, err := tx.Exec(ctx, `
					INSERT INTO analytics_daily_repo_metrics (
						org_id, repo_id, bucket_date,
						shadow_runs_total, shadow_runs_would_unblock,
						shadow_masked_known_failures, shadow_skipped_would_count,
						shadow_drift_unevaluated_count
					) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
					ON CONFLICT (org_id, repo_id, bucket_date) DO NOTHING`,
					r.orgID, repoID, bucketDate,
					runs, unblocked, masked, skipped, driftCnt,
				)
				if err != nil {
					return err
				}
				continue
			}

			qAct := offset % 2
			qUnq := 0
			var mttuSum int64
			if offset%3 == 0 {
				qUnq = 1
				mttuSum = int64((36 + (offset%5)*12) * 3600)
			}
			_, err := tx.Exec(ctx, `
				INSERT INTO analytics_daily_repo_metrics (
					org_id, repo_id, bucket_date,
					ci_runs_total, ci_runs_unblocked,
					masked_known_failures, skipped_by_manifest_count,
					drift_detected_count, unquarantined_failures_count,
					quarantines_activated, quarantines_unquarantined,
					quarantines_retired, unquarantine_duration_seconds_sum,
					auto_quarantines_activated, auto_unquarantines_completed
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
				ON CONFLICT (org_id, repo_id, bucket_date) DO NOTHING`,
				r.orgID, repoID, bucketDate,
				runs, unblocked, masked, skipped, driftCnt, unqFail,
				qAct, qUnq, 0, mttuSum, offset%4/3, offset%5/4,
			)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *orgRunner) seedDailyAIRollups(
	ctx context.Context,
	repoID uuid.UUID,
	days int,
	baseLLMTokens int64,
	baseCostMicros int64,
	baseMCPTokens int64,
) error {
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		today := time.Date(r.now.Year(), r.now.Month(), r.now.Day(), 0, 0, 0, 0, time.UTC)
		for offset := days - 1; offset >= 1; offset-- {
			bucketDate := today.AddDate(0, 0, -offset)
			factor := 1.0 + 0.18*math.Sin(float64(offset)/2.7)
			totalTok := int64(float64(baseLLMTokens) * factor)
			inTok := int64(float64(totalTok) * 0.62)
			cachedTok := int64(float64(inTok) * 0.35)
			outTok := int64(float64(totalTok) * 0.18)
			thinkTok := totalTok - inTok - outTok
			costMicros := int64(float64(baseCostMicros) * factor)
			mcpTok := int64(float64(baseMCPTokens) * factor)
			llmReqs := int32(14 + (offset % 9))
			mcpCalls := int32(28 + (offset % 15))
			prodTrans := int32(4 + (offset % 4))

			_, err := tx.Exec(ctx, `
				INSERT INTO analytics_daily_ai_metrics (
					org_id, repo_bucket_id, repo_id, bucket_date,
					llm_requests_total, llm_errors_total, llm_circuit_broken_total,
					llm_input_tokens, llm_cached_input_tokens, llm_output_tokens,
					llm_thinking_tokens, llm_total_tokens, llm_estimated_cost_usd_micros,
					mcp_calls_total, mcp_errors_total, mcp_rate_limited_total,
					mcp_productive_transitions, mcp_estimated_response_tokens
				) VALUES ($1, $2, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
				ON CONFLICT (org_id, repo_bucket_id, bucket_date) DO NOTHING`,
				r.orgID, repoID, bucketDate,
				llmReqs, int32(offset%3/2), 0,
				inTok, cachedTok, outTok, thinkTok, totalTok, costMicros,
				mcpCalls, int32(offset%4/3), int32(offset%7/6), prodTrans, mcpTok,
			)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *orgRunner) seedTelemetryAndFeedback(
	ctx context.Context,
	repoID, driftRecordID, autoRecordID uuid.UUID,
) error {
	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		// Idempotency guard: skip if seeded telemetry ledger rows already exist for this org.
		var existingCount int
		if err := tx.QueryRow(ctx,
			`SELECT COUNT(*) FROM llm_usage_events WHERE org_id = $1 AND prompt_version = 'seed-v1-calibration'`,
			r.orgID,
		).Scan(&existingCount); err != nil {
			return err
		}
		if existingCount > 0 {
			return nil
		}

		// Insert realistic LLM usage events across all 4 operations + correlated Layer 3 human feedback.
		type seedLLMRow struct {
			op            string
			model         string
			verdict       string
			conf          float64
			inTok         int32
			cachedTok     int32
			outTok        int32
			thinkTok      int32
			costMicros    int64
			recordID      *uuid.UUID
			humanDecision string
			agreed        bool
			surface       string
			notes         string
		}
		driftRecPtr := nilableUUID(driftRecordID)
		autoRecPtr := nilableUUID(autoRecordID)

		samples := []seedLLMRow{
			{"drift_judge", "gemini-2.5-flash", "NEW_FAILURE_SIGNATURE", 0.94, 1120, 380, 180, 240, 410, driftRecPtr, "escalate_regression", true, "web", "Confirmed HTTP 502 payment regression"},
			{"drift_judge", "gemini-2.5-flash", "NEW_FAILURE_SIGNATURE", 0.88, 980, 300, 150, 210, 360, driftRecPtr, "escalate_regression", true, "web", "Confirmed new null-dereference error"},
			{"drift_judge", "gemini-2.5-flash", "UNCERTAIN", 0.58, 1240, 200, 190, 480, 490, driftRecPtr, "append_signature", false, "web", "Same underlying debounce race with reformatted selector"},
			{"pr_relevance_judge", "gemini-2.5-flash", "UNRELATED", 0.93, 740, 260, 110, 120, 240, autoRecPtr, "approved", true, "web", "Docs-only PR confirmed unrelated to spec"},
			{"pr_relevance_judge", "gemini-2.5-flash", "UNRELATED", 0.91, 790, 280, 115, 130, 255, autoRecPtr, "approved", true, "slack", "Approved via Slack interactive card"},
			{"pr_relevance_judge", "gemini-2.5-flash", "UNRELATED", 0.72, 820, 150, 130, 260, 310, autoRecPtr, "reverted", false, "web", "1-Click Undo: subtle shared helper regression"},
			{"ui_assistant", "gemini-2.5-flash", "answered", 0.90, 1650, 620, 340, 190, 520, nil, "", false, "", ""},
			{"drift_embed", "gemini-embedding-001", "embedded", 1.00, 320, 0, 0, 0, 45, driftRecPtr, "", false, "", ""},
		}

		for idx, s := range samples {
			createdAt := r.now.Add(-time.Duration(idx+2) * time.Hour)
			totalTok := s.inTok + s.outTok + s.thinkTok
			var usageID uuid.UUID
			err := tx.QueryRow(ctx, `
				INSERT INTO llm_usage_events (
					org_id, repo_id, quarantine_record_id, provider, model, prompt_version, operation,
					input_tokens, cached_input_tokens, output_tokens, thinking_tokens, total_tokens,
					latency_ms, http_status, retry_attempt, estimated_cost_usd_micros,
					outcome_verdict, confidence, error_code, circuit_broken, created_at
				) VALUES (
					$1, $2, $3, 'gemini', $4, 'seed-v1-calibration', $5,
					$6, $7, $8, $9, $10,
					$11, 200, 1, $12,
					$13, $14, '', false, $15
				) RETURNING id`,
				r.orgID, repoID, s.recordID, s.model, s.op,
				s.inTok, s.cachedTok, s.outTok, s.thinkTok, totalTok,
				380+idx*45, s.costMicros, s.verdict, s.conf, createdAt,
			).Scan(&usageID)
			if err != nil {
				return fmt.Errorf("insert seed llm_usage_event %d: %w", idx, err)
			}

			if s.humanDecision != "" {
				if _, err := tx.Exec(ctx, `
					INSERT INTO llm_human_feedback (
						org_id, repo_id, quarantine_record_id, llm_usage_event_id,
						llm_operation, model, prompt_version, llm_verdict, llm_confidence,
						human_decision, agreed_with_llm, decided_by_user, decision_surface, notes, created_at
					) VALUES (
						$1, $2, $3, $4,
						$5, $6, 'seed-v1-calibration', $7, $8,
						$9, $10, 'user:seed_alice', $11, $12, $13
					) ON CONFLICT (org_id, llm_usage_event_id) WHERE llm_usage_event_id IS NOT NULL DO NOTHING`,
					r.orgID, repoID, s.recordID, usageID,
					s.op, s.model, s.verdict, s.conf,
					s.humanDecision, s.agreed, s.surface, s.notes, createdAt.Add(15*time.Minute),
				); err != nil {
					return fmt.Errorf("insert seed llm_human_feedback %d: %w", idx, err)
				}
			}
		}

		// Insert realistic /mcp v2 invocations across resources/read and tools/call.
		mcpRows := []struct {
			method     string
			target     string
			detail     string
			respBytes  int32
			estTokens  int32
			status     string
			productive bool
			recordID   *uuid.UUID
		}{
			{"resources/read", "quarantine://records/{id}?detail=summary", "summary", 2840, 710, "ok", false, driftRecPtr},
			{"resources/read", "quarantine://records/{id}?detail=summary", "summary", 2910, 728, "ok", false, driftRecPtr},
			{"resources/read", "quarantine://repos/{repo}/policy", "summary", 1920, 480, "ok", false, nil},
			{"tools/call", "diagnose_repo_setup", "", 2150, 538, "ok", false, nil},
			{"tools/call", "get_analytics_overview", "", 3100, 775, "ok", false, nil},
			{"tools/call", "list_pending_approvals", "", 2640, 660, "ok", false, nil},
			{"tools/call", "draft_policy_change", "", 1880, 470, "ok", false, nil},
			{"tools/call", "submit_drift_diagnosis", "", 1420, 355, "ok", true, driftRecPtr},
			{"tools/call", "propose_quarantine", "", 1350, 338, "ok", true, autoRecPtr},
			{"resources/read", "quarantine://records/{id}?detail=full", "full", 18400, 4600, "429_rate_limited", false, driftRecPtr},
		}
		for idx, m := range mcpRows {
			createdAt := r.now.Add(-time.Duration(idx+1) * time.Hour)
			if _, err := tx.Exec(ctx, `
				INSERT INTO mcp_tool_invocations (
					org_id, repo_id, quarantine_record_id, actor_id, actor_type,
					client_name, client_version, method, target_name, detail_level,
					request_bytes, response_bytes, estimated_response_tokens, latency_ms,
					status, error_code, productive_transition, created_at
				) VALUES (
					$1, $2, $3, 'agent:seed-triage-bot', 'agent',
					'seed-mcp-harness', '1.0.0', $4, $5, $6,
					320, $7, $8, $9,
					$10, '', $11, $12
				)`,
				r.orgID, repoID, m.recordID,
				m.method, m.target, m.detail,
				m.respBytes, m.estTokens, 42+idx*11,
				m.status, m.productive, createdAt,
			); err != nil {
				return fmt.Errorf("insert seed mcp invocation %d: %w", idx, err)
			}
		}
		return nil
	})
}

func (r *orgRunner) seedWasteAlerts(ctx context.Context, repoID uuid.UUID, recordID *uuid.UUID, count int, allCriticalOpen bool) error {
	detectors := []struct {
		typ    string
		sev    string
		title  string
		action string
	}{
		{"runaway_tool_loop", "critical", "Runaway /mcp tool polling loop without state progress", "Switch agent client to ?detail=summary with etag caching and review token auto-revocation."},
		{"thinking_token_bloat", "warning", "Elevated reasoning/thinking token ratio on drift_judge", "Pin concise prompt version or cap thinking budget on routine similarity checks."},
		{"low_roi_agent_proposals", "warning", "Low approval rate on automated quarantine proposals", "Raise auto_propose_min_distinct_prs or refine spec_overrides for noisy directories."},
		{"oversized_bundle", "warning", "Repeated full-detail /mcp diagnostic bundle fetches", "Prefer ?detail=summary and fetch trace artifacts only when confidence < 0.70."},
		{"llm_retry_burn_spike", "critical", "Upstream LLM retry burn spike detected", "Inspect provider 429/5xx rate and verify circuit-breaker backoff thresholds."},
		{"llm_budget_warning", "warning", "Monthly LLM token utilization crossed 80% threshold", "Review high-volume repos in AI/MCP FinOps tab or adjust ai_monthly_token_budget."},
		{"llm_budget_cap_reached", "critical", "Daily LLM USD cost cap reached — deterministic fallback active", "CI ingestion remains unblocked; raise ai_daily_cost_cap_usd or pause non-critical triage."},
		{"mcp_egress_ceiling", "critical", "Daily /mcp response token egress ceiling exceeded", "Reduce agent polling cadence or raise mcp_daily_response_token_ceiling in Policy Editor."},
	}

	return tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		for i := 1; i <= count; i++ {
			dedupeKey := fmt.Sprintf("seed:v1:waste:%02d", i)
			var exists bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM ai_waste_alerts WHERE org_id = $1 AND dedupe_key = $2)`,
				r.orgID, dedupeKey,
			).Scan(&exists); err != nil {
				return err
			}
			if exists {
				continue
			}

			d := detectors[(i-1)%len(detectors)]
			sev := d.sev
			status := "OPEN"
			var ackBy *string
			var ackAt, resolvedAt *time.Time
			createdAt := r.now.Add(-time.Duration(i*3) * time.Hour)

			if allCriticalOpen {
				sev = "critical"
				status = "OPEN"
			} else {
				switch {
				case i%5 == 0:
					status = "RESOLVED"
					t := createdAt.Add(90 * time.Minute)
					resolvedAt = &t
				case i%3 == 0:
					status = "ACKNOWLEDGED"
					u := "user:seed_alice"
					ackBy = &u
					t := createdAt.Add(45 * time.Minute)
					ackAt = &t
				}
			}

			title := fmt.Sprintf("%s (#%02d)", d.title, i)
			summary := fmt.Sprintf("Seeded anomaly #%02d detected by %s on repository window (severity=%s).", i, d.typ, sev)
			metaJSON, _ := json.Marshal(map[string]any{
				"seed_index":    i,
				"detector_type": d.typ,
				"window_hours":  24,
			})

			if _, err := tx.Exec(ctx, `
				INSERT INTO ai_waste_alerts (
					org_id, repo_id, quarantine_record_id, detector_type, severity,
					dedupe_key, status, title, summary, recommended_action, metadata,
					acknowledged_by_user, acknowledged_at, resolved_at, created_at, updated_at
				) VALUES (
					$1, $2, $3, $4, $5,
					$6, $7, $8, $9, $10, $11::jsonb,
					$12, $13, $14, $15, $15
				)`,
				r.orgID, repoID, recordID, d.typ, sev,
				dedupeKey, status, title, summary, d.action, string(metaJSON),
				ackBy, ackAt, resolvedAt, createdAt,
			); err != nil {
				return fmt.Errorf("insert seed waste alert %02d: %w", i, err)
			}
		}
		return nil
	})
}

func (r *orgRunner) seedControlPlaneArtifacts(ctx context.Context, repoID uuid.UUID, ghAccount string) error {
	// 1. Sample GitHub App Installation (deterministic unique installation ID derived from orgID so multiple seeded orgs never collide!).
	installID := deterministicInstallationID(r.orgID)
	if err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO org_github_installations (org_id, github_installation_id, github_account_login, allowed_repositories)
			VALUES ($1, $2, $3, ARRAY['acme/web-storefront', 'acme/checkout-api'])
			ON CONFLICT (org_id, github_installation_id) DO NOTHING`,
			r.orgID, installID, ghAccount,
		)
		return err
	}); err != nil {
		return err
	}

	// 2. Sample outbound Agent Webhook (only when encryption cipher is configured; idempotent by name).
	if r.opts.IntegrationCipher != nil && r.opts.IntegrationCipher.Configured() {
		existingWebhooks, err := r.svc.ListAgentWebhooks(r.userCtx, nil)
		if err != nil {
			return err
		}
		hasSeedWebhook := false
		for _, wh := range existingWebhooks {
			if wh.Name == "Seeded Triage Agent Webhook" {
				hasSeedWebhook = true
				break
			}
		}
		if !hasSeedWebhook {
			ttl := int32(60)
			enabled := true
			if _, err := r.svc.CreateAgentWebhook(r.userCtx, quarantine.CreateAgentWebhookInput{
				Name:            "Seeded Triage Agent Webhook",
				RepoID:          &repoID,
				EndpointURL:     "https://agent-receiver.example.test/hooks/quarantine",
				TokenTTLMinutes: &ttl,
				Enabled:         &enabled,
			}); err != nil {
				return err
			}
		}
	}

	// 3. Sample Scoped API Keys (CI ingest key + least-privilege Agent MCP key without quarantine:approve).
	keySpecs := []struct {
		name      string
		repoID    *uuid.UUID
		actorType string
		scopes    []string
	}{
		{
			name:      "seed-ci-web-storefront",
			repoID:    &repoID,
			actorType: tenant.ActorTypeCI,
			scopes:    []string{quarantine.ScopeRunsIngest, quarantine.ScopeQuarantineRead},
		},
		{
			name:      "seed-agent-mcp-triage",
			repoID:    nil,
			actorType: tenant.ActorTypeAgent,
			scopes:    []string{quarantine.ScopeQuarantineRead, quarantine.ScopeQuarantinePropose},
		},
	}

	return tenant.WithTenantQueries(r.userCtx, r.opts.AppPool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		existingKeys, err := q.ListAPIKeys(ctx, r.orgID)
		if err != nil {
			return err
		}
		existingNames := make(map[string]bool, len(existingKeys))
		for _, k := range existingKeys {
			if k.RevokedAt == nil {
				existingNames[k.Name] = true
			}
		}
		for _, ks := range keySpecs {
			if existingNames[ks.name] {
				continue
			}
			rawBytes := make([]byte, 24)
			if _, err := rand.Read(rawBytes); err != nil {
				return err
			}
			plaintext := "qtk_live_" + hex.EncodeToString(rawBytes)
			prefix := plaintext[:16]
			sum := sha256.Sum256([]byte(plaintext))
			keyHash := hex.EncodeToString(sum[:])

			if _, err := q.CreateAPIKey(ctx, sqlcdb.CreateAPIKeyParams{
				OrgID:     r.orgID,
				RepoID:    ks.repoID,
				Name:      ks.name,
				KeyPrefix: prefix,
				KeyHash:   keyHash,
				ActorType: ks.actorType,
				Scopes:    ks.scopes,
			}); err != nil {
				return err
			}
			r.keys[ks.name] = plaintext
		}
		return nil
	})
}

func (r *orgRunner) collectSummary(ctx context.Context) (OrgSummary, error) {
	summary := OrgSummary{
		OrgID:             r.orgID,
		ExternalAuthOrgID: r.extOrgID,
		Slug:              r.slug,
		Name:              r.name,
		StatesPresent:     make(map[string]int),
		ArtifactsUploaded: r.artifacts,
	}
	if len(r.keys) > 0 {
		summary.APIKeysCreated = r.keys
	}

	err := tenant.WithTenantTx(r.userCtx, r.opts.AppPool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT slug, name FROM organizations WHERE id = $1`, r.orgID).Scan(&summary.Slug, &summary.Name); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM repositories WHERE org_id = $1`, r.orgID).Scan(&summary.RepoCount); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT current_state, COUNT(*) FROM test_specs WHERE org_id = $1 GROUP BY current_state`, r.orgID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var st string
			var cnt int
			if err := rows.Scan(&st, &cnt); err != nil {
				rows.Close()
				return err
			}
			summary.StatesPresent[st] = cnt
			summary.SpecCount += cnt
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM approval_requests WHERE org_id = $1 AND decision = 'PENDING'`, r.orgID).Scan(&summary.OpenApprovals); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM drift_incidents WHERE org_id = $1 AND diagnosis_status IN ('OPEN', 'DIAGNOSING')`, r.orgID).Scan(&summary.OpenDrifts); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM ai_waste_alerts WHERE org_id = $1`, r.orgID).Scan(&summary.WasteAlerts); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM llm_human_feedback WHERE org_id = $1`, r.orgID).Scan(&summary.FeedbackCount); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM artifacts WHERE org_id = $1 AND status = 'ATTACHED'`, r.orgID).Scan(&summary.ArtifactsAttached); err != nil {
			return err
		}
		return nil
	})
	return summary, err
}

func deterministicSHA(seedInput string) string {
	sum := sha256.Sum256([]byte("quarantine-seed:" + seedInput))
	return hex.EncodeToString(sum[:])[:40]
}

func deterministicInstallationID(orgID uuid.UUID) int64 {
	sum := sha256.Sum256(orgID[:])
	var v uint64
	for i := 0; i < 8; i++ {
		v = (v << 8) | uint64(sum[i])
	}
	// Use 62 positive bits (always >= 100_000) to avoid collisions across seeded orgs.
	return int64((v & 0x3fffffffffffffff) | 0x100000)
}

func nilableUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	c := id
	return &c
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
