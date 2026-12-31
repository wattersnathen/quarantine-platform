'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  GitBranch,
  KeyRound,
  Layers,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wand2,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { Badge, Button, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type {
  AutonomyTemplate,
  EnforcementMode,
  Organization,
  Repository,
  SpecOverrideRule,
} from '@/lib/types';
import {
  AUTONOMY_TEMPLATES,
  buildPlatformWebhookBaseURL,
  generateRandomHexSecret,
  parseStrictFloat,
  parseStrictInt,
  sanitizePolicyOverridesPayload,
} from './policy-meta';

interface OnboardingWizardProps {
  org: Organization;
  repos: Repository[];
  initialRepoId?: string;
  publicApiBaseURL?: string;
  onRepoSelected?: (repoId: string) => void;
  onComplete?: () => void;
}

const STEPS = [
  { num: 1, title: 'Org Posture & Shadow Mode', icon: ShieldCheck },
  { num: 2, title: 'Connect Repo & GitHub', icon: GitBranch },
  { num: 3, title: 'Repo Rules & Overrides', icon: Layers },
  { num: 4, title: 'CI Snippet & Verify Run', icon: Terminal },
] as const;

export function OnboardingWizard({
  org,
  repos,
  initialRepoId = '',
  publicApiBaseURL = '',
  onRepoSelected,
  onComplete,
}: OnboardingWizardProps) {
  const queryClient = useQueryClient();
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerSuccess, setBannerSuccess] = useState<string | null>(null);

  // Step 1: Org posture & starter template
  const currentOrgPolicy = (org.plan_limits ?? {}) as Record<string, unknown>;
  const [template, setTemplate] = useState<AutonomyTemplate>(
    (currentOrgPolicy.autonomy_template as AutonomyTemplate) || 'supervised_hitl',
  );
  const [shadowMode, setShadowMode] = useState<boolean>(Boolean(currentOrgPolicy.shadow_mode));
  const [hardMaxSpecs, setHardMaxSpecs] = useState<string>(
    currentOrgPolicy.hard_max_quarantined_specs != null
      ? String(currentOrgPolicy.hard_max_quarantined_specs)
      : '',
  );
  const [hardMinBurnIn, setHardMinBurnIn] = useState<string>(
    currentOrgPolicy.hard_min_burn_in_runs != null
      ? String(currentOrgPolicy.hard_min_burn_in_runs)
      : '',
  );
  const [hardMaxSLA, setHardMaxSLA] = useState<string>(
    currentOrgPolicy.hard_max_sla_days != null ? String(currentOrgPolicy.hard_max_sla_days) : '',
  );
  const [dailyCostCap, setDailyCostCap] = useState<string>(
    currentOrgPolicy.ai_daily_cost_cap_usd != null
      ? String(currentOrgPolicy.ai_daily_cost_cap_usd)
      : '25',
  );
  const [step1Dirty, setStep1Dirty] = useState(false);
  const [step1BaseRevision, setStep1BaseRevision] = useState<string | undefined>(
    org.policy_revision,
  );

  // Sync Step 1 defaults from server ONLY when Step 1 has no unsaved edits (window-focus safe).
  useEffect(() => {
    if (step1Dirty) return;
    const p = (org.plan_limits ?? {}) as Record<string, unknown>;
    setTemplate((p.autonomy_template as AutonomyTemplate) || 'supervised_hitl');
    setShadowMode(Boolean(p.shadow_mode));
    setHardMaxSpecs(p.hard_max_quarantined_specs != null ? String(p.hard_max_quarantined_specs) : '');
    setHardMinBurnIn(p.hard_min_burn_in_runs != null ? String(p.hard_min_burn_in_runs) : '');
    setHardMaxSLA(p.hard_max_sla_days != null ? String(p.hard_max_sla_days) : '');
    setDailyCostCap(p.ai_daily_cost_cap_usd != null ? String(p.ai_daily_cost_cap_usd) : '25');
    setStep1BaseRevision(org.policy_revision);
  }, [org.id, org.plan_limits, org.policy_revision, step1Dirty]);

  // Step 2: Connect repo & GitHub mode
  const [selectedRepoId, setSelectedRepoId] = useState<string>(
    initialRepoId || repos[0]?.id || '',
  );
  const [newRepoName, setNewRepoName] = useState('');
  const [githubMode, setGithubMode] = useState<'mode_a' | 'mode_b'>('mode_a');
  const [selectedInstallationId, setSelectedInstallationId] = useState<string>('');
  const [ghExternalTenantId, setGhExternalTenantId] = useState('');
  const [ghWebhookSecret, setGhWebhookSecret] = useState('');
  const [ghPathPrefixes, setGhPathPrefixes] = useState('tests');
  const [ghDirty, setGhDirty] = useState(false);
  const [copiedWebhookURL, setCopiedWebhookURL] = useState(false);
  const [copiedGhSecret, setCopiedGhSecret] = useState(false);

  // Keep selectedRepoId aligned with repos list
  const activeRepo = useMemo(
    () => repos.find((r) => r.id === selectedRepoId) ?? repos[0] ?? null,
    [repos, selectedRepoId],
  );
  const activeRepoId = activeRepo?.id ?? '';

  const activeOrgIdRef = useRef(org.id);
  const activeRepoIdRef = useRef(activeRepoId);
  useEffect(() => {
    activeOrgIdRef.current = org.id;
  }, [org.id]);
  useEffect(() => {
    activeRepoIdRef.current = activeRepoId;
  }, [activeRepoId]);

  const { data: ghInstallationsData } = useQuery({
    queryKey: ['github-installations', org.id],
    queryFn: () => platformAPI.listGitHubInstallations(),
    enabled: step === 2,
  });
  const installations = ghInstallationsData?.items ?? [];

  const { data: ghIntegration, isSuccess: ghIntegrationLoaded } = useQuery({
    queryKey: ['integration-config', org.id, 'github'],
    queryFn: async () => {
      try {
        return await platformAPI.getIntegrationConfig('github');
      } catch (err) {
        if (err instanceof PlatformAPIError && err.status === 404) return null;
        throw err;
      }
    },
    enabled: step === 2,
  });

  useEffect(() => {
    if (ghDirty) return;
    if (ghIntegration) {
      setGhExternalTenantId(ghIntegration.external_tenant_id);
      const prefixes = (ghIntegration.settings?.path_prefixes as string[] | undefined) ?? [];
      setGhPathPrefixes(prefixes.length > 0 ? prefixes.join(', ') : 'tests');
    } else if (ghIntegration === null) {
      setGhExternalTenantId('');
      setGhPathPrefixes('tests');
    }
  }, [ghIntegration, ghDirty]);

  const ghDestinationChanged = Boolean(
    ghIntegration && ghExternalTenantId.trim() !== ghIntegration.external_tenant_id,
  );

  // Step 3: Repo Rules & Overrides
  const { data: effectivePolicy, refetch: refetchEffectivePolicy } = useQuery({
    queryKey: ['effective-policy', org.id, activeRepoId],
    queryFn: () => platformAPI.getEffectivePolicy(activeRepoId),
    enabled: Boolean(activeRepoId) && step >= 3,
  });

  const [repoEnforcement, setRepoEnforcement] = useState<EnforcementMode>('soft_fail');
  const [repoBurnIn, setRepoBurnIn] = useState<string>('10');
  const [repoSLADays, setRepoSLADays] = useState<string>('14');
  const [repoMaxSpecs, setRepoMaxSpecs] = useState<string>('25');
  const [repoShadowOverride, setRepoShadowOverride] = useState<'inherit' | 'true' | 'false'>('inherit');
  const [criticalGlob, setCriticalGlob] = useState<string>('tests/payments/**');
  const [addCriticalLock, setAddCriticalLock] = useState<boolean>(false);
  const [step3DirtyRepoId, setStep3DirtyRepoId] = useState<string | null>(null);
  const [step3BaseRevision, setStep3BaseRevision] = useState<string | undefined>(undefined);

  useEffect(() => {
    if (!effectivePolicy || !activeRepo) return;
    if (step3DirtyRepoId === activeRepo.id) return;
    const raw = (activeRepo.policy_config ?? {}) as Record<string, unknown>;
    setRepoEnforcement(
      (raw.default_enforcement_mode as EnforcementMode) ??
        effectivePolicy.effective.default_enforcement_mode,
    );
    setRepoBurnIn(String(raw.burn_in_runs ?? effectivePolicy.effective.burn_in_runs));
    setRepoSLADays(String(raw.sla_days ?? effectivePolicy.effective.sla_days));
    setRepoMaxSpecs(
      String(raw.max_quarantined_specs ?? effectivePolicy.effective.max_quarantined_specs),
    );
    if (typeof raw.shadow_mode === 'boolean') {
      setRepoShadowOverride(raw.shadow_mode ? 'true' : 'false');
    } else {
      setRepoShadowOverride('inherit');
    }
    setStep3BaseRevision(activeRepo.policy_revision ?? effectivePolicy.policy_revision);
  }, [effectivePolicy, activeRepo, step3DirtyRepoId]);

  // Step 4: CI Snippet + Inline Key Minter + Live Verification Poll
  const [ciTier, setCiTier] = useState<'tier0' | 'tier1'>('tier0');
  const [mintedCIKey, setMintedCIKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Never show Repo A's freshly minted CI key after switching to Repo B.
  useEffect(() => {
    setMintedCIKey(null);
    setStep3DirtyRepoId(null);
    setStep3BaseRevision(undefined);
  }, [activeRepoId]);

  // Verify actual ingested CI or Shadow Mode test runs (never false-positive on manually created specs with 0 runs).
  const {
    data: verifyRunsCount,
    isFetching: verifyPolling,
    refetch: refetchVerify,
  } = useQuery({
    queryKey: ['wizard-verify-first-run', org.id, activeRepoId],
    queryFn: async () => {
      const [overview, shadow] = await Promise.all([
        platformAPI.getAnalyticsOverview({ days: 90, repo_id: activeRepoId }),
        platformAPI.getShadowROI({ days: 90, repo_id: activeRepoId }),
      ]);
      return overview.summary.ci_runs_total + shadow.summary.shadow_runs_total;
    },
    enabled: step === 4 && Boolean(activeRepoId),
    refetchInterval: (query) => {
      const runs = query.state.data ?? 0;
      return runs > 0 ? false : 5000;
    },
  });
  const firstRunDetected = (verifyRunsCount ?? 0) > 0;

  // Mutations with strict validation & stale-selection guards
  const saveOrgPostureMutation = useMutation({
    mutationFn: async (vars: { orgId: string }) => {
      const next: Record<string, unknown> = {
        ...currentOrgPolicy,
        autonomy_template: template,
        shadow_mode: shadowMode,
      };
      if (hardMaxSpecs.trim()) {
        const parsed = parseStrictInt(hardMaxSpecs, 1, 500, 'Max Quarantines Cap');
        if (parsed.error) throw new Error(parsed.error);
        next.hard_max_quarantined_specs = parsed.value;
      } else {
        delete next.hard_max_quarantined_specs;
      }
      if (hardMinBurnIn.trim()) {
        const parsed = parseStrictInt(hardMinBurnIn, 1, 50, 'Min Burn-In Floor');
        if (parsed.error) throw new Error(parsed.error);
        next.hard_min_burn_in_runs = parsed.value;
      } else {
        delete next.hard_min_burn_in_runs;
      }
      if (hardMaxSLA.trim()) {
        const parsed = parseStrictInt(hardMaxSLA, 1, 90, 'Max SLA Days Cap');
        if (parsed.error) throw new Error(parsed.error);
        next.hard_max_sla_days = parsed.value;
      } else {
        delete next.hard_max_sla_days;
      }
      if (dailyCostCap.trim()) {
        const parsed = parseStrictFloat(dailyCostCap, 0.1, 10_000, 'Daily AI Cost Cap (USD)');
        if (parsed.error) throw new Error(parsed.error);
        next.ai_daily_cost_cap_usd = parsed.value;
      } else {
        delete next.ai_daily_cost_cap_usd;
      }
      const payload = sanitizePolicyOverridesPayload(next, { allowOrgHardLimits: true });
      return platformAPI.updateOrgPolicy(payload, {
        expectedOrgId: vars.orgId,
        expectedRevision: step1BaseRevision,
      });
    },
    onSuccess: async (res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['current-org'] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setStep1BaseRevision(res.organization.policy_revision);
      setStep1Dirty(false);
      setBannerError(null);
      setBannerSuccess('Organization posture & safety ceilings saved.');
      setStep(2);
    },
    onError: (err, vars) => {
      if (activeOrgIdRef.current !== vars.orgId) return;
      setBannerSuccess(null);
      setBannerError(err instanceof Error ? err.message : 'Failed to save organization posture.');
    },
  });

  const registerRepoMutation = useMutation({
    mutationFn: (vars: { orgId: string; fullName: string; installationId: number | null }) =>
      platformAPI.createRepo({
        github_full_name: vars.fullName,
        github_installation_id: vars.installationId,
      }),
    onSuccess: async (created, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['repos'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setBannerError(null);
      setNewRepoName('');
      setSelectedRepoId(created.id);
      onRepoSelected?.(created.id);
      setBannerSuccess(`Connected repository ${created.github_full_name}.`);
    },
    onError: (err, vars) => {
      if (activeOrgIdRef.current !== vars.orgId) return;
      setBannerSuccess(null);
      setBannerError(err instanceof Error ? err.message : 'Failed to register repository.');
    },
  });

  const saveGitHubWebhookMutation = useMutation({
    mutationFn: (vars: { orgId: string }) => {
      if (ghDestinationChanged && !ghWebhookSecret.trim()) {
        throw new Error(
          'Re-enter webhook_secret when changing external_tenant_id (CWE-862 security requirement).',
        );
      }
      const prefixes = ghPathPrefixes
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const credentials: Record<string, string> = {};
      if (ghWebhookSecret.trim()) {
        credentials.webhook_secret = ghWebhookSecret.trim();
      }
      // Preserve existing GitHub base_url, automation toggles, field_mappings, and enabled state.
      const existingSettings = (ghIntegration?.settings ?? {}) as Record<string, unknown>;
      return platformAPI.upsertIntegrationConfig('github', {
        external_tenant_id: ghExternalTenantId.trim(),
        base_url: ghIntegration?.base_url || undefined,
        credentials: Object.keys(credentials).length > 0 ? credentials : undefined,
        settings: {
          auto_migrate_renames: true,
          auto_burn_in_on_pr_merge: true,
          trigger_burn_in_on_spec_touch: true,
          ...existingSettings,
          path_prefixes: prefixes,
        },
        field_mappings: ghIntegration?.field_mappings,
        enabled: ghIntegration ? ghIntegration.enabled : true,
      });
    },
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['integration-config', vars.orgId, 'github'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setGhDirty(false);
      setBannerError(null);
      setGhWebhookSecret('');
      setBannerSuccess('GitHub webhook & path_prefixes saved securely (encrypted at rest).');
    },
    onError: (err, vars) => {
      if (activeOrgIdRef.current !== vars.orgId) return;
      setBannerSuccess(null);
      setBannerError(err instanceof Error ? err.message : 'Failed to save GitHub webhook config.');
    },
  });

  const saveRepoRulesMutation = useMutation({
    mutationFn: async (vars: { orgId: string; repo: Repository }) => {
      const existing = (vars.repo.policy_config ?? {}) as Record<string, unknown>;
      const next: Record<string, unknown> = {
        ...existing,
        default_enforcement_mode: repoEnforcement,
      };
      if (repoBurnIn.trim()) {
        const parsed = parseStrictInt(repoBurnIn, 1, 50, 'Burn-In Runs Required');
        if (parsed.error) throw new Error(parsed.error);
        next.burn_in_runs = parsed.value;
      } else {
        delete next.burn_in_runs;
      }
      if (repoSLADays.trim()) {
        const parsed = parseStrictInt(repoSLADays, 1, 90, 'Quarantine SLA Window');
        if (parsed.error) throw new Error(parsed.error);
        next.sla_days = parsed.value;
      } else {
        delete next.sla_days;
      }
      if (repoMaxSpecs.trim()) {
        const parsed = parseStrictInt(repoMaxSpecs, 1, 500, 'Max Active Quarantines');
        if (parsed.error) throw new Error(parsed.error);
        next.max_quarantined_specs = parsed.value;
      } else {
        delete next.max_quarantined_specs;
      }
      if (repoShadowOverride === 'inherit') {
        delete next.shadow_mode;
      } else {
        next.shadow_mode = repoShadowOverride === 'true';
      }
      if (addCriticalLock && criticalGlob.trim()) {
        const trimmedGlob = criticalGlob.trim();
        const prevRules = Array.isArray(existing.spec_overrides)
          ? (existing.spec_overrides as SpecOverrideRule[])
          : [];
        const pathWideIdx = prevRules.findIndex(
          (r) => r.file_pattern === trimmedGlob && !r.suite && !r.variant,
        );
        if (pathWideIdx >= 0) {
          next.spec_overrides = prevRules.map((r, idx) =>
            idx === pathWideIdx
              ? { ...r, require_human_approval: true, allow_auto_quarantine: false }
              : r,
          );
        } else {
          next.spec_overrides = [
            ...prevRules,
            {
              file_pattern: trimmedGlob,
              require_human_approval: true,
              allow_auto_quarantine: false,
            },
          ];
        }
      }
      const payload = sanitizePolicyOverridesPayload(next, { allowOrgHardLimits: false });
      return platformAPI.updateRepoPolicy(vars.repo.id, payload, {
        expectedOrgId: vars.orgId,
        expectedRevision: step3BaseRevision ?? vars.repo.policy_revision,
      });
    },
    onSuccess: async (snap, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({
        queryKey: ['effective-policy', vars.orgId, vars.repo.id],
      });
      await refetchEffectivePolicy();
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repo.id) return;
      if (snap.policy_revision) {
        setStep3BaseRevision(snap.policy_revision);
      }
      setStep3DirtyRepoId(null);
      setBannerError(null);
      const clampNote =
        snap.clamped.length > 0
          ? ` (${snap.clamped.length} field clamped by org/platform ceiling)`
          : '';
      setBannerSuccess(`Repository rules saved for ${vars.repo.github_full_name}${clampNote}.`);
      setStep(4);
    },
    onError: (err, vars) => {
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repo.id) return;
      setBannerSuccess(null);
      setBannerError(err instanceof Error ? err.message : 'Failed to save repository rules.');
    },
  });

  const mintRepoCIKeyMutation = useMutation({
    mutationFn: (vars: { orgId: string; repo: Repository }) =>
      platformAPI.createAPIKey({
        name: `${vars.repo.github_full_name} CI`,
        repo_id: vars.repo.id,
        actor_type: 'ci',
        scopes: ['runs:ingest', 'quarantine:read', 'repos:read'],
      }),
    onSuccess: async (created, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['api-keys', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repo.id) return;
      setBannerError(null);
      setMintedCIKey(created.plaintext_key);
    },
    onError: (err, vars) => {
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repo.id) return;
      setBannerError(err instanceof Error ? err.message : 'Failed to mint CI API key.');
    },
  });

  const copyText = async (text: string, onDone: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onDone(true);
      setTimeout(() => onDone(false), 1600);
    } catch {
      // ignore clipboard errors in headless environments
    }
  };

  const apiBaseURL = buildPlatformWebhookBaseURL(publicApiBaseURL);
  const webhookURL = `${apiBaseURL}/api/v1/webhooks/github/${encodeURIComponent(
    ghExternalTenantId.trim() || '<external-tenant-id>',
  )}`;

  const tier0Snippet = `- name: Run Playwright with Quarantine Guard (Tier 0)
  uses: your-org/quarantine-action@v1
  with:
    quarantine-api-url: ${apiBaseURL}
    quarantine-api-key: \${{ secrets.QUARANTINE_API_KEY }}
    repo-id: ${activeRepoId || '<your-repo-uuid>'}
    report-format: playwright-json
    suite: web-e2e
    command: npx playwright test --reporter=json`;

  const tier1Snippet = `// playwright.config.ts (Tier 1 Reporter + Discovery-Time Skip)
import { defineConfig } from '@playwright/test';
import { withQuarantineSkip } from '@quarantine/playwright-reporter';

export default defineConfig(
  await withQuarantineSkip(
    {
      reporter: [
        ['list'],
        [
          '@quarantine/playwright-reporter',
          {
            apiUrl: process.env.QUARANTINE_API_URL,
            apiKey: process.env.QUARANTINE_API_KEY,
            repoId: '${activeRepoId || '<your-repo-uuid>'}',
            suite: 'web-e2e',
            uploadArtifacts: true,
          },
        ],
      ],
    },
    {
      apiUrl: process.env.QUARANTINE_API_URL,
      apiKey: process.env.QUARANTINE_API_KEY,
      repoId: '${activeRepoId || '<your-repo-uuid>'}',
      suite: 'web-e2e',
    },
  ),
);`;

  return (
    <div className="space-y-5" data-testid="onboarding-wizard">
      {/* Stepper Header */}
      <Panel>
        <PanelBody className="py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                <Wand2 className="h-4 w-4 text-brand" />
                Guided Org &amp; Repo Onboarding
              </div>
              <p className="mt-0.5 text-xs text-ink-muted">
                Adopt Quarantine Guard in under 3 minutes — zero CLI or <code>curl</code> required.
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              {shadowMode && (
                <Badge tone="warning" dot>
                  Shadow Mode Active
                </Badge>
              )}
              <Badge tone="neutral">Step {step} of 4</Badge>
            </div>
          </div>

          <ol className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-4">
            {STEPS.map((s) => {
              const Icon = s.icon;
              const isCurrent = step === s.num;
              const isDone = step > s.num;
              return (
                <li key={s.num}>
                  <button
                    type="button"
                    data-testid={`wizard-step-${s.num}-tab`}
                    onClick={() => setStep(s.num)}
                    className={`flex w-full items-center gap-2.5 rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
                      isCurrent
                        ? 'border-brand-border bg-brand-subtle text-brand-ink'
                        : isDone
                          ? 'border-hairline bg-surface-subtle/70 text-ink hover:bg-surface-hover'
                          : 'border-hairline bg-surface text-ink-muted hover:bg-surface-hover hover:text-ink'
                    }`}
                  >
                    <span
                      className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold tabular-nums ${
                        isCurrent
                          ? 'bg-brand-solid text-brand-fg'
                          : isDone
                            ? 'bg-[var(--status-healthy-bg)] text-[var(--status-healthy-ink)]'
                            : 'bg-surface-subtle text-ink-muted'
                      }`}
                    >
                      {isDone ? <Check className="h-3 w-3" /> : s.num}
                    </span>
                    <Icon className="h-3.5 w-3.5 shrink-0 opacity-80" />
                    <span className="truncate font-medium">{s.title}</span>
                  </button>
                </li>
              );
            })}
          </ol>
        </PanelBody>
      </Panel>

      {bannerError && (
        <div
          role="alert"
          style={{
            backgroundColor: 'var(--status-regression-bg)',
            borderColor: 'var(--status-regression-border)',
            color: 'var(--status-regression-ink)',
          }}
          className="rounded-xl border px-4 py-3 text-xs font-medium"
        >
          {bannerError}
        </div>
      )}

      {bannerSuccess && (
        <div
          role="status"
          style={{
            backgroundColor: 'var(--status-healthy-bg)',
            borderColor: 'var(--status-healthy-border)',
            color: 'var(--status-healthy-ink)',
          }}
          className="rounded-xl border px-4 py-3 text-xs font-medium"
        >
          {bannerSuccess}
        </div>
      )}

      {/* STEP 1: Org Posture, Starter Template & Shadow Mode */}
      {step === 1 && (
        <Panel data-testid="wizard-step-1-panel">
          <PanelHeader
            title="Step 1 — Organization Posture, Starter Template & Safety Ceilings"
            description="Choose how much autonomy your organization starts with. Every setting can be overridden per repo within your hard ceilings."
          />
          <PanelBody className="space-y-6">
            {/* Shadow Mode Trial Toggle */}
            <div className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-hairline bg-surface-subtle/60 p-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                  <Eye className="h-4 w-4 text-brand" />
                  Shadow Mode (Observe-Only Trial)
                  <Badge tone={shadowMode ? 'warning' : 'neutral'} dot>
                    {shadowMode ? 'Observe-Only' : 'Live Enforcement'}
                  </Badge>
                </div>
                <p className="max-w-2xl text-xs leading-relaxed text-ink-muted">
                  Recommended for your first 1–2 weeks: records counterfactual noise-saved ROI and
                  would-quarantine metrics while strictly preserving native CI exit codes and
                  returning empty skip manifests.
                </p>
              </div>
              <label className="inline-flex cursor-pointer items-center gap-2.5 text-xs font-medium text-ink">
                <input
                  type="checkbox"
                  data-testid="wizard-shadow-mode-toggle"
                  checked={shadowMode}
                  onChange={(e) => {
                    setShadowMode(e.target.checked);
                    setStep1Dirty(true);
                  }}
                  className="h-4 w-4 rounded border-strong accent-[var(--accent-brand-solid)]"
                />
                Enable Org Shadow Mode
              </label>
            </div>

            {/* Starter Templates */}
            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                Autonomy Starter Template
              </div>
              <div className="grid gap-3 lg:grid-cols-3">
                {AUTONOMY_TEMPLATES.filter((t) => t.id !== 'custom').map((t) => {
                  const selected = template === t.id;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      data-testid={`wizard-template-${t.id}`}
                      onClick={() => {
                        setTemplate(t.id);
                        setStep1Dirty(true);
                      }}
                      className={`flex flex-col justify-between rounded-xl border p-4 text-left transition-colors ${
                        selected
                          ? 'border-brand-border bg-brand-subtle/60 ring-1 ring-brand-border'
                          : 'border-hairline bg-surface hover:border-strong hover:bg-surface-hover/50'
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-ink">{t.name}</span>
                          <Badge tone={selected ? 'brand' : 'neutral'}>{t.badge}</Badge>
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-ink-secondary">
                          {t.summary}
                        </p>
                        <ul className="mt-3 space-y-1.5 text-[11px] text-ink-muted">
                          {t.behavior.map((item) => (
                            <li key={item} className="flex items-start gap-1.5">
                              <Check className="mt-0.5 h-3 w-3 shrink-0 text-brand" />
                              <span>{item}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Org-Wide Safety Ceilings */}
            <div className="space-y-3">
              <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                Organization-Wide Safety Ceilings (Optional Hard Limits)
              </div>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-ink">Max Quarantines Cap</span>
                  <input
                    type="number"
                    min={1}
                    max={500}
                    data-testid="wizard-hard-max-specs"
                    value={hardMaxSpecs}
                    onChange={(e) => {
                      setHardMaxSpecs(e.target.value);
                      setStep1Dirty(true);
                    }}
                    placeholder="Default 25"
                    className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink tabular-nums"
                  />
                  <span className="block text-[11px] text-ink-muted">Repos cannot exceed cap</span>
                </label>

                <label className="space-y-1 text-xs">
                  <span className="font-medium text-ink">Min Burn-In Floor</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    data-testid="wizard-hard-min-burnin"
                    value={hardMinBurnIn}
                    onChange={(e) => {
                      setHardMinBurnIn(e.target.value);
                      setStep1Dirty(true);
                    }}
                    placeholder="e.g. 3 runs"
                    className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink tabular-nums"
                  />
                  <span className="block text-[11px] text-ink-muted">Min clean passes required</span>
                </label>

                <label className="space-y-1 text-xs">
                  <span className="font-medium text-ink">Max SLA Days Cap</span>
                  <input
                    type="number"
                    min={1}
                    max={90}
                    data-testid="wizard-hard-max-sla"
                    value={hardMaxSLA}
                    onChange={(e) => {
                      setHardMaxSLA(e.target.value);
                      setStep1Dirty(true);
                    }}
                    placeholder="e.g. 21 days"
                    className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink tabular-nums"
                  />
                  <span className="block text-[11px] text-ink-muted">Bounds repo SLA windows</span>
                </label>

                <label className="space-y-1 text-xs">
                  <span className="font-medium text-ink">Daily AI Cost Cap (USD)</span>
                  <input
                    type="number"
                    min={0.1}
                    max={10000}
                    step={0.5}
                    data-testid="wizard-daily-cost-cap"
                    value={dailyCostCap}
                    onChange={(e) => {
                      setDailyCostCap(e.target.value);
                      setStep1Dirty(true);
                    }}
                    placeholder="25.00"
                    className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink tabular-nums"
                  />
                  <span className="block text-[11px] text-ink-muted">Degrades LLM gracefully</span>
                </label>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-hairline pt-4">
              <Button variant="ghost" onClick={() => setStep(2)}>
                Skip to Step 2
              </Button>
              <Button
                variant="brand"
                data-testid="wizard-save-step-1"
                disabled={saveOrgPostureMutation.isPending}
                onClick={() => saveOrgPostureMutation.mutate({ orgId: org.id })}
              >
                {saveOrgPostureMutation.isPending ? 'Saving...' : 'Save Org Posture & Continue'}
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </PanelBody>
        </Panel>
      )}

      {/* STEP 2: Connect Repository & GitHub Integration */}
      {step === 2 && (
        <Panel data-testid="wizard-step-2-panel">
          <PanelHeader
            title="Step 2 — Connect Repository & GitHub Automation"
            description="Register your repository and optionally configure Mode B (GitHub App) or Mode A (Repo Webhook + Playwright testDir path_prefixes)."
          />
          <PanelBody className="space-y-6">
            {/* GitHub Connection Mode Selector */}
            <div className="grid gap-3 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setGithubMode('mode_a')}
                className={`rounded-xl border p-3.5 text-left transition-colors ${
                  githubMode === 'mode_a'
                    ? 'border-brand-border bg-brand-subtle/60'
                    : 'border-hairline bg-surface hover:bg-surface-hover/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-ink">Mode A — Repository Webhook</span>
                  <Badge tone={githubMode === 'mode_a' ? 'brand' : 'neutral'}>Fastest</Badge>
                </div>
                <p className="mt-1 text-[11px] text-ink-muted">
                  HMAC-SHA256 webhook for rename resilience, PR-merge Burn-In, and Playwright{' '}
                  <code>path_prefixes</code>.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setGithubMode('mode_b')}
                className={`rounded-xl border p-3.5 text-left transition-colors ${
                  githubMode === 'mode_b'
                    ? 'border-brand-border bg-brand-subtle/60'
                    : 'border-hairline bg-surface hover:bg-surface-hover/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-ink">Mode B — GitHub App Installation</span>
                  <Badge tone={githubMode === 'mode_b' ? 'brand' : 'neutral'}>
                    {installations.length} bound
                  </Badge>
                </div>
                <p className="mt-1 text-[11px] text-ink-muted">
                  Bind repositories to a verified org GitHub App installation for per-install tokens.
                </p>
              </button>
            </div>

            {/* Register or Pick Repository */}
            <div className="grid gap-5 lg:grid-cols-2">
              <div className="space-y-3 rounded-xl border border-hairline bg-surface-subtle/40 p-4">
                <div className="text-xs font-semibold text-ink">Register or Select Repository</div>
                {repos.length > 0 && (
                  <label className="block space-y-1 text-xs">
                    <span className="text-ink-muted">Existing Organization Repository</span>
                    <select
                      data-testid="wizard-existing-repo-select"
                      value={activeRepoId}
                      onChange={(e) => {
                        setSelectedRepoId(e.target.value);
                        onRepoSelected?.(e.target.value);
                      }}
                      className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
                    >
                      {repos.map((r) => (
                        <option key={r.id} value={r.id}>
                          {r.github_full_name}
                        </option>
                      ))}
                    </select>
                  </label>
                )}

                <form
                  className="space-y-2.5 pt-1"
                  onSubmit={(e) => {
                    e.preventDefault();
                    registerRepoMutation.mutate({
                      orgId: org.id,
                      fullName: newRepoName.trim(),
                      installationId:
                        githubMode === 'mode_b' && selectedInstallationId
                          ? Number(selectedInstallationId)
                          : null,
                    });
                  }}
                >
                  <label className="block space-y-1 text-xs">
                    <span className="text-ink-muted">Register New GitHub Repository</span>
                    <input
                      required
                      value={newRepoName}
                      onChange={(e) => setNewRepoName(e.target.value)}
                      placeholder="owner/repo-name"
                      data-testid="wizard-new-repo-input"
                      className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
                    />
                  </label>

                  {githubMode === 'mode_b' && (
                    <label className="block space-y-1 text-xs">
                      <span className="text-ink-muted">GitHub App Installation (Optional)</span>
                      <select
                        value={selectedInstallationId}
                        onChange={(e) => setSelectedInstallationId(e.target.value)}
                        className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
                      >
                        <option value="">None (bind later in Integrations)</option>
                        {installations.map((inst) => (
                          <option
                            key={inst.id}
                            value={String(inst.github_installation_id)}
                          >
                            #{inst.github_installation_id} ({inst.github_account_login})
                          </option>
                        ))}
                      </select>
                    </label>
                  )}

                  <Button
                    type="submit"
                    variant="primary"
                    disabled={registerRepoMutation.isPending || !newRepoName.trim()}
                    data-testid="wizard-register-repo-btn"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {registerRepoMutation.isPending ? 'Connecting...' : 'Connect Repository'}
                  </Button>
                </form>
              </div>

              {/* GitHub Webhook & path_prefixes Quick Config */}
              <div className="space-y-3 rounded-xl border border-hairline bg-surface-subtle/40 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-ink">
                    PR-Merge Webhook &amp; Playwright <code>testDir</code>
                  </span>
                  {ghIntegration ? (
                    <Badge tone="success" dot>
                      Connected
                    </Badge>
                  ) : (
                    <Badge tone="neutral">Optional</Badge>
                  )}
                </div>

                <div className="space-y-2.5 text-xs">
                  <label className="block space-y-1">
                    <span className="text-ink-muted">
                      External Tenant ID (slug or numeric GitHub Installation ID)
                    </span>
                    <input
                      value={ghExternalTenantId}
                      onChange={(e) => {
                        setGhExternalTenantId(e.target.value);
                        setGhDirty(true);
                      }}
                      placeholder={org.slug}
                      data-testid="wizard-gh-tenant-id"
                      className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink font-mono"
                    />
                  </label>

                  <div className="space-y-1">
                    <span className="text-ink-muted">HMAC Webhook Secret (encrypted at rest)</span>
                    <div className="flex gap-2">
                      <input
                        type="password"
                        value={ghWebhookSecret}
                        onChange={(e) => {
                          setGhWebhookSecret(e.target.value);
                          setGhDirty(true);
                        }}
                        placeholder={
                          ghDestinationChanged
                            ? 'Re-enter secret for new tenant ID'
                            : ghIntegration?.credentials_configured?.webhook_secret
                              ? 'Configured (leave blank to retain)'
                              : 'Generate or paste secret'
                        }
                        data-testid="wizard-gh-webhook-secret"
                        className="flex-1 rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink font-mono"
                      />
                      <Button
                        size="xs"
                        variant="secondary"
                        onClick={() => {
                          setGhWebhookSecret(generateRandomHexSecret(24));
                          setGhDirty(true);
                        }}
                      >
                        Generate
                      </Button>
                      {ghWebhookSecret && (
                        <Button
                          size="xs"
                          variant="secondary"
                          onClick={() => void copyText(ghWebhookSecret, setCopiedGhSecret)}
                        >
                          {copiedGhSecret ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          {copiedGhSecret ? 'Copied' : 'Copy'}
                        </Button>
                      )}
                    </div>
                    {ghDestinationChanged && (
                      <p className="text-[11px] text-[var(--status-drift-ink)]">
                        Changing external tenant ID requires re-entering the HMAC webhook secret.
                      </p>
                    )}
                  </div>

                  <label className="block space-y-1">
                    <span className="text-ink-muted">
                      Test Root <code>path_prefixes</code> (comma-separated, e.g. <code>tests</code>)
                    </span>
                    <input
                      value={ghPathPrefixes}
                      onChange={(e) => {
                        setGhPathPrefixes(e.target.value);
                        setGhDirty(true);
                      }}
                      placeholder="tests, apps/web/e2e"
                      data-testid="wizard-gh-path-prefixes"
                      className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink font-mono"
                    />
                  </label>

                  <div className="rounded-lg border border-hairline bg-surface px-2.5 py-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] text-ink-muted">
                      <span>Copyable Webhook Payload URL</span>
                      <button
                        type="button"
                        onClick={() => void copyText(webhookURL, setCopiedWebhookURL)}
                        className="inline-flex items-center gap-1 font-medium text-brand hover:underline"
                      >
                        {copiedWebhookURL ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedWebhookURL ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <code className="mt-1 block truncate font-mono text-[11px] text-ink">
                      {webhookURL}
                    </code>
                  </div>

                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={
                      !ghIntegrationLoaded ||
                      saveGitHubWebhookMutation.isPending ||
                      !ghExternalTenantId.trim()
                    }
                    onClick={() => saveGitHubWebhookMutation.mutate({ orgId: org.id })}
                  >
                    {saveGitHubWebhookMutation.isPending ? 'Saving...' : 'Save Webhook Settings'}
                  </Button>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-hairline pt-4">
              <Button variant="ghost" onClick={() => setStep(1)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <Button
                variant="brand"
                disabled={!activeRepoId}
                data-testid="wizard-continue-step-3"
                onClick={() => setStep(3)}
              >
                Continue to Repo Rules
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </PanelBody>
        </Panel>
      )}

      {/* STEP 3: Repo Rules & Overrides */}
      {step === 3 && (
        <Panel data-testid="wizard-step-3-panel">
          <PanelHeader
            title={`Step 3 — Repository Rules & Overrides (${activeRepo?.github_full_name ?? 'No repo selected'})`}
            description="Compare inherited organization defaults side-by-side with repository-specific overrides and critical-path human locks."
          />
          <PanelBody className="space-y-5">
            {!activeRepo ? (
              <div className="text-xs text-ink-muted">
                Connect or select a repository in Step 2 first.
              </div>
            ) : (
              <>
                <div className="overflow-x-auto rounded-xl border border-hairline">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">Rule</th>
                        <th className="px-4 py-2.5 font-medium">Current Effective / Provenance</th>
                        <th className="px-4 py-2.5 font-medium">This Repo Override</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hairline">
                      <tr>
                        <td className="px-4 py-3">
                          <div className="font-medium text-ink">Default Enforcement Mode</div>
                          <div className="text-[11px] text-ink-muted">
                            soft_fail masks known flakes; skip excludes pre-run
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink-secondary">
                          {effectivePolicy?.effective.default_enforcement_mode ?? 'soft_fail'}{' '}
                          <span className="text-ink-muted">
                            ({effectivePolicy?.provenance.default_enforcement_mode?.source ?? 'platform_default'})
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <select
                            aria-label="Default Enforcement Mode"
                            data-testid="wizard-repo-enforcement"
                            value={repoEnforcement}
                            onChange={(e) => {
                              setRepoEnforcement(e.target.value as EnforcementMode);
                              if (activeRepoId) setStep3DirtyRepoId(activeRepoId);
                            }}
                            className="rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-ink"
                          >
                            <option value="soft_fail">soft_fail</option>
                            <option value="skip">skip</option>
                          </select>
                        </td>
                      </tr>

                      <tr>
                        <td className="px-4 py-3">
                          <div className="font-medium text-ink">Burn-In Runs Required</div>
                          <div className="text-[11px] text-ink-muted">
                            Clean consecutive passes before unquarantining
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink-secondary tabular-nums">
                          {effectivePolicy?.effective.burn_in_runs ?? 10} runs{' '}
                          <span className="text-ink-muted">
                            ({effectivePolicy?.provenance.burn_in_runs?.source ?? 'platform_default'})
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <input
                            type="number"
                            aria-label="Burn-In Runs Required"
                            min={1}
                            max={50}
                            data-testid="wizard-repo-burnin"
                            value={repoBurnIn}
                            onChange={(e) => {
                              setRepoBurnIn(e.target.value);
                              if (activeRepoId) setStep3DirtyRepoId(activeRepoId);
                            }}
                            className="w-24 rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-ink tabular-nums"
                          />
                        </td>
                      </tr>

                      <tr>
                        <td className="px-4 py-3">
                          <div className="font-medium text-ink">Quarantine SLA Window (Days)</div>
                          <div className="text-[11px] text-ink-muted">
                            Escalation timer before Tier 1/2/3 reminders
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink-secondary tabular-nums">
                          {effectivePolicy?.effective.sla_days ?? 14} days{' '}
                          <span className="text-ink-muted">
                            ({effectivePolicy?.provenance.sla_days?.source ?? 'platform_default'})
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <input
                            type="number"
                            aria-label="Quarantine SLA Window (Days)"
                            min={1}
                            max={90}
                            data-testid="wizard-repo-sla"
                            value={repoSLADays}
                            onChange={(e) => {
                              setRepoSLADays(e.target.value);
                              if (activeRepoId) setStep3DirtyRepoId(activeRepoId);
                            }}
                            className="w-24 rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-ink tabular-nums"
                          />
                        </td>
                      </tr>

                      <tr>
                        <td className="px-4 py-3">
                          <div className="font-medium text-ink">Max Active Quarantines</div>
                          <div className="text-[11px] text-ink-muted">
                            Repository quarantine debt budget cap
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink-secondary tabular-nums">
                          {effectivePolicy?.effective.max_quarantined_specs ?? 25} specs{' '}
                          <span className="text-ink-muted">
                            ({effectivePolicy?.provenance.max_quarantined_specs?.source ?? 'platform_default'})
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <input
                            type="number"
                            aria-label="Max Active Quarantines"
                            min={1}
                            max={500}
                            data-testid="wizard-repo-max-specs"
                            value={repoMaxSpecs}
                            onChange={(e) => {
                              setRepoMaxSpecs(e.target.value);
                              if (activeRepoId) setStep3DirtyRepoId(activeRepoId);
                            }}
                            className="w-24 rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-ink tabular-nums"
                          />
                        </td>
                      </tr>

                      <tr>
                        <td className="px-4 py-3">
                          <div className="font-medium text-ink">Repository Shadow Mode</div>
                          <div className="text-[11px] text-ink-muted">
                            Override org Shadow Mode for this specific repo
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink-secondary">
                          {effectivePolicy?.effective.shadow_mode ? 'Enabled' : 'Disabled'}{' '}
                          <span className="text-ink-muted">
                            ({effectivePolicy?.provenance.shadow_mode?.source ?? 'platform_default'})
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <select
                            aria-label="Repository Shadow Mode"
                            data-testid="wizard-repo-shadow-override"
                            value={repoShadowOverride}
                            onChange={(e) => {
                              setRepoShadowOverride(
                                e.target.value as 'inherit' | 'true' | 'false',
                              );
                              if (activeRepoId) setStep3DirtyRepoId(activeRepoId);
                            }}
                            className="rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-ink"
                          >
                            <option value="inherit">Inherit Org Default</option>
                            <option value="true">Enable Shadow Mode</option>
                            <option value="false">Force Live Enforcement</option>
                          </select>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                {/* Critical-Path Spec Override Quick Guardrail */}
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface-subtle/50 p-4 text-xs">
                  <div className="space-y-1">
                    <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-ink">
                      <input
                        type="checkbox"
                        checked={addCriticalLock}
                        onChange={(e) => setAddCriticalLock(e.target.checked)}
                        className="h-3.5 w-3.5 rounded border-strong accent-[var(--accent-brand-solid)]"
                      />
                      Require human approval on critical-path specs
                    </label>
                    <p className="text-[11px] text-ink-muted">
                      Adds a <code>spec_overrides</code> rule forcing{' '}
                      <code>require_human_approval: true</code> and disabling auto-quarantine for
                      matching files.
                    </p>
                  </div>
                  <input
                    value={criticalGlob}
                    onChange={(e) => setCriticalGlob(e.target.value)}
                    disabled={!addCriticalLock}
                    placeholder="tests/payments/**"
                    className="w-60 rounded-lg border border-hairline bg-surface px-3 py-1.5 font-mono text-xs text-ink disabled:opacity-50"
                  />
                </div>
              </>
            )}

            <div className="flex items-center justify-between border-t border-hairline pt-4">
              <Button variant="ghost" onClick={() => setStep(2)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <div className="flex items-center gap-2">
                <Button variant="ghost" onClick={() => setStep(4)}>
                  Skip
                </Button>
                <Button
                  variant="brand"
                  data-testid="wizard-save-step-3"
                  disabled={!activeRepo || saveRepoRulesMutation.isPending}
                  onClick={() => {
                    if (activeRepo) {
                      saveRepoRulesMutation.mutate({ orgId: org.id, repo: activeRepo });
                    }
                  }}
                >
                  {saveRepoRulesMutation.isPending ? 'Saving...' : 'Save Repo Rules & Continue'}
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </PanelBody>
        </Panel>
      )}

      {/* STEP 4: Copy CI Snippet & Verify First Run */}
      {step === 4 && (
        <Panel data-testid="wizard-step-4-panel">
          <PanelHeader
            title={`Step 4 — Copy CI Snippet & Verify First Run (${activeRepo?.github_full_name ?? 'Select repo'})`}
            description="Mint a repo-scoped CI key, drop in the Tier 0 or Tier 1 snippet, and watch live as your first test run arrives."
            actions={
              <div
                data-testid="wizard-first-run-status"
                className="flex items-center gap-2"
              >
                {firstRunDetected ? (
                  <Badge tone="success" dot>
                    <CheckCircle2 className="h-3 w-3" />
                    First run received
                  </Badge>
                ) : (
                  <Badge tone="info" dot>
                    <Loader2 className="h-3 w-3 animate-spin" />
                    Waiting for first test run...
                  </Badge>
                )}
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={verifyPolling || !activeRepoId}
                  onClick={() => void refetchVerify()}
                  aria-label="Check for first test run now"
                >
                  <RefreshCw className={`h-3 w-3 ${verifyPolling ? 'animate-spin' : ''}`} />
                </Button>
              </div>
            }
          />
          <PanelBody className="space-y-5">
            {/* Inline CI Key Minter */}
            <div className="rounded-xl border border-hairline bg-surface-subtle/50 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                    <KeyRound className="h-3.5 w-3.5 text-brand" />
                    Repo-Scoped CI API Key
                  </div>
                  <p className="mt-0.5 text-[11px] text-ink-muted">
                    Least-privilege <code>ci</code> actor key scoped strictly to{' '}
                    <code>{activeRepo?.github_full_name ?? 'this repository'}</code> (
                    <code>runs:ingest</code>, <code>quarantine:read</code>, <code>repos:read</code>).
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="primary"
                  data-testid="wizard-mint-ci-key-btn"
                  disabled={!activeRepo || mintRepoCIKeyMutation.isPending}
                  onClick={() => {
                    if (activeRepo) {
                      mintRepoCIKeyMutation.mutate({ orgId: org.id, repo: activeRepo });
                    }
                  }}
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {mintRepoCIKeyMutation.isPending ? 'Minting...' : 'Mint Repo CI Key'}
                </Button>
              </div>

              {mintedCIKey && (
                <div
                  data-testid="wizard-minted-key-box"
                  style={{
                    backgroundColor: 'var(--status-healthy-bg)',
                    borderColor: 'var(--status-healthy-border)',
                    color: 'var(--status-healthy-ink)',
                  }}
                  className="rounded-lg border p-3 space-y-2"
                >
                  <div className="text-[11px] font-semibold">
                    Store this key as GitHub secret <code>QUARANTINE_API_KEY</code> — shown once:
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-surface px-2.5 py-1 font-mono text-xs text-ink">
                      {mintedCIKey}
                    </code>
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => void copyText(mintedCIKey, setCopiedKey)}
                    >
                      {copiedKey ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copiedKey ? 'Copied' : 'Copy Key'}
                    </Button>
                  </div>
                </div>
              )}
            </div>

            {/* Tier Toggle & Copyable CI Snippet */}
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5 text-xs">
                  <button
                    type="button"
                    data-testid="wizard-tier0-btn"
                    onClick={() => setCiTier('tier0')}
                    className={`rounded-md px-3 py-1 font-medium transition-colors ${
                      ciTier === 'tier0'
                        ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    Tier 0: qctl GitHub Action (Zero Code Changes)
                  </button>
                  <button
                    type="button"
                    data-testid="wizard-tier1-btn"
                    onClick={() => setCiTier('tier1')}
                    className={`rounded-md px-3 py-1 font-medium transition-colors ${
                      ciTier === 'tier1'
                        ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    Tier 1: Playwright Reporter + Trace Upload
                  </button>
                </div>

                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() =>
                    void copyText(ciTier === 'tier0' ? tier0Snippet : tier1Snippet, setCopiedSnippet)
                  }
                >
                  {copiedSnippet ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedSnippet ? 'Copied' : 'Copy Snippet'}
                </Button>
              </div>

              <pre className="overflow-x-auto rounded-xl border border-hairline bg-surface-subtle p-4 font-mono text-xs leading-relaxed text-ink">
                {ciTier === 'tier0' ? tier0Snippet : tier1Snippet}
              </pre>
            </div>

            <div className="flex items-center justify-between border-t border-hairline pt-4">
              <Button variant="ghost" onClick={() => setStep(3)}>
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </Button>
              <Button variant="primary" onClick={onComplete}>
                Done — Open Policy Control Plane
              </Button>
            </div>
          </PanelBody>
        </Panel>
      )}
    </div>
  );
}
