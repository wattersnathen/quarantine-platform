'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  FileCode2,
  Lock,
  PauseCircle,
  PlayCircle,
  Plus,
  RotateCcw,
  Save,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { Badge, Button, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type {
  EffectivePolicy,
  EnforcementMode,
  Organization,
  Repository,
  SpecOverrideRule,
} from '@/lib/types';
import {
  COMMIT_SHA_REGEX,
  formatPolicyValue,
  formatProvenanceBadge,
  ORG_CEILING_FIELDS,
  parseStrictInt,
  POLICY_CATEGORIES,
  POLICY_FIELDS,
  sanitizePolicyOverridesPayload,
  type PolicyFieldMeta,
} from './policy-meta';

interface PolicyProvenanceEditorProps {
  org: Organization;
  repos: Repository[];
  selectedRepoId: string;
  onSelectRepo: (repoId: string) => void;
  onLaunchWizard?: () => void;
}

export function PolicyProvenanceEditor({
  org,
  repos,
  selectedRepoId,
  onSelectRepo,
  onLaunchWizard,
}: PolicyProvenanceEditorProps) {
  const queryClient = useQueryClient();
  const [editScope, setEditScope] = useState<'repo' | 'org'>('repo');
  const [repoName, setRepoName] = useState('');
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);

  // Draft override states keyed by entity so switching repos or window-focus refetches
  // never wipe unsaved edits or leak Repo A's drafts onto Repo B.
  const [orgDraft, setOrgDraft] = useState<Record<string, unknown>>(() =>
    sanitizePolicyOverridesPayload((org.plan_limits ?? {}) as Record<string, unknown>, {
      allowOrgHardLimits: true,
    }),
  );
  const [orgDirty, setOrgDirty] = useState(false);
  const [orgBaseRevision, setOrgBaseRevision] = useState<string | undefined>(org.policy_revision);
  const [repoDrafts, setRepoDrafts] = useState<Record<string, Record<string, unknown>>>({});
  const [repoDirtyMap, setRepoDirtyMap] = useState<Record<string, boolean>>({});
  const [repoBaseRevisions, setRepoBaseRevisions] = useState<Record<string, string | undefined>>(
    {},
  );

  // Edit generation counters prevent an in-flight save from clearing dirty state if the user
  // makes another edit before the response returns.
  const orgEditVersionRef = useRef(0);
  const repoEditVersionRef = useRef<Record<string, number>>({});

  // Spec override inline builder (reset on repo switch)
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleSuite, setNewRuleSuite] = useState('');
  const [newRuleRequireHuman, setNewRuleRequireHuman] = useState(true);
  const [newRuleBurnIn, setNewRuleBurnIn] = useState('');
  const [newRuleMode, setNewRuleMode] = useState<'' | EnforcementMode>('');

  // Optional quarantine.yaml sync panel (reset on repo switch)
  const [showYamlSync, setShowYamlSync] = useState(false);
  const [yamlContent, setYamlContent] = useState('');
  const [yamlCommitSha, setYamlCommitSha] = useState('');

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

  const {
    data: effectivePolicy,
    isLoading: policyLoading,
    error: policyError,
  } = useQuery({
    queryKey: ['effective-policy', org.id, activeRepoId],
    queryFn: () => platformAPI.getEffectivePolicy(activeRepoId),
    enabled: Boolean(activeRepoId),
  });

  // Hydrate org draft & base revision from server ONLY when not dirty (window-focus refetch hygiene).
  useEffect(() => {
    if (orgDirty) return;
    setOrgDraft(
      sanitizePolicyOverridesPayload((org.plan_limits ?? {}) as Record<string, unknown>, {
        allowOrgHardLimits: true,
      }),
    );
    setOrgBaseRevision(org.policy_revision);
  }, [org.id, org.plan_limits, org.policy_revision, orgDirty]);

  // Hydrate active repo draft & base revision from server ONLY when that repo has no unsaved edits.
  const activeRepoDirty = Boolean(activeRepoId && repoDirtyMap[activeRepoId]);
  useEffect(() => {
    if (!activeRepo) return;
    if (repoDirtyMap[activeRepo.id]) return;
    setRepoDrafts((prev) => ({
      ...prev,
      [activeRepo.id]: sanitizePolicyOverridesPayload(
        (activeRepo.policy_config ?? {}) as Record<string, unknown>,
        { allowOrgHardLimits: false },
      ),
    }));
    setRepoBaseRevisions((prev) => ({
      ...prev,
      [activeRepo.id]: activeRepo.policy_revision ?? effectivePolicy?.policy_revision,
    }));
  }, [
    activeRepo?.id,
    activeRepo?.policy_config,
    activeRepo?.policy_revision,
    effectivePolicy?.policy_revision,
    repoDirtyMap,
  ]);

  // Reset transient repo-scoped composer drawers when switching repositories.
  useEffect(() => {
    setShowYamlSync(false);
    setYamlContent('');
    setYamlCommitSha('');
    setNewRulePattern('');
    setNewRuleSuite('');
    setNewRuleRequireHuman(true);
    setNewRuleBurnIn('');
    setNewRuleMode('');
    setNotice(null);
  }, [activeRepoId]);

  const repoDraft = useMemo(() => {
    if (!activeRepo) return {};
    return (
      repoDrafts[activeRepo.id] ??
      sanitizePolicyOverridesPayload((activeRepo.policy_config ?? {}) as Record<string, unknown>, {
        allowOrgHardLimits: false,
      })
    );
  }, [activeRepo, repoDrafts]);
  const repoDirty = activeRepoDirty;

  const orgPaused = Boolean((org.plan_limits as Record<string, unknown> | undefined)?.autonomy_paused);
  const repoPaused = Boolean(
    (activeRepo?.policy_config as Record<string, unknown> | undefined)?.autonomy_paused,
  );

  // Mutations with captured origin context + stale-selection & 404/409 conflict recovery
  const createRepoMutation = useMutation({
    mutationFn: (vars: { orgId: string; fullName: string }) =>
      platformAPI.createRepo({ github_full_name: vars.fullName }),
    onSuccess: async (created, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['repos'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({ tone: 'success', text: `Registered repository ${created.github_full_name}.` });
      setRepoName('');
      onSelectRepo(created.id);
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to register repository.',
      });
    },
  });

  const saveOrgPolicyMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      payload: Record<string, unknown>;
      expectedRevision?: string;
      editVersion: number;
    }) =>
      platformAPI.updateOrgPolicy(vars.payload, {
        expectedOrgId: vars.orgId,
        expectedRevision: vars.expectedRevision,
      }),
    onSuccess: async (res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['current-org'] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      const clampMsg =
        res.resolved_policy.clamped.length > 0
          ? ` (${res.resolved_policy.clamped.length} clamped by platform limits)`
          : '';
      setOrgBaseRevision(res.organization.policy_revision);
      setNotice({ tone: 'success', text: `Organization policy & hard ceilings saved${clampMsg}.` });
      if (orgEditVersionRef.current === vars.editVersion) {
        setOrgDirty(false);
      }
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['current-org'] });
        void queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to update organization policy.',
      });
    },
  });

  const saveRepoPolicyMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      repoId: string;
      repoName: string;
      payload: Record<string, unknown>;
      expectedRevision?: string;
      editVersion: number;
    }) =>
      platformAPI.updateRepoPolicy(vars.repoId, vars.payload, {
        expectedOrgId: vars.orgId,
        expectedRevision: vars.expectedRevision,
      }),
    onSuccess: async (snap, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      if (snap.policy_revision) {
        setRepoBaseRevisions((prev) => ({ ...prev, [vars.repoId]: snap.policy_revision }));
      }
      if ((repoEditVersionRef.current[vars.repoId] ?? 0) === vars.editVersion) {
        setRepoDirtyMap((prev) => ({ ...prev, [vars.repoId]: false }));
      }
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      const clampMsg =
        snap.clamped.length > 0
          ? ` (${snap.clamped.length} field clamped by org/platform ceiling)`
          : '';
      setNotice({
        tone: 'success',
        text: `Saved repository overrides for ${vars.repoName}${clampMsg}.`,
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
        void queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      }
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to update repository policy.',
      });
    },
  });

  const pauseOrgMutation = useMutation({
    mutationFn: (vars: { orgId: string; paused: boolean }) =>
      platformAPI.pauseOrgAutonomy({
        paused: vars.paused,
        reason: vars.paused
          ? 'Paused by operator from Policy Control Plane'
          : 'Resumed by operator',
      }),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['current-org'] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'success',
        text: vars.paused
          ? 'Organization autonomy PAUSED. All automated actions degraded to HITL proposals.'
          : 'Organization autonomy RESUMED.',
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['current-org'] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to toggle org autonomy pause.',
      });
    },
  });

  const pauseRepoMutation = useMutation({
    mutationFn: (vars: { orgId: string; repoId: string; repoName: string; paused: boolean }) =>
      platformAPI.pauseRepoAutonomy(vars.repoId, {
        paused: vars.paused,
        reason: vars.paused ? 'Paused repository autonomy from UI' : 'Resumed repository autonomy',
      }),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      setNotice({
        tone: 'success',
        text: vars.paused
          ? `Autonomy PAUSED for ${vars.repoName}.`
          : `Autonomy RESUMED for ${vars.repoName}.`,
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
        void queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      }
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to toggle repository autonomy pause.',
      });
    },
  });

  const syncYamlMutation = useMutation({
    mutationFn: (vars: { orgId: string; repoId: string; yaml: string; commit_sha: string }) =>
      platformAPI.syncRepoPolicyYAML(vars.repoId, {
        yaml: vars.yaml,
        commit_sha: vars.commit_sha,
      }),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      setRepoDirtyMap((prev) => ({ ...prev, [vars.repoId]: false }));
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      setNotice({ tone: 'success', text: 'Synced quarantine.yaml into repository policy.' });
      setShowYamlSync(false);
      setYamlContent('');
      setYamlCommitSha('');
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['effective-policy', vars.orgId, vars.repoId] });
      }
      if (activeOrgIdRef.current !== vars.orgId || activeRepoIdRef.current !== vars.repoId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to sync quarantine.yaml.',
      });
    },
  });

  const activeDraft = editScope === 'org' ? orgDraft : repoDraft;
  const setActiveDraftField = (key: string, value: unknown) => {
    if (editScope === 'org') {
      orgEditVersionRef.current += 1;
      setOrgDraft((prev) => ({ ...prev, [key]: value }));
      setOrgDirty(true);
    } else if (activeRepoId) {
      repoEditVersionRef.current[activeRepoId] = (repoEditVersionRef.current[activeRepoId] ?? 0) + 1;
      setRepoDrafts((prev) => ({
        ...prev,
        [activeRepoId]: { ...(prev[activeRepoId] ?? repoDraft), [key]: value },
      }));
      setRepoDirtyMap((prev) => ({ ...prev, [activeRepoId]: true }));
    }
  };
  const resetActiveDraftField = (key: string) => {
    if (editScope === 'org') {
      orgEditVersionRef.current += 1;
      setOrgDraft((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      setOrgDirty(true);
    } else if (activeRepoId) {
      repoEditVersionRef.current[activeRepoId] = (repoEditVersionRef.current[activeRepoId] ?? 0) + 1;
      setRepoDrafts((prev) => {
        const next = { ...(prev[activeRepoId] ?? repoDraft) };
        delete next[key];
        return { ...prev, [activeRepoId]: next };
      });
      setRepoDirtyMap((prev) => ({ ...prev, [activeRepoId]: true }));
    }
  };

  const specOverrides: SpecOverrideRule[] = Array.isArray(activeDraft.spec_overrides)
    ? (activeDraft.spec_overrides as SpecOverrideRule[])
    : [];

  const handleAddSpecRule = () => {
    if (!newRulePattern.trim() && !newRuleSuite.trim()) return;
    const rule: SpecOverrideRule = {};
    if (newRulePattern.trim()) rule.file_pattern = newRulePattern.trim();
    if (newRuleSuite.trim()) rule.suite = newRuleSuite.trim();
    if (newRuleRequireHuman) {
      rule.require_human_approval = true;
      rule.allow_auto_quarantine = false;
    }
    if (newRuleBurnIn.trim()) {
      const parsed = parseStrictInt(newRuleBurnIn, 1, 50, 'Spec override Burn-In runs');
      if (parsed.error) {
        setNotice({ tone: 'danger', text: parsed.error });
        return;
      }
      rule.burn_in_runs = parsed.value;
    }
    if (newRuleMode) rule.default_enforcement_mode = newRuleMode;

    setNotice(null);
    setActiveDraftField('spec_overrides', [...specOverrides, rule]);
    setNewRulePattern('');
    setNewRuleSuite('');
    setNewRuleBurnIn('');
    setNewRuleMode('');
  };

  const handleRemoveSpecRule = (index: number) => {
    const next = specOverrides.filter((_, i) => i !== index);
    if (next.length === 0) {
      resetActiveDraftField('spec_overrides');
    } else {
      setActiveDraftField('spec_overrides', next);
    }
  };

  const renderControl = (field: PolicyFieldMeta, effectiveValue: unknown) => {
    if (field.readOnly || (field.orgOnly && editScope !== 'org')) {
      return (
        <span className="inline-flex items-center gap-1 text-[11px] text-ink-muted">
          <Lock className="h-3 w-3" />
          Locked
        </span>
      );
    }
    const isOverriddenInScope = Object.prototype.hasOwnProperty.call(activeDraft, field.key);
    const currentVal = isOverriddenInScope ? activeDraft[field.key] : effectiveValue;

    if (field.type === 'boolean') {
      const checked = Boolean(currentVal);
      return (
        <div className="flex items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ink">
            <input
              type="checkbox"
              aria-label={`${field.label} (${editScope} override)`}
              data-testid={`policy-input-${editScope}-${field.key}`}
              checked={checked}
              onChange={(e) => setActiveDraftField(field.key, e.target.checked)}
              className="h-3.5 w-3.5 rounded border-strong accent-[var(--accent-brand-solid)]"
            />
            <span>{checked ? 'On' : 'Off'}</span>
          </label>
          {isOverriddenInScope && (
            <button
              type="button"
              title="Reset to inherited value"
              data-testid={`policy-reset-${editScope}-${field.key}`}
              onClick={() => resetActiveDraftField(field.key)}
              className="inline-flex h-6 w-6 items-center justify-center rounded border border-hairline text-ink-muted hover:bg-surface-hover hover:text-ink"
            >
              <RotateCcw className="h-3 w-3" />
            </button>
          )}
        </div>
      );
    }

    if (field.type === 'select' && field.options) {
      return (
        <div className="flex items-center gap-2">
          <select
            aria-label={`${field.label} (${editScope} override)`}
            data-testid={`policy-input-${editScope}-${field.key}`}
            value={String(currentVal ?? '')}
            onChange={(e) => setActiveDraftField(field.key, e.target.value)}
            className="rounded-md border border-hairline bg-surface px-2 py-1 text-xs text-ink"
          >
            {field.options.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          {isOverriddenInScope && (
            <button
              type="button"
              title="Reset to inherited value"
              data-testid={`policy-reset-${editScope}-${field.key}`}
              onClick={() => resetActiveDraftField(field.key)}
              className="inline-flex h-6 w-6 items-center justify-center rounded border border-hairline text-ink-muted hover:bg-surface-hover hover:text-ink"
            >
              <RotateCcw className="h-3 w-3" />
            </button>
          )}
        </div>
      );
    }

    return (
      <div className="flex items-center gap-2">
        <input
          type="number"
          aria-label={`${field.label} (${editScope} override)`}
          min={field.min}
          max={field.max}
          step={field.step ?? 1}
          data-testid={`policy-input-${editScope}-${field.key}`}
          value={currentVal === undefined || currentVal === null ? '' : String(currentVal)}
          onChange={(e) => {
            const raw = e.target.value;
            if (raw === '') {
              resetActiveDraftField(field.key);
              return;
            }
            const parsed = field.type === 'float' ? parseFloat(raw) : parseInt(raw, 10);
            if (!Number.isNaN(parsed)) {
              setActiveDraftField(field.key, parsed);
            }
          }}
          className="w-28 rounded-md border border-hairline bg-surface px-2 py-1 text-right font-mono text-xs text-ink tabular-nums"
        />
        {isOverriddenInScope && (
          <button
            type="button"
            title="Reset to inherited value"
            data-testid={`policy-reset-${editScope}-${field.key}`}
            onClick={() => resetActiveDraftField(field.key)}
            className="inline-flex h-6 w-6 items-center justify-center rounded border border-hairline text-ink-muted hover:bg-surface-hover hover:text-ink"
          >
            <RotateCcw className="h-3 w-3" />
          </button>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-5" data-testid="policy-provenance-editor">
      {notice && (
        <div
          role={notice.tone === 'danger' ? 'alert' : 'status'}
          data-testid="policy-editor-notice"
          style={
            notice.tone === 'danger'
              ? {
                  backgroundColor: 'var(--status-regression-bg)',
                  borderColor: 'var(--status-regression-border)',
                  color: 'var(--status-regression-ink)',
                }
              : {
                  backgroundColor: 'var(--status-healthy-bg)',
                  borderColor: 'var(--status-healthy-border)',
                  color: 'var(--status-healthy-ink)',
                }
          }
          className="rounded-xl border px-4 py-3 text-xs font-medium"
        >
          {notice.text}
        </div>
      )}

      {/* Top Row: Repository Registration & Emergency Pause Kill-Switch */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel className="lg:col-span-2">
          <PanelHeader
            title="Repositories & Scope"
            description="Register repositories and pick which layer to inspect or edit."
            actions={
              onLaunchWizard && (
                <Button size="xs" variant="secondary" onClick={onLaunchWizard}>
                  Open Setup Wizard
                </Button>
              )
            }
          />
          <PanelBody className="space-y-4">
            <form
              className="flex flex-wrap items-end gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                createRepoMutation.mutate({ orgId: org.id, fullName: repoName.trim() });
              }}
            >
              <div className="min-w-[220px] flex-1 space-y-1">
                <label
                  htmlFor="register-repo-input"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Register GitHub Repository
                </label>
                <input
                  id="register-repo-input"
                  required
                  value={repoName}
                  onChange={(e) => setRepoName(e.target.value)}
                  placeholder="acme/web-e2e"
                  data-testid="repo-name-input"
                  className="w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
                />
              </div>
              <Button
                type="submit"
                variant="brand"
                disabled={createRepoMutation.isPending}
                data-testid="register-repo-btn"
              >
                <Plus className="h-3.5 w-3.5" />
                Register
              </Button>
            </form>

            {repos.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline pt-3">
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="policy-repo-select"
                    className="text-xs font-medium text-ink-secondary"
                  >
                    Active Repository
                  </label>
                  <select
                    id="policy-repo-select"
                    value={activeRepoId}
                    onChange={(e) => onSelectRepo(e.target.value)}
                    className="rounded-lg border border-hairline bg-surface px-2.5 py-1 text-xs font-medium text-ink"
                  >
                    {repos.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.github_full_name}
                      </option>
                    ))}
                  </select>
                </div>

                {effectivePolicy && (
                  <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
                    <span className="text-ink-muted">Budget:</span>
                    <Badge
                      tone={effectivePolicy.budget.exceeded ? 'danger' : 'neutral'}
                      dot={effectivePolicy.budget.exceeded}
                    >
                      {effectivePolicy.budget.active_count} / {effectivePolicy.budget.limit} active
                    </Badge>
                    {effectivePolicy.effective.shadow_mode && (
                      <Badge tone="warning" dot>
                        Shadow Mode
                      </Badge>
                    )}
                    {effectivePolicy.quarantine_yaml_sha ? (
                      <Badge tone="violet">
                        yaml@{effectivePolicy.quarantine_yaml_sha.slice(0, 7)}
                      </Badge>
                    ) : null}
                  </div>
                )}
              </div>
            )}
          </PanelBody>
        </Panel>

        {/* Emergency Autonomy Pause Kill-Switch */}
        <Panel data-testid="autonomy-killswitch-panel">
          <PanelHeader
            title="Autonomy Kill-Switch"
            description="Instantly degrade autonomous actions to HITL proposals while preserving saved rules."
          />
          <PanelBody className="space-y-3">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/60 px-3 py-2">
              <div className="text-xs">
                <div className="font-medium text-ink">Organization-Wide</div>
                <div className="text-[11px] text-ink-muted">
                  {orgPaused ? 'All repos paused' : 'Following policy'}
                </div>
              </div>
              <Button
                size="xs"
                variant={orgPaused ? 'primary' : 'danger'}
                data-testid="toggle-org-autonomy-pause-btn"
                disabled={pauseOrgMutation.isPending}
                onClick={() => pauseOrgMutation.mutate({ orgId: org.id, paused: !orgPaused })}
              >
                {orgPaused ? (
                  <>
                    <PlayCircle className="h-3.5 w-3.5" />
                    Resume Org
                  </>
                ) : (
                  <>
                    <PauseCircle className="h-3.5 w-3.5" />
                    Pause Org
                  </>
                )}
              </Button>
            </div>

            {activeRepo && (
              <div className="flex items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/60 px-3 py-2">
                <div className="min-w-0 text-xs">
                  <div className="truncate font-medium text-ink">{activeRepo.github_full_name}</div>
                  <div className="text-[11px] text-ink-muted">
                    {repoPaused
                      ? 'Repo paused'
                      : orgPaused
                        ? 'Paused by org kill-switch'
                        : 'Following policy'}
                  </div>
                </div>
                <Button
                  size="xs"
                  variant={repoPaused ? 'primary' : 'secondary'}
                  data-testid="toggle-repo-autonomy-pause-btn"
                  disabled={pauseRepoMutation.isPending}
                  onClick={() =>
                    pauseRepoMutation.mutate({
                      orgId: org.id,
                      repoId: activeRepo.id,
                      repoName: activeRepo.github_full_name,
                      paused: !repoPaused,
                    })
                  }
                >
                  {repoPaused ? 'Resume Repo' : 'Pause Repo'}
                </Button>
              </div>
            )}
          </PanelBody>
        </Panel>
      </div>

      {/* Scope Bar + Save CTA */}
      <Panel>
        <PanelHeader
          title={
            <div className="flex flex-wrap items-center gap-2">
              <span>Policy Provenance &amp; Autonomy Matrix</span>
              <div className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5 text-xs">
                <button
                  type="button"
                  data-testid="policy-scope-repo-btn"
                  onClick={() => setEditScope('repo')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    editScope === 'repo'
                      ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                      : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  Repository Overrides
                </button>
                <button
                  type="button"
                  data-testid="policy-scope-org-btn"
                  onClick={() => setEditScope('org')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    editScope === 'org'
                      ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                      : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  Org Defaults &amp; Hard Ceilings
                </button>
              </div>
            </div>
          }
          description="Precedence order: Platform Default → Org Policy → Repo Config / quarantine.yaml → Spec Override (bounded by Org & Platform hard limits)."
          actions={
            <div className="flex items-center gap-2">
              {editScope === 'repo' && activeRepo && (
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() => setShowYamlSync((v) => !v)}
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  Sync quarantine.yaml
                </Button>
              )}
              {editScope === 'org' ? (
                <Button
                  size="sm"
                  variant="brand"
                  data-testid="save-org-policy-btn"
                  disabled={!orgDirty || saveOrgPolicyMutation.isPending}
                  onClick={() =>
                    saveOrgPolicyMutation.mutate({
                      orgId: org.id,
                      payload: sanitizePolicyOverridesPayload(orgDraft, {
                        allowOrgHardLimits: true,
                      }),
                      expectedRevision: orgBaseRevision,
                      editVersion: orgEditVersionRef.current,
                    })
                  }
                >
                  <Save className="h-3.5 w-3.5" />
                  {saveOrgPolicyMutation.isPending ? 'Saving...' : 'Save Org Policy'}
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="brand"
                  data-testid="save-repo-policy-btn"
                  disabled={!activeRepo || !repoDirty || saveRepoPolicyMutation.isPending}
                  onClick={() => {
                    if (!activeRepo) return;
                    saveRepoPolicyMutation.mutate({
                      orgId: org.id,
                      repoId: activeRepo.id,
                      repoName: activeRepo.github_full_name,
                      payload: sanitizePolicyOverridesPayload(repoDraft, {
                        allowOrgHardLimits: false,
                      }),
                      expectedRevision:
                        repoBaseRevisions[activeRepo.id] ??
                        activeRepo.policy_revision ??
                        effectivePolicy?.policy_revision,
                      editVersion: repoEditVersionRef.current[activeRepo.id] ?? 0,
                    });
                  }}
                >
                  <Save className="h-3.5 w-3.5" />
                  {saveRepoPolicyMutation.isPending ? 'Saving...' : 'Save Repo Overrides'}
                </Button>
              )}
            </div>
          }
        />

        <PanelBody className="space-y-6">
          {/* Optional quarantine.yaml sync drawer */}
          {showYamlSync && editScope === 'repo' && activeRepo && (
            <div className="rounded-xl border border-hairline bg-surface-subtle/60 p-4 space-y-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-ink">
                  Sync <code>quarantine.yaml</code> for {activeRepo.github_full_name}
                </span>
                {effectivePolicy?.quarantine_yaml_error && (
                  <Badge tone="danger">Last sync error: {effectivePolicy.quarantine_yaml_error}</Badge>
                )}
              </div>
              <textarea
                rows={5}
                value={yamlContent}
                onChange={(e) => setYamlContent(e.target.value)}
                placeholder={'burn_in_runs: 5\ndefault_enforcement_mode: soft_fail\nsla_days: 10'}
                className="w-full rounded-lg border border-hairline bg-surface p-3 font-mono text-xs text-ink"
              />
              <div className="flex flex-wrap items-center gap-2">
                <input
                  required
                  value={yamlCommitSha}
                  onChange={(e) => setYamlCommitSha(e.target.value)}
                  placeholder="Required commit SHA (4–64 chars, e.g. a1b2c3d)"
                  className="w-72 rounded-lg border border-hairline bg-surface px-3 py-1.5 font-mono text-xs text-ink"
                />
                <Button
                  size="xs"
                  variant="primary"
                  disabled={
                    !yamlContent.trim() ||
                    !COMMIT_SHA_REGEX.test(yamlCommitSha.trim()) ||
                    syncYamlMutation.isPending
                  }
                  onClick={() => {
                    const sha = yamlCommitSha.trim();
                    if (!COMMIT_SHA_REGEX.test(sha)) {
                      setNotice({
                        tone: 'danger',
                        text: 'commit_sha is required (4–64 alphanumeric, dot, underscore, or hyphen characters).',
                      });
                      return;
                    }
                    syncYamlMutation.mutate({
                      orgId: org.id,
                      repoId: activeRepo.id,
                      yaml: yamlContent,
                      commit_sha: sha,
                    });
                  }}
                >
                  {syncYamlMutation.isPending ? 'Syncing...' : 'Validate & Sync YAML'}
                </Button>
              </div>
            </div>
          )}

          {/* Clamped Fields Disclosure Banner */}
          {effectivePolicy && effectivePolicy.clamped.length > 0 && (
            <div
              data-testid="policy-clamped-banner"
              style={{
                backgroundColor: 'var(--status-drift-bg)',
                borderColor: 'var(--status-drift-border)',
                color: 'var(--status-drift-ink)',
              }}
              className="rounded-xl border p-3.5 text-xs space-y-1.5"
            >
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-3.5 w-3.5" />
                {effectivePolicy.clamped.length} field
                {effectivePolicy.clamped.length === 1 ? '' : 's'} clamped by hard limits
              </div>
              <ul className="space-y-1 text-[11px]">
                {effectivePolicy.clamped.map((c, idx) => (
                  <li key={`${c.key}-${idx}`} className="font-mono">
                    <strong>{c.key}</strong>: requested {String(c.requested)} → applied{' '}
                    {String(c.applied)} ({c.limit_source}: {c.reason})
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Org-Only Hard Ceilings Section (shown when editing Org scope) */}
          {editScope === 'org' && (
            <div className="space-y-3" data-testid="org-hard-ceilings-section">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-ink-muted">
                <ShieldAlert className="h-3.5 w-3.5 text-brand" />
                Organization Hard Ceilings (Non-Overridable by Repos or quarantine.yaml)
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {ORG_CEILING_FIELDS.map((ceiling) => {
                  const rawVal = orgDraft[ceiling.key];
                  return (
                    <div
                      key={ceiling.key}
                      className="rounded-xl border border-hairline bg-surface-subtle/40 p-3.5 space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="text-xs font-semibold text-ink">{ceiling.label}</div>
                          <div className="mt-0.5 text-[11px] text-ink-muted">
                            {ceiling.description}
                          </div>
                        </div>
                        {rawVal !== undefined && (
                          <button
                            type="button"
                            title="Clear org hard ceiling"
                            onClick={() => resetActiveDraftField(ceiling.key)}
                            className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded border border-hairline text-ink-muted hover:bg-surface-hover hover:text-ink"
                          >
                            <RotateCcw className="h-3 w-3" />
                          </button>
                        )}
                      </div>

                      {ceiling.type === 'boolean' ? (
                        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
                          <input
                            type="checkbox"
                            data-testid={`org-ceiling-${ceiling.key}`}
                            checked={Boolean(rawVal)}
                            onChange={(e) => setActiveDraftField(ceiling.key, e.target.checked)}
                            className="h-3.5 w-3.5 rounded border-strong accent-[var(--accent-brand-solid)]"
                          />
                          <span>{rawVal ? 'Enforced' : 'Not enforced'}</span>
                        </label>
                      ) : (
                        <input
                          type="number"
                          aria-label={ceiling.label}
                          min={ceiling.min}
                          max={ceiling.max}
                          step={ceiling.step ?? 1}
                          data-testid={`org-ceiling-${ceiling.key}`}
                          placeholder={ceiling.placeholder}
                          value={rawVal === undefined ? '' : String(rawVal)}
                          onChange={(e) => {
                            const v = e.target.value;
                            if (v === '') {
                              resetActiveDraftField(ceiling.key);
                              return;
                            }
                            const parsed =
                              ceiling.type === 'float' ? parseFloat(v) : parseInt(v, 10);
                            if (!Number.isNaN(parsed)) {
                              setActiveDraftField(ceiling.key, parsed);
                            }
                          }}
                          className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1 font-mono text-xs text-ink tabular-nums"
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Effective Policy Provenance Matrix */}
          {policyError ? (
            <div className="rounded-lg border border-hairline p-4 text-xs text-[var(--status-regression-ink)]">
              {policyError instanceof Error
                ? policyError.message
                : 'Failed to load effective policy.'}
            </div>
          ) : policyLoading && activeRepoId ? (
            <div className="p-6 text-center text-xs text-ink-muted">
              Loading resolved policy provenance...
            </div>
          ) : !activeRepoId && editScope === 'repo' ? (
            <div className="rounded-xl border border-dashed border-strong p-6 text-center text-xs text-ink-muted">
              Register a repository above (or switch to Org Defaults) to inspect and edit resolved
              policy provenance.
            </div>
          ) : (
            <div className="space-y-5" data-testid="effective-policy-panel">
              {POLICY_CATEGORIES.map((cat) => {
                const fields = POLICY_FIELDS.filter((f) => f.category === cat.id);
                return (
                  <div key={cat.id} className="space-y-2">
                    <div>
                      <h3 className="text-xs font-semibold text-ink">{cat.title}</h3>
                      <p className="text-[11px] text-ink-muted">{cat.subtitle}</p>
                    </div>
                    <div className="overflow-x-auto rounded-xl border border-hairline">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                          <tr>
                            <th className="px-4 py-2 font-medium">Policy Rule</th>
                            <th className="px-4 py-2 font-medium">Effective Value</th>
                            <th className="px-4 py-2 font-medium">Provenance</th>
                            <th className="px-4 py-2 text-right font-medium">
                              {editScope === 'org' ? 'Org Override' : 'Repo Override'}
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-hairline">
                          {fields.map((field) => {
                            const effVal = effectivePolicy
                              ? effectivePolicy.effective[field.key as keyof EffectivePolicy]
                              : activeDraft[field.key];
                            const prov = effectivePolicy?.provenance[field.key];
                            const provBadge = formatProvenanceBadge(prov);
                            return (
                              <tr key={field.key} className="hover:bg-surface-hover/35">
                                <td className="px-4 py-2.5">
                                  <div className="font-medium text-ink">{field.label}</div>
                                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-ink-muted">
                                    <code className="font-mono text-[10px] text-ink-secondary">
                                      {field.key}
                                    </code>
                                    <span>· {field.description}</span>
                                  </div>
                                </td>
                                <td className="px-4 py-2.5 font-mono text-xs font-semibold text-ink tabular-nums">
                                  {formatPolicyValue(effVal, field)}
                                  {prov?.default_value !== undefined && (
                                    <div className="text-[10px] font-normal text-ink-muted">
                                      default: {String(prov.default_value)}
                                    </div>
                                  )}
                                </td>
                                <td className="px-4 py-2.5">
                                  <Badge tone={provBadge.tone} dot={provBadge.tone !== 'neutral'}>
                                    {provBadge.label}
                                  </Badge>
                                  <div className="mt-0.5 font-mono text-[10px] text-ink-faint">
                                    {prov?.source ?? 'platform_default'}
                                  </div>
                                </td>
                                <td className="px-4 py-2.5 text-right">
                                  <div className="inline-flex justify-end">
                                    {renderControl(field, effVal)}
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                );
              })}

              {/* Critical-Path Spec Overrides Editor */}
              <div className="space-y-3 border-t border-hairline pt-4">
                <div>
                  <h3 className="text-xs font-semibold text-ink">
                    Critical-Path Spec Override Rules (<code>spec_overrides</code>)
                  </h3>
                  <p className="text-[11px] text-ink-muted">
                    Match high-stakes test paths (e.g. <code>tests/payments/**</code>) to enforce
                    human approval or stricter Burn-In counts.
                  </p>
                </div>

                {specOverrides.length > 0 && (
                  <div className="divide-y divide-hairline rounded-xl border border-hairline">
                    {specOverrides.map((rule, idx) => (
                      <div
                        key={`${rule.file_pattern ?? ''}-${rule.suite ?? ''}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          {rule.file_pattern && (
                            <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-ink">
                              {rule.file_pattern}
                            </code>
                          )}
                          {rule.suite && <Badge tone="neutral">suite: {rule.suite}</Badge>}
                          {rule.require_human_approval && (
                            <Badge tone="warning" dot>
                              Human Approval Required
                            </Badge>
                          )}
                          {rule.burn_in_runs !== undefined && (
                            <Badge tone="info">burn_in: {rule.burn_in_runs}</Badge>
                          )}
                          {rule.default_enforcement_mode && (
                            <Badge tone="brand">{rule.default_enforcement_mode}</Badge>
                          )}
                        </div>
                        <Button
                          size="xs"
                          variant="ghost"
                          onClick={() => handleRemoveSpecRule(idx)}
                          aria-label="Remove spec override rule"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="grid gap-2.5 rounded-xl border border-hairline bg-surface-subtle/40 p-3.5 sm:grid-cols-5">
                  <input
                    value={newRulePattern}
                    onChange={(e) => setNewRulePattern(e.target.value)}
                    placeholder="tests/payments/**"
                    className="rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink sm:col-span-2"
                  />
                  <input
                    value={newRuleSuite}
                    onChange={(e) => setNewRuleSuite(e.target.value)}
                    placeholder="Suite (optional)"
                    className="rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
                  />
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={50}
                      value={newRuleBurnIn}
                      onChange={(e) => setNewRuleBurnIn(e.target.value)}
                      placeholder="Burn-In"
                      className="w-20 rounded-md border border-hairline bg-surface px-2 py-1.5 text-xs text-ink tabular-nums"
                    />
                    <select
                      value={newRuleMode}
                      onChange={(e) => setNewRuleMode(e.target.value as '' | EnforcementMode)}
                      className="flex-1 rounded-md border border-hairline bg-surface px-2 py-1.5 text-xs text-ink"
                    >
                      <option value="">Mode: inherit</option>
                      <option value="soft_fail">soft_fail</option>
                      <option value="skip">skip</option>
                    </select>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-ink">
                      <input
                        type="checkbox"
                        checked={newRuleRequireHuman}
                        onChange={(e) => setNewRuleRequireHuman(e.target.checked)}
                        className="h-3.5 w-3.5 rounded accent-[var(--accent-brand-solid)]"
                      />
                      Human lock
                    </label>
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={!newRulePattern.trim() && !newRuleSuite.trim()}
                      onClick={handleAddSpecRule}
                    >
                      <Plus className="h-3 w-3" />
                      Add
                    </Button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </PanelBody>
      </Panel>
    </div>
  );
}
