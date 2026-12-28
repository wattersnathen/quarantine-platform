'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Filter,
  Plus,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import Link from 'next/link';
import { useMemo, useState } from 'react';

import {
  formatSLACountdown,
  ModeBadge,
  StateBadge,
} from '@/components/StateBadge';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { EnforcementMode, QuarantineDetail, SpecState } from '@/lib/types';

const FILTER_STATES: Array<SpecState | 'ALL'> = [
  'ALL',
  'DRIFT_DETECTED',
  'QUARANTINED',
  'PROPOSED_QUARANTINE',
  'DIAGNOSING',
  'REGRESSION_ESCALATED',
  'CANDIDATE_RECOVERY',
  'PROPOSED_UNQUARANTINE',
  'HEALTHY',
  'RETIRED',
];

export function QuarantineQueue() {
  const queryClient = useQueryClient();
  const [selectedRepo, setSelectedRepo] = useState<string>('');
  const [selectedState, setSelectedState] = useState<string>('ALL');
  const [activeOnly, setActiveOnly] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);

  // Create modal form state
  const [createSource, setCreateSource] = useState<'observed' | 'manual'>('observed');
  const [selectedObservedSpecId, setSelectedObservedSpecId] = useState<string>('');
  const [formRepoId, setFormRepoId] = useState<string>('');
  const [formSuite, setFormSuite] = useState<string>('web-e2e');
  const [formFilePath, setFormFilePath] = useState<string>('');
  const [formDescribeHierarchy, setFormDescribeHierarchy] = useState<string>('');
  const [formTestTitle, setFormTestTitle] = useState<string>('');
  const [formVariant, setFormVariant] = useState<string>('chromium');
  const [formMode, setFormMode] = useState<EnforcementMode>('soft_fail');
  const [formReason, setFormReason] = useState<string>('');
  const [formOwner, setFormOwner] = useState<string>('');
  const [formErrorType, setFormErrorType] = useState<string>('');
  const [formErrorMessage, setFormErrorMessage] = useState<string>('');
  const [formFailedLocator, setFormFailedLocator] = useState<string>('');

  const { data: reposData } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  const activeModalRepoId = formRepoId || repos[0]?.id || '';

  const { data: healthySpecsData } = useQuery({
    queryKey: ['specs', 'healthy-for-modal', activeModalRepoId],
    queryFn: () =>
      platformAPI.listSpecs({
        repo_id: activeModalRepoId || undefined,
        state: 'HEALTHY',
        limit: 100,
      }),
    enabled: showCreateModal && Boolean(activeModalRepoId),
  });
  const healthySpecs = healthySpecsData?.items ?? [];

  const {
    data: quarantinesData,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ['quarantines', selectedRepo, selectedState, activeOnly],
    queryFn: () =>
      platformAPI.listQuarantines({
        repo_id: selectedRepo || undefined,
        status: selectedState !== 'ALL' ? selectedState : undefined,
        active_only: activeOnly,
      }),
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: { enforcement_mode?: EnforcementMode; target_state?: SpecState };
    }) => platformAPI.updateQuarantine(id, patch),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({ queryKey: ['quarantines'] });
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
      await queryClient.invalidateQueries({ queryKey: ['specs'] });
      await queryClient.invalidateQueries({ queryKey: ['spec-detail'] });
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to update quarantine');
    },
  });

  const createMutation = useMutation({
    mutationFn: async () => {
      if (createSource === 'observed') {
        if (!selectedObservedSpecId) {
          throw new Error('Select an observed HEALTHY spec or switch to Manual Entry.');
        }
        // Fetch latest observed failure with an actual Stage 1 signal so primary signature matches accurately.
        const detail = await platformAPI.getSpecDetail(selectedObservedSpecId);
        const latestFailure = detail.recent_results.find(
          (r) =>
            (r.raw_outcome === 'failed' ||
              r.raw_outcome === 'timed_out' ||
              r.effective_outcome === 'UNQUARANTINED_FAILURE') &&
            Boolean(
              r.error_type.trim() ||
                r.error_message.trim() ||
                r.stack_trace.trim() ||
                r.failed_locator.trim(),
            ),
        );
        const manualFailureProvided =
          formErrorType.trim() !== '' ||
          formErrorMessage.trim() !== '' ||
          formFailedLocator.trim() !== '';

        const failure = latestFailure
          ? {
              error_type: latestFailure.error_type,
              error_message: latestFailure.error_message,
              stack_trace: latestFailure.stack_trace,
              failed_locator: latestFailure.failed_locator,
            }
          : manualFailureProvided
            ? {
                error_type: formErrorType.trim(),
                error_message: formErrorMessage.trim(),
                failed_locator: formFailedLocator.trim(),
              }
            : undefined;

        if (formMode === 'soft_fail' && !failure) {
          throw new Error(
            'No prior failure run was found for this spec. Provide an error type/message below for soft_fail, or switch enforcement mode to skip.',
          );
        }

        return platformAPI.createQuarantine({
          test_spec_id: selectedObservedSpecId,
          enforcement_mode: formMode,
          reason_summary: formReason.trim(),
          owner_handle: formOwner.trim(),
          failure,
        });
      }

      const hierarchy = formDescribeHierarchy
        .split('>')
        .map((s) => s.trim())
        .filter(Boolean);

      const hasFailureInput =
        formErrorType.trim() !== '' ||
        formErrorMessage.trim() !== '' ||
        formFailedLocator.trim() !== '';

      if (formMode === 'soft_fail' && !hasFailureInput) {
        throw new Error(
          'For soft_fail quarantines, supply failure details (error type, message, or locator) so Stage 1 matches known flakes instead of flagging drift, or use skip mode.',
        );
      }

      return platformAPI.createQuarantine({
        repo_id: activeModalRepoId,
        enforcement_mode: formMode,
        reason_summary: formReason.trim(),
        owner_handle: formOwner.trim(),
        identity: {
          suite: formSuite.trim() || 'default',
          file_path: formFilePath.trim(),
          describe_hierarchy: hierarchy,
          test_title: formTestTitle.trim(),
          variant: formVariant.trim(),
        },
        failure: hasFailureInput
          ? {
              error_type: formErrorType.trim(),
              error_message: formErrorMessage.trim(),
              failed_locator: formFailedLocator.trim(),
            }
          : undefined,
      });
    },
    onSuccess: async () => {
      setActionError(null);
      setShowCreateModal(false);
      setSelectedObservedSpecId('');
      setFormFilePath('');
      setFormDescribeHierarchy('');
      setFormTestTitle('');
      setFormReason('');
      setFormOwner('');
      setFormErrorType('');
      setFormErrorMessage('');
      setFormFailedLocator('');
      await queryClient.invalidateQueries({ queryKey: ['quarantines'] });
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
      await queryClient.invalidateQueries({ queryKey: ['specs'] });
      await queryClient.invalidateQueries({ queryKey: ['spec-detail'] });
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : 'Failed to create quarantine');
    },
  });

  const repoNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of repos) {
      map.set(r.id, r.github_full_name);
    }
    return map;
  }, [repos]);

  const items = useMemo(() => {
    const raw = quarantinesData?.items ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return raw;
    return raw.filter(
      (item) =>
        item.canonical_name.toLowerCase().includes(q) ||
        item.file_path.toLowerCase().includes(q) ||
        item.owner_handle.toLowerCase().includes(q) ||
        item.reason_summary.toLowerCase().includes(q),
    );
  }, [quarantinesData, search]);

  const metrics = useMemo(() => {
    const all = quarantinesData?.items ?? [];
    const driftCount = all.filter((i) => i.status === 'DRIFT_DETECTED').length;
    const maskedHits = all.reduce((acc, i) => acc + i.masked_ci_hits, 0);
    const skipCount = all.filter((i) => i.enforcement_mode === 'skip').length;
    return {
      total: all.length,
      driftCount,
      maskedHits,
      skipCount,
      softFailCount: all.length - skipCount,
    };
  }, [quarantinesData]);

  const toggleMode = (item: QuarantineDetail) => {
    const nextMode: EnforcementMode = item.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail';
    updateMutation.mutate({ id: item.id, patch: { enforcement_mode: nextMode } });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Quarantine Queue</h1>
          <p className="mt-1 text-sm text-slate-400">
            Platform-owned quarantine state with <code className="text-amber-300">DRIFT_DETECTED</code>{' '}
            pinned at top. Toggle <code className="text-slate-300">soft_fail</code> /{' '}
            <code className="text-slate-300">skip</code> enforcement or inspect failure timelines.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void refetch()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            disabled={repos.length === 0}
            onClick={() => {
              if (!formRepoId && repos[0]) setFormRepoId(repos[0].id);
              setActionError(null);
              setShowCreateModal(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Quarantine Spec
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-slate-400">Records in View</div>
          <div className="mt-2 text-2xl font-semibold text-white" data-testid="kpi-total">
            {metrics.total}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {metrics.softFailCount} soft_fail · {metrics.skipCount} skip
          </div>
        </div>

        <div
          className={`rounded-xl border p-4 ${
            metrics.driftCount > 0
              ? 'border-amber-500/40 bg-amber-500/5'
              : 'border-slate-800 bg-slate-900/70'
          }`}
        >
          <div className="flex items-center gap-1.5 text-xs font-medium text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" />
            Drift Detected
          </div>
          <div className="mt-2 text-2xl font-semibold text-white" data-testid="kpi-drift">
            {metrics.driftCount}
          </div>
          <div className="mt-1 text-[11px] text-slate-400">Pinned to top for triage</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center gap-1.5 text-xs font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            Masked CI Hits
          </div>
          <div className="mt-2 text-2xl font-semibold text-white" data-testid="kpi-masked-hits">
            {metrics.maskedHits}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">Known-signature failures masked</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs font-medium text-slate-400">Connected Repos</div>
          <div className="mt-2 text-2xl font-semibold text-white">{repos.length}</div>
          <Link
            href="/settings"
            className="mt-1 inline-flex items-center gap-1 text-[11px] text-indigo-400 hover:text-indigo-300"
          >
            Manage repos & API keys <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
          <Filter className="h-3.5 w-3.5" />
          Filters
        </div>

        <select
          aria-label="Filter by repository"
          value={selectedRepo}
          onChange={(e) => setSelectedRepo(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
        >
          <option value="">All repositories</option>
          {repos.map((r) => (
            <option key={r.id} value={r.id}>
              {r.github_full_name}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by state"
          value={selectedState}
          onChange={(e) => setSelectedState(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
        >
          {FILTER_STATES.map((st) => (
            <option key={st} value={st}>
              {st === 'ALL' ? 'All states' : st}
            </option>
          ))}
        </select>

        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={activeOnly}
            onChange={(e) => setActiveOnly(e.target.checked)}
            className="rounded border-slate-600 bg-slate-950 text-indigo-500"
          />
          Active only
        </label>

        <input
          type="search"
          aria-label="Search quarantine records"
          placeholder="Search spec, file, owner, reason..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="ml-auto min-w-[220px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
        />
      </div>

      {/* Errors */}
      {(error || actionError) && !showCreateModal && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {actionError ??
            (error instanceof PlatformAPIError
              ? `${error.message} (${error.code ?? error.status})`
              : 'Failed to load quarantine queue')}
        </div>
      )}

      {/* Queue Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        {isLoading ? (
          <div className="p-10 text-center text-sm text-slate-400">Loading quarantine queue...</div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-200">No quarantine records match your filters.</p>
            <p className="mt-1 text-xs text-slate-400">
              Ingest CI runs with <code className="text-indigo-300">qctl</code> or browse{' '}
              <Link href="/specs" className="text-indigo-400 underline">
                Specs Explorer
              </Link>{' '}
              to quarantine a flaky spec.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="quarantine-table">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Spec & Reason</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Enforcement</th>
                  <th className="px-4 py-3">Hits / SLA</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {items.map((item) => {
                  const sla = formatSLACountdown(item.sla_due_at);
                  const isDrift = item.status === 'DRIFT_DETECTED';
                  return (
                    <tr
                      key={item.id}
                      data-testid={`quarantine-row-${item.id}`}
                      className={`transition hover:bg-slate-800/40 ${
                        isDrift ? 'bg-amber-500/[0.04]' : ''
                      }`}
                    >
                      <td className="px-4 py-3.5 align-top">
                        <div className="flex items-center gap-2">
                          <Link
                            href={`/specs/${item.test_spec_id}`}
                            className="font-medium text-white hover:text-indigo-300"
                          >
                            {item.canonical_name}
                          </Link>
                          {item.variant_key && (
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-300">
                              {item.variant_key}
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-xs font-mono text-slate-400">
                          {repoNameById.get(item.repo_id) ?? item.repo_id.slice(0, 8)} ·{' '}
                          {item.file_path}
                        </div>
                        <div className="mt-1 text-xs text-slate-300">
                          {item.reason_summary}
                          {item.owner_handle && (
                            <span className="ml-2 text-indigo-300">{item.owner_handle}</span>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <StateBadge state={item.status} />
                        <div className="mt-1 text-[11px] text-slate-500">
                          {item.signatures.length} signature
                          {item.signatures.length === 1 ? '' : 's'}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="flex items-center gap-2">
                          <ModeBadge mode={item.enforcement_mode} />
                          {!item.resolved_at && (
                            <button
                              type="button"
                              disabled={updateMutation.isPending}
                              onClick={() => toggleMode(item)}
                              data-testid={`toggle-mode-${item.id}`}
                              className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-300 hover:border-indigo-500/60 hover:text-white"
                            >
                              Switch to {item.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail'}
                            </button>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="text-xs font-medium text-slate-200">
                          {item.masked_ci_hits} masked hit{item.masked_ci_hits === 1 ? '' : 's'}
                        </div>
                        <div
                          className={`mt-1 inline-flex items-center gap-1 text-[11px] ${
                            sla.urgent ? 'text-amber-300' : 'text-slate-400'
                          }`}
                        >
                          <Clock className="h-3 w-3" />
                          {sla.label}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top text-right">
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          {(item.status === 'DRIFT_DETECTED' || item.status === 'DIAGNOSING') && (
                            <Link
                              href={`/drift?record_id=${encodeURIComponent(item.id)}`}
                              className="rounded-md bg-amber-500/20 px-2.5 py-1 text-xs font-medium text-amber-200 ring-1 ring-amber-400/40 hover:bg-amber-500/30"
                            >
                              Diagnose Drift
                            </Link>
                          )}
                          {item.status === 'DRIFT_DETECTED' && (
                            <button
                              type="button"
                              disabled={updateMutation.isPending}
                              onClick={() =>
                                updateMutation.mutate({
                                  id: item.id,
                                  patch: { target_state: 'DIAGNOSING' },
                                })
                              }
                              className="rounded-md border border-amber-500/40 bg-slate-900 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/15 disabled:opacity-50"
                            >
                              Claim
                            </button>
                          )}
                          {(item.status === 'PROPOSED_QUARANTINE' ||
                            item.status === 'PROPOSED_UNQUARANTINE') && (
                            <Link
                              href={`/approvals?record_id=${encodeURIComponent(item.id)}`}
                              className="rounded-md bg-sky-500/20 px-2.5 py-1 text-xs font-medium text-sky-200 ring-1 ring-sky-400/40 hover:bg-sky-500/30"
                            >
                              Review Approval
                            </Link>
                          )}
                          {item.status === 'PROPOSED_QUARANTINE' && (
                            <button
                              type="button"
                              disabled={updateMutation.isPending}
                              onClick={() =>
                                updateMutation.mutate({
                                  id: item.id,
                                  patch: { target_state: 'QUARANTINED' },
                                })
                              }
                              className="rounded-md bg-indigo-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-indigo-500"
                            >
                              Approve
                            </button>
                          )}
                          <Link
                            href={`/specs/${item.test_spec_id}`}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-slate-500 hover:text-white"
                          >
                            Spec Detail
                            <ArrowRight className="h-3 w-3" />
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create Quarantine Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
          <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h2 className="text-lg font-semibold text-white">Quarantine a Test Spec</h2>
            <p className="mt-1 text-xs text-slate-400">
              Select an observed spec (preserves exact server <code className="text-indigo-300">test_key</code>{' '}
              and failure signature) or enter spec identity manually.
            </p>

            {actionError && (
              <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                {actionError}
              </div>
            )}

            <div className="mt-4 flex gap-2">
              <button
                type="button"
                onClick={() => setCreateSource('observed')}
                className={`flex-1 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  createSource === 'observed'
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-700 bg-slate-950 text-slate-300'
                }`}
              >
                Observed Spec
              </button>
              <button
                type="button"
                onClick={() => setCreateSource('manual')}
                className={`flex-1 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  createSource === 'manual'
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-700 bg-slate-950 text-slate-300'
                }`}
              >
                Manual Entry
              </button>
            </div>

            <form
              className="mt-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                createMutation.mutate();
              }}
            >
              <div>
                <label
                  htmlFor="modal-repo-select"
                  className="block text-xs font-medium text-slate-300"
                >
                  Repository
                </label>
                <select
                  id="modal-repo-select"
                  required
                  value={activeModalRepoId}
                  onChange={(e) => {
                    setFormRepoId(e.target.value);
                    setSelectedObservedSpecId('');
                  }}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  {repos.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.github_full_name}
                    </option>
                  ))}
                </select>
              </div>

              {createSource === 'observed' ? (
                <div>
                  <label
                    htmlFor="modal-observed-spec"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Observed HEALTHY Spec
                  </label>
                  <select
                    id="modal-observed-spec"
                    required
                    value={selectedObservedSpecId}
                    onChange={(e) => setSelectedObservedSpecId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="">Select a spec...</option>
                    {healthySpecs.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.canonical_name} ({s.file_path}
                        {s.variant_key ? ` · ${s.variant_key}` : ''})
                      </option>
                    ))}
                  </select>
                  <p className="mt-1 text-[11px] text-slate-400">
                    Automatically binds the spec&apos;s latest observed failure signature when available.
                  </p>
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label
                        htmlFor="modal-suite-input"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Suite
                      </label>
                      <input
                        id="modal-suite-input"
                        required
                        value={formSuite}
                        onChange={(e) => setFormSuite(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="modal-variant-input"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Browser / Variant
                      </label>
                      <input
                        id="modal-variant-input"
                        value={formVariant}
                        onChange={(e) => setFormVariant(e.target.value)}
                        placeholder="chromium, webkit, or *"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                      />
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="modal-filepath-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Spec File Path
                    </label>
                    <input
                      id="modal-filepath-input"
                      required
                      value={formFilePath}
                      onChange={(e) => setFormFilePath(e.target.value)}
                      placeholder="tests/checkout.spec.ts"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="modal-describe-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Describe Hierarchy (optional, separate nested blocks with <code>&gt;</code>)
                    </label>
                    <input
                      id="modal-describe-input"
                      value={formDescribeHierarchy}
                      onChange={(e) => setFormDescribeHierarchy(e.target.value)}
                      placeholder="Checkout > Payment Modal"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="modal-title-input"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Test Title
                    </label>
                    <input
                      id="modal-title-input"
                      required
                      value={formTestTitle}
                      onChange={(e) => setFormTestTitle(e.target.value)}
                      placeholder="completes payment"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                    />
                  </div>
                </>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="modal-mode-select"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Enforcement Mode
                  </label>
                  <select
                    id="modal-mode-select"
                    value={formMode}
                    onChange={(e) => setFormMode(e.target.value as EnforcementMode)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  >
                    <option value="soft_fail">soft_fail (matches known signature)</option>
                    <option value="skip">skip (discovery exclusion)</option>
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="modal-owner-input"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Owner Handle
                  </label>
                  <input
                    id="modal-owner-input"
                    value={formOwner}
                    onChange={(e) => setFormOwner(e.target.value)}
                    placeholder="@checkout-team"
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              </div>

              {(createSource === 'manual' || formMode === 'soft_fail') && (
                <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-[11px] font-medium text-slate-300">
                    Known Failure Signature{' '}
                    {formMode === 'soft_fail' && createSource === 'manual'
                      ? '(required for manual soft_fail)'
                      : '(optional fallback)'}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label
                        htmlFor="modal-error-type"
                        className="block text-[11px] text-slate-400"
                      >
                        Error Type
                      </label>
                      <input
                        id="modal-error-type"
                        value={formErrorType}
                        onChange={(e) => setFormErrorType(e.target.value)}
                        placeholder="TimeoutError"
                        className="mt-0.5 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="modal-failed-locator"
                        className="block text-[11px] text-slate-400"
                      >
                        Failed Locator
                      </label>
                      <input
                        id="modal-failed-locator"
                        value={formFailedLocator}
                        onChange={(e) => setFormFailedLocator(e.target.value)}
                        placeholder="getByTestId('pay-btn')"
                        className="mt-0.5 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                      />
                    </div>
                  </div>
                  <div>
                    <label
                      htmlFor="modal-error-message"
                      className="block text-[11px] text-slate-400"
                    >
                      Error Message
                    </label>
                    <input
                      id="modal-error-message"
                      value={formErrorMessage}
                      onChange={(e) => setFormErrorMessage(e.target.value)}
                      placeholder="locator.click: Timeout 30000ms exceeded"
                      className="mt-0.5 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                    />
                  </div>
                </div>
              )}

              <div>
                <label
                  htmlFor="modal-reason-textarea"
                  className="block text-xs font-medium text-slate-300"
                >
                  Reason Summary
                </label>
                <textarea
                  id="modal-reason-textarea"
                  required
                  rows={2}
                  value={formReason}
                  onChange={(e) => setFormReason(e.target.value)}
                  placeholder="Intermittent Stripe iframe hydration timeout on CI runners"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createMutation.isPending}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {createMutation.isPending ? 'Quarantining...' : 'Activate Quarantine'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
