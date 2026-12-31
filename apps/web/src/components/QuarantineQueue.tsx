'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  Clock,
  Filter,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';

import {
  formatSLACountdown,
  isReversibleAutonomyRecord,
  ModeBadge,
  StateBadge,
} from '@/components/StateBadge';
import { Badge, Button, EmptyState, MetricTile, PageHeader, Panel } from '@/components/ui';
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
  const [selectedTeam, setSelectedTeam] = useState<string>('');
  const [activeOnly, setActiveOnly] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const filterKey = `${selectedRepo}|${selectedState}|${selectedTeam}|${activeOnly}`;
  const currentFilterRef = useRef(filterKey);
  useEffect(() => {
    currentFilterRef.current = filterKey;
  }, [filterKey]);

  const modalDialogRef = useRef<HTMLDialogElement | null>(null);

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

  const closeCreateModal = () => {
    setShowCreateModal(false);
    setActionError(null);
  };

  useEffect(() => {
    const dialog = modalDialogRef.current;
    if (!dialog) return;
    if (showCreateModal) {
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [showCreateModal]);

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

  const invalidateAll = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
      queryClient.invalidateQueries({ queryKey: ['approvals'] }),
      queryClient.invalidateQueries({ queryKey: ['specs'] }),
      queryClient.invalidateQueries({ queryKey: ['spec-detail'] }),
      queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
    ]);
  };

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
      await invalidateAll();
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : 'Failed to update quarantine');
    },
  });

  const revertMutation = useMutation({
    mutationFn: ({ id }: { id: string; canonicalName: string; originFilterKey: string }) =>
      platformAPI.revertQuarantine(id, {
        reason: 'Reverted automated quarantine from Quarantine Queue',
        surface: 'web',
      }),
    onSuccess: async (res, vars) => {
      if (currentFilterRef.current === vars.originFilterKey) {
        setActionError(null);
        setActionSuccess(
          `Reverted ${vars.canonicalName} back to ${res.detail.status}. Re-proposal cooldown active.`,
        );
      }
      await invalidateAll();
    },
    onError: async (err, vars) => {
      if (currentFilterRef.current === vars.originFilterKey) {
        setActionSuccess(null);
        setActionError(
          err instanceof Error ? err.message : 'Failed to revert automated quarantine',
        );
      }
      if (err instanceof PlatformAPIError && err.status === 409) {
        await invalidateAll();
      }
    },
  });

  const createMutation = useMutation({
    mutationFn: async () => {
      if (createSource === 'observed') {
        if (!selectedObservedSpecId) {
          throw new Error('Select an observed HEALTHY spec or switch to Manual Entry.');
        }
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
      setActionSuccess('Quarantine activated.');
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
      await invalidateAll();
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

  const ownerTeams = useMemo(() => {
    const set = new Set<string>();
    for (const item of quarantinesData?.items ?? []) {
      const team = (item.owner_team || item.owner_handle || '').trim();
      if (team) set.add(team);
    }
    if (selectedTeam && selectedTeam !== '__unassigned__') {
      set.add(selectedTeam);
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [quarantinesData?.items, selectedTeam]);

  const items = useMemo(() => {
    const raw = quarantinesData?.items ?? [];
    const q = search.trim().toLowerCase();
    return raw.filter((item) => {
      if (selectedTeam) {
        const itemTeam = (item.owner_team || item.owner_handle || '').trim();
        if (selectedTeam === '__unassigned__') {
          if (itemTeam !== '') return false;
        } else if (itemTeam !== selectedTeam) {
          return false;
        }
      }
      if (!q) return true;
      return (
        item.canonical_name.toLowerCase().includes(q) ||
        item.file_path.toLowerCase().includes(q) ||
        item.owner_handle.toLowerCase().includes(q) ||
        (item.owner_team ?? '').toLowerCase().includes(q) ||
        item.reason_summary.toLowerCase().includes(q)
      );
    });
  }, [quarantinesData, search, selectedTeam]);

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
      <PageHeader
        eyebrow="Lifecycle"
        title="Quarantine Queue"
        description={
          <>
            Platform-owned quarantine state with{' '}
            <code className="font-mono text-xs text-ink">DRIFT_DETECTED</code> pinned to the top.
            Filter by owner team, toggle enforcement modes, or jump directly into triage.
          </>
        }
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => void refetch()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
            <Button
              variant="brand"
              size="sm"
              disabled={repos.length === 0}
              onClick={() => {
                if (!formRepoId && repos[0]) setFormRepoId(repos[0].id);
                setActionError(null);
                setShowCreateModal(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              Quarantine Spec
            </Button>
          </>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MetricTile
          label="Records in View"
          value={metrics.total}
          testId="kpi-total"
          sublabel={`${metrics.softFailCount} soft_fail · ${metrics.skipCount} skip`}
        />
        <MetricTile
          label="Drift Detected"
          value={metrics.driftCount}
          testId="kpi-drift"
          accent={metrics.driftCount > 0 ? 'warning' : 'neutral'}
          sublabel="Pinned to top for triage"
        />
        <MetricTile
          label="Masked CI Hits"
          value={metrics.maskedHits}
          testId="kpi-masked-hits"
          accent="success"
          sublabel="Known-signature failures masked"
        />
        <MetricTile
          label="Connected Repos"
          value={repos.length}
          sublabel={
            <Link
              href="/settings"
              className="inline-flex items-center gap-1 font-medium text-brand hover:underline"
            >
              Manage repos &amp; rules <ArrowRight className="h-3 w-3" />
            </Link>
          }
        />
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-hairline bg-surface p-3 shadow-[var(--shadow-card)]">
        <div className="flex items-center gap-1.5 text-xs font-medium text-ink-muted">
          <Filter className="h-3.5 w-3.5" />
          Filters
        </div>

        <select
          aria-label="Filter by repository"
          value={selectedRepo}
          onChange={(e) => {
            setSelectedRepo(e.target.value);
            setSelectedTeam('');
          }}
          className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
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
          onChange={(e) => {
            setSelectedState(e.target.value);
            setSelectedTeam('');
          }}
          className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
        >
          {FILTER_STATES.map((st) => (
            <option key={st} value={st}>
              {st === 'ALL' ? 'All states' : st}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by owner team"
          data-testid="quarantine-team-filter"
          value={selectedTeam}
          onChange={(e) => setSelectedTeam(e.target.value)}
          className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
        >
          <option value="">All owner teams</option>
          <option value="__unassigned__">Unassigned</option>
          {ownerTeams.map((team) => (
            <option key={team} value={team}>
              {team}
            </option>
          ))}
        </select>

        <label className="flex items-center gap-2 px-1 text-xs text-ink-secondary">
          <input
            type="checkbox"
            checked={activeOnly}
            onChange={(e) => {
              setActiveOnly(e.target.checked);
              setSelectedTeam('');
            }}
            className="rounded border-strong"
          />
          Active only
        </label>

        <input
          type="search"
          aria-label="Search quarantine records"
          placeholder="Search spec, file, owner, reason..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="ml-auto h-8 min-w-[220px] rounded-md border border-hairline bg-surface px-3 text-xs text-ink placeholder:text-ink-faint"
        />
      </div>

      {/* Feedback banners */}
      {(error || actionError) && !showCreateModal && (
        <div
          role="alert"
          className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-4 text-sm text-[var(--status-regression-ink)]"
        >
          {actionError ??
            (error instanceof PlatformAPIError
              ? `${error.message} (${error.code ?? error.status})`
              : 'Failed to load quarantine queue')}
        </div>
      )}
      {actionSuccess && (
        <div
          role="status"
          className="rounded-xl border border-[var(--status-healthy-border)] bg-[var(--status-healthy-bg)] p-3.5 text-xs text-[var(--status-healthy-ink)]"
        >
          {actionSuccess}
        </div>
      )}

      {/* Queue Table */}
      <Panel className="overflow-hidden">
        {isLoading ? (
          <div className="p-10 text-center text-sm text-ink-muted">
            Loading quarantine queue...
          </div>
        ) : items.length === 0 ? (
          <div className="p-5">
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" />}
              title="No quarantine records match your filters."
              description={
                <>
                  Ingest CI runs with <code className="font-mono text-ink">qctl</code> or inspect{' '}
                  <Link href="/specs" className="font-medium text-brand underline">
                    Specs &amp; Flake Radar
                  </Link>{' '}
                  to isolate a noisy spec.
                </>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="quarantine-table">
              <thead className="border-b border-hairline bg-surface-subtle/70 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                <tr>
                  <th className="px-4 py-3">Spec &amp; Reason</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Enforcement</th>
                  <th className="px-4 py-3">Hits / SLA</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {items.map((item) => {
                  const sla = formatSLACountdown(item.sla_due_at);
                  const isDrift = item.status === 'DRIFT_DETECTED';
                  const isAutoReversible = isReversibleAutonomyRecord(item);
                  return (
                    <tr
                      key={item.id}
                      data-testid={`quarantine-row-${item.id}`}
                      style={
                        isDrift ? { backgroundColor: 'var(--status-drift-bg)' } : undefined
                      }
                      className="transition-colors hover:bg-surface-hover/50"
                    >
                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            href={`/specs/${encodeURIComponent(item.test_spec_id)}`}
                            className="font-semibold text-ink hover:text-brand"
                          >
                            {item.canonical_name}
                          </Link>
                          {item.variant_key && (
                            <Badge tone="neutral" className="font-mono">
                              {item.variant_key}
                            </Badge>
                          )}
                          {isAutoReversible && <Badge tone="info">auto</Badge>}
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-ink-muted">
                          {repoNameById.get(item.repo_id) ?? item.repo_id.slice(0, 8)} ·{' '}
                          {item.file_path}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-ink-secondary">
                          <span>{item.reason_summary}</span>
                          {(item.owner_team || item.owner_handle) && (
                            <Badge tone="neutral" className="font-mono">
                              {item.owner_team || item.owner_handle}
                            </Badge>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <StateBadge state={item.status} />
                        <div className="mt-1 text-[11px] text-ink-faint tabular-nums">
                          {item.signatures.length} signature
                          {item.signatures.length === 1 ? '' : 's'}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <ModeBadge mode={item.enforcement_mode} />
                          {!item.resolved_at && (
                            <Button
                              variant="secondary"
                              size="xs"
                              disabled={updateMutation.isPending}
                              onClick={() => toggleMode(item)}
                              data-testid={`toggle-mode-${item.id}`}
                            >
                              Switch to {item.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail'}
                            </Button>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 align-top tabular-nums">
                        <div className="text-xs font-medium text-ink">
                          {item.masked_ci_hits} masked hit{item.masked_ci_hits === 1 ? '' : 's'}
                        </div>
                        <div
                          className="mt-1 inline-flex items-center gap-1 text-[11px] text-ink-muted"
                          style={sla.urgent ? { color: 'var(--status-drift-ink)' } : undefined}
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
                              style={{
                                backgroundColor: 'var(--status-drift-bg)',
                                borderColor: 'var(--status-drift-border)',
                                color: 'var(--status-drift-ink)',
                              }}
                              className="inline-flex h-7 items-center rounded-md border px-2.5 text-xs font-medium hover:opacity-90"
                            >
                              Diagnose Drift
                            </Link>
                          )}
                          {item.status === 'DRIFT_DETECTED' && (
                            <Button
                              variant="secondary"
                              size="xs"
                              disabled={updateMutation.isPending}
                              onClick={() =>
                                updateMutation.mutate({
                                  id: item.id,
                                  patch: { target_state: 'DIAGNOSING' },
                                })
                              }
                            >
                              Claim
                            </Button>
                          )}
                          {(item.status === 'PROPOSED_QUARANTINE' ||
                            item.status === 'PROPOSED_UNQUARANTINE') && (
                            <Link
                              href={`/approvals?record_id=${encodeURIComponent(item.id)}`}
                              style={{
                                backgroundColor: 'var(--status-proposed-bg)',
                                borderColor: 'var(--status-proposed-border)',
                                color: 'var(--status-proposed-ink)',
                              }}
                              className="inline-flex h-7 items-center rounded-md border px-2.5 text-xs font-medium hover:opacity-90"
                            >
                              Review Approval
                            </Link>
                          )}
                          {item.status === 'PROPOSED_QUARANTINE' && (
                            <Button
                              variant="brand"
                              size="xs"
                              disabled={updateMutation.isPending}
                              onClick={() =>
                                updateMutation.mutate({
                                  id: item.id,
                                  patch: { target_state: 'QUARANTINED' },
                                })
                              }
                            >
                              Approve
                            </Button>
                          )}
                          {isAutoReversible && (
                            <Button
                              variant="danger"
                              size="xs"
                              disabled={revertMutation.isPending}
                              onClick={() =>
                                revertMutation.mutate({
                                  id: item.id,
                                  canonicalName: item.canonical_name,
                                  originFilterKey: filterKey,
                                })
                              }
                            >
                              <RotateCcw className="h-3 w-3" />
                              Undo
                            </Button>
                          )}
                          <Link
                            href={`/specs/${encodeURIComponent(item.test_spec_id)}`}
                            className="inline-flex h-7 items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink hover:bg-surface-hover"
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
      </Panel>

      {/* Accessible Native Dialog for Quarantine Spec */}
      <dialog
        ref={modalDialogRef}
        aria-labelledby="create-quarantine-title"
        onCancel={(e) => {
          e.preventDefault();
          closeCreateModal();
        }}
        onClick={(e) => {
          if (e.target === modalDialogRef.current) {
            closeCreateModal();
          }
        }}
        className="m-auto max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-hairline bg-elevated p-0 text-ink shadow-[var(--shadow-overlay)] backdrop:bg-[var(--bg-scrim)] backdrop:backdrop-blur-xs"
      >
        <div className="p-6">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 id="create-quarantine-title" className="text-base font-semibold text-ink">
                Quarantine a Test Spec
              </h2>
              <p className="mt-1 text-xs text-ink-muted">
                Select an observed spec (preserves server{' '}
                <code className="font-mono text-ink">test_key</code> &amp; failure signature) or
                enter identity manually.
              </p>
            </div>
            <button
              type="button"
              aria-label="Close quarantine dialog"
              onClick={closeCreateModal}
              className="rounded-md p-1 text-ink-muted hover:bg-surface-hover hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {actionError && (
            <div
              role="alert"
              className="mt-3 rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]"
            >
              {actionError}
            </div>
          )}

          <div className="mt-4 flex gap-2">
            <Button
              variant={createSource === 'observed' ? 'primary' : 'secondary'}
              size="sm"
              className="flex-1"
              onClick={() => setCreateSource('observed')}
            >
              Observed Spec
            </Button>
            <Button
              variant={createSource === 'manual' ? 'primary' : 'secondary'}
              size="sm"
              className="flex-1"
              onClick={() => setCreateSource('manual')}
            >
              Manual Entry
            </Button>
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
                className="block text-xs font-medium text-ink-secondary"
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
                className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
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
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Observed HEALTHY Spec
                </label>
                <select
                  id="modal-observed-spec"
                  required
                  value={selectedObservedSpecId}
                  onChange={(e) => setSelectedObservedSpecId(e.target.value)}
                  className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                >
                  <option value="">Select a spec...</option>
                  {healthySpecs.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.canonical_name} ({s.file_path}
                      {s.variant_key ? ` · ${s.variant_key}` : ''})
                    </option>
                  ))}
                </select>
                <p className="mt-1 text-[11px] text-ink-muted">
                  Automatically binds the spec&apos;s latest observed failure signature when
                  available.
                </p>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="modal-suite-input"
                      className="block text-xs font-medium text-ink-secondary"
                    >
                      Suite
                    </label>
                    <input
                      id="modal-suite-input"
                      required
                      value={formSuite}
                      onChange={(e) => setFormSuite(e.target.value)}
                      className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="modal-variant-input"
                      className="block text-xs font-medium text-ink-secondary"
                    >
                      Browser / Variant
                    </label>
                    <input
                      id="modal-variant-input"
                      value={formVariant}
                      onChange={(e) => setFormVariant(e.target.value)}
                      placeholder="chromium, webkit, or *"
                      className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="modal-filepath-input"
                    className="block text-xs font-medium text-ink-secondary"
                  >
                    Spec File Path
                  </label>
                  <input
                    id="modal-filepath-input"
                    required
                    value={formFilePath}
                    onChange={(e) => setFormFilePath(e.target.value)}
                    placeholder="tests/checkout.spec.ts"
                    className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                  />
                </div>

                <div>
                  <label
                    htmlFor="modal-describe-input"
                    className="block text-xs font-medium text-ink-secondary"
                  >
                    Describe Hierarchy (optional, separate nested blocks with <code>&gt;</code>)
                  </label>
                  <input
                    id="modal-describe-input"
                    value={formDescribeHierarchy}
                    onChange={(e) => setFormDescribeHierarchy(e.target.value)}
                    placeholder="Checkout > Payment Modal"
                    className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                  />
                </div>

                <div>
                  <label
                    htmlFor="modal-title-input"
                    className="block text-xs font-medium text-ink-secondary"
                  >
                    Test Title
                  </label>
                  <input
                    id="modal-title-input"
                    required
                    value={formTestTitle}
                    onChange={(e) => setFormTestTitle(e.target.value)}
                    placeholder="completes payment"
                    className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                  />
                </div>
              </>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="modal-mode-select"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Enforcement Mode
                </label>
                <select
                  id="modal-mode-select"
                  value={formMode}
                  onChange={(e) => setFormMode(e.target.value as EnforcementMode)}
                  className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                >
                  <option value="soft_fail">soft_fail (matches known signature)</option>
                  <option value="skip">skip (discovery exclusion)</option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="modal-owner-input"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Owner Handle
                </label>
                <input
                  id="modal-owner-input"
                  value={formOwner}
                  onChange={(e) => setFormOwner(e.target.value)}
                  placeholder="@checkout-team"
                  className="mt-1 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                />
              </div>
            </div>

            {(createSource === 'manual' || formMode === 'soft_fail') && (
              <div className="space-y-2 rounded-lg border border-hairline bg-surface-subtle/50 p-3">
                <div className="text-[11px] font-medium text-ink-secondary">
                  Known Failure Signature{' '}
                  {formMode === 'soft_fail' && createSource === 'manual'
                    ? '(required for manual soft_fail)'
                    : '(optional fallback)'}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label
                      htmlFor="modal-error-type"
                      className="block text-[11px] text-ink-muted"
                    >
                      Error Type
                    </label>
                    <input
                      id="modal-error-type"
                      value={formErrorType}
                      onChange={(e) => setFormErrorType(e.target.value)}
                      placeholder="TimeoutError"
                      className="mt-0.5 h-8 w-full rounded border border-hairline bg-surface px-2.5 text-xs text-ink"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="modal-failed-locator"
                      className="block text-[11px] text-ink-muted"
                    >
                      Failed Locator
                    </label>
                    <input
                      id="modal-failed-locator"
                      value={formFailedLocator}
                      onChange={(e) => setFormFailedLocator(e.target.value)}
                      placeholder="getByTestId('pay-btn')"
                      className="mt-0.5 h-8 w-full rounded border border-hairline bg-surface px-2.5 text-xs text-ink"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="modal-error-message"
                    className="block text-[11px] text-ink-muted"
                  >
                    Error Message
                  </label>
                  <input
                    id="modal-error-message"
                    value={formErrorMessage}
                    onChange={(e) => setFormErrorMessage(e.target.value)}
                    placeholder="locator.click: Timeout 30000ms exceeded"
                    className="mt-0.5 h-8 w-full rounded border border-hairline bg-surface px-2.5 text-xs text-ink"
                  />
                </div>
              </div>
            )}

            <div>
              <label
                htmlFor="modal-reason-textarea"
                className="block text-xs font-medium text-ink-secondary"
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
                className="mt-1 w-full rounded-lg border border-hairline bg-surface px-3 py-2 text-sm text-ink"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={closeCreateModal}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="brand"
                size="sm"
                disabled={createMutation.isPending}
              >
                {createMutation.isPending ? 'Quarantining...' : 'Activate Quarantine'}
              </Button>
            </div>
          </form>
        </div>
      </dialog>
    </div>
  );
}
