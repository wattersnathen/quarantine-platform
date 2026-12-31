'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowUpRight,
  Bot,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Fingerprint,
  Flame,
  GitBranch,
  GitCompareArrows,
  GitPullRequest,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from 'lucide-react';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';

import { ArtifactLinkList } from '@/components/ArtifactLinkList';
import { LifecycleStepper } from '@/components/LifecycleStepper';
import { ModeBadge, StateBadge } from '@/components/StateBadge';
import { Badge, Button, EmptyState, Kbd, PageHeader, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type {
  DriftDiagnosisStatus,
  DriftResolutionAction,
  DriftVerdict,
  FailureSignature,
} from '@/lib/types';

const PAGE_SIZE = 50;

interface ResolutionDraft {
  notes: string;
  fixPrUrl: string;
  triggerBurnIn: boolean;
}

const EMPTY_DRAFT: ResolutionDraft = {
  notes: '',
  fixPrUrl: '',
  triggerBurnIn: false,
};

function safeExternalHttpsUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.host || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function hasOpenOverlay(): boolean {
  if (typeof document === 'undefined') return false;
  return Boolean(
    document.querySelector('dialog[open], [role="dialog"], [data-testid="assistant-drawer"]'),
  );
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable) {
    return true;
  }
  return Boolean(target.closest('[contenteditable="true"], dialog[open], [role="dialog"]'));
}

function VerdictBadge({ verdict }: { verdict: DriftVerdict }) {
  const tone =
    verdict === 'NEW_FAILURE_SIGNATURE'
      ? 'warning'
      : verdict === 'UNCERTAIN'
        ? 'warning'
        : 'success';
  return <Badge tone={tone}>{verdict}</Badge>;
}

function DiagnosisStatusBadge({ status }: { status: DriftDiagnosisStatus }) {
  const tone =
    status === 'OPEN'
      ? 'warning'
      : status === 'DIAGNOSING'
        ? 'info'
        : status === 'RESOLVED'
          ? 'success'
          : 'brand';
  return (
    <Badge tone={tone} dot>
      {status}
    </Badge>
  );
}

export function DriftWorkbenchView({
  initialIncidentId,
  initialRecordId,
}: {
  initialIncidentId?: string;
  initialRecordId?: string;
}) {
  const queryClient = useQueryClient();
  const [selectedRepo, setSelectedRepo] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<'ACTIVE' | 'ALL' | DriftDiagnosisStatus>(
    initialIncidentId ? 'ALL' : 'ACTIVE',
  );
  const [offset, setOffset] = useState<number>(0);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    initialIncidentId ?? null,
  );
  const [selectedBaselineId, setSelectedBaselineId] = useState<string | null>(null);
  const [draftsByIncident, setDraftsByIncident] = useState<Record<string, ResolutionDraft>>({});
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const filterKey = `${selectedRepo}|${initialRecordId ?? ''}|${statusFilter}|${offset}`;

  const { data: reposData } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  const {
    data: listData,
    isLoading: listLoading,
    error: listError,
    refetch: refetchList,
  } = useQuery({
    queryKey: ['drift-incidents', selectedRepo, initialRecordId ?? '', statusFilter, offset],
    queryFn: () =>
      platformAPI.listDriftIncidents({
        repo_id: selectedRepo || undefined,
        quarantine_record_id: initialRecordId || undefined,
        active_only: statusFilter === 'ACTIVE',
        status: statusFilter !== 'ACTIVE' && statusFilter !== 'ALL' ? statusFilter : undefined,
        limit: PAGE_SIZE,
        offset,
      }),
  });

  const incidents = listData?.items ?? [];
  const hasMore = listData?.has_more ?? false;
  const nextOffset = listData?.next_offset ?? null;
  const activeIncidentId =
    selectedIncidentId ?? (incidents.length > 0 ? incidents[0].id : null);

  const currentViewRef = useRef({ activeIncidentId, filterKey });
  useEffect(() => {
    currentViewRef.current = { activeIncidentId, filterKey };
  }, [activeIncidentId, filterKey]);

  // Keyboard triage: j / k moves through the drift incident queue cleanly.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.repeat) return;
      if (hasOpenOverlay() || isEditableElement(e.target)) return;
      if (incidents.length <= 1) return;
      if (e.key === 'j' || e.key === 'k') {
        const curIdx = incidents.findIndex((i) => i.id === activeIncidentId);
        const nextIdx =
          e.key === 'j'
            ? Math.min(incidents.length - 1, curIdx < 0 ? 0 : curIdx + 1)
            : Math.max(0, curIdx < 0 ? 0 : curIdx - 1);
        if (nextIdx !== curIdx && incidents[nextIdx]) {
          e.preventDefault();
          setSelectedIncidentId(incidents[nextIdx].id);
          setSelectedBaselineId(null);
          setActionError(null);
          setActionSuccess(null);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [incidents, activeIncidentId]);

  const currentDraft: ResolutionDraft =
    (activeIncidentId ? draftsByIncident[activeIncidentId] : undefined) ?? EMPTY_DRAFT;

  const updateCurrentDraft = (patch: Partial<ResolutionDraft>) => {
    if (!activeIncidentId) return;
    setDraftsByIncident((prev) => ({
      ...prev,
      [activeIncidentId]: {
        ...(prev[activeIncidentId] ?? EMPTY_DRAFT),
        ...patch,
      },
    }));
  };

  const {
    data: detail,
    isLoading: detailLoading,
    error: detailError,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['drift-incident-detail', activeIncidentId],
    queryFn: () => platformAPI.getDriftIncident(activeIncidentId!),
    enabled: Boolean(activeIncidentId),
  });

  const {
    data: fallbackRecord,
    refetch: refetchFallbackRecord,
  } = useQuery({
    queryKey: ['quarantine-record-fallback', initialRecordId],
    queryFn: () => platformAPI.getQuarantine(initialRecordId!),
    enabled: Boolean(initialRecordId) && !listLoading && incidents.length === 0,
  });

  const activeBaseline = useMemo<FailureSignature | null>(() => {
    if (!detail || detail.baseline_signatures.length === 0) return null;
    if (selectedBaselineId) {
      const found = detail.baseline_signatures.find((s) => s.id === selectedBaselineId);
      if (found) return found;
    }
    if (detail.closest_signature_id) {
      const closest = detail.baseline_signatures.find((s) => s.id === detail.closest_signature_id);
      if (closest) return closest;
    }
    return detail.baseline_signatures[0];
  }, [detail, selectedBaselineId]);

  const claimMutation = useMutation({
    mutationFn: ({
      recordId,
      incidentId,
    }: {
      recordId: string;
      incidentId: string;
      originFilterKey: string;
    }) => platformAPI.claimDriftIncident(recordId, incidentId),
    onSuccess: async (updated, vars) => {
      queryClient.setQueryData(['drift-incident-detail', updated.id], updated);
      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingSame) {
        setActionError(null);
        setActionSuccess(`Claimed diagnosis as ${updated.assigned_actor}.`);
        setSelectedIncidentId(updated.id);
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', updated.id] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
      ]);
    },
    onError: async (err, vars) => {
      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingSame) {
        setActionSuccess(null);
        setActionError(err instanceof Error ? err.message : 'Failed to claim drift incident');
      }
      if (err instanceof PlatformAPIError && err.status === 409) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', vars.incidentId] }),
          queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        ]);
      }
    },
  });

  const dispatchAgentMutation = useMutation({
    mutationFn: ({
      recordId,
      incidentId,
    }: {
      recordId: string;
      incidentId: string;
      originFilterKey: string;
    }) =>
      platformAPI.dispatchAgent(recordId, {
        drift_incident_id: incidentId,
        reason: 'Manual drift triage dispatch from Drift Workbench',
      }),
    onSuccess: (res, vars) => {
      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingSame) {
        setActionError(null);
        const count = res.deliveries?.length ?? 0;
        setActionSuccess(
          count > 0
            ? `Dispatched ${count} outbound agent webhook${count === 1 ? '' : 's'} with a single-record scoped token.`
            : 'No enabled outbound agent webhooks matched this repository. Configure one in Rules & Setup → Agents & MCP.',
        );
      }
    },
    onError: (err, vars) => {
      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingSame) {
        setActionSuccess(null);
        setActionError(err instanceof Error ? err.message : 'Failed to dispatch agent webhook');
      }
    },
  });

  const resolveMutation = useMutation({
    mutationFn: ({
      recordId,
      incidentId,
      action,
      draft,
    }: {
      recordId: string;
      incidentId: string;
      action: DriftResolutionAction;
      draft: ResolutionDraft;
      originFilterKey: string;
    }) =>
      platformAPI.resolveDriftIncident(recordId, incidentId, {
        action,
        notes: draft.notes.trim() || undefined,
        fix_pr_url: action === 'link_fix_pr' ? draft.fixPrUrl.trim() : undefined,
        trigger_burn_in: action === 'link_fix_pr' ? draft.triggerBurnIn : undefined,
      }),
    onSuccess: async (res, vars) => {
      queryClient.setQueryData(['drift-incident-detail', res.incident.id], res.incident);
      setDraftsByIncident((prev) => {
        if (!(vars.incidentId in prev)) return prev;
        const next = { ...prev };
        delete next[vars.incidentId];
        return next;
      });

      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;

      if (stillViewingSame) {
        setActionError(null);
        setSelectedIncidentId(res.incident.id);
        if (vars.action === 'link_fix_pr') {
          setActionSuccess(
            res.rerun_job
              ? `Linked fix PR and queued ${res.rerun_job.target_iterations}x BURN_IN verification.`
              : `Linked fix PR and moved spec to ${res.incident.quarantine_status}. Burn-In will run automatically on default-branch merge or via manual trigger.`,
          );
        } else if (vars.action === 'append_signature') {
          if (res.incident.quarantine_status === 'QUARANTINED') {
            setActionSuccess('Appended alias signature and returned spec to QUARANTINED.');
          } else {
            setActionSuccess(
              `Appended alias signature and resolved this incident. Spec remains ${res.incident.quarantine_status} while other active drift incidents await review.`,
            );
          }
        } else {
          setActionSuccess(
            `Resolved incident — spec is now ${res.incident.quarantine_status} (CI blocking re-enabled).`,
          );
        }
      }

      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', res.incident.id] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
        queryClient.invalidateQueries({ queryKey: ['spec-detail'] }),
      ]);
    },
    onError: async (err, vars) => {
      const stillViewingSame =
        currentViewRef.current.activeIncidentId === vars.incidentId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingSame) {
        setActionSuccess(null);
        setActionError(err instanceof Error ? err.message : 'Failed to resolve drift incident');
      }
      if (err instanceof PlatformAPIError && err.status === 409) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', vars.incidentId] }),
          queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        ]);
      }
    },
  });

  const fallbackClaimMutation = useMutation({
    mutationFn: (recordId: string) =>
      platformAPI.updateQuarantine(recordId, { target_state: 'DIAGNOSING' }),
    onSuccess: async () => {
      setActionError(null);
      setActionSuccess('Claimed record-level diagnosis (DRIFT_DETECTED -> DIAGNOSING).');
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['quarantine-record-fallback', initialRecordId] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
      ]);
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : 'Failed to claim record');
    },
  });

  const handleRefresh = () => {
    void refetchList();
    if (activeIncidentId) {
      void refetchDetail();
    }
    if (initialRecordId && incidents.length === 0) {
      void refetchFallbackRecord();
    }
  };

  const canMutateIncident =
    detail != null &&
    (detail.diagnosis_status === 'OPEN' || detail.diagnosis_status === 'DIAGNOSING') &&
    (detail.quarantine_status === 'DRIFT_DETECTED' || detail.quarantine_status === 'DIAGNOSING');

  const pageNumber = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Triage"
        title="Drift Diagnosis Workbench"
        description="Compare baseline quarantined signatures against newly observed Stage 1 misses with inline screenshots and DOM snapshots. Stage 2 evaluates signature similarity only — root-cause judgment belongs to your team."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <span className="hidden items-center gap-1 text-[11px] text-ink-muted lg:inline-flex">
              <Kbd>j</Kbd>
              <Kbd>k</Kbd>
              <span>navigate</span>
            </span>
            <select
              aria-label="Filter drift incidents by repository"
              value={selectedRepo}
              onChange={(e) => {
                setSelectedRepo(e.target.value);
                setOffset(0);
                setSelectedIncidentId(null);
                setSelectedBaselineId(null);
                setActionError(null);
                setActionSuccess(null);
              }}
              className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink shadow-[var(--shadow-card)]"
            >
              <option value="">All repositories</option>
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.github_full_name}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter drift incidents by status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'ACTIVE' | 'ALL' | DriftDiagnosisStatus);
                setOffset(0);
                setSelectedIncidentId(null);
                setSelectedBaselineId(null);
                setActionError(null);
                setActionSuccess(null);
              }}
              className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink shadow-[var(--shadow-card)]"
            >
              <option value="ACTIVE">Needs Diagnosis (Open &amp; Diagnosing)</option>
              <option value="ALL">All Incidents</option>
              <option value="OPEN">Open Only</option>
              <option value="DIAGNOSING">Diagnosing Only</option>
              <option value="AUTO_ALIASED">Auto-Aliased (Same Signature)</option>
              <option value="RESOLVED">Resolved</option>
            </select>

            <Button variant="secondary" size="sm" onClick={handleRefresh}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        }
      />

      {listError && (
        <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-4 text-sm text-[var(--status-regression-ink)]">
          {listError instanceof PlatformAPIError
            ? `${listError.message} (${listError.code ?? listError.status})`
            : 'Failed to load drift incidents.'}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Rail: Drift Incident Queue */}
        <aside className="space-y-3 lg:col-span-4" data-testid="drift-incidents-list">
          <div className="flex items-center justify-between text-xs text-ink-muted">
            <span className="tabular-nums">
              {incidents.length} incident{incidents.length === 1 ? '' : 's'}
              {(offset > 0 || hasMore) && ` (page ${pageNumber})`}
            </span>
            {initialRecordId && (
              <Link href="/drift" className="font-medium text-brand hover:underline">
                Clear record filter
              </Link>
            )}
          </div>

          {listLoading ? (
            <Panel>
              <PanelBody className="py-10 text-center text-xs text-ink-muted">
                Loading drift incidents...
              </PanelBody>
            </Panel>
          ) : incidents.length === 0 ? (
            fallbackRecord &&
            (fallbackRecord.status === 'DRIFT_DETECTED' ||
              fallbackRecord.status === 'DIAGNOSING') ? (
              <EmptyState
                icon={<AlertTriangle className="h-5 w-5" />}
                title="No Stage 2 incident recorded yet"
                description={`This record is in ${fallbackRecord.status} without an automated Stage 2 incident (manually flagged or classification pending). Use the record-level controls on the right.`}
              />
            ) : (
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" />}
                title="No drift incidents here"
                description="All quarantined specs are matching their known failure signatures for this filter."
              />
            )
          ) : (
            <>
              <div className="space-y-2">
                {incidents.map((inc) => {
                  const isSelected = inc.id === activeIncidentId;
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      data-testid={`drift-item-${inc.id}`}
                      onClick={() => {
                        setSelectedIncidentId(inc.id);
                        setSelectedBaselineId(null);
                        setActionError(null);
                        setActionSuccess(null);
                      }}
                      className={`w-full rounded-xl border p-3.5 text-left transition-colors ${
                        isSelected
                          ? 'border-brand-border bg-brand-subtle/60 ring-1 ring-brand-border'
                          : 'border-hairline bg-surface hover:border-strong hover:bg-surface-hover/50'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <DiagnosisStatusBadge status={inc.diagnosis_status} />
                        <VerdictBadge verdict={inc.llm_verdict} />
                      </div>
                      <div className="mt-2 line-clamp-1 text-sm font-semibold text-ink">
                        {inc.canonical_name}
                      </div>
                      <div className="mt-0.5 line-clamp-1 font-mono text-[11px] text-ink-muted">
                        {inc.repo_github_full_name} · {inc.file_path}
                      </div>
                      <div className="mt-2 flex items-center justify-between text-[11px] text-ink-muted tabular-nums">
                        <span
                          className="truncate font-mono font-medium"
                          style={{ color: 'var(--status-regression-ink)' }}
                        >
                          {inc.observed_error_type || 'Failure'}
                        </span>
                        <span className="shrink-0">
                          {inc.vector_similarity != null
                            ? `sim ${(inc.vector_similarity * 100).toFixed(0)}%`
                            : `conf ${(inc.confidence * 100).toFixed(0)}%`}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>

              {(offset > 0 || hasMore) && (
                <div className="flex items-center justify-between pt-2">
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={offset === 0}
                    onClick={() => {
                      setOffset((prev) => Math.max(0, prev - PAGE_SIZE));
                      setSelectedIncidentId(null);
                    }}
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    Previous
                  </Button>
                  <span className="text-[11px] text-ink-muted tabular-nums">Page {pageNumber}</span>
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={!hasMore || nextOffset == null}
                    onClick={() => {
                      if (nextOffset != null) {
                        setOffset(nextOffset);
                        setSelectedIncidentId(null);
                      }
                    }}
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </Button>
                </div>
              )}
            </>
          )}
        </aside>

        {/* Right Pane: Side-by-Side Diff, Inline Evidence & Plain-Language Resolution */}
        <section className="lg:col-span-8">
          {!activeIncidentId ? (
            fallbackRecord ? (
              <Panel data-testid="drift-record-fallback">
                <PanelHeader
                  title={
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{fallbackRecord.canonical_name}</span>
                      <StateBadge state={fallbackRecord.status} />
                      <ModeBadge mode={fallbackRecord.enforcement_mode} />
                    </div>
                  }
                  description={`${fallbackRecord.file_path} · suite: ${fallbackRecord.suite}`}
                  actions={
                    <Link
                      href={`/specs/${encodeURIComponent(fallbackRecord.test_spec_id)}`}
                      className="inline-flex h-8 items-center gap-1 rounded-md border border-hairline bg-surface px-3 text-xs font-medium text-ink hover:bg-surface-hover"
                    >
                      Open Spec Detail
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Link>
                  }
                />
                <PanelBody className="space-y-4">
                  <LifecycleStepper
                    state={fallbackRecord.status}
                    enforcementMode={fallbackRecord.enforcement_mode}
                    compact
                  />
                  <p className="text-xs leading-relaxed text-ink-secondary">
                    No Stage 2 drift incident is attached to this record yet. This happens when
                    drift was flagged manually, predates Stage 2 incident tracking, or
                    classification is still queued.
                  </p>
                  {actionError && (
                    <div className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]">
                      {actionError}
                    </div>
                  )}
                  {actionSuccess && (
                    <div className="rounded-lg border border-[var(--status-healthy-border)] bg-[var(--status-healthy-bg)] p-3 text-xs text-[var(--status-healthy-ink)]">
                      {actionSuccess}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    {fallbackRecord.status === 'DRIFT_DETECTED' && (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={fallbackClaimMutation.isPending}
                        onClick={() => fallbackClaimMutation.mutate(fallbackRecord.id)}
                      >
                        <UserCheck className="h-3.5 w-3.5" />
                        Claim Record Diagnosis
                      </Button>
                    )}
                    <Link
                      href={`/specs/${encodeURIComponent(fallbackRecord.test_spec_id)}`}
                      className="inline-flex h-8 items-center gap-1.5 rounded-md bg-accent-primary px-3 text-xs font-medium text-accent-primary-fg hover:bg-accent-primary-hover"
                    >
                      Manage Transitions in Spec Detail
                    </Link>
                  </div>
                </PanelBody>
              </Panel>
            ) : (
              <EmptyState
                icon={<GitCompareArrows className="h-5 w-5" />}
                title="Select a drift incident"
                description="Choose an incident on the left to inspect its baseline-vs-observed signature diff, screenshots, and resolution controls."
              />
            )
          ) : detailLoading ? (
            <Panel>
              <PanelBody className="py-12 text-center text-sm text-ink-muted">
                Loading incident evidence...
              </PanelBody>
            </Panel>
          ) : detailError || !detail ? (
            <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-6 text-sm text-[var(--status-regression-ink)]">
              {detailError instanceof Error ? detailError.message : 'Failed to load incident detail'}
            </div>
          ) : (
            <div className="space-y-5" data-testid="drift-detail-workbench">
              {/* Incident Header + Lifecycle Stepper */}
              <Panel>
                <PanelHeader
                  title={
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-base font-semibold text-ink">
                        {detail.canonical_name}
                      </span>
                      <StateBadge state={detail.quarantine_status} />
                      <ModeBadge mode={detail.enforcement_mode} />
                      {detail.variant_key && (
                        <Badge tone="neutral" className="font-mono">
                          {detail.variant_key}
                        </Badge>
                      )}
                    </div>
                  }
                  description={
                    <span className="font-mono text-[11px]">
                      {detail.repo_github_full_name} · {detail.file_path} · suite: {detail.suite}
                    </span>
                  }
                  actions={
                    <div className="flex flex-wrap items-center gap-2">
                      {canMutateIncident && (
                        <Button
                          variant="secondary"
                          size="xs"
                          data-testid="drift-dispatch-agent-btn"
                          disabled={dispatchAgentMutation.isPending}
                          onClick={() =>
                            dispatchAgentMutation.mutate({
                              recordId: detail.quarantine_record_id,
                              incidentId: detail.id,
                              originFilterKey: filterKey,
                            })
                          }
                        >
                          <Bot className="h-3.5 w-3.5" />
                          Dispatch Agent
                        </Button>
                      )}
                      <Link
                        href={`/specs/${encodeURIComponent(detail.test_spec_id)}`}
                        className="inline-flex h-7 items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink hover:bg-surface-hover"
                      >
                        Spec Detail
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                    </div>
                  }
                />
                <PanelBody className="space-y-4">
                  <LifecycleStepper
                    state={detail.quarantine_status}
                    enforcementMode={detail.enforcement_mode}
                    compact
                  />

                  <div className="text-xs text-ink-muted">
                    Quarantine reason:{' '}
                    <span className="font-medium text-ink">{detail.reason_summary}</span>
                  </div>

                  {/* Stage 2 Signature Similarity Triage Callout (Invariant #16 scoped) */}
                  <div
                    style={{
                      backgroundColor: 'var(--status-drift-bg)',
                      borderColor: 'var(--status-drift-border)',
                    }}
                    className="space-y-2.5 rounded-lg border p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Sparkles
                          className="h-4 w-4"
                          style={{ color: 'var(--status-drift-ink)' }}
                        />
                        <span
                          className="text-xs font-semibold uppercase tracking-wider"
                          style={{ color: 'var(--status-drift-ink)' }}
                        >
                          Stage 2 Signature Similarity Triage
                        </span>
                        <VerdictBadge verdict={detail.llm_verdict} />
                        <DiagnosisStatusBadge status={detail.diagnosis_status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-secondary tabular-nums">
                        {detail.vector_similarity != null && (
                          <span>
                            pgvector cosine:{' '}
                            <strong className="text-ink">
                              {(detail.vector_similarity * 100).toFixed(1)}%
                            </strong>
                          </span>
                        )}
                        <span>
                          judge conf:{' '}
                          <strong className="text-ink">
                            {(detail.confidence * 100).toFixed(0)}%
                          </strong>
                        </span>
                        <span className="text-ink-muted">{detail.judge_model}</span>
                      </div>
                    </div>

                    <p
                      className="text-xs leading-relaxed text-ink"
                      data-testid="drift-explanation"
                    >
                      {detail.explanation}
                    </p>

                    <div className="text-[11px] text-ink-secondary">
                      Scope notice: Stage 2 compares failure signatures only and does not diagnose
                      product root cause. Review the diff and captured evidence below before
                      choosing an action.
                    </div>
                  </div>

                  {actionError && (
                    <div
                      role="alert"
                      className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]"
                    >
                      {actionError}
                    </div>
                  )}
                  {actionSuccess && (
                    <div
                      role="status"
                      className="rounded-lg border border-[var(--status-healthy-border)] bg-[var(--status-healthy-bg)] p-3 text-xs text-[var(--status-healthy-ink)]"
                    >
                      {actionSuccess}
                    </div>
                  )}
                </PanelBody>
              </Panel>

              {/* Side-by-Side Diff: Baseline Known Signature vs. Newly Observed Failure */}
              <div className="grid gap-4 md:grid-cols-2" data-testid="drift-side-by-side-diff">
                <Panel>
                  <PanelHeader
                    title={
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-ink">
                        <Fingerprint className="h-4 w-4 text-brand" />
                        Baseline Known Signature
                      </span>
                    }
                    actions={
                      detail.baseline_signatures.length > 1 ? (
                        <select
                          aria-label="Select baseline signature"
                          value={activeBaseline?.id ?? ''}
                          onChange={(e) => setSelectedBaselineId(e.target.value)}
                          className="h-7 rounded border border-hairline bg-surface px-2 text-[11px] text-ink"
                        >
                          {detail.baseline_signatures.map((sig, idx) => (
                            <option key={sig.id} value={sig.id}>
                              {sig.is_primary ? 'Primary' : `Alias #${idx}`}{' '}
                              {sig.id === detail.closest_signature_id ? '(Closest)' : ''}
                            </option>
                          ))}
                        </select>
                      ) : activeBaseline ? (
                        <span className="font-mono text-[10px] text-ink-faint">
                          {activeBaseline.structural_hash.slice(0, 12)}
                        </span>
                      ) : null
                    }
                  />
                  <PanelBody>
                    {!activeBaseline ? (
                      <p className="text-xs text-ink-muted">
                        No baseline failure signature was attached to this quarantine record.
                      </p>
                    ) : (
                      <div className="space-y-3 font-mono text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-brand-ink">
                            {activeBaseline.error_type || 'UnknownError'}
                          </span>
                          <span className="text-[10px] text-ink-faint">
                            {activeBaseline.structural_hash.slice(0, 12)}
                          </span>
                        </div>
                        {activeBaseline.failed_locator && (
                          <div
                            style={{
                              backgroundColor: 'var(--status-drift-bg)',
                              color: 'var(--status-drift-ink)',
                            }}
                            className="rounded-md px-2.5 py-1.5 text-[11px]"
                          >
                            locator: {activeBaseline.failed_locator}
                          </div>
                        )}
                        <div>
                          <div className="mb-1 font-sans text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                            Normalized Message
                          </div>
                          <pre className="max-h-44 overflow-auto whitespace-pre-wrap rounded-md border border-hairline bg-surface-subtle p-2.5 text-[11px] text-ink">
                            {activeBaseline.normalized_message || '(empty)'}
                          </pre>
                        </div>
                        {activeBaseline.stack_anchor.length > 0 && (
                          <div>
                            <div className="mb-1 font-sans text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                              Stack Anchor
                            </div>
                            <pre className="max-h-36 overflow-auto rounded-md border border-hairline bg-surface-subtle p-2.5 text-[11px] text-ink-secondary">
                              {activeBaseline.stack_anchor.join('\n')}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}
                  </PanelBody>
                </Panel>

                <Panel className="border-[var(--status-drift-border)]">
                  <PanelHeader
                    title={
                      <span
                        className="inline-flex items-center gap-1.5 text-xs font-semibold"
                        style={{ color: 'var(--status-drift-ink)' }}
                      >
                        <AlertTriangle className="h-4 w-4" />
                        Newly Observed Failure
                      </span>
                    }
                    actions={
                      <span className="font-mono text-[10px] text-ink-faint">
                        {detail.observed_hash.slice(0, 12)}
                      </span>
                    }
                  />
                  <PanelBody className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-muted tabular-nums">
                      {detail.observed_result.branch && (
                        <span className="inline-flex items-center gap-1 font-mono text-ink-secondary">
                          <GitBranch className="h-3 w-3 text-ink-faint" />
                          {detail.observed_result.branch}
                        </span>
                      )}
                      {detail.observed_result.commit_sha && (
                        <code className="rounded border border-hairline bg-surface-subtle px-1.5 py-0.5 text-ink-secondary">
                          {detail.observed_result.commit_sha.slice(0, 7)}
                        </code>
                      )}
                      {detail.observed_result.pr_number != null && (
                        <Badge tone="brand">PR #{detail.observed_result.pr_number}</Badge>
                      )}
                      <span>{detail.observed_result.duration_ms}ms</span>
                    </div>

                    <div className="space-y-3 font-mono text-xs">
                      <div
                        className="font-semibold"
                        style={{ color: 'var(--status-regression-ink)' }}
                      >
                        {detail.observed_error_type ||
                          detail.observed_result.raw_error_type ||
                          'UnknownError'}
                      </div>
                      {(detail.observed_failed_locator ||
                        detail.observed_result.raw_failed_locator) && (
                        <div
                          style={{
                            backgroundColor: 'var(--status-drift-bg)',
                            color: 'var(--status-drift-ink)',
                          }}
                          className="rounded-md px-2.5 py-1.5 text-[11px]"
                        >
                          locator:{' '}
                          {detail.observed_failed_locator ||
                            detail.observed_result.raw_failed_locator}
                        </div>
                      )}
                      <div>
                        <div className="mb-1 font-sans text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                          Observed Message
                        </div>
                        <pre className="max-h-44 overflow-auto whitespace-pre-wrap rounded-md border border-[var(--status-drift-border)] bg-surface-subtle p-2.5 text-[11px] text-ink">
                          {detail.observed_result.raw_error_message ||
                            detail.observed_normalized_message ||
                            '(empty)'}
                        </pre>
                      </div>
                      {(detail.observed_result.raw_stack_trace ||
                        detail.observed_stack_anchor.length > 0) && (
                        <div>
                          <div className="mb-1 font-sans text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                            Stack Trace
                          </div>
                          <pre className="max-h-36 overflow-auto rounded-md border border-hairline bg-surface-subtle p-2.5 text-[11px] text-ink-secondary">
                            {detail.observed_result.raw_stack_trace ||
                              detail.observed_stack_anchor.join('\n')}
                          </pre>
                        </div>
                      )}
                    </div>
                  </PanelBody>
                </Panel>
              </div>

              {/* Inline Evidence Viewers (Screenshots, error-context.md, trace.zip) & Diagnostic Context */}
              {(Object.keys(detail.observed_result.diagnostic_context).length > 0 ||
                detail.observed_result.artifact_urls.length > 0) && (
                <Panel>
                  <PanelHeader
                    title="Captured Evidence & Tenant Diagnostic Context"
                    description="Failure screenshots and error-context.md snapshots render inline without mandatory downloads."
                  />
                  <PanelBody className="space-y-4">
                    {detail.observed_result.artifact_urls.length > 0 && (
                      <ArtifactLinkList
                        key={detail.id}
                        artifacts={detail.observed_result.artifact_urls}
                        inlinePreview
                        autoExpandErrorContext
                      />
                    )}

                    {Object.keys(detail.observed_result.diagnostic_context).length > 0 && (
                      <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
                        {Object.entries(detail.observed_result.diagnostic_context).map(
                          ([key, value]) => {
                            const href = safeExternalHttpsUrl(value);
                            return (
                              <div
                                key={key}
                                className="rounded-lg border border-hairline bg-surface-subtle/60 px-3 py-2"
                              >
                                <dt className="text-[11px] font-medium text-ink-muted">{key}</dt>
                                <dd className="mt-0.5 break-all font-mono text-ink">
                                  {href ? (
                                    <a
                                      href={href}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="inline-flex items-center gap-1 text-brand underline hover:text-brand-hover"
                                    >
                                      {href}
                                      <ExternalLink className="h-3 w-3 shrink-0" />
                                    </a>
                                  ) : typeof value === 'object' && value !== null ? (
                                    JSON.stringify(value)
                                  ) : (
                                    String(value)
                                  )}
                                </dd>
                              </div>
                            );
                          },
                        )}
                      </dl>
                    )}
                  </PanelBody>
                </Panel>
              )}

              {/* Plain-Language Resolution Cards OR Resolved Summary */}
              {canMutateIncident ? (
                <Panel data-testid="drift-resolution-panel">
                  <PanelHeader
                    title="Choose Resolution Action"
                    description="Each option describes its exact CI & lifecycle effect before you click."
                    actions={
                      <div className="flex items-center gap-2">
                        {detail.diagnosis_status === 'OPEN' && (
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={claimMutation.isPending}
                            data-testid="claim-drift-btn"
                            onClick={() =>
                              claimMutation.mutate({
                                recordId: detail.quarantine_record_id,
                                incidentId: detail.id,
                                originFilterKey: filterKey,
                              })
                            }
                          >
                            <UserCheck className="h-3.5 w-3.5" />
                            Claim Diagnosis
                          </Button>
                        )}
                        {detail.assigned_actor && (
                          <Badge tone="info" className="font-mono">
                            Assigned: {detail.assigned_actor}
                          </Badge>
                        )}
                      </div>
                    }
                  />
                  <PanelBody className="space-y-4">
                    <div>
                      <label
                        htmlFor="drift-resolution-notes"
                        className="block text-xs font-medium text-ink-secondary"
                      >
                        Diagnosis Notes (stored in immutable audit trail)
                      </label>
                      <textarea
                        id="drift-resolution-notes"
                        rows={2}
                        value={currentDraft.notes}
                        onChange={(e) => updateCurrentDraft({ notes: e.target.value })}
                        placeholder="Summarize why this signature was appended, escalated, or fixed..."
                        className="mt-1.5 w-full rounded-lg border border-hairline bg-surface px-3 py-2 text-xs text-ink placeholder:text-ink-faint"
                      />
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <button
                        type="button"
                        disabled={resolveMutation.isPending}
                        data-testid="resolve-append-signature-btn"
                        onClick={() =>
                          resolveMutation.mutate({
                            recordId: detail.quarantine_record_id,
                            incidentId: detail.id,
                            action: 'append_signature',
                            draft: currentDraft,
                            originFilterKey: filterKey,
                          })
                        }
                        className="flex flex-col items-start rounded-xl border border-brand-border bg-brand-subtle/50 p-3.5 text-left transition-colors hover:bg-brand-subtle disabled:opacity-50"
                      >
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-ink">
                          <Fingerprint className="h-3.5 w-3.5 text-brand" />
                          Append Known Signature
                        </span>
                        <span className="mt-1.5 text-xs leading-relaxed text-ink-secondary">
                          Keeps this spec <strong className="text-ink">QUARANTINED</strong> and
                          masks this new error signature too once all active drift incidents on this
                          record are resolved.
                        </span>
                      </button>

                      <button
                        type="button"
                        disabled={resolveMutation.isPending}
                        data-testid="resolve-escalate-regression-btn"
                        onClick={() =>
                          resolveMutation.mutate({
                            recordId: detail.quarantine_record_id,
                            incidentId: detail.id,
                            action: 'escalate_regression',
                            draft: currentDraft,
                            originFilterKey: filterKey,
                          })
                        }
                        style={{
                          borderColor: 'var(--status-regression-border)',
                          backgroundColor: 'var(--status-regression-bg)',
                        }}
                        className="flex flex-col items-start rounded-xl border p-3.5 text-left transition-opacity hover:opacity-90 disabled:opacity-50"
                      >
                        <span
                          className="inline-flex items-center gap-1.5 text-xs font-semibold"
                          style={{ color: 'var(--status-regression-ink)' }}
                        >
                          <Flame className="h-3.5 w-3.5" />
                          Escalate Regression
                        </span>
                        <span className="mt-1.5 text-xs leading-relaxed text-ink-secondary">
                          Moves to <strong className="text-ink">REGRESSION_ESCALATED</strong> and
                          immediately re-enables CI blocking until the product bug is fixed.
                        </span>
                      </button>
                    </div>

                    <form
                      style={{
                        borderColor: 'var(--status-recovery-border)',
                        backgroundColor: 'var(--status-recovery-bg)',
                      }}
                      className="space-y-3 rounded-xl border p-4"
                      onSubmit={(e) => {
                        e.preventDefault();
                        resolveMutation.mutate({
                          recordId: detail.quarantine_record_id,
                          incidentId: detail.id,
                          action: 'link_fix_pr',
                          draft: currentDraft,
                          originFilterKey: filterKey,
                        });
                      }}
                    >
                      <div className="space-y-0.5">
                        <div
                          className="flex items-center gap-1.5 text-xs font-semibold"
                          style={{ color: 'var(--status-recovery-ink)' }}
                        >
                          <GitPullRequest className="h-3.5 w-3.5" />
                          Link Fix PR &amp; Start Recovery
                        </div>
                        <p className="text-xs text-ink-secondary">
                          Moves to <strong className="text-ink">CANDIDATE_RECOVERY</strong>.
                          Automatically starts Burn-In when the PR merges to the default branch (if
                          GitHub merge automation is enabled); for an already-merged PR, check the
                          box below to trigger Burn-In immediately.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="url"
                          required
                          value={currentDraft.fixPrUrl}
                          onChange={(e) => updateCurrentDraft({ fixPrUrl: e.target.value })}
                          placeholder={`https://github.com/${detail.repo_github_full_name}/pull/123`}
                          data-testid="fix-pr-url-input"
                          className="h-8 min-w-[240px] flex-1 rounded-md border border-hairline bg-surface px-3 text-xs text-ink placeholder:text-ink-faint"
                        />
                        <Button
                          type="submit"
                          variant="primary"
                          size="sm"
                          disabled={resolveMutation.isPending}
                          data-testid="resolve-link-fix-pr-btn"
                        >
                          Link Fix PR
                        </Button>
                      </div>
                      <label className="flex items-center gap-2 text-xs text-ink-secondary">
                        <input
                          type="checkbox"
                          checked={currentDraft.triggerBurnIn}
                          onChange={(e) => updateCurrentDraft({ triggerBurnIn: e.target.checked })}
                          className="rounded border-strong"
                        />
                        Fix PR is already merged on the default branch — trigger Burn-In immediately
                      </label>
                    </form>
                  </PanelBody>
                </Panel>
              ) : (
                <Panel>
                  <PanelBody className="space-y-1.5 text-xs text-ink-secondary">
                    {detail.diagnosis_status === 'RESOLVED' ||
                    detail.diagnosis_status === 'AUTO_ALIASED' ? (
                      <div
                        className="flex items-center gap-2 font-semibold"
                        style={{ color: 'var(--status-healthy-ink)' }}
                      >
                        <CheckCircle2 className="h-4 w-4" />
                        Incident {detail.diagnosis_status}
                        {detail.resolution_action && (
                          <span className="font-mono text-ink-secondary">
                            ({detail.resolution_action})
                          </span>
                        )}
                      </div>
                    ) : (
                      <div
                        className="flex items-center gap-2 font-semibold"
                        style={{ color: 'var(--status-drift-ink)' }}
                      >
                        <AlertTriangle className="h-4 w-4" />
                        Incident {detail.diagnosis_status} (Record is currently{' '}
                        {detail.quarantine_status})
                      </div>
                    )}
                    {detail.resolved_by_actor && (
                      <div>
                        Resolved by{' '}
                        <code className="font-mono text-ink">{detail.resolved_by_actor}</code>
                        {detail.resolved_at &&
                          ` at ${new Date(detail.resolved_at).toLocaleString()}`}
                      </div>
                    )}
                    {detail.resolution_notes && (
                      <div className="text-ink">Notes: {detail.resolution_notes}</div>
                    )}
                    {safeExternalHttpsUrl(detail.fix_pr_url) && (
                      <div>
                        Fix PR:{' '}
                        <a
                          href={safeExternalHttpsUrl(detail.fix_pr_url)!}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-brand underline"
                        >
                          {detail.fix_pr_url}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    )}
                  </PanelBody>
                </Panel>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
