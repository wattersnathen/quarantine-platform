'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ArrowLeft,
  ArrowUpRight,
  Check,
  Clock,
  Copy,
  ExternalLink,
  Fingerprint,
  GitBranch,
  History,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
  Unlock,
} from 'lucide-react';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';

import { ArtifactLinkList } from '@/components/ArtifactLinkList';
import { LifecycleStepper } from '@/components/LifecycleStepper';
import {
  allowedNextStates,
  formatSLACountdown,
  isReversibleAutonomyRecord,
  ModeBadge,
  OutcomeDot,
  StateBadge,
} from '@/components/StateBadge';
import { Badge, Button, KeyValueRail, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { DomainEvent, EnforcementMode, RerunJobSummary, SpecState } from '@/lib/types';

function isRerunActive(status: string): boolean {
  return status === 'PENDING' || status === 'DISPATCHED' || status === 'RUNNING';
}

function RerunStatusBadge({ status }: { status: string }) {
  const tone =
    status === 'PASSED'
      ? 'success'
      : status === 'FAILED'
        ? 'danger'
        : status === 'CANCELLED'
          ? 'neutral'
          : 'info';
  return (
    <Badge tone={tone} dot>
      {status}
    </Badge>
  );
}

function githubActionsRunUrl(repoFullName: string, runId?: string | null): string | null {
  if (!repoFullName || !runId) return null;
  const trimmedRepo = repoFullName.trim();
  const trimmedId = runId.trim();
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(trimmedRepo) || !/^\d+$/.test(trimmedId)) {
    return null;
  }
  return `https://github.com/${trimmedRepo}/actions/runs/${trimmedId}`;
}

export function SpecDetailView({ specId }: { specId: string }) {
  const queryClient = useQueryClient();
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<boolean>(false);
  const [reason, setReason] = useState<string>('');
  const [owner, setOwner] = useState<string>('');
  const [mode, setMode] = useState<EnforcementMode>('soft_fail');
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [mutationSuccess, setMutationSuccess] = useState<string | null>(null);

  const { data, isLoading, error } = useQuery({
    queryKey: ['spec-detail', specId],
    queryFn: () => platformAPI.getSpecDetail(specId),
  });

  const activeQuarantineId = data?.active_quarantine?.id ?? null;

  // Live Re-Run Tracker with smart 5s auto-polling whenever a HEARTBEAT / BURN_IN / DIAGNOSE job is in flight.
  const { data: rerunsData, error: rerunsError } = useQuery({
    queryKey: ['quarantine-reruns', activeQuarantineId],
    queryFn: () => platformAPI.listRerunsByQuarantine(activeQuarantineId!),
    enabled: Boolean(activeQuarantineId),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      return items.some((j) => isRerunActive(j.status)) ? 5000 : false;
    },
  });
  const reruns: RerunJobSummary[] = rerunsData?.items ?? [];
  const hasActiveRerun = reruns.some((r) => isRerunActive(r.status));

  // Refresh spec-detail and list caches whenever any tracked rerun reaches a terminal state —
  // including fast reruns that complete before the tracker ever observes them in an active state.
  const prevActiveRerunIdsRef = useRef<Set<string>>(new Set());
  const triggeredRerunIdsRef = useRef<Set<string>>(new Set());
  const refreshedTerminalKeysRef = useRef<Set<string>>(new Set());
  const activeRecordUpdatedAt = data?.active_quarantine?.updated_at ?? null;

  useEffect(() => {
    const currentActive = new Set(reruns.filter((r) => isRerunActive(r.status)).map((r) => r.id));
    const recordUpdatedMs = activeRecordUpdatedAt ? Date.parse(activeRecordUpdatedAt) : Number.NaN;
    let shouldRefresh = false;

    for (const prevId of prevActiveRerunIdsRef.current) {
      if (!currentActive.has(prevId)) {
        shouldRefresh = true;
        break;
      }
    }

    for (const job of reruns) {
      if (isRerunActive(job.status)) continue;
      const terminalKey = `${job.id}:${job.status}`;
      if (refreshedTerminalKeysRef.current.has(terminalKey)) continue;

      const wasTriggeredHere = triggeredRerunIdsRef.current.has(job.id);
      const jobTimeStr = job.completed_at ?? job.updated_at ?? null;
      const jobTimeMs = jobTimeStr ? Date.parse(jobTimeStr) : Number.NaN;
      const newerThanDetail =
        !Number.isNaN(jobTimeMs) && !Number.isNaN(recordUpdatedMs) && jobTimeMs > recordUpdatedMs;

      if (wasTriggeredHere || newerThanDetail) {
        refreshedTerminalKeysRef.current.add(terminalKey);
        triggeredRerunIdsRef.current.delete(job.id);
        shouldRefresh = true;
      }
    }

    prevActiveRerunIdsRef.current = currentActive;
    if (shouldRefresh) {
      void Promise.all([
        queryClient.invalidateQueries({ queryKey: ['spec-detail', specId] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['approvals'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
        queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
      ]);
    }
  }, [reruns, activeRecordUpdatedAt, queryClient, specId]);

  const invalidateSpecViews = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['spec-detail', specId] }),
      queryClient.invalidateQueries({ queryKey: ['quarantine-reruns'] }),
      queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
      queryClient.invalidateQueries({ queryKey: ['approvals'] }),
      queryClient.invalidateQueries({ queryKey: ['specs'] }),
      queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
    ]);
  };

  const transitionMutation = useMutation({
    mutationFn: ({
      recordId,
      patch,
    }: {
      recordId: string;
      patch: { target_state?: SpecState; enforcement_mode?: EnforcementMode };
    }) => platformAPI.updateQuarantine(recordId, patch),
    onSuccess: async (updated) => {
      setMutationError(null);
      setMutationSuccess(
        `Updated quarantine record — state: ${updated.status}, mode: ${updated.enforcement_mode}.`,
      );
      await invalidateSpecViews();
    },
    onError: async (err) => {
      setMutationSuccess(null);
      setMutationError(err instanceof Error ? err.message : 'Transition failed');
      if (err instanceof PlatformAPIError && err.status === 409) {
        await invalidateSpecViews();
      }
    },
  });

  const rerunMutation = useMutation({
    mutationFn: ({
      recordId,
      rerunMode,
    }: {
      recordId: string;
      rerunMode: 'HEARTBEAT' | 'BURN_IN' | 'DIAGNOSE';
    }) =>
      platformAPI.createRerun(recordId, {
        mode: rerunMode,
        trigger_reason: `Manual ${rerunMode} triggered from Spec Detail`,
      }),
    onSuccess: async (job) => {
      triggeredRerunIdsRef.current.add(job.id);
      setMutationError(null);
      setMutationSuccess(
        `Queued ${job.mode} rerun (${job.target_iterations} iteration${job.target_iterations === 1 ? '' : 's'}) — live progress tracker is polling automatically.`,
      );
      await invalidateSpecViews();
    },
    onError: async (err) => {
      setMutationSuccess(null);
      setMutationError(err instanceof Error ? err.message : 'Failed to trigger rerun');
      if (err instanceof PlatformAPIError && err.status === 409) {
        await invalidateSpecViews();
      }
    },
  });

  const humanLockMutation = useMutation({
    mutationFn: (nextLocked: boolean) =>
      platformAPI.updateSpecHumanLock(specId, {
        human_locked: nextLocked,
        reason: nextLocked
          ? 'Pinned for human-only governance from Spec Detail'
          : 'Human lock cleared from Spec Detail',
      }),
    onSuccess: async (updated) => {
      setMutationError(null);
      setMutationSuccess(
        updated.human_locked
          ? 'Human lock enabled — automated quarantine and auto-unquarantine are blocked for this spec.'
          : 'Human lock cleared — spec follows repository policy.',
      );
      await invalidateSpecViews();
    },
    onError: async (err) => {
      setMutationSuccess(null);
      setMutationError(err instanceof Error ? err.message : 'Failed to update human lock');
      if (err instanceof PlatformAPIError && err.status === 409) {
        await invalidateSpecViews();
      }
    },
  });

  const revertMutation = useMutation({
    mutationFn: (recordId: string) =>
      platformAPI.revertQuarantine(recordId, {
        reason: 'Reverted automated quarantine via Spec Detail 1-click Undo',
        surface: 'web',
      }),
    onSuccess: async (res) => {
      setMutationError(null);
      setMutationSuccess(
        `Reverted automated quarantine back to ${res.detail.status}. Re-proposal cooldown active.`,
      );
      await invalidateSpecViews();
    },
    onError: async (err) => {
      setMutationSuccess(null);
      setMutationError(err instanceof Error ? err.message : 'Failed to revert automated quarantine');
      if (err instanceof PlatformAPIError && err.status === 409) {
        await invalidateSpecViews();
      }
    },
  });

  const quarantineMutation = useMutation({
    mutationFn: () => {
      const latestFailure = data?.recent_results.find(
        (r) =>
          r.raw_outcome === 'failed' ||
          r.raw_outcome === 'timed_out' ||
          r.effective_outcome === 'UNQUARANTINED_FAILURE',
      );
      return platformAPI.createQuarantine({
        test_spec_id: specId,
        enforcement_mode: mode,
        reason_summary: reason.trim(),
        owner_handle: owner.trim(),
        failure: latestFailure
          ? {
              error_type: latestFailure.error_type,
              error_message: latestFailure.error_message,
              stack_trace: latestFailure.stack_trace,
              failed_locator: latestFailure.failed_locator,
            }
          : undefined,
      });
    },
    onSuccess: async () => {
      setMutationError(null);
      setMutationSuccess('Spec quarantined with its latest observed Stage 1 failure signature.');
      setReason('');
      setOwner('');
      await invalidateSpecViews();
    },
    onError: (err) => {
      setMutationSuccess(null);
      setMutationError(err instanceof Error ? err.message : 'Failed to quarantine spec');
    },
  });

  const allAuditEvents = useMemo<DomainEvent[]>(() => {
    if (!data) return [];
    const seen = new Map<string, DomainEvent>();
    for (const ev of data.active_quarantine?.events ?? []) {
      seen.set(ev.event_id, ev);
    }
    for (const rec of data.quarantine_history) {
      for (const ev of rec.events ?? []) {
        seen.set(ev.event_id, ev);
      }
    }
    return Array.from(seen.values()).sort((a, b) => b.seq - a.seq);
  }, [data]);

  if (isLoading) {
    return <div className="p-10 text-center text-sm text-ink-muted">Loading spec detail...</div>;
  }

  if (error || !data) {
    return (
      <div className="space-y-4">
        <Link href="/" className="inline-flex items-center gap-1 text-xs font-medium text-brand">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Queue
        </Link>
        <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-5 text-sm text-[var(--status-regression-ink)]">
          {error instanceof Error ? error.message : 'Spec not found'}
        </div>
      </div>
    );
  }

  const { spec, active_quarantine: activeQ, quarantine_history: history, recent_results: runs } =
    data;
  const selectedRun =
    (selectedRunId ? runs.find((r) => r.id === selectedRunId) : null) ?? runs[0] ?? null;
  const sla = formatSLACountdown(activeQ?.sla_due_at ?? null);
  const nextStates = activeQ ? allowedNextStates(activeQ.status) : [];
  const isReversibleAuto = isReversibleAutonomyRecord(activeQ);

  const copyTestKey = async () => {
    try {
      await navigator.clipboard.writeText(spec.test_key);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1500);
    } catch {
      // ignore headless clipboard denials
    }
  };

  const canTriggerHeartbeat = activeQ != null && activeQ.status === 'QUARANTINED';
  const canTriggerBurnIn =
    activeQ != null &&
    (activeQ.status === 'QUARANTINED' ||
      activeQ.status === 'DIAGNOSING' ||
      activeQ.status === 'CANDIDATE_RECOVERY');
  const canTriggerDiagnose =
    activeQ != null &&
    (activeQ.status === 'QUARANTINED' ||
      activeQ.status === 'DRIFT_DETECTED' ||
      activeQ.status === 'DIAGNOSING' ||
      activeQ.status === 'REGRESSION_ESCALATED');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-muted hover:text-ink"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Quarantine Queue
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          {spec.human_locked && (
            <Badge tone="warning">
              <Lock className="h-3 w-3" />
              Human Locked
            </Badge>
          )}
          <Button
            variant="secondary"
            size="xs"
            data-testid="spec-human-lock-btn"
            disabled={humanLockMutation.isPending}
            onClick={() => humanLockMutation.mutate(!spec.human_locked)}
          >
            {spec.human_locked ? (
              <>
                <Unlock className="h-3.5 w-3.5" />
                Unlock Autonomy
              </>
            ) : (
              <>
                <Lock className="h-3.5 w-3.5" />
                Pin Human Lock
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Spec Header Card */}
      <Panel>
        <PanelBody className="space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <h1
                  className="text-xl font-semibold tracking-[-0.02em] text-ink"
                  data-testid="spec-title"
                >
                  {spec.canonical_name}
                </h1>
                <StateBadge state={spec.current_state} />
                {spec.variant_key && (
                  <Badge tone="neutral" className="font-mono">
                    {spec.variant_key}
                  </Badge>
                )}
              </div>
              <div className="font-mono text-xs text-ink-muted">
                {spec.repo_github_full_name} · {spec.file_path} · suite:{' '}
                <span className="text-ink-secondary">{spec.suite}</span>
                {spec.owner_team ? ` · team: ${spec.owner_team}` : ''}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-ink-faint">
                <span>Server test_key:</span>
                <code className="rounded border border-hairline bg-surface-subtle px-2 py-0.5 font-mono text-ink-secondary">
                  {spec.test_key.slice(0, 16)}…
                </code>
                <button
                  type="button"
                  onClick={() => void copyTestKey()}
                  className="inline-flex items-center gap-1 font-medium text-brand hover:underline"
                >
                  {copiedKey ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedKey ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            {activeQ && (
              <div className="flex flex-col items-end gap-2">
                <div className="flex items-center gap-2">
                  <ModeBadge mode={activeQ.enforcement_mode} />
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={transitionMutation.isPending}
                    data-testid="spec-toggle-mode"
                    onClick={() =>
                      transitionMutation.mutate({
                        recordId: activeQ.id,
                        patch: {
                          enforcement_mode:
                            activeQ.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail',
                        },
                      })
                    }
                  >
                    Switch to {activeQ.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail'}
                  </Button>
                </div>
                <div className="flex items-center gap-3 text-xs text-ink-muted tabular-nums">
                  <span>{activeQ.masked_ci_hits} masked hits</span>
                  <span
                    className="inline-flex items-center gap-1"
                    style={sla.urgent ? { color: 'var(--status-drift-ink)' } : undefined}
                  >
                    <Clock className="h-3.5 w-3.5" />
                    {sla.label}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* 1-Click Undo Banner for Policy-Engine Auto-Quarantine */}
          {isReversibleAuto && activeQ && (
            <div
              data-testid="spec-autonomy-undo-banner"
              style={{
                backgroundColor: 'var(--status-proposed-bg)',
                borderColor: 'var(--status-proposed-border)',
              }}
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs"
            >
              <div>
                <div className="font-semibold text-ink">
                  Quarantined automatically by platform policy-engine
                </div>
                <div className="mt-0.5 text-ink-secondary">
                  Disagree with this isolation? 1-Click Undo restores HEALTHY immediately and starts
                  a re-proposal cooldown.
                </div>
              </div>
              <Button
                variant="danger"
                size="xs"
                data-testid="spec-revert-autonomy-btn"
                disabled={revertMutation.isPending}
                onClick={() => revertMutation.mutate(activeQ.id)}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                1-Click Undo
              </Button>
            </div>
          )}

          {mutationError && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]"
            >
              {mutationError}
            </div>
          )}
          {mutationSuccess && (
            <div
              role="status"
              className="rounded-lg border border-[var(--status-healthy-border)] bg-[var(--status-healthy-bg)] p-3 text-xs text-[var(--status-healthy-ink)]"
            >
              {mutationSuccess}
            </div>
          )}
        </PanelBody>
      </Panel>

      {/* Visual Lifecycle Stepper (Answers Where / Why / Next Action in <3s) */}
      <LifecycleStepper
        state={spec.current_state}
        enforcementMode={activeQ?.enforcement_mode}
        whySummary={activeQ?.reason_summary ? activeQ.reason_summary : undefined}
        actionSlot={
          activeQ && (activeQ.status === 'DRIFT_DETECTED' || activeQ.status === 'DIAGNOSING') ? (
            <Link
              href={`/drift?record_id=${encodeURIComponent(activeQ.id)}`}
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-accent-primary px-3 text-xs font-medium text-accent-primary-fg hover:bg-accent-primary-hover"
            >
              Open Drift Workbench
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          ) : activeQ &&
            (activeQ.status === 'PROPOSED_QUARANTINE' ||
              activeQ.status === 'PROPOSED_UNQUARANTINE') ? (
            <Link
              href={`/approvals?record_id=${encodeURIComponent(activeQ.id)}`}
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-accent-primary px-3 text-xs font-medium text-accent-primary-fg hover:bg-accent-primary-hover"
            >
              Review in Inbox
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          ) : undefined
        }
      />

      {/* Live Re-Run Tracker (Heartbeat / Burn-In / Diagnose) */}
      {activeQ && (
        <Panel data-testid="live-rerun-tracker">
          <PanelHeader
            title={
              <span className="inline-flex items-center gap-2">
                <Activity className="h-4 w-4 text-brand" />
                Live Re-Run Tracker
                {hasActiveRerun && (
                  <Badge tone="info" dot>
                    Polling every 5s
                  </Badge>
                )}
              </span>
            }
            description="Track HEARTBEAT, BURN_IN, and DIAGNOSE verification runs dispatched to GitHub Actions."
            actions={
              <div className="flex flex-wrap items-center gap-1.5">
                {canTriggerHeartbeat && (
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={rerunMutation.isPending}
                    onClick={() =>
                      rerunMutation.mutate({ recordId: activeQ.id, rerunMode: 'HEARTBEAT' })
                    }
                  >
                    <Play className="h-3 w-3" />
                    Heartbeat
                  </Button>
                )}
                {canTriggerDiagnose && (
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={rerunMutation.isPending}
                    onClick={() =>
                      rerunMutation.mutate({ recordId: activeQ.id, rerunMode: 'DIAGNOSE' })
                    }
                  >
                    <Play className="h-3 w-3" />
                    Diagnose
                  </Button>
                )}
                {canTriggerBurnIn && (
                  <Button
                    variant="brand"
                    size="xs"
                    disabled={rerunMutation.isPending}
                    onClick={() =>
                      rerunMutation.mutate({ recordId: activeQ.id, rerunMode: 'BURN_IN' })
                    }
                  >
                    <Play className="h-3 w-3" />
                    Start Burn-In
                  </Button>
                )}
              </div>
            }
          />
          <PanelBody>
            {rerunsError ? (
              <div
                role="alert"
                className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]"
              >
                {rerunsError instanceof Error
                  ? rerunsError.message
                  : 'Failed to load re-run jobs.'}
              </div>
            ) : reruns.length === 0 ? (
              <p className="text-xs text-ink-muted">
                No deliberate re-run jobs have been dispatched for this quarantine record yet.
              </p>
            ) : (
              <div className="space-y-3">
                {reruns.slice(0, 5).map((job) => {
                  const pct =
                    job.target_iterations > 0
                      ? Math.min(
                          100,
                          Math.round((job.passed_iterations / job.target_iterations) * 100),
                        )
                      : 0;
                  const ghUrl = githubActionsRunUrl(
                    spec.repo_github_full_name,
                    job.github_workflow_run_id,
                  );
                  return (
                    <div
                      key={job.id}
                      className="rounded-lg border border-hairline bg-surface-subtle/50 p-3 text-xs space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone="brand" className="font-mono">
                            {job.mode}
                          </Badge>
                          <RerunStatusBadge status={job.status} />
                          <span className="font-mono text-[11px] text-ink-muted">
                            ref: {job.ref || 'default'}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 tabular-nums">
                          <span className="font-mono font-semibold text-ink">
                            {job.passed_iterations} / {job.target_iterations} passed
                            {job.failed_iterations > 0 ? ` · ${job.failed_iterations} failed` : ''}
                          </span>
                          {ghUrl && (
                            <a
                              href={ghUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 font-medium text-brand hover:underline"
                            >
                              GitHub Run
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                        </div>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface">
                        <div
                          style={{
                            width: `${pct}%`,
                            backgroundColor:
                              job.status === 'FAILED'
                                ? 'var(--status-regression-dot)'
                                : job.status === 'PASSED'
                                  ? 'var(--status-healthy-dot)'
                                  : 'var(--status-proposed-dot)',
                          }}
                          className="h-full rounded-full transition-all"
                        />
                      </div>
                      {job.error_message && (
                        <div className="text-[11px] text-[var(--status-regression-ink)]">
                          {job.error_message}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </PanelBody>
        </Panel>
      )}

      {/* Run-by-Run Strip & Selected Run Inspector (with Inline Screenshots & error-context.md) */}
      <Panel>
        <PanelHeader
          title="Run-by-Run Failure Timeline"
          actions={
            <span className="text-xs text-ink-muted tabular-nums">
              {runs.length} recent run{runs.length === 1 ? '' : 's'} (newest left)
            </span>
          }
        />
        <PanelBody className="space-y-4">
          {runs.length === 0 ? (
            <p className="text-xs text-ink-muted">No CI runs ingested for this spec yet.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2" data-testid="run-timeline-strip">
                {runs.map((run, idx) => {
                  const isSelected = selectedRun?.id === run.id;
                  return (
                    <button
                      key={run.id}
                      type="button"
                      data-testid={`run-pill-${idx}`}
                      onClick={() => setSelectedRunId(run.id)}
                      className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors ${
                        isSelected
                          ? 'border-brand-border bg-brand-subtle text-brand-ink font-semibold'
                          : 'border-hairline bg-surface-subtle/50 text-ink-secondary hover:border-strong hover:text-ink'
                      }`}
                    >
                      <OutcomeDot outcome={run.effective_outcome} />
                      <span className="font-mono text-[11px]">{run.effective_outcome}</span>
                    </button>
                  );
                })}
              </div>

              {selectedRun && (
                <div
                  className="space-y-3 rounded-lg border border-hairline bg-surface-subtle/40 p-4"
                  data-testid="selected-run-inspector"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-3 text-ink-secondary">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
                        <OutcomeDot outcome={selectedRun.effective_outcome} />
                        {selectedRun.effective_outcome}
                      </span>
                      <span className="text-ink-muted">raw: {selectedRun.raw_outcome}</span>
                      {selectedRun.branch && (
                        <span className="inline-flex items-center gap-1 font-mono text-ink-secondary">
                          <GitBranch className="h-3 w-3 text-ink-faint" />
                          {selectedRun.branch}
                        </span>
                      )}
                      {selectedRun.commit_sha && (
                        <code className="rounded border border-hairline bg-surface px-1.5 py-0.5 text-ink-secondary">
                          {selectedRun.commit_sha.slice(0, 7)}
                        </code>
                      )}
                      {selectedRun.pr_number && (
                        <Badge tone="brand">PR #{selectedRun.pr_number}</Badge>
                      )}
                    </div>
                    <div className="text-ink-muted tabular-nums">
                      {selectedRun.duration_ms}ms · CI verdict:{' '}
                      <strong
                        style={{
                          color:
                            selectedRun.ci_verdict === 'pass'
                              ? 'var(--status-healthy-ink)'
                              : 'var(--status-regression-ink)',
                        }}
                      >
                        {selectedRun.ci_verdict}
                      </strong>
                    </div>
                  </div>

                  {(selectedRun.error_type ||
                    selectedRun.error_message ||
                    selectedRun.failed_locator) && (
                    <div className="space-y-1.5 rounded-lg border border-hairline bg-surface p-3 font-mono text-xs">
                      {selectedRun.error_type && (
                        <div
                          className="font-semibold"
                          style={{ color: 'var(--status-regression-ink)' }}
                        >
                          {selectedRun.error_type}
                        </div>
                      )}
                      {selectedRun.error_message && (
                        <div className="whitespace-pre-wrap text-ink">
                          {selectedRun.error_message}
                        </div>
                      )}
                      {selectedRun.failed_locator && (
                        <div
                          className="text-[11px]"
                          style={{ color: 'var(--status-drift-ink)' }}
                        >
                          locator: {selectedRun.failed_locator}
                        </div>
                      )}
                      {selectedRun.stack_trace && (
                        <pre className="mt-2 max-h-40 overflow-auto text-[11px] text-ink-secondary">
                          {selectedRun.stack_trace}
                        </pre>
                      )}
                      {selectedRun.structural_hash && (
                        <div className="pt-1 text-[11px] text-ink-faint">
                          Stage 1 hash: <code>{selectedRun.structural_hash}</code>
                        </div>
                      )}
                    </div>
                  )}

                  {selectedRun.artifact_urls && selectedRun.artifact_urls.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      <div className="text-[10.5px] font-semibold uppercase tracking-wider text-ink-muted">
                        Captured Playwright Artifacts
                      </div>
                      <ArtifactLinkList
                        key={selectedRun.id}
                        artifacts={selectedRun.artifact_urls}
                        inlinePreview
                      />
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </PanelBody>
      </Panel>

      {/* Active Quarantine + Signatures OR 1-Click Quarantine Form (HEALTHY only) */}
      {activeQ ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <Panel>
            <PanelHeader
              title={
                <span className="inline-flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-brand" />
                  Active Quarantine Record
                </span>
              }
              actions={
                (activeQ.status === 'DRIFT_DETECTED' || activeQ.status === 'DIAGNOSING') && (
                  <Link
                    href={`/drift?record_id=${encodeURIComponent(activeQ.id)}`}
                    className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--status-drift-border)] bg-[var(--status-drift-bg)] px-2.5 text-xs font-medium text-[var(--status-drift-ink)]"
                  >
                    Open Drift Workbench
                  </Link>
                )
              }
            />
            <PanelBody className="space-y-4">
              <KeyValueRail
                items={[
                  { label: 'Reason', value: activeQ.reason_summary || '—' },
                  { label: 'Owner', value: activeQ.owner_handle || 'Unassigned' },
                  { label: 'Owner Team', value: activeQ.owner_team || spec.owner_team || 'Unassigned' },
                  { label: 'Created By', value: activeQ.created_by_actor, mono: true },
                  { label: 'Approved By', value: activeQ.approved_by_user ?? 'Pending', mono: true },
                  { label: 'Origin', value: activeQ.autonomy_origin || 'human', mono: true },
                ]}
              />

              {nextStates.length > 0 && (
                <div className="space-y-2 border-t border-hairline pt-3">
                  <div className="text-[10.5px] font-semibold uppercase tracking-wider text-ink-muted">
                    Manual State Transitions
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {nextStates.map((next) => (
                      <Button
                        key={next.state}
                        variant="secondary"
                        size="xs"
                        disabled={transitionMutation.isPending}
                        data-testid={`transition-${next.state}`}
                        onClick={() =>
                          transitionMutation.mutate({
                            recordId: activeQ.id,
                            patch: { target_state: next.state },
                          })
                        }
                      >
                        {next.label}
                      </Button>
                    ))}
                  </div>
                </div>
              )}
            </PanelBody>
          </Panel>

          <Panel>
            <PanelHeader
              title={
                <span className="inline-flex items-center gap-2">
                  <Fingerprint className="h-4 w-4 text-brand" />
                  Bound Stage 1 Failure Signatures ({activeQ.signatures.length})
                </span>
              }
            />
            <PanelBody>
              {activeQ.signatures.length === 0 ? (
                <p className="text-xs text-ink-muted">
                  No failure signatures attached yet. Any failure on this spec will flag drift until
                  a known signature is attached.
                </p>
              ) : (
                <div className="space-y-3" data-testid="signatures-list">
                  {activeQ.signatures.map((sig) => (
                    <div
                      key={sig.id}
                      className="space-y-1.5 rounded-lg border border-hairline bg-surface-subtle/50 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-brand-ink">
                          {sig.error_type || 'UnknownError'}
                        </span>
                        {sig.is_primary && <Badge tone="brand">PRIMARY</Badge>}
                      </div>
                      {sig.normalized_message && (
                        <div className="font-mono text-ink">{sig.normalized_message}</div>
                      )}
                      {sig.failed_locator && (
                        <div
                          className="font-mono text-[11px]"
                          style={{ color: 'var(--status-drift-ink)' }}
                        >
                          locator: {sig.failed_locator}
                        </div>
                      )}
                      <div className="truncate font-mono text-[10.5px] text-ink-faint">
                        hash: {sig.structural_hash}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </PanelBody>
          </Panel>
        </div>
      ) : spec.current_state === 'HEALTHY' ? (
        <Panel className="border-brand-border">
          <PanelHeader
            title="1-Click Quarantine This Spec"
            description="Automatically binds the latest observed failure's Stage 1 signature (preserving error_type, message, stack, and locator)."
          />
          <PanelBody>
            <form
              className="grid gap-3 sm:grid-cols-3"
              onSubmit={(e) => {
                e.preventDefault();
                quarantineMutation.mutate();
              }}
            >
              <div className="sm:col-span-2">
                <label
                  htmlFor="spec-quarantine-reason"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Reason Summary
                </label>
                <input
                  id="spec-quarantine-reason"
                  required
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Known transient checkout race condition"
                  data-testid="quarantine-reason-input"
                  className="mt-1.5 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink placeholder:text-ink-faint"
                />
              </div>
              <div>
                <label
                  htmlFor="spec-quarantine-mode"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Enforcement Mode
                </label>
                <select
                  id="spec-quarantine-mode"
                  value={mode}
                  onChange={(e) => setMode(e.target.value as EnforcementMode)}
                  className="mt-1.5 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink"
                >
                  <option value="soft_fail">soft_fail</option>
                  <option value="skip">skip</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <label
                  htmlFor="spec-quarantine-owner"
                  className="block text-xs font-medium text-ink-secondary"
                >
                  Owner Handle
                </label>
                <input
                  id="spec-quarantine-owner"
                  value={owner}
                  onChange={(e) => setOwner(e.target.value)}
                  placeholder="@team-checkout"
                  className="mt-1.5 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm text-ink placeholder:text-ink-faint"
                />
              </div>
              <div className="flex items-end">
                <Button
                  type="submit"
                  variant="brand"
                  size="md"
                  disabled={quarantineMutation.isPending}
                  data-testid="quarantine-submit-btn"
                  className="w-full"
                >
                  {quarantineMutation.isPending ? 'Quarantining...' : 'Quarantine Spec'}
                </Button>
              </div>
            </form>
          </PanelBody>
        </Panel>
      ) : (
        <Panel>
          <PanelBody className="text-xs text-ink-secondary">
            This spec is currently in state <code className="font-mono text-ink">{spec.current_state}</code>.
            {spec.current_state === 'RETIRED' &&
              ' Ingesting a new test run for this spec automatically restores it to HEALTHY before it can be quarantined again.'}
          </PanelBody>
        </Panel>
      )}

      {/* Immutable Audit Events & Quarantine History (Invariant #10) */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel>
          <PanelHeader
            title={
              <span className="inline-flex items-center gap-2">
                <History className="h-4 w-4 text-ink-muted" />
                Audit Event Trail ({allAuditEvents.length})
              </span>
            }
          />
          <PanelBody>
            {allAuditEvents.length > 0 ? (
              <ul className="space-y-2 text-xs" data-testid="audit-events-list">
                {allAuditEvents.map((ev) => (
                  <li
                    key={ev.event_id}
                    className="rounded-lg border border-hairline bg-surface-subtle/50 px-3 py-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-brand-ink">
                        {ev.event_type}
                      </span>
                      <span className="text-[11px] text-ink-faint tabular-nums">
                        {new Date(ev.occurred_at).toLocaleString()}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-ink-muted">
                      actor: <code className="font-mono text-ink-secondary">{ev.actor_id}</code> (
                      {ev.actor_type})
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-ink-muted">No audit events recorded yet.</p>
            )}
          </PanelBody>
        </Panel>

        <Panel>
          <PanelHeader
            title={`Quarantine History (${history.length})`}
            description="Historical quarantine records are never deleted (Invariant #10)."
          />
          <PanelBody>
            {history.length === 0 ? (
              <p className="text-xs text-ink-muted">This spec has never been quarantined.</p>
            ) : (
              <ul className="space-y-2.5 text-xs">
                {history.map((rec) => (
                  <li
                    key={rec.id}
                    className="rounded-lg border border-hairline bg-surface-subtle/50 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StateBadge state={rec.status} />
                      <ModeBadge mode={rec.enforcement_mode} />
                    </div>
                    <div className="mt-1.5 text-ink">{rec.reason_summary}</div>
                    <div className="mt-1 text-[11px] text-ink-muted tabular-nums">
                      {rec.masked_ci_hits} masked hits · created{' '}
                      {new Date(rec.created_at).toLocaleDateString()}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </PanelBody>
        </Panel>
      </div>
    </div>
  );
}
