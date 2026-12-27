'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Check,
  Clock,
  Copy,
  Fingerprint,
  GitBranch,
  History,
  ShieldAlert,
} from 'lucide-react';
import Link from 'next/link';
import { useMemo, useState } from 'react';

import { ArtifactLinkList } from '@/components/ArtifactLinkList';
import {
  allowedNextStates,
  formatSLACountdown,
  ModeBadge,
  OutcomeDot,
  StateBadge,
} from '@/components/StateBadge';
import { platformAPI } from '@/lib/api-client';
import type { DomainEvent, EnforcementMode, SpecState } from '@/lib/types';

export function SpecDetailView({ specId }: { specId: string }) {
  const queryClient = useQueryClient();
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<boolean>(false);
  const [reason, setReason] = useState<string>('');
  const [owner, setOwner] = useState<string>('');
  const [mode, setMode] = useState<EnforcementMode>('soft_fail');
  const [mutationError, setMutationError] = useState<string | null>(null);

  const { data, isLoading, error } = useQuery({
    queryKey: ['spec-detail', specId],
    queryFn: () => platformAPI.getSpecDetail(specId),
  });

  const transitionMutation = useMutation({
    mutationFn: ({
      recordId,
      patch,
    }: {
      recordId: string;
      patch: { target_state?: SpecState; enforcement_mode?: EnforcementMode };
    }) => platformAPI.updateQuarantine(recordId, patch),
    onSuccess: async () => {
      setMutationError(null);
      await queryClient.invalidateQueries({ queryKey: ['spec-detail', specId] });
      await queryClient.invalidateQueries({ queryKey: ['quarantines'] });
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
      await queryClient.invalidateQueries({ queryKey: ['specs'] });
    },
    onError: (err) => {
      setMutationError(err instanceof Error ? err.message : 'Transition failed');
    },
  });

  const quarantineMutation = useMutation({
    mutationFn: () => {
      // Carry forward the exact observed error_type & failure details from the latest failed
      // test_run_result so Stage 1 primary structural_hash matches future CI failures (Slice 1C handoff note).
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
      setReason('');
      setOwner('');
      await queryClient.invalidateQueries({ queryKey: ['spec-detail', specId] });
      await queryClient.invalidateQueries({ queryKey: ['quarantines'] });
      await queryClient.invalidateQueries({ queryKey: ['approvals'] });
      await queryClient.invalidateQueries({ queryKey: ['specs'] });
    },
    onError: (err) => {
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
    return <div className="p-10 text-center text-sm text-slate-400">Loading spec detail...</div>;
  }

  if (error || !data) {
    return (
      <div className="space-y-4">
        <Link href="/" className="inline-flex items-center gap-1 text-xs text-indigo-400">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Queue
        </Link>
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-5 text-sm text-rose-200">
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

  const copyTestKey = async () => {
    try {
      await navigator.clipboard.writeText(spec.test_key);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1500);
    } catch {
      // ignore clipboard permission errors in headless runs
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Quarantine Queue
        </Link>
      </div>

      {/* Spec Header */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-xl font-semibold text-white" data-testid="spec-title">
                {spec.canonical_name}
              </h1>
              <StateBadge state={spec.current_state} />
              {spec.variant_key && (
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                  {spec.variant_key}
                </span>
              )}
            </div>
            <div className="mt-1.5 font-mono text-xs text-slate-400">
              {spec.repo_github_full_name} · {spec.file_path} · suite:{' '}
              <span className="text-slate-200">{spec.suite}</span>
            </div>
            <div className="mt-2 flex items-center gap-2 text-[11px] text-slate-500">
              <span>Server test_key:</span>
              <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-slate-300">
                {spec.test_key.slice(0, 16)}…
              </code>
              <button
                type="button"
                onClick={() => void copyTestKey()}
                className="inline-flex items-center gap-1 text-indigo-400 hover:text-indigo-300"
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
                <button
                  type="button"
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
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-indigo-500"
                >
                  Switch to {activeQ.enforcement_mode === 'soft_fail' ? 'skip' : 'soft_fail'}
                </button>
              </div>
              <div className="flex items-center gap-3 text-xs text-slate-400">
                <span>{activeQ.masked_ci_hits} masked hits</span>
                <span className={`inline-flex items-center gap-1 ${sla.urgent ? 'text-amber-300' : ''}`}>
                  <Clock className="h-3.5 w-3.5" />
                  {sla.label}
                </span>
              </div>
            </div>
          )}
        </div>

        {mutationError && (
          <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            {mutationError}
          </div>
        )}
      </div>

      {/* Run-by-Run Strip & Selected Run Inspector */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Run-by-Run Failure Timeline</h2>
          <span className="text-xs text-slate-400">{runs.length} recent runs (newest left)</span>
        </div>

        {runs.length === 0 ? (
          <p className="mt-4 text-xs text-slate-400">
            No CI runs ingested for this spec yet.
          </p>
        ) : (
          <>
            <div className="mt-4 flex flex-wrap items-center gap-2" data-testid="run-timeline-strip">
              {runs.map((run, idx) => {
                const isSelected = selectedRun?.id === run.id;
                return (
                  <button
                    key={run.id}
                    type="button"
                    data-testid={`run-pill-${idx}`}
                    onClick={() => setSelectedRunId(run.id)}
                    className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition ${
                      isSelected
                        ? 'border-indigo-400 bg-indigo-500/15 text-white'
                        : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-600'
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
                className="mt-4 rounded-lg border border-slate-800 bg-slate-950/80 p-4 space-y-3"
                data-testid="selected-run-inspector"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-3 text-slate-300">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-white">
                      <OutcomeDot outcome={selectedRun.effective_outcome} />
                      {selectedRun.effective_outcome}
                    </span>
                    <span className="text-slate-400">raw: {selectedRun.raw_outcome}</span>
                    {selectedRun.branch && (
                      <span className="inline-flex items-center gap-1 font-mono text-slate-300">
                        <GitBranch className="h-3 w-3 text-slate-500" />
                        {selectedRun.branch}
                      </span>
                    )}
                    {selectedRun.commit_sha && (
                      <code className="rounded bg-slate-900 px-1.5 py-0.5 text-slate-300">
                        {selectedRun.commit_sha.slice(0, 7)}
                      </code>
                    )}
                    {selectedRun.pr_number && (
                      <span className="text-indigo-300">PR #{selectedRun.pr_number}</span>
                    )}
                  </div>
                  <div className="text-slate-400">
                    {selectedRun.duration_ms}ms · CI verdict:{' '}
                    <span
                      className={
                        selectedRun.ci_verdict === 'pass'
                          ? 'font-semibold text-emerald-300'
                          : 'font-semibold text-rose-300'
                      }
                    >
                      {selectedRun.ci_verdict}
                    </span>
                  </div>
                </div>

                {(selectedRun.error_type || selectedRun.error_message || selectedRun.failed_locator) && (
                  <div className="space-y-1.5 rounded-md border border-slate-800 bg-slate-900/80 p-3 font-mono text-xs">
                    {selectedRun.error_type && (
                      <div className="text-rose-300 font-semibold">{selectedRun.error_type}</div>
                    )}
                    {selectedRun.error_message && (
                      <div className="text-slate-200 whitespace-pre-wrap">
                        {selectedRun.error_message}
                      </div>
                    )}
                    {selectedRun.failed_locator && (
                      <div className="text-amber-300">locator: {selectedRun.failed_locator}</div>
                    )}
                    {selectedRun.stack_trace && (
                      <pre className="mt-2 max-h-40 overflow-auto text-[11px] text-slate-400">
                        {selectedRun.stack_trace}
                      </pre>
                    )}
                    {selectedRun.structural_hash && (
                      <div className="pt-1 text-[11px] text-slate-500">
                        Stage 1 hash: <code>{selectedRun.structural_hash}</code>
                      </div>
                    )}
                  </div>
                )}

                {selectedRun.artifact_urls && selectedRun.artifact_urls.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Captured Playwright Artifacts
                    </div>
                    <ArtifactLinkList key={selectedRun.id} artifacts={selectedRun.artifact_urls} />
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* Active Quarantine + Signatures OR 1-Click Quarantine Form (HEALTHY only) */}
      {activeQ ? (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Lifecycle & Transitions */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-indigo-400" />
                <h2 className="text-sm font-semibold text-white">Active Quarantine Lifecycle</h2>
              </div>
              {(activeQ.status === 'DRIFT_DETECTED' || activeQ.status === 'DIAGNOSING') && (
                <Link
                  href={`/drift?record_id=${activeQ.id}`}
                  className="rounded-lg bg-amber-500/20 px-2.5 py-1 text-xs font-medium text-amber-200 ring-1 ring-amber-400/40 hover:bg-amber-500/30"
                >
                  Open Drift Workbench
                </Link>
              )}
            </div>

            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <dt className="text-slate-500">Reason</dt>
                <dd className="mt-0.5 text-slate-200">{activeQ.reason_summary}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Owner</dt>
                <dd className="mt-0.5 text-indigo-300">{activeQ.owner_handle || 'Unassigned'}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Created By</dt>
                <dd className="mt-0.5 font-mono text-slate-300">{activeQ.created_by_actor}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Approved By</dt>
                <dd className="mt-0.5 font-mono text-slate-300">
                  {activeQ.approved_by_user ?? 'Pending'}
                </dd>
              </div>
            </dl>

            {nextStates.length > 0 && (
              <div className="pt-2 border-t border-slate-800">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  State Machine Transitions
                </div>
                <div className="mt-2 flex flex-wrap gap-2">
                  {nextStates.map((next) => (
                    <button
                      key={next.state}
                      type="button"
                      disabled={transitionMutation.isPending}
                      data-testid={`transition-${next.state}`}
                      onClick={() =>
                        transitionMutation.mutate({
                          recordId: activeQ.id,
                          patch: { target_state: next.state },
                        })
                      }
                      className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-400 hover:text-white disabled:opacity-50"
                    >
                      {next.label}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Attached Stage 1 Signatures */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Fingerprint className="h-4 w-4 text-indigo-400" />
              <h2 className="text-sm font-semibold text-white">
                Bound Stage 1 Failure Signatures ({activeQ.signatures.length})
              </h2>
            </div>

            {activeQ.signatures.length === 0 ? (
              <p className="text-xs text-slate-400">
                No failure signatures attached yet. Any failure on this spec will flag drift until a
                known signature is attached.
              </p>
            ) : (
              <div className="space-y-3" data-testid="signatures-list">
                {activeQ.signatures.map((sig) => (
                  <div
                    key={sig.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-indigo-300">
                        {sig.error_type || 'UnknownError'}
                      </span>
                      {sig.is_primary && (
                        <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300">
                          PRIMARY
                        </span>
                      )}
                    </div>
                    {sig.normalized_message && (
                      <div className="font-mono text-slate-200">{sig.normalized_message}</div>
                    )}
                    {sig.failed_locator && (
                      <div className="font-mono text-amber-300">locator: {sig.failed_locator}</div>
                    )}
                    <div className="font-mono text-[11px] text-slate-500">
                      hash: {sig.structural_hash}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : spec.current_state === 'HEALTHY' ? (
        <div className="rounded-xl border border-indigo-500/30 bg-slate-900/70 p-6">
          <h2 className="text-sm font-semibold text-white">1-Click Quarantine This Spec</h2>
          <p className="mt-1 text-xs text-slate-400">
            Automatically binds the latest observed failure&apos;s Stage 1 signature (preserving
            recorded <code className="text-indigo-300">error_type</code>, message, stack, and
            locator).
          </p>

          <form
            className="mt-4 grid gap-3 sm:grid-cols-3"
            onSubmit={(e) => {
              e.preventDefault();
              quarantineMutation.mutate();
            }}
          >
            <div className="sm:col-span-2">
              <label
                htmlFor="spec-quarantine-reason"
                className="block text-xs font-medium text-slate-300"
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
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label
                htmlFor="spec-quarantine-mode"
                className="block text-xs font-medium text-slate-300"
              >
                Enforcement Mode
              </label>
              <select
                id="spec-quarantine-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as EnforcementMode)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="soft_fail">soft_fail</option>
                <option value="skip">skip</option>
              </select>
            </div>
            <div className="sm:col-span-2">
              <label
                htmlFor="spec-quarantine-owner"
                className="block text-xs font-medium text-slate-300"
              >
                Owner Handle
              </label>
              <input
                id="spec-quarantine-owner"
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                placeholder="@team-checkout"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                disabled={quarantineMutation.isPending}
                data-testid="quarantine-submit-btn"
                className="w-full rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {quarantineMutation.isPending ? 'Quarantining...' : 'Quarantine Spec'}
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs text-slate-300">
          This spec is currently in state <code className="text-slate-100">{spec.current_state}</code>.
          {spec.current_state === 'RETIRED' &&
            ' Ingesting a new test run for this spec automatically restores it to HEALTHY before it can be quarantined again.'}
        </div>
      )}

      {/* Immutable Audit Events & Quarantine History (Invariant #10) */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-slate-400" />
            <h2 className="text-sm font-semibold text-white">
              Audit Event Trail ({allAuditEvents.length})
            </h2>
          </div>
          {allAuditEvents.length > 0 ? (
            <ul className="mt-4 space-y-2.5 text-xs" data-testid="audit-events-list">
              {allAuditEvents.map((ev) => (
                <li
                  key={ev.event_id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-indigo-300">{ev.event_type}</span>
                    <span className="text-[11px] text-slate-500">
                      {new Date(ev.occurred_at).toLocaleString()}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    actor: <code>{ev.actor_id}</code> ({ev.actor_type})
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3 text-xs text-slate-500">No audit events recorded yet.</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <h2 className="text-sm font-semibold text-white">
            Quarantine History ({history.length})
          </h2>
          <p className="mt-1 text-[11px] text-slate-500">
            Historical quarantine records are never deleted (Invariant #10).
          </p>
          {history.length === 0 ? (
            <p className="mt-3 text-xs text-slate-500">This spec has never been quarantined.</p>
          ) : (
            <ul className="mt-4 space-y-2.5 text-xs">
              {history.map((rec) => (
                <li
                  key={rec.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <StateBadge state={rec.status} />
                    <ModeBadge mode={rec.enforcement_mode} />
                  </div>
                  <div className="mt-1 text-slate-200">{rec.reason_summary}</div>
                  <div className="mt-1 text-[11px] text-slate-500">
                    {rec.masked_ci_hits} masked hits · created{' '}
                    {new Date(rec.created_at).toLocaleDateString()}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
