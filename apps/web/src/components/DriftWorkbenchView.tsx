'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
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
import { useMemo, useState } from 'react';

import { ModeBadge, StateBadge } from '@/components/StateBadge';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type {
  DriftDiagnosisStatus,
  DriftResolutionAction,
  DriftVerdict,
  FailureSignature,
} from '@/lib/types';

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

function VerdictBadge({ verdict }: { verdict: DriftVerdict }) {
  const styles: Record<DriftVerdict, string> = {
    NEW_FAILURE_SIGNATURE: 'bg-amber-500/20 text-amber-200 ring-amber-400/50',
    UNCERTAIN: 'bg-orange-500/15 text-orange-200 ring-orange-400/40',
    SAME_FAILURE_SIGNATURE: 'bg-emerald-500/15 text-emerald-200 ring-emerald-400/40',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${styles[verdict]}`}
    >
      {verdict}
    </span>
  );
}

function DiagnosisStatusBadge({ status }: { status: DriftDiagnosisStatus }) {
  const styles: Record<DriftDiagnosisStatus, string> = {
    OPEN: 'bg-amber-500/20 text-amber-200 ring-amber-400/50',
    DIAGNOSING: 'bg-sky-500/20 text-sky-200 ring-sky-400/50',
    RESOLVED: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    AUTO_ALIASED: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${styles[status]}`}
    >
      {status}
    </span>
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
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    initialIncidentId ?? null,
  );
  const [selectedBaselineId, setSelectedBaselineId] = useState<string | null>(null);
  const [notes, setNotes] = useState<string>('');
  const [fixPrUrl, setFixPrUrl] = useState<string>('');
  const [triggerBurnIn, setTriggerBurnIn] = useState<boolean>(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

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
    queryKey: ['drift-incidents', selectedRepo, initialRecordId ?? '', statusFilter],
    queryFn: () =>
      platformAPI.listDriftIncidents({
        repo_id: selectedRepo || undefined,
        quarantine_record_id: initialRecordId || undefined,
        active_only: statusFilter === 'ACTIVE',
        status: statusFilter !== 'ACTIVE' && statusFilter !== 'ALL' ? statusFilter : undefined,
        limit: 100,
      }),
  });

  const incidents = listData?.items ?? [];
  const activeIncidentId =
    selectedIncidentId ?? (incidents.length > 0 ? incidents[0].id : null);

  const {
    data: detail,
    isLoading: detailLoading,
    error: detailError,
  } = useQuery({
    queryKey: ['drift-incident-detail', activeIncidentId],
    queryFn: () => platformAPI.getDriftIncident(activeIncidentId!),
    enabled: Boolean(activeIncidentId),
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
    mutationFn: ({ recordId, incidentId }: { recordId: string; incidentId: string }) =>
      platformAPI.claimDriftIncident(recordId, incidentId),
    onSuccess: async (updated) => {
      setActionError(null);
      setActionSuccess(`Claimed diagnosis as ${updated.assigned_actor}.`);
      setSelectedIncidentId(updated.id);
      queryClient.setQueryData(['drift-incident-detail', updated.id], updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', updated.id] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
      ]);
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : 'Failed to claim drift incident');
    },
  });

  const resolveMutation = useMutation({
    mutationFn: ({
      recordId,
      incidentId,
      action,
    }: {
      recordId: string;
      incidentId: string;
      action: DriftResolutionAction;
    }) =>
      platformAPI.resolveDriftIncident(recordId, incidentId, {
        action,
        notes: notes.trim() || undefined,
        fix_pr_url: action === 'link_fix_pr' ? fixPrUrl.trim() : undefined,
        trigger_burn_in: action === 'link_fix_pr' ? triggerBurnIn : undefined,
      }),
    onSuccess: async (res, vars) => {
      setActionError(null);
      setNotes('');
      setSelectedIncidentId(res.incident.id);
      queryClient.setQueryData(['drift-incident-detail', res.incident.id], res.incident);
      if (vars.action === 'link_fix_pr') {
        setFixPrUrl('');
        setActionSuccess(
          res.rerun_job
            ? `Linked fix PR and queued ${res.rerun_job.target_iterations}x BURN_IN verification.`
            : 'Linked fix PR and moved spec to CANDIDATE_RECOVERY.',
        );
      } else if (vars.action === 'append_signature') {
        setActionSuccess('Appended alias signature and returned spec to QUARANTINED.');
      } else {
        setActionSuccess('Escalated to REGRESSION_ESCALATED — CI blocking re-enabled.');
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['drift-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['drift-incident-detail', res.incident.id] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
      ]);
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : 'Failed to resolve drift incident');
    },
  });

  const canMutateIncident =
    detail != null &&
    (detail.diagnosis_status === 'OPEN' || detail.diagnosis_status === 'DIAGNOSING') &&
    (detail.quarantine_status === 'DRIFT_DETECTED' || detail.quarantine_status === 'DIAGNOSING');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <GitCompareArrows className="h-5 w-5 text-amber-400" />
            <h1 className="text-xl font-semibold tracking-tight text-white">
              Drift Diagnosis Workbench
            </h1>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Side-by-side comparison of baseline quarantined signatures vs. newly observed Stage 1
            misses. Stage 2 evaluates failure-signature similarity only — root-cause judgment belongs
            to your team.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter drift incidents by repository"
            value={selectedRepo}
            onChange={(e) => {
              setSelectedRepo(e.target.value);
              setSelectedIncidentId(null);
            }}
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
            aria-label="Filter drift incidents by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as 'ACTIVE' | 'ALL' | DriftDiagnosisStatus);
              setSelectedIncidentId(null);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="ACTIVE">Needs Diagnosis (Open &amp; Diagnosing)</option>
            <option value="ALL">All Incidents</option>
            <option value="OPEN">Open Only</option>
            <option value="DIAGNOSING">Diagnosing Only</option>
            <option value="AUTO_ALIASED">Auto-Aliased (Same Signature)</option>
            <option value="RESOLVED">Resolved</option>
          </select>

          <button
            type="button"
            onClick={() => void refetchList()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 hover:text-white"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {listError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {listError instanceof PlatformAPIError
            ? `${listError.message} (${listError.code ?? listError.status})`
            : 'Failed to load drift incidents.'}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Rail: Drift Incident Queue */}
        <aside className="lg:col-span-4 space-y-3" data-testid="drift-incidents-list">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>
              {incidents.length} incident{incidents.length === 1 ? '' : 's'}
            </span>
            {initialRecordId && (
              <Link href="/drift" className="text-indigo-400 hover:text-indigo-300">
                Clear record filter
              </Link>
            )}
          </div>

          {listLoading ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
              Loading drift incidents...
            </div>
          ) : incidents.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center">
              <ShieldCheck className="mx-auto h-7 w-7 text-emerald-400/80" />
              <p className="mt-2 text-sm font-medium text-slate-200">No drift incidents here</p>
              <p className="mt-1 text-xs text-slate-400">
                All quarantined failures matched known Stage 1 signatures or were auto-aliased.
              </p>
            </div>
          ) : (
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
                    className={`w-full rounded-xl border p-3.5 text-left transition ${
                      isSelected
                        ? 'border-amber-400/70 bg-amber-500/10 ring-1 ring-amber-400/30'
                        : 'border-slate-800 bg-slate-900/60 hover:border-slate-700 hover:bg-slate-900'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <DiagnosisStatusBadge status={inc.diagnosis_status} />
                      <VerdictBadge verdict={inc.llm_verdict} />
                    </div>
                    <div className="mt-2 text-sm font-medium text-white line-clamp-1">
                      {inc.canonical_name}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400 line-clamp-1">
                      {inc.repo_github_full_name} · {inc.file_path}
                    </div>
                    <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                      <span className="font-mono text-rose-300">
                        {inc.observed_error_type || 'Failure'}
                      </span>
                      <span>
                        {inc.vector_similarity != null
                          ? `sim ${(inc.vector_similarity * 100).toFixed(0)}%`
                          : `conf ${(inc.confidence * 100).toFixed(0)}%`}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        {/* Right Pane: Side-by-Side Diff & Resolution Workbench */}
        <section className="lg:col-span-8">
          {!activeIncidentId ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
              Select a drift incident on the left to inspect its signature diff and resolve it.
            </div>
          ) : detailLoading ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
              Loading incident evidence...
            </div>
          ) : detailError || !detail ? (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-sm text-rose-200">
              {detailError instanceof Error ? detailError.message : 'Failed to load incident detail'}
            </div>
          ) : (
            <div className="space-y-5" data-testid="drift-detail-workbench">
              {/* Incident Header */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-lg font-semibold text-white">{detail.canonical_name}</h2>
                      <StateBadge state={detail.quarantine_status} />
                      <ModeBadge mode={detail.enforcement_mode} />
                      {detail.variant_key && (
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                          {detail.variant_key}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-400">
                      {detail.repo_github_full_name} · {detail.file_path} · suite: {detail.suite}
                    </div>
                    <div className="mt-1 text-xs text-slate-300">
                      Quarantine reason: <span className="text-slate-100">{detail.reason_summary}</span>
                    </div>
                  </div>

                  <Link
                    href={`/specs/${detail.test_spec_id}`}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-400 hover:text-white"
                  >
                    Spec Detail
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </Link>
                </div>

                {/* Stage 2 Similarity Triage Card (Invariant #16 scoped) */}
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/[0.06] p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Sparkles className="h-4 w-4 text-amber-300" />
                      <span className="text-xs font-semibold uppercase tracking-wider text-amber-200">
                        Stage 2 Signature Similarity Triage
                      </span>
                      <VerdictBadge verdict={detail.llm_verdict} />
                      <DiagnosisStatusBadge status={detail.diagnosis_status} />
                    </div>
                    <div className="flex items-center gap-3 font-mono text-[11px] text-slate-300">
                      {detail.vector_similarity != null && (
                        <span>
                          pgvector cosine:{' '}
                          <strong className="text-white">
                            {(detail.vector_similarity * 100).toFixed(1)}%
                          </strong>
                        </span>
                      )}
                      <span>
                        judge conf:{' '}
                        <strong className="text-white">
                          {(detail.confidence * 100).toFixed(0)}%
                        </strong>
                      </span>
                      <span className="text-slate-400">{detail.judge_model}</span>
                    </div>
                  </div>

                  <p className="text-xs leading-relaxed text-slate-200" data-testid="drift-explanation">
                    {detail.explanation}
                  </p>

                  <div className="text-[11px] text-amber-200/80">
                    Scope notice: Stage 2 compares failure signatures only and does not determine
                    product root cause. Review the diff and tenant diagnostic context below before
                    deciding.
                  </div>
                </div>

                {actionError && (
                  <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                    {actionError}
                  </div>
                )}
                {actionSuccess && (
                  <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                    {actionSuccess}
                  </div>
                )}
              </div>

              {/* Side-by-Side Diff: Baseline Signature vs. Newly Observed Failure */}
              <div className="grid gap-4 md:grid-cols-2" data-testid="drift-side-by-side-diff">
                {/* Left: Baseline Known Signature */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-300">
                      <Fingerprint className="h-4 w-4" />
                      Baseline Known Signature
                    </div>
                    {detail.baseline_signatures.length > 1 && (
                      <select
                        aria-label="Select baseline signature"
                        value={activeBaseline?.id ?? ''}
                        onChange={(e) => setSelectedBaselineId(e.target.value)}
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-200"
                      >
                        {detail.baseline_signatures.map((sig, idx) => (
                          <option key={sig.id} value={sig.id}>
                            {sig.is_primary ? 'Primary' : `Alias #${idx}`}{' '}
                            {sig.id === detail.closest_signature_id ? '(Closest)' : ''}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>

                  {!activeBaseline ? (
                    <p className="text-xs text-slate-400">
                      No baseline failure signature was attached to this quarantine record.
                    </p>
                  ) : (
                    <div className="space-y-2.5 font-mono text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-indigo-200">
                          {activeBaseline.error_type || 'UnknownError'}
                        </span>
                        <span className="text-[10px] text-slate-500">
                          {activeBaseline.structural_hash.slice(0, 12)}
                        </span>
                      </div>
                      {activeBaseline.failed_locator && (
                        <div className="rounded bg-slate-950/90 px-2.5 py-1.5 text-amber-300">
                          locator: {activeBaseline.failed_locator}
                        </div>
                      )}
                      <div>
                        <div className="mb-1 font-sans text-[10px] uppercase tracking-wider text-slate-500">
                          Normalized Message
                        </div>
                        <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-md border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-200">
                          {activeBaseline.normalized_message || '(empty)'}
                        </pre>
                      </div>
                      {activeBaseline.stack_anchor.length > 0 && (
                        <div>
                          <div className="mb-1 font-sans text-[10px] uppercase tracking-wider text-slate-500">
                            Stack Anchor
                          </div>
                          <pre className="max-h-36 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-400">
                            {activeBaseline.stack_anchor.join('\n')}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Right: Newly Observed Drifted Failure */}
                <div className="rounded-xl border border-amber-500/30 bg-slate-900/70 p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                      <AlertTriangle className="h-4 w-4" />
                      Newly Observed Failure
                    </div>
                    <span className="font-mono text-[10px] text-slate-500">
                      {detail.observed_hash.slice(0, 12)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                    {detail.observed_result.branch && (
                      <span className="inline-flex items-center gap-1 font-mono text-slate-300">
                        <GitBranch className="h-3 w-3 text-slate-500" />
                        {detail.observed_result.branch}
                      </span>
                    )}
                    {detail.observed_result.commit_sha && (
                      <code className="rounded bg-slate-950 px-1.5 py-0.5 text-slate-300">
                        {detail.observed_result.commit_sha.slice(0, 7)}
                      </code>
                    )}
                    {detail.observed_result.pr_number != null && (
                      <span className="text-indigo-300">
                        PR #{detail.observed_result.pr_number}
                      </span>
                    )}
                    <span>{detail.observed_result.duration_ms}ms</span>
                  </div>

                  <div className="space-y-2.5 font-mono text-xs">
                    <div className="font-semibold text-rose-300">
                      {detail.observed_error_type || detail.observed_result.raw_error_type || 'UnknownError'}
                    </div>
                    {(detail.observed_failed_locator || detail.observed_result.raw_failed_locator) && (
                      <div className="rounded bg-slate-950/90 px-2.5 py-1.5 text-amber-300">
                        locator:{' '}
                        {detail.observed_failed_locator || detail.observed_result.raw_failed_locator}
                      </div>
                    )}
                    <div>
                      <div className="mb-1 font-sans text-[10px] uppercase tracking-wider text-slate-500">
                        Observed Message
                      </div>
                      <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-md border border-amber-500/20 bg-slate-950 p-2.5 text-[11px] text-slate-100">
                        {detail.observed_result.raw_error_message ||
                          detail.observed_normalized_message ||
                          '(empty)'}
                      </pre>
                    </div>
                    {(detail.observed_result.raw_stack_trace ||
                      detail.observed_stack_anchor.length > 0) && (
                      <div>
                        <div className="mb-1 font-sans text-[10px] uppercase tracking-wider text-slate-500">
                          Stack Trace
                        </div>
                        <pre className="max-h-36 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-400">
                          {detail.observed_result.raw_stack_trace ||
                            detail.observed_stack_anchor.join('\n')}
                        </pre>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Tenant Diagnostic Context & Artifacts */}
              {(Object.keys(detail.observed_result.diagnostic_context).length > 0 ||
                detail.observed_result.artifact_urls.length > 0) && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Tenant Diagnostic Context &amp; Artifacts
                  </h3>

                  {Object.keys(detail.observed_result.diagnostic_context).length > 0 && (
                    <dl className="grid gap-2 sm:grid-cols-2 text-xs">
                      {Object.entries(detail.observed_result.diagnostic_context).map(
                        ([key, value]) => {
                          const href = safeExternalHttpsUrl(value);
                          return (
                            <div
                              key={key}
                              className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2"
                            >
                              <dt className="text-[11px] font-medium text-slate-400">{key}</dt>
                              <dd className="mt-0.5 break-all font-mono text-slate-200">
                                {href ? (
                                  <a
                                    href={href}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1 text-indigo-300 hover:text-indigo-200 underline"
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

                  {detail.observed_result.artifact_urls.length > 0 && (
                    <div className="flex flex-wrap gap-2 pt-1">
                      {detail.observed_result.artifact_urls.map((art, i) => {
                        const label =
                          typeof art.name === 'string' && art.name.trim()
                            ? art.name
                            : `artifact-${i + 1}`;
                        const href = safeExternalHttpsUrl(art.url ?? art.path);
                        return href ? (
                          <a
                            key={`${label}-${i}`}
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:border-indigo-400"
                          >
                            {label}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : (
                          <span
                            key={`${label}-${i}`}
                            className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-400"
                          >
                            {label}: {String(art.path ?? '')}
                          </span>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {/* Resolution Controls OR Resolved Summary */}
              {canMutateIncident ? (
                <div
                  className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
                  data-testid="drift-resolution-panel"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">Tenant Diagnosis Actions</h3>
                    {detail.diagnosis_status === 'OPEN' && (
                      <button
                        type="button"
                        disabled={claimMutation.isPending}
                        data-testid="claim-drift-btn"
                        onClick={() =>
                          claimMutation.mutate({
                            recordId: detail.quarantine_record_id,
                            incidentId: detail.id,
                          })
                        }
                        className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
                      >
                        <UserCheck className="h-3.5 w-3.5" />
                        Claim Diagnosis
                      </button>
                    )}
                    {detail.assigned_actor && (
                      <span className="text-xs text-sky-300">
                        Assigned to <code className="font-mono">{detail.assigned_actor}</code>
                      </span>
                    )}
                  </div>

                  <div>
                    <label
                      htmlFor="drift-resolution-notes"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Diagnosis Notes (audit trail)
                    </label>
                    <textarea
                      id="drift-resolution-notes"
                      rows={2}
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      placeholder="Summarize why this signature was appended, escalated, or fixed..."
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500"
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
                        })
                      }
                      className="flex flex-col items-start rounded-lg border border-indigo-500/40 bg-indigo-500/15 p-3 text-left transition hover:bg-indigo-500/25 disabled:opacity-50"
                    >
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-200">
                        <Fingerprint className="h-3.5 w-3.5" />
                        Append Known Signature
                      </span>
                      <span className="mt-1 text-[11px] text-slate-300">
                        Attach this fingerprint as a known alias and return spec to QUARANTINED.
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
                        })
                      }
                      className="flex flex-col items-start rounded-lg border border-rose-500/40 bg-rose-500/15 p-3 text-left transition hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-200">
                        <Flame className="h-3.5 w-3.5" />
                        Escalate Regression
                      </span>
                      <span className="mt-1 text-[11px] text-slate-300">
                        Move to REGRESSION_ESCALATED and immediately re-enable CI blocking.
                      </span>
                    </button>
                  </div>

                  <form
                    className="rounded-lg border border-teal-500/30 bg-teal-500/[0.06] p-3.5 space-y-2.5"
                    onSubmit={(e) => {
                      e.preventDefault();
                      resolveMutation.mutate({
                        recordId: detail.quarantine_record_id,
                        incidentId: detail.id,
                        action: 'link_fix_pr',
                      });
                    }}
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-teal-200">
                      <GitPullRequest className="h-3.5 w-3.5" />
                      Link Fix PR &amp; Start Recovery
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="url"
                        required
                        value={fixPrUrl}
                        onChange={(e) => setFixPrUrl(e.target.value)}
                        placeholder="https://github.com/org/repo/pull/123"
                        data-testid="fix-pr-url-input"
                        className="min-w-[240px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white placeholder:text-slate-500"
                      />
                      <label className="flex items-center gap-1.5 text-[11px] text-slate-300">
                        <input
                          type="checkbox"
                          checked={triggerBurnIn}
                          onChange={(e) => setTriggerBurnIn(e.target.checked)}
                          className="rounded border-slate-600 bg-slate-950 text-teal-500"
                        />
                        Start Burn-In
                      </label>
                      <button
                        type="submit"
                        disabled={resolveMutation.isPending}
                        data-testid="resolve-link-fix-pr-btn"
                        className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-50"
                      >
                        Link Fix PR
                      </button>
                    </div>
                  </form>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs text-slate-300 space-y-1.5">
                  {detail.diagnosis_status === 'RESOLVED' ||
                  detail.diagnosis_status === 'AUTO_ALIASED' ? (
                    <div className="flex items-center gap-2 font-semibold text-emerald-300">
                      <CheckCircle2 className="h-4 w-4" />
                      Incident {detail.diagnosis_status}
                      {detail.resolution_action && (
                        <span className="font-mono text-slate-300">
                          ({detail.resolution_action})
                        </span>
                      )}
                    </div>
                  ) : (
                    <div className="flex items-center gap-2 font-semibold text-amber-300">
                      <AlertTriangle className="h-4 w-4" />
                      Incident {detail.diagnosis_status} (Record is currently{' '}
                      {detail.quarantine_status})
                    </div>
                  )}
                  {detail.resolved_by_actor && (
                    <div className="text-slate-400">
                      Resolved by <code className="font-mono text-slate-200">{detail.resolved_by_actor}</code>
                      {detail.resolved_at && ` at ${new Date(detail.resolved_at).toLocaleString()}`}
                    </div>
                  )}
                  {detail.resolution_notes && (
                    <div className="text-slate-200">Notes: {detail.resolution_notes}</div>
                  )}
                  {safeExternalHttpsUrl(detail.fix_pr_url) && (
                    <div>
                      Fix PR:{' '}
                      <a
                        href={safeExternalHttpsUrl(detail.fix_pr_url)!}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-teal-300 underline"
                      >
                        {detail.fix_pr_url}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
