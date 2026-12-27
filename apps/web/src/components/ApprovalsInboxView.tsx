'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowUpRight,
  Bot,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  ExternalLink,
  FileCode2,
  GitPullRequest,
  History,
  Inbox,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  UserCheck,
  Webhook,
  X,
  XCircle,
} from 'lucide-react';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';

import { ModeBadge, StateBadge } from '@/components/StateBadge';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type {
  ApprovalDecision,
  ApprovalEvidencePayload,
  ApprovalRequest,
  ApprovalRequestType,
  DomainEvent,
  EnforcementMode,
} from '@/lib/types';

const PAGE_SIZE = 25;

interface DecisionDraft {
  notes: string;
  enforcementMode?: EnforcementMode;
}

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

function formatExpiry(expiresAt: string | null): { label: string; expired: boolean } | null {
  if (!expiresAt) return null;
  const expiryMs = new Date(expiresAt).getTime();
  if (Number.isNaN(expiryMs)) return null;
  const diffMs = expiryMs - Date.now();
  if (diffMs <= 0) {
    return { label: 'Expired', expired: true };
  }
  const hours = Math.ceil(diffMs / (1000 * 60 * 60));
  if (hours < 24) {
    return { label: `Expires in ${hours}h`, expired: false };
  }
  const days = Math.ceil(hours / 24);
  return { label: `Expires in ${days}d`, expired: false };
}

function formatTimestamp(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function DecisionBadge({ decision }: { decision: ApprovalDecision }) {
  const styles: Record<ApprovalDecision, string> = {
    PENDING: 'bg-amber-500/20 text-amber-200 ring-amber-400/50',
    APPROVED: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    REJECTED: 'bg-rose-500/15 text-rose-300 ring-rose-500/30',
    EXPIRED: 'bg-slate-700/50 text-slate-300 ring-slate-600/50',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${styles[decision]}`}
    >
      {decision}
    </span>
  );
}

function RequestTypeBadge({ type }: { type: ApprovalRequestType }) {
  const isQuarantine = type === 'QUARANTINE_PROPOSAL';
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${
        isQuarantine
          ? 'bg-sky-500/15 text-sky-200 ring-sky-400/40'
          : 'bg-cyan-500/15 text-cyan-200 ring-cyan-400/40'
      }`}
    >
      {isQuarantine ? 'QUARANTINE PROPOSAL' : 'UNQUARANTINE PROPOSAL'}
    </span>
  );
}

function ActorTypeBadge({ actorType, actorId }: { actorType: string; actorId?: string }) {
  const normalized = (actorType || 'unknown').toLowerCase();
  const isAgent = normalized === 'agent';
  const isUser = normalized === 'user';
  const style = isAgent
    ? 'bg-violet-500/15 text-violet-200 ring-violet-400/40'
    : isUser
      ? 'bg-emerald-500/15 text-emerald-200 ring-emerald-400/40'
      : 'bg-slate-700/50 text-slate-300 ring-slate-600/50';
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${style}`}
      title={actorId || actorType}
    >
      {isAgent ? <Bot className="h-3 w-3" /> : <UserCheck className="h-3 w-3" />}
      <span className="uppercase">{normalized}</span>
      {actorId && (
        <span className="max-w-[160px] truncate font-mono text-[10px] opacity-85">{actorId}</span>
      )}
    </span>
  );
}

function summarizeEventPayload(ev: DomainEvent): string {
  const p = ev.payload ?? {};
  const parts: string[] = [];
  if (typeof p.from_state === 'string' && typeof p.to_state === 'string') {
    parts.push(`${p.from_state} -> ${p.to_state}`);
  }
  if (typeof p.decision === 'string') {
    parts.push(`decision=${p.decision}`);
  }
  if (typeof p.decision_surface === 'string' && p.decision_surface) {
    parts.push(`surface=${p.decision_surface}`);
  }
  if (typeof p.enforcement_mode === 'string' && p.enforcement_mode) {
    parts.push(`mode=${p.enforcement_mode}`);
  }
  if (typeof p.passed_iterations === 'number') {
    parts.push(`burn_in_passed=${p.passed_iterations}`);
  }
  if (typeof p.fix_pr_url === 'string' && p.fix_pr_url) {
    parts.push(`pr=${p.fix_pr_url}`);
  }
  if (typeof p.decision_notes === 'string' && p.decision_notes) {
    parts.push(`"${p.decision_notes}"`);
  } else if (typeof p.reason_summary === 'string' && p.reason_summary) {
    parts.push(`"${p.reason_summary}"`);
  }
  return parts.join(' · ');
}

function EvidenceSection({ approval }: { approval: ApprovalRequest }) {
  const ev: ApprovalEvidencePayload = approval.evidence_payload ?? {};
  const evaluatedPRs = Array.isArray(ev.evaluated_prs) ? ev.evaluated_prs : [];
  const checkedStackFiles = Array.isArray(ev.checked_stack_files) ? ev.checked_stack_files : [];
  const unrelatedPRs = Array.isArray(ev.unrelated_pr_numbers) ? ev.unrelated_pr_numbers : [];
  const safeEvidenceLinks = Array.isArray(ev.evidence_links)
    ? ev.evidence_links
        .map((raw) => safeExternalHttpsUrl(raw))
        .filter((u): u is string => u !== null)
    : [];

  const isQuarantineProposal = approval.request_type === 'QUARANTINE_PROPOSAL';
  const hasOverlapProof = typeof ev.deterministic_overlap === 'boolean' || evaluatedPRs.length > 0;
  const semantic = ev.semantic_check;
  const policySnap = ev.resolved_policy;

  return (
    <section
      data-testid="approval-evidence-panel"
      className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileCode2 className="h-4 w-4 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">
            {isQuarantineProposal
              ? 'PR Diff-Overlap Proof & Proposal Evidence'
              : 'Burn-In Verification Proof'}
          </h3>
        </div>
        {ev.source && (
          <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300 ring-1 ring-slate-700">
            source: {ev.source}
          </span>
        )}
      </div>

      {isQuarantineProposal ? (
        <div className="space-y-4">
          {/* Deterministic PR-Diff Overlap Guardrail Summary */}
          {hasOverlapProof ? (
            <div
              className={`rounded-lg border p-3 ${
                ev.deterministic_overlap === false
                  ? 'border-emerald-500/30 bg-emerald-500/10'
                  : 'border-amber-500/30 bg-amber-500/10'
              }`}
            >
              <div className="flex items-start gap-2.5">
                {ev.deterministic_overlap === false ? (
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                )}
                <div className="space-y-1 text-xs">
                  <div
                    className={`font-semibold ${
                      ev.deterministic_overlap === false ? 'text-emerald-200' : 'text-amber-200'
                    }`}
                  >
                    {ev.deterministic_overlap === false
                      ? 'Deterministic PR-Diff Guardrail Passed: Zero Spec or Stack-Trace File Overlap'
                      : 'Deterministic PR-Diff Guardrail Status'}
                  </div>
                  <p className="text-slate-300">
                    Evaluated{' '}
                    <span className="font-semibold text-white">
                      {unrelatedPRs.length || evaluatedPRs.length}
                    </span>{' '}
                    distinct failing PR(s) with identical Stage 1 failure signature
                    {typeof ev.trigger_pr_number === 'number' && (
                      <>
                        {' '}
                        (trigger PR{' '}
                        <span className="font-mono text-indigo-300">#{ev.trigger_pr_number}</span>
                        {ev.trigger_commit_sha ? (
                          <>
                            {' '}
                            @{' '}
                            <span className="font-mono text-slate-200">
                              {ev.trigger_commit_sha.slice(0, 10)}
                            </span>
                          </>
                        ) : null}
                        )
                      </>
                    )}
                    .
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300">
              <div className="font-medium text-slate-200">Direct Agent / API Proposal</div>
              <p className="mt-1 text-slate-400">
                Submitted directly via{' '}
                <code className="text-indigo-300">{ev.source ?? 'proposal_api'}</code>. Review the
                proposed reason, Stage 1 signature, and any attached evidence links before approving.
              </p>
            </div>
          )}

          {/* Stage 1 Hash & Checked Stack Files */}
          {(ev.structural_hash || ev.primary_structural_hash || checkedStackFiles.length > 0) && (
            <div className="grid gap-3 sm:grid-cols-2">
              {(ev.structural_hash || ev.primary_structural_hash) && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                    Stage 1 Structural Hash
                  </div>
                  <div className="mt-1 truncate font-mono text-xs text-indigo-300">
                    {ev.structural_hash || ev.primary_structural_hash}
                  </div>
                </div>
              )}
              {checkedStackFiles.length > 0 && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                    In-Repo Stack Files Checked Against PR Diffs
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {checkedStackFiles.map((f) => (
                      <span
                        key={f}
                        className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                      >
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Per-PR Evaluated Diff Table */}
          {evaluatedPRs.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">
                Evaluated Pull Request Diffs ({evaluatedPRs.length})
              </div>
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-3 py-2">PR</th>
                      <th className="px-3 py-2">Verified SHA</th>
                      <th className="px-3 py-2">Overlap Guardrail</th>
                      <th className="px-3 py-2">Changed Files Checked</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 bg-slate-900/50">
                    {evaluatedPRs.map((pr) => {
                      const overlapKind =
                        pr.spec_overlap && pr.stack_overlap
                          ? 'spec + stack'
                          : pr.spec_overlap
                            ? 'spec'
                            : 'stack';
                      return (
                        <tr key={`${pr.pr_number}-${pr.verified_commit_sha ?? ''}`}>
                          <td className="whitespace-nowrap px-3 py-2 font-mono font-semibold text-indigo-300">
                            #{pr.pr_number}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">
                            {pr.verified_commit_sha ? pr.verified_commit_sha.slice(0, 10) : '—'}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2">
                            {pr.has_overlap ? (
                              <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[11px] font-medium text-rose-200">
                                Overlap ({overlapKind})
                              </span>
                            ) : pr.diff_error ? (
                              <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[11px] font-medium text-amber-200">
                                {pr.diff_error}
                              </span>
                            ) : pr.empty_diff ? (
                              <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[11px] font-medium text-amber-200">
                                Empty Diff (Excluded)
                              </span>
                            ) : pr.stack_truncated ? (
                              <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[11px] font-medium text-amber-200">
                                Stack Truncated (Excluded)
                              </span>
                            ) : (
                              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] font-medium text-emerald-300">
                                No Overlap
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-300">
                            {pr.checked_files && pr.checked_files.length > 0 ? (
                              <div className="flex flex-wrap gap-1">
                                {pr.checked_files.slice(0, 8).map((cf) => (
                                  <span
                                    key={cf}
                                    className="rounded bg-slate-800/90 px-1.5 py-0.5 text-slate-200"
                                  >
                                    {cf}
                                  </span>
                                ))}
                                {pr.checked_files.length > 8 && (
                                  <span className="text-slate-400">
                                    +{pr.checked_files.length - 8} more
                                  </span>
                                )}
                              </div>
                            ) : (
                              <span className="text-slate-500">None recorded</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Semantic Relevance Judge Summary */}
          {semantic && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <Sparkles className="h-3.5 w-3.5 text-indigo-400" />
                  Semantic Relevance Check
                </div>
                <div className="flex items-center gap-2">
                  {semantic.verdict ? (
                    <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-200">
                      {semantic.verdict}
                    </span>
                  ) : semantic.status ? (
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {semantic.status}
                    </span>
                  ) : null}
                  {typeof semantic.confidence === 'number' && (
                    <span className="font-mono text-[11px] text-slate-300">
                      {Math.round(semantic.confidence * 100)}% conf
                    </span>
                  )}
                  {semantic.model && (
                    <span className="font-mono text-[10px] text-slate-500">{semantic.model}</span>
                  )}
                </div>
              </div>
              {semantic.summary || semantic.reason || semantic.error ? (
                <p className="mt-1.5 text-slate-300">
                  {semantic.summary || semantic.reason || semantic.error}
                </p>
              ) : semantic.status === 'unconfigured' ? (
                <p className="mt-1.5 text-slate-400">
                  Semantic relevance judge not configured — evaluated strictly via the deterministic
                  PR-diff overlap guardrail.
                </p>
              ) : null}
            </div>
          )}

          {/* Agent / MCP Evidence Links (strictly https:// sanitized) */}
          {safeEvidenceLinks.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-300">Attached Evidence Links</div>
              <div className="flex flex-wrap gap-2">
                {safeEvidenceLinks.map((href) => (
                  <a
                    key={href}
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950/80 px-2.5 py-1 text-xs text-indigo-300 hover:border-indigo-500/50 hover:text-indigo-200"
                  >
                    <span className="max-w-[320px] truncate">{href}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        /* UNQUARANTINE_PROPOSAL Burn-In Verification Proof */
        <div className="space-y-3">
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
              <div className="space-y-1 text-xs">
                <div className="font-semibold text-cyan-200">
                  Burn-In Recovery Verification Passed
                </div>
                <p className="text-slate-300">
                  Clean passes:{' '}
                  <span className="font-mono font-semibold text-white">
                    {ev.passed_iterations ?? '—'} / {ev.required_burn_in ?? '—'}
                  </span>{' '}
                  in recovery cycle{' '}
                  <span className="font-mono text-cyan-200">
                    #{ev.recovery_cycle ?? approval.recovery_cycle}
                  </span>
                  . Approving returns this spec to <code className="text-emerald-300">HEALTHY</code>{' '}
                  and re-enables CI blocking.
                </p>
              </div>
            </div>
          </div>
          {ev.rerun_job_id && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
              <span className="text-slate-400">Verified Burn-In Rerun Job ID: </span>
              <span className="font-mono text-slate-200">{ev.rerun_job_id}</span>
            </div>
          )}
        </div>
      )}

      {/* Resolved Policy Snapshot Provenance */}
      {policySnap?.effective && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-slate-200">Resolved Policy Provenance</span>
            {policySnap.config_revision && (
              <span className="font-mono text-[11px] text-slate-400">
                rev: {policySnap.config_revision}
              </span>
            )}
          </div>
          <div className="mt-2 flex flex-wrap gap-2 text-[11px]">
            <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-200">
              mode: {policySnap.effective.default_enforcement_mode}
            </span>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-200">
              burn_in_runs: {policySnap.effective.burn_in_runs}
            </span>
            {typeof policySnap.effective.proposal_ttl_hours === 'number' && (
              <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-200">
                proposal_ttl_hours: {policySnap.effective.proposal_ttl_hours}h
              </span>
            )}
            {typeof policySnap.effective.auto_propose_min_distinct_prs === 'number' && (
              <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-200">
                min_distinct_prs: {policySnap.effective.auto_propose_min_distinct_prs}
              </span>
            )}
            <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
              agents_cannot_self_approve: {String(policySnap.effective.agents_cannot_self_approve)}
            </span>
          </div>
          {policySnap.non_default_keys && policySnap.non_default_keys.length > 0 && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-slate-400">Overrides:</span>
              {policySnap.non_default_keys.map((k) => {
                const prov = policySnap.provenance?.[k];
                return (
                  <span
                    key={k}
                    className="rounded bg-indigo-500/15 px-1.5 py-0.5 font-mono text-indigo-200 ring-1 ring-indigo-500/30"
                  >
                    {k} ({prov?.source ?? 'custom'}
                    {prov?.ref ? `:${prov.ref}` : ''})
                  </span>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Raw Evidence JSON Disclosure */}
      <details className="rounded-lg border border-slate-800/80 bg-slate-950/40 px-3 py-2 text-xs">
        <summary className="cursor-pointer select-none font-medium text-slate-400 hover:text-slate-200">
          Inspect Raw Evidence Payload JSON
        </summary>
        <pre className="mt-2 max-h-64 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
          {JSON.stringify(ev, null, 2)}
        </pre>
      </details>
    </section>
  );
}

export function ApprovalsInboxView({
  initialApprovalId,
  initialRecordId,
}: {
  initialApprovalId?: string;
  initialRecordId?: string;
}) {
  const queryClient = useQueryClient();
  const [scopedRecordId, setScopedRecordId] = useState<string | null>(initialRecordId ?? null);
  const [selectedRepo, setSelectedRepo] = useState<string>('');
  const [decisionFilter, setDecisionFilter] = useState<ApprovalDecision | 'all'>(
    initialApprovalId || initialRecordId ? 'all' : 'PENDING',
  );
  const [typeFilter, setTypeFilter] = useState<ApprovalRequestType | ''>('');
  const [offset, setOffset] = useState<number>(0);
  const [selectedApprovalId, setSelectedApprovalId] = useState<string | null>(
    initialApprovalId ?? null,
  );
  // Scope decision drafts strictly by approval ID so switching proposals never submits one
  // proposal's notes or enforcement mode against a different proposal.
  const [draftsByApproval, setDraftsByApproval] = useState<Record<string, DecisionDraft>>({});
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const filterKey = `${scopedRecordId ?? ''}|${selectedRepo}|${decisionFilter}|${typeFilter}|${offset}`;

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
    queryKey: ['approvals', 'inbox', scopedRecordId ?? '', selectedRepo, decisionFilter, typeFilter, offset],
    queryFn: () =>
      scopedRecordId
        ? platformAPI.listApprovalsByQuarantine(scopedRecordId)
        : platformAPI.listApprovals({
            repo_id: selectedRepo || undefined,
            decision: decisionFilter,
            request_type: typeFilter || undefined,
            limit: PAGE_SIZE + 1,
            offset,
          }),
  });

  const { approvals, hasMore } = useMemo(() => {
    const raw = listData?.items ?? [];
    if (scopedRecordId) {
      const filtered = raw.filter((item) => {
        if (decisionFilter !== 'all' && item.decision !== decisionFilter) return false;
        if (typeFilter && item.request_type !== typeFilter) return false;
        if (selectedRepo && item.repo_id !== selectedRepo) return false;
        return true;
      });
      return { approvals: filtered, hasMore: false };
    }
    const more = raw.length > PAGE_SIZE;
    return { approvals: more ? raw.slice(0, PAGE_SIZE) : raw, hasMore: more };
  }, [listData?.items, scopedRecordId, decisionFilter, typeFilter, selectedRepo]);

  const activeApproval = useMemo(() => {
    if (selectedApprovalId) {
      const match = approvals.find((a) => a.id === selectedApprovalId);
      if (match) return match;
    }
    if (scopedRecordId) {
      const byRec = approvals.find((a) => a.quarantine_record_id === scopedRecordId);
      if (byRec) return byRec;
    }
    return approvals[0] ?? null;
  }, [approvals, selectedApprovalId, scopedRecordId]);

  const activeApprovalId = activeApproval?.id ?? null;
  const activeRecordId = activeApproval?.quarantine_record_id ?? null;

  const currentViewRef = useRef({ activeApprovalId, filterKey });
  useEffect(() => {
    currentViewRef.current = { activeApprovalId, filterKey };
  }, [activeApprovalId, filterKey]);

  const {
    data: quarantineDetail,
    isLoading: detailLoading,
    error: detailError,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['quarantine-detail', activeRecordId],
    queryFn: () => platformAPI.getQuarantine(activeRecordId!),
    enabled: Boolean(activeRecordId),
  });

  // Record-level fallback when deep-linking from Quarantine Queue to a legacy or manually
  // transitioned PROPOSED_* record that has 0 approval_requests rows.
  const {
    data: fallbackRecord,
    refetch: refetchFallbackRecord,
  } = useQuery({
    queryKey: ['quarantine-detail', 'fallback', scopedRecordId],
    queryFn: () => platformAPI.getQuarantine(scopedRecordId!),
    enabled: Boolean(scopedRecordId) && !listLoading && approvals.length === 0,
  });

  const {
    data: recordApprovalsData,
    refetch: refetchRecordApprovals,
  } = useQuery({
    queryKey: ['approvals', 'by-record', activeRecordId],
    queryFn: () => platformAPI.listApprovalsByQuarantine(activeRecordId!),
    enabled: Boolean(activeRecordId),
  });
  const recordApprovals = recordApprovalsData?.items ?? [];

  const {
    data: deliveriesData,
    refetch: refetchDeliveries,
  } = useQuery({
    queryKey: ['agent-deliveries', activeRecordId],
    queryFn: () => platformAPI.listAgentDeliveriesByQuarantine(activeRecordId!),
    enabled: Boolean(activeRecordId),
  });
  const agentDeliveries = deliveriesData?.items ?? [];

  const handleRefresh = () => {
    void refetchList();
    if (activeRecordId) {
      void refetchDetail();
      void refetchRecordApprovals();
      void refetchDeliveries();
    }
    if (scopedRecordId && approvals.length === 0) {
      void refetchFallbackRecord();
    }
    void queryClient.invalidateQueries({ queryKey: ['approvals', 'pending-badge'] });
  };

  const currentDraft: DecisionDraft = (activeApprovalId ? draftsByApproval[activeApprovalId] : undefined) ?? {
    notes: '',
  };
  const effectiveMode: EnforcementMode =
    currentDraft.enforcementMode ?? activeApproval?.enforcement_mode ?? 'soft_fail';

  const updateCurrentDraft = (patch: Partial<DecisionDraft>) => {
    if (!activeApprovalId) return;
    setDraftsByApproval((prev) => ({
      ...prev,
      [activeApprovalId]: {
        ...(prev[activeApprovalId] ?? { notes: '' }),
        ...patch,
      },
    }));
  };

  const decideMutation = useMutation({
    mutationFn: (vars: {
      recordId: string;
      approvalId: string;
      canonicalName: string;
      originFilterKey: string;
      decision: 'approve' | 'reject';
      enforcementMode?: EnforcementMode;
      notes: string;
    }) =>
      platformAPI.decideApprovalRequest(vars.recordId, vars.approvalId, {
        decision: vars.decision,
        enforcement_mode: vars.enforcementMode,
        notes: vars.notes.trim() || undefined,
        surface: 'web',
      }),
    onSuccess: async (resp, vars) => {
      // Clear draft strictly for the decided approval ID
      setDraftsByApproval((prev) => {
        const next = { ...prev };
        delete next[vars.approvalId];
        return next;
      });
      const stillViewingOrigin =
        currentViewRef.current.activeApprovalId === vars.approvalId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingOrigin) {
        setActionError(null);
        setActionSuccess(
          `${vars.canonicalName}: ${resp.approval.request_type === 'QUARANTINE_PROPOSAL' ? 'quarantine' : 'unquarantine'} proposal ${resp.approval.decision.toLowerCase()} — spec is now ${resp.detail.status}.`,
        );
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['approvals'] }),
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['quarantine-detail', vars.recordId] }),
        queryClient.invalidateQueries({ queryKey: ['agent-deliveries', vars.recordId] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
        queryClient.invalidateQueries({ queryKey: ['spec-detail'] }),
        queryClient.invalidateQueries({ queryKey: ['analytics-overview'] }),
      ]);
    },
    onError: async (err, vars) => {
      const stillViewingOrigin =
        currentViewRef.current.activeApprovalId === vars.approvalId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingOrigin) {
        setActionSuccess(null);
        if (err instanceof PlatformAPIError) {
          setActionError(`${err.message}${err.code ? ` (${err.code})` : ''}`);
        } else {
          setActionError(err instanceof Error ? err.message : 'Failed to submit decision');
        }
      }
      // On 409 conflict (already decided, expired TTL, invalid state, budget exceeded),
      // always invalidate cached queries so stale PENDING controls disappear immediately.
      if (err instanceof PlatformAPIError && err.status === 409) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['approvals'] }),
          queryClient.invalidateQueries({ queryKey: ['quarantine-detail', vars.recordId] }),
          queryClient.invalidateQueries({ queryKey: ['approvals', 'by-record', vars.recordId] }),
          queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
          queryClient.invalidateQueries({ queryKey: ['agent-deliveries', vars.recordId] }),
        ]);
      }
    },
  });

  const handleSelectApproval = (id: string) => {
    setSelectedApprovalId(id);
    setActionError(null);
    setActionSuccess(null);
  };

  const handleFilterChange = (
    nextDecision?: ApprovalDecision | 'all',
    nextType?: ApprovalRequestType | '',
    nextRepo?: string,
  ) => {
    if (nextDecision !== undefined) setDecisionFilter(nextDecision);
    if (nextType !== undefined) setTypeFilter(nextType);
    if (nextRepo !== undefined) setSelectedRepo(nextRepo);
    setOffset(0);
    setSelectedApprovalId(null);
    setActionError(null);
    setActionSuccess(null);
  };

  const handleClearRecordScope = () => {
    setScopedRecordId(null);
    setOffset(0);
    setSelectedApprovalId(null);
    setActionError(null);
    setActionSuccess(null);
  };

  const auditEvents = useMemo(() => {
    const events = quarantineDetail?.events ?? [];
    return [...events].sort((a, b) => b.seq - a.seq);
  }, [quarantineDetail?.events]);

  const activeExpiry = activeApproval ? formatExpiry(activeApproval.expires_at) : null;
  const isPendingAndActionable =
    activeApproval?.decision === 'PENDING' && !(activeExpiry?.expired ?? false);

  return (
    <div data-testid="approvals-inbox" className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Inbox className="h-5 w-5 text-indigo-400" />
            <h1 className="text-2xl font-semibold tracking-tight text-white">Approvals Inbox</h1>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Human-in-the-loop governance queue for automated agent quarantine proposals (with PR
            diff-overlap proof) and Burn-In unquarantine approvals. Agents can never self-approve.
          </p>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Scoped Record Banner (when deep-linked via ?record_id=...) */}
      {scopedRecordId && (
        <div
          data-testid="scoped-record-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-100"
        >
          <span>
            Showing approvals scoped to quarantine record{' '}
            <code className="font-mono text-indigo-200">{scopedRecordId}</code>.
          </span>
          <button
            type="button"
            onClick={handleClearRecordScope}
            className="inline-flex items-center gap-1 rounded-md border border-indigo-400/40 bg-slate-950/60 px-2.5 py-1 text-xs font-medium text-indigo-200 hover:bg-indigo-500/20"
          >
            <X className="h-3 w-3" />
            Show all org approvals
          </button>
        </div>
      )}

      {/* Filters Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Decision filter">
          {(['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'all'] as const).map((dec) => {
            const active = decisionFilter === dec;
            const label = dec === 'all' ? 'All' : dec.charAt(0) + dec.slice(1).toLowerCase();
            return (
              <button
                key={dec}
                type="button"
                data-testid={`decision-filter-${dec}`}
                onClick={() => handleFilterChange(dec, undefined, undefined)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'bg-indigo-500/20 text-indigo-200 ring-1 ring-indigo-400/40'
                    : 'text-slate-400 hover:bg-slate-800/80 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="sr-only" htmlFor="approvals-type-filter">
            Request Type
          </label>
          <select
            id="approvals-type-filter"
            data-testid="approvals-type-filter"
            value={typeFilter}
            onChange={(e) =>
              handleFilterChange(undefined, e.target.value as ApprovalRequestType | '', undefined)
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All proposal types</option>
            <option value="QUARANTINE_PROPOSAL">Quarantine Proposals</option>
            <option value="UNQUARANTINE_PROPOSAL">Unquarantine Proposals</option>
          </select>

          <label className="sr-only" htmlFor="approvals-repo-filter">
            Repository
          </label>
          <select
            id="approvals-repo-filter"
            data-testid="approvals-repo-filter"
            value={selectedRepo}
            onChange={(e) => handleFilterChange(undefined, undefined, e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All repositories</option>
            {repos.map((r) => (
              <option key={r.id} value={r.id}>
                {r.github_full_name}
              </option>
            ))}
          </select>
        </div>
      </div>

      {listError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {listError instanceof Error ? listError.message : 'Failed to load approval requests'}
        </div>
      )}

      {/* Persistent Action Feedback Banners (kept outside detail pane so approving the last
          PENDING item never unmounts the confirmation banner or bleeds onto the next item) */}
      {actionError && (
        <div
          data-testid="approval-action-error"
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200"
        >
          {actionError}
        </div>
      )}
      {actionSuccess && (
        <div
          data-testid="approval-action-success"
          role="status"
          className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs text-emerald-200"
        >
          {actionSuccess}
        </div>
      )}

      {/* Master-Detail Grid */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Queue Column */}
        <div className="space-y-3 lg:col-span-5">
          <div
            data-testid="approvals-list"
            className="divide-y divide-slate-800/90 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60"
          >
            {listLoading ? (
              <div className="p-8 text-center text-sm text-slate-400">
                Loading approval requests...
              </div>
            ) : approvals.length === 0 ? (
              <div className="p-8 text-center">
                <CheckCircle2 className="mx-auto h-8 w-8 text-slate-600" />
                <div className="mt-2 text-sm font-medium text-slate-200">
                  No approval requests match your filters
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  {decisionFilter === 'PENDING'
                    ? 'All caught up! New agent quarantine proposals and Burn-In unquarantine requests will appear here.'
                    : 'Try switching decision status or repository filters.'}
                </p>
              </div>
            ) : (
              approvals.map((item) => {
                const isSelected = item.id === activeApprovalId;
                const exp = formatExpiry(item.expires_at);
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`approval-row-${item.id}`}
                    onClick={() => handleSelectApproval(item.id)}
                    className={`w-full p-4 text-left transition ${
                      isSelected
                        ? 'bg-indigo-500/10 ring-1 ring-inset ring-indigo-400/40'
                        : 'hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <RequestTypeBadge type={item.request_type} />
                      <DecisionBadge decision={item.decision} />
                    </div>
                    <div className="mt-2 font-medium text-white">{item.canonical_name}</div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                      {item.repo_github_full_name} · {item.file_path} ({item.variant_key})
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <ActorTypeBadge
                        actorType={item.proposed_by_actor_type}
                        actorId={item.proposed_by_actor}
                      />
                      {item.decision === 'PENDING' && exp ? (
                        <span
                          className={`inline-flex items-center gap-1 ${
                            exp.expired ? 'text-rose-300' : 'text-amber-300'
                          }`}
                        >
                          <Clock className="h-3 w-3" />
                          {exp.label}
                        </span>
                      ) : item.decided_by_user ? (
                        <span className="text-slate-400">
                          by{' '}
                          <span className="font-mono text-slate-200">{item.decided_by_user}</span>
                        </span>
                      ) : (
                        <span className="text-slate-500">
                          {new Date(item.created_at).toLocaleDateString()}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {/* Pagination */}
          {!scopedRecordId && (offset > 0 || hasMore) && (
            <div className="flex items-center justify-between text-xs text-slate-400">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => {
                  setOffset((prev) => Math.max(0, prev - PAGE_SIZE));
                  setSelectedApprovalId(null);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </button>
              <span>
                {approvals.length > 0
                  ? `Showing ${offset + 1}–${offset + approvals.length}`
                  : `Page ${Math.floor(offset / PAGE_SIZE) + 1} (empty)`}
              </span>
              <button
                type="button"
                disabled={!hasMore}
                onClick={() => {
                  setOffset((prev) => prev + PAGE_SIZE);
                  setSelectedApprovalId(null);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>

        {/* Right Detail & Audit Column */}
        <div className="space-y-4 lg:col-span-7">
          {!activeApproval ? (
            fallbackRecord ? (
              <div
                data-testid="approval-record-fallback"
                className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <StateBadge state={fallbackRecord.status} />
                  <ModeBadge mode={fallbackRecord.enforcement_mode} />
                </div>
                <h2 className="text-base font-semibold text-white">
                  {fallbackRecord.canonical_name}
                </h2>
                <p className="text-slate-400">
                  No structured approval request rows match the active filter for this quarantine
                  record. You can inspect its full failure timeline and transition controls on the
                  Spec Detail page.
                </p>
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <Link
                    href={`/specs/${encodeURIComponent(fallbackRecord.test_spec_id)}`}
                    className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                  >
                    Open Spec Detail
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </Link>
                  <button
                    type="button"
                    onClick={handleClearRecordScope}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Show All Org Approvals
                  </button>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
                Select an approval request from the inbox to inspect PR diff-overlap proof, policy
                provenance, and human/agent audit history.
              </div>
            )
          ) : (
            <div data-testid="approval-detail-panel" className="space-y-4">
              {/* Summary Card */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <RequestTypeBadge type={activeApproval.request_type} />
                      <DecisionBadge decision={activeApproval.decision} />
                      <StateBadge state={activeApproval.quarantine_status} />
                      <ModeBadge mode={activeApproval.enforcement_mode} />
                    </div>
                    <h2 className="text-lg font-semibold text-white">
                      {activeApproval.canonical_name}
                    </h2>
                    <div className="font-mono text-xs text-slate-400">
                      {activeApproval.repo_github_full_name} · {activeApproval.suite} ·{' '}
                      {activeApproval.file_path} · {activeApproval.variant_key}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/specs/${encodeURIComponent(activeApproval.test_spec_id)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-500/50 hover:text-indigo-200"
                    >
                      Spec Detail
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Link>
                    <Link
                      href={`/drift?record_id=${encodeURIComponent(activeApproval.quarantine_record_id)}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-500/50 hover:text-indigo-200"
                    >
                      Drift History
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>
                </div>

                <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-slate-400">Proposed by:</span>
                      <ActorTypeBadge
                        actorType={activeApproval.proposed_by_actor_type}
                        actorId={activeApproval.proposed_by_actor}
                      />
                    </div>
                    <span className="text-slate-400">
                      Created {formatTimestamp(activeApproval.created_at)}
                    </span>
                  </div>
                  {activeApproval.reason_summary && (
                    <p className="mt-2 text-slate-200">{activeApproval.reason_summary}</p>
                  )}
                  <div className="mt-2 flex flex-wrap gap-4 text-[11px] text-slate-400">
                    <span>
                      Owner:{' '}
                      <span className="text-slate-200">
                        {activeApproval.owner_handle || 'Unassigned'}
                      </span>
                    </span>
                    {activeApproval.owner_team && (
                      <span>
                        Team: <span className="text-slate-200">{activeApproval.owner_team}</span>
                      </span>
                    )}
                    <span>
                      Recovery cycle:{' '}
                      <span className="font-mono text-slate-200">
                        #{activeApproval.recovery_cycle}
                      </span>
                    </span>
                  </div>
                </div>

                {/* Resolved Decision Summary (when not PENDING) */}
                {activeApproval.decision !== 'PENDING' && (
                  <div
                    data-testid="approval-resolved-banner"
                    className={`mt-4 rounded-lg border p-3 text-xs ${
                      activeApproval.decision === 'APPROVED'
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-100'
                        : activeApproval.decision === 'REJECTED'
                          ? 'border-rose-500/30 bg-rose-500/10 text-rose-100'
                          : 'border-slate-700 bg-slate-800/60 text-slate-200'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                      <span>
                        Decision: {activeApproval.decision}
                        {activeApproval.decision_surface
                          ? ` via ${activeApproval.decision_surface}`
                          : ''}
                      </span>
                      <span className="font-normal opacity-80">
                        {formatTimestamp(activeApproval.decided_at)}
                      </span>
                    </div>
                    {activeApproval.decided_by_user && (
                      <div className="mt-1">
                        Decided by human:{' '}
                        <span className="font-mono">{activeApproval.decided_by_user}</span>
                      </div>
                    )}
                    {activeApproval.decision_notes && (
                      <div className="mt-1 opacity-90">Notes: {activeApproval.decision_notes}</div>
                    )}
                  </div>
                )}
              </div>

              {/* Human Decision Action Controls */}
              {activeApproval.decision === 'PENDING' && (
                <section
                  data-testid="approval-decision-panel"
                  className="space-y-3 rounded-xl border border-indigo-500/30 bg-slate-900/80 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <UserCheck className="h-4 w-4 text-emerald-400" />
                      <h3 className="text-sm font-semibold text-white">Human Approval Decision</h3>
                    </div>
                    {activeExpiry && (
                      <span
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ${
                          activeExpiry.expired
                            ? 'bg-rose-500/20 text-rose-200'
                            : 'bg-amber-500/15 text-amber-200'
                        }`}
                      >
                        <Clock className="h-3 w-3" />
                        {activeExpiry.label}
                      </span>
                    )}
                  </div>

                  {activeExpiry?.expired ? (
                    <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                      This proposal passed its TTL ({formatTimestamp(activeApproval.expires_at)})
                      and can no longer be approved.{' '}
                      {activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                        ? 'The periodic proposal expiry sweep will return the spec to HEALTHY.'
                        : 'Trigger a fresh Burn-In verification run to propose unquarantine again.'}
                    </div>
                  ) : (
                    <>
                      <div className="grid gap-3 sm:grid-cols-2">
                        {activeApproval.request_type === 'QUARANTINE_PROPOSAL' && (
                          <div>
                            <label
                              htmlFor="approval-mode-select"
                              className="block text-xs font-medium text-slate-300"
                            >
                              Enforcement Mode on Approval
                            </label>
                            <select
                              id="approval-mode-select"
                              data-testid="approval-mode-select"
                              value={effectiveMode}
                              onChange={(e) =>
                                updateCurrentDraft({
                                  enforcementMode: e.target.value as EnforcementMode,
                                })
                              }
                              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                            >
                              <option value="soft_fail">
                                soft_fail (mask PR failure, keep passive drift signal)
                              </option>
                              <option value="skip">
                                skip (exclude via manifest, rely on Heartbeat reruns)
                              </option>
                            </select>
                          </div>
                        )}
                        <div
                          className={
                            activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                              ? ''
                              : 'sm:col-span-2'
                          }
                        >
                          <label
                            htmlFor="approval-notes-input"
                            className="block text-xs font-medium text-slate-300"
                          >
                            Decision Notes (recorded in immutable audit trail)
                          </label>
                          <input
                            id="approval-notes-input"
                            data-testid="approval-notes-input"
                            type="text"
                            value={currentDraft.notes}
                            onChange={(e) => updateCurrentDraft({ notes: e.target.value })}
                            placeholder={
                              activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                                ? 'e.g. Verified zero PR diff overlap; approving soft_fail quarantine'
                                : 'e.g. Verified Burn-In stability; returning spec to CI blocking'
                            }
                            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                          />
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-3 pt-1">
                        <button
                          type="button"
                          data-testid="approve-proposal-btn"
                          disabled={decideMutation.isPending || !isPendingAndActionable}
                          onClick={() =>
                            decideMutation.mutate({
                              recordId: activeApproval.quarantine_record_id,
                              approvalId: activeApproval.id,
                              canonicalName: activeApproval.canonical_name,
                              originFilterKey: filterKey,
                              decision: 'approve',
                              enforcementMode:
                                activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                                  ? effectiveMode
                                  : undefined,
                              notes: currentDraft.notes,
                            })
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                            ? `Approve Quarantine (${effectiveMode})`
                            : 'Approve Unquarantine (Return to HEALTHY)'}
                        </button>
                        <button
                          type="button"
                          data-testid="reject-proposal-btn"
                          disabled={decideMutation.isPending || !isPendingAndActionable}
                          onClick={() =>
                            decideMutation.mutate({
                              recordId: activeApproval.quarantine_record_id,
                              approvalId: activeApproval.id,
                              canonicalName: activeApproval.canonical_name,
                              originFilterKey: filterKey,
                              decision: 'reject',
                              notes: currentDraft.notes,
                            })
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          Reject Proposal
                        </button>
                      </div>
                    </>
                  )}
                </section>
              )}

              {/* Evidence & PR Diff-Overlap Proof */}
              <EvidenceSection approval={activeApproval} />

              {/* Human & Agent Audit Trail */}
              <section
                data-testid="approval-audit-trail"
                className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-indigo-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Human &amp; Agent Audit Trail
                    </h3>
                  </div>
                  <span className="text-[11px] text-slate-400">
                    {auditEvents.length} domain event{auditEvents.length === 1 ? '' : 's'}
                  </span>
                </div>

                {detailLoading ? (
                  <div className="text-xs text-slate-400">Loading audit timeline...</div>
                ) : detailError ? (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                    Failed to load audit events:{' '}
                    {detailError instanceof Error ? detailError.message : 'Unknown error'}
                  </div>
                ) : auditEvents.length === 0 ? (
                  <div className="text-xs text-slate-500">No domain events recorded yet.</div>
                ) : (
                  <ol className="space-y-2.5">
                    {auditEvents.map((ev) => {
                      const summary = summarizeEventPayload(ev);
                      return (
                        <li
                          key={ev.event_id}
                          className="rounded-lg border border-slate-800/90 bg-slate-950/60 p-3 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono font-semibold text-indigo-300">
                                {ev.event_type}
                              </span>
                              <ActorTypeBadge actorType={ev.actor_type} actorId={ev.actor_id} />
                            </div>
                            <span className="text-[11px] text-slate-500">
                              {formatTimestamp(ev.occurred_at)}
                            </span>
                          </div>
                          {summary && <div className="mt-1.5 text-slate-300">{summary}</div>}
                        </li>
                      );
                    })}
                  </ol>
                )}

                {/* Record Approval History (when multiple proposals exist on same record) */}
                {recordApprovals.length > 1 && (
                  <div className="space-y-2 border-t border-slate-800 pt-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                      <GitPullRequest className="h-3.5 w-3.5 text-slate-400" />
                      All Approval Requests on This Record ({recordApprovals.length})
                    </div>
                    <div className="space-y-1.5">
                      {recordApprovals.map((ar) => (
                        <div
                          key={ar.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <RequestTypeBadge type={ar.request_type} />
                            <DecisionBadge decision={ar.decision} />
                            <ActorTypeBadge
                              actorType={ar.proposed_by_actor_type}
                              actorId={ar.proposed_by_actor}
                            />
                          </div>
                          <span className="text-[11px] text-slate-400">
                            {ar.decided_by_user
                              ? `Decided by ${ar.decided_by_user} (${ar.decision_surface})`
                              : formatTimestamp(ar.created_at)}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Outbound Agent Webhook Deliveries */}
                {agentDeliveries.length > 0 && (
                  <div className="space-y-2 border-t border-slate-800 pt-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                      <Webhook className="h-3.5 w-3.5 text-violet-400" />
                      Outbound Agent Webhook Dispatches ({agentDeliveries.length})
                    </div>
                    <div className="space-y-1.5">
                      {agentDeliveries.map((d) => (
                        <div
                          key={d.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs"
                        >
                          <div className="space-y-0.5">
                            <div className="font-medium text-slate-200">
                              {d.webhook_name}{' '}
                              <span className="font-mono text-[11px] text-indigo-300">
                                ({d.event_type})
                              </span>
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {d.endpoint_url} · triggered by {d.triggered_by_actor}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 text-[11px]">
                            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-200">
                              {d.status}
                              {d.http_status ? ` (${d.http_status})` : ''}
                            </span>
                            <span className="text-slate-500">
                              {d.attempt_count} attempt{d.attempt_count === 1 ? '' : 's'}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
