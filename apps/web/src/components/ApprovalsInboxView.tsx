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
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  UserCheck,
  Webhook,
  X,
  XCircle,
} from 'lucide-react';
import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { LifecycleStepper } from '@/components/LifecycleStepper';
import { isReversibleAutonomyRecord, ModeBadge, StateBadge } from '@/components/StateBadge';
import { Badge, Button, EmptyState, Kbd, PageHeader, Panel, PanelBody, PanelHeader } from '@/components/ui';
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

function isInteractiveControl(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return Boolean(target.closest('button, a, [role="button"], [role="menuitem"], summary'));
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
  const tone =
    decision === 'PENDING'
      ? 'warning'
      : decision === 'APPROVED'
        ? 'success'
        : decision === 'REJECTED'
          ? 'danger'
          : 'neutral';
  return (
    <Badge tone={tone} dot>
      {decision}
    </Badge>
  );
}

function RequestTypeBadge({ type }: { type: ApprovalRequestType }) {
  const isQuarantine = type === 'QUARANTINE_PROPOSAL';
  return (
    <Badge tone={isQuarantine ? 'info' : 'brand'}>
      {isQuarantine ? 'QUARANTINE PROPOSAL' : 'UNQUARANTINE PROPOSAL'}
    </Badge>
  );
}

function ActorTypeBadge({ actorType, actorId }: { actorType: string; actorId?: string }) {
  const normalized = (actorType || 'unknown').toLowerCase();
  const isAgent = normalized === 'agent';
  const isUser = normalized === 'user';
  const tone = isAgent ? 'violet' : isUser ? 'success' : 'neutral';
  return (
    <Badge tone={tone} className="max-w-full">
      {isAgent ? <Bot className="h-3 w-3 shrink-0" /> : <UserCheck className="h-3 w-3 shrink-0" />}
      <span className="uppercase">{normalized}</span>
      {actorId && (
        <span className="max-w-[140px] truncate font-mono text-[10px] opacity-80" title={actorId}>
          {actorId}
        </span>
      )}
    </Badge>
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

  const passedCount = typeof ev.passed_iterations === 'number' ? ev.passed_iterations : 0;
  const requiredCount = typeof ev.required_burn_in === 'number' ? ev.required_burn_in : 0;
  const burnInPct =
    requiredCount > 0 ? Math.min(100, Math.round((passedCount / requiredCount) * 100)) : 100;

  return (
    <Panel data-testid="approval-evidence-panel">
      <PanelHeader
        title={
          <span className="inline-flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-brand" />
            {isQuarantineProposal
              ? 'PR Diff-Overlap Proof & Proposal Evidence'
              : 'Burn-In Verification Proof'}
          </span>
        }
        actions={
          ev.source ? (
            <Badge tone="neutral" className="font-mono">
              source: {ev.source}
            </Badge>
          ) : null
        }
      />
      <PanelBody className="space-y-4">
        {isQuarantineProposal ? (
          <div className="space-y-4">
            {/* Deterministic PR-Diff Overlap Guardrail Summary + Visual Zero-Overlap Proof Strip */}
            {hasOverlapProof ? (
              <div className="space-y-3">
                <div
                  style={
                    ev.deterministic_overlap === false
                      ? {
                          backgroundColor: 'var(--status-healthy-bg)',
                          borderColor: 'var(--status-healthy-border)',
                        }
                      : {
                          backgroundColor: 'var(--status-drift-bg)',
                          borderColor: 'var(--status-drift-border)',
                        }
                  }
                  className="rounded-lg border p-3.5"
                >
                  <div className="flex items-start gap-2.5">
                    {ev.deterministic_overlap === false ? (
                      <ShieldCheck
                        className="mt-0.5 h-4 w-4 shrink-0"
                        style={{ color: 'var(--status-healthy-ink)' }}
                      />
                    ) : (
                      <AlertTriangle
                        className="mt-0.5 h-4 w-4 shrink-0"
                        style={{ color: 'var(--status-drift-ink)' }}
                      />
                    )}
                    <div className="space-y-1 text-xs">
                      <div
                        className="font-semibold"
                        style={{
                          color:
                            ev.deterministic_overlap === false
                              ? 'var(--status-healthy-ink)'
                              : 'var(--status-drift-ink)',
                        }}
                      >
                        {ev.deterministic_overlap === false
                          ? 'Deterministic PR-Diff Guardrail Passed — Zero Spec or Stack-Trace File Overlap'
                          : 'Deterministic PR-Diff Guardrail Status'}
                      </div>
                      <p className="text-ink-secondary">
                        Evaluated{' '}
                        <strong className="font-semibold text-ink tabular-nums">
                          {unrelatedPRs.length || evaluatedPRs.length}
                        </strong>{' '}
                        distinct failing PR(s) with identical Stage 1 failure signature
                        {typeof ev.trigger_pr_number === 'number' && (
                          <>
                            {' '}
                            (trigger PR{' '}
                            <span className="font-mono font-medium text-brand-ink">
                              #{ev.trigger_pr_number}
                            </span>
                            {ev.trigger_commit_sha ? (
                              <>
                                {' '}
                                @{' '}
                                <span className="font-mono text-ink">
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

                {/* Visual Zero-Overlap Proof Strip */}
                {evaluatedPRs.length > 0 && (
                  <div
                    data-testid="zero-overlap-proof-strip"
                    className="flex flex-wrap items-center gap-2"
                  >
                    {evaluatedPRs.map((pr) => {
                      const clean =
                        !pr.has_overlap && !pr.diff_error && !pr.empty_diff && !pr.stack_truncated;
                      const firstFile = pr.checked_files?.[0];
                      const extraCount =
                        pr.checked_files && pr.checked_files.length > 1
                          ? pr.checked_files.length - 1
                          : 0;
                      return (
                        <div
                          key={`chip-${pr.pr_number}-${pr.verified_commit_sha ?? ''}`}
                          style={
                            clean
                              ? {
                                  backgroundColor: 'var(--status-healthy-bg)',
                                  borderColor: 'var(--status-healthy-border)',
                                  color: 'var(--status-healthy-ink)',
                                }
                              : {
                                  backgroundColor: 'var(--status-regression-bg)',
                                  borderColor: 'var(--status-regression-border)',
                                  color: 'var(--status-regression-ink)',
                                }
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium tabular-nums"
                        >
                          {clean ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                          ) : (
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                          )}
                          <span className="font-mono font-semibold">PR #{pr.pr_number}</span>
                          {pr.verified_commit_sha && (
                            <span className="font-mono opacity-80">
                              {pr.verified_commit_sha.slice(0, 7)}
                            </span>
                          )}
                          {firstFile && (
                            <span className="max-w-[180px] truncate font-mono opacity-90">
                              · {firstFile}
                              {extraCount > 0 ? ` +${extraCount}` : ''}
                            </span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-lg border border-hairline bg-surface-subtle/60 p-3.5 text-xs text-ink-secondary">
                <div className="font-semibold text-ink">Direct Agent / API Proposal</div>
                <p className="mt-1">
                  Submitted directly via{' '}
                  <code className="font-mono text-brand-ink">{ev.source ?? 'proposal_api'}</code>.
                  Review the proposed reason, Stage 1 signature, and any attached evidence links
                  before approving.
                </p>
              </div>
            )}

            {/* Stage 1 Hash & Checked Stack Files */}
            {(ev.structural_hash || ev.primary_structural_hash || checkedStackFiles.length > 0) && (
              <div className="grid gap-3 sm:grid-cols-2">
                {(ev.structural_hash || ev.primary_structural_hash) && (
                  <div className="rounded-lg border border-hairline bg-surface-subtle/50 p-3">
                    <div className="text-[10.5px] font-medium uppercase tracking-wider text-ink-muted">
                      Stage 1 Structural Hash
                    </div>
                    <div className="mt-1 truncate font-mono text-xs text-brand-ink">
                      {ev.structural_hash || ev.primary_structural_hash}
                    </div>
                  </div>
                )}
                {checkedStackFiles.length > 0 && (
                  <div className="rounded-lg border border-hairline bg-surface-subtle/50 p-3">
                    <div className="text-[10.5px] font-medium uppercase tracking-wider text-ink-muted">
                      In-Repo Stack Files Checked
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {checkedStackFiles.map((f) => (
                        <span
                          key={f}
                          className="rounded border border-hairline bg-surface px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Detailed Per-PR Evaluated Diff Table (progressive disclosure when >0) */}
            {evaluatedPRs.length > 0 && (
              <details className="rounded-lg border border-hairline bg-surface-subtle/40 px-3.5 py-2.5 text-xs">
                <summary className="cursor-pointer select-none font-medium text-ink-secondary hover:text-ink">
                  Detailed PR Diff Breakdown ({evaluatedPRs.length} evaluated)
                </summary>
                <div className="mt-2.5 overflow-x-auto rounded-lg border border-hairline bg-surface">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-hairline bg-surface-subtle text-[10.5px] uppercase tracking-wider text-ink-muted">
                      <tr>
                        <th className="px-3 py-2">PR</th>
                        <th className="px-3 py-2">Verified SHA</th>
                        <th className="px-3 py-2">Guardrail</th>
                        <th className="px-3 py-2">Changed Files Checked</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hairline">
                      {evaluatedPRs.map((pr) => {
                        const overlapKind =
                          pr.spec_overlap && pr.stack_overlap
                            ? 'spec + stack'
                            : pr.spec_overlap
                              ? 'spec'
                              : 'stack';
                        return (
                          <tr key={`${pr.pr_number}-${pr.verified_commit_sha ?? ''}`}>
                            <td className="whitespace-nowrap px-3 py-2 font-mono font-semibold text-brand-ink">
                              #{pr.pr_number}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2 font-mono text-ink-secondary">
                              {pr.verified_commit_sha ? pr.verified_commit_sha.slice(0, 10) : '—'}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2">
                              {pr.has_overlap ? (
                                <Badge tone="danger">Overlap ({overlapKind})</Badge>
                              ) : pr.diff_error ? (
                                <Badge tone="warning">{pr.diff_error}</Badge>
                              ) : pr.empty_diff ? (
                                <Badge tone="warning">Empty Diff</Badge>
                              ) : pr.stack_truncated ? (
                                <Badge tone="warning">Stack Truncated</Badge>
                              ) : (
                                <Badge tone="success">No Overlap</Badge>
                              )}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-ink-secondary">
                              {pr.checked_files && pr.checked_files.length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {pr.checked_files.slice(0, 8).map((cf) => (
                                    <span
                                      key={cf}
                                      className="rounded border border-hairline bg-surface-subtle px-1.5 py-0.5 text-ink"
                                    >
                                      {cf}
                                    </span>
                                  ))}
                                  {pr.checked_files.length > 8 && (
                                    <span className="text-ink-muted">
                                      +{pr.checked_files.length - 8} more
                                    </span>
                                  )}
                                </div>
                              ) : (
                                <span className="text-ink-faint">None recorded</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </details>
            )}

            {/* Semantic Relevance Judge Summary */}
            {semantic && (
              <div className="rounded-lg border border-hairline bg-surface-subtle/50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-ink">
                    <Sparkles className="h-3.5 w-3.5 text-brand" />
                    Semantic Relevance Check
                  </div>
                  <div className="flex items-center gap-2 tabular-nums">
                    {semantic.verdict ? (
                      <Badge tone="brand" className="font-mono">
                        {semantic.verdict}
                      </Badge>
                    ) : semantic.status ? (
                      <Badge tone="neutral" className="font-mono">
                        {semantic.status}
                      </Badge>
                    ) : null}
                    {typeof semantic.confidence === 'number' && (
                      <span className="font-mono text-[11px] text-ink-secondary">
                        {Math.round(semantic.confidence * 100)}% conf
                      </span>
                    )}
                    {semantic.model && (
                      <span className="font-mono text-[10px] text-ink-faint">{semantic.model}</span>
                    )}
                  </div>
                </div>
                {semantic.summary || semantic.reason || semantic.error ? (
                  <p className="mt-1.5 text-ink-secondary">
                    {semantic.summary || semantic.reason || semantic.error}
                  </p>
                ) : semantic.status === 'unconfigured' ? (
                  <p className="mt-1.5 text-ink-muted">
                    Semantic judge unconfigured — evaluated strictly via the deterministic PR-diff
                    overlap guardrail.
                  </p>
                ) : null}
              </div>
            )}

            {/* Agent / MCP Evidence Links (strictly https:// sanitized) */}
            {safeEvidenceLinks.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-ink-secondary">Attached Evidence Links</div>
                <div className="flex flex-wrap gap-2">
                  {safeEvidenceLinks.map((href) => (
                    <a
                      key={href}
                      href={href}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 py-1 text-xs text-brand hover:border-brand-border hover:bg-brand-subtle"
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
          /* Visual Burn-In Proof Bar for UNQUARANTINE_PROPOSAL */
          <div
            data-testid="burnin-proof-bar"
            style={{
              backgroundColor: 'var(--status-unquarantine-bg)',
              borderColor: 'var(--status-unquarantine-border)',
            }}
            className="space-y-3 rounded-lg border p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                <CheckCircle2
                  className="h-4 w-4 shrink-0"
                  style={{ color: 'var(--status-unquarantine-ink)' }}
                />
                Burn-In Recovery Verification Passed
              </div>
              <span className="font-mono text-xs font-semibold text-ink tabular-nums">
                {ev.passed_iterations ?? '—'} / {ev.required_burn_in ?? '—'} clean passes · Cycle #
                {ev.recovery_cycle ?? approval.recovery_cycle}
              </span>
            </div>

            <div className="h-2 w-full overflow-hidden rounded-full bg-surface">
              <div
                style={{
                  width: `${burnInPct}%`,
                  backgroundColor: 'var(--status-unquarantine-dot)',
                }}
                className="h-full rounded-full transition-all"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-secondary">
              <span>
                Approving restores <strong className="text-ink">HEALTHY</strong> status and
                re-enables CI merge blocking.
              </span>
              {ev.rerun_job_id && (
                <Link
                  href={`/specs/${encodeURIComponent(approval.test_spec_id)}`}
                  className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-brand hover:underline"
                >
                  Rerun {ev.rerun_job_id.slice(0, 8)}
                  <ArrowUpRight className="h-3 w-3" />
                </Link>
              )}
            </div>
          </div>
        )}

        {/* Resolved Policy Provenance */}
        {policySnap?.effective && (
          <div className="rounded-lg border border-hairline bg-surface-subtle/50 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">Resolved Policy Provenance</span>
              {policySnap.config_revision && (
                <span className="font-mono text-[11px] text-ink-muted">
                  rev: {policySnap.config_revision}
                </span>
              )}
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
              <Badge tone="neutral" className="font-mono">
                mode: {policySnap.effective.default_enforcement_mode}
              </Badge>
              <Badge tone="neutral" className="font-mono">
                burn_in_runs: {policySnap.effective.burn_in_runs}
              </Badge>
              {typeof policySnap.effective.proposal_ttl_hours === 'number' && (
                <Badge tone="neutral" className="font-mono">
                  ttl: {policySnap.effective.proposal_ttl_hours}h
                </Badge>
              )}
              <Badge tone="success" className="font-mono">
                agents_cannot_self_approve: {String(policySnap.effective.agents_cannot_self_approve)}
              </Badge>
            </div>
            {policySnap.non_default_keys && policySnap.non_default_keys.length > 0 && (
              <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="text-ink-muted">Overrides:</span>
                {policySnap.non_default_keys.map((k) => {
                  const prov = policySnap.provenance?.[k];
                  return (
                    <Badge key={k} tone="brand" className="font-mono">
                      {k} ({prov?.source ?? 'custom'}
                      {prov?.ref ? `:${prov.ref}` : ''})
                    </Badge>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Progressive disclosure for raw evidence JSON */}
        <details className="rounded-lg border border-hairline bg-surface-subtle/40 px-3 py-2 text-xs">
          <summary className="cursor-pointer select-none font-medium text-ink-muted hover:text-ink">
            Inspect Raw Evidence Payload JSON
          </summary>
          <pre className="mt-2 max-h-64 overflow-auto rounded-md border border-hairline bg-surface p-2.5 font-mono text-[11px] text-ink-secondary">
            {JSON.stringify(ev, null, 2)}
          </pre>
        </details>
      </PanelBody>
    </Panel>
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
  const [draftsByApproval, setDraftsByApproval] = useState<Record<string, DecisionDraft>>({});
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const filterKey = `${scopedRecordId ?? ''}|${selectedRepo}|${decisionFilter}|${typeFilter}|${offset}`;

  const { data: reposData } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  // Active policy-engine auto-quarantines eligible for 1-Click Undo / Human Override.
  const { data: activeAutoQuarantinesData, refetch: refetchAutoQuarantines } = useQuery({
    queryKey: ['quarantines', 'auto-undo-banner', selectedRepo],
    queryFn: () =>
      platformAPI.listQuarantines({
        repo_id: selectedRepo || undefined,
        active_only: true,
      }),
  });

  const reversibleAutoRecords = useMemo(() => {
    const all = activeAutoQuarantinesData?.items ?? [];
    return all.filter((rec) => isReversibleAutonomyRecord(rec));
  }, [activeAutoQuarantinesData?.items]);

  const {
    data: listData,
    isLoading: listLoading,
    error: listError,
    refetch: refetchList,
  } = useQuery({
    queryKey: [
      'approvals',
      'inbox',
      scopedRecordId ?? '',
      selectedRepo,
      decisionFilter,
      typeFilter,
      offset,
    ],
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

  const { data: fallbackRecord, refetch: refetchFallbackRecord } = useQuery({
    queryKey: ['quarantine-detail', 'fallback', scopedRecordId],
    queryFn: () => platformAPI.getQuarantine(scopedRecordId!),
    enabled: Boolean(scopedRecordId) && !listLoading && approvals.length === 0,
  });

  const { data: recordApprovalsData, refetch: refetchRecordApprovals } = useQuery({
    queryKey: ['approvals', 'by-record', activeRecordId],
    queryFn: () => platformAPI.listApprovalsByQuarantine(activeRecordId!),
    enabled: Boolean(activeRecordId),
  });
  const recordApprovals = recordApprovalsData?.items ?? [];

  const { data: deliveriesData, refetch: refetchDeliveries } = useQuery({
    queryKey: ['agent-deliveries', activeRecordId],
    queryFn: () => platformAPI.listAgentDeliveriesByQuarantine(activeRecordId!),
    enabled: Boolean(activeRecordId),
  });
  const agentDeliveries = deliveriesData?.items ?? [];

  const handleRefresh = () => {
    void refetchList();
    void refetchAutoQuarantines();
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

  const currentDraft: DecisionDraft = (activeApprovalId
    ? draftsByApproval[activeApprovalId]
    : undefined) ?? {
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
        queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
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

  const revertMutation = useMutation({
    mutationFn: (vars: {
      recordId: string;
      canonicalName: string;
      originApprovalId: string | null;
      originFilterKey: string;
    }) =>
      platformAPI.revertQuarantine(vars.recordId, {
        reason: 'Reverted via Approvals Inbox 1-click Undo',
        surface: 'web',
      }),
    onSuccess: async (res, vars) => {
      queryClient.setQueryData(['quarantine-detail', vars.recordId], res.detail);
      const stillViewingOrigin =
        currentViewRef.current.activeApprovalId === vars.originApprovalId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingOrigin) {
        setActionError(null);
        setActionSuccess(
          `Reverted automated quarantine for ${vars.canonicalName} back to ${res.detail.status}. Re-proposal cooldown active.`,
        );
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
        queryClient.invalidateQueries({ queryKey: ['quarantine-detail', vars.recordId] }),
        queryClient.invalidateQueries({
          queryKey: ['quarantine-detail', 'fallback', vars.recordId],
        }),
        queryClient.invalidateQueries({ queryKey: ['approvals'] }),
        queryClient.invalidateQueries({ queryKey: ['specs'] }),
        queryClient.invalidateQueries({ queryKey: ['spec-detail'] }),
        queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
        queryClient.invalidateQueries({ queryKey: ['analytics-overview'] }),
      ]);
    },
    onError: async (err, vars) => {
      const stillViewingOrigin =
        currentViewRef.current.activeApprovalId === vars.originApprovalId &&
        currentViewRef.current.filterKey === vars.originFilterKey;
      if (stillViewingOrigin) {
        setActionSuccess(null);
        setActionError(
          err instanceof Error ? err.message : 'Failed to revert automated quarantine',
        );
      }
      if (err instanceof PlatformAPIError && err.status === 409) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['quarantines'] }),
          queryClient.invalidateQueries({ queryKey: ['quarantine-detail', vars.recordId] }),
          queryClient.invalidateQueries({
            queryKey: ['quarantine-detail', 'fallback', vars.recordId],
          }),
          queryClient.invalidateQueries({ queryKey: ['approvals'] }),
          queryClient.invalidateQueries({ queryKey: ['specs'] }),
          queryClient.invalidateQueries({ queryKey: ['flake-radar'] }),
        ]);
      }
    },
  });

  const handleSelectApproval = useCallback((id: string) => {
    setSelectedApprovalId(id);
    setActionError(null);
    setActionSuccess(null);
  }, []);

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

  const isExplicitlySelected =
    selectedApprovalId !== null &&
    activeApproval !== null &&
    selectedApprovalId === activeApproval.id;

  // Keyboard triage: j/k explicitly selects & moves through the list (including single-row lists),
  // while a/r approve/reject ONLY when the active proposal was explicitly selected by the reviewer
  // (preventing a background refetch or post-decision fallback from silently shifting targets).
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.repeat) return;
      if (hasOpenOverlay() || isEditableElement(e.target)) return;

      if ((e.key === 'j' || e.key === 'k') && approvals.length > 0) {
        const explicitIdx =
          selectedApprovalId !== null
            ? approvals.findIndex((a) => a.id === selectedApprovalId)
            : -1;
        if (explicitIdx < 0) {
          e.preventDefault();
          handleSelectApproval(approvals[0].id);
          return;
        }
        const nextIdx =
          e.key === 'j'
            ? Math.min(approvals.length - 1, explicitIdx + 1)
            : Math.max(0, explicitIdx - 1);
        if (nextIdx !== explicitIdx && approvals[nextIdx]) {
          e.preventDefault();
          handleSelectApproval(approvals[nextIdx].id);
        }
        return;
      }

      if (
        (e.key === 'a' || e.key === 'r') &&
        !isInteractiveControl(e.target) &&
        isExplicitlySelected &&
        activeApproval &&
        isPendingAndActionable &&
        !decideMutation.isPending
      ) {
        e.preventDefault();
        decideMutation.mutate({
          recordId: activeApproval.quarantine_record_id,
          approvalId: activeApproval.id,
          canonicalName: activeApproval.canonical_name,
          originFilterKey: filterKey,
          decision: e.key === 'a' ? 'approve' : 'reject',
          enforcementMode:
            e.key === 'a' && activeApproval.request_type === 'QUARANTINE_PROPOSAL'
              ? effectiveMode
              : undefined,
          notes: currentDraft.notes,
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    approvals,
    selectedApprovalId,
    isExplicitlySelected,
    activeApproval,
    isPendingAndActionable,
    decideMutation,
    filterKey,
    effectiveMode,
    currentDraft.notes,
    handleSelectApproval,
  ]);

  return (
    <div data-testid="approvals-inbox" className="space-y-6">
      <PageHeader
        eyebrow="Triage"
        title="Approvals Inbox"
        description="Human-in-the-loop governance for automated quarantine proposals (with zero-overlap PR proof), Burn-In unquarantine requests, and 1-click Undo on recent autonomous transitions. Agents can never self-approve."
        actions={
          <div className="flex items-center gap-2">
            <span className="hidden items-center gap-1 text-[11px] text-ink-muted lg:inline-flex">
              <Kbd>j</Kbd>
              <Kbd>k</Kbd>
              <span>nav</span>
              <Kbd>a</Kbd>
              <span>approve</span>
              <Kbd>r</Kbd>
              <span>reject</span>
            </span>
            <Button variant="secondary" size="sm" onClick={handleRefresh}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        }
      />

      {/* 1-Click Undo / Human Override Banner for Recent Policy-Engine Auto-Quarantines */}
      {reversibleAutoRecords.length > 0 && (
        <div
          data-testid="autonomy-undo-banner"
          style={{
            backgroundColor: 'var(--status-proposed-bg)',
            borderColor: 'var(--status-proposed-border)',
          }}
          className="rounded-xl border p-4 space-y-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-ink">
              <RotateCcw
                className="h-4 w-4 shrink-0"
                style={{ color: 'var(--status-proposed-ink)' }}
              />
              <span>
                Recent Autonomous Transitions ({reversibleAutoRecords.length} active{' '}
                <code className="font-mono">policy_engine</code> quarantine
                {reversibleAutoRecords.length === 1 ? '' : 's'})
              </span>
            </div>
            <span className="text-[11px] text-ink-secondary">
              1-Click Undo restores HEALTHY, revokes agent tokens, and starts re-proposal cooldown.
            </span>
          </div>

          <div className="divide-y divide-hairline overflow-hidden rounded-lg border border-hairline bg-surface">
            {reversibleAutoRecords.slice(0, 5).map((rec) => (
              <div
                key={rec.id}
                className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/specs/${encodeURIComponent(rec.test_spec_id)}`}
                      className="font-semibold text-ink hover:text-brand"
                    >
                      {rec.canonical_name}
                    </Link>
                    <ModeBadge mode={rec.enforcement_mode} />
                    <Badge tone="neutral" className="tabular-nums">
                      {rec.masked_ci_hits} masked hit{rec.masked_ci_hits === 1 ? '' : 's'}
                    </Badge>
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-ink-muted">
                    {rec.file_path} · {rec.reason_summary}
                  </div>
                </div>
                <Button
                  variant="danger"
                  size="xs"
                  data-testid={`undo-auto-quarantine-${rec.id}`}
                  disabled={revertMutation.isPending}
                  onClick={() =>
                    revertMutation.mutate({
                      recordId: rec.id,
                      canonicalName: rec.canonical_name,
                      originApprovalId: activeApprovalId,
                      originFilterKey: filterKey,
                    })
                  }
                >
                  <RotateCcw className="h-3 w-3" />
                  1-Click Undo
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Scoped Record Banner (when deep-linked via ?record_id=...) */}
      {scopedRecordId && (
        <div
          data-testid="scoped-record-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-brand-border bg-brand-subtle px-4 py-2.5 text-xs text-brand-ink"
        >
          <span>
            Showing approvals scoped to quarantine record{' '}
            <code className="font-mono font-semibold">{scopedRecordId}</code>.
          </span>
          <Button variant="secondary" size="xs" onClick={handleClearRecordScope}>
            <X className="h-3 w-3" />
            Show all org approvals
          </Button>
        </div>
      )}

      {/* Filters Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface p-3 shadow-[var(--shadow-card)]">
        <div
          className="flex flex-wrap items-center gap-1"
          role="group"
          aria-label="Decision filter"
        >
          {(['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'all'] as const).map((dec) => {
            const active = decisionFilter === dec;
            const label = dec === 'all' ? 'All' : dec.charAt(0) + dec.slice(1).toLowerCase();
            return (
              <button
                key={dec}
                type="button"
                data-testid={`decision-filter-${dec}`}
                onClick={() => handleFilterChange(dec, undefined, undefined)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-accent-primary text-accent-primary-fg shadow-[var(--shadow-card)]'
                    : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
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
            className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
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
            className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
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
        <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-4 text-sm text-[var(--status-regression-ink)]">
          {listError instanceof Error ? listError.message : 'Failed to load approval requests'}
        </div>
      )}

      {actionError && (
        <div
          data-testid="approval-action-error"
          role="alert"
          className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3.5 text-xs text-[var(--status-regression-ink)]"
        >
          {actionError}
        </div>
      )}
      {actionSuccess && (
        <div
          data-testid="approval-action-success"
          role="status"
          className="rounded-xl border border-[var(--status-healthy-border)] bg-[var(--status-healthy-bg)] p-3.5 text-xs text-[var(--status-healthy-ink)]"
        >
          {actionSuccess}
        </div>
      )}

      {/* 2-Pane Master-Detail Layout */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Queue Column */}
        <div className="space-y-3 lg:col-span-5">
          <div
            data-testid="approvals-list"
            className="divide-y divide-hairline overflow-hidden rounded-xl border border-hairline bg-surface shadow-[var(--shadow-card)]"
          >
            {listLoading ? (
              <div className="p-8 text-center text-sm text-ink-muted">
                Loading approval requests...
              </div>
            ) : approvals.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={<CheckCircle2 className="h-5 w-5" />}
                  title="No approval requests match your filters"
                  description={
                    decisionFilter === 'PENDING'
                      ? 'All caught up! New agent quarantine proposals and Burn-In unquarantine requests will appear here.'
                      : 'Try switching decision status or repository filters.'
                  }
                />
              </div>
            ) : (
              approvals.map((item) => {
                const isSelected = item.id === activeApprovalId;
                const exp = formatExpiry(item.expires_at);
                const prCount = Array.isArray(item.evidence_payload?.evaluated_prs)
                  ? item.evidence_payload.evaluated_prs.length
                  : 0;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`approval-row-${item.id}`}
                    onClick={() => handleSelectApproval(item.id)}
                    className={`w-full p-4 text-left transition-colors ${
                      isSelected
                        ? 'bg-brand-subtle/60 ring-1 ring-inset ring-brand-border'
                        : 'hover:bg-surface-hover/50'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <RequestTypeBadge type={item.request_type} />
                      <DecisionBadge decision={item.decision} />
                    </div>
                    <div className="mt-2 text-sm font-semibold text-ink">{item.canonical_name}</div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-ink-muted">
                      {item.repo_github_full_name} · {item.file_path} ({item.variant_key})
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <ActorTypeBadge
                          actorType={item.proposed_by_actor_type}
                          actorId={item.proposed_by_actor}
                        />
                        {item.request_type === 'QUARANTINE_PROPOSAL' &&
                          item.evidence_payload?.deterministic_overlap === false && (
                            <Badge tone="success">
                              0-overlap{prCount > 0 ? ` (${prCount} PRs)` : ''}
                            </Badge>
                          )}
                      </div>
                      {item.decision === 'PENDING' && exp ? (
                        <span
                          className="inline-flex items-center gap-1 font-medium tabular-nums"
                          style={{
                            color: exp.expired
                              ? 'var(--status-regression-ink)'
                              : 'var(--status-drift-ink)',
                          }}
                        >
                          <Clock className="h-3 w-3" />
                          {exp.label}
                        </span>
                      ) : item.decided_by_user ? (
                        <span className="text-ink-muted">
                          by <span className="font-mono text-ink">{item.decided_by_user}</span>
                        </span>
                      ) : (
                        <span className="text-ink-faint tabular-nums">
                          {new Date(item.created_at).toLocaleDateString()}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {!scopedRecordId && (offset > 0 || hasMore) && (
            <div className="flex items-center justify-between text-xs text-ink-muted tabular-nums">
              <Button
                variant="secondary"
                size="xs"
                disabled={offset === 0}
                onClick={() => {
                  setOffset((prev) => Math.max(0, prev - PAGE_SIZE));
                  setSelectedApprovalId(null);
                }}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </Button>
              <span>
                {approvals.length > 0
                  ? `Showing ${offset + 1}–${offset + approvals.length}`
                  : `Page ${Math.floor(offset / PAGE_SIZE) + 1} (empty)`}
              </span>
              <Button
                variant="secondary"
                size="xs"
                disabled={!hasMore}
                onClick={() => {
                  setOffset((prev) => prev + PAGE_SIZE);
                  setSelectedApprovalId(null);
                }}
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          )}
        </div>

        {/* Right Detail & Audit Column */}
        <div className="space-y-4 lg:col-span-7">
          {!activeApproval ? (
            fallbackRecord ? (
              <Panel data-testid="approval-record-fallback">
                <PanelHeader
                  title={
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{fallbackRecord.canonical_name}</span>
                      <StateBadge state={fallbackRecord.status} />
                      <ModeBadge mode={fallbackRecord.enforcement_mode} />
                    </div>
                  }
                />
                <PanelBody className="space-y-4 text-xs text-ink-secondary">
                  <p>
                    No structured approval request rows match the active filter for this quarantine
                    record. Inspect its full failure timeline and transition controls on the Spec
                    Detail page.
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/specs/${encodeURIComponent(fallbackRecord.test_spec_id)}`}
                      className="inline-flex h-8 items-center gap-1 rounded-md bg-accent-primary px-3 text-xs font-medium text-accent-primary-fg hover:bg-accent-primary-hover"
                    >
                      Open Spec Detail
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Link>
                    <Button variant="secondary" size="sm" onClick={handleClearRecordScope}>
                      Show All Org Approvals
                    </Button>
                  </div>
                </PanelBody>
              </Panel>
            ) : (
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" />}
                title="Select a proposal to review"
                description="Choose an approval request on the left to inspect zero-overlap PR proof, Burn-In results, policy provenance, and audit history."
              />
            )
          ) : (
            <div data-testid="approval-detail-panel" className="space-y-4">
              {/* Summary & Lifecycle Stepper */}
              <Panel>
                <PanelHeader
                  title={
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <RequestTypeBadge type={activeApproval.request_type} />
                        <DecisionBadge decision={activeApproval.decision} />
                        <StateBadge state={activeApproval.quarantine_status} />
                        <ModeBadge mode={activeApproval.enforcement_mode} />
                      </div>
                      <div className="text-base font-semibold text-ink">
                        {activeApproval.canonical_name}
                      </div>
                    </div>
                  }
                  description={
                    <span className="font-mono text-[11px]">
                      {activeApproval.repo_github_full_name} · {activeApproval.suite} ·{' '}
                      {activeApproval.file_path} · {activeApproval.variant_key}
                    </span>
                  }
                  actions={
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        href={`/specs/${encodeURIComponent(activeApproval.test_spec_id)}`}
                        className="inline-flex h-7 items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink hover:bg-surface-hover"
                      >
                        Spec Detail
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                      <Link
                        href={`/drift?record_id=${encodeURIComponent(activeApproval.quarantine_record_id)}`}
                        className="inline-flex h-7 items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink hover:bg-surface-hover"
                      >
                        Drift History
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                    </div>
                  }
                />
                <PanelBody className="space-y-4">
                  <LifecycleStepper
                    state={activeApproval.quarantine_status}
                    enforcementMode={activeApproval.enforcement_mode}
                    compact
                  />

                  <div className="rounded-lg border border-hairline bg-surface-subtle/50 p-3.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-ink-muted">Proposed by:</span>
                        <ActorTypeBadge
                          actorType={activeApproval.proposed_by_actor_type}
                          actorId={activeApproval.proposed_by_actor}
                        />
                      </div>
                      <span className="text-ink-muted tabular-nums">
                        Created {formatTimestamp(activeApproval.created_at)}
                      </span>
                    </div>
                    {activeApproval.reason_summary && (
                      <p className="mt-2 text-ink">{activeApproval.reason_summary}</p>
                    )}
                    <div className="mt-2 flex flex-wrap gap-4 text-[11px] text-ink-muted">
                      <span>
                        Owner:{' '}
                        <strong className="font-medium text-ink">
                          {activeApproval.owner_handle || 'Unassigned'}
                        </strong>
                      </span>
                      {activeApproval.owner_team && (
                        <span>
                          Team:{' '}
                          <strong className="font-medium text-ink">
                            {activeApproval.owner_team}
                          </strong>
                        </span>
                      )}
                      <span>
                        Recovery cycle:{' '}
                        <code className="font-mono text-ink">#{activeApproval.recovery_cycle}</code>
                      </span>
                    </div>
                  </div>

                  {/* Resolved Decision Summary */}
                  {activeApproval.decision !== 'PENDING' && (
                    <div
                      data-testid="approval-resolved-banner"
                      style={
                        activeApproval.decision === 'APPROVED'
                          ? {
                              backgroundColor: 'var(--status-healthy-bg)',
                              borderColor: 'var(--status-healthy-border)',
                              color: 'var(--status-healthy-ink)',
                            }
                          : activeApproval.decision === 'REJECTED'
                            ? {
                                backgroundColor: 'var(--status-regression-bg)',
                                borderColor: 'var(--status-regression-border)',
                                color: 'var(--status-regression-ink)',
                              }
                            : {
                                backgroundColor: 'var(--status-retired-bg)',
                                borderColor: 'var(--status-retired-border)',
                                color: 'var(--status-retired-ink)',
                              }
                      }
                      className="rounded-lg border p-3.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                        <span>
                          Decision: {activeApproval.decision}
                          {activeApproval.decision_surface
                            ? ` via ${activeApproval.decision_surface}`
                            : ''}
                        </span>
                        <span className="font-normal opacity-80 tabular-nums">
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
                        <div className="mt-1 opacity-90">
                          Notes: {activeApproval.decision_notes}
                        </div>
                      )}
                    </div>
                  )}
                </PanelBody>
              </Panel>

              {/* Human Decision Action Controls */}
              {activeApproval.decision === 'PENDING' && (
                <Panel data-testid="approval-decision-panel" className="border-brand-border">
                  <PanelHeader
                    title={
                      <span className="inline-flex items-center gap-2">
                        <UserCheck
                          className="h-4 w-4"
                          style={{ color: 'var(--status-healthy-ink)' }}
                        />
                        Human Approval Decision
                      </span>
                    }
                    actions={
                      activeExpiry ? (
                        <Badge tone={activeExpiry.expired ? 'danger' : 'warning'}>
                          <Clock className="h-3 w-3" />
                          {activeExpiry.label}
                        </Badge>
                      ) : null
                    }
                  />
                  <PanelBody className="space-y-4">
                    {activeExpiry?.expired ? (
                      <div className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]">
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
                                className="block text-xs font-medium text-ink-secondary"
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
                                className="mt-1.5 h-8 w-full rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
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
                              className="block text-xs font-medium text-ink-secondary"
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
                              className="mt-1.5 h-8 w-full rounded-md border border-hairline bg-surface px-3 text-xs text-ink placeholder:text-ink-faint"
                            />
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2.5">
                          <Button
                            variant="primary"
                            size="sm"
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
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {activeApproval.request_type === 'QUARANTINE_PROPOSAL'
                              ? `Approve Quarantine (${effectiveMode})`
                              : 'Approve Unquarantine (Return to HEALTHY)'}
                            <Kbd className="ml-1 hidden opacity-70 sm:inline-flex">a</Kbd>
                          </Button>
                          <Button
                            variant="danger"
                            size="sm"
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
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject Proposal
                            <Kbd className="ml-1 hidden opacity-70 sm:inline-flex">r</Kbd>
                          </Button>
                        </div>
                      </>
                    )}
                  </PanelBody>
                </Panel>
              )}

              {/* Evidence & Zero-Overlap / Burn-In Proof */}
              <EvidenceSection approval={activeApproval} />

              {/* Human & Agent Audit Trail */}
              <Panel data-testid="approval-audit-trail">
                <PanelHeader
                  title={
                    <span className="inline-flex items-center gap-2">
                      <History className="h-4 w-4 text-ink-muted" />
                      Human &amp; Agent Audit Trail
                    </span>
                  }
                  actions={
                    <span className="text-xs text-ink-muted tabular-nums">
                      {auditEvents.length} domain event{auditEvents.length === 1 ? '' : 's'}
                    </span>
                  }
                />
                <PanelBody className="space-y-4">
                  {detailLoading ? (
                    <div className="text-xs text-ink-muted">Loading audit timeline...</div>
                  ) : detailError ? (
                    <div className="rounded-lg border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-3 text-xs text-[var(--status-regression-ink)]">
                      Failed to load audit events:{' '}
                      {detailError instanceof Error ? detailError.message : 'Unknown error'}
                    </div>
                  ) : auditEvents.length === 0 ? (
                    <div className="text-xs text-ink-muted">No domain events recorded yet.</div>
                  ) : (
                    <ol className="space-y-2">
                      {auditEvents.map((ev) => {
                        const summary = summarizeEventPayload(ev);
                        return (
                          <li
                            key={ev.event_id}
                            className="rounded-lg border border-hairline bg-surface-subtle/50 p-3 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-semibold text-brand-ink">
                                  {ev.event_type}
                                </span>
                                <ActorTypeBadge actorType={ev.actor_type} actorId={ev.actor_id} />
                              </div>
                              <span className="text-[11px] text-ink-faint tabular-nums">
                                {formatTimestamp(ev.occurred_at)}
                              </span>
                            </div>
                            {summary && <div className="mt-1.5 text-ink-secondary">{summary}</div>}
                          </li>
                        );
                      })}
                    </ol>
                  )}

                  {recordApprovals.length > 1 && (
                    <div className="space-y-2 border-t border-hairline pt-3">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                        <GitPullRequest className="h-3.5 w-3.5 text-ink-muted" />
                        All Approval Requests on This Record ({recordApprovals.length})
                      </div>
                      <div className="space-y-1.5">
                        {recordApprovals.map((ar) => (
                          <div
                            key={ar.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/40 px-3 py-2 text-xs"
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <RequestTypeBadge type={ar.request_type} />
                              <DecisionBadge decision={ar.decision} />
                              <ActorTypeBadge
                                actorType={ar.proposed_by_actor_type}
                                actorId={ar.proposed_by_actor}
                              />
                            </div>
                            <span className="text-[11px] text-ink-muted tabular-nums">
                              {ar.decided_by_user
                                ? `Decided by ${ar.decided_by_user} (${ar.decision_surface})`
                                : formatTimestamp(ar.created_at)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {agentDeliveries.length > 0 && (
                    <div className="space-y-2 border-t border-hairline pt-3">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                        <Webhook className="h-3.5 w-3.5 text-ink-muted" />
                        Outbound Agent Webhook Dispatches ({agentDeliveries.length})
                      </div>
                      <div className="space-y-1.5">
                        {agentDeliveries.map((d) => (
                          <div
                            key={d.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/40 px-3 py-2 text-xs"
                          >
                            <div className="space-y-0.5">
                              <div className="font-medium text-ink">
                                {d.webhook_name}{' '}
                                <span className="font-mono text-[11px] text-brand-ink">
                                  ({d.event_type})
                                </span>
                              </div>
                              <div className="font-mono text-[11px] text-ink-muted">
                                {d.endpoint_url} · triggered by {d.triggered_by_actor}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 text-[11px] tabular-nums">
                              <Badge tone="neutral" className="font-mono">
                                {d.status}
                                {d.http_status ? ` (${d.http_status})` : ''}
                              </Badge>
                              <span className="text-ink-faint">
                                {d.attempt_count} attempt{d.attempt_count === 1 ? '' : 's'}
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </PanelBody>
              </Panel>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
