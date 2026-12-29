'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Send,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import { usePathname } from 'next/navigation';
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';

import { platformAPI } from '@/lib/api-client';
import type {
  AssistantContext,
  AssistantHistoryTurn,
  AssistantPolicyDraft,
  AssistantQueryResponse,
} from '@/lib/types';

interface DrawerMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  response?: AssistantQueryResponse;
  error?: string;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function extractSpecIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/specs\/([^/]+)$/);
  if (!match) return null;
  let candidate: string;
  try {
    candidate = decodeURIComponent(match[1]);
  } catch {
    return null;
  }
  return UUID_RE.test(candidate) ? candidate : null;
}

function sanitizeHttpsUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

// Safely renders basic inline markdown (**bold**, `code`, and https:// links) strictly as React nodes
// without dangerouslySetInnerHTML (Invariant #26 untrusted evidence isolation).
function renderSafeLine(line: string, lineIdx: number) {
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|https:\/\/[^\s)]+)/g;
  const parts = line.split(tokenRe);
  return (
    <Fragment key={lineIdx}>
      {parts.map((part, idx) => {
        if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
          return (
            <strong key={idx} className="font-semibold text-ink">
              {part.slice(2, -2)}
            </strong>
          );
        }
        if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
          return (
            <code
              key={idx}
              className="rounded border border-hairline bg-surface-subtle px-1 py-0.5 font-mono text-[11px] text-ink"
            >
              {part.slice(1, -1)}
            </code>
          );
        }
        if (part.startsWith('https://')) {
          const trimmedUrl = part.replace(/[.,;:!?"'\]]+$/, '');
          const trailingPunct = part.slice(trimmedUrl.length);
          const safeHref = sanitizeHttpsUrl(trimmedUrl);
          if (safeHref) {
            return (
              <Fragment key={idx}>
                <a
                  href={safeHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="break-all text-brand underline decoration-brand/50 hover:text-brand-hover"
                >
                  {trimmedUrl}
                </a>
                {trailingPunct}
              </Fragment>
            );
          }
        }
        return <Fragment key={idx}>{part}</Fragment>;
      })}
    </Fragment>
  );
}

function SafeMessageBody({ text }: { text: string }) {
  const lines = text.split('\n');
  return (
    <div className="space-y-1.5 text-xs leading-relaxed text-ink-secondary">
      {lines.map((line, i) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={i} className="h-1" />;
        if (trimmed.startsWith('- ')) {
          return (
            <div key={i} className="flex gap-1.5 pl-1">
              <span className="text-brand">•</span>
              <span className="flex-1">{renderSafeLine(trimmed.slice(2), i)}</span>
            </div>
          );
        }
        return <p key={i}>{renderSafeLine(trimmed, i)}</p>;
      })}
    </div>
  );
}

function formatDiffValue(val: unknown): string {
  if (val === undefined || val === null) return '—';
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function PolicyDraftCard({
  draft,
  messageId,
  applied,
  applying,
  anyApplying,
  applyError,
  onApply,
}: {
  draft: AssistantPolicyDraft;
  messageId: string;
  applied: boolean;
  applying: boolean;
  anyApplying: boolean;
  applyError?: string;
  onApply: (messageId: string, draft: AssistantPolicyDraft) => void;
}) {
  return (
    <div
      data-testid="assistant-policy-draft-card"
      className="mt-3 rounded-lg border border-brand-border bg-brand-subtle p-3 text-xs"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-brand-ink">
          <ShieldCheck className="h-3.5 w-3.5 text-brand" />
          <span>
            {draft.scope === 'org'
              ? 'Organization Policy Draft'
              : `Repo Policy Draft (${draft.repo_github_full_name || 'repository'})`}
          </span>
        </div>
        <span
          style={{
            backgroundColor: 'var(--status-drift-bg)',
            borderColor: 'var(--status-drift-border)',
            color: 'var(--status-drift-ink)',
          }}
          className="rounded border px-1.5 py-0.5 text-[10px] font-medium"
        >
          Dry-Run Only
        </span>
      </div>

      {draft.changes.length > 0 ? (
        <div className="mt-2 space-y-1 rounded-md border border-hairline bg-surface p-2 font-mono text-[11px]">
          {draft.changes.map((ch) => (
            <div key={ch.field} className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-ink">{ch.field}</span>
              <span className="text-ink-muted tabular-nums">
                <span
                  style={{ color: 'var(--status-regression-ink)' }}
                  className="line-through opacity-80"
                >
                  {formatDiffValue(ch.current)}
                </span>
                {' -> '}
                <span style={{ color: 'var(--status-healthy-ink)' }} className="font-semibold">
                  {formatDiffValue(ch.proposed)}
                </span>
              </span>
            </div>
          ))}
        </div>
      ) : (
        <p className="mt-2 text-[11px] text-ink-muted">
          No effective policy fields differ from current active settings.
        </p>
      )}

      {draft.clamped.length > 0 && (
        <div
          style={{
            backgroundColor: 'var(--status-drift-bg)',
            borderColor: 'var(--status-drift-border)',
            color: 'var(--status-drift-ink)',
          }}
          className="mt-2 rounded-md border p-2 text-[11px]"
        >
          <div className="flex items-center gap-1 font-semibold">
            <AlertTriangle className="h-3 w-3" />
            <span>Clamped by hard limits:</span>
          </div>
          <ul className="mt-1 list-disc space-y-0.5 pl-4">
            {draft.clamped.map((c) => (
              <li key={c.key}>
                <code>{c.key}</code>: requested {formatDiffValue(c.requested)} -&gt; applied{' '}
                <strong>{formatDiffValue(c.applied)}</strong> ({c.limit_source})
              </li>
            ))}
          </ul>
        </div>
      )}

      {applyError && (
        <p
          style={{
            backgroundColor: 'var(--status-regression-bg)',
            borderColor: 'var(--status-regression-border)',
            color: 'var(--status-regression-ink)',
          }}
          className="mt-2 rounded-md border px-2 py-1 text-[11px]"
        >
          {applyError}
        </p>
      )}

      <div className="mt-2.5 flex items-center justify-between gap-2">
        <span className="text-[10px] text-ink-muted">
          Human confirmation required ({draft.apply_method} {draft.scope} policy)
        </span>
        {applied ? (
          <span
            data-testid="assistant-policy-applied-badge"
            style={{
              backgroundColor: 'var(--status-healthy-bg)',
              borderColor: 'var(--status-healthy-border)',
              color: 'var(--status-healthy-ink)',
            }}
            className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-[11px] font-medium"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Policy Applied
          </span>
        ) : (
          <button
            type="button"
            data-testid="assistant-apply-policy-btn"
            disabled={applying || anyApplying}
            onClick={() => onApply(messageId, draft)}
            className="rounded-md bg-accent-primary px-2.5 py-1 text-[11px] font-semibold text-accent-primary-fg transition-colors hover:bg-accent-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
          >
            {applying ? 'Applying...' : 'Apply Policy Change'}
          </button>
        )}
      </div>
    </div>
  );
}

function ToolTraceDisclosure({ response }: { response: AssistantQueryResponse }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="mt-2.5 border-t border-hairline pt-2 text-[11px]">
      <button
        type="button"
        data-testid="assistant-trace-toggle"
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between text-ink-muted hover:text-ink"
      >
        <span className="inline-flex items-center gap-1.5 tabular-nums">
          {expanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          <Wrench className="h-3 w-3 text-brand" />
          <span>
            {response.metering.mcp_calls} /mcp call{response.metering.mcp_calls === 1 ? '' : 's'}
            {response.metering.mcp_estimated_tokens > 0
              ? ` · ~${response.metering.mcp_estimated_tokens} est. tok`
              : ''}
          </span>
        </span>
        <span className="inline-flex items-center gap-1 rounded border border-hairline bg-surface-subtle px-1.5 py-0.5 text-[10px] text-ink-secondary">
          <Cpu className="h-2.5 w-2.5 text-brand" />
          {response.mode === 'llm_mcp' ? response.model || 'LLM + /mcp' : 'Deterministic /mcp'}
        </span>
      </button>

      {expanded && (
        <div
          data-testid="assistant-trace-panel"
          className="mt-2 space-y-1.5 rounded-md border border-hairline bg-surface-subtle p-2 font-mono text-[10px]"
        >
          {response.fallback_reason && (
            <div style={{ color: 'var(--status-drift-ink)' }}>
              fallback_reason: {response.fallback_reason}
            </div>
          )}
          {response.metering.llm_total_tokens > 0 && (
            <div className="text-ink-muted tabular-nums">
              llm_tokens: {response.metering.llm_total_tokens} (in:{' '}
              {response.metering.llm_input_tokens}, out: {response.metering.llm_output_tokens},
              thinking: {response.metering.llm_thinking_tokens})
            </div>
          )}
          {response.tool_trace.map((entry, idx) => {
            const statusColor =
              entry.status === 'ok'
                ? 'var(--status-healthy-ink)'
                : entry.status === 'blocked'
                  ? 'var(--status-drift-ink)'
                  : 'var(--status-regression-ink)';
            return (
              <div
                key={`${entry.target}-${idx}`}
                className="rounded border border-hairline bg-surface p-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-ink">
                    {entry.method} {entry.target}
                  </span>
                  <span
                    style={{ color: statusColor }}
                    className="shrink-0 font-semibold tabular-nums"
                  >
                    {entry.status} ({entry.latency_ms}ms)
                  </span>
                </div>
                <div className="mt-0.5 font-sans text-[11px] text-ink-muted">{entry.summary}</div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function AssistantDrawer({
  orgId,
  orgName,
  open,
  onClose,
}: {
  orgId: string;
  orgName: string;
  open: boolean;
  onClose: () => void;
}) {
  const pathname = usePathname();
  const queryClient = useQueryClient();
  const [messages, setMessages] = useState<DrawerMessage[]>([]);
  const [input, setInput] = useState('');
  const [selectedRepoId, setSelectedRepoId] = useState<string>('');
  const [hasManualRepoSelection, setHasManualRepoSelection] = useState(false);
  const [appliedDraftIds, setAppliedDraftIds] = useState<Record<string, boolean>>({});
  const [applyErrors, setApplyErrors] = useState<Record<string, string>>({});
  const [applyingDraftId, setApplyingDraftId] = useState<string | null>(null);
  const [queryPending, setQueryPending] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const applyAbortRef = useRef<AbortController | null>(null);
  const orgGenerationRef = useRef(0);
  const endRef = useRef<HTMLDivElement | null>(null);

  // Immediately abort in-flight queries and policy-apply mutations and clear conversation state on
  // org switch so zero cross-tenant conversation text, drafts, or invalidations can ever leak.
  useEffect(() => {
    orgGenerationRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    applyAbortRef.current?.abort();
    applyAbortRef.current = null;
    setMessages([]);
    setInput('');
    setSelectedRepoId('');
    setHasManualRepoSelection(false);
    setAppliedDraftIds({});
    setApplyErrors({});
    setApplyingDraftId(null);
    setQueryPending(false);
  }, [orgId]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      applyAbortRef.current?.abort();
    };
  }, []);

  const specIdFromPath = useMemo(() => extractSpecIdFromPath(pathname), [pathname]);

  useEffect(() => {
    setHasManualRepoSelection(false);
  }, [specIdFromPath]);

  const { data: reposData } = useQuery({
    queryKey: ['repos', orgId],
    queryFn: () => platformAPI.listRepos(),
    enabled: open && Boolean(orgId),
    staleTime: 30_000,
  });
  const repos = reposData?.items ?? [];

  // Keyed as ['spec-detail', specId, orgId] so SpecDetailView's invalidation of
  // ['spec-detail', specId] automatically refreshes an open drawer while remaining org-scoped.
  const { data: specDetail } = useQuery({
    queryKey: ['spec-detail', specIdFromPath, orgId],
    queryFn: () => platformAPI.getSpecDetail(specIdFromPath!),
    enabled: open && Boolean(orgId) && Boolean(specIdFromPath),
    staleTime: 15_000,
  });

  // Auto-select single repo or current spec's repo ONLY until the user makes an explicit choice.
  useEffect(() => {
    if (selectedRepoId && repos.length > 0 && !repos.some((r) => r.id === selectedRepoId)) {
      setSelectedRepoId(repos.length === 1 ? repos[0].id : '');
      setHasManualRepoSelection(false);
      return;
    }
    if (hasManualRepoSelection) {
      return;
    }
    if (specDetail?.spec.repo_id) {
      setSelectedRepoId(specDetail.spec.repo_id);
      return;
    }
    if (!selectedRepoId && repos.length === 1) {
      setSelectedRepoId(repos[0].id);
    }
  }, [repos, selectedRepoId, hasManualRepoSelection, specDetail?.spec.repo_id]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, queryPending]);

  const activeRepo = repos.find((r) => r.id === selectedRepoId);
  const specMatchesSelectedRepo = Boolean(
    specDetail &&
      (!hasManualRepoSelection || selectedRepoId === specDetail.spec.repo_id),
  );
  const effectiveSpecDetail = specMatchesSelectedRepo ? specDetail : undefined;

  const quickPrompts = useMemo(() => {
    if (effectiveSpecDetail?.active_quarantine) {
      return [
        'Explain this quarantine record and any human override',
        'Diagnose repo setup and Burn-In readiness',
        'Draft policy change to set burn_in_runs to 5',
      ];
    }
    if (pathname.startsWith('/settings')) {
      return [
        'Diagnose repo setup and webhook readiness',
        'Draft repo policy change to set burn_in_runs to 5',
        'Draft repo policy change to enable shadow mode',
      ];
    }
    if (pathname.startsWith('/approvals')) {
      return [
        'Summarize pending approvals',
        'Summarize 30-day analytics overview',
        'Diagnose repo setup',
      ];
    }
    if (pathname.startsWith('/analytics')) {
      return [
        'Summarize 30-day CI noise-saved analytics overview',
        'Summarize pending approvals',
        'Draft org policy change to set sla_days to 10',
      ];
    }
    return [
      'Diagnose repo setup and webhook readiness',
      'Summarize pending approvals and analytics overview',
      'Draft repo policy change to set burn_in_runs to 5',
    ];
  }, [pathname, effectiveSpecDetail?.active_quarantine]);

  const applyPolicyMutation = useMutation({
    mutationFn: async ({
      draft,
    }: {
      messageId: string;
      draft: AssistantPolicyDraft;
      originGen: number;
    }) => {
      applyAbortRef.current?.abort();
      const controller = new AbortController();
      applyAbortRef.current = controller;
      const reqOpts = {
        signal: controller.signal,
        expectedRevision: draft.base_policy_revision,
        expectedOrgId: draft.org_id || orgId,
      };
      if (draft.scope === 'org') {
        return platformAPI.updateOrgPolicy(draft.proposed_overrides, reqOpts);
      }
      if (draft.scope === 'repo' && draft.repo_id) {
        return platformAPI.updateRepoPolicy(draft.repo_id, draft.proposed_overrides, reqOpts);
      }
      throw new Error('Policy draft is missing a valid repository target');
    },
    onMutate: ({ messageId }) => {
      setApplyingDraftId(messageId);
      setApplyErrors((prev) => {
        const next = { ...prev };
        delete next[messageId];
        return next;
      });
    },
    onSuccess: (_data, { messageId, draft, originGen }) => {
      if (orgGenerationRef.current !== originGen) return;
      setAppliedDraftIds((prev) => ({ ...prev, [messageId]: true }));
      void queryClient.invalidateQueries({ queryKey: ['current-org'] });
      void queryClient.invalidateQueries({ queryKey: ['repos'] });
      if (draft.repo_id) {
        void queryClient.invalidateQueries({ queryKey: ['effective-policy', draft.repo_id] });
      } else {
        void queryClient.invalidateQueries({ queryKey: ['effective-policy'] });
      }
    },
    onError: (err, { messageId, originGen }) => {
      if (orgGenerationRef.current !== originGen) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      const msg = err instanceof Error ? err.message : 'Failed to apply policy change';
      setApplyErrors((prev) => ({ ...prev, [messageId]: msg }));
    },
    onSettled: (_data, _err, { messageId, originGen }) => {
      if (orgGenerationRef.current !== originGen) return;
      setApplyingDraftId((prev) => (prev === messageId ? null : prev));
    },
  });

  const sendMessage = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || queryPending) return;

    const gen = orgGenerationRef.current;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const history: AssistantHistoryTurn[] = messages
      .filter((m) => !m.error)
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.content }));

    const context: AssistantContext = {
      pathname,
      repo_id: activeRepo?.id ?? effectiveSpecDetail?.spec.repo_id ?? null,
      repo_full_name:
        activeRepo?.github_full_name ?? effectiveSpecDetail?.spec.repo_github_full_name ?? '',
      test_spec_id: effectiveSpecDetail?.spec.id ?? null,
      quarantine_record_id: effectiveSpecDetail?.active_quarantine?.id ?? null,
    };

    const userMsg: DrawerMessage = {
      id: `user-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      role: 'user',
      content: trimmed,
    };

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setQueryPending(true);

    try {
      const res = await platformAPI.queryAssistant(
        {
          message: trimmed,
          context,
          history,
        },
        controller.signal,
      );
      if (orgGenerationRef.current !== gen) return;
      setMessages((prev) => [
        ...prev,
        {
          id: `asst-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role: 'assistant',
          content: res.answer,
          response: res,
        },
      ]);
    } catch (err) {
      if (orgGenerationRef.current !== gen) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      const errText = err instanceof Error ? err.message : 'Assistant request failed';
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role: 'assistant',
          content: errText,
          error: errText,
        },
      ]);
    } finally {
      if (orgGenerationRef.current === gen) {
        setQueryPending(false);
      }
    }
  };

  if (!open) return null;

  return (
    <aside
      data-testid="assistant-drawer"
      aria-label="MCP Assistant Drawer"
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-md flex-col border-l border-hairline bg-surface shadow-[var(--shadow-overlay)]"
    >
      {/* Header */}
      <div className="flex h-14 items-center justify-between border-b border-hairline px-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 items-center justify-center rounded-md border border-brand-border bg-brand-subtle">
            <Sparkles className="h-3.5 w-3.5 text-brand" />
          </div>
          <div>
            <div className="text-[13px] font-semibold tracking-tight text-ink">MCP Assistant</div>
            <div className="text-[11px] text-ink-muted">
              {orgName} · Read-only /mcp + Human-confirmed edits
            </div>
          </div>
        </div>
        <button
          type="button"
          data-testid="close-assistant-btn"
          onClick={onClose}
          aria-label="Close Assistant Drawer"
          className="rounded-md p-1.5 text-ink-muted transition-colors hover:bg-surface-hover hover:text-ink"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Contextual Scope Bar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-hairline bg-surface-subtle/70 px-4 py-2 text-xs">
        <span className="rounded border border-hairline bg-surface px-2 py-0.5 font-mono text-[10px] text-ink-secondary">
          {pathname}
        </span>
        {repos.length > 0 && (
          <select
            data-testid="assistant-repo-select"
            aria-label="Assistant Repository Context"
            value={selectedRepoId}
            onChange={(e) => {
              setHasManualRepoSelection(true);
              setSelectedRepoId(e.target.value);
            }}
            className="max-w-[220px] truncate rounded-md border border-hairline bg-surface px-2 py-0.5 text-[11px] text-ink focus:border-brand focus:outline-none"
          >
            <option value="">All org repositories</option>
            {repos.map((r) => (
              <option key={r.id} value={r.id}>
                {r.github_full_name}
              </option>
            ))}
          </select>
        )}
        {effectiveSpecDetail?.active_quarantine && (
          <span className="rounded border border-brand-border bg-brand-subtle px-1.5 py-0.5 text-[10px] font-medium text-brand-ink">
            Record scoped
          </span>
        )}
      </div>

      {/* Message Stream */}
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-4">
        {messages.length === 0 ? (
          <div className="space-y-3 rounded-xl border border-hairline bg-surface-subtle/60 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-ink">
              <Bot className="h-4 w-4 text-brand" />
              <span>Grounded in live tenant /mcp diagnostics</span>
            </div>
            <p className="text-xs leading-relaxed text-ink-muted">
              Ask why Burn-In didn&apos;t trigger, inspect quarantine overrides, summarize pending
              approvals, or draft a policy change with clamping preview. All policy changes require
              your explicit click to apply.
            </p>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {quickPrompts.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  onClick={() => void sendMessage(prompt)}
                  className="rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-left text-[11px] text-ink-secondary shadow-[var(--shadow-card)] transition-colors hover:border-strong hover:bg-surface-hover hover:text-ink"
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        ) : (
          messages.map((m) => (
            <div
              key={m.id}
              data-testid={m.role === 'assistant' ? 'assistant-message' : 'assistant-user-message'}
              style={
                m.error
                  ? {
                      backgroundColor: 'var(--status-regression-bg)',
                      borderColor: 'var(--status-regression-border)',
                      color: 'var(--status-regression-ink)',
                    }
                  : undefined
              }
              className={`rounded-xl p-3 ${
                m.role === 'user'
                  ? 'ml-8 border border-brand-border bg-brand-subtle text-xs text-brand-ink'
                  : m.error
                    ? 'mr-4 border text-xs'
                    : 'mr-2 border border-hairline bg-surface-subtle/60'
              }`}
            >
              {m.role === 'user' ? (
                <p className="whitespace-pre-wrap">{m.content}</p>
              ) : m.error ? (
                <p>{m.error}</p>
              ) : (
                <>
                  <SafeMessageBody text={m.content} />
                  {m.response?.proposed_policy_draft && (
                    <PolicyDraftCard
                      draft={m.response.proposed_policy_draft}
                      messageId={m.id}
                      applied={Boolean(appliedDraftIds[m.id])}
                      applying={applyingDraftId === m.id}
                      anyApplying={applyingDraftId !== null}
                      applyError={applyErrors[m.id]}
                      onApply={(id, draft) => {
                        if (applyingDraftId !== null) return;
                        applyPolicyMutation.mutate({
                          messageId: id,
                          draft,
                          originGen: orgGenerationRef.current,
                        });
                      }}
                    />
                  )}
                  {m.response && <ToolTraceDisclosure response={m.response} />}
                </>
              )}
            </div>
          ))
        )}

        {queryPending && (
          <div className="mr-8 rounded-xl border border-hairline bg-surface-subtle/60 p-3 text-xs text-ink-muted">
            Running metered /mcp diagnostics...
          </div>
        )}
        <div ref={endRef} />
      </div>

      {/* Input Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendMessage(input);
        }}
        className="border-t border-hairline bg-surface-subtle/50 p-3"
      >
        <div className="flex items-center gap-2">
          <input
            type="text"
            data-testid="assistant-input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about setup, approvals, or draft a policy..."
            disabled={queryPending}
            maxLength={2000}
            className="flex-1 rounded-md border border-strong bg-surface px-3 py-2 text-xs text-ink placeholder:text-ink-faint focus:border-brand focus:outline-none disabled:opacity-60"
          />
          <button
            type="submit"
            data-testid="assistant-send-btn"
            disabled={queryPending || !input.trim()}
            aria-label="Send assistant query"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md bg-accent-primary text-accent-primary-fg transition-colors hover:bg-accent-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
          </button>
        </div>
      </form>
    </aside>
  );
}
