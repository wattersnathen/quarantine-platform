'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bot,
  Check,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  Trash2,
  Webhook,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { Badge, Button, EmptyState, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { Organization, Repository } from '@/lib/types';
import {
  buildPlatformWebhookBaseURL,
  parseStrictInt,
  validateStrictHTTPSURL,
} from './policy-meta';

interface AgentMCPHubProps {
  org: Organization;
  repos: Repository[];
  publicApiBaseURL?: string;
  onGoToAPIKeys?: () => void;
}

const AGENT_WEBHOOK_EVENTS = [
  { id: 'quarantine.drift.detected', label: 'Drift Detected' },
  { id: 'quarantine.sla.breached', label: 'SLA Breached' },
  { id: 'agent.dispatch.manual', label: 'Manual Dispatch' },
] as const;

type MCPClientId = 'claude' | 'cursor' | 'antigravity' | 'http';

export function AgentMCPHub({
  org,
  repos,
  publicApiBaseURL = '',
  onGoToAPIKeys,
}: AgentMCPHubProps) {
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<{
    webhookId: string;
    name: string;
    secret: string;
  } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Create webhook form
  const [whName, setWhName] = useState('');
  const [whRepoId, setWhRepoId] = useState('');
  const [whEndpoint, setWhEndpoint] = useState('');
  const [whTTL, setWhTTL] = useState('60');
  const [whEvents, setWhEvents] = useState<string[]>([
    'quarantine.drift.detected',
    'quarantine.sla.breached',
    'agent.dispatch.manual',
  ]);

  // Manual dispatch + deliveries inspector
  const [selectedRecordId, setSelectedRecordId] = useState('');
  const [dispatchReason, setDispatchReason] = useState('');

  // MCP client snippet switcher
  const [mcpClient, setMcpClient] = useState<MCPClientId>('claude');

  const {
    data: webhooksData,
    isLoading: webhooksLoading,
    error: webhooksError,
  } = useQuery({
    queryKey: ['agent-webhooks', org.id],
    queryFn: () => platformAPI.listAgentWebhooks(),
  });
  const webhooks = webhooksData?.items ?? [];

  const { data: activeQuarantinesData } = useQuery({
    queryKey: ['quarantines-active-for-agent', org.id],
    queryFn: () => platformAPI.listQuarantines({ active_only: true }),
  });
  const activeQuarantines = activeQuarantinesData?.items ?? [];
  const effectiveRecordId =
    (selectedRecordId && activeQuarantines.some((q) => q.id === selectedRecordId)
      ? selectedRecordId
      : '') ||
    activeQuarantines[0]?.id ||
    '';

  const activeOrgIdRef = useRef(org.id);
  const activeRecordIdRef = useRef(effectiveRecordId);
  const rotateSeqRef = useRef(0);
  useEffect(() => {
    activeOrgIdRef.current = org.id;
  }, [org.id]);
  useEffect(() => {
    activeRecordIdRef.current = effectiveRecordId;
  }, [effectiveRecordId]);

  const { data: deliveriesData } = useQuery({
    queryKey: ['agent-deliveries', org.id, effectiveRecordId],
    queryFn: () => platformAPI.listAgentDeliveriesByQuarantine(effectiveRecordId),
    enabled: Boolean(effectiveRecordId),
  });
  const deliveries = deliveriesData?.items ?? [];

  const repoNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of repos) map.set(r.id, r.github_full_name);
    return map;
  }, [repos]);

  const createWebhookMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      name: string;
      repo_id: string | null;
      endpoint_url: string;
      subscribed_events: string[];
      token_ttl_minutes: number;
    }) =>
      platformAPI.createAgentWebhook({
        name: vars.name,
        repo_id: vars.repo_id,
        endpoint_url: vars.endpoint_url,
        subscribed_events: vars.subscribed_events,
        token_ttl_minutes: vars.token_ttl_minutes,
        enabled: true,
      }),
    onSuccess: async (res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({ tone: 'success', text: `Registered agent webhook "${res.webhook.name}".` });
      setRevealedSecret({
        webhookId: res.webhook.id,
        name: res.webhook.name,
        secret: res.signing_secret,
      });
      setWhName('');
      setWhEndpoint('');
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to create agent webhook.',
      });
    },
  });

  const toggleWebhookMutation = useMutation({
    mutationFn: (vars: { orgId: string; id: string; enabled: boolean }) =>
      platformAPI.updateAgentWebhook(vars.id, { enabled: vars.enabled }),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to update agent webhook.',
      });
    },
  });

  const rotateSecretMutation = useMutation({
    mutationFn: (vars: { orgId: string; id: string; seq: number }) =>
      platformAPI.updateAgentWebhook(vars.id, { rotate_signing_secret: true }),
    onSuccess: async (res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId || rotateSeqRef.current !== vars.seq) return;
      if (res.signing_secret) {
        setRevealedSecret({
          webhookId: res.webhook.id,
          name: res.webhook.name,
          secret: res.signing_secret,
        });
      }
      setNotice({
        tone: 'success',
        text: `Rotated HMAC signing secret for "${res.webhook.name}".`,
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to rotate webhook signing secret.',
      });
    },
  });

  const deleteWebhookMutation = useMutation({
    mutationFn: (vars: { orgId: string; id: string }) => platformAPI.deleteAgentWebhook(vars.id),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setRevealedSecret((cur) => (cur?.webhookId === vars.id ? null : cur));
      setNotice({ tone: 'success', text: 'Deleted agent webhook.' });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['agent-webhooks', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to delete agent webhook.',
      });
    },
  });

  const dispatchAgentMutation = useMutation({
    mutationFn: (vars: { orgId: string; recordId: string; reason: string }) =>
      platformAPI.dispatchAgent(vars.recordId, {
        reason: vars.reason || 'Manual dispatch from Agents & MCP Hub',
      }),
    onSuccess: async (res, vars) => {
      await queryClient.invalidateQueries({
        queryKey: ['agent-deliveries', vars.orgId, vars.recordId],
      });
      if (activeOrgIdRef.current !== vars.orgId || activeRecordIdRef.current !== vars.recordId) {
        return;
      }
      setNotice({
        tone: 'success',
        text: `Enqueued ${res.deliveries.length} signed agent dispatch delivery(s) with single-record qtk_agt_ token.`,
      });
      setDispatchReason('');
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({
          queryKey: ['quarantines-active-for-agent', vars.orgId],
        });
        void queryClient.invalidateQueries({
          queryKey: ['agent-deliveries', vars.orgId, vars.recordId],
        });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to dispatch agent.',
      });
    },
  });

  const toggleEvent = (eventId: string) => {
    setWhEvents((prev) =>
      prev.includes(eventId) ? prev.filter((e) => e !== eventId) : [...prev, eventId],
    );
  };

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600);
    } catch {
      // ignore
    }
  };

  const apiBase = buildPlatformWebhookBaseURL(publicApiBaseURL);
  const mcpEndpoint = `${apiBase}/mcp`;

  const snippets: Record<MCPClientId, { label: string; content: string }> = {
    claude: {
      label: 'Claude Code',
      content: `# Add Quarantine Guard Streamable HTTP MCP server to Claude Code
claude mcp add --transport http quarantine-guard ${mcpEndpoint} \\
  --header "Authorization: Bearer \${QUARANTINE_AGENT_KEY}"`,
    },
    cursor: {
      label: 'Cursor (.cursor/mcp.json)',
      content: JSON.stringify(
        {
          mcpServers: {
            'quarantine-guard': {
              url: mcpEndpoint,
              headers: {
                Authorization: 'Bearer ${env:QUARANTINE_AGENT_KEY}',
              },
            },
          },
        },
        null,
        2,
      ),
    },
    antigravity: {
      label: 'Antigravity (mcp_config.json)',
      content: JSON.stringify(
        {
          mcpServers: {
            'quarantine-guard': {
              serverUrl: mcpEndpoint,
              headers: {
                Authorization: 'Bearer <qtk_live_agent_key>',
              },
            },
          },
        },
        null,
        2,
      ),
    },
    http: {
      label: 'Streamable HTTP (cURL)',
      content: `curl -sS -X POST "${mcpEndpoint}" \\
  -H "Authorization: Bearer \${QUARANTINE_AGENT_KEY}" \\
  -H "Content-Type: application/json" \\
  -H "Accept: application/json, text/event-stream" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose_repo_setup","arguments":{"repo":"<repo-uuid>"}}}'`,
    },
  };

  return (
    <div className="space-y-6" data-testid="agent-mcp-hub">
      {notice && (
        <div
          role={notice.tone === 'danger' ? 'alert' : 'status'}
          data-testid="agent-hub-notice"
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

      {/* One-time revealed HMAC signing secret */}
      {revealedSecret && (
        <div
          data-testid="agent-webhook-secret-banner"
          style={{
            backgroundColor: 'var(--status-healthy-bg)',
            borderColor: 'var(--status-healthy-border)',
            color: 'var(--status-healthy-ink)',
          }}
          className="rounded-xl border p-4 space-y-2 text-xs"
        >
          <div className="flex items-center justify-between gap-2 font-semibold">
            <span>
              One-time HMAC signing secret for &ldquo;{revealedSecret.name}&rdquo; — store it now:
            </span>
            <Button size="xs" variant="ghost" onClick={() => setRevealedSecret(null)}>
              Dismiss
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <code
              data-testid="agent-webhook-secret-value"
              className="rounded bg-surface px-2.5 py-1 font-mono text-xs text-ink"
            >
              {revealedSecret.secret}
            </code>
            <Button
              size="xs"
              variant="secondary"
              onClick={() => void copyText('wh-secret', revealedSecret.secret)}
            >
              {copiedId === 'wh-secret' ? (
                <Check className="h-3 w-3" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
              {copiedId === 'wh-secret' ? 'Copied' : 'Copy Secret'}
            </Button>
          </div>
        </div>
      )}

      {/* 1. Outbound Signed Agent Webhooks */}
      <Panel>
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Webhook className="h-4 w-4 text-brand" />
              <span>Outbound HMAC-Signed Agent Webhooks</span>
              <Badge tone="neutral">{webhooks.length} registered</Badge>
            </div>
          }
          description="Dispatch external coding/diagnosis agents on drift or SLA breaches with short-lived single-record qtk_agt_ tokens (auto-revoked on terminal transitions; Invariant #26)."
        />
        <PanelBody className="space-y-5">
          {/* Create Form */}
          <form
            className="grid gap-3 rounded-xl border border-hairline bg-surface-subtle/50 p-4 text-xs sm:grid-cols-2 lg:grid-cols-4"
            onSubmit={(e) => {
              e.preventDefault();
              const urlErr = validateStrictHTTPSURL(whEndpoint, 'Endpoint URL', {
                allowQueryOrFragment: true,
              });
              if (urlErr) {
                setNotice({ tone: 'danger', text: urlErr });
                return;
              }
              const parsedTTL = parseStrictInt(whTTL, 5, 240, 'Token TTL (minutes)');
              if (parsedTTL.error !== undefined) {
                setNotice({ tone: 'danger', text: parsedTTL.error });
                return;
              }
              setNotice(null);
              createWebhookMutation.mutate({
                orgId: org.id,
                name: whName.trim(),
                repo_id: whRepoId || null,
                endpoint_url: whEndpoint.trim(),
                subscribed_events: whEvents,
                token_ttl_minutes: parsedTTL.value,
              });
            }}
          >
            <label className="space-y-1">
              <span className="font-medium text-ink-secondary">Webhook Name</span>
              <input
                required
                data-testid="agent-webhook-name-input"
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
                placeholder="Devin / Claude Triage Bot"
                className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
              />
            </label>

            <label className="space-y-1 lg:col-span-2">
              <span className="font-medium text-ink-secondary">HTTPS Endpoint URL</span>
              <input
                required
                type="url"
                data-testid="agent-webhook-url-input"
                value={whEndpoint}
                onChange={(e) => setWhEndpoint(e.target.value)}
                placeholder="https://agents.example.com/hooks/quarantine"
                className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="font-medium text-ink-secondary">Repo Scope</span>
                <select
                  value={whRepoId}
                  onChange={(e) => setWhRepoId(e.target.value)}
                  className="w-full rounded-md border border-hairline bg-surface px-2 py-1.5 text-xs text-ink"
                >
                  <option value="">All org repos</option>
                  {repos.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.github_full_name}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1">
                <span className="font-medium text-ink-secondary">Token TTL (m)</span>
                <input
                  type="number"
                  min={5}
                  max={240}
                  value={whTTL}
                  onChange={(e) => setWhTTL(e.target.value)}
                  className="w-full rounded-md border border-hairline bg-surface px-2 py-1.5 font-mono text-xs text-ink tabular-nums"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 sm:col-span-2 lg:col-span-4">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-medium text-ink-muted">Events:</span>
                {AGENT_WEBHOOK_EVENTS.map((ev) => (
                  <label key={ev.id} className="inline-flex items-center gap-1.5 text-ink">
                    <input
                      type="checkbox"
                      checked={whEvents.includes(ev.id)}
                      onChange={() => toggleEvent(ev.id)}
                      className="rounded accent-[var(--accent-brand-solid)]"
                    />
                    {ev.label}
                  </label>
                ))}
              </div>
              <Button
                type="submit"
                size="sm"
                variant="brand"
                data-testid="create-agent-webhook-btn"
                disabled={createWebhookMutation.isPending || whEvents.length === 0}
              >
                <Plus className="h-3.5 w-3.5" />
                {createWebhookMutation.isPending ? 'Registering...' : 'Register Webhook'}
              </Button>
            </div>
          </form>

          {/* Webhooks Table */}
          {webhooksError ? (
            <div className="text-xs text-[var(--status-regression-ink)]">
              {webhooksError instanceof Error
                ? webhooksError.message
                : 'Failed to load agent webhooks.'}
            </div>
          ) : webhooksLoading ? (
            <div className="p-6 text-center text-xs text-ink-muted">Loading agent webhooks...</div>
          ) : webhooks.length === 0 ? (
            <EmptyState
              icon={<Webhook className="h-5 w-5" />}
              title="No outbound agent webhooks yet"
              description="Register an HTTPS endpoint above to automatically notify coding or diagnosis agents when drift or SLA breaches occur."
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-hairline">
              <table className="w-full text-left text-xs" data-testid="agent-webhooks-table">
                <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Webhook</th>
                    <th className="px-4 py-2.5 font-medium">Scope &amp; TTL</th>
                    <th className="px-4 py-2.5 font-medium">Subscribed Events</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {webhooks.map((wh) => (
                    <tr key={wh.id} className="hover:bg-surface-hover/35">
                      <td className="px-4 py-3">
                        <div className="font-medium text-ink">{wh.name}</div>
                        <div className="mt-0.5 max-w-xs truncate font-mono text-[11px] text-ink-muted">
                          {wh.endpoint_url}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-ink-secondary">
                          {wh.repo_id ? (repoNameMap.get(wh.repo_id) ?? wh.repo_id) : 'All org repos'}
                        </div>
                        <div className="font-mono text-[11px] text-ink-muted tabular-nums">
                          qtk_agt_ TTL: {wh.token_ttl_minutes}m
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {wh.subscribed_events.map((ev) => (
                            <Badge key={ev} tone="neutral">
                              {ev}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone={wh.enabled ? 'success' : 'neutral'} dot>
                          {wh.enabled ? 'Active' : 'Disabled'}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="xs"
                            variant="secondary"
                            onClick={() =>
                              toggleWebhookMutation.mutate({
                                orgId: org.id,
                                id: wh.id,
                                enabled: !wh.enabled,
                              })
                            }
                          >
                            {wh.enabled ? 'Disable' : 'Enable'}
                          </Button>
                          <Button
                            size="xs"
                            variant="secondary"
                            data-testid={`rotate-agent-webhook-${wh.id}`}
                            disabled={rotateSecretMutation.isPending}
                            onClick={() => {
                              const nextSeq = ++rotateSeqRef.current;
                              rotateSecretMutation.mutate({ orgId: org.id, id: wh.id, seq: nextSeq });
                            }}
                          >
                            <RefreshCw className="h-3 w-3" />
                            Rotate
                          </Button>
                          <Button
                            size="xs"
                            variant="danger"
                            data-testid={`delete-agent-webhook-${wh.id}`}
                            onClick={() => deleteWebhookMutation.mutate({ orgId: org.id, id: wh.id })}
                          >
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelBody>
      </Panel>

      {/* 2. MCP Client Configuration Hub + Manual Dispatch */}
      <div className="grid gap-6 lg:grid-cols-5">
        <Panel className="lg:col-span-3" data-testid="mcp-client-hub">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-brand" />
                <span>Go /mcp v2 Server — Client Configuration</span>
              </div>
            }
            description="Connect Claude Code, Cursor, Antigravity, or custom agents over stateless tenant-scoped Streamable HTTP."
            actions={
              onGoToAPIKeys && (
                <Button size="xs" variant="secondary" onClick={onGoToAPIKeys}>
                  <KeyRound className="h-3 w-3" />
                  Mint Agent Key
                </Button>
              )
            }
          />
          <PanelBody className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5 text-xs">
                {(Object.keys(snippets) as MCPClientId[]).map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setMcpClient(id)}
                    className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                      mcpClient === id
                        ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {snippets[id].label}
                  </button>
                ))}
              </div>

              <Button
                size="xs"
                variant="secondary"
                onClick={() => void copyText('mcp-snippet', snippets[mcpClient].content)}
              >
                {copiedId === 'mcp-snippet' ? (
                  <Check className="h-3 w-3" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedId === 'mcp-snippet' ? 'Copied' : 'Copy Config'}
              </Button>
            </div>

            <pre className="overflow-x-auto rounded-xl border border-hairline bg-surface-subtle p-3.5 font-mono text-xs leading-relaxed text-ink">
              {snippets[mcpClient].content}
            </pre>

            <div className="grid gap-3 sm:grid-cols-2 text-xs">
              <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3 space-y-1">
                <div className="font-semibold text-ink">Available /mcp v2 Resources</div>
                <ul className="space-y-0.5 font-mono text-[11px] text-ink-secondary">
                  <li>quarantine://repos/{'{repo}'}/policy</li>
                  <li>quarantine://records/{'{id}'}/bundle?detail=summary</li>
                  <li>quarantine://records/{'{id}'}/bundle?detail=full</li>
                </ul>
              </div>
              <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3 space-y-1">
                <div className="flex items-center gap-1 font-semibold text-ink">
                  <ShieldCheck className="h-3.5 w-3.5 text-brand" />
                  Invariant #15 Scope Guard
                </div>
                <p className="text-[11px] leading-relaxed text-ink-muted">
                  Recommended agent scopes: <code>quarantine:read</code> +{' '}
                  <code>quarantine:propose</code>. Agent keys can NEVER hold{' '}
                  <code>quarantine:approve</code> and are rate-limited per record.
                </p>
              </div>
            </div>
          </PanelBody>
        </Panel>

        {/* Manual Dispatch & Delivery Log */}
        <Panel className="lg:col-span-2">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-brand" />
                <span>Dispatch &amp; Delivery Log</span>
              </div>
            }
            description="Trigger an agent webhook on any active quarantine record and inspect delivery statuses."
          />
          <PanelBody className="space-y-3 text-xs">
            {activeQuarantines.length === 0 ? (
              <div className="rounded-lg border border-dashed border-strong p-4 text-center text-ink-muted">
                No active quarantine records in this organization yet.
              </div>
            ) : (
              <>
                <label className="block space-y-1">
                  <span className="font-medium text-ink-secondary">Active Quarantine Record</span>
                  <select
                    value={effectiveRecordId}
                    onChange={(e) => setSelectedRecordId(e.target.value)}
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
                  >
                    {activeQuarantines.map((q) => (
                      <option key={q.id} value={q.id}>
                        {q.canonical_name} ({q.status})
                      </option>
                    ))}
                  </select>
                </label>

                <div className="flex gap-2">
                  <input
                    value={dispatchReason}
                    onChange={(e) => setDispatchReason(e.target.value)}
                    placeholder="Reason for agent dispatch..."
                    className="flex-1 rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
                  />
                  <Button
                    size="xs"
                    variant="primary"
                    disabled={
                      !effectiveRecordId || webhooks.length === 0 || dispatchAgentMutation.isPending
                    }
                    onClick={() =>
                      dispatchAgentMutation.mutate({
                        orgId: org.id,
                        recordId: effectiveRecordId,
                        reason: dispatchReason.trim(),
                      })
                    }
                  >
                    <Send className="h-3 w-3" />
                    Dispatch
                  </Button>
                </div>

                <div className="space-y-1.5 pt-1">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                    Recent Deliveries ({deliveries.length})
                  </div>
                  {deliveries.length === 0 ? (
                    <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3 text-center text-[11px] text-ink-muted">
                      No deliveries recorded for this quarantine record.
                    </div>
                  ) : (
                    <div className="max-h-52 divide-y divide-hairline overflow-y-auto rounded-lg border border-hairline">
                      {deliveries.map((d) => (
                        <div key={d.id} className="px-3 py-2 space-y-0.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-medium text-ink">{d.webhook_name}</span>
                            <Badge
                              tone={
                                d.status === 'DELIVERED'
                                  ? 'success'
                                  : d.status === 'FAILED'
                                    ? 'danger'
                                    : 'info'
                              }
                            >
                              {d.status}
                              {d.http_status ? ` (${d.http_status})` : ''}
                            </Badge>
                          </div>
                          <div className="font-mono text-[10px] text-ink-muted">
                            {d.event_type} · attempts: {d.attempt_count}
                          </div>
                          {d.last_error && (
                            <div className="truncate text-[10px] text-[var(--status-regression-ink)]">
                              {d.last_error}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </PanelBody>
        </Panel>
      </div>
    </div>
  );
}
