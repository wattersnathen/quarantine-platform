'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, KeyRound, ShieldCheck, Trash2 } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { Badge, Button, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { Organization, Repository } from '@/lib/types';

const ALL_SCOPES = [
  { id: 'runs:ingest', label: 'runs:ingest (CI uploads)' },
  { id: 'quarantine:read', label: 'quarantine:read (manifests & queue)' },
  { id: 'repos:read', label: 'repos:read (effective policy)' },
  { id: 'repos:write', label: 'repos:write (policy & integrations, human-only)' },
  { id: 'quarantine:propose', label: 'quarantine:propose (proposals)' },
  { id: 'quarantine:approve', label: 'quarantine:approve (human-only)' },
];

export function APIKeysManager({
  org,
  repos,
}: {
  org: Organization;
  repos: Repository[];
}) {
  const queryClient = useQueryClient();
  const [keyName, setKeyName] = useState('');
  const [keyRepoId, setKeyRepoId] = useState('');
  const [actorType, setActorType] = useState<'ci' | 'agent' | 'user'>('ci');
  const [scopes, setScopes] = useState<string[]>([
    'runs:ingest',
    'quarantine:read',
    'repos:read',
  ]);
  const [mintedPlaintext, setMintedPlaintext] = useState<{ id: string; plaintext: string } | null>(
    null,
  );
  const [copiedKey, setCopiedKey] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const activeOrgIdRef = useRef(org.id);

  useEffect(() => {
    activeOrgIdRef.current = org.id;
  }, [org.id]);

  const {
    data: apiKeysData,
    isLoading: apiKeysLoading,
    error: apiKeysError,
  } = useQuery({
    queryKey: ['api-keys', org.id],
    queryFn: () => platformAPI.listAPIKeys(),
  });
  const apiKeys = apiKeysData?.items ?? [];

  const createKeyMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      name: string;
      repo_id: string | null;
      actor_type: 'ci' | 'agent' | 'user';
      scopes: string[];
    }) =>
      platformAPI.createAPIKey({
        name: vars.name,
        repo_id: vars.repo_id,
        actor_type: vars.actor_type,
        scopes: vars.scopes,
      }),
    onSuccess: async (created, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['api-keys', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setFormError(null);
      setKeyName('');
      setMintedPlaintext({ id: created.api_key.id, plaintext: created.plaintext_key });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['api-keys', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setFormError(err instanceof Error ? err.message : 'Failed to create API key');
    },
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (vars: { orgId: string; id: string }) => platformAPI.revokeAPIKey(vars.id),
    onSuccess: async (_data, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['api-keys', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setFormError(null);
      setMintedPlaintext((cur) => (cur?.id === vars.id ? null : cur));
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['api-keys', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setFormError(err instanceof Error ? err.message : 'Failed to revoke key');
    },
  });

  // Invariant #15 & ValidateApprovalAuthority: both quarantine:approve and repos:write are strictly human-only (actor_type === 'user').
  const isScopeDisabled = (actor: 'ci' | 'agent' | 'user', scope: string) =>
    actor !== 'user' && (scope === 'quarantine:approve' || scope === 'repos:write');

  const toggleScope = (scope: string) => {
    if (isScopeDisabled(actorType, scope)) return;
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const handleActorTypeChange = (next: 'ci' | 'agent' | 'user') => {
    setActorType(next);
    // Invariant #15: agents may never hold quarantine:approve; repos:write is human-only.
    setScopes((prev) => prev.filter((s) => !isScopeDisabled(next, s)));
  };

  const copyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1500);
    } catch {
      // ignore clipboard errors in headless browsers
    }
  };

  return (
    <Panel>
      <PanelHeader
        title={
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-brand" />
            <span>Scoped API Keys</span>
          </div>
        }
        description="Mint least-privilege CI, MCP agent, or automation keys. Agent keys are blocked from holding quarantine:approve (Invariant #15)."
      />
      <PanelBody className="space-y-5">
        {formError && (
          <div
            role="alert"
            style={{
              backgroundColor: 'var(--status-regression-bg)',
              borderColor: 'var(--status-regression-border)',
              color: 'var(--status-regression-ink)',
            }}
            className="rounded-xl border px-4 py-3 text-xs font-medium"
          >
            {formError}
          </div>
        )}

        {mintedPlaintext && (
          <div
            data-testid="minted-api-key-banner"
            style={{
              backgroundColor: 'var(--status-healthy-bg)',
              borderColor: 'var(--status-healthy-border)',
              color: 'var(--status-healthy-ink)',
            }}
            className="rounded-xl border p-4 space-y-2"
          >
            <div className="flex items-center justify-between gap-2 text-xs font-semibold">
              <span>
                Copy your new API key now — it is hashed at rest and will not be shown again:
              </span>
              <Button size="xs" variant="ghost" onClick={() => setMintedPlaintext(null)}>
                Dismiss
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <code
                className="rounded bg-surface px-3 py-1.5 font-mono text-xs text-ink"
                data-testid="minted-api-key-value"
              >
                {mintedPlaintext.plaintext}
              </code>
              <Button
                size="xs"
                variant="secondary"
                onClick={() => void copyText(mintedPlaintext.plaintext)}
              >
                {copiedKey ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey ? 'Copied' : 'Copy Key'}
              </Button>
            </div>
          </div>
        )}

        <form
          className="grid gap-4 rounded-xl border border-hairline bg-surface-subtle/50 p-4 sm:grid-cols-3"
          onSubmit={(e) => {
            e.preventDefault();
            createKeyMutation.mutate({
              orgId: org.id,
              name: keyName.trim(),
              repo_id: keyRepoId || null,
              actor_type: actorType,
              scopes,
            });
          }}
        >
          <div>
            <label
              htmlFor="api-key-name-input"
              className="block text-xs font-medium text-ink-secondary"
            >
              Key Name
            </label>
            <input
              id="api-key-name-input"
              required
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="GitHub Actions Playwright CI"
              data-testid="api-key-name-input"
              className="mt-1 w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
            />
          </div>

          <div>
            <label
              htmlFor="api-key-actor-select"
              className="block text-xs font-medium text-ink-secondary"
            >
              Actor Type
            </label>
            <select
              id="api-key-actor-select"
              value={actorType}
              onChange={(e) => handleActorTypeChange(e.target.value as 'ci' | 'agent' | 'user')}
              className="mt-1 w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
            >
              <option value="ci">ci (GitHub Actions / qctl)</option>
              <option value="agent">agent (MCP / no self-approve)</option>
              <option value="user">user (automation)</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="api-key-repo-select"
              className="block text-xs font-medium text-ink-secondary"
            >
              Repository Scope (optional)
            </label>
            <select
              id="api-key-repo-select"
              value={keyRepoId}
              onChange={(e) => setKeyRepoId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-hairline bg-surface px-3 py-1.5 text-xs text-ink"
            >
              <option value="">All org repositories</option>
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.github_full_name}
                </option>
              ))}
            </select>
          </div>

          <div className="sm:col-span-2 flex flex-wrap items-center gap-3">
            {ALL_SCOPES.map((s) => {
              const disabled = isScopeDisabled(actorType, s.id);
              return (
                <label
                  key={s.id}
                  className={`flex items-center gap-1.5 text-xs ${
                    disabled ? 'text-ink-faint line-through' : 'text-ink-secondary'
                  }`}
                >
                  <input
                    type="checkbox"
                    disabled={disabled}
                    checked={scopes.includes(s.id)}
                    onChange={() => toggleScope(s.id)}
                    className="rounded border-strong accent-[var(--accent-brand-solid)]"
                  />
                  {s.label}
                </label>
              );
            })}
          </div>

          <div className="flex items-end justify-end">
            <Button
              type="submit"
              variant="brand"
              disabled={createKeyMutation.isPending || scopes.length === 0}
              data-testid="mint-api-key-btn"
            >
              {createKeyMutation.isPending ? 'Minting...' : 'Mint API Key'}
            </Button>
          </div>
        </form>

        <div className="flex items-center gap-2 text-[11px] text-ink-muted">
          <ShieldCheck className="h-3.5 w-3.5 text-brand" />
          Keys are SHA-256 hashed at rest and strictly bound to tenant{' '}
          <code className="font-mono text-ink-secondary">{org.slug}</code> via PostgreSQL RLS.
        </div>

        {/* Existing Keys Table */}
        {apiKeysError ? (
          <div className="rounded-xl border border-hairline p-4 text-xs text-[var(--status-regression-ink)]">
            {apiKeysError instanceof Error ? apiKeysError.message : 'Failed to load API keys'}
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-hairline">
            <table className="w-full text-left text-xs" data-testid="api-keys-table">
              <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Prefix</th>
                  <th className="px-4 py-2.5 font-medium">Actor</th>
                  <th className="px-4 py-2.5 font-medium">Scopes</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {apiKeysLoading ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-ink-muted">
                      Loading API keys...
                    </td>
                  </tr>
                ) : apiKeys.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-ink-muted">
                      No API keys minted yet.
                    </td>
                  </tr>
                ) : (
                  apiKeys.map((k) => (
                    <tr key={k.id} className="hover:bg-surface-hover/35">
                      <td className="px-4 py-2.5 font-medium text-ink">{k.name}</td>
                      <td className="px-4 py-2.5 font-mono text-ink-secondary">{k.key_prefix}…</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={k.actor_type === 'agent' ? 'violet' : k.actor_type === 'user' ? 'info' : 'neutral'}>
                          {k.actor_type}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-ink-muted">
                        {k.scopes.join(', ')}
                      </td>
                      <td className="px-4 py-2.5">
                        {k.revoked_at ? (
                          <Badge tone="danger">Revoked</Badge>
                        ) : (
                          <Badge tone="success" dot>
                            Active
                          </Badge>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        {!k.revoked_at && (
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() => revokeKeyMutation.mutate({ orgId: org.id, id: k.id })}
                            data-testid={`revoke-key-${k.id}`}
                          >
                            <Trash2 className="h-3 w-3" />
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </PanelBody>
    </Panel>
  );
}
