'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, KeyRound, Plus, Shield, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';

import { platformAPI } from '@/lib/api-client';

const ALL_SCOPES = [
  { id: 'runs:ingest', label: 'runs:ingest (CI uploads)' },
  { id: 'quarantine:read', label: 'quarantine:read (manifests & queue)' },
  { id: 'repos:read', label: 'repos:read (effective policy)' },
  { id: 'repos:write', label: 'repos:write (policy & integrations, human-only)' },
  { id: 'quarantine:propose', label: 'quarantine:propose (proposals)' },
  { id: 'quarantine:approve', label: 'quarantine:approve (human-only)' },
];

export function SettingsView({ initialRepoId = '' }: { initialRepoId?: string }) {
  const queryClient = useQueryClient();

  // Repo form
  const [repoName, setRepoName] = useState('');
  const [selectedRepoId, setSelectedRepoId] = useState(initialRepoId);

  useEffect(() => {
    if (initialRepoId) {
      setSelectedRepoId(initialRepoId);
    }
  }, [initialRepoId]);

  // API key form
  const [keyName, setKeyName] = useState('');
  const [keyRepoId, setKeyRepoId] = useState('');
  const [actorType, setActorType] = useState<'ci' | 'agent' | 'user'>('ci');
  const [scopes, setScopes] = useState<string[]>([
    'runs:ingest',
    'quarantine:read',
    'repos:read',
  ]);
  const [mintedPlaintext, setMintedPlaintext] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const { data: org, error: orgError } = useQuery({
    queryKey: ['current-org'],
    queryFn: () => platformAPI.getCurrentOrg(),
  });

  const {
    data: reposData,
    isLoading: reposLoading,
    error: reposError,
  } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];
  const activePolicyRepoId =
    (selectedRepoId && repos.some((r) => r.id === selectedRepoId) ? selectedRepoId : '') ||
    repos[0]?.id ||
    '';

  const {
    data: effectivePolicy,
    isLoading: policyLoading,
    error: policyError,
  } = useQuery({
    queryKey: ['effective-policy', activePolicyRepoId],
    queryFn: () => platformAPI.getEffectivePolicy(activePolicyRepoId),
    enabled: Boolean(activePolicyRepoId),
  });

  const {
    data: apiKeysData,
    isLoading: apiKeysLoading,
    error: apiKeysError,
  } = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => platformAPI.listAPIKeys(),
  });
  const apiKeys = apiKeysData?.items ?? [];

  const createRepoMutation = useMutation({
    mutationFn: () => platformAPI.createRepo({ github_full_name: repoName.trim() }),
    onSuccess: async (created) => {
      setFormError(null);
      setRepoName('');
      setSelectedRepoId(created.id);
      await queryClient.invalidateQueries({ queryKey: ['repos'] });
    },
    onError: (err) => setFormError(err instanceof Error ? err.message : 'Failed to register repo'),
  });

  const createKeyMutation = useMutation({
    mutationFn: () =>
      platformAPI.createAPIKey({
        name: keyName.trim(),
        repo_id: keyRepoId || null,
        actor_type: actorType,
        scopes,
      }),
    onSuccess: async (created) => {
      setFormError(null);
      setKeyName('');
      setMintedPlaintext(created.plaintext_key);
      await queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (err) => setFormError(err instanceof Error ? err.message : 'Failed to create API key'),
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (id: string) => platformAPI.revokeAPIKey(id),
    onSuccess: async () => {
      setFormError(null);
      await queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (err) => setFormError(err instanceof Error ? err.message : 'Failed to revoke key'),
  });

  const isScopeDisabled = (actor: 'ci' | 'agent' | 'user', scope: string) =>
    (actor === 'agent' && scope === 'quarantine:approve') ||
    (actor !== 'user' && scope === 'repos:write');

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

  const ghaSnippet = `- name: Run Playwright Tests with Quarantine Guard
  uses: your-org/quarantine-action@v1
  with:
    quarantine-api-url: https://api.quarantine.example.com
    quarantine-api-key: \${{ secrets.QUARANTINE_API_KEY }}
    repo-id: ${activePolicyRepoId || '<your-repo-uuid>'}
    report-format: playwright-json
    suite: web-e2e
    command: npx playwright test --reporter=json`;

  const copyText = async (text: string, onDone: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onDone(true);
      setTimeout(() => onDone(false), 1500);
    } catch {
      // ignore clipboard errors in headless browsers
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Setup, API Keys & Effective Policy
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Register repositories, mint tenant/repo-scoped CI API keys for{' '}
          <code className="text-indigo-300">qctl</code>, and inspect resolved policy provenance.
        </p>
      </div>

      {(formError || orgError) && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {formError ?? (orgError instanceof Error ? orgError.message : 'Failed to load organization')}
        </div>
      )}

      {/* Organization Summary */}
      {org && (
        <div
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-wrap items-center justify-between gap-4 text-xs"
          data-testid="org-summary"
        >
          <div>
            <span className="text-slate-400">Active Tenant Organization:</span>{' '}
            <span className="font-semibold text-white">{org.name}</span>{' '}
            <code className="ml-1 rounded bg-slate-950 px-1.5 py-0.5 text-indigo-300">
              {org.slug}
            </code>
          </div>
          <div className="font-mono text-slate-400">
            org_id: <span className="text-slate-200">{org.id}</span>
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Repositories & Policy Inspector */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-white">Repositories</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Each repository gets isolated manifests and resolved policy snapshots.
            </p>
          </div>

          <form
            className="space-y-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              createRepoMutation.mutate();
            }}
          >
            <label
              htmlFor="register-repo-input"
              className="block text-xs font-medium text-slate-300"
            >
              GitHub Repository Full Name
            </label>
            <div className="flex gap-2">
              <input
                id="register-repo-input"
                required
                value={repoName}
                onChange={(e) => setRepoName(e.target.value)}
                placeholder="acme/web-e2e"
                data-testid="repo-name-input"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <button
                type="submit"
                disabled={createRepoMutation.isPending}
                data-testid="register-repo-btn"
                className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                Register
              </button>
            </div>
          </form>

          {reposError ? (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              {reposError instanceof Error ? reposError.message : 'Failed to load repositories'}
            </div>
          ) : reposLoading ? (
            <div className="text-xs text-slate-400">Loading repositories...</div>
          ) : repos.length > 0 ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="policy-repo-select"
                  className="text-xs font-medium text-slate-300"
                >
                  Effective Policy Inspector
                </label>
                <select
                  id="policy-repo-select"
                  value={activePolicyRepoId}
                  onChange={(e) => setSelectedRepoId(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100"
                >
                  {repos.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.github_full_name}
                    </option>
                  ))}
                </select>
              </div>

              {policyError ? (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                  {policyError instanceof Error
                    ? policyError.message
                    : 'Failed to load effective policy'}
                </div>
              ) : policyLoading ? (
                <div className="text-xs text-slate-400">Loading resolved policy...</div>
              ) : (
                effectivePolicy && (
                  <div
                    className="rounded-lg border border-slate-800 bg-slate-950/80 divide-y divide-slate-800/80 text-xs"
                    data-testid="effective-policy-panel"
                  >
                    {Object.entries(effectivePolicy.effective).map(([key, value]) => {
                      const prov = effectivePolicy.provenance[key];
                      const isOverridden = effectivePolicy.non_default_keys.includes(key);
                      return (
                        <div key={key} className="flex items-center justify-between px-3 py-2">
                          <div>
                            <span className="font-mono text-slate-200">{key}</span>
                            {isOverridden && (
                              <span className="ml-2 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                                Overridden from default
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            <code className="font-semibold text-indigo-300">{String(value)}</code>
                            <span className="text-[10px] text-slate-500">
                              {prov?.source ?? 'platform_default'}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )
              )}
            </div>
          ) : null}
        </section>

        {/* GitHub Actions Quickstart */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Zero-Friction GitHub Actions Setup
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Drop into your Playwright workflow—zero test code changes required.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void copyText(ghaSnippet, setCopiedSnippet)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 hover:border-indigo-500"
            >
              {copiedSnippet ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedSnippet ? 'Copied' : 'Copy YAML'}
            </button>
          </div>

          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-indigo-200">
            {ghaSnippet}
          </pre>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400 space-y-1">
            <div className="flex items-center gap-1.5 font-medium text-slate-200">
              <Shield className="h-3.5 w-3.5 text-emerald-400" />
              Fail-Open & Server-Authoritative
            </div>
            <p>
              <code>qctl</code> streams your Playwright run, uploads raw observations, and obeys
              the server&apos;s <code>ci_verdict</code>—automatically failing open to Playwright&apos;s
              native exit code if the platform is unreachable.
            </p>
          </div>
        </section>
      </div>

      {/* API Keys Management */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-indigo-400" />
          <h2 className="text-sm font-semibold text-white">Scoped API Keys</h2>
        </div>

        {mintedPlaintext && (
          <div
            className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2"
            data-testid="minted-api-key-banner"
          >
            <div className="text-xs font-semibold text-emerald-200">
              Copy your new API key now — it is hashed at rest and will not be shown again:
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <code
                className="rounded bg-slate-950 px-3 py-1.5 font-mono text-xs text-emerald-300"
                data-testid="minted-api-key-value"
              >
                {mintedPlaintext}
              </code>
              <button
                type="button"
                onClick={() => void copyText(mintedPlaintext, setCopiedKey)}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                {copiedKey ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey ? 'Copied' : 'Copy Key'}
              </button>
            </div>
          </div>
        )}

        <form
          className="grid gap-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-3"
          onSubmit={(e) => {
            e.preventDefault();
            createKeyMutation.mutate();
          }}
        >
          <div>
            <label
              htmlFor="api-key-name-input"
              className="block text-xs font-medium text-slate-300"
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
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>

          <div>
            <label
              htmlFor="api-key-actor-select"
              className="block text-xs font-medium text-slate-300"
            >
              Actor Type
            </label>
            <select
              id="api-key-actor-select"
              value={actorType}
              onChange={(e) => handleActorTypeChange(e.target.value as 'ci' | 'agent' | 'user')}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              <option value="ci">ci (GitHub Actions / qctl)</option>
              <option value="agent">agent (MCP / no self-approve)</option>
              <option value="user">user (automation)</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="api-key-repo-select"
              className="block text-xs font-medium text-slate-300"
            >
              Repository Scope (optional)
            </label>
            <select
              id="api-key-repo-select"
              value={keyRepoId}
              onChange={(e) => setKeyRepoId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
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
                    disabled ? 'text-slate-600 line-through' : 'text-slate-300'
                  }`}
                >
                  <input
                    type="checkbox"
                    disabled={disabled}
                    checked={scopes.includes(s.id)}
                    onChange={() => toggleScope(s.id)}
                    className="rounded border-slate-600 bg-slate-950"
                  />
                  {s.label}
                </label>
              );
            })}
          </div>

          <div className="flex items-end justify-end">
            <button
              type="submit"
              disabled={createKeyMutation.isPending || scopes.length === 0}
              data-testid="mint-api-key-btn"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {createKeyMutation.isPending ? 'Minting...' : 'Mint API Key'}
            </button>
          </div>
        </form>

        {/* Existing Keys Table */}
        {apiKeysError ? (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200">
            {apiKeysError instanceof Error ? apiKeysError.message : 'Failed to load API keys'}
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-xs" data-testid="api-keys-table">
              <thead className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Name</th>
                  <th className="px-4 py-2.5">Prefix</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Scopes</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {apiKeysLoading ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                      Loading API keys...
                    </td>
                  </tr>
                ) : apiKeys.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                      No API keys minted yet.
                    </td>
                  </tr>
                ) : (
                  apiKeys.map((k) => (
                    <tr key={k.id}>
                      <td className="px-4 py-2.5 font-medium text-white">{k.name}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">{k.key_prefix}…</td>
                      <td className="px-4 py-2.5 font-mono text-indigo-300">{k.actor_type}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{k.scopes.join(', ')}</td>
                      <td className="px-4 py-2.5">
                        {k.revoked_at ? (
                          <span className="text-rose-400">Revoked</span>
                        ) : (
                          <span className="text-emerald-400">Active</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        {!k.revoked_at && (
                          <button
                            type="button"
                            onClick={() => revokeKeyMutation.mutate(k.id)}
                            data-testid={`revoke-key-${k.id}`}
                            className="inline-flex items-center gap-1 rounded border border-rose-500/40 px-2 py-1 text-rose-300 hover:bg-rose-500/15"
                          >
                            <Trash2 className="h-3 w-3" />
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
