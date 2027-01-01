'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Check,
  Copy,
  GitBranch,
  KeyRound,
  Link2,
  MessageSquare,
  Plus,
  ShieldCheck,
  Ticket,
  Trash2,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { Badge, Button, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { IntegrationConfig, IntegrationProvider, Organization } from '@/lib/types';
import {
  buildPlatformWebhookBaseURL,
  generateRandomHexSecret,
  parseStrictInt,
  validateStrictHTTPSURL,
} from './policy-meta';

interface IntegrationsManagerProps {
  org: Organization;
  publicApiBaseURL?: string;
}

function useIntegrationQuery(orgId: string, provider: IntegrationProvider) {
  return useQuery({
    queryKey: ['integration-config', orgId, provider],
    queryFn: async (): Promise<IntegrationConfig | null> => {
      try {
        return await platformAPI.getIntegrationConfig(provider);
      } catch (err) {
        if (err instanceof PlatformAPIError && err.status === 404) {
          return null;
        }
        throw err;
      }
    },
  });
}

function parseCSV(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function IntegrationsManager({
  org,
  publicApiBaseURL = '',
}: IntegrationsManagerProps) {
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeOrgIdRef = useRef(org.id);
  useEffect(() => {
    if (activeOrgIdRef.current !== org.id) {
      setRepoBindingDrafts({});
      setNotice(null);
    }
    activeOrgIdRef.current = org.id;
  }, [org.id]);

  const apiBase = buildPlatformWebhookBaseURL(publicApiBaseURL);

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600);
    } catch {
      // ignore clipboard errors in headless environments
    }
  };

  // --- Mode B: GitHub App Installations ---
  const {
    data: installationsData,
    isLoading: installationsLoading,
    error: installationsError,
  } = useQuery({
    queryKey: ['github-installations', org.id],
    queryFn: () => platformAPI.listGitHubInstallations(),
  });
  const installations = installationsData?.items ?? [];

  const {
    data: reposData,
    isLoading: reposLoading,
    error: reposError,
  } = useQuery({
    queryKey: ['repos', org.id],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];
  const [repoBindingDrafts, setRepoBindingDrafts] = useState<Record<string, string>>({});

  const bindRepoInstallationMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      repoId: string;
      installationId: number | null;
      submittedValue: string;
    }) => platformAPI.updateRepoGitHubInstallation(vars.repoId, vars.installationId),
    onSuccess: async (updated, vars) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] }),
        queryClient.invalidateQueries({ queryKey: ['repos'], exact: true }),
      ]);
      if (activeOrgIdRef.current !== vars.orgId) return;
      setRepoBindingDrafts((prev) => {
        if (prev[vars.repoId] !== vars.submittedValue) return prev;
        const next = { ...prev };
        delete next[vars.repoId];
        return next;
      });
      setNotice({
        tone: 'success',
        text: updated.github_installation_id
          ? `Bound ${updated.github_full_name} to GitHub App installation #${updated.github_installation_id}.`
          : `Unbound GitHub App installation from ${updated.github_full_name}.`,
      });
    },
    onError: (err, vars) => {
      if (
        err instanceof PlatformAPIError &&
        (err.status === 403 || err.status === 404 || err.status === 409)
      ) {
        void Promise.all([
          queryClient.invalidateQueries({ queryKey: ['repos', vars.orgId] }),
          queryClient.invalidateQueries({ queryKey: ['github-installations', vars.orgId] }),
        ]);
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to update repository installation binding.',
      });
    },
  });

  const [instIdInput, setInstIdInput] = useState('');
  const [instLoginInput, setInstLoginInput] = useState('');
  const [instAllowedReposInput, setInstAllowedReposInput] = useState('');

  const upsertInstallationMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      installationId: number;
      login: string;
      allowedRepos: string[];
    }) =>
      platformAPI.upsertGitHubInstallation({
        github_installation_id: vars.installationId,
        github_account_login: vars.login,
        allowed_repositories: vars.allowedRepos,
      }),
    onSuccess: async (saved, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['github-installations', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'success',
        text: `Bound GitHub App installation #${saved.github_installation_id} (${saved.github_account_login}).`,
      });
      setInstIdInput('');
      setInstLoginInput('');
      setInstAllowedReposInput('');
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['github-installations', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to bind GitHub installation.',
      });
    },
  });

  // --- GitHub Mode A / PR-Merge Webhook Integration ---
  const ghQuery = useIntegrationQuery(org.id, 'github');
  const [ghTenantId, setGhTenantId] = useState('');
  const [ghBaseURL, setGhBaseURL] = useState('');
  const [ghWebhookSecret, setGhWebhookSecret] = useState('');
  const [ghPathPrefixes, setGhPathPrefixes] = useState('tests');
  const [ghAutoRenames, setGhAutoRenames] = useState(true);
  const [ghAutoBurnIn, setGhAutoBurnIn] = useState(true);
  const [ghBurnInOnTouch, setGhBurnInOnTouch] = useState(true);
  const [ghPublishCheckRuns, setGhPublishCheckRuns] = useState(false);
  const [ghCheckRunName, setGhCheckRunName] = useState('');
  const [ghAppBaseURL, setGhAppBaseURL] = useState('');
  const [ghAllowedApprovers, setGhAllowedApprovers] = useState('');
  const [ghEnabled, setGhEnabled] = useState(true);
  const [ghDirty, setGhDirty] = useState(false);

  const resetGitHubForm = () => {
    setGhTenantId('');
    setGhBaseURL('');
    setGhWebhookSecret('');
    setGhPathPrefixes('tests');
    setGhAutoRenames(true);
    setGhAutoBurnIn(true);
    setGhBurnInOnTouch(true);
    setGhPublishCheckRuns(false);
    setGhCheckRunName('');
    setGhAppBaseURL('');
    setGhAllowedApprovers('');
    setGhEnabled(true);
    setGhDirty(false);
  };

  useEffect(() => {
    if (ghDirty) return;
    if (ghQuery.data === null) {
      resetGitHubForm();
      return;
    }
    if (!ghQuery.data) return;
    setGhTenantId(ghQuery.data.external_tenant_id);
    setGhBaseURL(ghQuery.data.base_url);
    setGhEnabled(ghQuery.data.enabled);
    const s = ghQuery.data.settings ?? {};
    setGhAutoRenames(s.auto_migrate_renames !== false);
    setGhAutoBurnIn(s.auto_burn_in_on_pr_merge !== false);
    setGhBurnInOnTouch(s.trigger_burn_in_on_spec_touch !== false);
    setGhPublishCheckRuns(s.publish_check_runs === true);
    setGhCheckRunName(typeof s.check_run_name === 'string' ? s.check_run_name : '');
    setGhAppBaseURL(typeof s.app_base_url === 'string' ? s.app_base_url : '');
    const prefixes = Array.isArray(s.path_prefixes) ? (s.path_prefixes as string[]) : [];
    setGhPathPrefixes(prefixes.join(', '));
    const approvers = Array.isArray(s.allowed_approver_github_logins)
      ? (s.allowed_approver_github_logins as string[])
      : [];
    setGhAllowedApprovers(approvers.join(', '));
  }, [ghQuery.data, ghDirty]);

  const ghDestChanged = Boolean(
    ghQuery.data &&
      (ghTenantId.trim() !== ghQuery.data.external_tenant_id ||
        ghBaseURL.trim().replace(/\/+$/, '') !== ghQuery.data.base_url),
  );

  const saveGitHubMutation = useMutation({
    mutationFn: (vars: { orgId: string }) => {
      if (ghBaseURL.trim()) {
        const err = validateStrictHTTPSURL(ghBaseURL, 'GitHub API Base URL');
        if (err) throw new Error(err);
      }
      if (ghAppBaseURL.trim()) {
        const err = validateStrictHTTPSURL(ghAppBaseURL, 'GitHub Check Run Dashboard Base URL');
        if (err) throw new Error(err);
      }
      if (ghDestChanged && !ghWebhookSecret.trim()) {
        throw new Error(
          'Re-enter webhook_secret when changing external_tenant_id or base_url (CWE-862).',
        );
      }
      const credentials: Record<string, string> = {};
      if (ghWebhookSecret.trim()) credentials.webhook_secret = ghWebhookSecret.trim();
      const existingSettings = (ghQuery.data?.settings ?? {}) as Record<string, unknown>;
      return platformAPI.upsertIntegrationConfig('github', {
        external_tenant_id: ghTenantId.trim(),
        base_url: ghBaseURL.trim() || undefined,
        credentials: Object.keys(credentials).length > 0 ? credentials : undefined,
        settings: {
          ...existingSettings,
          auto_migrate_renames: ghAutoRenames,
          auto_burn_in_on_pr_merge: ghAutoBurnIn,
          trigger_burn_in_on_spec_touch: ghBurnInOnTouch,
          path_prefixes: parseCSV(ghPathPrefixes),
          publish_check_runs: ghPublishCheckRuns,
          check_run_name: ghCheckRunName.trim() || undefined,
          app_base_url: ghAppBaseURL.trim() || undefined,
          allowed_approver_github_logins: parseCSV(ghAllowedApprovers),
        },
        field_mappings: ghQuery.data?.field_mappings,
        enabled: ghEnabled,
      });
    },
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['integration-config', vars.orgId, 'github'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setGhDirty(false);
      setGhWebhookSecret('');
      setNotice({
        tone: 'success',
        text: 'GitHub webhook integration saved with AES-256-GCM tenant-bound encryption.',
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({
          queryKey: ['integration-config', vars.orgId, 'github'],
        });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to save GitHub integration.',
      });
    },
  });

  // --- Slack Integration ---
  const slackQuery = useIntegrationQuery(org.id, 'slack');
  const [slackTeamId, setSlackTeamId] = useState('');
  const [slackBaseURL, setSlackBaseURL] = useState('https://slack.com/api');
  const [slackChannel, setSlackChannel] = useState('');
  const [slackTeamChannel, setSlackTeamChannel] = useState('');
  const [slackEMChannel, setSlackEMChannel] = useState('');
  const [slackAppBaseURL, setSlackAppBaseURL] = useState('');
  const [slackApprovers, setSlackApprovers] = useState('');
  const [slackBotToken, setSlackBotToken] = useState('');
  const [slackSigningSecret, setSlackSigningSecret] = useState('');
  const [slackEnabled, setSlackEnabled] = useState(true);
  const [slackDirty, setSlackDirty] = useState(false);

  const resetSlackForm = () => {
    setSlackTeamId('');
    setSlackBaseURL('https://slack.com/api');
    setSlackChannel('');
    setSlackTeamChannel('');
    setSlackEMChannel('');
    setSlackAppBaseURL('');
    setSlackApprovers('');
    setSlackBotToken('');
    setSlackSigningSecret('');
    setSlackEnabled(true);
    setSlackDirty(false);
  };

  useEffect(() => {
    if (slackDirty) return;
    if (slackQuery.data === null) {
      resetSlackForm();
      return;
    }
    if (!slackQuery.data) return;
    setSlackTeamId(slackQuery.data.external_tenant_id);
    setSlackBaseURL(slackQuery.data.base_url || 'https://slack.com/api');
    setSlackEnabled(slackQuery.data.enabled);
    const s = slackQuery.data.settings ?? {};
    setSlackChannel(String(s.default_channel ?? ''));
    setSlackTeamChannel(String(s.escalation_team_channel ?? ''));
    setSlackEMChannel(String(s.escalation_em_channel ?? ''));
    setSlackAppBaseURL(String(s.app_base_url ?? ''));
    const approvers = Array.isArray(s.allowed_approver_user_ids)
      ? (s.allowed_approver_user_ids as string[])
      : [];
    setSlackApprovers(approvers.join(', '));
  }, [slackQuery.data, slackDirty]);

  const slackDestChanged = Boolean(
    slackQuery.data &&
      (slackTeamId.trim() !== slackQuery.data.external_tenant_id ||
        slackBaseURL.trim().replace(/\/+$/, '') !== slackQuery.data.base_url),
  );

  const saveSlackMutation = useMutation({
    mutationFn: (vars: { orgId: string }) => {
      const apiURLErr = validateStrictHTTPSURL(
        slackBaseURL || 'https://slack.com/api',
        'Slack API Base URL',
      );
      if (apiURLErr) throw new Error(apiURLErr);
      if (slackAppBaseURL.trim()) {
        const appURLErr = validateStrictHTTPSURL(slackAppBaseURL, 'Web App Deep-Link Base URL');
        if (appURLErr) throw new Error(appURLErr);
      }
      if (slackDestChanged && !slackBotToken.trim()) {
        throw new Error(
          'Re-enter bot_token when changing Slack Team ID or API Base URL (CWE-862).',
        );
      }
      const credentials: Record<string, string> = {};
      if (slackBotToken.trim()) credentials.bot_token = slackBotToken.trim();
      if (slackSigningSecret.trim()) credentials.signing_secret = slackSigningSecret.trim();
      const existingSettings = (slackQuery.data?.settings ?? {}) as Record<string, unknown>;
      return platformAPI.upsertIntegrationConfig('slack', {
        external_tenant_id: slackTeamId.trim(),
        base_url: slackBaseURL.trim() || 'https://slack.com/api',
        credentials: Object.keys(credentials).length > 0 ? credentials : undefined,
        settings: {
          ...existingSettings,
          default_channel: slackChannel.trim(),
          escalation_team_channel: slackTeamChannel.trim() || undefined,
          escalation_em_channel: slackEMChannel.trim() || undefined,
          app_base_url: slackAppBaseURL.trim() || undefined,
          allowed_approver_user_ids: parseCSV(slackApprovers),
        },
        field_mappings: slackQuery.data?.field_mappings,
        enabled: slackEnabled,
      });
    },
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['integration-config', vars.orgId, 'slack'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setSlackDirty(false);
      setSlackBotToken('');
      setSlackSigningSecret('');
      setNotice({
        tone: 'success',
        text: 'Slack workspace verified (auth.test) and saved securely.',
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({
          queryKey: ['integration-config', vars.orgId, 'slack'],
        });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to save Slack integration.',
      });
    },
  });

  // --- Jira Integration ---
  const jiraQuery = useIntegrationQuery(org.id, 'jira');
  const [jiraCloudId, setJiraCloudId] = useState('');
  const [jiraBaseURL, setJiraBaseURL] = useState('');
  const [jiraProjectKey, setJiraProjectKey] = useState('');
  const [jiraIssueType, setJiraIssueType] = useState('Bug');
  const [jiraDoneStatuses, setJiraDoneStatuses] = useState('Done, Closed, Resolved');
  const [jiraEmail, setJiraEmail] = useState('');
  const [jiraClearEmail, setJiraClearEmail] = useState(false);
  const [jiraAPIToken, setJiraAPIToken] = useState('');
  const [jiraWebhookSecret, setJiraWebhookSecret] = useState('');
  const [jiraEnabled, setJiraEnabled] = useState(true);
  const [jiraDirty, setJiraDirty] = useState(false);

  const resetJiraForm = () => {
    setJiraCloudId('');
    setJiraBaseURL('');
    setJiraProjectKey('');
    setJiraIssueType('Bug');
    setJiraDoneStatuses('Done, Closed, Resolved');
    setJiraEmail('');
    setJiraClearEmail(false);
    setJiraAPIToken('');
    setJiraWebhookSecret('');
    setJiraEnabled(true);
    setJiraDirty(false);
  };

  useEffect(() => {
    if (jiraDirty) return;
    if (jiraQuery.data === null) {
      resetJiraForm();
      return;
    }
    if (!jiraQuery.data) return;
    setJiraCloudId(jiraQuery.data.external_tenant_id);
    setJiraBaseURL(jiraQuery.data.base_url);
    setJiraEnabled(jiraQuery.data.enabled);
    const s = jiraQuery.data.settings ?? {};
    setJiraProjectKey(String(s.project_key ?? ''));
    setJiraIssueType(String(s.issue_type ?? 'Bug'));
    const done = Array.isArray(s.done_statuses) ? (s.done_statuses as string[]) : [];
    setJiraDoneStatuses(done.length > 0 ? done.join(', ') : 'Done, Closed, Resolved');
  }, [jiraQuery.data, jiraDirty]);

  const jiraDestChanged = Boolean(
    jiraQuery.data &&
      (jiraCloudId.trim() !== jiraQuery.data.external_tenant_id ||
        jiraBaseURL.trim().replace(/\/+$/, '') !== jiraQuery.data.base_url),
  );

  const saveJiraMutation = useMutation({
    mutationFn: (vars: { orgId: string }) => {
      const urlErr = validateStrictHTTPSURL(jiraBaseURL, 'Jira Base URL');
      if (urlErr) throw new Error(urlErr);
      if (jiraDestChanged && !jiraAPIToken.trim()) {
        throw new Error(
          'Re-enter api_token when changing Jira Cloud ID or Base URL (CWE-862).',
        );
      }
      const credentials: Record<string, string> = {};
      if (jiraClearEmail) {
        credentials.email = '';
      } else if (jiraEmail.trim()) {
        credentials.email = jiraEmail.trim();
      }
      if (jiraAPIToken.trim()) credentials.api_token = jiraAPIToken.trim();
      if (jiraWebhookSecret.trim()) credentials.webhook_secret = jiraWebhookSecret.trim();
      // Preserve stored field_mappings and unedited settings (e.g., done_status_categories).
      const existingSettings = (jiraQuery.data?.settings ?? {}) as Record<string, unknown>;
      return platformAPI.upsertIntegrationConfig('jira', {
        external_tenant_id: jiraCloudId.trim(),
        base_url: jiraBaseURL.trim(),
        credentials: Object.keys(credentials).length > 0 ? credentials : undefined,
        settings: {
          ...existingSettings,
          project_key: jiraProjectKey.trim(),
          issue_type: jiraIssueType.trim() || 'Bug',
          done_statuses: parseCSV(jiraDoneStatuses),
        },
        field_mappings: jiraQuery.data?.field_mappings,
        enabled: jiraEnabled,
      });
    },
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['integration-config', vars.orgId, 'jira'] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setJiraDirty(false);
      setJiraEmail('');
      setJiraClearEmail(false);
      setJiraAPIToken('');
      setJiraWebhookSecret('');
      setNotice({
        tone: 'success',
        text: 'Jira site ownership verified and credentials encrypted at rest.',
      });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({
          queryKey: ['integration-config', vars.orgId, 'jira'],
        });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to save Jira integration.',
      });
    },
  });

  const deleteIntegrationMutation = useMutation({
    mutationFn: (vars: { orgId: string; provider: IntegrationProvider }) =>
      platformAPI.deleteIntegrationConfig(vars.provider),
    onSuccess: async (_data, vars) => {
      await queryClient.invalidateQueries({
        queryKey: ['integration-config', vars.orgId, vars.provider],
      });
      if (activeOrgIdRef.current !== vars.orgId) return;
      if (vars.provider === 'github') resetGitHubForm();
      if (vars.provider === 'slack') resetSlackForm();
      if (vars.provider === 'jira') resetJiraForm();
      setNotice({ tone: 'success', text: `Disconnected ${vars.provider} integration.` });
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({
          queryKey: ['integration-config', vars.orgId, vars.provider],
        });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setNotice({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Failed to disconnect integration.',
      });
    },
  });

  const allLoaded =
    !installationsLoading &&
    !reposLoading &&
    !ghQuery.isLoading &&
    !slackQuery.isLoading &&
    !jiraQuery.isLoading;

  const ghWebhookURL = `${apiBase}/api/v1/webhooks/github/${encodeURIComponent(
    ghTenantId.trim() || org.slug,
  )}`;
  const slackWebhookURL = `${apiBase}/api/v1/webhooks/slack/interactions/${encodeURIComponent(
    slackTeamId.trim() || '<team-id>',
  )}`;
  const jiraWebhookURL = `${apiBase}/api/v1/webhooks/jira/${encodeURIComponent(
    jiraCloudId.trim() || '<cloud-id>',
  )}`;

  return (
    <div
      className="space-y-6"
      data-testid="integrations-manager"
      data-loaded={String(allLoaded)}
    >
      {notice && (
        <div
          role={notice.tone === 'danger' ? 'alert' : 'status'}
          data-testid="integrations-notice"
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

      {/* Security Architecture Callout */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface-subtle/60 px-4 py-3 text-xs">
        <div className="flex items-center gap-2 text-ink-secondary">
          <ShieldCheck className="h-4 w-4 shrink-0 text-brand" />
          <span>
            Per-tenant credentials are envelope-encrypted at rest (AES-256-GCM with{' '}
            <code>org_id:provider</code> AAD), verified against external ownership before saving,
            and never returned in plaintext (Invariant #23).
          </span>
        </div>
      </div>

      {/* 1. GitHub — Mode B Installations + Mode A Webhook */}
      <Panel data-testid="integration-card-github">
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <GitBranch className="h-4 w-4 text-brand" />
              <span>GitHub Automation (Mode B App &amp; Mode A Webhook)</span>
              {ghQuery.data ? (
                <Badge tone={ghQuery.data.enabled ? 'success' : 'neutral'} dot>
                  {ghQuery.data.enabled ? 'Webhook Connected' : 'Disabled'}
                </Badge>
              ) : (
                <Badge tone="neutral">Webhook Not Configured</Badge>
              )}
              {installations.length > 0 && (
                <Badge tone="brand">{installations.length} App Installation(s)</Badge>
              )}
            </div>
          }
          description="Bind Mode B GitHub App installations for per-install tokens, or configure Mode A HMAC webhooks for rename migration & PR-merge Burn-In."
        />
        <PanelBody className="grid gap-6 lg:grid-cols-2">
          {/* Mode B: GitHub App Installations */}
          <div className="space-y-4 rounded-xl border border-hairline bg-surface-subtle/40 p-4">
            <div>
              <h3 className="text-xs font-semibold text-ink">
                Mode B — GitHub App Installation Bindings
              </h3>
              <p className="mt-0.5 text-[11px] text-ink-muted">
                Bind your organization&apos;s GitHub App installation ID to authorize repositories
                for Check Runs, CODEOWNERS lookup, PR-diff checks, and workflow dispatches.
              </p>
            </div>

            {installationsError ? (
              <div className="text-xs text-[var(--status-regression-ink)]">
                {installationsError instanceof Error
                  ? installationsError.message
                  : 'Failed to load GitHub installations.'}
              </div>
            ) : installationsLoading ? (
              <div className="text-xs text-ink-muted">Loading GitHub installations...</div>
            ) : installations.length > 0 ? (
              <div
                className="divide-y divide-hairline rounded-lg border border-hairline bg-surface"
                data-testid="github-installations-list"
              >
                {installations.map((inst) => (
                  <div
                    key={inst.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                  >
                    <div>
                      <span className="font-mono font-semibold text-ink">
                        #{inst.github_installation_id}
                      </span>{' '}
                      <span className="text-ink-secondary">({inst.github_account_login})</span>
                      {inst.allowed_repositories.length > 0 && (
                        <div className="mt-0.5 font-mono text-[10px] text-ink-muted">
                          Allowed: {inst.allowed_repositories.join(', ')}
                        </div>
                      )}
                    </div>
                    <Badge tone="success" dot>
                      Bound
                    </Badge>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded-lg border border-dashed border-strong px-3 py-3 text-center text-[11px] text-ink-muted">
                No GitHub App installations bound yet.
              </div>
            )}

            <form
              className="space-y-2.5 border-t border-hairline pt-3 text-xs"
              onSubmit={(e) => {
                e.preventDefault();
                const parsed = parseStrictInt(
                  instIdInput,
                  1,
                  Number.MAX_SAFE_INTEGER,
                  'GitHub Installation ID',
                );
                if (parsed.error !== undefined) {
                  setNotice({ tone: 'danger', text: parsed.error });
                  return;
                }
                setNotice(null);
                upsertInstallationMutation.mutate({
                  orgId: org.id,
                  installationId: parsed.value,
                  login: instLoginInput.trim(),
                  allowedRepos: parseCSV(instAllowedReposInput),
                });
              }}
            >
              <div className="grid gap-2.5 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Installation ID</span>
                  <input
                    required
                    type="number"
                    min={1}
                    data-testid="gh-install-id-input"
                    value={instIdInput}
                    onChange={(e) => setInstIdInput(e.target.value)}
                    placeholder="e.g. 54321098"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink tabular-nums"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">GitHub Org / Account Login</span>
                  <input
                    required
                    data-testid="gh-install-login-input"
                    value={instLoginInput}
                    onChange={(e) => setInstLoginInput(e.target.value)}
                    placeholder="acme"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-medium text-ink-secondary">
                  Allowed Repositories (optional CSV, e.g. <code>acme/web-e2e</code>)
                </span>
                <input
                  data-testid="gh-install-repos-input"
                  value={instAllowedReposInput}
                  onChange={(e) => setInstAllowedReposInput(e.target.value)}
                  placeholder="Leave blank for all repos under login"
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </label>
              <Button
                type="submit"
                size="xs"
                variant="primary"
                data-testid="bind-gh-installation-btn"
                disabled={upsertInstallationMutation.isPending}
              >
                <Plus className="h-3 w-3" />
                {upsertInstallationMutation.isPending ? 'Binding...' : 'Bind Installation'}
              </Button>
            </form>

            {/* Upgrade / Bind Existing Repositories to Mode B */}
            <div className="space-y-2 border-t border-hairline pt-3">
              <div>
                <h4 className="text-xs font-semibold text-ink">Repository Installation Bindings</h4>
                <p className="mt-0.5 text-[11px] text-ink-muted">
                  Attach or detach a bound Mode B installation on any registered repository. In
                  GitHub App deployments, a binding is required for workflow reruns, PR-diff checks,
                  and CODEOWNERS lookup.
                </p>
              </div>
              {reposError ? (
                <div className="text-xs text-[var(--status-regression-ink)]">
                  {reposError instanceof Error ? reposError.message : 'Failed to load repositories.'}
                </div>
              ) : reposLoading ? (
                <div className="text-xs text-ink-muted">Loading repositories...</div>
              ) : repos.length === 0 ? (
                <div className="rounded-lg border border-dashed border-strong px-3 py-2 text-center text-[11px] text-ink-muted">
                  No repositories registered yet.
                </div>
              ) : (
                <div
                  className="divide-y divide-hairline rounded-lg border border-hairline bg-surface"
                  data-testid="repo-installation-bindings-list"
                >
                  {repos.map((repo) => {
                    const currentVal = repo.github_installation_id
                      ? String(repo.github_installation_id)
                      : '';
                    const selectedVal =
                      repoBindingDrafts[repo.id] !== undefined
                        ? repoBindingDrafts[repo.id]
                        : currentVal;
                    const dirty = selectedVal !== currentVal;
                    const isUpdatingThis =
                      bindRepoInstallationMutation.isPending &&
                      bindRepoInstallationMutation.variables?.repoId === repo.id;
                    return (
                      <div
                        key={repo.id}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono font-medium text-ink">
                            {repo.github_full_name}
                          </div>
                          <div className="mt-0.5 text-[10px] text-ink-muted">
                            {repo.github_installation_id
                              ? `Bound to installation #${repo.github_installation_id}`
                              : 'Unbound'}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <select
                            aria-label={`GitHub installation for ${repo.github_full_name}`}
                            data-testid={`repo-install-select-${repo.github_full_name}`}
                            disabled={isUpdatingThis}
                            value={selectedVal}
                            onChange={(e) =>
                              setRepoBindingDrafts((prev) => ({
                                ...prev,
                                [repo.id]: e.target.value,
                              }))
                            }
                            className="rounded-md border border-hairline bg-surface px-2 py-1 font-mono text-[11px] text-ink disabled:opacity-50"
                          >
                            <option value="">Unbound</option>
                            {installations.map((inst) => (
                              <option
                                key={inst.github_installation_id}
                                value={String(inst.github_installation_id)}
                              >
                                #{inst.github_installation_id} ({inst.github_account_login})
                              </option>
                            ))}
                            {repo.github_installation_id &&
                              !installations.some(
                                (i) => i.github_installation_id === repo.github_installation_id,
                              ) && (
                                <option value={String(repo.github_installation_id)}>
                                  #{repo.github_installation_id}
                                </option>
                              )}
                          </select>
                          <Button
                            size="xs"
                            variant={dirty ? 'primary' : 'secondary'}
                            data-testid={`repo-install-save-${repo.github_full_name}`}
                            disabled={!dirty || bindRepoInstallationMutation.isPending}
                            onClick={() => {
                              setNotice(null);
                              let parsedID: number | null = null;
                              if (selectedVal !== '') {
                                const parsed = parseStrictInt(
                                  selectedVal,
                                  1,
                                  Number.MAX_SAFE_INTEGER,
                                  'GitHub Installation ID',
                                );
                                if (parsed.error !== undefined) {
                                  setNotice({ tone: 'danger', text: parsed.error });
                                  return;
                                }
                                parsedID = parsed.value;
                              }
                              bindRepoInstallationMutation.mutate({
                                orgId: org.id,
                                repoId: repo.id,
                                installationId: parsedID,
                                submittedValue: selectedVal,
                              });
                            }}
                          >
                            {isUpdatingThis ? 'Saving...' : 'Save'}
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Mode A: PR-Merge & Rename Webhook */}
          <form
            className="space-y-3 rounded-xl border border-hairline bg-surface-subtle/40 p-4 text-xs"
            onSubmit={(e) => {
              e.preventDefault();
              saveGitHubMutation.mutate({ orgId: org.id });
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-semibold text-ink">
                Mode A — Inbound GitHub Webhook &amp; <code>path_prefixes</code>
              </h3>
              {ghQuery.data && (
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() =>
                    deleteIntegrationMutation.mutate({ orgId: org.id, provider: 'github' })
                  }
                  disabled={deleteIntegrationMutation.isPending}
                >
                  <Trash2 className="h-3 w-3" />
                  Disconnect
                </Button>
              )}
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="font-medium text-ink-secondary">
                  External Tenant ID (slug or installation ID)
                </span>
                <input
                  required
                  data-testid="gh-webhook-tenant-input"
                  value={ghTenantId}
                  onChange={(e) => {
                    setGhTenantId(e.target.value);
                    setGhDirty(true);
                  }}
                  placeholder={org.slug}
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </label>
              <label className="space-y-1">
                <span className="font-medium text-ink-secondary">
                  API Base URL (optional GHE HTTPS)
                </span>
                <input
                  value={ghBaseURL}
                  onChange={(e) => {
                    setGhBaseURL(e.target.value);
                    setGhDirty(true);
                  }}
                  placeholder="https://api.github.com"
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </label>
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-medium text-ink-secondary">HMAC Webhook Secret</span>
                {ghQuery.data?.credentials_configured?.webhook_secret && (
                  <Badge tone="success">Secret Stored</Badge>
                )}
              </div>
              <div className="flex gap-2">
                <input
                  type="password"
                  data-testid="gh-webhook-secret-input"
                  value={ghWebhookSecret}
                  onChange={(e) => {
                    setGhWebhookSecret(e.target.value);
                    setGhDirty(true);
                  }}
                  placeholder={
                    ghDestChanged
                      ? 'Re-enter secret for updated tenant/URL'
                      : ghQuery.data?.credentials_configured?.webhook_secret
                        ? 'Leave blank to keep stored secret'
                        : 'Enter or generate secret'
                  }
                  className="flex-1 rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => {
                    setGhWebhookSecret(generateRandomHexSecret(24));
                    setGhDirty(true);
                  }}
                >
                  <KeyRound className="h-3 w-3" />
                  Generate
                </Button>
                {ghWebhookSecret && (
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => void copyText('gh-secret', ghWebhookSecret)}
                  >
                    {copiedId === 'gh-secret' ? (
                      <Check className="h-3 w-3" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    Copy
                  </Button>
                )}
              </div>
              {ghDestChanged && (
                <p className="text-[11px] text-[var(--status-drift-ink)]">
                  Changing external tenant ID or base URL requires re-entering the webhook secret.
                </p>
              )}
            </div>

            <label className="block space-y-1">
              <span className="font-medium text-ink-secondary">
                Test Root <code>path_prefixes</code> (CSV, e.g. Playwright <code>testDir</code>)
              </span>
              <input
                data-testid="gh-path-prefixes-input"
                value={ghPathPrefixes}
                onChange={(e) => {
                  setGhPathPrefixes(e.target.value);
                  setGhDirty(true);
                }}
                placeholder="tests, apps/web/e2e"
                className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
              />
            </label>

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="inline-flex items-center gap-1.5 text-ink">
                <input
                  type="checkbox"
                  checked={ghAutoRenames}
                  onChange={(e) => {
                    setGhAutoRenames(e.target.checked);
                    setGhDirty(true);
                  }}
                  className="rounded accent-[var(--accent-brand-solid)]"
                />
                Auto-migrate renames
              </label>
              <label className="inline-flex items-center gap-1.5 text-ink">
                <input
                  type="checkbox"
                  checked={ghAutoBurnIn}
                  onChange={(e) => {
                    setGhAutoBurnIn(e.target.checked);
                    setGhDirty(true);
                  }}
                  className="rounded accent-[var(--accent-brand-solid)]"
                />
                Burn-In on linked PR merge
              </label>
              <label className="inline-flex items-center gap-1.5 text-ink">
                <input
                  type="checkbox"
                  checked={ghBurnInOnTouch}
                  onChange={(e) => {
                    setGhBurnInOnTouch(e.target.checked);
                    setGhDirty(true);
                  }}
                  className="rounded accent-[var(--accent-brand-solid)]"
                />
                Burn-In on spec file edit
              </label>
              <label className="inline-flex items-center gap-1.5 text-ink">
                <input
                  type="checkbox"
                  data-testid="gh-publish-check-runs-checkbox"
                  checked={ghPublishCheckRuns}
                  onChange={(e) => {
                    setGhPublishCheckRuns(e.target.checked);
                    setGhDirty(true);
                  }}
                  className="rounded accent-[var(--accent-brand-solid)]"
                />
                Publish GitHub App Check Runs (interactive buttons)
              </label>
              <label className="inline-flex items-center gap-1.5 text-ink">
                <input
                  type="checkbox"
                  checked={ghEnabled}
                  onChange={(e) => {
                    setGhEnabled(e.target.checked);
                    setGhDirty(true);
                  }}
                  className="rounded accent-[var(--accent-brand-solid)]"
                />
                Enabled
              </label>
            </div>

            <div className="space-y-2.5 rounded-lg border border-hairline bg-surface p-3">
              <div>
                <h4 className="font-semibold text-ink">
                  GitHub App Interactive Check Run Buttons (<code>check_run.requested_action</code>)
                </h4>
                <p className="mt-0.5 text-[11px] text-ink-muted">
                  Requires Mode B GitHub App with <code>checks: write</code> and{' '}
                  <code>check_run</code> webhook events. Approver allowlist is fail-closed
                  (Invariant #15): only listed human GitHub logins can click action buttons.
                </p>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">
                    Check Run Name (optional)
                  </span>
                  <input
                    data-testid="gh-check-run-name-input"
                    value={ghCheckRunName}
                    onChange={(e) => {
                      setGhCheckRunName(e.target.value);
                      setGhDirty(true);
                    }}
                    placeholder="Quarantine Platform"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">
                    Web App Deep-Link Base URL (https://)
                  </span>
                  <input
                    data-testid="gh-app-base-url-input"
                    value={ghAppBaseURL}
                    onChange={(e) => {
                      setGhAppBaseURL(e.target.value);
                      setGhDirty(true);
                    }}
                    placeholder="https://quarantine.example.com"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="font-medium text-ink-secondary">
                  Allowed Approver GitHub Logins (CSV — fail-closed)
                </span>
                <input
                  data-testid="gh-allowed-approvers-input"
                  value={ghAllowedApprovers}
                  onChange={(e) => {
                    setGhAllowedApprovers(e.target.value);
                    setGhDirty(true);
                  }}
                  placeholder="alice-approver, bob-reviewer"
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </label>
            </div>

            <div className="rounded-lg border border-hairline bg-surface px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-ink-muted">
                <span className="inline-flex items-center gap-1">
                  <Link2 className="h-3 w-3" />
                  Webhook Payload URL
                </span>
                <button
                  type="button"
                  onClick={() => void copyText('gh-url', ghWebhookURL)}
                  className="font-medium text-brand hover:underline"
                >
                  {copiedId === 'gh-url' ? 'Copied' : 'Copy URL'}
                </button>
              </div>
              <code className="mt-1 block truncate font-mono text-[11px] text-ink">
                {ghWebhookURL}
              </code>
            </div>

            <Button
              type="submit"
              size="sm"
              variant="brand"
              data-testid="save-gh-integration-btn"
              disabled={!ghQuery.isSuccess || saveGitHubMutation.isPending || !ghTenantId.trim()}
            >
              {saveGitHubMutation.isPending ? 'Saving...' : 'Save GitHub Webhook'}
            </Button>
          </form>
        </PanelBody>
      </Panel>

      {/* 2. Slack & 3. Jira side-by-side */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Slack */}
        <Panel data-testid="integration-card-slack">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <MessageSquare className="h-4 w-4 text-brand" />
                <span>Slack Approval &amp; Drift Cards</span>
                {slackQuery.data ? (
                  <Badge tone={slackQuery.data.enabled ? 'success' : 'neutral'} dot>
                    {slackQuery.data.enabled ? 'Connected' : 'Disabled'}
                  </Badge>
                ) : (
                  <Badge tone="neutral">Not Connected</Badge>
                )}
              </div>
            }
            description="Interactive Block Kit approval/drift/Undo cards with fail-closed Slack approver allowlist."
            actions={
              slackQuery.data && (
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() =>
                    deleteIntegrationMutation.mutate({ orgId: org.id, provider: 'slack' })
                  }
                  disabled={deleteIntegrationMutation.isPending}
                >
                  <Trash2 className="h-3 w-3" />
                  Disconnect
                </Button>
              )
            }
          />
          <PanelBody>
            <form
              className="space-y-3 text-xs"
              onSubmit={(e) => {
                e.preventDefault();
                saveSlackMutation.mutate({ orgId: org.id });
              }}
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Slack Team ID</span>
                  <input
                    required
                    value={slackTeamId}
                    onChange={(e) => {
                      setSlackTeamId(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder="T01234567"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Default Channel ID</span>
                  <input
                    required
                    value={slackChannel}
                    onChange={(e) => {
                      setSlackChannel(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder="C01234567"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Tier 2 Team Channel (opt.)</span>
                  <input
                    value={slackTeamChannel}
                    onChange={(e) => {
                      setSlackTeamChannel(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder="C_TEAM_ESC"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Tier 3 EM Channel (opt.)</span>
                  <input
                    value={slackEMChannel}
                    onChange={(e) => {
                      setSlackEMChannel(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder="C_EM_ESC"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="font-medium text-ink-secondary">
                  Allowed Human Approver Slack User IDs (CSV, fail-closed)
                </span>
                <input
                  value={slackApprovers}
                  onChange={(e) => {
                    setSlackApprovers(e.target.value);
                    setSlackDirty(true);
                  }}
                  placeholder="U01ALICE, U02BOB"
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">
                    Bot Token {slackQuery.data?.credentials_configured?.bot_token ? '(Stored)' : ''}
                  </span>
                  <input
                    type="password"
                    value={slackBotToken}
                    onChange={(e) => {
                      setSlackBotToken(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder={
                      slackDestChanged
                        ? 'Re-enter bot_token for updated destination'
                        : slackQuery.data?.credentials_configured?.bot_token
                          ? 'Leave blank to retain'
                          : 'xoxb-...'
                    }
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">
                    Signing Secret{' '}
                    {slackQuery.data?.credentials_configured?.signing_secret ? '(Stored)' : ''}
                  </span>
                  <input
                    type="password"
                    value={slackSigningSecret}
                    onChange={(e) => {
                      setSlackSigningSecret(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder={
                      slackQuery.data?.credentials_configured?.signing_secret
                        ? 'Leave blank to retain'
                        : 'Slack signing secret'
                    }
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>
              {slackDestChanged && (
                <p className="text-[11px] text-[var(--status-drift-ink)]">
                  Changing Slack Team ID or API Base URL requires re-entering the bot token.
                </p>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Slack API Base URL (HTTPS)</span>
                  <input
                    value={slackBaseURL}
                    onChange={(e) => {
                      setSlackBaseURL(e.target.value);
                      setSlackDirty(true);
                    }}
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Web App Deep-Link Base URL</span>
                  <input
                    value={slackAppBaseURL}
                    onChange={(e) => {
                      setSlackAppBaseURL(e.target.value);
                      setSlackDirty(true);
                    }}
                    placeholder="https://quarantine.your-org.com"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>

              <div className="rounded-lg border border-hairline bg-surface-subtle/50 px-3 py-2">
                <div className="flex items-center justify-between text-[11px] text-ink-muted">
                  <span>Interactivity Request URL</span>
                  <button
                    type="button"
                    onClick={() => void copyText('slack-url', slackWebhookURL)}
                    className="font-medium text-brand hover:underline"
                  >
                    {copiedId === 'slack-url' ? 'Copied' : 'Copy URL'}
                  </button>
                </div>
                <code className="mt-1 block truncate font-mono text-[11px] text-ink">
                  {slackWebhookURL}
                </code>
              </div>

              <div className="flex items-center justify-between pt-1">
                <label className="inline-flex items-center gap-1.5 text-ink">
                  <input
                    type="checkbox"
                    checked={slackEnabled}
                    onChange={(e) => {
                      setSlackEnabled(e.target.checked);
                      setSlackDirty(true);
                    }}
                    className="rounded accent-[var(--accent-brand-solid)]"
                  />
                  Enabled
                </label>
                <Button
                  type="submit"
                  size="sm"
                  variant="primary"
                  disabled={
                    !slackQuery.isSuccess ||
                    saveSlackMutation.isPending ||
                    !slackTeamId.trim() ||
                    !slackChannel.trim()
                  }
                >
                  {saveSlackMutation.isPending ? 'Verifying...' : 'Verify & Save Slack'}
                </Button>
              </div>
            </form>
          </PanelBody>
        </Panel>

        {/* Jira */}
        <Panel data-testid="integration-card-jira">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <Ticket className="h-4 w-4 text-brand" />
                <span>Jira Issue Sync &amp; Done → Burn-In</span>
                {jiraQuery.data ? (
                  <Badge tone={jiraQuery.data.enabled ? 'success' : 'neutral'} dot>
                    {jiraQuery.data.enabled ? 'Connected' : 'Disabled'}
                  </Badge>
                ) : (
                  <Badge tone="neutral">Not Connected</Badge>
                )}
              </div>
            }
            description="Async idempotent ticket creation (never blocks quarantine) + Done webhook triggering Burn-In (Invariant #14)."
            actions={
              jiraQuery.data && (
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() =>
                    deleteIntegrationMutation.mutate({ orgId: org.id, provider: 'jira' })
                  }
                  disabled={deleteIntegrationMutation.isPending}
                >
                  <Trash2 className="h-3 w-3" />
                  Disconnect
                </Button>
              )
            }
          />
          <PanelBody>
            <form
              className="space-y-3 text-xs"
              onSubmit={(e) => {
                e.preventDefault();
                saveJiraMutation.mutate({ orgId: org.id });
              }}
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Jira Cloud / Site ID</span>
                  <input
                    required
                    value={jiraCloudId}
                    onChange={(e) => {
                      setJiraCloudId(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder="your-site-cloud-id"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Jira Base URL (HTTPS)</span>
                  <input
                    required
                    value={jiraBaseURL}
                    onChange={(e) => {
                      setJiraBaseURL(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder="https://your-org.atlassian.net"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Project Key</span>
                  <input
                    required
                    value={jiraProjectKey}
                    onChange={(e) => {
                      setJiraProjectKey(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder="QA"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">Issue Type</span>
                  <input
                    value={jiraIssueType}
                    onChange={(e) => {
                      setJiraIssueType(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder="Bug"
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="font-medium text-ink-secondary">
                  Done Status Names (CSV triggering Burn-In)
                </span>
                <input
                  value={jiraDoneStatuses}
                  onChange={(e) => {
                    setJiraDoneStatuses(e.target.value);
                    setJiraDirty(true);
                  }}
                  className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink"
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="block space-y-1">
                    <span className="font-medium text-ink-secondary">
                      Service Account Email{' '}
                      {jiraQuery.data?.credentials_configured?.email ? '(Stored)' : ''}
                    </span>
                    <input
                      value={jiraEmail}
                      disabled={jiraClearEmail}
                      onChange={(e) => {
                        setJiraEmail(e.target.value);
                        setJiraDirty(true);
                      }}
                      placeholder={
                        jiraQuery.data?.credentials_configured?.email
                          ? 'Leave blank to retain'
                          : 'bot@your-org.com (optional)'
                      }
                      className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 text-xs text-ink disabled:opacity-50"
                    />
                  </label>
                  {jiraQuery.data?.credentials_configured?.email && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-ink-muted">
                      <input
                        type="checkbox"
                        checked={jiraClearEmail}
                        onChange={(e) => {
                          setJiraClearEmail(e.target.checked);
                          if (e.target.checked) setJiraEmail('');
                          setJiraDirty(true);
                        }}
                        className="rounded accent-[var(--accent-brand-solid)]"
                      />
                      Clear stored email (switch to Bearer token)
                    </label>
                  )}
                </div>

                <label className="space-y-1">
                  <span className="font-medium text-ink-secondary">
                    API Token {jiraQuery.data?.credentials_configured?.api_token ? '(Stored)' : ''}
                  </span>
                  <input
                    type="password"
                    value={jiraAPIToken}
                    onChange={(e) => {
                      setJiraAPIToken(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder={
                      jiraDestChanged
                        ? 'Re-enter api_token for updated site'
                        : jiraQuery.data?.credentials_configured?.api_token
                          ? 'Leave blank to retain'
                          : 'Atlassian API token'
                    }
                    className="w-full rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                </label>
              </div>
              {jiraDestChanged && (
                <p className="text-[11px] text-[var(--status-drift-ink)]">
                  Changing Jira Cloud ID or Base URL requires re-entering the API token.
                </p>
              )}

              <div className="space-y-1">
                <span className="font-medium text-ink-secondary">
                  Inbound Webhook HMAC Secret{' '}
                  {jiraQuery.data?.credentials_configured?.webhook_secret ? '(Stored)' : ''}
                </span>
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={jiraWebhookSecret}
                    onChange={(e) => {
                      setJiraWebhookSecret(e.target.value);
                      setJiraDirty(true);
                    }}
                    placeholder={
                      jiraQuery.data?.credentials_configured?.webhook_secret
                        ? 'Leave blank to retain'
                        : 'Generate or paste secret'
                    }
                    className="flex-1 rounded-md border border-hairline bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => {
                      setJiraWebhookSecret(generateRandomHexSecret(24));
                      setJiraDirty(true);
                    }}
                  >
                    Generate
                  </Button>
                  {jiraWebhookSecret && (
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => void copyText('jira-secret', jiraWebhookSecret)}
                    >
                      {copiedId === 'jira-secret' ? (
                        <Check className="h-3 w-3" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      Copy
                    </Button>
                  )}
                </div>
              </div>

              <div className="rounded-lg border border-hairline bg-surface-subtle/50 px-3 py-2">
                <div className="flex items-center justify-between text-[11px] text-ink-muted">
                  <span>Jira Done Webhook URL</span>
                  <button
                    type="button"
                    onClick={() => void copyText('jira-url', jiraWebhookURL)}
                    className="font-medium text-brand hover:underline"
                  >
                    {copiedId === 'jira-url' ? 'Copied' : 'Copy URL'}
                  </button>
                </div>
                <code className="mt-1 block truncate font-mono text-[11px] text-ink">
                  {jiraWebhookURL}
                </code>
              </div>

              <div className="flex items-center justify-between pt-1">
                <label className="inline-flex items-center gap-1.5 text-ink">
                  <input
                    type="checkbox"
                    checked={jiraEnabled}
                    onChange={(e) => {
                      setJiraEnabled(e.target.checked);
                      setJiraDirty(true);
                    }}
                    className="rounded accent-[var(--accent-brand-solid)]"
                  />
                  Enabled
                </label>
                <Button
                  type="submit"
                  size="sm"
                  variant="primary"
                  disabled={
                    !jiraQuery.isSuccess ||
                    saveJiraMutation.isPending ||
                    !jiraCloudId.trim() ||
                    !jiraBaseURL.trim() ||
                    !jiraProjectKey.trim()
                  }
                >
                  {saveJiraMutation.isPending ? 'Verifying...' : 'Verify & Save Jira'}
                </Button>
              </div>
            </form>
          </PanelBody>
        </Panel>
      </div>
    </div>
  );
}
