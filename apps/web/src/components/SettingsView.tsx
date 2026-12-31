'use client';

import { useQuery } from '@tanstack/react-query';
import { Bot, KeyRound, Plug, SlidersHorizontal, Wand2 } from 'lucide-react';
import { useSearchParams } from 'next/navigation';
import { useEffect, useState } from 'react';

import { AgentMCPHub } from '@/components/settings/AgentMCPHub';
import { APIKeysManager } from '@/components/settings/APIKeysManager';
import { IntegrationsManager } from '@/components/settings/IntegrationsManager';
import { OnboardingWizard } from '@/components/settings/OnboardingWizard';
import { PolicyProvenanceEditor } from '@/components/settings/PolicyProvenanceEditor';
import { Badge, Button, PageHeader } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';

export type SettingsTab = 'policy' | 'onboarding' | 'integrations' | 'agents' | 'keys';

const VALID_TABS = new Set<SettingsTab>(['policy', 'onboarding', 'integrations', 'agents', 'keys']);

const TAB_ITEMS: Array<{
  id: SettingsTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'policy', label: 'Policy & Provenance', icon: SlidersHorizontal },
  { id: 'onboarding', label: 'Onboarding Wizard', icon: Wand2 },
  { id: 'integrations', label: 'Integrations', icon: Plug },
  { id: 'agents', label: 'Agents & MCP', icon: Bot },
  { id: 'keys', label: 'API Keys', icon: KeyRound },
];

export function SettingsView({
  initialRepoId = '',
  initialTab = 'policy',
  publicApiBaseURL = '',
}: {
  initialRepoId?: string;
  initialTab?: string;
  publicApiBaseURL?: string;
}) {
  const searchParams = useSearchParams();
  const urlTab = searchParams.get('tab');
  const urlRepoId = searchParams.get('repo_id');

  const resolvedTabParam = urlTab ?? initialTab;
  const activeTab: SettingsTab = VALID_TABS.has(resolvedTabParam as SettingsTab)
    ? (resolvedTabParam as SettingsTab)
    : 'policy';

  const [selectedRepoId, setSelectedRepoId] = useState(urlRepoId || initialRepoId);

  useEffect(() => {
    if (urlRepoId) {
      setSelectedRepoId(urlRepoId);
    } else if (initialRepoId) {
      setSelectedRepoId(initialRepoId);
    }
  }, [urlRepoId, initialRepoId]);

  const {
    data: org,
    isLoading: orgLoading,
    error: orgError,
  } = useQuery({
    queryKey: ['current-org'],
    queryFn: () => platformAPI.getCurrentOrg(),
  });

  const { data: reposData, error: reposError } = useQuery({
    queryKey: ['repos', org?.id ?? 'active'],
    queryFn: () => platformAPI.listRepos(),
    enabled: Boolean(org?.id),
  });
  const repos = reposData?.items ?? [];

  const activePolicyRepoId =
    (selectedRepoId && repos.some((r) => r.id === selectedRepoId) ? selectedRepoId : '') ||
    repos[0]?.id ||
    '';

  const handleTabChange = (nextTab: SettingsTab) => {
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      if (nextTab === 'policy') {
        url.searchParams.delete('tab');
      } else {
        url.searchParams.set('tab', nextTab);
      }
      window.history.replaceState(null, '', url.toString());
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Workspace Control Plane"
        title="Rules, Onboarding & Setup"
        description="Configure organization posture, Shadow Mode trials, repository policy provenance, GitHub/Slack/Jira integrations, outbound agent webhooks, and scoped API keys."
        actions={
          activeTab !== 'onboarding' && (
            <Button
              variant="brand"
              size="sm"
              data-testid="launch-onboarding-wizard-btn"
              onClick={() => handleTabChange('onboarding')}
            >
              <Wand2 className="h-3.5 w-3.5" />
              Setup Wizard
            </Button>
          )
        }
      />

      {/* Active Tenant Summary Strip */}
      {org && (
        <div
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface px-4 py-3 text-xs shadow-[var(--shadow-card)]"
          data-testid="org-summary"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-ink-muted">Active Tenant:</span>
            <span className="font-semibold text-ink">{org.name}</span>
            <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-brand-ink">
              {org.slug}
            </code>
            {Boolean((org.plan_limits as Record<string, unknown> | undefined)?.shadow_mode) && (
              <Badge tone="warning" dot>
                Org Shadow Mode
              </Badge>
            )}
            {Boolean((org.plan_limits as Record<string, unknown> | undefined)?.autonomy_paused) && (
              <Badge tone="danger" dot>
                Autonomy Paused
              </Badge>
            )}
          </div>
          <div className="font-mono text-[11px] text-ink-muted">
            org_id: <span className="text-ink-secondary">{org.id}</span>
          </div>
        </div>
      )}

      {(orgError || reposError) && (
        <div
          role="alert"
          style={{
            backgroundColor: 'var(--status-regression-bg)',
            borderColor: 'var(--status-regression-border)',
            color: 'var(--status-regression-ink)',
          }}
          className="rounded-xl border p-4 text-xs font-medium"
        >
          {orgError instanceof Error
            ? orgError.message
            : reposError instanceof Error
              ? reposError.message
              : 'Failed to load workspace settings.'}
        </div>
      )}

      {/* Control Plane Sub-Navigation Tabs */}
      <div
        role="tablist"
        aria-label="Rules and setup sections"
        className="flex flex-wrap items-center gap-1 border-b border-hairline pb-px"
      >
        {TAB_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              id={`settings-tab-${item.id}`}
              type="button"
              role="tab"
              aria-selected={isActive}
              aria-controls={`settings-tabpanel-${item.id}`}
              data-testid={`settings-tab-${item.id}`}
              onClick={() => handleTabChange(item.id)}
              className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
                isActive
                  ? 'border-brand text-ink'
                  : 'border-transparent text-ink-muted hover:border-strong hover:text-ink'
              }`}
            >
              <Icon className={`h-3.5 w-3.5 ${isActive ? 'text-brand' : 'text-ink-muted'}`} />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      {orgLoading && !org ? (
        <div className="rounded-xl border border-hairline bg-surface p-10 text-center text-xs text-ink-muted">
          Loading organization workspace...
        </div>
      ) : org ? (
        <div
          id={`settings-tabpanel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`settings-tab-${activeTab}`}
        >
          {activeTab === 'policy' && (
            <PolicyProvenanceEditor
              key={org.id}
              org={org}
              repos={repos}
              selectedRepoId={activePolicyRepoId}
              onSelectRepo={setSelectedRepoId}
              onLaunchWizard={() => handleTabChange('onboarding')}
            />
          )}

          {activeTab === 'onboarding' && (
            <OnboardingWizard
              key={org.id}
              org={org}
              repos={repos}
              initialRepoId={activePolicyRepoId}
              publicApiBaseURL={publicApiBaseURL}
              onRepoSelected={setSelectedRepoId}
              onComplete={() => handleTabChange('policy')}
            />
          )}

          {activeTab === 'integrations' && (
            <IntegrationsManager key={org.id} org={org} publicApiBaseURL={publicApiBaseURL} />
          )}

          {activeTab === 'agents' && (
            <AgentMCPHub
              key={org.id}
              org={org}
              repos={repos}
              publicApiBaseURL={publicApiBaseURL}
              onGoToAPIKeys={() => handleTabChange('keys')}
            />
          )}

          {activeTab === 'keys' && <APIKeysManager key={org.id} org={org} repos={repos} />}
        </div>
      ) : null}
    </div>
  );
}
