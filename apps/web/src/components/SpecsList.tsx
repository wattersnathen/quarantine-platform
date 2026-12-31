'use client';

import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Filter,
  FlaskConical,
  Lock,
  Radar,
  ShieldCheck,
} from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';

import { ModeBadge, OutcomeDot, StateBadge } from '@/components/StateBadge';
import { Badge, Button, EmptyState, PageHeader, Panel } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';
import type { SpecState } from '@/lib/types';

const SPEC_STATES: Array<SpecState | 'ALL'> = [
  'ALL',
  'DRIFT_DETECTED',
  'HEALTHY',
  'QUARANTINED',
  'PROPOSED_QUARANTINE',
  'DIAGNOSING',
  'REGRESSION_ESCALATED',
  'CANDIDATE_RECOVERY',
  'PROPOSED_UNQUARANTINE',
  'RETIRED',
];

const PAGE_SIZE = 50;

type SpecsTab = 'all' | 'flake-radar';

export function SpecsList() {
  const [activeTab, setActiveTab] = useState<SpecsTab>('all');
  const [repoId, setRepoId] = useState<string>('');
  const [state, setState] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [offset, setOffset] = useState<number>(0);
  const [radarDays, setRadarDays] = useState<number>(14);

  const { data: reposData } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  const { data, isLoading, error } = useQuery({
    queryKey: ['specs', repoId, state, search.trim(), offset],
    queryFn: () =>
      platformAPI.listSpecs({
        repo_id: repoId || undefined,
        state: state !== 'ALL' ? state : undefined,
        q: search.trim() || undefined,
        limit: PAGE_SIZE,
        offset,
      }),
    enabled: activeTab === 'all',
  });

  const {
    data: radarData,
    isLoading: radarLoading,
    error: radarError,
  } = useQuery({
    queryKey: ['flake-radar', repoId, radarDays],
    queryFn: ({ signal }) =>
      platformAPI.listFlakeRadar({ repo_id: repoId || undefined, days: radarDays, limit: 25 }, signal),
  });

  const specs = data?.items ?? [];
  const hasMore = data?.has_more ?? false;
  const nextOffset = data?.next_offset ?? null;
  const radarItems = radarData?.items ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Lifecycle"
        title="Specs & Flake Radar"
        description="Explore every tracked test specification across your organization or triage pre-quarantine noisy HEALTHY specs ranked by cross-PR failure and retry rates."
      />

      {/* Accessible Tab Switcher */}
      <div
        role="tablist"
        aria-label="Specs views"
        className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-1"
      >
        <button
          id="specs-tab-btn-all"
          role="tab"
          type="button"
          aria-selected={activeTab === 'all'}
          aria-controls="specs-tabpanel-all"
          data-testid="specs-tab-all"
          onClick={() => setActiveTab('all')}
          className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === 'all'
              ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
              : 'text-ink-muted hover:text-ink'
          }`}
        >
          <FlaskConical className="h-3.5 w-3.5" />
          All Tracked Specs
        </button>
        <button
          id="specs-tab-btn-radar"
          role="tab"
          type="button"
          aria-selected={activeTab === 'flake-radar'}
          aria-controls="specs-tabpanel-radar"
          data-testid="specs-tab-flake-radar"
          onClick={() => setActiveTab('flake-radar')}
          className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === 'flake-radar'
              ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
              : 'text-ink-muted hover:text-ink'
          }`}
        >
          <Radar className="h-3.5 w-3.5" />
          Flake Radar
          {radarItems.length > 0 && (
            <Badge tone="warning" className="ml-0.5 tabular-nums">
              {radarItems.length}
            </Badge>
          )}
        </button>
      </div>

      {/* Tab 1: All Tracked Specs */}
      {activeTab === 'all' && (
        <div
          id="specs-tabpanel-all"
          role="tabpanel"
          aria-labelledby="specs-tab-btn-all"
          className="space-y-4"
        >
          <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-hairline bg-surface p-3 shadow-[var(--shadow-card)]">
            <div className="flex items-center gap-1.5 text-xs font-medium text-ink-muted">
              <Filter className="h-3.5 w-3.5" />
              Filters
            </div>
            <select
              aria-label="Filter specs by repository"
              value={repoId}
              onChange={(e) => {
                setRepoId(e.target.value);
                setOffset(0);
              }}
              className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
            >
              <option value="">All repositories</option>
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.github_full_name}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter specs by state"
              value={state}
              onChange={(e) => {
                setState(e.target.value);
                setOffset(0);
              }}
              className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
            >
              {SPEC_STATES.map((st) => (
                <option key={st} value={st}>
                  {st === 'ALL' ? 'All states' : st}
                </option>
              ))}
            </select>

            <input
              type="search"
              aria-label="Search specs by name, file path, or suite"
              placeholder="Search spec name, file, suite..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
              }}
              className="ml-auto h-8 min-w-[220px] rounded-md border border-hairline bg-surface px-3 text-xs text-ink placeholder:text-ink-faint"
            />
          </div>

          {error && (
            <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-4 text-sm text-[var(--status-regression-ink)]">
              {error instanceof Error ? error.message : 'Failed to load specs'}
            </div>
          )}

          <Panel className="overflow-hidden">
            {isLoading ? (
              <div className="p-10 text-center text-sm text-ink-muted">Loading specs...</div>
            ) : specs.length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={<FlaskConical className="h-5 w-5" />}
                  title="No observed specs match your filters"
                  description="Ingest a CI run via qctl or @quarantine/playwright-reporter to populate tracked specs."
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm" data-testid="specs-table">
                  <thead className="border-b border-hairline bg-surface-subtle/70 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                    <tr>
                      <th className="px-4 py-3">Spec</th>
                      <th className="px-4 py-3">State</th>
                      <th className="px-4 py-3">Latest Run</th>
                      <th className="px-4 py-3">Mode</th>
                      <th className="px-4 py-3 text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {specs.map((spec) => (
                      <tr key={spec.id} className="transition-colors hover:bg-surface-hover/50">
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <Link
                              href={`/specs/${encodeURIComponent(spec.id)}`}
                              className="font-semibold text-ink hover:text-brand"
                            >
                              {spec.canonical_name}
                            </Link>
                            {spec.variant_key && (
                              <Badge tone="neutral" className="font-mono">
                                {spec.variant_key}
                              </Badge>
                            )}
                            {spec.human_locked && (
                              <Badge tone="warning">
                                <Lock className="h-3 w-3" />
                                Locked
                              </Badge>
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-ink-muted">
                            {spec.repo_github_full_name} · {spec.file_path} ({spec.suite})
                          </div>
                        </td>
                        <td className="px-4 py-3">
                          <StateBadge state={spec.current_state} />
                        </td>
                        <td className="px-4 py-3">
                          {spec.latest_effective_outcome ? (
                            <div className="flex items-center gap-2 font-mono text-xs text-ink-secondary">
                              <OutcomeDot outcome={spec.latest_effective_outcome} />
                              <span>{spec.latest_effective_outcome}</span>
                            </div>
                          ) : (
                            <span className="text-xs text-ink-faint">No runs yet</span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          {spec.active_enforcement_mode ? (
                            <ModeBadge mode={spec.active_enforcement_mode} />
                          ) : (
                            <span className="text-xs text-ink-faint">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <Link
                            href={`/specs/${encodeURIComponent(spec.id)}`}
                            className="inline-flex h-7 items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink hover:bg-surface-hover"
                          >
                            Timeline
                            <ArrowRight className="h-3 w-3" />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          {(offset > 0 || hasMore) && (
            <div className="flex items-center justify-between text-xs text-ink-muted tabular-nums">
              <span>
                Showing {offset + 1}–{offset + specs.length}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="xs"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  Previous
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  disabled={!hasMore || nextOffset === null}
                  onClick={() => {
                    if (nextOffset !== null) setOffset(nextOffset);
                  }}
                >
                  Next
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Pre-Quarantine Flake Radar Leaderboard */}
      {activeTab === 'flake-radar' && (
        <div
          id="specs-tabpanel-radar"
          role="tabpanel"
          aria-labelledby="specs-tab-btn-radar"
          className="space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface p-3 shadow-[var(--shadow-card)]">
            <div className="flex items-center gap-2 text-xs text-ink-secondary">
              <Activity className="h-4 w-4 text-brand" />
              <span>
                Top noisy <strong className="font-semibold text-ink">HEALTHY</strong> specs ranked
                by cross-PR failures, flaky retry passes, and failure rate.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter Flake Radar by repository"
                value={repoId}
                onChange={(e) => {
                  setRepoId(e.target.value);
                  setOffset(0);
                }}
                className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
              >
                <option value="">All repositories</option>
                {repos.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.github_full_name}
                  </option>
                ))}
              </select>
              <select
                aria-label="Flake Radar lookback window"
                value={radarDays}
                onChange={(e) => setRadarDays(Number(e.target.value))}
                className="h-8 rounded-md border border-hairline bg-surface px-2.5 text-xs text-ink"
              >
                <option value={7}>Last 7 days</option>
                <option value={14}>Last 14 days</option>
                <option value={30}>Last 30 days</option>
              </select>
            </div>
          </div>

          {radarError && (
            <div className="rounded-xl border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] p-4 text-sm text-[var(--status-regression-ink)]">
              {radarError instanceof Error ? radarError.message : 'Failed to load Flake Radar'}
            </div>
          )}

          <Panel className="overflow-hidden">
            {radarLoading ? (
              <div className="p-10 text-center text-sm text-ink-muted">
                Scanning CI history for noisy healthy specs...
              </div>
            ) : radarError && radarItems.length === 0 ? (
              <div className="p-10 text-center text-sm text-ink-muted">
                Unable to load Flake Radar right now. See error details above.
              </div>
            ) : radarItems.length === 0 ? (
              <div className="p-5">
                <EmptyState
                  icon={<ShieldCheck className="h-5 w-5" />}
                  title="No noisy healthy specs detected"
                  description={`No HEALTHY specs recorded failures or flaky retries in the last ${radarDays} days for this filter.`}
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm" data-testid="flake-radar-table">
                  <thead className="border-b border-hairline bg-surface-subtle/70 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                    <tr>
                      <th className="px-4 py-3">Noisy Healthy Spec</th>
                      <th className="px-4 py-3">Cross-PR Impact</th>
                      <th className="px-4 py-3">Flake / Fail Rate</th>
                      <th className="px-4 py-3">Latest Failure Signal</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {radarItems.map((item) => (
                      <tr
                        key={item.id}
                        data-testid={`flake-radar-row-${item.id}`}
                        className="transition-colors hover:bg-surface-hover/50"
                      >
                        <td className="px-4 py-3.5 align-top">
                          <div className="flex flex-wrap items-center gap-2">
                            <Link
                              href={`/specs/${encodeURIComponent(item.id)}`}
                              className="font-semibold text-ink hover:text-brand"
                            >
                              {item.canonical_name}
                            </Link>
                            {item.variant_key && (
                              <Badge tone="neutral" className="font-mono">
                                {item.variant_key}
                              </Badge>
                            )}
                            {item.human_locked && (
                              <Badge tone="warning">
                                <Lock className="h-3 w-3" />
                                Locked
                              </Badge>
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-ink-muted">
                            {item.repo_github_full_name} · {item.file_path} ({item.suite})
                          </div>
                        </td>

                        <td className="px-4 py-3.5 align-top tabular-nums">
                          <Badge tone={item.distinct_failing_prs >= 2 ? 'warning' : 'neutral'}>
                            {item.distinct_failing_prs} PR{item.distinct_failing_prs === 1 ? '' : 's'}
                          </Badge>
                          <div className="mt-1 text-[11px] text-ink-muted">
                            {item.total_runs} runs · {item.total_retries} retries
                          </div>
                        </td>

                        <td className="px-4 py-3.5 align-top tabular-nums">
                          <div className="text-xs font-semibold text-ink">
                            {item.flake_rate_pct.toFixed(1)}% noisy
                          </div>
                          <div className="mt-0.5 text-[11px] text-ink-muted">
                            {item.failed_runs} failed · {item.flaky_passes} flaky pass
                            {item.flaky_passes === 1 ? '' : 'es'} ({item.fail_rate_pct.toFixed(1)}%
                            fail)
                          </div>
                        </td>

                        <td className="px-4 py-3.5 align-top">
                          {item.latest_error_type || item.latest_error_message ? (
                            <div className="max-w-xs space-y-0.5 font-mono text-xs">
                              {item.latest_error_type && (
                                <div
                                  className="font-semibold"
                                  style={{ color: 'var(--status-regression-ink)' }}
                                >
                                  {item.latest_error_type}
                                </div>
                              )}
                              {item.latest_error_message && (
                                <div className="line-clamp-2 text-[11px] text-ink-secondary">
                                  {item.latest_error_message}
                                </div>
                              )}
                            </div>
                          ) : (
                            <span className="text-xs text-ink-faint">Retried without error log</span>
                          )}
                        </td>

                        <td className="px-4 py-3.5 align-top text-right">
                          <Link
                            href={`/specs/${encodeURIComponent(item.id)}`}
                            className="inline-flex h-7 items-center gap-1 rounded-md bg-brand-solid px-2.5 text-xs font-medium text-brand-fg hover:bg-brand-solid-hover"
                          >
                            Inspect &amp; Quarantine
                            <ArrowRight className="h-3 w-3" />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
