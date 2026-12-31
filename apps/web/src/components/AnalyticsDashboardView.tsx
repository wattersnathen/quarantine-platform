'use client';

import { useIsFetching, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  BarChart3,
  Clock,
  Cpu,
  Eye,
  Flame,
  Gauge,
  RefreshCw,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { AIFinOpsTelemetryTab } from '@/components/analytics/AIFinOpsTelemetryTab';
import { ShadowROITab } from '@/components/analytics/ShadowROITab';
import { StateBadge } from '@/components/StateBadge';
import { Badge, Button, PageHeader, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';
import type { AnalyticsDailyPoint } from '@/lib/types';

export type AnalyticsTab = 'overview' | 'ai-finops' | 'shadow-roi';

const VALID_ANALYTICS_TABS = new Set<AnalyticsTab>(['overview', 'ai-finops', 'shadow-roi']);

const WINDOW_OPTIONS = [
  { days: 7, label: '7d' },
  { days: 30, label: '30d' },
  { days: 90, label: '90d' },
] as const;

type ChartMode = 'noise' | 'lifecycle';

function formatHours(hours: number | null): string {
  if (hours === null || !Number.isFinite(hours)) return '—';
  if (hours < 1) {
    const mins = Math.round(hours * 60);
    if (mins < 60) return `${mins}m`;
  }
  if (hours < 48) {
    return `${hours.toFixed(1)}h`;
  }
  const days = hours / 24;
  return `${days.toFixed(1)}d`;
}

function utilizationBarClass(pct: number): string {
  if (pct >= 85) return 'bg-[var(--status-regression-dot)]';
  if (pct >= 60) return 'bg-[var(--status-drift-dot)]';
  return 'bg-[var(--status-healthy-dot)]';
}

function heatmapCellStyle(count: number, tone: 'ok' | 't1' | 't2' | 't3'): React.CSSProperties {
  if (count === 0) {
    return {
      backgroundColor: 'var(--bg-surface-subtle)',
      borderColor: 'var(--border-subtle)',
      color: 'var(--ink-faint)',
    };
  }
  if (tone === 'ok') {
    return {
      backgroundColor: 'var(--status-healthy-bg)',
      borderColor: 'var(--status-healthy-border)',
      color: 'var(--status-healthy-ink)',
    };
  }
  if (tone === 't1') {
    return {
      backgroundColor: 'var(--status-drift-bg)',
      borderColor: 'var(--status-drift-border)',
      color: 'var(--status-drift-ink)',
    };
  }
  if (tone === 't2') {
    return {
      backgroundColor: 'var(--status-diagnosing-bg)',
      borderColor: 'var(--status-diagnosing-border)',
      color: 'var(--status-diagnosing-ink)',
    };
  }
  return {
    backgroundColor: 'var(--status-regression-bg)',
    borderColor: 'var(--status-regression-border)',
    color: 'var(--status-regression-ink)',
    fontWeight: 600,
  };
}

function shortDateLabel(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[1]}/${parts[2]}`;
}

export function AnalyticsDashboardView({ initialTab = 'overview' }: { initialTab?: string }) {
  const normalizedInitial: AnalyticsTab = VALID_ANALYTICS_TABS.has(initialTab as AnalyticsTab)
    ? (initialTab as AnalyticsTab)
    : 'overview';

  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<AnalyticsTab>(normalizedInitial);
  const [days, setDays] = useState<number>(30);
  const [selectedRepo, setSelectedRepo] = useState<string>('');
  const [chartMode, setChartMode] = useState<ChartMode>('noise');
  const [activeDayDate, setActiveDayDate] = useState<string | null>(null);

  useEffect(() => {
    if (VALID_ANALYTICS_TABS.has(initialTab as AnalyticsTab)) {
      setActiveTab(initialTab as AnalyticsTab);
    }
  }, [initialTab]);

  const { data: org } = useQuery({
    queryKey: ['current-org'],
    queryFn: () => platformAPI.getCurrentOrg(),
  });
  const orgId = org?.id ?? '';

  const { data: reposData } = useQuery({
    queryKey: ['repos', orgId || 'active'],
    queryFn: () => platformAPI.listRepos(),
    enabled: Boolean(orgId),
  });
  const repos = reposData?.items ?? [];

  const effectiveRepoId = useMemo(() => {
    if (!selectedRepo) return undefined;
    return repos.some((r) => r.id === selectedRepo) ? selectedRepo : undefined;
  }, [repos, selectedRepo]);

  const {
    data: overview,
    isLoading,
    error,
  } = useQuery({
    queryKey: ['analytics-overview', orgId, days, effectiveRepoId ?? 'all'],
    queryFn: () =>
      platformAPI.getAnalyticsOverview({
        days,
        repo_id: effectiveRepoId,
      }),
    enabled: Boolean(orgId) && activeTab === 'overview',
  });

  const activeFetchingCount = useIsFetching({
    predicate: (q) => {
      const first = q.queryKey[0];
      if (first === 'repos') return true;
      if (activeTab === 'overview') return first === 'analytics-overview';
      if (activeTab === 'ai-finops') {
        return first === 'analytics-ai-telemetry' || first === 'analytics-ai-waste-alerts';
      }
      return first === 'analytics-shadow-roi';
    },
  });
  const isFetching = activeFetchingCount > 0;

  const handleRefresh = async () => {
    if (!orgId) return;
    const tasks: Array<Promise<unknown>> = [
      queryClient.refetchQueries({ queryKey: ['repos', orgId] }),
    ];
    if (activeTab === 'overview') {
      tasks.push(queryClient.refetchQueries({ queryKey: ['analytics-overview', orgId] }));
    } else if (activeTab === 'ai-finops') {
      tasks.push(
        queryClient.refetchQueries({ queryKey: ['analytics-ai-telemetry', orgId] }),
        queryClient.refetchQueries({ queryKey: ['analytics-ai-waste-alerts', orgId] }),
      );
    } else if (activeTab === 'shadow-roi') {
      tasks.push(queryClient.refetchQueries({ queryKey: ['analytics-shadow-roi', orgId] }));
    }
    await Promise.all(tasks);
  };

  const handleTabChange = (nextTab: AnalyticsTab) => {
    setActiveTab(nextTab);
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      if (nextTab === 'overview') {
        url.searchParams.delete('tab');
      } else {
        url.searchParams.set('tab', nextTab);
      }
      window.history.replaceState(null, '', url.toString());
    }
  };

  const maxChartValue = useMemo(() => {
    const series = overview?.daily_series ?? [];
    let maxVal = 1;
    for (const pt of series) {
      if (chartMode === 'noise') {
        const totalNoise = pt.masked_known_failures + pt.skipped_by_manifest_count;
        maxVal = Math.max(maxVal, pt.ci_runs_unblocked, totalNoise);
      } else {
        maxVal = Math.max(
          maxVal,
          pt.quarantines_activated,
          pt.quarantines_unquarantined + pt.quarantines_retired,
        );
      }
    }
    return maxVal;
  }, [overview?.daily_series, chartMode]);

  const activeDayPoint = useMemo(() => {
    const series = overview?.daily_series ?? [];
    if (series.length === 0) return null;
    if (activeDayDate) {
      const found = series.find((pt) => pt.date === activeDayDate);
      if (found) return found;
    }
    return series[series.length - 1];
  }, [overview?.daily_series, activeDayDate]);

  const labelStep = days <= 14 ? 1 : days <= 30 ? 5 : 15;

  return (
    <div className="space-y-6" data-testid="analytics-dashboard">
      <PageHeader
        eyebrow="Insights & Observability"
        title="Executive, Shadow ROI & AI FinOps Analytics"
        description="Pre-computed CI noise prevented, Mean-Time-To-Unquarantine (MTTU), counterfactual Shadow Mode ROI, and metered LLM/MCP token efficiency."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5"
              role="group"
              aria-label="Time window"
            >
              {WINDOW_OPTIONS.map((opt) => (
                <button
                  key={opt.days}
                  type="button"
                  data-testid={`window-${opt.days}d`}
                  onClick={() => setDays(opt.days)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium tabular-nums transition-colors ${
                    days === opt.days
                      ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                      : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <select
              aria-label="Filter by repository"
              data-testid="analytics-repo-filter"
              value={effectiveRepoId ?? ''}
              onChange={(e) => setSelectedRepo(e.target.value)}
              className="h-8 rounded-lg border border-hairline bg-surface px-2.5 text-xs font-medium text-ink shadow-[var(--shadow-card)]"
            >
              <option value="">All repositories</option>
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.github_full_name}
                </option>
              ))}
            </select>

            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleRefresh()}
              disabled={isFetching}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>
        }
      />

      {/* Analytics Sub-Navigation Tabs */}
      <div
        role="tablist"
        aria-label="Analytics sections"
        className="flex flex-wrap items-center gap-1 border-b border-hairline pb-px"
      >
        <button
          id="analytics-tab-overview"
          type="button"
          role="tab"
          aria-selected={activeTab === 'overview'}
          aria-controls="analytics-tabpanel-overview"
          data-testid="analytics-tab-overview"
          onClick={() => handleTabChange('overview')}
          className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === 'overview'
              ? 'border-brand text-ink'
              : 'border-transparent text-ink-muted hover:border-strong hover:text-ink'
          }`}
        >
          <BarChart3
            className={`h-3.5 w-3.5 ${activeTab === 'overview' ? 'text-brand' : 'text-ink-muted'}`}
          />
          CI &amp; Team Health
        </button>

        <button
          id="analytics-tab-ai-finops"
          type="button"
          role="tab"
          aria-selected={activeTab === 'ai-finops'}
          aria-controls="analytics-tabpanel-ai-finops"
          data-testid="analytics-tab-ai-finops"
          onClick={() => handleTabChange('ai-finops')}
          className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === 'ai-finops'
              ? 'border-brand text-ink'
              : 'border-transparent text-ink-muted hover:border-strong hover:text-ink'
          }`}
        >
          <Cpu
            className={`h-3.5 w-3.5 ${activeTab === 'ai-finops' ? 'text-brand' : 'text-ink-muted'}`}
          />
          AI &amp; MCP FinOps
        </button>

        <button
          id="analytics-tab-shadow-roi"
          type="button"
          role="tab"
          aria-selected={activeTab === 'shadow-roi'}
          aria-controls="analytics-tabpanel-shadow-roi"
          data-testid="analytics-tab-shadow-roi"
          onClick={() => handleTabChange('shadow-roi')}
          className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
            activeTab === 'shadow-roi'
              ? 'border-brand text-ink'
              : 'border-transparent text-ink-muted hover:border-strong hover:text-ink'
          }`}
        >
          <Eye
            className={`h-3.5 w-3.5 ${activeTab === 'shadow-roi' ? 'text-brand' : 'text-ink-muted'}`}
          />
          Shadow Mode &amp; Autonomy ROI
        </button>
      </div>

      {/* Tab 2: AI & MCP FinOps Telemetry */}
      {activeTab === 'ai-finops' && orgId && (
        <div
          id="analytics-tabpanel-ai-finops"
          role="tabpanel"
          aria-labelledby="analytics-tab-ai-finops"
        >
          <AIFinOpsTelemetryTab key={orgId} orgId={orgId} days={days} repoId={effectiveRepoId} />
        </div>
      )}

      {/* Tab 3: Shadow Mode & Autonomy ROI */}
      {activeTab === 'shadow-roi' && orgId && (
        <div
          id="analytics-tabpanel-shadow-roi"
          role="tabpanel"
          aria-labelledby="analytics-tab-shadow-roi"
        >
          <ShadowROITab key={orgId} orgId={orgId} days={days} repoId={effectiveRepoId} />
        </div>
      )}

      {/* Tab 1: CI & Team Health Overview */}
      {activeTab === 'overview' && (
        <div
          id="analytics-tabpanel-overview"
          role="tabpanel"
          aria-labelledby="analytics-tab-overview"
          className="space-y-6"
        >
          {error && (
            <div
              role="alert"
              style={{
                backgroundColor: 'var(--status-regression-bg)',
                borderColor: 'var(--status-regression-border)',
                color: 'var(--status-regression-ink)',
              }}
              className="rounded-xl border p-4 text-xs font-medium"
            >
              {error instanceof Error ? error.message : 'Failed to load analytics overview.'}
            </div>
          )}

          {isLoading && !overview ? (
            <div className="rounded-xl border border-hairline bg-surface p-10 text-center text-xs text-ink-muted">
              Loading organization analytics...
            </div>
          ) : overview ? (
            <>
              {/* KPI Summary Cards */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div
                  data-testid="kpi-ci-unblocked"
                  className="rounded-xl border border-hairline bg-surface p-4 shadow-[var(--shadow-card)]"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-ink-muted">
                    <span>CI Builds Unblocked</span>
                    <ShieldCheck className="h-4 w-4 text-[var(--status-healthy-dot)]" />
                  </div>
                  <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                    <span
                      data-testid="kpi-ci-unblocked-count"
                      className="text-2xl font-semibold tracking-tight text-ink"
                    >
                      {overview.summary.ci_runs_unblocked.toLocaleString()}
                    </span>
                    <span className="text-xs font-medium text-[var(--status-healthy-ink)]">
                      {overview.summary.ci_unblocked_rate_pct.toFixed(1)}% of{' '}
                      {overview.summary.ci_runs_total.toLocaleString()} runs
                    </span>
                  </div>
                  <div className="mt-2 text-xs text-ink-muted tabular-nums">
                    <span
                      data-testid="kpi-ci-noise-saved-count"
                      className="font-semibold text-ink-secondary"
                    >
                      {overview.summary.total_noise_events_saved.toLocaleString()}
                    </span>{' '}
                    noise events saved (
                    <span data-testid="kpi-ci-masked-count">
                      {overview.summary.masked_known_failures}
                    </span>{' '}
                    masked, {overview.summary.skipped_by_manifest_count} skipped)
                  </div>
                </div>

                <div
                  data-testid="kpi-mttu"
                  className="rounded-xl border border-hairline bg-surface p-4 shadow-[var(--shadow-card)]"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-ink-muted">
                    <span>Mean Time to Unquarantine</span>
                    <Clock className="h-4 w-4 text-brand" />
                  </div>
                  <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                    <span className="text-2xl font-semibold tracking-tight text-ink">
                      {formatHours(overview.summary.mttu_mean_hours)}
                    </span>
                    <span className="text-xs text-ink-muted">
                      Median: {formatHours(overview.summary.mttu_median_hours)}
                    </span>
                  </div>
                  <div className="mt-2 text-xs text-ink-muted tabular-nums">
                    <span className="font-medium text-[var(--status-healthy-ink)]">
                      {overview.summary.quarantines_unquarantined}
                    </span>{' '}
                    unquarantined · {overview.summary.quarantines_retired} retired ·{' '}
                    {overview.summary.quarantines_activated} activated
                  </div>
                </div>

                <div
                  data-testid="kpi-debt-budget"
                  className="rounded-xl border border-hairline bg-surface p-4 shadow-[var(--shadow-card)]"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-ink-muted">
                    <span>Active Debt vs. Budget</span>
                    <Gauge className="h-4 w-4 text-[var(--status-proposed-dot)]" />
                  </div>
                  <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                    <span className="text-2xl font-semibold tracking-tight text-ink">
                      {overview.summary.active_quarantines}
                    </span>
                    <span className="text-xs text-ink-muted">
                      / {overview.summary.total_budget_capacity} cap (
                      {overview.summary.budget_utilization_pct.toFixed(1)}%)
                    </span>
                  </div>
                  <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
                    <div
                      className={`h-full rounded-full transition-all ${utilizationBarClass(
                        overview.summary.budget_utilization_pct,
                      )}`}
                      style={{
                        width: `${Math.min(100, Math.max(0, overview.summary.budget_utilization_pct))}%`,
                      }}
                    />
                  </div>
                </div>

                <div
                  data-testid="kpi-sla-breaches"
                  className="rounded-xl border border-hairline bg-surface p-4 shadow-[var(--shadow-card)]"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-ink-muted">
                    <span>Active SLA Breaches</span>
                    <AlertTriangle
                      className={`h-4 w-4 ${
                        overview.summary.sla_breached_active > 0
                          ? 'text-[var(--status-regression-dot)]'
                          : 'text-ink-faint'
                      }`}
                    />
                  </div>
                  <div className="mt-2 flex items-baseline gap-2 tabular-nums">
                    <span
                      style={
                        overview.summary.sla_breached_active > 0
                          ? { color: 'var(--status-regression-ink)' }
                          : undefined
                      }
                      className="text-2xl font-semibold tracking-tight text-ink"
                    >
                      {overview.summary.sla_breached_active}
                    </span>
                    <span className="text-xs text-ink-muted">
                      {overview.summary.drift_detected_count} drift hits in window
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {overview.state_breakdown.length === 0 ? (
                      <span className="text-xs text-ink-faint">Zero active queue items</span>
                    ) : (
                      overview.state_breakdown.slice(0, 3).map((item) => (
                        <span
                          key={item.status}
                          className="inline-flex items-center gap-1 rounded bg-surface-subtle px-1.5 py-0.5 text-[10px] text-ink-secondary tabular-nums"
                        >
                          <StateBadge state={item.status} />
                          <span>{item.count}</span>
                        </span>
                      ))
                    )}
                  </div>
                </div>
              </div>

              {/* Daily Trend Chart */}
              <Panel data-testid="analytics-daily-chart">
                <PanelHeader
                  title={
                    <div className="flex items-center gap-2">
                      <TrendingUp className="h-4 w-4 text-brand" />
                      <span>
                        Daily Rollup Trend ({overview.from_date} → {overview.to_date} UTC)
                      </span>
                    </div>
                  }
                  description="Powered by tenant-isolated pre-computed daily rollups (zero full-table run scans)."
                  actions={
                    <div className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5 text-xs">
                      <button
                        type="button"
                        onClick={() => setChartMode('noise')}
                        className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                          chartMode === 'noise'
                            ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                            : 'text-ink-muted hover:text-ink'
                        }`}
                      >
                        CI Noise Saved
                      </button>
                      <button
                        type="button"
                        onClick={() => setChartMode('lifecycle')}
                        className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                          chartMode === 'lifecycle'
                            ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                            : 'text-ink-muted hover:text-ink'
                        }`}
                      >
                        Quarantine Lifecycle
                      </button>
                    </div>
                  }
                />
                <PanelBody className="space-y-4">
                  <div className="flex flex-wrap items-center gap-4 text-xs text-ink-muted">
                    {chartMode === 'noise' ? (
                      <>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-healthy-dot)]" />
                          CI Runs Unblocked
                        </span>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-quarantined-dot)]" />
                          Masked Known + Skipped Events
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-drift-dot)]" />
                          Activated
                        </span>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-healthy-dot)]" />
                          Unquarantined + Retired
                        </span>
                      </>
                    )}
                  </div>

                  {activeDayPoint && (
                    <div
                      role="status"
                      aria-live="polite"
                      data-testid="analytics-daily-active-readout"
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/60 px-3 py-1.5 text-xs text-ink-secondary tabular-nums"
                    >
                      <span className="font-mono font-medium text-ink">
                        {activeDayPoint.date} UTC
                      </span>
                      {chartMode === 'noise' ? (
                        <span>
                          {activeDayPoint.ci_runs_unblocked}/{activeDayPoint.ci_runs_total} CI runs
                          unblocked · {activeDayPoint.masked_known_failures} masked ·{' '}
                          {activeDayPoint.skipped_by_manifest_count} skipped
                        </span>
                      ) : (
                        <span>
                          {activeDayPoint.quarantines_activated} activated ·{' '}
                          {activeDayPoint.quarantines_unquarantined} unquarantined ·{' '}
                          {activeDayPoint.quarantines_retired} retired
                        </span>
                      )}
                    </div>
                  )}

                  <div className="flex h-44 items-end gap-1 border-b border-hairline pb-2">
                    {overview.daily_series.map((pt: AnalyticsDailyPoint, idx: number) => {
                      const primaryVal =
                        chartMode === 'noise' ? pt.ci_runs_unblocked : pt.quarantines_activated;
                      const secondaryVal =
                        chartMode === 'noise'
                          ? pt.masked_known_failures + pt.skipped_by_manifest_count
                          : pt.quarantines_unquarantined + pt.quarantines_retired;

                      const primaryPct =
                        primaryVal > 0
                          ? Math.max(6, Math.round((primaryVal / maxChartValue) * 100))
                          : 0;
                      const secondaryPct =
                        secondaryVal > 0
                          ? Math.max(6, Math.round((secondaryVal / maxChartValue) * 100))
                          : 0;

                      const tooltip =
                        chartMode === 'noise'
                          ? `${pt.date}: ${pt.ci_runs_unblocked}/${pt.ci_runs_total} CI runs unblocked, ${pt.masked_known_failures} masked, ${pt.skipped_by_manifest_count} skipped`
                          : `${pt.date}: ${pt.quarantines_activated} activated, ${pt.quarantines_unquarantined} unquarantined, ${pt.quarantines_retired} retired`;

                      const showLabel =
                        idx === 0 ||
                        idx === overview.daily_series.length - 1 ||
                        idx % labelStep === 0;
                      const isSelected = activeDayPoint?.date === pt.date;

                      return (
                        <button
                          key={pt.date}
                          type="button"
                          aria-label={tooltip}
                          title={tooltip}
                          onMouseEnter={() => setActiveDayDate(pt.date)}
                          onFocus={() => setActiveDayDate(pt.date)}
                          onClick={() => setActiveDayDate(pt.date)}
                          className={`group relative flex h-full flex-1 flex-col items-center justify-end rounded-t transition-colors ${
                            isSelected ? 'bg-surface-hover' : 'hover:bg-surface-subtle'
                          }`}
                        >
                          <div className="flex min-h-0 w-full flex-1 items-end justify-center gap-0.5 px-0.5">
                            <div
                              className={`w-1/2 max-w-[14px] rounded-t transition-all ${
                                chartMode === 'noise'
                                  ? 'bg-[var(--status-healthy-dot)]/85'
                                  : 'bg-[var(--status-drift-dot)]/85'
                              }`}
                              style={{ height: `${primaryPct}%` }}
                            />
                            <div
                              className={`w-1/2 max-w-[14px] rounded-t transition-all ${
                                chartMode === 'noise'
                                  ? 'bg-[var(--status-quarantined-dot)]/80'
                                  : 'bg-[var(--status-healthy-dot)]/80'
                              }`}
                              style={{ height: `${secondaryPct}%` }}
                            />
                          </div>
                          <span className="mt-1.5 h-3 font-mono text-[10px] text-ink-faint">
                            {showLabel ? shortDateLabel(pt.date) : ''}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  <details className="text-xs text-ink-muted">
                    <summary className="cursor-pointer select-none font-medium text-ink-secondary hover:text-ink">
                      View daily numeric breakdown ({overview.daily_series.length} days)
                    </summary>
                    <div className="mt-2 max-h-56 overflow-auto rounded-lg border border-hairline">
                      <table className="w-full border-collapse text-left text-xs">
                        <thead className="sticky top-0 bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                          <tr className="border-b border-hairline">
                            <th className="px-3 py-2 font-medium">Date (UTC)</th>
                            <th className="px-2 py-2 text-right font-medium">CI Runs</th>
                            <th className="px-2 py-2 text-right font-medium">Unblocked</th>
                            <th className="px-2 py-2 text-right font-medium">Masked</th>
                            <th className="px-2 py-2 text-right font-medium">Skipped</th>
                            <th className="px-2 py-2 text-right font-medium">Activated</th>
                            <th className="px-2 py-2 text-right font-medium">Unquarantined</th>
                            <th className="px-3 py-2 text-right font-medium">Retired</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-hairline font-mono text-ink-secondary tabular-nums">
                          {overview.daily_series.map((pt) => (
                            <tr key={pt.date} className="hover:bg-surface-hover/40">
                              <td className="px-3 py-1.5 text-ink">{pt.date}</td>
                              <td className="px-2 py-1.5 text-right">{pt.ci_runs_total}</td>
                              <td className="px-2 py-1.5 text-right text-[var(--status-healthy-ink)]">
                                {pt.ci_runs_unblocked}
                              </td>
                              <td className="px-2 py-1.5 text-right">{pt.masked_known_failures}</td>
                              <td className="px-2 py-1.5 text-right">
                                {pt.skipped_by_manifest_count}
                              </td>
                              <td className="px-2 py-1.5 text-right">{pt.quarantines_activated}</td>
                              <td className="px-2 py-1.5 text-right">
                                {pt.quarantines_unquarantined}
                              </td>
                              <td className="px-3 py-1.5 text-right">{pt.quarantines_retired}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                </PanelBody>
              </Panel>

              {/* Bottom Grid: Repo Budgets + Team SLA Heatmap */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <Panel data-testid="repo-budgets-table">
                  <PanelHeader
                    title="Repository Debt vs. Policy Budget"
                    description="Live active quarantines compared against each repository's resolved budget cap."
                  />
                  <PanelBody>
                    {overview.repo_budgets.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-strong p-6 text-center text-xs text-ink-muted">
                        No repositories registered in this organization yet.
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {overview.repo_budgets.map((repo) => (
                          <div
                            key={repo.repo_id}
                            className="rounded-lg border border-hairline bg-surface-subtle/40 p-3.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="truncate text-sm font-medium text-ink">
                                {repo.github_full_name}
                              </div>
                              <div className="flex items-center gap-2 text-xs tabular-nums">
                                {repo.sla_breached_count > 0 && (
                                  <Badge tone="danger">
                                    {repo.sla_breached_count} SLA overdue
                                  </Badge>
                                )}
                                <span className="font-mono text-ink-secondary">
                                  {repo.active_quarantines}/{repo.max_quarantined_specs} (
                                  {repo.utilization_pct.toFixed(1)}%)
                                </span>
                              </div>
                            </div>

                            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
                              <div
                                className={`h-full rounded-full ${utilizationBarClass(
                                  repo.utilization_pct,
                                )}`}
                                style={{
                                  width: `${Math.min(100, Math.max(0, repo.utilization_pct))}%`,
                                }}
                              />
                            </div>

                            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-ink-muted tabular-nums">
                              <span>
                                {repo.ci_runs_unblocked} unblocked CI runs ·{' '}
                                {repo.masked_known_failures} masked ·{' '}
                                {repo.skipped_by_manifest_count} skipped
                              </span>
                              <span>MTTU: {formatHours(repo.mttu_mean_hours)}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </PanelBody>
                </Panel>

                <Panel data-testid="team-sla-heatmap">
                  <PanelHeader
                    title={
                      <div className="flex items-center gap-2">
                        <Flame className="h-4 w-4 text-[var(--status-drift-dot)]" />
                        <span>Team SLA Breach Heatmap</span>
                      </div>
                    }
                    description="Active quarantine debt grouped by CODEOWNERS team or owner handle across escalation tiers."
                  />
                  <PanelBody>
                    {overview.team_sla_heatmap.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-strong p-6 text-center text-xs text-ink-muted">
                        No active quarantined specs across teams.
                      </div>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full border-collapse text-left text-xs">
                          <thead>
                            <tr className="border-b border-hairline text-[11px] uppercase tracking-wider text-ink-muted">
                              <th className="py-2 pr-3 font-medium">Team / Owner</th>
                              <th className="px-1.5 py-2 text-center font-medium">Within SLA</th>
                              <th className="px-1.5 py-2 text-center font-medium">T1 Owner</th>
                              <th className="px-1.5 py-2 text-center font-medium">T2 Team</th>
                              <th className="px-1.5 py-2 text-center font-medium">T3 EM</th>
                              <th className="py-2 pl-3 text-right font-medium">Oldest Overdue</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-hairline tabular-nums">
                            {overview.team_sla_heatmap.map((row) => (
                              <tr key={row.team} className="hover:bg-surface-hover/35">
                                <td className="py-2.5 pr-3">
                                  <div className="font-medium text-ink">{row.team}</div>
                                  <div className="text-[11px] text-ink-muted">
                                    {row.active_total} active · {row.masked_ci_hits} masked hits
                                  </div>
                                </td>
                                <td className="px-1.5 py-2.5 text-center">
                                  <span
                                    style={heatmapCellStyle(row.within_sla, 'ok')}
                                    className="inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono"
                                  >
                                    {row.within_sla}
                                  </span>
                                </td>
                                <td className="px-1.5 py-2.5 text-center">
                                  <span
                                    style={heatmapCellStyle(row.breached_tier_1, 't1')}
                                    className="inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono"
                                  >
                                    {row.breached_tier_1}
                                  </span>
                                </td>
                                <td className="px-1.5 py-2.5 text-center">
                                  <span
                                    style={heatmapCellStyle(row.breached_tier_2, 't2')}
                                    className="inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono"
                                  >
                                    {row.breached_tier_2}
                                  </span>
                                </td>
                                <td className="px-1.5 py-2.5 text-center">
                                  <span
                                    style={heatmapCellStyle(row.breached_tier_3, 't3')}
                                    className="inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono"
                                  >
                                    {row.breached_tier_3}
                                  </span>
                                </td>
                                <td className="py-2.5 pl-3 text-right font-mono">
                                  {row.oldest_overdue_hours !== null ? (
                                    <span className="text-[var(--status-regression-ink)]">
                                      {formatHours(row.oldest_overdue_hours)}
                                    </span>
                                  ) : (
                                    <span className="text-ink-faint">—</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </PanelBody>
                </Panel>
              </div>
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}
