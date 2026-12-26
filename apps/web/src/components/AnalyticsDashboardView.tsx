'use client';

import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  BarChart3,
  Clock,
  Flame,
  Gauge,
  RefreshCw,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import { useMemo, useState } from 'react';

import { StateBadge } from '@/components/StateBadge';
import { platformAPI } from '@/lib/api-client';
import type { AnalyticsDailyPoint } from '@/lib/types';

const WINDOW_OPTIONS = [
  { days: 7, label: 'Last 7d' },
  { days: 30, label: 'Last 30d' },
  { days: 90, label: 'Last 90d' },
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
  if (pct >= 85) return 'bg-rose-500';
  if (pct >= 60) return 'bg-amber-400';
  return 'bg-emerald-400';
}

function heatmapCellClass(count: number, tone: 'ok' | 't1' | 't2' | 't3'): string {
  if (count === 0) {
    return 'bg-slate-900/60 text-slate-600 border-slate-800/70';
  }
  if (tone === 'ok') {
    return count >= 3
      ? 'bg-emerald-500/25 text-emerald-200 border-emerald-500/40'
      : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
  }
  if (tone === 't1') {
    return count >= 3
      ? 'bg-amber-500/30 text-amber-100 border-amber-400/50'
      : 'bg-amber-500/15 text-amber-200 border-amber-500/35';
  }
  if (tone === 't2') {
    return count >= 3
      ? 'bg-orange-500/35 text-orange-100 border-orange-400/55'
      : 'bg-orange-500/20 text-orange-200 border-orange-500/40';
  }
  return count >= 2
    ? 'bg-rose-500/40 text-rose-50 border-rose-400/60 font-semibold'
    : 'bg-rose-500/25 text-rose-200 border-rose-500/45 font-semibold';
}

function shortDateLabel(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[1]}/${parts[2]}`;
}

export function AnalyticsDashboardView() {
  const [days, setDays] = useState<number>(30);
  const [selectedRepo, setSelectedRepo] = useState<string>('');
  const [chartMode, setChartMode] = useState<ChartMode>('noise');
  const [activeDayDate, setActiveDayDate] = useState<string | null>(null);

  const { data: reposData, refetch: refetchRepos } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  const effectiveRepoId = useMemo(() => {
    if (!selectedRepo) return undefined;
    return repos.some((r) => r.id === selectedRepo) ? selectedRepo : undefined;
  }, [repos, selectedRepo]);

  const {
    data: overview,
    isLoading,
    isFetching,
    error,
    refetch,
  } = useQuery({
    queryKey: ['analytics-overview', days, effectiveRepoId ?? 'all'],
    queryFn: () =>
      platformAPI.getAnalyticsOverview({
        days,
        repo_id: effectiveRepoId,
      }),
  });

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
      {/* Header + Controls */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-white">
            <BarChart3 className="h-5 w-5 text-indigo-400" />
            Executive &amp; Team Health Analytics
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            CI noise prevented, Mean-Time-To-Unquarantine (MTTU), active quarantine debt vs. budget,
            and SLA breach distribution across your organization.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className="inline-flex rounded-lg border border-slate-800 bg-slate-900/90 p-0.5"
            role="group"
            aria-label="Time window"
          >
            {WINDOW_OPTIONS.map((opt) => (
              <button
                key={opt.days}
                type="button"
                data-testid={`window-${opt.days}d`}
                onClick={() => setDays(opt.days)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  days === opt.days
                    ? 'bg-indigo-500/20 text-indigo-200 ring-1 ring-indigo-500/40'
                    : 'text-slate-400 hover:text-slate-100'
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
            className="rounded-lg border border-slate-800 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-slate-200 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All repositories</option>
            {repos.map((r) => (
              <option key={r.id} value={r.id}>
                {r.github_full_name}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => void Promise.all([refetchRepos(), refetch()])}
            disabled={isFetching}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {error instanceof Error ? error.message : 'Failed to load analytics overview.'}
        </div>
      )}

      {isLoading && !overview ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
          Loading organization analytics...
        </div>
      ) : overview ? (
        <>
          {/* KPI Summary Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {/* 1. CI Builds Unblocked */}
            <div
              data-testid="kpi-ci-unblocked"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4"
            >
              <div className="flex items-center justify-between text-xs font-medium text-slate-400">
                <span>CI Builds Unblocked</span>
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span
                  data-testid="kpi-ci-unblocked-count"
                  className="text-2xl font-semibold text-white"
                >
                  {overview.summary.ci_runs_unblocked.toLocaleString()}
                </span>
                <span className="text-xs font-medium text-emerald-300">
                  {overview.summary.ci_unblocked_rate_pct.toFixed(1)}% of{' '}
                  {overview.summary.ci_runs_total.toLocaleString()} CI runs
                </span>
              </div>
              <div className="mt-2 text-xs text-slate-400">
                <span
                  data-testid="kpi-ci-noise-saved-count"
                  className="font-medium text-slate-200"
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

            {/* 2. Mean-Time-To-Unquarantine (MTTU) */}
            <div
              data-testid="kpi-mttu"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4"
            >
              <div className="flex items-center justify-between text-xs font-medium text-slate-400">
                <span>Mean Time to Unquarantine</span>
                <Clock className="h-4 w-4 text-indigo-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-white">
                  {formatHours(overview.summary.mttu_mean_hours)}
                </span>
                <span className="text-xs text-slate-400">
                  Median: {formatHours(overview.summary.mttu_median_hours)}
                </span>
              </div>
              <div className="mt-2 text-xs text-slate-400">
                <span className="font-medium text-emerald-300">
                  {overview.summary.quarantines_unquarantined}
                </span>{' '}
                unquarantined ·{' '}
                <span className="font-medium text-slate-300">
                  {overview.summary.quarantines_retired}
                </span>{' '}
                retired · {overview.summary.quarantines_activated} activated
              </div>
            </div>

            {/* 3. Active Debt vs Budget */}
            <div
              data-testid="kpi-debt-budget"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4"
            >
              <div className="flex items-center justify-between text-xs font-medium text-slate-400">
                <span>Active Debt vs. Budget</span>
                <Gauge className="h-4 w-4 text-sky-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-white">
                  {overview.summary.active_quarantines}
                </span>
                <span className="text-xs text-slate-400">
                  / {overview.summary.total_budget_capacity} cap (
                  {overview.summary.budget_utilization_pct.toFixed(1)}%)
                </span>
              </div>
              <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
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

            {/* 4. SLA Breaches & Drift */}
            <div
              data-testid="kpi-sla-breaches"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4"
            >
              <div className="flex items-center justify-between text-xs font-medium text-slate-400">
                <span>Active SLA Breaches</span>
                <AlertTriangle
                  className={`h-4 w-4 ${
                    overview.summary.sla_breached_active > 0 ? 'text-rose-400' : 'text-slate-500'
                  }`}
                />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span
                  className={`text-2xl font-semibold ${
                    overview.summary.sla_breached_active > 0 ? 'text-rose-300' : 'text-white'
                  }`}
                >
                  {overview.summary.sla_breached_active}
                </span>
                <span className="text-xs text-slate-400">
                  {overview.summary.drift_detected_count} drift hits in window
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {overview.state_breakdown.length === 0 ? (
                  <span className="text-xs text-slate-500">Zero active queue items</span>
                ) : (
                  overview.state_breakdown.slice(0, 3).map((item) => (
                    <span
                      key={item.status}
                      className="inline-flex items-center gap-1 rounded bg-slate-800/80 px-1.5 py-0.5 text-[10px] text-slate-300"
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
          <section
            data-testid="analytics-daily-chart"
            className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <TrendingUp className="h-4 w-4 text-indigo-400" />
                  Daily Rollup Trend ({overview.from_date} → {overview.to_date} UTC)
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Powered by tenant-isolated pre-computed daily rollups (zero full-table run scans).
                </p>
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950/70 p-0.5">
                <button
                  type="button"
                  onClick={() => setChartMode('noise')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                    chartMode === 'noise'
                      ? 'bg-emerald-500/20 text-emerald-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  CI Noise Saved
                </button>
                <button
                  type="button"
                  onClick={() => setChartMode('lifecycle')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                    chartMode === 'lifecycle'
                      ? 'bg-indigo-500/20 text-indigo-200'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Quarantine Lifecycle
                </button>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-4 text-xs text-slate-400">
              {chartMode === 'noise' ? (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-emerald-400" />
                    CI Runs Unblocked
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-indigo-400" />
                    Masked Known + Skipped Events
                  </span>
                </>
              ) : (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-amber-400" />
                    Activated
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-emerald-400" />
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
                className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-1.5 text-xs text-slate-300"
              >
                <span className="font-mono font-medium text-slate-100">{activeDayPoint.date} UTC</span>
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

            <div className="mt-4 flex h-44 items-end gap-1 border-b border-slate-800/80 pb-2">
              {overview.daily_series.map((pt: AnalyticsDailyPoint, idx: number) => {
                const primaryVal =
                  chartMode === 'noise' ? pt.ci_runs_unblocked : pt.quarantines_activated;
                const secondaryVal =
                  chartMode === 'noise'
                    ? pt.masked_known_failures + pt.skipped_by_manifest_count
                    : pt.quarantines_unquarantined + pt.quarantines_retired;

                const primaryPct =
                  primaryVal > 0 ? Math.max(6, Math.round((primaryVal / maxChartValue) * 100)) : 0;
                const secondaryPct =
                  secondaryVal > 0
                    ? Math.max(6, Math.round((secondaryVal / maxChartValue) * 100))
                    : 0;

                const tooltip =
                  chartMode === 'noise'
                    ? `${pt.date}: ${pt.ci_runs_unblocked}/${pt.ci_runs_total} CI runs unblocked, ${pt.masked_known_failures} masked, ${pt.skipped_by_manifest_count} skipped`
                    : `${pt.date}: ${pt.quarantines_activated} activated, ${pt.quarantines_unquarantined} unquarantined, ${pt.quarantines_retired} retired`;

                const showLabel =
                  idx === 0 || idx === overview.daily_series.length - 1 || idx % labelStep === 0;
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
                    className={`group relative flex h-full flex-1 flex-col items-center justify-end rounded-t transition focus:outline-none focus-visible:ring-1 focus-visible:ring-indigo-400 ${
                      isSelected ? 'bg-slate-800/40' : 'hover:bg-slate-800/25'
                    }`}
                  >
                    <div className="flex min-h-0 w-full flex-1 items-end justify-center gap-0.5 px-0.5">
                      <div
                        className={`w-1/2 max-w-[14px] rounded-t transition-all ${
                          chartMode === 'noise'
                            ? 'bg-emerald-400/85 group-hover:bg-emerald-300 group-focus-visible:bg-emerald-300'
                            : 'bg-amber-400/85 group-hover:bg-amber-300 group-focus-visible:bg-amber-300'
                        }`}
                        style={{ height: `${primaryPct}%` }}
                      />
                      <div
                        className={`w-1/2 max-w-[14px] rounded-t transition-all ${
                          chartMode === 'noise'
                            ? 'bg-indigo-400/80 group-hover:bg-indigo-300 group-focus-visible:bg-indigo-300'
                            : 'bg-emerald-400/80 group-hover:bg-emerald-300 group-focus-visible:bg-emerald-300'
                        }`}
                        style={{ height: `${secondaryPct}%` }}
                      />
                    </div>
                    <span className="mt-1.5 h-3 text-[10px] text-slate-500">
                      {showLabel ? shortDateLabel(pt.date) : ''}
                    </span>
                  </button>
                );
              })}
            </div>

            <details className="mt-3 text-xs text-slate-400">
              <summary className="cursor-pointer select-none font-medium text-slate-300 hover:text-white focus:outline-none focus-visible:underline">
                View daily numeric breakdown ({overview.daily_series.length} days)
              </summary>
              <div className="mt-2 max-h-56 overflow-auto rounded-lg border border-slate-800/80">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="sticky top-0 bg-slate-950/95 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr className="border-b border-slate-800">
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
                  <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                    {overview.daily_series.map((pt) => (
                      <tr key={pt.date} className="hover:bg-slate-800/30">
                        <td className="px-3 py-1.5 text-slate-200">{pt.date}</td>
                        <td className="px-2 py-1.5 text-right">{pt.ci_runs_total}</td>
                        <td className="px-2 py-1.5 text-right text-emerald-300">
                          {pt.ci_runs_unblocked}
                        </td>
                        <td className="px-2 py-1.5 text-right">{pt.masked_known_failures}</td>
                        <td className="px-2 py-1.5 text-right">{pt.skipped_by_manifest_count}</td>
                        <td className="px-2 py-1.5 text-right">{pt.quarantines_activated}</td>
                        <td className="px-2 py-1.5 text-right">{pt.quarantines_unquarantined}</td>
                        <td className="px-3 py-1.5 text-right">{pt.quarantines_retired}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </section>

          {/* Bottom Grid: Repo Budgets + Team SLA Heatmap */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Repository Budget Utilization */}
            <section
              data-testid="repo-budgets-table"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
            >
              <h2 className="text-sm font-semibold text-white">
                Repository Debt vs. Policy Budget
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Live active quarantines compared against each repository&apos;s resolved budget cap.
              </p>

              {overview.repo_budgets.length === 0 ? (
                <div className="mt-6 rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                  No repositories registered in this organization yet.
                </div>
              ) : (
                <div className="mt-4 space-y-3">
                  {overview.repo_budgets.map((repo) => (
                    <div
                      key={repo.repo_id}
                      className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="truncate text-sm font-medium text-slate-100">
                          {repo.github_full_name}
                        </div>
                        <div className="flex items-center gap-2 text-xs">
                          {repo.sla_breached_count > 0 && (
                            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[11px] font-medium text-rose-300">
                              {repo.sla_breached_count} SLA overdue
                            </span>
                          )}
                          <span className="font-mono text-slate-300">
                            {repo.active_quarantines}/{repo.max_quarantined_specs} (
                            {repo.utilization_pct.toFixed(1)}%)
                          </span>
                        </div>
                      </div>

                      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full ${utilizationBarClass(
                            repo.utilization_pct,
                          )}`}
                          style={{ width: `${Math.min(100, Math.max(0, repo.utilization_pct))}%` }}
                        />
                      </div>

                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span>
                          {repo.ci_runs_unblocked} unblocked CI runs · {repo.masked_known_failures}{' '}
                          masked · {repo.skipped_by_manifest_count} skipped
                        </span>
                        <span>MTTU: {formatHours(repo.mttu_mean_hours)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Team SLA Breach Heatmap */}
            <section
              data-testid="team-sla-heatmap"
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
            >
              <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                <Flame className="h-4 w-4 text-amber-400" />
                Team SLA Breach Heatmap
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Active quarantine debt grouped by CODEOWNERS team or owner handle across escalation
                tiers.
              </p>

              {overview.team_sla_heatmap.length === 0 ? (
                <div className="mt-6 rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                  No active quarantined specs across teams.
                </div>
              ) : (
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                        <th className="py-2 pr-3 font-medium">Team / Owner</th>
                        <th className="px-1.5 py-2 text-center font-medium">Within SLA</th>
                        <th className="px-1.5 py-2 text-center font-medium">T1 Owner</th>
                        <th className="px-1.5 py-2 text-center font-medium">T2 Team</th>
                        <th className="px-1.5 py-2 text-center font-medium">T3 EM</th>
                        <th className="py-2 pl-3 text-right font-medium">Oldest Overdue</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {overview.team_sla_heatmap.map((row) => (
                        <tr key={row.team} className="hover:bg-slate-800/30">
                          <td className="py-2.5 pr-3">
                            <div className="font-medium text-slate-100">{row.team}</div>
                            <div className="text-[11px] text-slate-500">
                              {row.active_total} active · {row.masked_ci_hits} masked hits
                            </div>
                          </td>
                          <td className="px-1.5 py-2.5 text-center">
                            <span
                              className={`inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono ${heatmapCellClass(
                                row.within_sla,
                                'ok',
                              )}`}
                            >
                              {row.within_sla}
                            </span>
                          </td>
                          <td className="px-1.5 py-2.5 text-center">
                            <span
                              className={`inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono ${heatmapCellClass(
                                row.breached_tier_1,
                                't1',
                              )}`}
                            >
                              {row.breached_tier_1}
                            </span>
                          </td>
                          <td className="px-1.5 py-2.5 text-center">
                            <span
                              className={`inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono ${heatmapCellClass(
                                row.breached_tier_2,
                                't2',
                              )}`}
                            >
                              {row.breached_tier_2}
                            </span>
                          </td>
                          <td className="px-1.5 py-2.5 text-center">
                            <span
                              className={`inline-block min-w-[2rem] rounded border px-1.5 py-0.5 font-mono ${heatmapCellClass(
                                row.breached_tier_3,
                                't3',
                              )}`}
                            >
                              {row.breached_tier_3}
                            </span>
                          </td>
                          <td className="py-2.5 pl-3 text-right font-mono text-slate-300">
                            {row.oldest_overdue_hours !== null ? (
                              <span className="text-rose-300">
                                {formatHours(row.oldest_overdue_hours)}
                              </span>
                            ) : (
                              <span className="text-slate-600">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
