'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  Gauge,
  Scale,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import {
  Badge,
  Button,
  EmptyState,
  MetricTile,
  Panel,
  PanelBody,
  PanelHeader,
} from '@/components/ui';
import { platformAPI, PlatformAPIError } from '@/lib/api-client';
import type { AIDailyPoint } from '@/lib/types';

const ALERTS_PAGE_SIZE = 25;

function formatUSD(usd: number): string {
  if (!Number.isFinite(usd) || usd <= 0) return '$0.00';
  if (usd < 0.01) return `$${usd.toFixed(4)}`;
  return `$${usd.toFixed(2)}`;
}

function formatCompactTokens(tokens: number): string {
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(2)}M`;
  if (tokens >= 1_000) return `${(tokens / 1_000).toFixed(1)}k`;
  return tokens.toLocaleString();
}

function shortDateLabel(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[1]}/${parts[2]}`;
}

function barColorClass(pct: number): string {
  if (pct >= 90) return 'bg-[var(--status-regression-dot)]';
  if (pct >= 75) return 'bg-[var(--status-drift-dot)]';
  return 'bg-[var(--status-healthy-dot)]';
}

export function AIFinOpsTelemetryTab({
  orgId,
  days,
  repoId,
}: {
  orgId: string;
  days: number;
  repoId?: string;
}) {
  const queryClient = useQueryClient();
  const [alertStatusFilter, setAlertStatusFilter] = useState<'OPEN' | 'ACKNOWLEDGED' | ''>('OPEN');
  const [alertsOffset, setAlertsOffset] = useState(0);
  const [activeDate, setActiveDate] = useState<string | null>(null);
  const [ackError, setAckError] = useState<string | null>(null);

  const activeOrgIdRef = useRef(orgId);
  useEffect(() => {
    activeOrgIdRef.current = orgId;
  }, [orgId]);

  useEffect(() => {
    setAlertsOffset(0);
  }, [orgId, repoId, alertStatusFilter]);

  const {
    data: telemetry,
    isLoading,
    error,
  } = useQuery({
    queryKey: ['analytics-ai-telemetry', orgId, days, repoId ?? 'all'],
    queryFn: () => platformAPI.getAITelemetry({ days, repo_id: repoId }),
    enabled: Boolean(orgId),
  });

  const {
    data: alertsData,
    isLoading: alertsLoading,
    error: alertsError,
  } = useQuery({
    queryKey: [
      'analytics-ai-waste-alerts',
      orgId,
      repoId ?? 'all',
      alertStatusFilter,
      alertsOffset,
    ],
    queryFn: () =>
      platformAPI.listAIWasteAlerts({
        repo_id: repoId,
        status: alertStatusFilter || 'all',
        limit: ALERTS_PAGE_SIZE,
        offset: alertsOffset,
      }),
    enabled: Boolean(orgId),
  });
  const alerts = alertsData?.items ?? [];

  // Recover cleanly if acknowledging the last alert on page N leaves a nonzero-offset page empty.
  useEffect(() => {
    if (!alertsLoading && !alertsError && alertsOffset > 0 && alerts.length === 0) {
      setAlertsOffset((cur) => Math.max(0, cur - ALERTS_PAGE_SIZE));
    }
  }, [alertsLoading, alertsError, alertsOffset, alerts.length]);

  const ackMutation = useMutation({
    mutationFn: (vars: { orgId: string; alertId: string }) =>
      platformAPI.acknowledgeAIWasteAlert(vars.alertId),
    onSuccess: async (_res, vars) => {
      await queryClient.invalidateQueries({ queryKey: ['analytics-ai-waste-alerts', vars.orgId] });
      await queryClient.invalidateQueries({ queryKey: ['analytics-ai-telemetry', vars.orgId] });
      if (activeOrgIdRef.current !== vars.orgId) return;
      setAckError(null);
    },
    onError: (err, vars) => {
      if (err instanceof PlatformAPIError && (err.status === 404 || err.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: ['analytics-ai-waste-alerts', vars.orgId] });
        void queryClient.invalidateQueries({ queryKey: ['analytics-ai-telemetry', vars.orgId] });
      }
      if (activeOrgIdRef.current !== vars.orgId) return;
      setAckError(err instanceof Error ? err.message : 'Failed to acknowledge waste alert.');
    },
  });

  const overallHumanAgreement = useMemo(() => {
    const rows = telemetry?.human_agreement_summary ?? [];
    let total = 0;
    let agreed = 0;
    for (const r of rows) {
      total += r.total_feedback;
      agreed += r.agreed_count;
    }
    if (total === 0) return { pct: null as number | null, total: 0 };
    return { pct: (agreed / total) * 100, total };
  }, [telemetry?.human_agreement_summary]);

  const maxDailyMetric = useMemo(() => {
    let maxVal = 1;
    for (const pt of telemetry?.daily_series ?? []) {
      maxVal = Math.max(maxVal, pt.llm_total_tokens, pt.mcp_estimated_response_tokens);
    }
    return maxVal;
  }, [telemetry?.daily_series]);

  const activePoint = useMemo(() => {
    const series = telemetry?.daily_series ?? [];
    if (series.length === 0) return null;
    if (activeDate) {
      const match = series.find((p) => p.date === activeDate);
      if (match) return match;
    }
    return series[series.length - 1];
  }, [telemetry?.daily_series, activeDate]);

  if (error) {
    return (
      <div
        role="alert"
        style={{
          backgroundColor: 'var(--status-regression-bg)',
          borderColor: 'var(--status-regression-border)',
          color: 'var(--status-regression-ink)',
        }}
        className="rounded-xl border p-4 text-xs font-medium"
      >
        {error instanceof Error ? error.message : 'Failed to load AI & MCP FinOps telemetry.'}
      </div>
    );
  }

  if (isLoading && !telemetry) {
    return (
      <div className="rounded-xl border border-hairline bg-surface p-10 text-center text-xs text-ink-muted">
        Loading AI &amp; MCP FinOps telemetry...
      </div>
    );
  }

  if (!telemetry) return null;

  const thinkingSharePct =
    telemetry.llm_totals.total_tokens > 0
      ? (telemetry.llm_totals.thinking_tokens / telemetry.llm_totals.total_tokens) * 100
      : 0;
  const mcpProductivePct =
    telemetry.mcp_totals.calls_total > 0
      ? (telemetry.mcp_totals.productive_transitions / telemetry.mcp_totals.calls_total) * 100
      : 0;
  const mcpDailyEgressPct =
    telemetry.budget_status.daily_mcp_response_token_ceiling > 0
      ? (telemetry.budget_status.daily_mcp_response_tokens /
          telemetry.budget_status.daily_mcp_response_token_ceiling) *
        100
      : 0;
  const mcpCeilingReached =
    telemetry.budget_status.daily_mcp_response_token_ceiling > 0 &&
    telemetry.budget_status.daily_mcp_response_tokens >=
      telemetry.budget_status.daily_mcp_response_token_ceiling;
  const anyGuardrailBreached = telemetry.budget_status.budget_cap_reached || mcpCeilingReached;
  const labelStep = days <= 14 ? 1 : days <= 30 ? 5 : 15;

  return (
    <div className="space-y-6" data-testid="ai-finops-telemetry-tab">
      {/* KPI Summary Tiles */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Platform LLM Spend"
          testId="ai-kpi-llm-spend"
          value={formatUSD(telemetry.llm_totals.estimated_cost_usd)}
          sublabel={`${formatCompactTokens(telemetry.llm_totals.total_tokens)} tokens · ${thinkingSharePct.toFixed(1)}% thinking · ${telemetry.llm_totals.requests_total} calls`}
        />
        <MetricTile
          label="MCP Invocations"
          testId="ai-kpi-mcp-calls"
          value={telemetry.mcp_totals.calls_total.toLocaleString()}
          sublabel={`${mcpProductivePct.toFixed(1)}% productive · ${formatCompactTokens(telemetry.mcp_totals.estimated_response_tokens)} est. egress · ${telemetry.mcp_totals.rate_limited_total} rate-limited`}
        />
        <MetricTile
          label="Open AI Waste Alerts"
          testId="ai-kpi-waste-alerts"
          value={telemetry.open_waste_alerts_count}
          accent={telemetry.open_waste_alerts_count > 0 ? 'warning' : 'success'}
          sublabel={`${telemetry.llm_totals.circuit_broken_total} circuit-broken · ${telemetry.llm_totals.errors_total} LLM errors`}
        />
        <MetricTile
          label="Layer 3 Human Agreement"
          testId="ai-kpi-human-agreement"
          value={
            overallHumanAgreement.pct !== null
              ? `${overallHumanAgreement.pct.toFixed(1)}%`
              : '—'
          }
          accent={
            overallHumanAgreement.pct !== null && overallHumanAgreement.pct < 70
              ? 'warning'
              : 'neutral'
          }
          sublabel={
            overallHumanAgreement.total > 0
              ? `${overallHumanAgreement.total} decided human signals`
              : 'No human feedback signals in window'
          }
        />
      </div>

      {/* Budget & Circuit Breaker Guardrails */}
      <Panel data-testid="ai-budget-guardrails">
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Gauge className="h-4 w-4 text-brand" />
              <span>Pre-Call Budget &amp; Egress Guardrails</span>
              {anyGuardrailBreached ? (
                <Badge tone="danger" dot>
                  {telemetry.budget_status.budget_cap_reached && mcpCeilingReached
                    ? 'LLM & MCP Caps Reached'
                    : mcpCeilingReached
                      ? 'MCP Egress Ceiling Reached'
                      : 'LLM Circuit Breaker Active'}
                </Badge>
              ) : (
                <Badge tone="success" dot>
                  Within Policy Caps
                </Badge>
              )}
            </div>
          }
          description="Breaching AI spend or MCP ceilings degrades gracefully to deterministic fallback — never blocking CI ingestion (Invariant #27)."
        />
        <PanelBody className="grid gap-4 md:grid-cols-3">
          <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3.5 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-ink">Monthly LLM Token Budget</span>
              <span className="font-mono text-ink-secondary tabular-nums">
                {telemetry.budget_status.monthly_utilization_pct.toFixed(1)}%
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
              <div
                className={`h-full rounded-full ${barColorClass(telemetry.budget_status.monthly_utilization_pct)}`}
                style={{
                  width: `${Math.min(100, Math.max(0, telemetry.budget_status.monthly_utilization_pct))}%`,
                }}
              />
            </div>
            <div className="font-mono text-[11px] text-ink-muted tabular-nums">
              {formatCompactTokens(telemetry.budget_status.monthly_tokens_used)} /{' '}
              {formatCompactTokens(telemetry.budget_status.monthly_token_budget)} tokens
            </div>
          </div>

          <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3.5 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-ink">Daily LLM USD Cost Cap</span>
              <span className="font-mono text-ink-secondary tabular-nums">
                {telemetry.budget_status.daily_cost_utilization_pct.toFixed(1)}%
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
              <div
                className={`h-full rounded-full ${barColorClass(telemetry.budget_status.daily_cost_utilization_pct)}`}
                style={{
                  width: `${Math.min(100, Math.max(0, telemetry.budget_status.daily_cost_utilization_pct))}%`,
                }}
              />
            </div>
            <div className="font-mono text-[11px] text-ink-muted tabular-nums">
              {formatUSD(telemetry.budget_status.daily_cost_usd_micros / 1_000_000)} /{' '}
              {formatUSD(telemetry.budget_status.daily_cost_cap_usd)} today
            </div>
          </div>

          <div className="rounded-lg border border-hairline bg-surface-subtle/40 p-3.5 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-ink">Daily MCP Egress Ceiling</span>
              <span className="font-mono text-ink-secondary tabular-nums">
                {mcpDailyEgressPct.toFixed(1)}%
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
              <div
                className={`h-full rounded-full ${barColorClass(mcpDailyEgressPct)}`}
                style={{ width: `${Math.min(100, Math.max(0, mcpDailyEgressPct))}%` }}
              />
            </div>
            <div className="font-mono text-[11px] text-ink-muted tabular-nums">
              {formatCompactTokens(telemetry.budget_status.daily_mcp_response_tokens)} /{' '}
              {formatCompactTokens(telemetry.budget_status.daily_mcp_response_token_ceiling)} est.
              tokens
            </div>
          </div>
        </PanelBody>
      </Panel>

      {/* AI Waste Alerts */}
      <Panel data-testid="ai-waste-alerts-panel">
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-brand" />
              <span>AI &amp; MCP Waste Detectors</span>
            </div>
          }
          description="Automated anomaly sweep flagging thinking-token bloat, 5xx retry storms, low-ROI proposals, and runaway /mcp loops."
          actions={
            <div className="inline-flex rounded-lg border border-hairline bg-surface-subtle p-0.5 text-xs">
              {(['OPEN', 'ACKNOWLEDGED', ''] as const).map((status) => (
                <button
                  key={status || 'ALL'}
                  type="button"
                  onClick={() => setAlertStatusFilter(status)}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    alertStatusFilter === status
                      ? 'bg-surface text-ink shadow-[var(--shadow-card)]'
                      : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  {status === '' ? 'All' : status}
                </button>
              ))}
            </div>
          }
        />
        <PanelBody className="space-y-3">
          {ackError && (
            <div className="rounded-lg border border-hairline p-3 text-xs text-[var(--status-regression-ink)]">
              {ackError}
            </div>
          )}

          {alertsError ? (
            <div
              role="alert"
              style={{
                backgroundColor: 'var(--status-regression-bg)',
                borderColor: 'var(--status-regression-border)',
                color: 'var(--status-regression-ink)',
              }}
              className="rounded-xl border p-4 text-xs font-medium"
            >
              {alertsError instanceof Error
                ? alertsError.message
                : 'Failed to load AI waste alerts.'}
            </div>
          ) : alertsLoading ? (
            <div className="p-6 text-center text-xs text-ink-muted">Loading waste alerts...</div>
          ) : alerts.length === 0 ? (
            <div className="space-y-3">
              <EmptyState
                icon={<CheckCircle2 className="h-5 w-5" />}
                title={
                  alertsOffset > 0
                    ? 'Page is now empty'
                    : alertStatusFilter === 'OPEN'
                      ? 'Zero open AI waste alerts'
                      : 'No waste alerts match this filter'
                }
                description={
                  alertsOffset > 0
                    ? 'Return to the previous page to view remaining alerts.'
                    : 'LLM token ratios, retry rates, and MCP agent loops are operating within healthy efficiency thresholds.'
                }
              />
              {alertsOffset > 0 && (
                <div className="flex justify-end">
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => setAlertsOffset((cur) => Math.max(0, cur - ALERTS_PAGE_SIZE))}
                  >
                    Previous
                  </Button>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="divide-y divide-hairline rounded-xl border border-hairline">
                {alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex flex-wrap items-start justify-between gap-4 p-4 text-xs"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge
                          tone={
                            alert.severity === 'critical'
                              ? 'danger'
                              : alert.severity === 'warning'
                                ? 'warning'
                                : 'info'
                          }
                          dot
                        >
                          {alert.severity}
                        </Badge>
                        <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary">
                          {alert.detector_type}
                        </code>
                        <span className="font-semibold text-ink">{alert.title}</span>
                      </div>
                      <p className="text-ink-secondary">{alert.summary}</p>
                      {alert.recommended_action && (
                        <p className="text-[11px] text-ink-muted">
                          <strong>Recommended:</strong> {alert.recommended_action}
                        </p>
                      )}
                    </div>
                    <div className="shrink-0">
                      {alert.status === 'OPEN' ? (
                        <Button
                          size="xs"
                          variant="secondary"
                          disabled={ackMutation.isPending}
                          onClick={() => ackMutation.mutate({ orgId, alertId: alert.id })}
                        >
                          Acknowledge
                        </Button>
                      ) : (
                        <Badge tone="neutral">{alert.status}</Badge>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {(alertsOffset > 0 || alertsData?.has_more) && (
                <div className="flex items-center justify-between text-xs text-ink-muted">
                  <span className="tabular-nums">
                    Showing {alertsOffset + 1}–{alertsOffset + alerts.length}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={alertsOffset === 0}
                      onClick={() => setAlertsOffset((cur) => Math.max(0, cur - ALERTS_PAGE_SIZE))}
                    >
                      Previous
                    </Button>
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={!alertsData?.has_more || alertsData.next_offset === null}
                      onClick={() => {
                        if (alertsData?.next_offset !== null && alertsData?.next_offset !== undefined) {
                          setAlertsOffset(alertsData.next_offset);
                        }
                      }}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}
        </PanelBody>
      </Panel>

      {/* Daily AI & MCP Volume Trend */}
      <Panel>
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-brand" />
              <span>
                Daily Token &amp; MCP Egress Trend ({telemetry.window_start} → {telemetry.window_end}{' '}
                UTC)
              </span>
            </div>
          }
          description="Metadata-only rollups (zero raw prompts or CI logs stored; Invariant #27)."
        />
        <PanelBody className="space-y-4">
          <div className="flex flex-wrap items-center gap-4 text-xs text-ink-muted">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-quarantined-dot)]" />
              LLM Tokens
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-[var(--status-proposed-dot)]" />
              MCP Est. Response Tokens
            </span>
          </div>

          {activePoint && (
            <div
              role="status"
              aria-live="polite"
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-subtle/60 px-3 py-1.5 text-xs text-ink-secondary tabular-nums"
            >
              <span className="font-mono font-medium text-ink">{activePoint.date} UTC</span>
              <span>
                LLM: {formatCompactTokens(activePoint.llm_total_tokens)} tokens (
                {formatUSD(activePoint.llm_estimated_cost_usd)}, {activePoint.llm_requests_total}{' '}
                calls) · MCP: {activePoint.mcp_calls_total} calls (
                {formatCompactTokens(activePoint.mcp_estimated_response_tokens)} est. tokens)
              </span>
            </div>
          )}

          <div className="flex h-40 items-end gap-1 border-b border-hairline pb-2">
            {telemetry.daily_series.map((pt: AIDailyPoint, idx: number) => {
              const llmPct =
                pt.llm_total_tokens > 0
                  ? Math.max(6, Math.round((pt.llm_total_tokens / maxDailyMetric) * 100))
                  : 0;
              const mcpPct =
                pt.mcp_estimated_response_tokens > 0
                  ? Math.max(6, Math.round((pt.mcp_estimated_response_tokens / maxDailyMetric) * 100))
                  : 0;
              const showLabel =
                idx === 0 || idx === telemetry.daily_series.length - 1 || idx % labelStep === 0;
              const isSelected = activePoint?.date === pt.date;

              return (
                <button
                  key={pt.date}
                  type="button"
                  aria-label={`${pt.date}: ${pt.llm_total_tokens} LLM tokens, ${pt.mcp_calls_total} MCP calls`}
                  onMouseEnter={() => setActiveDate(pt.date)}
                  onFocus={() => setActiveDate(pt.date)}
                  onClick={() => setActiveDate(pt.date)}
                  className={`flex h-full flex-1 flex-col items-center justify-end rounded-t transition-colors ${
                    isSelected ? 'bg-surface-hover' : 'hover:bg-surface-subtle'
                  }`}
                >
                  <div className="flex min-h-0 w-full flex-1 items-end justify-center gap-0.5 px-0.5">
                    <div
                      className="w-1/2 max-w-[14px] rounded-t bg-[var(--status-quarantined-dot)]/85"
                      style={{ height: `${llmPct}%` }}
                    />
                    <div
                      className="w-1/2 max-w-[14px] rounded-t bg-[var(--status-proposed-dot)]/85"
                      style={{ height: `${mcpPct}%` }}
                    />
                  </div>
                  <span className="mt-1.5 h-3 font-mono text-[10px] text-ink-faint">
                    {showLabel ? shortDateLabel(pt.date) : ''}
                  </span>
                </button>
              );
            })}
          </div>
        </PanelBody>
      </Panel>

      {/* Breakdown Tables: LLM Operations & MCP Targets */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel data-testid="ai-llm-operations-table">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-brand" />
                <span>LLM Usage by Operation &amp; Model</span>
              </div>
            }
            description="Separates cached input and thinking tokens so reasoning bloat is immediately visible."
          />
          <PanelBody className="p-0">
            {telemetry.llm_by_operation.length === 0 ? (
              <div className="p-6 text-center text-xs text-ink-muted">
                No platform LLM calls recorded in this window.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                    <tr>
                      <th className="px-4 py-2 font-medium">Operation / Model</th>
                      <th className="px-3 py-2 text-right font-medium">Calls</th>
                      <th className="px-3 py-2 text-right font-medium">Tokens (Think)</th>
                      <th className="px-3 py-2 text-right font-medium">Avg ms</th>
                      <th className="px-4 py-2 text-right font-medium">Est. Cost</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline tabular-nums">
                    {telemetry.llm_by_operation.map((row) => (
                      <tr key={`${row.operation}-${row.model}`} className="hover:bg-surface-hover/35">
                        <td className="px-4 py-2.5">
                          <div className="font-mono font-medium text-ink">{row.operation}</div>
                          <div className="font-mono text-[10px] text-ink-muted">{row.model}</div>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                          {row.request_count}
                          {row.error_count > 0 && (
                            <span className="ml-1 text-[var(--status-regression-ink)]">
                              ({row.error_count} err)
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                          {formatCompactTokens(row.total_tokens)}
                          <span className="block text-[10px] text-ink-muted">
                            think: {formatCompactTokens(row.thinking_tokens)}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-muted">
                          {Math.round(row.avg_latency_ms)}ms
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono font-medium text-ink">
                          {formatUSD(row.estimated_cost_usd_micros / 1_000_000)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </PanelBody>
        </Panel>

        <Panel data-testid="ai-mcp-targets-table">
          <PanelHeader
            title={
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-brand" />
                <span>/mcp Tool &amp; Resource Breakdown</span>
              </div>
            }
            description="Tracks call volume, productive transitions, rate-limits, and estimated response tokens."
          />
          <PanelBody className="p-0">
            {telemetry.mcp_by_target.length === 0 ? (
              <div className="p-6 text-center text-xs text-ink-muted">
                No /mcp tool or resource invocations in this window.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                    <tr>
                      <th className="px-4 py-2 font-medium">Target</th>
                      <th className="px-3 py-2 text-right font-medium">Calls</th>
                      <th className="px-3 py-2 text-right font-medium">Productive</th>
                      <th className="px-3 py-2 text-right font-medium">Est. Tokens</th>
                      <th className="px-4 py-2 text-right font-medium">Avg ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline tabular-nums">
                    {telemetry.mcp_by_target.map((row) => (
                      <tr key={`${row.method}-${row.target_name}`} className="hover:bg-surface-hover/35">
                        <td className="px-4 py-2.5">
                          <div className="font-mono font-medium text-ink">{row.target_name}</div>
                          <div className="font-mono text-[10px] text-ink-muted">{row.method}</div>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                          {row.call_count}
                          {row.rate_limited_count > 0 && (
                            <span className="ml-1 text-[var(--status-drift-ink)]">
                              ({row.rate_limited_count} 429)
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                          {row.productive_count}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                          {formatCompactTokens(row.estimated_response_tokens)}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-ink-muted">
                          {Math.round(row.avg_latency_ms)}ms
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

      {/* Layer 3 Human-Agreement Eval Calibration */}
      <Panel data-testid="ai-human-agreement-table">
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Scale className="h-4 w-4 text-brand" />
              <span>Layer 3 Eval Calibration — Human Agreement by Model &amp; Prompt Version</span>
            </div>
          }
          description="Measures agreement between AI judge outputs and real human approvals, drift resolutions, and 1-click Undo reverts."
        />
        <PanelBody className="p-0">
          {telemetry.human_agreement_summary.length === 0 ? (
            <div className="p-6 text-center text-xs text-ink-muted">
              No human-decided AI feedback signals recorded yet in this window.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">Operation / Model</th>
                    <th className="px-3 py-2 font-medium">Prompt Version</th>
                    <th className="px-3 py-2 text-right font-medium">Signals</th>
                    <th className="px-3 py-2 text-right font-medium">Agreed / Disagreed / Reverted</th>
                    <th className="px-3 py-2 text-right font-medium">Agreement</th>
                    <th className="px-4 py-2 text-right font-medium">Avg Conf (Agree / Disagree)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline tabular-nums">
                  {telemetry.human_agreement_summary.map((row) => (
                    <tr
                      key={`${row.llm_operation}-${row.model}-${row.prompt_version}`}
                      className="hover:bg-surface-hover/35"
                    >
                      <td className="px-4 py-2.5">
                        <div className="font-mono font-medium text-ink">{row.llm_operation}</div>
                        <div className="font-mono text-[10px] text-ink-muted">{row.model}</div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-ink-secondary">
                        {row.prompt_version}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink">
                        {row.total_feedback}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-ink-secondary">
                        {row.agreed_count} / {row.disagreed_count} / {row.reverted_count}
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <Badge
                          tone={
                            row.agreement_rate_pct >= 85
                              ? 'success'
                              : row.agreement_rate_pct >= 65
                                ? 'warning'
                                : 'danger'
                          }
                        >
                          {row.agreement_rate_pct.toFixed(1)}%
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-ink-muted">
                        {row.avg_agreed_confidence.toFixed(2)} /{' '}
                        {row.avg_disagreed_confidence.toFixed(2)}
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
  );
}
