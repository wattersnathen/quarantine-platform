'use client';

import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, Eye, Settings2 } from 'lucide-react';
import Link from 'next/link';

import { Badge, MetricTile, Panel, PanelBody, PanelHeader } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';

export function ShadowROITab({
  orgId,
  days,
  repoId,
}: {
  orgId: string;
  days: number;
  repoId?: string;
}) {
  const {
    data: shadowROI,
    isLoading,
    error,
  } = useQuery({
    queryKey: ['analytics-shadow-roi', orgId, days, repoId ?? 'all'],
    queryFn: () => platformAPI.getShadowROI({ days, repo_id: repoId }),
    enabled: Boolean(orgId),
  });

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
        {error instanceof Error ? error.message : 'Failed to load Shadow Mode ROI summary.'}
      </div>
    );
  }

  if (isLoading && !shadowROI) {
    return (
      <div className="rounded-xl border border-hairline bg-surface p-10 text-center text-xs text-ink-muted">
        Loading Shadow Mode &amp; Autonomy ROI...
      </div>
    );
  }

  if (!shadowROI) return null;

  return (
    <div className="space-y-6" data-testid="shadow-roi-tab">
      {/* KPI Tiles */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Shadow Runs Evaluated"
          testId="shadow-kpi-runs"
          value={shadowROI.summary.shadow_runs_total.toLocaleString()}
          sublabel={`${shadowROI.from_date} → ${shadowROI.to_date} UTC`}
        />
        <MetricTile
          label="CI Builds Would Unblock"
          testId="shadow-kpi-would-unblock"
          value={shadowROI.summary.shadow_runs_would_unblock.toLocaleString()}
          accent={shadowROI.summary.shadow_runs_would_unblock > 0 ? 'success' : 'neutral'}
          sublabel={`${shadowROI.summary.shadow_would_unblock_rate_pct.toFixed(1)}% counterfactual unblock rate`}
        />
        <MetricTile
          label="Noise Events Would Save"
          value={shadowROI.summary.shadow_total_noise_saved.toLocaleString()}
          sublabel={`${shadowROI.summary.shadow_masked_known_failures} masked · ${shadowROI.summary.shadow_skipped_would_count} would-skip`}
        />
        <MetricTile
          label="Autonomy Activity"
          value={shadowROI.summary.auto_quarantines_activated.toLocaleString()}
          sublabel={`${shadowROI.summary.auto_unquarantines_completed} auto-unquarantined · ${shadowROI.summary.auto_quarantines_reverted} reverted · ${shadowROI.summary.would_auto_quarantine_count} shadow would-quarantine`}
        />
      </div>

      {/* Stage 2 Drift Caveat */}
      {!shadowROI.summary.stage2_drift_evaluated && shadowROI.summary.stage2_drift_note && (
        <div
          style={{
            backgroundColor: 'var(--status-drift-bg)',
            borderColor: 'var(--status-drift-border)',
            color: 'var(--status-drift-ink)',
          }}
          className="flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="space-y-0.5">
            <div className="font-semibold">
              Counterfactual Shadow Note ({shadowROI.summary.shadow_drift_unevaluated_count}{' '}
              unevaluated drift candidate(s))
            </div>
            <p className="leading-relaxed opacity-90">{shadowROI.summary.stage2_drift_note}</p>
          </div>
        </div>
      )}

      {/* Per-Repo Shadow & Autonomy Posture */}
      <Panel data-testid="shadow-repo-rollups-table">
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Eye className="h-4 w-4 text-brand" />
              <span>Repository Shadow Mode &amp; Autonomy Posture</span>
            </div>
          }
          description="Verify counterfactual noise-saved proof before switching repositories from Shadow Mode to live enforcement."
        />
        <PanelBody className="p-0">
          {shadowROI.repo_rollups.length === 0 ? (
            <div className="p-6 text-center text-xs text-ink-muted">
              No repositories registered in this organization yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-hairline bg-surface-subtle text-[11px] uppercase tracking-wider text-ink-muted">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Repository</th>
                    <th className="px-3 py-2.5 font-medium">Posture</th>
                    <th className="px-3 py-2.5 text-right font-medium">Shadow Runs</th>
                    <th className="px-3 py-2.5 text-right font-medium">Would Unblock</th>
                    <th className="px-3 py-2.5 text-right font-medium">Would Mask / Skip</th>
                    <th className="px-3 py-2.5 text-right font-medium">Live Auto (Act / Rev)</th>
                    <th className="px-4 py-2.5 text-right font-medium">Configure</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline tabular-nums">
                  {shadowROI.repo_rollups.map((repo) => (
                    <tr key={repo.repo_id} className="hover:bg-surface-hover/35">
                      <td className="px-4 py-3 font-medium text-ink">{repo.github_full_name}</td>
                      <td className="px-3 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={repo.shadow_mode_active ? 'warning' : 'success'} dot>
                            {repo.shadow_mode_active ? 'Shadow' : 'Live'}
                          </Badge>
                          <Badge tone="neutral">{repo.autonomy_template}</Badge>
                          {repo.autonomy_paused && <Badge tone="danger">Paused</Badge>}
                        </div>
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-ink-secondary">
                        {repo.shadow_runs_total}
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-ink">
                        {repo.shadow_runs_would_unblock}
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-ink-secondary">
                        {repo.shadow_masked_known_failures} / {repo.shadow_skipped_would_count}
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-ink-secondary">
                        {repo.auto_quarantines_activated} / {repo.auto_quarantines_reverted}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          href={`/settings?repo_id=${encodeURIComponent(repo.repo_id)}`}
                          className="inline-flex items-center gap-1 rounded-md border border-hairline bg-surface px-2.5 py-1 text-[11px] font-medium text-ink hover:bg-surface-hover"
                        >
                          <Settings2 className="h-3 w-3" />
                          Rules
                        </Link>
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
