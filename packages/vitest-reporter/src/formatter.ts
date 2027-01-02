import { stripAnsi } from './extract.js';
import type { IngestResultItem, IngestRunResponse } from './types.js';

export interface FormatSummaryOptions {
  colors?: boolean;
  uploadedArtifactsCount?: number;
  failedArtifactsCount?: number;
}

const ANSI = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

/**
 * Formats a concise, low-noise terminal report strictly driven by the platform's
 * authoritative POST /api/v1/ingest/runs response:
 * - Renders `soft_fail` QUARANTINED_KNOWN failures in muted `[QUARANTINED]` styling.
 * - Strips untrusted ANSI sequences from error text before printing.
 * - Clearly separates Blocking Failures, Drift Warnings, Masked Known Flakes,
 *   Skipped-by-Manifest specs, Shadow Mode status, and pending approval counts.
 */
export function formatIngestSummary(
  resp: IngestRunResponse,
  opts: FormatSummaryOptions = {},
): string {
  const useColor = Boolean(opts.colors);
  const paint = (code: string, text: string) => (useColor ? `${code}${text}${ANSI.reset}` : text);

  const blocking: IngestResultItem[] = [];
  const drift: IngestResultItem[] = [];
  const quarantinedKnown: IngestResultItem[] = [];
  const skippedByManifest: IngestResultItem[] = [];

  for (const item of resp.results) {
    switch (item.effective_outcome) {
      case 'UNQUARANTINED_FAILURE':
      case 'REGRESSION_ESCALATED_FAILURE':
        blocking.push(item);
        break;
      case 'QUARANTINED_DRIFT':
        drift.push(item);
        break;
      case 'QUARANTINED_KNOWN':
        quarantinedKnown.push(item);
        break;
      case 'SKIPPED_BY_MANIFEST':
        skippedByManifest.push(item);
        break;
      default:
        break;
    }
  }

  const lines: string[] = [];
  const verdictLabel =
    resp.ci_verdict === 'pass'
      ? paint(ANSI.bold + ANSI.green, 'PASS')
      : paint(ANSI.bold + ANSI.red, 'FAIL');

  lines.push('');
  lines.push(
    `${paint(ANSI.bold, 'Quarantine Guard (Vitest)')} [${verdictLabel}] ${resp.repo_github_full_name} (run ${resp.run_id})`,
  );
  lines.push(
    `  total=${resp.summary.total} passed=${resp.summary.passed} blocking=${resp.summary.unquarantined_failures + resp.summary.regression_escalated_failures} quarantined_masked=${resp.summary.quarantined_known} drift=${resp.summary.quarantined_drift} skipped_by_manifest=${resp.summary.skipped_by_manifest} skipped=${resp.summary.skipped}`,
  );

  if (resp.shadow_mode) {
    const shadowNote = resp.shadow_verdict ? ` (would have been: ${resp.shadow_verdict.toUpperCase()})` : '';
    lines.push(
      paint(
        ANSI.cyan,
        `  shadow mode active: native Vitest verdict preserved${shadowNote}`,
      ),
    );
  }

  if (resp.pending_approvals_count && resp.pending_approvals_count > 0) {
    lines.push(
      paint(
        ANSI.yellow,
        `  pending human approvals: ${resp.pending_approvals_count} proposal(s) awaiting review in /approvals`,
      ),
    );
  }

  if (resp.policy_overrides_active?.non_default_keys?.length) {
    const rev = resp.policy_overrides_active.config_revision
      ? ` (${resp.policy_overrides_active.config_revision})`
      : '';
    lines.push(
      paint(
        ANSI.cyan,
        `  policy overrides active${rev}: ${resp.policy_overrides_active.non_default_keys.join(', ')}`,
      ),
    );
  }

  if (opts.uploadedArtifactsCount && opts.uploadedArtifactsCount > 0) {
    const failedNote =
      opts.failedArtifactsCount && opts.failedArtifactsCount > 0
        ? ` (${opts.failedArtifactsCount} failed to upload, fail-open)`
        : '';
    lines.push(
      paint(ANSI.dim, `  artifacts uploaded: ${opts.uploadedArtifactsCount}${failedNote}`),
    );
  }

  if (blocking.length > 0 || (resp.run_errors && resp.run_errors.length > 0)) {
    lines.push(paint(ANSI.bold + ANSI.red, '  Blocking Failures:'));
    for (const item of blocking) {
      const tag =
        item.effective_outcome === 'REGRESSION_ESCALATED_FAILURE' ? '[ESCALATED]' : '[FAIL]';
      lines.push(`    ${paint(ANSI.red, tag)} ${formatSpecLabel(item)} (${item.file_path})`);
    }
    for (const err of resp.run_errors ?? []) {
      lines.push(`    ${paint(ANSI.red, '[RUN ERROR]')} ${firstLine(stripAnsi(err.message))}`);
    }
  }

  if (drift.length > 0) {
    lines.push(
      paint(ANSI.bold + ANSI.yellow, '  Quarantined Drift Warnings (new failure signature):'),
    );
    for (const item of drift) {
      lines.push(`    ${paint(ANSI.yellow, '[DRIFT]')} ${formatSpecLabel(item)} (${item.file_path})`);
    }
  }

  if (quarantinedKnown.length > 0) {
    lines.push(
      paint(
        ANSI.dim,
        `  Muted Quarantined Failures (soft_fail — ${quarantinedKnown.length} masked):`,
      ),
    );
    for (const item of quarantinedKnown) {
      lines.push(
        paint(
          ANSI.dim,
          `    [QUARANTINED] ${formatSpecLabel(item)} (${item.file_path}) — known flake masked`,
        ),
      );
    }
  }

  if (skippedByManifest.length > 0) {
    const mv = resp.manifest_version ? ` (manifest ${resp.manifest_version})` : '';
    lines.push(
      paint(
        ANSI.dim,
        `  Skipped by Server Manifest${mv}: ${skippedByManifest.length} spec(s) excluded at discovery time`,
      ),
    );
    for (const item of skippedByManifest) {
      lines.push(paint(ANSI.dim, `    [SKIPPED] ${formatSpecLabel(item)} (${item.file_path})`));
    }
  }

  lines.push('');
  return lines.join('\n');
}

function formatSpecLabel(item: IngestResultItem): string {
  return item.variant_key ? `${item.canonical_name} [${item.variant_key}]` : item.canonical_name;
}

function firstLine(msg: string): string {
  const trimmed = msg.trim();
  const idx = trimmed.indexOf('\n');
  return idx >= 0 ? trimmed.slice(0, idx) : trimmed;
}
