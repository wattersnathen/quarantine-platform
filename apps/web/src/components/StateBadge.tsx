'use client';

import type { EnforcementMode, SpecState } from '@/lib/types';

interface StatusToken {
  bg: string;
  border: string;
  ink: string;
  dot: string;
}

const STATE_TOKENS: Record<SpecState, StatusToken> = {
  HEALTHY: {
    bg: 'var(--status-healthy-bg)',
    border: 'var(--status-healthy-border)',
    ink: 'var(--status-healthy-ink)',
    dot: 'var(--status-healthy-dot)',
  },
  PROPOSED_QUARANTINE: {
    bg: 'var(--status-proposed-bg)',
    border: 'var(--status-proposed-border)',
    ink: 'var(--status-proposed-ink)',
    dot: 'var(--status-proposed-dot)',
  },
  QUARANTINED: {
    bg: 'var(--status-quarantined-bg)',
    border: 'var(--status-quarantined-border)',
    ink: 'var(--status-quarantined-ink)',
    dot: 'var(--status-quarantined-dot)',
  },
  DRIFT_DETECTED: {
    bg: 'var(--status-drift-bg)',
    border: 'var(--status-drift-border)',
    ink: 'var(--status-drift-ink)',
    dot: 'var(--status-drift-dot)',
  },
  DIAGNOSING: {
    bg: 'var(--status-diagnosing-bg)',
    border: 'var(--status-diagnosing-border)',
    ink: 'var(--status-diagnosing-ink)',
    dot: 'var(--status-diagnosing-dot)',
  },
  REGRESSION_ESCALATED: {
    bg: 'var(--status-regression-bg)',
    border: 'var(--status-regression-border)',
    ink: 'var(--status-regression-ink)',
    dot: 'var(--status-regression-dot)',
  },
  CANDIDATE_RECOVERY: {
    bg: 'var(--status-recovery-bg)',
    border: 'var(--status-recovery-border)',
    ink: 'var(--status-recovery-ink)',
    dot: 'var(--status-recovery-dot)',
  },
  PROPOSED_UNQUARANTINE: {
    bg: 'var(--status-unquarantine-bg)',
    border: 'var(--status-unquarantine-border)',
    ink: 'var(--status-unquarantine-ink)',
    dot: 'var(--status-unquarantine-dot)',
  },
  RETIRED: {
    bg: 'var(--status-retired-bg)',
    border: 'var(--status-retired-border)',
    ink: 'var(--status-retired-ink)',
    dot: 'var(--status-retired-dot)',
  },
};

export function StateBadge({ state }: { state: SpecState }) {
  const token = STATE_TOKENS[state] ?? STATE_TOKENS.RETIRED;
  return (
    <span
      style={{
        backgroundColor: token.bg,
        borderColor: token.border,
        color: token.ink,
      }}
      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10.5px] font-semibold leading-4 tracking-[0.02em]"
    >
      <span
        aria-hidden="true"
        style={{ backgroundColor: token.dot }}
        className="h-1.5 w-1.5 shrink-0 rounded-full"
      />
      {state}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: EnforcementMode }) {
  const isSkip = mode === 'skip';
  return (
    <span
      style={
        isSkip
          ? {
              backgroundColor: 'var(--status-skip-bg)',
              borderColor: 'var(--status-skip-border)',
              color: 'var(--status-skip-ink)',
            }
          : {
              backgroundColor: 'var(--bg-surface-subtle)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--ink-secondary)',
            }
      }
      className="inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium leading-4"
    >
      {mode}
    </span>
  );
}

export function OutcomeDot({ outcome }: { outcome: string }) {
  const color =
    outcome === 'PASSED'
      ? 'var(--status-healthy-dot)'
      : outcome === 'QUARANTINED_KNOWN'
        ? 'var(--status-quarantined-dot)'
        : outcome === 'QUARANTINED_DRIFT'
          ? 'var(--status-drift-dot)'
          : outcome === 'SKIPPED_BY_MANIFEST' || outcome === 'SKIPPED'
            ? 'var(--status-skip-dot)'
            : 'var(--status-regression-dot)';
  return (
    <span
      style={{ backgroundColor: color }}
      className="inline-block h-2.5 w-2.5 rounded-full"
      title={outcome}
    />
  );
}

export function formatSLACountdown(slaDueAt: string | null): {
  label: string;
  urgent: boolean;
} {
  if (!slaDueAt) {
    return { label: 'No SLA', urgent: false };
  }
  const diffMs = new Date(slaDueAt).getTime() - Date.now();
  if (diffMs < 0) {
    const overdueHours = Math.abs(diffMs) / (1000 * 60 * 60);
    if (overdueHours < 24) {
      const roundedHours = Math.max(1, Math.ceil(overdueHours));
      return { label: `Overdue ${roundedHours}h`, urgent: true };
    }
    const overdueDays = Math.max(1, Math.ceil(overdueHours / 24));
    return { label: `Overdue ${overdueDays}d`, urgent: true };
  }
  const hours = Math.ceil(diffMs / (1000 * 60 * 60));
  if (hours < 48) {
    return { label: `${hours}h left`, urgent: true };
  }
  const days = Math.ceil(hours / 24);
  return { label: `${days}d left`, urgent: false };
}

/**
 * Active quarantine states matching IsActiveQuarantineState in
 * apps/api/internal/quarantine/state_machine.go (explicitly excludes REGRESSION_ESCALATED,
 * PROPOSED_QUARANTINE, HEALTHY, and RETIRED).
 */
const ACTIVE_QUARANTINE_STATES: ReadonlySet<SpecState> = new Set<SpecState>([
  'QUARANTINED',
  'DRIFT_DETECTED',
  'DIAGNOSING',
  'CANDIDATE_RECOVERY',
  'PROPOSED_UNQUARANTINE',
]);

/**
 * Matches ValidateRevertTransition in apps/api/internal/quarantine/state_machine.go so 1-Click
 * Undo controls only appear when the server will accept POST /api/v1/quarantines/{id}/revert.
 */
export function isReversibleAutonomyRecord(
  rec:
    | {
        status: SpecState;
        autonomy_origin?: string;
        reverted_at?: string | null;
        resolved_at?: string | null;
      }
    | null
    | undefined,
): boolean {
  if (!rec) return false;
  return (
    rec.autonomy_origin === 'policy_engine' &&
    !rec.reverted_at &&
    !rec.resolved_at &&
    ACTIVE_QUARANTINE_STATES.has(rec.status)
  );
}

/**
 * Valid next-state targets matching apps/api/internal/quarantine/state_machine.go.
 * All mutations still validate authoritatively on the Go backend (Invariant #8).
 */
export function allowedNextStates(current: SpecState): { state: SpecState; label: string }[] {
  switch (current) {
    case 'PROPOSED_QUARANTINE':
      return [
        { state: 'QUARANTINED', label: 'Approve Quarantine' },
        { state: 'HEALTHY', label: 'Reject Proposal' },
      ];
    case 'QUARANTINED':
      return [
        { state: 'CANDIDATE_RECOVERY', label: 'Start Recovery' },
        { state: 'DRIFT_DETECTED', label: 'Flag Drift' },
        { state: 'RETIRED', label: 'Retire Spec' },
      ];
    case 'DRIFT_DETECTED':
      return [{ state: 'DIAGNOSING', label: 'Claim Diagnosis' }];
    case 'DIAGNOSING':
      return [
        { state: 'QUARANTINED', label: 'Keep Quarantined' },
        { state: 'REGRESSION_ESCALATED', label: 'Escalate Regression' },
        { state: 'CANDIDATE_RECOVERY', label: 'Start Recovery' },
      ];
    case 'REGRESSION_ESCALATED':
      return [
        { state: 'HEALTHY', label: 'Mark Fixed (Healthy)' },
        { state: 'QUARANTINED', label: 'Re-Quarantine' },
      ];
    case 'CANDIDATE_RECOVERY':
      return [
        { state: 'PROPOSED_UNQUARANTINE', label: 'Propose Unquarantine' },
        { state: 'QUARANTINED', label: 'Return to Quarantined' },
        { state: 'DRIFT_DETECTED', label: 'Flag Drift' },
      ];
    case 'PROPOSED_UNQUARANTINE':
      return [
        { state: 'HEALTHY', label: 'Approve Unquarantine' },
        { state: 'QUARANTINED', label: 'Keep Quarantined' },
      ];
    case 'RETIRED':
      return [{ state: 'HEALTHY', label: 'Restore Spec' }];
    default:
      return [];
  }
}
