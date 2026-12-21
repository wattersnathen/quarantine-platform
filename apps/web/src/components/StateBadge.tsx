'use client';

import type { EnforcementMode, SpecState } from '@/lib/types';

const STATE_STYLES: Record<SpecState, string> = {
  HEALTHY: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
  PROPOSED_QUARANTINE: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
  QUARANTINED: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
  DRIFT_DETECTED: 'bg-amber-500/20 text-amber-200 ring-amber-400/50',
  DIAGNOSING: 'bg-orange-500/15 text-orange-300 ring-orange-500/30',
  REGRESSION_ESCALATED: 'bg-rose-500/20 text-rose-200 ring-rose-500/40',
  CANDIDATE_RECOVERY: 'bg-teal-500/15 text-teal-300 ring-teal-500/30',
  PROPOSED_UNQUARANTINE: 'bg-cyan-500/15 text-cyan-300 ring-cyan-500/30',
  RETIRED: 'bg-slate-700/40 text-slate-400 ring-slate-600/40',
};

export function StateBadge({ state }: { state: SpecState }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${STATE_STYLES[state] ?? 'bg-slate-800 text-slate-300 ring-slate-700'}`}
    >
      {state}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: EnforcementMode }) {
  const isSkip = mode === 'skip';
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${
        isSkip
          ? 'bg-purple-500/15 text-purple-300 ring-purple-500/30'
          : 'bg-slate-700/50 text-slate-200 ring-slate-600/60'
      }`}
    >
      {mode}
    </span>
  );
}

export function OutcomeDot({ outcome }: { outcome: string }) {
  const color =
    outcome === 'PASSED'
      ? 'bg-emerald-400'
      : outcome === 'QUARANTINED_KNOWN'
        ? 'bg-indigo-400'
        : outcome === 'QUARANTINED_DRIFT'
          ? 'bg-amber-400'
          : outcome === 'SKIPPED_BY_MANIFEST' || outcome === 'SKIPPED'
            ? 'bg-purple-400'
            : 'bg-rose-500';
  return <span className={`inline-block h-2.5 w-2.5 rounded-full ${color}`} title={outcome} />;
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
