'use client';

import {
  AlertTriangle,
  Archive,
  Check,
  GitBranch,
  Info,
  ShieldAlert,
} from 'lucide-react';
import type { ReactNode } from 'react';

import type { EnforcementMode, SpecState } from '@/lib/types';

interface StepDef {
  id: string;
  state: SpecState;
  label: string;
  shortHint: string;
}

const MAIN_TRACK: StepDef[] = [
  { id: 'healthy-start', state: 'HEALTHY', label: 'Healthy', shortHint: 'Blocking CI' },
  { id: 'proposed-q', state: 'PROPOSED_QUARANTINE', label: 'Proposed', shortHint: 'Awaiting review' },
  { id: 'quarantined', state: 'QUARANTINED', label: 'Quarantined', shortHint: 'Noise isolated' },
  { id: 'burn-in', state: 'CANDIDATE_RECOVERY', label: 'Burn-In', shortHint: 'Verifying fix' },
  {
    id: 'proposed-unq',
    state: 'PROPOSED_UNQUARANTINE',
    label: 'Unquarantine',
    shortHint: 'Final approval',
  },
];

const DRIFT_TRACK: StepDef[] = [
  { id: 'drift-detected', state: 'DRIFT_DETECTED', label: 'Drift Detected', shortHint: 'New failure' },
  { id: 'diagnosing', state: 'DIAGNOSING', label: 'Diagnosing', shortHint: 'Claimed triage' },
  {
    id: 'regression-escalated',
    state: 'REGRESSION_ESCALATED',
    label: 'Regression Escalated',
    shortHint: 'Blocking CI',
  },
];

function getMainStepIndex(state: SpecState): number {
  switch (state) {
    case 'HEALTHY':
      return 0;
    case 'PROPOSED_QUARANTINE':
      return 1;
    case 'QUARANTINED':
    case 'DRIFT_DETECTED':
    case 'DIAGNOSING':
    case 'REGRESSION_ESCALATED':
      return 2;
    case 'CANDIDATE_RECOVERY':
      return 3;
    case 'PROPOSED_UNQUARANTINE':
      return 4;
    case 'RETIRED':
      return -1;
  }
}

function getDriftStepIndex(state: SpecState): number {
  switch (state) {
    case 'DRIFT_DETECTED':
      return 0;
    case 'DIAGNOSING':
      return 1;
    case 'REGRESSION_ESCALATED':
      return 2;
    default:
      return -1;
  }
}

export function defaultStateGuidance(
  state: SpecState,
  mode?: EnforcementMode | null,
): { why: string; nextAction: string } {
  const modeLabel = mode === 'skip' ? 'skip (excluded at discovery)' : 'soft_fail (masked on known signature)';
  switch (state) {
    case 'HEALTHY':
      return {
        why: 'Spec runs normally and blocks CI merges on failure.',
        nextAction: 'No action needed unless repeated cross-PR flakes warrant quarantine.',
      };
    case 'PROPOSED_QUARANTINE':
      return {
        why: 'A quarantine proposal is awaiting human review in the Approvals Inbox.',
        nextAction: 'Review PR diff-overlap evidence and Approve or Reject in the Approvals Inbox.',
      };
    case 'QUARANTINED':
      return {
        why: `Known failure signature is isolated via ${modeLabel}.`,
        nextAction: 'Run Heartbeat or fix the underlying flake, then start Burn-In recovery.',
      };
    case 'DRIFT_DETECTED':
      return {
        why: 'Quarantined spec failed with a new signature that did not match its baseline.',
        nextAction: 'Open Drift Workbench to compare signatures and Append, Escalate, or Link a Fix PR.',
      };
    case 'DIAGNOSING':
      return {
        why: 'An engineer or agent has claimed this drift incident for active triage.',
        nextAction: 'Finish triage: append a known alias, escalate regression, or link a fix PR.',
      };
    case 'REGRESSION_ESCALATED':
      return {
        why: 'Confirmed product regression — CI blocking has been re-enabled until fixed.',
        nextAction: 'Merge the fix and mark Healthy (or re-quarantine if a separate flake remains).',
      };
    case 'CANDIDATE_RECOVERY':
      return {
        why: 'Spec is undergoing Burn-In verification to prove the fix is clean across consecutive runs.',
        nextAction: 'Wait for N/N clean Burn-In passes (or trigger a Burn-In rerun on the default branch).',
      };
    case 'PROPOSED_UNQUARANTINE':
      return {
        why: 'Burn-In passed cleanly and the spec is ready to return to CI blocking.',
        nextAction: 'Approve unquarantine in the Approvals Inbox to restore HEALTHY status.',
      };
    case 'RETIRED':
      return {
        why: 'Spec has been retired (archived manually or by the stale-spec sweep) and is no longer actively quarantined.',
        nextAction: 'History is preserved; ingesting a new run automatically restores it to HEALTHY.',
      };
  }
}

export function LifecycleStepper({
  state,
  enforcementMode,
  whySummary,
  nextActionSummary,
  actionSlot,
  compact = false,
}: {
  state: SpecState;
  enforcementMode?: EnforcementMode | null;
  whySummary?: ReactNode;
  nextActionSummary?: ReactNode;
  actionSlot?: ReactNode;
  compact?: boolean;
}) {
  const mainIndex = getMainStepIndex(state);
  const driftIndex = getDriftStepIndex(state);
  const isOnDriftBranch = driftIndex >= 0;
  const isRetired = state === 'RETIRED';
  const fallback = defaultStateGuidance(state, enforcementMode);

  return (
    <div
      data-testid="lifecycle-stepper"
      data-state={state}
      className="rounded-xl border border-hairline bg-surface shadow-[var(--shadow-card)]"
    >
      <div className={compact ? 'p-4 space-y-3' : 'p-5 space-y-4'}>
        {/* Main horizontal recovery path */}
        <ol
          aria-label="Spec lifecycle progress"
          className="grid grid-cols-2 gap-2 sm:grid-cols-5 sm:gap-0"
        >
          {MAIN_TRACK.map((step, idx) => {
            const isActive = !isOnDriftBranch && !isRetired && idx === mainIndex;
            const isCompleted = !isRetired && (idx < mainIndex || (isOnDriftBranch && idx <= 2));
            const isBranchOrigin = isOnDriftBranch && idx === 2;

            return (
              <li key={step.id} className="relative flex items-start sm:flex-col sm:items-stretch">
                <div className="flex w-full items-center">
                  {/* Left connector */}
                  <div
                    aria-hidden="true"
                    className={`hidden h-px flex-1 sm:block ${
                      idx === 0
                        ? 'bg-transparent'
                        : isCompleted || isActive
                          ? 'bg-brand'
                          : 'bg-hairline'
                    }`}
                  />

                  {/* Node circle */}
                  <div
                    aria-current={isActive ? 'step' : undefined}
                    className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold tabular-nums transition-colors ${
                      isActive
                        ? 'border-brand bg-brand-solid text-brand-fg ring-4 ring-brand-subtle'
                        : isBranchOrigin
                          ? 'border-[var(--status-drift-border)] bg-[var(--status-drift-bg)] text-[var(--status-drift-ink)]'
                          : isCompleted
                            ? 'border-brand bg-brand-subtle text-brand-ink'
                            : 'border-strong bg-surface-subtle text-ink-muted'
                    }`}
                  >
                    {isCompleted && !isBranchOrigin ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : isBranchOrigin ? (
                      <GitBranch className="h-3 w-3" />
                    ) : (
                      idx + 1
                    )}
                  </div>

                  {/* Right connector */}
                  <div
                    aria-hidden="true"
                    className={`hidden h-px flex-1 sm:block ${
                      idx === MAIN_TRACK.length - 1
                        ? 'bg-transparent'
                        : isCompleted && idx < mainIndex
                          ? 'bg-brand'
                          : 'bg-hairline'
                    }`}
                  />
                </div>

                <div className="ml-2.5 min-w-0 sm:ml-0 sm:mt-2 sm:px-1 sm:text-center">
                  <div
                    className={`text-xs font-semibold leading-tight ${
                      isActive
                        ? 'text-ink'
                        : isBranchOrigin
                          ? 'text-[var(--status-drift-ink)]'
                          : isCompleted
                            ? 'text-ink-secondary'
                            : 'text-ink-muted'
                    }`}
                  >
                    {step.label}
                  </div>
                  {!compact && (
                    <div className="mt-0.5 text-[11px] text-ink-faint">{step.shortHint}</div>
                  )}
                </div>
              </li>
            );
          })}
        </ol>

        {/* Explicit Drift / Escalation side branch */}
        {isOnDriftBranch && (
          <div
            data-testid="lifecycle-drift-branch"
            style={{
              backgroundColor:
                state === 'REGRESSION_ESCALATED'
                  ? 'var(--status-regression-bg)'
                  : 'var(--status-drift-bg)',
              borderColor:
                state === 'REGRESSION_ESCALATED'
                  ? 'var(--status-regression-border)'
                  : 'var(--status-drift-border)',
            }}
            className="rounded-lg border px-3.5 py-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink">
                {state === 'REGRESSION_ESCALATED' ? (
                  <ShieldAlert
                    className="h-3.5 w-3.5"
                    style={{ color: 'var(--status-regression-ink)' }}
                  />
                ) : (
                  <AlertTriangle
                    className="h-3.5 w-3.5"
                    style={{ color: 'var(--status-drift-ink)' }}
                  />
                )}
                <span>Drift Side Branch (from Quarantined)</span>
              </div>

              <ol className="flex flex-wrap items-center gap-2 text-xs">
                {DRIFT_TRACK.map((step, idx) => {
                  const active = idx === driftIndex;
                  const done = idx < driftIndex;
                  return (
                    <li key={step.id} className="flex items-center gap-1.5">
                      {idx > 0 && <span className="text-ink-faint">→</span>}
                      <span
                        aria-current={active ? 'step' : undefined}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                          active
                            ? 'bg-surface text-ink border border-strong shadow-[var(--shadow-card)]'
                            : done
                              ? 'text-ink-secondary'
                              : 'text-ink-muted opacity-75'
                        }`}
                      >
                        {done && <Check className="h-3 w-3" />}
                        {step.label}
                      </span>
                    </li>
                  );
                })}
              </ol>
            </div>
          </div>
        )}

        {/* Explicit Terminal Retired Branch */}
        {isRetired && (
          <div
            data-testid="lifecycle-retired-branch"
            className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-subtle px-3.5 py-2 text-xs text-ink-secondary"
          >
            <Archive className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
            <span>
              <strong className="font-semibold text-ink">RETIRED (Terminal)</strong> — Spec
              archived with full audit history preserved.
            </span>
          </div>
        )}

        {/* 3-Second "Why & Next Action" strip */}
        {!compact && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline pt-3 text-xs">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex items-start gap-1.5 text-ink-secondary">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ink-muted" />
                <span>
                  <strong className="font-semibold text-ink">Why it&apos;s here:</strong>{' '}
                  {whySummary ?? fallback.why}
                </span>
              </div>
              <div className="pl-5 text-ink-muted">
                <strong className="font-semibold text-ink-secondary">Recommended next:</strong>{' '}
                {nextActionSummary ?? fallback.nextAction}
              </div>
            </div>
            {actionSlot && <div className="flex shrink-0 items-center gap-2">{actionSlot}</div>}
          </div>
        )}
      </div>
    </div>
  );
}
