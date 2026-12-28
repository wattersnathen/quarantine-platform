'use client';

import type { ReactNode } from 'react';

export type BadgeTone =
  | 'neutral'
  | 'brand'
  | 'success'
  | 'warning'
  | 'danger'
  | 'info'
  | 'violet';

const TONE_STYLES: Record<BadgeTone, { bg: string; border: string; ink: string; dot: string }> = {
  neutral: {
    bg: 'var(--status-retired-bg)',
    border: 'var(--status-retired-border)',
    ink: 'var(--status-retired-ink)',
    dot: 'var(--status-retired-dot)',
  },
  brand: {
    bg: 'var(--status-quarantined-bg)',
    border: 'var(--status-quarantined-border)',
    ink: 'var(--status-quarantined-ink)',
    dot: 'var(--status-quarantined-dot)',
  },
  success: {
    bg: 'var(--status-healthy-bg)',
    border: 'var(--status-healthy-border)',
    ink: 'var(--status-healthy-ink)',
    dot: 'var(--status-healthy-dot)',
  },
  warning: {
    bg: 'var(--status-drift-bg)',
    border: 'var(--status-drift-border)',
    ink: 'var(--status-drift-ink)',
    dot: 'var(--status-drift-dot)',
  },
  danger: {
    bg: 'var(--status-regression-bg)',
    border: 'var(--status-regression-border)',
    ink: 'var(--status-regression-ink)',
    dot: 'var(--status-regression-dot)',
  },
  info: {
    bg: 'var(--status-proposed-bg)',
    border: 'var(--status-proposed-border)',
    ink: 'var(--status-proposed-ink)',
    dot: 'var(--status-proposed-dot)',
  },
  violet: {
    bg: 'var(--status-skip-bg)',
    border: 'var(--status-skip-border)',
    ink: 'var(--status-skip-ink)',
    dot: 'var(--status-skip-dot)',
  },
};

export function Badge({
  tone = 'neutral',
  dot = false,
  className = '',
  children,
}: {
  tone?: BadgeTone;
  dot?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const palette = TONE_STYLES[tone];
  return (
    <span
      style={{
        backgroundColor: palette.bg,
        borderColor: palette.border,
        color: palette.ink,
      }}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium leading-4 tracking-tight tabular-nums ${className}`}
    >
      {dot && (
        <span
          aria-hidden="true"
          style={{ backgroundColor: palette.dot }}
          className="h-1.5 w-1.5 shrink-0 rounded-full"
        />
      )}
      {children}
    </span>
  );
}
