'use client';

import type { ReactNode } from 'react';

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4 border-b border-hairline pb-5">
      <div className="min-w-0 space-y-1">
        {eyebrow && (
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">
            {eyebrow}
          </div>
        )}
        <h1 className="text-xl font-semibold tracking-[-0.02em] text-ink sm:text-2xl">{title}</h1>
        {description && (
          <p className="max-w-2xl text-sm leading-relaxed text-ink-muted">{description}</p>
        )}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({
  className = '',
  children,
  ...rest
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={`rounded-xl border border-hairline bg-surface shadow-[var(--shadow-card)] ${className}`}
      {...rest}
    >
      {children}
    </div>
  );
}

export function PanelHeader({
  title,
  description,
  actions,
  className = '',
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-3.5 ${className}`}
    >
      <div className="min-w-0">
        <div className="text-sm font-semibold tracking-tight text-ink">{title}</div>
        {description && <div className="mt-0.5 text-xs text-ink-muted">{description}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function PanelBody({
  className = '',
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return <div className={`p-5 ${className}`}>{children}</div>;
}

export function MetricTile({
  label,
  value,
  sublabel,
  testId,
  accent,
}: {
  label: string;
  value: ReactNode;
  sublabel?: ReactNode;
  testId?: string;
  accent?: 'neutral' | 'success' | 'warning' | 'danger';
}) {
  const accentColor =
    accent === 'success'
      ? 'var(--status-healthy-ink)'
      : accent === 'warning'
        ? 'var(--status-drift-ink)'
        : accent === 'danger'
          ? 'var(--status-regression-ink)'
          : 'var(--ink-primary)';

  return (
    <div className="rounded-xl border border-hairline bg-surface p-4 shadow-[var(--shadow-card)]">
      <div className="text-xs font-medium text-ink-muted">{label}</div>
      <div
        data-testid={testId}
        style={{ color: accentColor }}
        className="mt-2 text-2xl font-semibold tracking-tight tabular-nums"
      >
        {value}
      </div>
      {sublabel && <div className="mt-1 text-xs text-ink-muted tabular-nums">{sublabel}</div>}
    </div>
  );
}

export function KeyValueRail({
  items,
}: {
  items: Array<{ label: string; value: ReactNode; mono?: boolean }>;
}) {
  return (
    <dl className="divide-y divide-hairline rounded-xl border border-hairline bg-surface">
      {items.map((item) => (
        <div
          key={item.label}
          className="flex flex-wrap items-baseline justify-between gap-2 px-4 py-2.5 text-xs"
        >
          <dt className="font-medium text-ink-muted">{item.label}</dt>
          <dd
            className={`text-ink tabular-nums ${item.mono ? 'font-mono text-[11px]' : 'font-medium'}`}
          >
            {item.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-strong bg-surface-subtle/50 px-6 py-12 text-center">
      {icon && (
        <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-hairline bg-surface text-ink-muted shadow-[var(--shadow-card)]">
          {icon}
        </div>
      )}
      <div className="text-sm font-semibold text-ink">{title}</div>
      {description && (
        <p className="mt-1 max-w-md text-xs leading-relaxed text-ink-muted">{description}</p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Kbd({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <kbd
      className={`inline-flex h-5 min-w-5 items-center justify-center rounded border border-hairline bg-surface-subtle px-1.5 font-mono text-[10px] font-medium text-ink-muted ${className}`}
    >
      {children}
    </kbd>
  );
}
