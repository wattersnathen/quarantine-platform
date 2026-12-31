'use client';

import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Bot,
  CornerDownLeft,
  Cpu,
  Eye,
  FlaskConical,
  GitBranch,
  GitCompareArrows,
  Inbox,
  Moon,
  PanelLeft,
  Plug,
  Search,
  Settings2,
  ShieldAlert,
  Sparkles,
  Sun,
  Wand2,
} from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { StateBadge } from '@/components/StateBadge';
import { useTheme } from '@/components/ThemeProvider';
import { Kbd } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';
import type { SpecState } from '@/lib/types';

interface PaletteItem {
  id: string;
  group: 'Navigate' | 'Actions' | 'Repositories' | 'Tracked Specs';
  label: string;
  subtitle?: string;
  keywords?: string;
  state?: SpecState;
  icon: React.ComponentType<{ className?: string }>;
  onSelect: () => void;
}

export function CommandPalette({
  orgId,
  orgName,
  open,
  onClose,
  onToggleAssistant,
  onToggleSidebar,
}: {
  orgId: string;
  orgName: string;
  open: boolean;
  onClose: () => void;
  onToggleAssistant: () => void;
  onToggleSidebar: () => void;
}) {
  const router = useRouter();
  const { theme, toggleTheme } = useTheme();
  const [query, setQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [activeId, setActiveId] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const navigatedRef = useRef(false);

  const closePalette = useCallback(
    (didNavigate = false) => {
      navigatedRef.current = didNavigate;
      onClose();
    },
    [onClose],
  );

  // Reset search state on org change or whenever palette closes so zero
  // previous-tenant query strings or results persist across tenant switches.
  useEffect(() => {
    setQuery('');
    setDebouncedQuery('');
    setActiveId(null);
  }, [orgId, open]);

  useEffect(() => {
    if (!open) return;
    const handle = window.setTimeout(() => {
      setDebouncedQuery(query.trim());
    }, 180);
    return () => window.clearTimeout(handle);
  }, [query, open]);

  // Lock body scroll, manage focus entry/restoration, and trap Escape/Tab while dialog is open.
  useEffect(() => {
    if (!open) return;
    navigatedRef.current = false;
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const raf = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });

    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        closePalette(false);
        return;
      }
      if (e.key === 'Tab') {
        // Keep focus strictly inside the combobox input while the modal dialog is open.
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onWindowKeyDown);

    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener('keydown', onWindowKeyDown);
      document.body.style.overflow = prevOverflow;
      if (!navigatedRef.current && previousFocusRef.current?.isConnected) {
        previousFocusRef.current.focus();
      }
    };
  }, [open, closePalette]);

  const {
    data: reposData,
    isSuccess: reposReady,
    isFetching: reposFetching,
  } = useQuery({
    queryKey: ['repos', orgId],
    queryFn: ({ signal }) => platformAPI.listRepos(signal),
    enabled: open && Boolean(orgId),
    staleTime: 30_000,
  });

  const {
    data: specsData,
    isFetching: specsFetching,
    isError: specsError,
  } = useQuery({
    queryKey: ['cmd-palette-specs', orgId, debouncedQuery],
    queryFn: ({ signal }) =>
      platformAPI.listSpecs(
        {
          q: debouncedQuery || undefined,
          limit: 8,
        },
        signal,
      ),
    enabled: open && Boolean(orgId),
    staleTime: 15_000,
  });

  const items = useMemo<PaletteItem[]>(() => {
    const q = query.trim().toLowerCase();

    const navigateTo = (href: string) => {
      closePalette(true);
      router.push(href);
    };

    const navItems: PaletteItem[] = [
      {
        id: 'nav-inbox',
        group: 'Navigate',
        label: 'Inbox',
        subtitle: 'Pending quarantine & unquarantine approvals',
        keywords: 'approvals proposals review hitl inbox',
        icon: Inbox,
        onSelect: () => navigateTo('/approvals'),
      },
      {
        id: 'nav-drift',
        group: 'Navigate',
        label: 'Drift Workbench',
        subtitle: 'Inspect Stage 2 failure signature drift incidents',
        keywords: 'drift diagnosis incident regression signature',
        icon: GitCompareArrows,
        onSelect: () => navigateTo('/drift'),
      },
      {
        id: 'nav-quarantines',
        group: 'Navigate',
        label: 'Quarantines',
        subtitle: 'Active quarantined & recovering specs queue',
        keywords: 'queue soft_fail skip sla quarantined home',
        icon: ShieldAlert,
        onSelect: () => navigateTo('/'),
      },
      {
        id: 'nav-specs',
        group: 'Navigate',
        label: 'Specs & Flake Radar',
        subtitle: 'Browse all tracked test specs and run history',
        keywords: 'specs explorer tests radar playwright',
        icon: FlaskConical,
        onSelect: () => navigateTo('/specs'),
      },
      {
        id: 'nav-analytics',
        group: 'Navigate',
        label: 'Analytics',
        subtitle: 'CI noise saved, MTTU, repo budgets & team SLA heatmap',
        keywords: 'analytics telemetry mttu metrics roi heatmap',
        icon: BarChart3,
        onSelect: () => navigateTo('/analytics'),
      },
      {
        id: 'nav-analytics-ai-finops',
        group: 'Navigate',
        label: 'AI & MCP FinOps Telemetry',
        subtitle: 'LLM token spend, waste detectors, MCP efficiency & Layer 3 evals',
        keywords: 'ai finops tokens cost waste alerts mcp telemetry evals',
        icon: Cpu,
        onSelect: () => navigateTo('/analytics?tab=ai-finops'),
      },
      {
        id: 'nav-analytics-shadow-roi',
        group: 'Navigate',
        label: 'Shadow Mode & Autonomy ROI',
        subtitle: 'Counterfactual noise-saved ROI & repo autonomy posture',
        keywords: 'shadow mode roi counterfactual autonomy observe',
        icon: Eye,
        onSelect: () => navigateTo('/analytics?tab=shadow-roi'),
      },
      {
        id: 'nav-settings',
        group: 'Navigate',
        label: 'Rules & Setup',
        subtitle: 'Policy provenance editor, org hard ceilings & autonomy kill-switch',
        keywords: 'settings setup policy provenance config repos',
        icon: Settings2,
        onSelect: () => navigateTo('/settings'),
      },
      {
        id: 'nav-settings-onboarding',
        group: 'Navigate',
        label: 'Onboarding Wizard',
        subtitle: 'Guided 4-step org posture, Shadow Mode, repo & CI setup',
        keywords: 'onboarding wizard setup quickstart shadow mode snippet',
        icon: Wand2,
        onSelect: () => navigateTo('/settings?tab=onboarding'),
      },
      {
        id: 'nav-settings-integrations',
        group: 'Navigate',
        label: 'Integrations Manager',
        subtitle: 'GitHub Mode A/B, Slack Block Kit cards & Jira Done -> Burn-In',
        keywords: 'integrations github app webhook slack jira path_prefixes',
        icon: Plug,
        onSelect: () => navigateTo('/settings?tab=integrations'),
      },
      {
        id: 'nav-settings-agents',
        group: 'Navigate',
        label: 'Agents & MCP Hub',
        subtitle: 'Outbound HMAC agent webhooks & Claude/Cursor/Antigravity /mcp configs',
        keywords: 'agents mcp webhooks claude cursor antigravity tokens',
        icon: Bot,
        onSelect: () => navigateTo('/settings?tab=agents'),
      },
    ];

    const actionItems: PaletteItem[] = [
      {
        id: 'action-theme',
        group: 'Actions',
        label: theme === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode',
        subtitle: `Currently using ${theme === 'light' ? 'Light' : 'Dark'} theme`,
        keywords: 'theme dark light appearance color mode',
        icon: theme === 'light' ? Moon : Sun,
        onSelect: () => {
          toggleTheme();
          closePalette(false);
        },
      },
      {
        id: 'action-assistant',
        group: 'Actions',
        label: 'Toggle MCP Assistant Drawer',
        subtitle: 'Open contextual read-only /mcp diagnostics & policy drafting',
        keywords: 'assistant ai mcp help diagnose policy draft',
        icon: Sparkles,
        onSelect: () => {
          closePalette(false);
          onToggleAssistant();
        },
      },
      {
        id: 'action-sidebar',
        group: 'Actions',
        label: 'Toggle Sidebar Width',
        subtitle: 'Collapse or expand workspace navigation rail',
        keywords: 'sidebar collapse expand layout navigation',
        icon: PanelLeft,
        onSelect: () => {
          onToggleSidebar();
          closePalette(false);
        },
      },
    ];

    const matchesQuery = (item: PaletteItem) => {
      if (!q) return true;
      const haystack = `${item.label} ${item.subtitle ?? ''} ${item.keywords ?? ''}`.toLowerCase();
      return haystack.includes(q);
    };

    const repoItems: PaletteItem[] = (reposData?.items ?? [])
      .filter((r) => !q || r.github_full_name.toLowerCase().includes(q))
      .slice(0, 5)
      .map((repo) => ({
        id: `repo-${repo.id}`,
        group: 'Repositories',
        label: repo.github_full_name,
        subtitle: 'View repository setup & effective policy',
        icon: GitBranch,
        onSelect: () => navigateTo(`/settings?repo_id=${encodeURIComponent(repo.id)}`),
      }));

    const specItems: PaletteItem[] = (specsData?.items ?? [])
      .filter(
        (s) =>
          !q ||
          s.canonical_name.toLowerCase().includes(q) ||
          s.file_path.toLowerCase().includes(q) ||
          s.suite.toLowerCase().includes(q) ||
          s.repo_github_full_name.toLowerCase().includes(q),
      )
      .slice(0, 8)
      .map((spec) => ({
        id: `spec-${spec.id}`,
        group: 'Tracked Specs',
        label: spec.canonical_name,
        subtitle: `${spec.repo_github_full_name} · ${spec.file_path}`,
        state: spec.current_state,
        icon: FlaskConical,
        onSelect: () => navigateTo(`/specs/${encodeURIComponent(spec.id)}`),
      }));

    return [
      ...navItems.filter(matchesQuery),
      ...actionItems.filter(matchesQuery),
      ...repoItems,
      ...specItems,
    ];
  }, [
    query,
    theme,
    reposData?.items,
    specsData?.items,
    closePalette,
    router,
    toggleTheme,
    onToggleAssistant,
    onToggleSidebar,
  ]);

  // Reset highlight only when the user edits the query—not when async repos/specs
  // resolve in the background—so keyboard navigation is never hijacked mid-flight.
  useEffect(() => {
    setActiveId(null);
  }, [query]);

  const safeActiveIndex = useMemo(() => {
    if (items.length === 0) return -1;
    if (activeId) {
      const idx = items.findIndex((it) => it.id === activeId);
      if (idx >= 0) return idx;
    }
    return 0;
  }, [items, activeId]);

  const activeItem = safeActiveIndex >= 0 ? items[safeActiveIndex] : null;

  useEffect(() => {
    if (!open) return;
    const activeEl = listRef.current?.querySelector<HTMLElement>('[data-active="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [safeActiveIndex, open]);

  if (!open) return null;

  const isSearchingSpecs = specsFetching || query.trim() !== debouncedQuery;

  const grouped: Array<{
    group: PaletteItem['group'];
    entries: Array<{ item: PaletteItem; index: number }>;
  }> = [];
  const groupMap = new Map<PaletteItem['group'], Array<{ item: PaletteItem; index: number }>>();
  items.forEach((item, index) => {
    let arr = groupMap.get(item.group);
    if (!arr) {
      arr = [];
      groupMap.set(item.group, arr);
      grouped.push({ group: item.group, entries: arr });
    }
    arr.push({ item, index });
  });

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      closePalette(false);
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length > 0) {
        const nextIdx = (safeActiveIndex + 1) % items.length;
        setActiveId(items[nextIdx].id);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length > 0) {
        const prevIdx = (safeActiveIndex - 1 + items.length) % items.length;
        setActiveId(items[prevIdx].id);
      }
      return;
    }
    if (e.key === 'Enter' && activeItem) {
      e.preventDefault();
      activeItem.onSelect();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]"
      style={{ backgroundColor: 'var(--bg-scrim)' }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) closePalette(false);
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        data-testid="command-palette"
        data-repos-ready={reposReady && !reposFetching ? 'true' : 'false'}
        className="w-full max-w-xl overflow-hidden rounded-xl border border-hairline bg-elevated shadow-[var(--shadow-overlay)]"
      >
        {/* Search Input */}
        <div className="flex items-center gap-3 border-b border-hairline px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-ink-muted" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="cmd-palette-listbox"
            aria-activedescendant={activeItem ? `cmd-opt-${activeItem.id}` : undefined}
            data-testid="cmd-palette-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={`Search ${orgName} specs, repos, or jump to a view...`}
            className="w-full bg-transparent text-sm text-ink placeholder:text-ink-faint focus:outline-none"
          />
          <Kbd>Esc</Kbd>
        </div>

        {/* Results */}
        <div
          id="cmd-palette-listbox"
          ref={listRef}
          role="listbox"
          className="max-h-[54vh] overflow-y-auto p-2"
        >
          {specsError && (
            <div
              role="status"
              style={{
                backgroundColor: 'var(--status-drift-bg)',
                borderColor: 'var(--status-drift-border)',
                color: 'var(--status-drift-ink)',
              }}
              className="mb-2 flex items-center gap-2 rounded-lg border px-3 py-2 text-xs"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span>Could not load tracked specs right now. Navigation and actions remain available.</span>
            </div>
          )}

          {grouped.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-ink-muted">
              {isSearchingSpecs
                ? 'Searching tracked specs...'
                : specsError
                  ? 'Spec search is temporarily unavailable.'
                  : `No commands, repositories, or specs match "${query}".`}
            </div>
          ) : (
            grouped.map(({ group, entries }) => (
              <div key={group} className="mb-2 last:mb-0">
                <div className="px-2.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-ink-muted">
                  {group}
                </div>
                <div className="space-y-0.5">
                  {entries.map(({ item, index }) => {
                    const Icon = item.icon;
                    const isActive = index === safeActiveIndex;
                    return (
                      <button
                        key={item.id}
                        id={`cmd-opt-${item.id}`}
                        role="option"
                        tabIndex={-1}
                        aria-selected={isActive}
                        data-active={isActive ? 'true' : 'false'}
                        data-testid={`cmd-option-${item.id}`}
                        type="button"
                        onMouseEnter={() => setActiveId(item.id)}
                        onClick={() => item.onSelect()}
                        className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition-colors ${
                          isActive
                            ? 'bg-surface-hover text-ink'
                            : 'text-ink-secondary hover:bg-surface-hover/60'
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <Icon
                            className={`h-4 w-4 shrink-0 ${
                              isActive ? 'text-ink' : 'text-ink-muted'
                            }`}
                          />
                          <div className="min-w-0">
                            <div className="truncate text-xs font-medium text-ink">
                              {item.label}
                            </div>
                            {item.subtitle && (
                              <div className="truncate text-[11px] text-ink-muted">
                                {item.subtitle}
                              </div>
                            )}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          {item.state && <StateBadge state={item.state} />}
                          {isActive && <ArrowRight className="h-3.5 w-3.5 text-ink-muted" />}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))
          )}
        </div>

        {/* Footer Hints */}
        <div className="flex items-center justify-between border-t border-hairline bg-surface-subtle/60 px-4 py-2 text-[11px] text-ink-muted">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd>
              <span>navigate</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <Kbd>
                <CornerDownLeft className="h-2.5 w-2.5" />
              </Kbd>
              <span>open</span>
            </span>
          </div>
          <span className="truncate font-mono text-[10px] text-ink-faint">{orgName}</span>
        </div>
      </div>
    </div>
  );
}
