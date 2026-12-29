'use client';

import { OrganizationSwitcher, useOrganization, UserButton } from '@clerk/nextjs';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  BarChart3,
  Building2,
  FlaskConical,
  GitCompareArrows,
  Inbox,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  X,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { AssistantDrawer } from '@/components/AssistantDrawer';
import { CommandPalette } from '@/components/CommandPalette';
import { useTheme } from '@/components/ThemeProvider';
import { Kbd } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';

interface LocalOrgItem {
  id: string;
  slug: string;
  name: string;
  role: string;
}

const SIDEBAR_STORAGE_KEY = 'qg-sidebar-collapsed';

function ClerkOrgCacheGuard() {
  const { organization } = useOrganization();
  const queryClient = useQueryClient();
  const lastOrgIdRef = useRef<string | undefined>(undefined);
  const hadOrgRef = useRef(false);

  useEffect(() => {
    const nextId = organization?.id;
    // Clear cached tenant queries on every organization transition:
    // - Direct Org A -> Org B or return from undefined -> Org B: cancel, reset, and refetch active
    //   mounted queries (including ['current-org']) so AppShell immediately resolves the new org.
    // - Leaving an org (Org A -> undefined): cancel and remove cached data without firing unauth refetches.
    if (lastOrgIdRef.current && lastOrgIdRef.current !== nextId) {
      if (nextId) {
        void queryClient.cancelQueries().then(() => queryClient.resetQueries());
      } else {
        void queryClient.cancelQueries().then(() => queryClient.removeQueries());
      }
    } else if (!lastOrgIdRef.current && nextId && hadOrgRef.current) {
      void queryClient.cancelQueries().then(() => queryClient.resetQueries());
    }
    if (nextId) {
      hadOrgRef.current = true;
    }
    lastOrgIdRef.current = nextId;
  }, [organization?.id, queryClient]);

  return null;
}

function LocalOrgSwitcher() {
  const queryClient = useQueryClient();
  const [switching, setSwitching] = useState(false);

  const { data } = useQuery({
    queryKey: ['local-e2e-orgs'],
    queryFn: async () => {
      const res = await fetch('/api/local-auth/orgs', { cache: 'no-store' });
      if (!res.ok) return { orgs: [] as LocalOrgItem[], active_org_id: null as string | null };
      return (await res.json()) as { orgs: LocalOrgItem[]; active_org_id: string | null };
    },
  });

  const handleSwitch = async (orgId: string) => {
    setSwitching(true);
    try {
      const res = await fetch('/api/local-auth/switch-org', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ org_id: orgId }),
      });
      if (res.ok) {
        // Cancel in-flight queries from the previous tenant and reset cache so
        // cross-org data never races or flickers across org switches.
        await queryClient.cancelQueries();
        await queryClient.resetQueries();
      }
    } finally {
      setSwitching(false);
    }
  };

  if (!data || data.orgs.length === 0) return null;

  return (
    <div className="flex h-8 items-center gap-2 rounded-md border border-hairline bg-surface px-2.5 text-xs shadow-[var(--shadow-card)] focus-within:ring-2 focus-within:ring-brand focus-within:ring-offset-1">
      <Building2 className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
      <label htmlFor="local-org-switcher" className="sr-only">
        Active Organization
      </label>
      <select
        id="local-org-switcher"
        data-testid="org-switcher"
        disabled={switching}
        value={data.active_org_id ?? ''}
        onChange={(e) => void handleSwitch(e.target.value)}
        className="bg-transparent font-medium text-ink focus:outline-none"
      >
        {data.orgs.map((org) => (
          <option key={org.id} value={org.id} className="bg-surface text-ink">
            {org.name} ({org.role.replace('org:', '')})
          </option>
        ))}
      </select>
    </div>
  );
}

interface NavItem {
  id: string;
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: number;
  badgeTestId?: string;
  badgeTone?: 'warning' | 'danger';
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

function resolveBreadcrumb(pathname: string): { section: string; page: string } {
  if (pathname === '/') return { section: 'Lifecycle', page: 'Quarantines' };
  if (pathname.startsWith('/approvals')) return { section: 'Triage', page: 'Inbox' };
  if (pathname.startsWith('/drift')) return { section: 'Triage', page: 'Drift Workbench' };
  if (pathname.startsWith('/specs/')) return { section: 'Lifecycle', page: 'Spec Detail' };
  if (pathname.startsWith('/specs')) return { section: 'Lifecycle', page: 'Specs & Flake Radar' };
  if (pathname.startsWith('/analytics')) return { section: 'Insights', page: 'Analytics' };
  if (pathname.startsWith('/settings')) return { section: 'Workspace', page: 'Rules & Setup' };
  return { section: 'Workspace', page: 'Overview' };
}

export function AppShell({
  authMode,
  children,
}: {
  authMode: 'clerk' | 'local-e2e' | 'unconfigured';
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const { theme, toggleTheme } = useTheme();

  const [assistantOpen, setAssistantOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const sidebarCollapsedRef = useRef(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const mobileDialogRef = useRef<HTMLDialogElement | null>(null);
  const mobileTriggerRef = useRef<HTMLButtonElement | null>(null);

  const isAuthPage =
    pathname.startsWith('/sign-in') ||
    pathname.startsWith('/sign-up') ||
    pathname.startsWith('/session-tasks');

  // Hydrate persisted sidebar preference client-side without hydration mismatch.
  useEffect(() => {
    try {
      if (window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true') {
        sidebarCollapsedRef.current = true;
        setSidebarCollapsed(true);
      }
    } catch {
      // Ignore storage errors.
    }
  }, []);

  const toggleSidebar = useCallback(() => {
    const next = !sidebarCollapsedRef.current;
    sidebarCollapsedRef.current = next;
    try {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next));
    } catch {
      // Ignore storage errors.
    }
    setSidebarCollapsed(next);
  }, []);

  // Close mobile nav drawer whenever route changes.
  useEffect(() => {
    setMobileNavOpen(false);
  }, [pathname]);

  // Manage native <dialog> top-layer modal focus trap, Escape dismiss, body scroll lock,
  // and trigger focus restoration when the mobile navigation drawer opens or closes.
  useEffect(() => {
    const dialog = mobileDialogRef.current;
    if (!dialog) return;
    if (mobileNavOpen) {
      const prevOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
      if (!dialog.open) {
        dialog.showModal();
      }
      return () => {
        document.body.style.overflow = prevOverflow;
        if (dialog.open) {
          dialog.close();
        }
        if (mobileTriggerRef.current?.isConnected) {
          mobileTriggerRef.current.focus();
        }
      };
    }
    if (dialog.open) {
      dialog.close();
    }
  }, [mobileNavOpen]);

  const {
    data: currentOrg,
    isLoading: orgLoading,
    error: orgError,
  } = useQuery({
    queryKey: ['current-org'],
    queryFn: () => platformAPI.getCurrentOrg(),
    enabled: !isAuthPage && authMode !== 'unconfigured',
    retry: false,
  });

  // Close command palette immediately if active organization switches.
  useEffect(() => {
    setPaletteOpen(false);
  }, [currentOrg?.id]);

  // Global Cmd+K / Ctrl+K keyboard shortcut for command palette.
  useEffect(() => {
    if (isAuthPage || !currentOrg) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.altKey || e.shiftKey || e.isComposing || e.repeat) return;
      if (!(e.metaKey || e.ctrlKey) || e.key.toLowerCase() !== 'k') return;
      if (!paletteOpen && e.target instanceof HTMLElement) {
        const tag = e.target.tagName;
        if (
          tag === 'INPUT' ||
          tag === 'TEXTAREA' ||
          tag === 'SELECT' ||
          e.target.isContentEditable
        ) {
          return;
        }
      }
      e.preventDefault();
      setPaletteOpen((v) => !v);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isAuthPage, currentOrg, paletteOpen]);

  const { data: pendingApprovals } = useQuery({
    queryKey: ['approvals', 'pending-badge', currentOrg?.id ?? ''],
    queryFn: () => platformAPI.listApprovals({ decision: 'PENDING', limit: 51 }),
    enabled: !isAuthPage && authMode !== 'unconfigured' && Boolean(currentOrg),
    staleTime: 15_000,
    retry: false,
  });
  const pendingApprovalCount = pendingApprovals?.items.length ?? 0;

  const { data: openDriftIncidents } = useQuery({
    queryKey: ['drift', 'open-badge', currentOrg?.id ?? ''],
    queryFn: () => platformAPI.listDriftIncidents({ active_only: true, limit: 51 }),
    enabled: !isAuthPage && authMode !== 'unconfigured' && Boolean(currentOrg),
    staleTime: 15_000,
    retry: false,
  });
  const openDriftCount = openDriftIncidents?.items.length ?? 0;

  const navGroups = useMemo<NavGroup[]>(
    () => [
      {
        label: 'Triage',
        items: [
          {
            id: 'inbox',
            href: '/approvals',
            label: 'Inbox',
            icon: Inbox,
            badge: pendingApprovalCount,
            badgeTestId: 'nav-approvals-badge',
            badgeTone: 'warning',
          },
          {
            id: 'drift',
            href: '/drift',
            label: 'Drift Workbench',
            icon: GitCompareArrows,
            badge: openDriftCount,
            badgeTestId: 'nav-drift-badge',
            badgeTone: 'danger',
          },
        ],
      },
      {
        label: 'Lifecycle',
        items: [
          {
            id: 'quarantines',
            href: '/',
            label: 'Quarantines',
            icon: ShieldAlert,
          },
          {
            id: 'specs',
            href: '/specs',
            label: 'Specs & Flake Radar',
            icon: FlaskConical,
          },
        ],
      },
      {
        label: 'Insights',
        items: [
          {
            id: 'analytics',
            href: '/analytics',
            label: 'Analytics',
            icon: BarChart3,
          },
        ],
      },
      {
        label: 'Workspace',
        items: [
          {
            id: 'settings',
            href: '/settings',
            label: 'Rules & Setup',
            icon: Settings2,
          },
        ],
      },
    ],
    [pendingApprovalCount, openDriftCount],
  );

  if (isAuthPage) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-canvas p-6 text-ink">
        {children}
      </main>
    );
  }

  const breadcrumb = resolveBreadcrumb(pathname);

  const renderNavContent = (collapsed: boolean) => (
    <div className="flex h-full flex-col">
      {/* Brand Header */}
      <div
        className={`flex h-14 shrink-0 items-center border-b border-hairline ${
          collapsed ? 'justify-center px-2' : 'justify-between px-4'
        }`}
      >
        <Link
          href="/"
          title="Quarantine Guard"
          className="flex min-w-0 items-center gap-2.5"
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-accent-primary text-accent-primary-fg shadow-[var(--shadow-card)]">
            <ShieldCheck className="h-4 w-4" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-tight text-ink">
                Quarantine Guard
              </div>
              <div className="truncate text-[11px] text-ink-muted">
                {currentOrg ? currentOrg.slug : 'Multi-Tenant Platform'}
              </div>
            </div>
          )}
        </Link>
        {mobileNavOpen && (
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation menu"
            className="rounded-md p-1 text-ink-muted hover:bg-surface-hover hover:text-ink lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      {/* Navigation Groups */}
      <nav
        aria-label="Primary"
        className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4"
      >
        {navGroups.map((group) => (
          <div key={group.label}>
            {!collapsed ? (
              <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
                {group.label}
              </div>
            ) : (
              <div className="mx-2 mb-2 border-t border-hairline first:hidden" />
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active =
                  item.href === '/'
                    ? pathname === '/'
                    : pathname === item.href || pathname.startsWith(`${item.href}/`);
                const hasBadge = typeof item.badge === 'number' && item.badge > 0;
                const badgeText = hasBadge && item.badge! > 50 ? '50+' : String(item.badge ?? 0);

                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    data-testid={`nav-item-${item.id}`}
                    title={collapsed ? item.label : undefined}
                    className={`group relative flex items-center rounded-md text-[13px] font-medium transition-colors ${
                      collapsed ? 'justify-center px-2 py-2' : 'justify-between gap-2 px-2.5 py-1.5'
                    } ${
                      active
                        ? 'bg-surface-active text-ink shadow-[var(--shadow-card)]'
                        : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active ? 'text-ink' : 'text-ink-muted group-hover:text-ink'
                        }`}
                      />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </span>

                    {hasBadge && !collapsed && (
                      <span
                        data-testid={item.badgeTestId}
                        style={
                          item.badgeTone === 'danger'
                            ? {
                                backgroundColor: 'var(--status-drift-bg)',
                                borderColor: 'var(--status-drift-border)',
                                color: 'var(--status-drift-ink)',
                              }
                            : {
                                backgroundColor: 'var(--status-proposed-bg)',
                                borderColor: 'var(--status-proposed-border)',
                                color: 'var(--status-proposed-ink)',
                              }
                        }
                        className="rounded-full border px-1.5 py-0.25 text-[10px] font-semibold leading-4 tabular-nums"
                      >
                        {badgeText}
                      </span>
                    )}

                    {hasBadge && collapsed && (
                      <span
                        data-testid={item.badgeTestId}
                        aria-label={`${badgeText} pending`}
                        style={{
                          backgroundColor:
                            item.badgeTone === 'danger'
                              ? 'var(--status-drift-dot)'
                              : 'var(--status-proposed-dot)',
                        }}
                        className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full ring-2 ring-sidebar"
                      />
                    )}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Sidebar Footer */}
      {!collapsed && (
        <div className="hidden border-t border-hairline px-4 py-2.5 lg:flex lg:items-center lg:justify-between">
          <span className="text-[11px] text-ink-muted">Command palette</span>
          <Kbd>⌘K</Kbd>
        </div>
      )}
    </div>
  );

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      {/* Desktop Collapsible Left Sidebar */}
      <aside
        data-testid="app-sidebar"
        data-collapsed={sidebarCollapsed ? 'true' : 'false'}
        className={`hidden shrink-0 border-r border-hairline bg-sidebar transition-[width] duration-150 lg:sticky lg:top-0 lg:block lg:h-screen ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        {renderNavContent(sidebarCollapsed)}
      </aside>

      {/* Mobile Slide-Over Sidebar (native modal <dialog> for focus trap, Escape & inert background) */}
      <dialog
        ref={mobileDialogRef}
        aria-label="Navigation menu"
        onClose={() => setMobileNavOpen(false)}
        onClick={(e) => {
          if (e.target === e.currentTarget) {
            setMobileNavOpen(false);
          }
        }}
        className="fixed inset-y-0 left-0 m-0 h-full max-h-none w-64 max-w-none border-r border-hairline bg-sidebar p-0 text-ink shadow-[var(--shadow-overlay)] backdrop:bg-[var(--bg-scrim)] lg:hidden"
      >
        {mobileNavOpen && renderNavContent(false)}
      </dialog>

      {/* Workspace Column (Top Utility Bar + Main Canvas) */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-hairline bg-surface/90 px-4 backdrop-blur-sm sm:px-6">
          {/* Left: Mobile Menu / Desktop Sidebar Toggle + Breadcrumb */}
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              ref={mobileTriggerRef}
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-ink-muted hover:bg-surface-hover hover:text-ink lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <button
              type="button"
              data-testid="sidebar-collapse-btn"
              aria-expanded={!sidebarCollapsed}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              onClick={toggleSidebar}
              className="hidden h-7 w-7 items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-surface-hover hover:text-ink lg:inline-flex"
            >
              {sidebarCollapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </button>
            <div className="flex min-w-0 items-center gap-1.5 text-xs">
              <span className="hidden text-ink-muted sm:inline">{breadcrumb.section}</span>
              <span className="hidden text-ink-faint sm:inline">/</span>
              <span className="truncate font-semibold text-ink">{breadcrumb.page}</span>
            </div>
          </div>

          {/* Right: Cmd+K, Org Switcher, Theme, Assistant, User */}
          <div className="flex items-center gap-2">
            {currentOrg && (
              <button
                type="button"
                data-testid="cmd-palette-trigger"
                aria-label="Open command palette"
                onClick={() => setPaletteOpen(true)}
                className="inline-flex h-8 items-center gap-2 rounded-md border border-hairline bg-surface-subtle/70 px-2.5 text-xs text-ink-muted transition-colors hover:border-strong hover:bg-surface hover:text-ink"
              >
                <Search className="h-3.5 w-3.5" />
                <span className="hidden md:inline">Search specs, repos, actions...</span>
                <Kbd className="hidden sm:inline-flex">⌘K</Kbd>
              </button>
            )}

            {authMode === 'clerk' && (
              <>
                <ClerkOrgCacheGuard />
                <OrganizationSwitcher
                  hidePersonal
                  afterSelectOrganizationUrl="/"
                  afterCreateOrganizationUrl="/"
                  appearance={{
                    variables: {
                      colorPrimary: 'var(--accent-brand-solid)',
                      colorPrimaryForeground: 'var(--accent-brand-fg)',
                      colorBackground: 'var(--bg-surface)',
                      colorForeground: 'var(--ink-primary)',
                      colorMuted: 'var(--bg-surface-subtle)',
                      colorMutedForeground: 'var(--ink-muted)',
                      colorBorder: 'var(--border-subtle)',
                      colorNeutral: 'var(--ink-primary)',
                    },
                  }}
                />
              </>
            )}
            {authMode === 'local-e2e' && <LocalOrgSwitcher />}
            {authMode === 'unconfigured' && (
              <span
                style={{
                  backgroundColor: 'var(--status-drift-bg)',
                  borderColor: 'var(--status-drift-border)',
                  color: 'var(--status-drift-ink)',
                }}
                className="rounded-md border px-2.5 py-1 text-xs font-medium"
              >
                Clerk keys required (.env.local)
              </span>
            )}

            <button
              type="button"
              data-testid="theme-toggle-btn"
              onClick={toggleTheme}
              aria-label={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
              title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-hairline bg-surface text-ink-secondary shadow-[var(--shadow-card)] transition-colors hover:border-strong hover:bg-surface-hover hover:text-ink"
            >
              {theme === 'light' ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
            </button>

            {currentOrg && (
              <button
                type="button"
                data-testid="open-assistant-btn"
                aria-label={assistantOpen ? 'Close MCP Assistant' : 'Open MCP Assistant'}
                onClick={() => setAssistantOpen((v) => !v)}
                className={`inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium shadow-[var(--shadow-card)] transition-colors ${
                  assistantOpen
                    ? 'border-brand-border bg-brand-subtle text-brand-ink'
                    : 'border-hairline bg-surface text-ink hover:border-strong hover:bg-surface-hover'
                }`}
              >
                <Sparkles className="h-3.5 w-3.5 text-brand" />
                <span className="hidden sm:inline">Assistant</span>
              </button>
            )}

            {authMode === 'clerk' && <UserButton />}
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {authMode === 'unconfigured' ? (
            <div className="mx-auto mt-10 max-w-2xl rounded-xl border border-hairline bg-surface p-6 shadow-[var(--shadow-card)]">
              <h1 className="text-lg font-semibold text-ink">Configure Clerk Organizations</h1>
              <p className="mt-2 text-sm leading-relaxed text-ink-secondary">
                Add your Clerk keys to{' '}
                <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-xs text-ink">
                  apps/web/.env.local
                </code>{' '}
                (see{' '}
                <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-xs text-ink">
                  apps/web/.env.example
                </code>
                ) and enable Organizations in your Clerk Dashboard, then configure{' '}
                <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-xs text-ink">
                  CLERK_JWKS_URL
                </code>{' '}
                on{' '}
                <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-xs text-ink">
                  apps/api
                </code>{' '}
                so the Go backend verifies RS256 session tokens and enforces PostgreSQL Row-Level
                Security per organization.
              </p>
            </div>
          ) : orgLoading && !currentOrg ? (
            <div className="p-10 text-center text-sm text-ink-muted">
              Resolving active organization...
            </div>
          ) : orgError && !currentOrg ? (
            <div
              style={{
                backgroundColor: 'var(--status-drift-bg)',
                borderColor: 'var(--status-drift-border)',
                color: 'var(--status-drift-ink)',
              }}
              className="mx-auto mt-10 max-w-2xl rounded-xl border p-6 text-sm"
            >
              {orgError instanceof Error
                ? orgError.message
                : 'Select or create an organization in the top-right switcher to continue.'}
            </div>
          ) : (
            <div key={currentOrg?.id}>
              <div data-legacy-surface="true">{children}</div>
              {currentOrg && (
                <>
                  <AssistantDrawer
                    key={`assistant-${currentOrg.id}`}
                    orgId={currentOrg.id}
                    orgName={currentOrg.name}
                    open={assistantOpen}
                    onClose={() => setAssistantOpen(false)}
                  />
                  <CommandPalette
                    key={`palette-${currentOrg.id}`}
                    orgId={currentOrg.id}
                    orgName={currentOrg.name}
                    open={paletteOpen}
                    onClose={() => setPaletteOpen(false)}
                    onToggleAssistant={() => setAssistantOpen((v) => !v)}
                    onToggleSidebar={toggleSidebar}
                  />
                </>
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
