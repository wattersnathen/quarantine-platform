'use client';

import { OrganizationSwitcher, useOrganization, UserButton } from '@clerk/nextjs';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  BarChart3,
  Building2,
  FlaskConical,
  GitCompareArrows,
  Inbox,
  KeyRound,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';

import { AssistantDrawer } from '@/components/AssistantDrawer';
import { platformAPI } from '@/lib/api-client';

interface LocalOrgItem {
  id: string;
  slug: string;
  name: string;
  role: string;
}

function ClerkOrgCacheGuard() {
  const { organization } = useOrganization();
  const queryClient = useQueryClient();
  const prevOrgId = useRef<string | undefined>(undefined);

  useEffect(() => {
    const nextId = organization?.id;
    if (prevOrgId.current && nextId && prevOrgId.current !== nextId) {
      void queryClient.cancelQueries().then(() => queryClient.resetQueries());
    }
    prevOrgId.current = nextId;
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
    <div className="flex items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs">
      <Building2 className="h-3.5 w-3.5 text-indigo-400" />
      <label htmlFor="local-org-switcher" className="sr-only">
        Active Organization
      </label>
      <select
        id="local-org-switcher"
        data-testid="org-switcher"
        disabled={switching}
        value={data.active_org_id ?? ''}
        onChange={(e) => void handleSwitch(e.target.value)}
        className="bg-transparent font-medium text-slate-100 focus:outline-none"
      >
        {data.orgs.map((org) => (
          <option key={org.id} value={org.id} className="bg-slate-900 text-slate-100">
            {org.name} ({org.role.replace('org:', '')})
          </option>
        ))}
      </select>
    </div>
  );
}

export function AppShell({
  authMode,
  children,
}: {
  authMode: 'clerk' | 'local-e2e' | 'unconfigured';
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const [assistantOpen, setAssistantOpen] = useState(false);
  const isAuthPage =
    pathname.startsWith('/sign-in') ||
    pathname.startsWith('/sign-up') ||
    pathname.startsWith('/session-tasks');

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

  const { data: pendingApprovals } = useQuery({
    queryKey: ['approvals', 'pending-badge', currentOrg?.id ?? ''],
    queryFn: () => platformAPI.listApprovals({ decision: 'PENDING', limit: 51 }),
    enabled: !isAuthPage && authMode !== 'unconfigured' && Boolean(currentOrg),
    staleTime: 15_000,
    retry: false,
  });
  const pendingCount = pendingApprovals?.items.length ?? 0;

  if (isAuthPage) {
    return <main className="flex min-h-screen items-center justify-center p-6">{children}</main>;
  }

  const navItems = [
    { href: '/', label: 'Quarantine Queue', icon: ShieldAlert },
    { href: '/approvals', label: 'Approvals', icon: Inbox, badge: pendingCount },
    { href: '/analytics', label: 'Analytics', icon: BarChart3 },
    { href: '/drift', label: 'Drift Workbench', icon: GitCompareArrows },
    { href: '/specs', label: 'Specs Explorer', icon: FlaskConical },
    { href: '/settings', label: 'Setup & API Keys', icon: KeyRound },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-[#0b1120]/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-8">
            <Link href="/" className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/20 ring-1 ring-indigo-400/40">
                <Activity className="h-4 w-4 text-indigo-400" />
              </div>
              <div>
                <div className="text-sm font-semibold tracking-tight text-white">
                  Quarantine Guard
                </div>
                <div className="text-[11px] text-slate-400">
                  {currentOrg ? currentOrg.slug : 'Multi-Tenant Platform'}
                </div>
              </div>
            </Link>

            <nav className="flex items-center gap-1" aria-label="Primary">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active =
                  item.href === '/'
                    ? pathname === '/'
                    : pathname === item.href || pathname.startsWith(`${item.href}/`);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                      active
                        ? 'bg-indigo-500/15 text-indigo-300 ring-1 ring-indigo-500/30'
                        : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    <span>{item.label}</span>
                    {typeof item.badge === 'number' && item.badge > 0 && (
                      <span
                        data-testid="nav-approvals-badge"
                        className="rounded-full bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200 ring-1 ring-amber-400/40"
                      >
                        {item.badge > 50 ? '50+' : item.badge}
                      </span>
                    )}
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {currentOrg && (
              <button
                type="button"
                data-testid="open-assistant-btn"
                onClick={() => setAssistantOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  assistantOpen
                    ? 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200'
                    : 'border-slate-700/80 bg-slate-900/90 text-slate-200 hover:border-indigo-500/40 hover:text-white'
                }`}
              >
                <Sparkles className="h-3.5 w-3.5 text-indigo-400" />
                <span>Assistant</span>
              </button>
            )}
            {authMode === 'clerk' && (
              <>
                <ClerkOrgCacheGuard />
                <OrganizationSwitcher
                  hidePersonal
                  afterSelectOrganizationUrl="/"
                  afterCreateOrganizationUrl="/"
                />
                <UserButton />
              </>
            )}
            {authMode === 'local-e2e' && <LocalOrgSwitcher />}
            {authMode === 'unconfigured' && (
              <span className="rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-300">
                Clerk keys required (.env.local)
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
        {authMode === 'unconfigured' ? (
          <div className="mx-auto mt-10 max-w-2xl rounded-xl border border-amber-500/30 bg-slate-900/80 p-6">
            <h1 className="text-lg font-semibold text-white">Configure Clerk Organizations</h1>
            <p className="mt-2 text-sm text-slate-300">
              Add your Clerk keys to <code className="text-indigo-300">apps/web/.env.local</code>{' '}
              (see <code className="text-indigo-300">apps/web/.env.example</code>) and enable
              Organizations in your Clerk Dashboard, then configure{' '}
              <code className="text-indigo-300">CLERK_JWKS_URL</code> on{' '}
              <code className="text-indigo-300">apps/api</code> so the Go backend verifies RS256
              session tokens and enforces PostgreSQL Row-Level Security per organization.
            </p>
          </div>
        ) : orgLoading && !currentOrg ? (
          <div className="p-10 text-center text-sm text-slate-400">
            Resolving active organization...
          </div>
        ) : orgError && !currentOrg ? (
          <div className="mx-auto mt-10 max-w-2xl rounded-xl border border-amber-500/30 bg-slate-900/80 p-6 text-sm text-amber-200">
            {orgError instanceof Error
              ? orgError.message
              : 'Select or create an organization in the top-right switcher to continue.'}
          </div>
        ) : (
          <div key={currentOrg?.id}>
            {children}
            {currentOrg && (
              <AssistantDrawer
                key={currentOrg.id}
                orgId={currentOrg.id}
                orgName={currentOrg.name}
                open={assistantOpen}
                onClose={() => setAssistantOpen(false)}
              />
            )}
          </div>
        )}
      </main>
    </div>
  );
}
