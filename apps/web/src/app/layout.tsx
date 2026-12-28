import { ClerkProvider } from '@clerk/nextjs';
import type { Metadata } from 'next';

import { AppShell } from '@/components/AppShell';
import { Providers } from '@/components/Providers';
import { isClerkConfigured, isLocalE2EAuthEnabled } from '@/lib/auth-mode';

import './globals.css';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Quarantine Guard — Multi-Tenant Test Quarantine Platform',
  description:
    'Platform-owned test quarantine lifecycle, Stage 1 failure fingerprinting, and zero-friction CI governance.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const clerkEnabled = isClerkConfigured();
  const localE2E = isLocalE2EAuthEnabled();
  const authMode: 'clerk' | 'local-e2e' | 'unconfigured' = clerkEnabled
    ? 'clerk'
    : localE2E
      ? 'local-e2e'
      : 'unconfigured';

  const content = (
    <Providers>
      <AppShell authMode={authMode}>{children}</AppShell>
    </Providers>
  );

  return (
    <html lang="en" data-theme="light" suppressHydrationWarning>
      <body className="min-h-screen bg-canvas text-ink antialiased">
        {clerkEnabled ? (
          <ClerkProvider
            taskUrls={{ 'choose-organization': '/session-tasks/choose-organization' }}
            appearance={{
              variables: {
                colorPrimary: 'var(--accent-brand-solid)',
                colorPrimaryForeground: 'var(--accent-brand-fg)',
                colorBackground: 'var(--bg-surface)',
                colorForeground: 'var(--ink-primary)',
                colorMuted: 'var(--bg-surface-subtle)',
                colorMutedForeground: 'var(--ink-muted)',
                colorInput: 'var(--bg-surface-subtle)',
                colorInputForeground: 'var(--ink-primary)',
                colorBorder: 'var(--border-subtle)',
                colorNeutral: 'var(--ink-primary)',
              },
            }}
          >
            {content}
          </ClerkProvider>
        ) : (
          content
        )}
      </body>
    </html>
  );
}
