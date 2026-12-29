import { SignIn } from '@clerk/nextjs';

import { isClerkConfigured } from '@/lib/auth-mode';

export const dynamic = 'force-dynamic';

export default function SignInPage() {
  if (!isClerkConfigured()) {
    return (
      <div
        style={{
          backgroundColor: 'var(--status-drift-bg)',
          borderColor: 'var(--status-drift-border)',
          color: 'var(--status-drift-ink)',
        }}
        className="rounded-xl border p-6 text-sm"
      >
        Clerk is not configured yet. Add <code>NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY</code> and{' '}
        <code>CLERK_SECRET_KEY</code> to <code>apps/web/.env.local</code>.
      </div>
    );
  }
  return <SignIn />;
}
