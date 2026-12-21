import { SignIn } from '@clerk/nextjs';

import { isClerkConfigured } from '@/lib/auth-mode';

export const dynamic = 'force-dynamic';

export default function SignInPage() {
  if (!isClerkConfigured()) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-slate-900 p-6 text-sm text-amber-200">
        Clerk is not configured yet. Add <code>NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY</code> and{' '}
        <code>CLERK_SECRET_KEY</code> to <code>apps/web/.env.local</code>.
      </div>
    );
  }
  return <SignIn />;
}
