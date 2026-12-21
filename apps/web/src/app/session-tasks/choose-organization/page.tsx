import { TaskChooseOrganization } from '@clerk/nextjs';

import { isClerkConfigured } from '@/lib/auth-mode';

export const dynamic = 'force-dynamic';

export default function ChooseOrganizationPage() {
  if (!isClerkConfigured()) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-slate-900 p-6 text-sm text-amber-200">
        Clerk Organizations is not configured yet. Enable Organizations in Clerk Dashboard and set
        your keys in <code>apps/web/.env.local</code>.
      </div>
    );
  }
  return <TaskChooseOrganization redirectUrlComplete="/" />;
}
