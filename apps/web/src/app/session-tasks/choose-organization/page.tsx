import { TaskChooseOrganization } from '@clerk/nextjs';

import { isClerkConfigured } from '@/lib/auth-mode';

export const dynamic = 'force-dynamic';

export default function ChooseOrganizationPage() {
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
        Clerk Organizations is not configured yet. Enable Organizations in Clerk Dashboard and set
        your keys in <code>apps/web/.env.local</code>.
      </div>
    );
  }
  return <TaskChooseOrganization redirectUrlComplete="/" />;
}
