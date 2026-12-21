import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';

import { isLocalE2EAuthEnabled } from '@/lib/auth-mode';
import { getLocalE2EOrgs, LOCAL_ORG_COOKIE, resolveLocalE2EOrg } from '@/lib/local-e2e-jwt';

export async function GET() {
  if (!isLocalE2EAuthEnabled()) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  const cookieStore = await cookies();
  const orgs = getLocalE2EOrgs();
  const active = resolveLocalE2EOrg(cookieStore.get(LOCAL_ORG_COOKIE)?.value);
  return NextResponse.json({
    orgs,
    active_org_id: active?.id ?? null,
  });
}
