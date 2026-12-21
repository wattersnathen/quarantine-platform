import { NextRequest, NextResponse } from 'next/server';

import { isLocalE2EAuthEnabled } from '@/lib/auth-mode';
import { getLocalE2EOrgs, LOCAL_ORG_COOKIE } from '@/lib/local-e2e-jwt';

export async function POST(req: NextRequest) {
  if (!isLocalE2EAuthEnabled()) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  const body = (await req.json()) as { org_id?: string };
  const orgs = getLocalE2EOrgs();
  const matched = orgs.find((o) => o.id === body.org_id);
  if (!matched) {
    return NextResponse.json({ error: 'Unknown local E2E org' }, { status: 400 });
  }

  const res = NextResponse.json({ active_org: matched });
  res.cookies.set(LOCAL_ORG_COOKIE, matched.id, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
  });
  return res;
}
