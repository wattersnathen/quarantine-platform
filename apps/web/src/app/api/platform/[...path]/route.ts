import { auth } from '@clerk/nextjs/server';
import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';

import { isClerkConfigured, isLocalE2EAuthEnabled } from '@/lib/auth-mode';
import { LOCAL_ORG_COOKIE, resolveLocalE2EOrg, signLocalE2EJWT } from '@/lib/local-e2e-jwt';

const ALLOWED_FIRST_SEGMENT = new Set(['v1']);

async function getBearerToken(): Promise<{ token?: string; errorResponse?: NextResponse }> {
  if (isClerkConfigured()) {
    const session = await auth();
    if (!session.isAuthenticated) {
      return {
        errorResponse: NextResponse.json(
          { code: 'unauthorized', error: 'Sign in required' },
          { status: 401 },
        ),
      };
    }
    if (!session.orgId) {
      return {
        errorResponse: NextResponse.json(
          { code: 'org_required', error: 'Select or create an organization to continue' },
          { status: 403 },
        ),
      };
    }
    const token = await session.getToken();
    if (!token) {
      return {
        errorResponse: NextResponse.json(
          { code: 'unauthorized', error: 'Failed to retrieve Clerk session token' },
          { status: 401 },
        ),
      };
    }
    return { token };
  }

  if (isLocalE2EAuthEnabled()) {
    const cookieStore = await cookies();
    const selected = resolveLocalE2EOrg(cookieStore.get(LOCAL_ORG_COOKIE)?.value);
    if (!selected) {
      return {
        errorResponse: NextResponse.json(
          { code: 'org_required', error: 'No local E2E organization configured' },
          { status: 403 },
        ),
      };
    }
    return { token: signLocalE2EJWT(selected) };
  }

  return {
    errorResponse: NextResponse.json(
      {
        code: 'auth_unconfigured',
        error:
          'Clerk authentication is not configured. Set NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY and CLERK_SECRET_KEY in apps/web/.env.local.',
      },
      { status: 401 },
    ),
  };
}

async function handleProxy(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  const { path } = await context.params;
  if (!path || path.length < 2 || !ALLOWED_FIRST_SEGMENT.has(path[0])) {
    return NextResponse.json({ code: 'not_found', error: 'Unsupported API path' }, { status: 404 });
  }
  for (const seg of path) {
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return NextResponse.json({ code: 'bad_request', error: 'Invalid API path' }, { status: 400 });
    }
    if (
      seg === '.' ||
      seg === '..' ||
      decoded === '.' ||
      decoded === '..' ||
      seg.includes('/') ||
      seg.includes('\\') ||
      decoded.includes('/') ||
      decoded.includes('\\')
    ) {
      return NextResponse.json({ code: 'bad_request', error: 'Invalid API path' }, { status: 400 });
    }
  }

  const { token, errorResponse } = await getBearerToken();
  if (errorResponse || !token) {
    return errorResponse!;
  }

  const apiBase = (process.env.QUARANTINE_API_URL ?? 'http://127.0.0.1:8080').replace(/\/+$/, '');
  const encodedPath = path.map((seg) => encodeURIComponent(seg)).join('/');
  const targetURL = new URL(`${apiBase}/api/${encodedPath}`);
  if (!targetURL.pathname.startsWith('/api/v1/')) {
    return NextResponse.json({ code: 'bad_request', error: 'Invalid API path' }, { status: 400 });
  }
  req.nextUrl.searchParams.forEach((value, key) => {
    targetURL.searchParams.append(key, value);
  });

  const headers = new Headers();
  headers.set('Authorization', `Bearer ${token}`);
  const contentType = req.headers.get('content-type');
  if (contentType) {
    headers.set('Content-Type', contentType);
  }
  const accept = req.headers.get('accept');
  if (accept) {
    headers.set('Accept', accept);
  }
  const ifMatch = req.headers.get('if-match');
  if (ifMatch) {
    headers.set('If-Match', ifMatch);
  }
  const expectedOrgId = req.headers.get('x-expected-org-id');
  if (expectedOrgId) {
    headers.set('X-Expected-Org-ID', expectedOrgId);
  }

  let body: BodyInit | undefined;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    body = await req.text();
  }

  try {
    const upstream = await fetch(targetURL.toString(), {
      method: req.method,
      headers,
      body,
      cache: 'no-store',
    });

    if (upstream.status === 204 || upstream.status === 304) {
      return new NextResponse(null, { status: upstream.status });
    }

    const respText = await upstream.text();
    const respHeaders = new Headers();
    respHeaders.set('Content-Type', upstream.headers.get('content-type') ?? 'application/json');
    return new NextResponse(respText, {
      status: upstream.status,
      headers: respHeaders,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Upstream API unreachable';
    return NextResponse.json(
      { code: 'upstream_unreachable', error: `Quarantine API unreachable: ${message}` },
      { status: 502 },
    );
  }
}

export const GET = handleProxy;
export const POST = handleProxy;
export const PATCH = handleProxy;
export const PUT = handleProxy;
export const DELETE = handleProxy;
