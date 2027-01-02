import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

const HEADERS = {
  'Cache-Control': 'no-store',
  'Content-Type': 'application/json',
};

async function evaluateReadiness(): Promise<{
  status: number;
  body: { status: 'ready' | 'not_ready'; checks: Record<string, string> };
}> {
  if (process.env.READYZ_CHECK_UPSTREAM !== 'true') {
    return {
      status: 200,
      body: { status: 'ready', checks: { web: 'ok' } },
    };
  }

  const apiBase = (process.env.QUARANTINE_API_URL ?? 'http://127.0.0.1:8080').replace(/\/+$/, '');
  try {
    const upstream = await fetch(`${apiBase}/readyz`, {
      method: 'HEAD',
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(2000),
    });
    await upstream.body?.cancel().catch(() => {});
    if (upstream.status !== 200) {
      return {
        status: 503,
        body: { status: 'not_ready', checks: { web: 'ok', api: 'unavailable' } },
      };
    }
    return {
      status: 200,
      body: { status: 'ready', checks: { web: 'ok', api: 'ok' } },
    };
  } catch {
    return {
      status: 503,
      body: { status: 'not_ready', checks: { web: 'ok', api: 'unavailable' } },
    };
  }
}

export async function GET() {
  const result = await evaluateReadiness();
  return NextResponse.json(result.body, { status: result.status, headers: HEADERS });
}

export async function HEAD() {
  const result = await evaluateReadiness();
  return new NextResponse(null, { status: result.status, headers: HEADERS });
}
