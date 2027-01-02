import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

const HEADERS = {
  'Cache-Control': 'no-store',
  'Content-Type': 'application/json',
};

export function GET() {
  return NextResponse.json({ status: 'ok' }, { status: 200, headers: HEADERS });
}

export function HEAD() {
  return new NextResponse(null, { status: 200, headers: HEADERS });
}
