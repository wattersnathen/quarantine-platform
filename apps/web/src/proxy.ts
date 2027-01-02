import { clerkMiddleware } from '@clerk/nextjs/server';
import { NextResponse } from 'next/server';
import type { NextFetchEvent, NextRequest } from 'next/server';

import { getClerkPublishableKey, isClerkConfigured, isLocalE2EAuthEnabled } from '@/lib/auth-mode';

function isPublicPath(pathname: string): boolean {
  return (
    pathname === '/api/healthz' ||
    pathname === '/api/readyz' ||
    pathname.startsWith('/sign-in') ||
    pathname.startsWith('/sign-up') ||
    pathname.startsWith('/session-tasks')
  );
}

const clerkHandler = clerkMiddleware(
  async (auth, req) => {
    if (!isPublicPath(req.nextUrl.pathname)) {
      await auth.protect();
    }
  },
  () => ({
    publishableKey: getClerkPublishableKey(),
  }),
);

export default function proxy(req: NextRequest, event: NextFetchEvent) {
  if (isClerkConfigured()) {
    return clerkHandler(req, event);
  }
  if (isLocalE2EAuthEnabled()) {
    return NextResponse.next();
  }
  // When neither Clerk nor explicit local E2E auth is configured, allow setup page rendering
  // while /api/platform/* still fails closed with 401.
  return NextResponse.next();
}

export const config = {
  matcher: [
    '/((?!_next|[^?]*\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico|csv|docx?|xlsx?|zip|webmanifest)).*)',
    '/(api|trpc)(.*)',
  ],
};
