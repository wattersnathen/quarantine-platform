/**
 * Runtime environment helpers & hermetic local E2E RS256 auth mode.
 *
 * Uses dynamic bracket lookup (`process.env[key]`) on the server so Next.js does not
 * statically replace empty `NEXT_PUBLIC_*` values at container build time, enabling a
 * single immutable release image to configure Clerk and public API origins at runtime.
 */
function readRuntimeEnv(key: string): string {
  return (process.env[key] ?? '').trim();
}

export function isLocalE2EAuthEnabled(): boolean {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  return (
    readRuntimeEnv('LOCAL_E2E_AUTH_ENABLED') === 'true' &&
    Boolean(readRuntimeEnv('LOCAL_E2E_PRIVATE_KEY_PEM'))
  );
}

export function getClerkPublishableKey(): string {
  return (
    readRuntimeEnv('CLERK_PUBLISHABLE_KEY') ||
    readRuntimeEnv('NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY')
  );
}

export function getClerkSignInUrl(): string {
  return readRuntimeEnv('NEXT_PUBLIC_CLERK_SIGN_IN_URL') || '/sign-in';
}

export function getClerkSignUpUrl(): string {
  return readRuntimeEnv('NEXT_PUBLIC_CLERK_SIGN_UP_URL') || '/sign-up';
}

export function getPublicApiBaseURL(): string {
  return (
    readRuntimeEnv('QUARANTINE_PUBLIC_API_URL') ||
    readRuntimeEnv('NEXT_PUBLIC_QUARANTINE_API_URL') ||
    readRuntimeEnv('QUARANTINE_API_URL')
  );
}

export function isClerkConfigured(): boolean {
  if (isLocalE2EAuthEnabled()) {
    return false;
  }
  const pk = getClerkPublishableKey();
  return pk.startsWith('pk_test_') || pk.startsWith('pk_live_');
}
