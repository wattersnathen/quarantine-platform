export function isClerkConfigured(): boolean {
  const pk = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY ?? '';
  return pk.startsWith('pk_test_') || pk.startsWith('pk_live_');
}

/**
 * Hermetic local E2E RS256 auth mode.
 * Strictly gated to non-production builds with an explicit opt-in flag and an
 * ephemeral RSA private key (verified by apps/api against a local JWKS server).
 */
export function isLocalE2EAuthEnabled(): boolean {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  if (isClerkConfigured()) {
    return false;
  }
  return (
    process.env.LOCAL_E2E_AUTH_ENABLED === 'true' &&
    Boolean(process.env.LOCAL_E2E_PRIVATE_KEY_PEM)
  );
}
