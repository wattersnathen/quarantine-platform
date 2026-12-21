import crypto from 'node:crypto';

export interface LocalE2EOrgOption {
  id: string;
  slug: string;
  name: string;
  role: string;
  userId: string;
}

export const LOCAL_ORG_COOKIE = 'q_local_org';

export function getLocalE2EOrgs(): LocalE2EOrgOption[] {
  const raw = process.env.LOCAL_E2E_ORGS_JSON;
  if (!raw) {
    return [
      {
        id: 'org_local_acme',
        slug: 'acme',
        name: 'Acme Engineering',
        role: 'org:admin',
        userId: 'user_local_admin',
      },
    ];
  }
  try {
    const parsed = JSON.parse(raw) as LocalE2EOrgOption[];
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : [];
  } catch {
    return [];
  }
}

export function resolveLocalE2EOrg(cookieValue: string | undefined): LocalE2EOrgOption | null {
  const orgs = getLocalE2EOrgs();
  if (orgs.length === 0) return null;
  if (!cookieValue) return orgs[0];
  return orgs.find((o) => o.id === cookieValue) ?? orgs[0];
}

function base64url(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf
    .toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');
}

/**
 * Signs a real RS256 JWT with the local ephemeral E2E RSA private key so apps/api
 * performs full cryptographic JWKS verification and Postgres RLS resolution.
 */
export function signLocalE2EJWT(org: LocalE2EOrgOption): string {
  const privateKeyPem = (process.env.LOCAL_E2E_PRIVATE_KEY_PEM ?? '').replaceAll('\\n', '\n');
  const kid = process.env.LOCAL_E2E_KID ?? 'local-e2e-kid';
  const issuer = process.env.LOCAL_E2E_ISSUER ?? 'https://clerk.local.e2e';

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT', kid };
  const payload = {
    iss: issuer,
    sub: org.userId || 'user_local_admin',
    iat: now - 5,
    nbf: now - 5,
    exp: now + 300,
    org_id: org.id,
    org_slug: org.slug,
    org_name: org.name,
    org_role: org.role || 'org:admin',
  };

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKeyPem);
  return `${signingInput}.${base64url(signature)}`;
}
