#!/usr/bin/env node
/**
 * Hermetic E2E runner for Slice 1D:
 * 1. Starts an ephemeral RSA-2048 JWKS HTTP server (real RS256 verification).
 * 2. Starts a fresh ephemeral `pgvector/pgvector:pg16` Docker container on an unused
 *    loopback port, runs goose migrations as owner, provisions an ephemeral random
 *    password for non-superuser `app_user` (Invariant #2), and starts the real Go API binary.
 * 3. Starts Next.js (`apps/web`) in explicit non-production `LOCAL_E2E_AUTH_ENABLED=true`
 *    mode signing real RS256 JWTs for two isolated tenant orgs (Acme vs Globex).
 * 4. Executes `playwright test` against live web + Go API + Postgres, then tears down cleanly.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { spawn, execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_DIR, '../..');

const JWKS_PORT = 18089;
const API_PORT = 18080;
const WEB_PORT = 3100;
const ISSUER = 'https://clerk.local.e2e';
const KID = `e2e-kid-${Date.now()}`;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForHTTP(url, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok || res.status === 401 || res.status === 403) return;
    } catch {
      // retry until ready
    }
    await sleep(300);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: 'jwk' });
  const jwksPayload = JSON.stringify({
    keys: [{ ...jwk, alg: 'RS256', use: 'sig', kid: KID }],
  });
  const privateKeyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();

  const jwksServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(jwksPayload);
  });
  await new Promise((resolve) => jwksServer.listen(JWKS_PORT, '127.0.0.1', resolve));

  const children = [];
  let pgContainerId = null;

  const cleanup = () => {
    for (const child of children) {
      if (!child.killed) {
        child.kill('SIGTERM');
      }
    }
    jwksServer.close();
    if (pgContainerId) {
      try {
        execSync(`docker rm -f ${pgContainerId}`, { stdio: 'ignore' });
      } catch {
        // ignore cleanup failure
      }
      pgContainerId = null;
    }
  };
  process.on('SIGINT', () => {
    cleanup();
    process.exit(130);
  });
  process.on('SIGTERM', () => {
    cleanup();
    process.exit(143);
  });

  try {
    // 1. Start ephemeral Postgres 16 (pgvector) on an unused loopback port
    const adminPassword = crypto.randomBytes(16).toString('hex');
    const appUserPassword = crypto.randomBytes(16).toString('hex');
    const containerName = `quarantine-e2e-pg-${Date.now()}`;

    pgContainerId = execSync(
      `docker run -d --name ${containerName} -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=${adminPassword} -e POSTGRES_DB=quarantine_e2e -p 127.0.0.1::5432 pgvector/pgvector:pg16`,
      { cwd: REPO_ROOT, encoding: 'utf8' },
    ).trim();

    const mappedPort = execSync(`docker port ${pgContainerId} 5432/tcp`, { encoding: 'utf8' })
      .trim()
      .split(':')
      .pop();

    for (let i = 0; i < 60; i++) {
      try {
        execSync(
          `docker exec ${pgContainerId} psql -h 127.0.0.1 -U postgres -d quarantine_e2e -c "SELECT 1;"`,
          { stdio: 'ignore' },
        );
        break;
      } catch {
        await sleep(500);
      }
    }

    // Provision non-superuser app_user with an ephemeral random password (Invariant #2).
    execSync(
      `docker exec ${pgContainerId} psql -h 127.0.0.1 -U postgres -d quarantine_e2e -c "CREATE ROLE app_user LOGIN PASSWORD '${appUserPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;"`,
      { stdio: 'inherit' },
    );

    // 2. Build and launch Go API binary as non-superuser app_user with real RS256 JWKS verification
    const apiBin = path.join(REPO_ROOT, 'bin', 'quarantine-api-e2e');
    execSync(`go build -o "${apiBin}" ./apps/api/cmd/server`, {
      cwd: REPO_ROOT,
      stdio: 'inherit',
    });

    const integrationEncKey = crypto.randomBytes(32).toString('base64');

    const apiProc = spawn(apiBin, [], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      env: {
        ...process.env,
        PORT: String(API_PORT),
        RUN_MIGRATIONS: 'true',
        MIGRATION_DATABASE_URL: `postgres://postgres:${adminPassword}@127.0.0.1:${mappedPort}/quarantine_e2e?sslmode=disable`,
        DATABASE_URL: `postgres://app_user:${appUserPassword}@127.0.0.1:${mappedPort}/quarantine_e2e?sslmode=disable`,
        CLERK_JWKS_URL: `http://127.0.0.1:${JWKS_PORT}/.well-known/jwks.json`,
        CLERK_ISSUER: ISSUER,
        INTEGRATION_ENCRYPTION_KEY: integrationEncKey,
        INTEGRATION_ENCRYPTION_KEY_VERSION: 'e2e-v1',
      },
    });
    children.push(apiProc);
    apiProc.on('error', (err) => {
      console.error('[e2e] failed to start API binary:', err);
      cleanup();
      process.exit(1);
    });
    await waitForHTTP(`http://127.0.0.1:${API_PORT}/healthz`);

    // 3. Launch Next.js web app pointing at Go API with two fresh tenant orgs
    const runId = Date.now().toString(36);
    const localOrgs = [
      {
        id: `org_e2e_acme_${runId}`,
        slug: `acme-${runId}`,
        name: 'Acme Engineering',
        role: 'org:admin',
        userId: 'user_e2e_alice',
      },
      {
        id: `org_e2e_globex_${runId}`,
        slug: `globex-${runId}`,
        name: 'Globex Corp',
        role: 'org:admin',
        userId: 'user_e2e_bob',
      },
    ];

    const webProc = spawn('pnpm', ['exec', 'next', 'dev', '--port', String(WEB_PORT)], {
      cwd: WEB_DIR,
      stdio: 'inherit',
      env: {
        ...process.env,
        NODE_ENV: 'development',
        NEXT_DIST_DIR: '.next-e2e',
        NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: '',
        CLERK_SECRET_KEY: '',
        QUARANTINE_API_URL: `http://127.0.0.1:${API_PORT}`,
        LOCAL_E2E_AUTH_ENABLED: 'true',
        LOCAL_E2E_PRIVATE_KEY_PEM: privateKeyPem,
        LOCAL_E2E_KID: KID,
        LOCAL_E2E_ISSUER: ISSUER,
        LOCAL_E2E_ORGS_JSON: JSON.stringify(localOrgs),
      },
    });
    children.push(webProc);
    webProc.on('error', (err) => {
      console.error('[e2e] failed to start web app:', err);
      cleanup();
      process.exit(1);
    });
    await waitForHTTP(`http://localhost:${WEB_PORT}/settings`, 60_000);

    // 4. Run Playwright smoke test
    const pwProc = spawn('pnpm', ['exec', 'playwright', 'test', 'e2e/smoke.spec.ts'], {
      cwd: WEB_DIR,
      stdio: 'inherit',
      env: {
        ...process.env,
        E2E_WEB_URL: `http://localhost:${WEB_PORT}`,
        E2E_API_URL: `http://127.0.0.1:${API_PORT}`,
      },
    });

    const exitCode = await new Promise((resolve) => {
      pwProc.on('error', (err) => {
        console.error('[e2e] failed to start playwright:', err);
        resolve(1);
      });
      pwProc.on('exit', (code) => resolve(code ?? 1));
    });
    cleanup();
    process.exit(exitCode);
  } catch (err) {
    console.error('[e2e] failed:', err);
    cleanup();
    process.exit(1);
  }
}

void main();
