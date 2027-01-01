#!/usr/bin/env node
/**
 * Hermetic Scenario Testing Harness (Slice 7D):
 * 1. Starts an ephemeral RSA-2048 JWKS HTTP server + an ephemeral loopback S3 object store
 *    on dynamic OS-assigned ports (serving presigned PUT/GET for failure-screenshot.png,
 *    error-context.md, and trace.zip).
 * 2. Starts a fresh ephemeral `pgvector/pgvector:pg16` Docker container, provisions non-superuser
 *    `app_user` (Invariant #2), runs goose migrations, and launches the real Go API binary.
 * 3. Builds and runs the real `apps/api/cmd/seed` Go CLI strictly as `app_user` (`FORCE RLS`)
 *    for all 4 scenario profiles (`full` + isolated secondary org, `onboarding-empty`,
 *    `shadow-trial`, `high-debt`) and verifies idempotent re-run convergence.
 * 4. Launches Next.js (`apps/web`) with all 5 isolated local E2E orgs and executes modular
 *    Playwright scenario tests (`e2e/scenarios.spec.ts`), then tears down and restores tracked
 *    Next.js config files cleanly.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_DIR, '../..');

const ISSUER = 'https://clerk.local.scenarios';
const KID = `scen-kid-${Date.now()}`;
const S3_BUCKET = 'quarantine-artifacts';
const S3_ACCESS_KEY = 'scenario-access';
const S3_SECRET_KEY = 'scenario-secret';

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHTTP(url, watchedProc, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (watchedProc && watchedProc.exitCode !== null) {
      throw new Error(`Watched process exited prematurely with code ${watchedProc.exitCode} while waiting for ${url}`);
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(remaining) });
      if (res.ok || res.status === 401 || res.status === 403) return;
    } catch {
      // retry until ready
    }
    const sleepMs = Math.min(300, Math.max(0, deadline - Date.now()));
    if (sleepMs > 0) await sleep(sleepMs);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function createInMemoryS3Server() {
  const store = new Map();
  const server = http.createServer((req, res) => {
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const u = new URL(req.url || '/', `http://127.0.0.1:${port}`);
    const key = u.pathname;
    if (req.method === 'PUT') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const buf = Buffer.concat(chunks);
        store.set(key, {
          data: buf,
          contentType: req.headers['content-type'] || 'application/octet-stream',
        });
        res.writeHead(200, { ETag: `"${crypto.createHash('md5').update(buf).digest('hex')}"` });
        res.end();
      });
      return;
    }
    if (req.method === 'GET' || req.method === 'HEAD') {
      const obj = store.get(key);
      if (!obj) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('NoSuchKey');
        return;
      }
      const respCT = u.searchParams.get('response-content-type') || obj.contentType;
      const respDisp = u.searchParams.get('response-content-disposition');
      const headers = {
        'Content-Type': respCT,
        'Content-Length': String(obj.data.length),
        'Access-Control-Allow-Origin': '*',
      };
      if (respDisp) headers['Content-Disposition'] = respDisp;
      res.writeHead(200, headers);
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(obj.data);
      }
      return;
    }
    res.writeHead(405);
    res.end();
  });
  return { server, store };
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  try {
    if (child.pid) {
      process.kill(-child.pid, 'SIGTERM');
      return;
    }
  } catch {
    // fallback to single-process kill
  }
  try {
    child.kill('SIGTERM');
  } catch {
    // ignore
  }
}

async function main() {
  // Snapshot tracked Next.js files that `next dev` mutates when NEXT_DIST_DIR='.next-e2e'.
  const trackedSnapshots = ['tsconfig.json', 'next-env.d.ts'].map((rel) => {
    const full = path.join(WEB_DIR, rel);
    return { full, content: fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : null };
  });

  const tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quarantine-scen-bin-'));

  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const jwksPayload = JSON.stringify({ keys: [{ ...jwk, alg: 'RS256', use: 'sig', kid: KID }] });
  const privateKeyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();

  const jwksServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(jwksPayload);
  });
  await new Promise((resolve) => jwksServer.listen(0, '127.0.0.1', resolve));
  const jwksPort = jwksServer.address().port;

  const s3 = createInMemoryS3Server();
  await new Promise((resolve) => s3.server.listen(0, '127.0.0.1', resolve));
  const s3Port = s3.server.address().port;

  const apiPort = await getFreePort();
  const webPort = await getFreePort();

  const children = [];
  let pgContainerId = null;
  let cleaned = false;

  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    for (const child of children) {
      killProcessTree(child);
    }
    jwksServer.close();
    s3.server.close();
    if (pgContainerId) {
      try {
        execSync(`docker rm -f ${pgContainerId}`, { stdio: 'ignore' });
      } catch {
        // ignore cleanup failure
      }
      pgContainerId = null;
    }
    try {
      fs.rmSync(tmpBinDir, { recursive: true, force: true });
    } catch {
      // ignore temp dir cleanup failure
    }
    for (const snap of trackedSnapshots) {
      if (snap.content !== null) {
        try {
          fs.writeFileSync(snap.full, snap.content, 'utf8');
        } catch {
          // ignore restore failure
        }
      }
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
    // 1. Start ephemeral Postgres 16 (pgvector)
    const adminPassword = crypto.randomBytes(16).toString('hex');
    const appUserPassword = crypto.randomBytes(16).toString('hex');
    const containerName = `quarantine-scen-pg-${Date.now()}`;

    pgContainerId = execSync(
      `docker run -d --name ${containerName} -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=${adminPassword} -e POSTGRES_DB=quarantine_scen -p 127.0.0.1::5432 pgvector/pgvector:pg16`,
      { cwd: REPO_ROOT, encoding: 'utf8' },
    ).trim();

    const mappedPort = execSync(`docker port ${pgContainerId} 5432/tcp`, { encoding: 'utf8' })
      .trim()
      .split(':')
      .pop();

    let pgReady = false;
    for (let i = 0; i < 60; i++) {
      try {
        execSync(
          `docker exec ${pgContainerId} psql -h 127.0.0.1 -U postgres -d quarantine_scen -c "SELECT 1;"`,
          { stdio: 'ignore' },
        );
        pgReady = true;
        break;
      } catch {
        await sleep(500);
      }
    }
    if (!pgReady) {
      throw new Error('Timed out waiting for ephemeral Postgres container to accept connections');
    }

    execSync(
      `docker exec ${pgContainerId} psql -h 127.0.0.1 -U postgres -d quarantine_scen -c "CREATE ROLE app_user LOGIN PASSWORD '${appUserPassword}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;"`,
      { stdio: 'inherit' },
    );

    const migrationDSN = `postgres://postgres:${adminPassword}@127.0.0.1:${mappedPort}/quarantine_scen?sslmode=disable`;
    const appDSN = `postgres://app_user:${appUserPassword}@127.0.0.1:${mappedPort}/quarantine_scen?sslmode=disable`;
    const integrationEncKey = crypto.randomBytes(32).toString('base64');
    const s3Endpoint = `http://127.0.0.1:${s3Port}`;

    // 2. Build Go API + Seeder CLI binaries into ephemeral tmp dir
    const apiBin = path.join(tmpBinDir, 'quarantine-api-scen');
    const seedBin = path.join(tmpBinDir, 'quarantine-seed-scen');
    execSync(`go build -o "${apiBin}" ./apps/api/cmd/server`, { cwd: REPO_ROOT, stdio: 'inherit' });
    execSync(`go build -o "${seedBin}" ./apps/api/cmd/seed`, { cwd: REPO_ROOT, stdio: 'inherit' });

    const s3Env = {
      ARTIFACT_S3_ENDPOINT: s3Endpoint,
      ARTIFACT_S3_PUBLIC_ENDPOINT: s3Endpoint,
      ARTIFACT_S3_BUCKET: S3_BUCKET,
      ARTIFACT_S3_REGION: 'us-east-1',
      ARTIFACT_S3_ACCESS_KEY_ID: S3_ACCESS_KEY,
      ARTIFACT_S3_SECRET_ACCESS_KEY: S3_SECRET_KEY,
      ARTIFACT_S3_FORCE_PATH_STYLE: 'true',
      ARTIFACT_S3_ALLOW_INSECURE_LOOPBACK: 'true',
    };

    const apiProc = spawn(apiBin, [], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      detached: true,
      env: {
        ...process.env,
        ...s3Env,
        PORT: String(apiPort),
        RUN_MIGRATIONS: 'true',
        RIVER_WORKERS_ENABLED: 'false',
        MIGRATION_DATABASE_URL: migrationDSN,
        DATABASE_URL: appDSN,
        CLERK_JWKS_URL: `http://127.0.0.1:${jwksPort}/.well-known/jwks.json`,
        CLERK_ISSUER: ISSUER,
        INTEGRATION_ENCRYPTION_KEY: integrationEncKey,
        INTEGRATION_ENCRYPTION_KEY_VERSION: 'scen-v1',
      },
    });
    children.push(apiProc);
    apiProc.on('error', (err) => {
      console.error('[scenarios] failed to start API binary:', err);
      cleanup();
      process.exit(1);
    });
    await waitForHTTP(`http://127.0.0.1:${apiPort}/healthz`, apiProc);

    // 3. Seed all 4 profiles + secondary org using the real `cmd/seed` CLI strictly as app_user
    const runId = Date.now().toString(36);
    const localOrgs = [
      {
        id: `org_scen_full_${runId}`,
        slug: `acme-full-${runId}`,
        name: 'Acme Engineering',
        role: 'org:admin',
        userId: 'user_scen_alice',
      },
      {
        id: `org_scen_globex_${runId}`,
        slug: `globex-iso-${runId}`,
        name: 'Globex Corp',
        role: 'org:admin',
        userId: 'user_scen_bob',
      },
      {
        id: `org_scen_empty_${runId}`,
        slug: `empty-org-${runId}`,
        name: 'Empty Onboarding Org',
        role: 'org:admin',
        userId: 'user_scen_carol',
      },
      {
        id: `org_scen_shadow_${runId}`,
        slug: `shadow-org-${runId}`,
        name: 'Shadow Trial Org',
        role: 'org:admin',
        userId: 'user_scen_dave',
      },
      {
        id: `org_scen_debt_${runId}`,
        slug: `debt-org-${runId}`,
        name: 'High Debt Org',
        role: 'org:admin',
        userId: 'user_scen_eve',
      },
    ];

    const seedEnv = {
      ...process.env,
      ...s3Env,
      DATABASE_URL: appDSN,
      INTEGRATION_ENCRYPTION_KEY: integrationEncKey,
      INTEGRATION_ENCRYPTION_KEY_VERSION: 'scen-v1',
    };

    const runSeed = (args) =>
      new Promise((resolve, reject) => {
        const proc = spawn(seedBin, args, { cwd: REPO_ROOT, env: seedEnv, stdio: 'inherit', detached: true });
        children.push(proc);
        proc.on('error', reject);
        proc.on('exit', (code) => {
          if (code === 0) resolve();
          else reject(new Error(`seed CLI exited with code ${code}: ${args.join(' ')}`));
        });
      });

    // Seed `full` + secondary org (with --require-artifacts), then re-run once to prove CLI idempotency!
    const fullArgs = [
      '--profile',
      'full',
      '--clerk-org-id',
      localOrgs[0].id,
      '--org-slug',
      localOrgs[0].slug,
      '--org-name',
      localOrgs[0].name,
      '--secondary-clerk-org-id',
      localOrgs[1].id,
      '--secondary-org-slug',
      localOrgs[1].slug,
      '--secondary-org-name',
      localOrgs[1].name,
      '--include-secondary',
      'true',
      '--require-artifacts',
    ];
    await runSeed(fullArgs);
    await runSeed(fullArgs);

    await runSeed([
      '--profile',
      'onboarding-empty',
      '--clerk-org-id',
      localOrgs[2].id,
      '--org-slug',
      localOrgs[2].slug,
      '--org-name',
      localOrgs[2].name,
      '--include-secondary',
      'false',
    ]);
    await runSeed([
      '--profile',
      'shadow-trial',
      '--clerk-org-id',
      localOrgs[3].id,
      '--org-slug',
      localOrgs[3].slug,
      '--org-name',
      localOrgs[3].name,
      '--include-secondary',
      'false',
    ]);
    await runSeed([
      '--profile',
      'high-debt',
      '--clerk-org-id',
      localOrgs[4].id,
      '--org-slug',
      localOrgs[4].slug,
      '--org-name',
      localOrgs[4].name,
      '--include-secondary',
      'false',
    ]);

    // 4. Launch Next.js pointing at Go API with all 5 seeded local orgs
    const webProc = spawn('pnpm', ['exec', 'next', 'dev', '--port', String(webPort)], {
      cwd: WEB_DIR,
      stdio: 'inherit',
      detached: true,
      env: {
        ...process.env,
        NODE_ENV: 'development',
        NEXT_DIST_DIR: '.next-e2e',
        NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: '',
        CLERK_SECRET_KEY: '',
        QUARANTINE_API_URL: `http://127.0.0.1:${apiPort}`,
        LOCAL_E2E_AUTH_ENABLED: 'true',
        LOCAL_E2E_PRIVATE_KEY_PEM: privateKeyPem,
        LOCAL_E2E_KID: KID,
        LOCAL_E2E_ISSUER: ISSUER,
        LOCAL_E2E_ORGS_JSON: JSON.stringify(localOrgs),
      },
    });
    children.push(webProc);
    webProc.on('error', (err) => {
      console.error('[scenarios] failed to start web app:', err);
      cleanup();
      process.exit(1);
    });
    await waitForHTTP(`http://localhost:${webPort}/specs`, webProc, 60_000);

    // 5. Execute modular Playwright scenario tests
    const pwProc = spawn('pnpm', ['exec', 'playwright', 'test', 'e2e/scenarios.spec.ts'], {
      cwd: WEB_DIR,
      stdio: 'inherit',
      detached: true,
      env: {
        ...process.env,
        E2E_WEB_URL: `http://localhost:${webPort}`,
        E2E_API_URL: `http://127.0.0.1:${apiPort}`,
      },
    });
    children.push(pwProc);

    const exitCode = await new Promise((resolve) => {
      pwProc.on('error', (err) => {
        console.error('[scenarios] failed to start playwright:', err);
        resolve(1);
      });
      pwProc.on('exit', (code) => resolve(code ?? 1));
    });
    cleanup();
    process.exit(exitCode);
  } catch (err) {
    console.error('[scenarios] failed:', err);
    cleanup();
    process.exit(1);
  }
}

void main();
