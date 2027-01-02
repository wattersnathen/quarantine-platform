#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const reporterEntry = path.join(pkgRoot, 'dist', 'index.js');
const vitestBin = path.join(pkgRoot, 'node_modules', '.bin', 'vitest');

function startServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((res, rej) => srv.close((e) => (e ? rej(e) : res()))),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function runVitest(cwd, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(vitestBin, ['run'], {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => {
      stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c) => {
      stderr += c.toString('utf8');
    });
    child.once('error', reject);
    child.once('close', (code) => resolve({ status: code, stdout, stderr }));
  });
}

async function main() {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-vitest-e2e-'));
  const testsDir = path.join(workDir, 'tests');
  const artifactsDir = path.join(workDir, 'artifacts');
  const skipSentinelPath = path.join(workDir, 'skip-target-ran.flag');
  const suiteHookSentinelPath = path.join(workDir, 'all-skipped-suite-hook-ran.flag');
  await fs.mkdir(testsDir, { recursive: true });
  await fs.mkdir(artifactsDir, { recursive: true });
  await fs.symlink(path.join(pkgRoot, 'node_modules'), path.join(workDir, 'node_modules'));

  await fs.writeFile(
    path.join(workDir, 'package.json'),
    JSON.stringify({ name: 'vitest-e2e-fixture', type: 'module' }, null, 2),
  );

  // Spec 1: passing test (with attachment that must NOT upload), failing soft_fail test (with
  // file attachment + native annotate attachment that MUST upload), and manifest-skipped test.
  await fs.writeFile(
    path.join(testsDir, 'checkout.test.ts'),
    `
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { attachQuarantineArtifact } from ${JSON.stringify(reporterEntry)};

describe('Checkout', () => {
  test('healthy pass', async (ctx) => {
    const passFile = path.join(${JSON.stringify(artifactsDir)}, 'pass-debug.log');
    await fs.writeFile(passFile, 'pass-log-must-not-upload');
    attachQuarantineArtifact(ctx, { name: 'pass-log', path: passFile, contentType: 'text/plain' });
    expect(1 + 1).toBe(2);
  });

  test('flaky payment', async (ctx) => {
    const failFile = path.join(${JSON.stringify(artifactsDir)}, 'payment-failure.log');
    await fs.writeFile(failFile, 'vitest-payment-failure-log');
    attachQuarantineArtifact(ctx, {
      name: 'payment-log',
      path: failFile,
      contentType: 'text/plain',
    });
    await ctx.annotate('error-context', 'error-context', {
      body: '# Vitest DOM Snapshot\\n<button>Pay</button>',
      contentType: 'text/markdown',
    });
    expect(503).toBe(200);
  });

  test('manifest skip target', async () => {
    await fs.writeFile(${JSON.stringify(skipSentinelPath)}, 'SHOULD_NOT_EXECUTE');
    expect(true).toBe(true);
  });
});

// Suite where EVERY test is manifest-skipped: its beforeAll/afterAll hooks MUST NOT execute,
// yet its child test MUST still report skipped_by_manifest.
describe('AllSkippedSuite', () => {
  beforeAll(async () => {
    await fs.writeFile(${JSON.stringify(suiteHookSentinelPath)}, 'BEFORE_ALL_RAN');
  });
  afterAll(async () => {
    await fs.writeFile(${JSON.stringify(suiteHookSentinelPath)}, 'AFTER_ALL_RAN');
  });
  test('only quarantined spec', async () => {
    await fs.writeFile(${JSON.stringify(skipSentinelPath)}, 'ONLY_SPEC_RAN');
    expect(true).toBe(true);
  });
});
`,
  );

  // Spec 2: identical describe + test title in a DIFFERENT file — MUST still execute and pass!
  await fs.writeFile(
    path.join(testsDir, 'other.test.ts'),
    `
import { describe, expect, test } from 'vitest';

describe('Checkout', () => {
  test('manifest skip target', () => {
    expect('other file runs').toBeTruthy();
  });
});
`,
  );

  // Real vitest.config.ts using withQuarantineSkip + @quarantine/vitest-reporter.
  await fs.writeFile(
    path.join(workDir, 'vitest.config.ts'),
    `
import { defineConfig } from 'vitest/config';
import { withQuarantineSkip } from ${JSON.stringify(reporterEntry)};

export default defineConfig(
  withQuarantineSkip(
    {
      test: {
        name: 'unit',
        reporters: [
          [
            ${JSON.stringify(reporterEntry)},
            {
              apiUrl: process.env.QUARANTINE_API_URL,
              apiKey: process.env.QUARANTINE_API_KEY,
              repoId: process.env.QUARANTINE_REPO_ID,
              suite: 'vitest-unit',
              allowInsecureLoopback: true,
              colors: false,
            },
          ],
        ],
      },
    },
    {
      apiUrl: process.env.QUARANTINE_API_URL,
      apiKey: process.env.QUARANTINE_API_KEY,
      repoId: process.env.QUARANTINE_REPO_ID,
      suite: 'vitest-unit',
      allowInsecureLoopback: true,
    },
  ),
);
`,
  );

  const uploadedObjects = new Map();
  let lastIngest = null;
  let apiMode = 'normal';
  let artSeq = 0;

  const s3Srv = await startServer(async (req, res) => {
    const body = await readBody(req);
    uploadedObjects.set(req.url, {
      contentType: req.headers['content-type'],
      body,
    });
    res.writeHead(200);
    res.end();
  });

  const apiSrv = await startServer(async (req, res) => {
    const body = (await readBody(req)).toString('utf8');
    if (apiMode === 'down') {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'simulated outage' }));
      return;
    }

    if (req.method === 'GET' && req.url.startsWith('/api/v1/repos/repo-vt/quarantine-manifest')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          repo_id: 'repo-vt',
          repo_github_full_name: 'acme/vitest-tier1',
          manifest_version: 'mv1_vitest_e2e_01',
          generated_at: new Date().toISOString(),
          items: [
            {
              quarantine_record_id: 'qr-vt-skip-1',
              test_spec_id: 'spec-vt-skip-1',
              test_key: 'tk-vt-skip-1',
              suite: 'vitest-unit',
              file_path: 'tests/checkout.test.ts',
              describe_hierarchy: ['Checkout'],
              test_title: 'manifest skip target',
              canonical_name: 'Checkout > manifest skip target',
              variant_key: 'unit',
              current_state: 'QUARANTINED',
              enforcement_mode: 'skip',
            },
            {
              quarantine_record_id: 'qr-vt-skip-2',
              test_spec_id: 'spec-vt-skip-2',
              test_key: 'tk-vt-skip-2',
              suite: 'vitest-unit',
              file_path: 'tests/checkout.test.ts',
              describe_hierarchy: ['AllSkippedSuite'],
              test_title: 'only quarantined spec',
              canonical_name: 'AllSkippedSuite > only quarantined spec',
              variant_key: 'unit',
              current_state: 'QUARANTINED',
              enforcement_mode: 'skip',
            },
          ],
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/v1/artifacts/presign') {
      artSeq++;
      const payload = JSON.parse(body);
      const artId = `20000000-0000-0000-0000-00000000000${artSeq}`;
      const objectKey = `orgs/org-vt/repos/repo-vt/runs/pending/${artId}/${payload.filename}`;
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          artifact_id: artId,
          repo_id: payload.repo_id,
          object_key: objectKey,
          name: payload.name,
          filename: payload.filename,
          content_type: payload.content_type,
          size_bytes: payload.size_bytes,
          upload: {
            method: 'PUT',
            url: `${s3Srv.url}/bucket/${objectKey}`,
            headers: {
              'Content-Type': payload.content_type,
              'Content-Length': String(payload.size_bytes),
            },
            expires_at: new Date(Date.now() + 600_000).toISOString(),
          },
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/v1/ingest/runs') {
      lastIngest = JSON.parse(body);
      const results = lastIngest.observations.map((obs, idx) => {
        let eff = 'PASSED';
        if (obs.raw_outcome === 'skipped_by_manifest') eff = 'SKIPPED_BY_MANIFEST';
        else if (obs.raw_outcome === 'failed') eff = 'QUARANTINED_KNOWN';
        return {
          test_spec_id: `spec-${idx}`,
          test_key: `tk-${idx}`,
          file_path: obs.file_path,
          canonical_name: [...(obs.describe_hierarchy ?? []), obs.test_title].join(' > '),
          variant_key: obs.variant ?? '',
          raw_outcome: obs.raw_outcome,
          effective_outcome: eff,
          structural_hash: obs.raw_outcome === 'failed' ? 'hash-known' : null,
          spec_state: eff === 'PASSED' ? 'HEALTHY' : 'QUARANTINED',
        };
      });
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          run_id: 'run-vt-e2e-1',
          repo_id: lastIngest.repo_id,
          repo_github_full_name: 'acme/vitest-tier1',
          ci_verdict: 'pass',
          manifest_version: lastIngest.manifest_version ?? null,
          policy_overrides_active: { non_default_keys: [] },
          summary: {
            total: results.length,
            passed: results.filter((r) => r.effective_outcome === 'PASSED').length,
            skipped: 0,
            skipped_by_manifest: results.filter((r) => r.effective_outcome === 'SKIPPED_BY_MANIFEST')
              .length,
            quarantined_known: results.filter((r) => r.effective_outcome === 'QUARANTINED_KNOWN')
              .length,
            quarantined_drift: 0,
            unquarantined_failures: 0,
            regression_escalated_failures: 0,
            run_errors: 0,
          },
          results,
        }),
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  try {
    // Run 1: Normal run — soft_fail masking (exit 0!), presigned S3 upload, exact discovery skip.
    const run1 = await runVitest(workDir, {
      ...process.env,
      NODE_PATH: path.join(pkgRoot, 'node_modules'),
      QUARANTINE_API_URL: apiSrv.url,
      QUARANTINE_API_KEY: 'qtk_live_vt_e2e',
      QUARANTINE_REPO_ID: 'repo-vt',
    });

    if (run1.status !== 0) {
      console.error('Vitest Run 1 stdout:\n', run1.stdout);
      console.error('Vitest Run 1 stderr:\n', run1.stderr);
    }
    assert.equal(run1.status, 0, 'Expected Vitest to exit 0 when authoritative ci_verdict=pass');
    assert.ok(
      run1.stdout.includes('[QUARANTINED] Checkout > flaky payment [unit]'),
      `Expected muted [QUARANTINED] line in output, got:\n${run1.stdout}`,
    );
    assert.ok(
      run1.stdout.includes('[SKIPPED] Checkout > manifest skip target [unit]'),
      `Expected [SKIPPED] manifest summary line in output, got:\n${run1.stdout}`,
    );

    // Manifest-skipped test body MUST NEVER have executed!
    let sentinelExists = false;
    try {
      await fs.access(skipSentinelPath);
      sentinelExists = true;
    } catch {
      sentinelExists = false;
    }
    assert.equal(sentinelExists, false, 'Manifest-skipped Vitest test body MUST NOT execute');

    // Suite containing ONLY manifest-skipped tests MUST NOT run beforeAll/afterAll hooks!
    let hookSentinelExists = false;
    try {
      await fs.access(suiteHookSentinelPath);
      hookSentinelExists = true;
    } catch {
      hookSentinelExists = false;
    }
    assert.equal(
      hookSentinelExists,
      false,
      'beforeAll/afterAll hooks on an all-manifest-skipped suite MUST NOT execute',
    );

    assert.ok(lastIngest, 'Expected POST /api/v1/ingest/runs to be called');
    assert.equal(lastIngest.manifest_version, 'mv1_vitest_e2e_01');
    assert.equal(lastIngest.observations.length, 5, '4 checkout tests + 1 other.test.ts test');

    const skippedObs = lastIngest.observations.find(
      (o) => o.file_path === 'tests/checkout.test.ts' && o.test_title === 'manifest skip target',
    );
    assert.equal(skippedObs?.raw_outcome, 'skipped_by_manifest');
    const allSkippedSuiteObs = lastIngest.observations.find(
      (o) => o.file_path === 'tests/checkout.test.ts' && o.test_title === 'only quarantined spec',
    );
    assert.equal(allSkippedSuiteObs?.raw_outcome, 'skipped_by_manifest');

    const otherFileObs = lastIngest.observations.find(
      (o) => o.file_path === 'tests/other.test.ts' && o.test_title === 'manifest skip target',
    );
    assert.equal(
      otherFileObs?.raw_outcome,
      'passed',
      'Same-named test in other.test.ts MUST NOT be excluded by checkout.test.ts skip manifest',
    );

    const failedObs = lastIngest.observations.find((o) => o.raw_outcome === 'failed');
    assert.ok(failedObs, 'Expected failed observation');
    const uploadedNames = (failedObs.artifacts ?? []).map((a) => a.name);
    assert.ok(uploadedNames.includes('payment-log'), `Expected payment-log uploaded, got ${JSON.stringify(uploadedNames)}`);
    assert.ok(uploadedNames.includes('error-context'), `Expected error-context uploaded, got ${JSON.stringify(uploadedNames)}`);

    const uploadedValues = Array.from(uploadedObjects.values()).map((v) => v.body.toString('utf8'));
    assert.ok(uploadedValues.includes('vitest-payment-failure-log'));
    assert.ok(uploadedValues.some((v) => v.includes('Vitest DOM Snapshot')));
    assert.equal(
      uploadedValues.includes('pass-log-must-not-upload'),
      false,
      'Passing test attachment MUST NOT be uploaded',
    );

    // Run 2: Simulated API outage (503) — MUST fail open and preserve native Vitest exit code 1!
    apiMode = 'down';
    const run2 = await runVitest(workDir, {
      ...process.env,
      NODE_PATH: path.join(pkgRoot, 'node_modules'),
      QUARANTINE_API_URL: apiSrv.url,
      QUARANTINE_API_KEY: 'qtk_live_vt_e2e',
      QUARANTINE_REPO_ID: 'repo-vt',
    });
    assert.notEqual(run2.status, 0, 'Expected Vitest to fail open (exit non-zero) on API 503');
    assert.ok(
      run2.stderr.includes('fail-open'),
      `Expected fail-open warning in stderr, got:\n${run2.stderr}`,
    );

    console.log('✅ @quarantine/vitest-reporter live Vitest E2E passed (soft_fail masking, presigned S3 upload, exact discovery skip, cross-file isolation, and 503 fail-open)');
  } finally {
    await apiSrv.close();
    await s3Srv.close();
    await fs.rm(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
