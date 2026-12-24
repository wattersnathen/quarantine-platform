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
const playwrightBin = path.join(pkgRoot, 'node_modules', '.bin', 'playwright');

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

function runPlaywright(cwd, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(playwrightBin, ['test'], {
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
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-pw-e2e-'));
  const testsDir = path.join(workDir, 'tests');
  const nativeJsonPath = path.join(workDir, 'native-pw-report.json');
  await fs.mkdir(testsDir, { recursive: true });

  // Create real Playwright spec file with:
  // 1) passing spec with attached trace (must NOT upload trace)
  // 2) failing spec (in chromium only) with attached trace.zip + screenshot.png (MUST upload & mask)
  // 3) webkit-skipped spec (MUST run in chromium and be excluded at discovery time in webkit)
  await fs.writeFile(
    path.join(testsDir, 'checkout.spec.ts'),
    `
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { expect, test } from '@playwright/test';

test.describe('Checkout', () => {
  test('healthy pass', async ({}, testInfo) => {
    const traceFile = testInfo.outputPath('pass-trace.zip');
    await fs.mkdir(path.dirname(traceFile), { recursive: true });
    await fs.writeFile(traceFile, Buffer.from('PK\\x03\\x04pass-trace'));
    await testInfo.attach('trace', { path: traceFile, contentType: 'application/zip' });
    expect(1 + 1).toBe(2);
  });

  test('flaky payment', async ({}, testInfo) => {
    if (testInfo.project.name === 'chromium') {
      const traceFile = testInfo.outputPath('trace.zip');
      const shotFile = testInfo.outputPath('test-failed-1.png');
      await fs.mkdir(path.dirname(traceFile), { recursive: true });
      await fs.writeFile(traceFile, Buffer.from('PK\\x03\\x04fail-trace-zip'));
      await fs.writeFile(shotFile, Buffer.from('\\x89PNG\\r\\n\\x1a\\nfake-png'));
      await testInfo.attach('trace', { path: traceFile, contentType: 'application/zip' });
      await testInfo.attach('screenshot', { path: shotFile, contentType: 'image/png' });
      throw new Error("TimeoutError: waiting for locator('[data-testid=\\"pay-btn\\"]')");
    }
    expect(true).toBe(true);
  });

  test('webkit only skip target', { tag: ['@slow'] }, async () => {
    expect('runs in chromium').toBeTruthy();
  });
});
`,
  );

  // Real playwright.config.ts using withQuarantineSkip + @quarantine/playwright-reporter + native json reporter.
  await fs.writeFile(
    path.join(workDir, 'playwright.config.ts'),
    `
import { defineConfig } from '@playwright/test';
import { withQuarantineSkip } from ${JSON.stringify(reporterEntry)};

export default defineConfig(
  withQuarantineSkip(
    {
      testDir: './tests',
      retries: 0,
      workers: 1,
      reporter: [
        [
          ${JSON.stringify(reporterEntry)},
          {
            apiUrl: process.env.QUARANTINE_API_URL,
            apiKey: process.env.QUARANTINE_API_KEY,
            repoId: process.env.QUARANTINE_REPO_ID,
            suite: 'web-e2e',
            allowInsecureLoopback: true,
            colors: false,
          },
        ],
        ['json', { outputFile: ${JSON.stringify(nativeJsonPath)} }],
      ],
      projects: [
        { name: 'chromium' },
        { name: 'webkit' },
      ],
    },
    {
      apiUrl: process.env.QUARANTINE_API_URL,
      apiKey: process.env.QUARANTINE_API_KEY,
      repoId: process.env.QUARANTINE_REPO_ID,
      suite: 'web-e2e',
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
      contentLength: req.headers['content-length'],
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

    if (req.method === 'GET' && req.url.startsWith('/api/v1/repos/repo-e2e/quarantine-manifest')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          repo_id: 'repo-e2e',
          repo_github_full_name: 'acme/pw-tier1',
          manifest_version: 'mv1_e2e_skip_01',
          generated_at: new Date().toISOString(),
          items: [
            {
              quarantine_record_id: 'qr-skip-1',
              test_spec_id: 'spec-skip-1',
              test_key: 'tk-skip-1',
              suite: 'web-e2e',
              file_path: 'checkout.spec.ts',
              describe_hierarchy: ['Checkout'],
              test_title: 'webkit only skip target',
              canonical_name: 'Checkout > webkit only skip target',
              variant_key: 'webkit',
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
      const artId = `10000000-0000-0000-0000-00000000000${artSeq}`;
      const objectKey = `orgs/org-e2e/repos/repo-e2e/runs/pending/${artId}/${payload.filename}`;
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
          run_id: 'run-e2e-1',
          repo_id: lastIngest.repo_id,
          repo_github_full_name: 'acme/pw-tier1',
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
    // Run 1: Normal run — soft_fail masking + failure artifact upload + per-project discovery-time skip.
    const run1 = await runPlaywright(workDir, {
      ...process.env,
      NODE_PATH: path.join(pkgRoot, 'node_modules'),
      QUARANTINE_API_URL: apiSrv.url,
      QUARANTINE_API_KEY: 'qtk_live_e2e_secret',
      QUARANTINE_REPO_ID: 'repo-e2e',
    });

    if (run1.status !== 0) {
      console.error('Run 1 stdout:\n', run1.stdout);
      console.error('Run 1 stderr:\n', run1.stderr);
    }
    assert.equal(run1.status, 0, 'Expected Playwright to exit 0 when authoritative ci_verdict=pass');
    assert.ok(
      run1.stdout.includes('[QUARANTINED] Checkout > flaky payment [chromium]'),
      `Expected muted [QUARANTINED] line in output, got:\n${run1.stdout}`,
    );
    assert.ok(
      run1.stdout.includes('[SKIPPED] Checkout > webkit only skip target [webkit]'),
      `Expected [SKIPPED] manifest summary line in output, got:\n${run1.stdout}`,
    );

    // Native Playwright JSON report MUST have 0 skipped tests (discovery-time exclusion!).
    const nativeJson = JSON.parse(await fs.readFile(nativeJsonPath, 'utf8'));
    assert.equal(
      nativeJson.stats.skipped,
      0,
      `Expected 0 native Playwright skipped rows, got ${nativeJson.stats.skipped}`,
    );
    // 5 executed tests (3 in chromium + 2 in webkit; webkit only skip target excluded from webkit only!).
    assert.equal(
      nativeJson.stats.expected + nativeJson.stats.unexpected,
      5,
      `Expected 5 executed tests (3 chromium + 2 webkit), got ${JSON.stringify(nativeJson.stats)}`,
    );

    // Verify ingested observations and uploaded failure artifacts.
    assert.ok(lastIngest, 'Expected POST /api/v1/ingest/runs to be called');
    assert.equal(lastIngest.manifest_version, 'mv1_e2e_skip_01');
    assert.equal(lastIngest.observations.length, 6, '5 executed + 1 skipped_by_manifest');

    const skippedObs = lastIngest.observations.find(
      (o) => o.raw_outcome === 'skipped_by_manifest',
    );
    assert.ok(skippedObs, 'Expected skipped_by_manifest observation');
    assert.equal(skippedObs.test_title, 'webkit only skip target');
    assert.equal(skippedObs.variant, 'webkit');

    const chromiumTargetRan = lastIngest.observations.find(
      (o) => o.test_title === 'webkit only skip target' && o.variant === 'chromium',
    );
    assert.equal(
      chromiumTargetRan?.raw_outcome,
      'passed',
      'Expected chromium project to still run webkit-only skipped spec',
    );

    const failedObs = lastIngest.observations.find((o) => o.raw_outcome === 'failed');
    assert.ok(failedObs, 'Expected failed observation');
    const uploadedNames = (failedObs.artifacts ?? []).map((a) => a.name);
    assert.ok(uploadedNames.includes('trace'), `Expected trace uploaded, got ${JSON.stringify(uploadedNames)}`);
    assert.ok(uploadedNames.includes('screenshot'), `Expected screenshot uploaded, got ${JSON.stringify(uploadedNames)}`);
    const uploadedEntries = Array.from(uploadedObjects.entries());
    const traceUpload = uploadedEntries.find(
      ([k, v]) => k.endsWith('.zip') && v.contentType === 'application/zip',
    );
    const pngUpload = uploadedEntries.find(
      ([k, v]) => k.endsWith('.png') && v.contentType === 'image/png',
    );
    assert.ok(traceUpload, `Expected zip trace in S3, got ${JSON.stringify(uploadedEntries.map(([k]) => k))}`);
    assert.equal(traceUpload[1].body.toString('utf8'), 'PK\x03\x04fail-trace-zip');
    assert.ok(pngUpload, `Expected png screenshot in S3, got ${JSON.stringify(uploadedEntries.map(([k]) => k))}`);
    assert.equal(pngUpload[1].body.toString('utf8'), '\x89PNG\r\n\x1a\nfake-png');
    assert.ok(
      !uploadedEntries.some(([, v]) => v.body.toString('utf8') === 'PK\x03\x04pass-trace'),
      'Passing spec trace MUST NOT be uploaded',
    );

    // Run 2: Simulated API outage (503) — MUST fail open and preserve Playwright's native exit code 1!
    apiMode = 'down';
    const run2 = await runPlaywright(workDir, {
      ...process.env,
      NODE_PATH: path.join(pkgRoot, 'node_modules'),
      QUARANTINE_API_URL: apiSrv.url,
      QUARANTINE_API_KEY: 'qtk_live_e2e_secret',
      QUARANTINE_REPO_ID: 'repo-e2e',
    });
    assert.notEqual(run2.status, 0, 'Expected Playwright to fail open (exit non-zero) on API 503');
    assert.ok(
      run2.stderr.includes('fail-open'),
      `Expected fail-open warning in stderr, got:\n${run2.stderr}`,
    );

    console.log('✅ @quarantine/playwright-reporter live Playwright E2E passed (soft_fail masking, presigned S3 upload, per-project discovery skip with 0 native skipped rows, and 503 fail-open)');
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
