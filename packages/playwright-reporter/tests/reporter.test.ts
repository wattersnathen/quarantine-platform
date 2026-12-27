import * as assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';

import type { FullConfig, FullResult, Suite, TestCase, TestResult } from '@playwright/test/reporter';

import {
  QuarantinePlaywrightReporter,
  applyQuarantineSkip,
  buildPlaywrightSpecPattern,
  extractCliProjects,
  extractDescribeHierarchy,
  extractPlaywrightErrorType,
  extractPlaywrightLocator,
  formatIngestSummary,
  hasNarrowingCliArgs,
  resolveUploadableContentType,
  synthesizeSkippedObservations,
  validateEndpointUrl,
  withQuarantineSkip,
  type IngestRunRequest,
  type IngestRunResponse,
  type ManifestResponse,
  type PlaywrightConfigLike,
} from '../src/index';

function startLocalServer(
  handler: http.RequestListener,
): Promise<{ server: http.Server; url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('unexpected address'));
        return;
      }
      resolve({
        server,
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res()))),
      });
    });
  });
}

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

test('validateEndpointUrl enforces HTTPS and permits loopback only when explicitly opted in', () => {
  assert.doesNotThrow(() => validateEndpointUrl('https://api.quarantine.example', false));
  assert.throws(() => validateEndpointUrl('http://api.quarantine.example', true));
  assert.throws(() => validateEndpointUrl('http://127.0.0.1:8080', false));
  assert.doesNotThrow(() => validateEndpointUrl('http://127.0.0.1:8080', true));
  assert.doesNotThrow(() => validateEndpointUrl('http://localhost:8080', true));
  assert.throws(() => validateEndpointUrl('https://user:pass@api.quarantine.example', false));
});

test('extract helpers match pkg/report/playwright.go conventions', () => {
  assert.equal(
    extractPlaywrightErrorType(
      '\x1b[31mTimeoutError: locator.click: Timeout 30000ms exceeded.\x1b[0m',
      '',
    ),
    'TimeoutError',
  );
  assert.equal(
    extractPlaywrightErrorType('Test timeout of 30000ms exceeded.', ''),
    'TimeoutError',
  );
  assert.equal(
    extractPlaywrightErrorType('expect(locator).toBeVisible() failed', ''),
    'ExpectError',
  );
  assert.equal(
    extractPlaywrightLocator(
      "waiting for locator('[data-testid=\"checkout-btn\"]') to be visible",
      '',
    ),
    'locator(\'[data-testid="checkout-btn"]\')',
  );
  assert.deepEqual(
    extractDescribeHierarchy(
      ['chromium', 'checkout.spec.ts', 'Checkout', 'Payment', 'submits order'],
      'chromium',
      'checkout.spec.ts',
      'submits order',
    ),
    ['Checkout', 'Payment'],
  );

  // Allowlist / XSS content-type defense.
  assert.equal(resolveUploadableContentType('application/zip', '/tmp/trace.zip'), 'application/zip');
  assert.equal(resolveUploadableContentType('image/png', '/tmp/shot.png'), 'image/png');
  assert.equal(resolveUploadableContentType('', '/tmp/trace.zip'), 'application/zip');
  assert.equal(resolveUploadableContentType('text/html', '/tmp/evil.html'), null);
  assert.equal(resolveUploadableContentType('image/svg+xml', '/tmp/evil.svg'), null);
});

test('applyQuarantineSkip applies per-project grepInvert without over-excluding other browsers', () => {
  const manifest: ManifestResponse = {
    repo_id: 'repo-1',
    repo_github_full_name: 'acme/web',
    manifest_version: 'mv1_abc123',
    generated_at: '2026-12-24T00:00:00Z',
    items: [
      {
        quarantine_record_id: 'qr-1',
        test_spec_id: 'sp-1',
        test_key: 'tk-1',
        suite: 'web-e2e',
        file_path: 'checkout.spec.ts',
        describe_hierarchy: ['Checkout'],
        test_title: 'webkit flake',
        canonical_name: 'Checkout > webkit flake',
        variant_key: 'webkit',
        current_state: 'QUARANTINED',
        enforcement_mode: 'skip',
      },
      {
        quarantine_record_id: 'qr-2',
        test_spec_id: 'sp-2',
        test_key: 'tk-2',
        suite: 'web-e2e',
        file_path: 'checkout.spec.ts',
        describe_hierarchy: ['Checkout'],
        test_title: 'all browsers skip',
        canonical_name: 'Checkout > all browsers skip',
        variant_key: '*',
        current_state: 'QUARANTINED',
        enforcement_mode: 'skip',
      },
      {
        quarantine_record_id: 'qr-3',
        test_spec_id: 'sp-3',
        test_key: 'tk-3',
        suite: 'web-e2e',
        file_path: 'checkout.spec.ts',
        describe_hierarchy: ['Checkout'],
        test_title: 'soft fail spec',
        canonical_name: 'Checkout > soft fail spec',
        variant_key: 'chromium',
        current_state: 'QUARANTINED',
        enforcement_mode: 'soft_fail',
      },
    ],
  };

  const baseConfig = {
    reporter: [['@quarantine/playwright-reporter', { repoId: 'repo-1' }]] as [
      string,
      Record<string, unknown>,
    ][],
    projects: [
      { name: 'chromium', grepInvert: /@manual/ },
      { name: 'webkit' },
    ],
  };

  const updated = applyQuarantineSkip(baseConfig, manifest, { suite: 'web-e2e' });

  // Chromium preserves /@manual/ and excludes ONLY the wildcard skip spec (NOT webkit flake!).
  const chromiumInvert = updated.projects[0].grepInvert;
  assert.ok(Array.isArray(chromiumInvert) && chromiumInvert.length === 2);
  assert.equal(chromiumInvert[0].source, '@manual');
  assert.equal(chromiumInvert[1].test('checkout.spec.ts Checkout all browsers skip @smoke'), true);
  assert.equal(chromiumInvert[1].test('checkout.spec.ts Checkout webkit flake'), false);
  assert.equal(chromiumInvert[1].test('other/checkout.spec.ts Checkout all browsers skip'), false);

  // Webkit excludes BOTH the webkit-only spec AND the wildcard spec.
  const webkitInvert = updated.projects[1].grepInvert;
  assert.ok(webkitInvert instanceof RegExp);
  assert.equal(webkitInvert.test('checkout.spec.ts Checkout webkit flake'), true);
  assert.equal(webkitInvert.test('checkout.spec.ts Checkout all browsers skip'), true);
  assert.equal(webkitInvert.test('checkout.spec.ts Checkout soft fail spec'), false);

  // Ephemeral skipPlan was injected directly into reporter options.
  const reporterOpts = updated.reporter[0][1] as {
    skipPlan?: { manifestVersion: string; excludedByProject: Record<string, unknown[]> };
  };
  assert.equal(reporterOpts.skipPlan?.manifestVersion, 'mv1_abc123');
  assert.equal(reporterOpts.skipPlan?.excludedByProject.chromium.length, 1);
  assert.equal(reporterOpts.skipPlan?.excludedByProject.webkit.length, 2);

  // Verify exact spec pattern escaping with special regex characters & tags.
  const pat = buildPlaywrightSpecPattern({
    quarantine_record_id: 'qr-x',
    test_spec_id: 'sp-x',
    test_key: 'tk-x',
    suite: 'web-e2e',
    file_path: 'payments/v2 (beta).spec.ts',
    describe_hierarchy: ['Cart [USD]'],
    test_title: 'adds $10.00 item',
    canonical_name: 'Cart [USD] > adds $10.00 item',
    variant_key: '*',
    current_state: 'QUARANTINED',
    enforcement_mode: 'skip',
  });
  const rx = new RegExp(pat);
  assert.equal(rx.test('payments/v2 (beta).spec.ts Cart [USD] @fast adds $10.00 item @smoke'), true);
  assert.equal(rx.test('payments/v2 (beta).spec.ts Cart [USD] adds $10.00 item extra'), false);
});

test('synthesizeSkippedObservations deduplicates and guards against CLI narrowing & multi-shard duplication', () => {
  const plan = {
    manifestVersion: 'mv1_skip',
    suite: 'web-e2e',
    excludedByProject: {
      webkit: [
        {
          quarantine_record_id: 'qr-1',
          test_spec_id: 'sp-1',
          test_key: 'tk-1',
          suite: 'web-e2e',
          file_path: 'checkout.spec.ts',
          describe_hierarchy: ['Checkout'],
          test_title: 'webkit flake',
          canonical_name: 'Checkout > webkit flake',
          variant_key: 'webkit',
          current_state: 'QUARANTINED',
          enforcement_mode: 'skip' as const,
        },
      ],
    },
    excludedWildcard: [],
  };

  const emitted = synthesizeSkippedObservations(plan, ['chromium', 'webkit'], []);
  assert.equal(emitted.length, 1);
  assert.equal(emitted[0].raw_outcome, 'skipped_by_manifest');
  assert.equal(emitted[0].variant, 'webkit');

  // Shard 2 of 3 does not duplicate skipped_by_manifest.
  assert.equal(
    synthesizeSkippedObservations(plan, ['webkit'], [], { shardCurrent: 2, shardTotal: 3 }).length,
    0,
  );
  // Custom --grep or positional file filter suppresses synthesis.
  assert.equal(
    synthesizeSkippedObservations(plan, ['webkit'], [], { hasCustomGrep: true }).length,
    0,
  );
  assert.equal(hasNarrowingCliArgs(['node', 'playwright', 'test', 'tests/only.spec.ts']), true);
  assert.equal(hasNarrowingCliArgs(['node', 'playwright', 'test', '--project', 'webkit']), false);
});

test('withQuarantineSkip fetches live manifest synchronously and fails open on outage', async () => {
  // Spawn stub HTTP server in a separate OS process so execFileSync inside withQuarantineSkip
  // does not block the stub server's own Node.js event loop.
  const serverScript = `
    const http = require('node:http');
    const srv = http.createServer((req, res) => {
      if (req.url === '/api/v1/repos/repo-sync/quarantine-manifest?mode=skip' && req.headers.authorization === 'Bearer qtk_live_test') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          repo_id: 'repo-sync',
          repo_github_full_name: 'acme/sync',
          manifest_version: 'mv1_live_sync',
          generated_at: '2026-12-24T00:00:00Z',
          items: [{
            quarantine_record_id: 'qr-1',
            test_spec_id: 'sp-1',
            test_key: 'tk-1',
            suite: 'default',
            file_path: 'a.spec.ts',
            describe_hierarchy: [],
            test_title: 'skipped test',
            canonical_name: 'skipped test',
            variant_key: 'chromium',
            current_state: 'QUARANTINED',
            enforcement_mode: 'skip',
          }],
        }));
        return;
      }
      res.writeHead(500);
      res.end('server error');
    });
    srv.listen(0, '127.0.0.1', () => {
      process.stdout.write(String(srv.address().port) + '\\n');
    });
  `;
  const child = spawn(process.execPath, ['-e', serverScript], { stdio: ['ignore', 'pipe', 'pipe'] });
  const port = await new Promise<string>((resolve, reject) => {
    child.once('error', reject);
    child.stdout.once('data', (chunk: Buffer) => resolve(chunk.toString('utf8').trim()));
  });
  const serverUrl = `http://127.0.0.1:${port}`;

  try {
    const baseCfg: PlaywrightConfigLike = {
      projects: [{ name: 'chromium' }],
      reporter: [['@quarantine/playwright-reporter', {}]],
    };
    const cfg = withQuarantineSkip(baseCfg, {
      apiUrl: serverUrl,
      apiKey: 'qtk_live_test',
      repoId: 'repo-sync',
      allowInsecureLoopback: true,
    });
    assert.ok(cfg.projects?.[0]?.grepInvert instanceof RegExp);
    assert.equal(cfg.projects[0].grepInvert.test('a.spec.ts skipped test'), true);

    // Fail-open when server returns 500.
    const warnings: string[] = [];
    const fallbackInput: PlaywrightConfigLike = { projects: [{ name: 'chromium' }] };
    const fallbackCfg = withQuarantineSkip(fallbackInput, {
      apiUrl: serverUrl,
      apiKey: 'qtk_live_test',
      repoId: 'unknown-500-repo',
      allowInsecureLoopback: true,
      warnStream: { write: (s) => warnings.push(s) },
    });
    assert.equal(fallbackCfg.projects?.[0]?.grepInvert, undefined);
    assert.ok(warnings.some((w) => w.includes('fail-open') && w.includes('HTTP 500')));
  } finally {
    child.kill('SIGTERM');
  }
});

test('QuarantinePlaywrightReporter uploads failure trace/screenshot only for failed specs, formats muted output, and obeys ci_verdict', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-reporter-unit-'));
  const failTracePath = path.join(tmpDir, 'trace.zip');
  const passTracePath = path.join(tmpDir, 'pass-trace.zip');
  await fs.writeFile(failTracePath, Buffer.from('PK\x03\x04failure-trace-bytes'));
  await fs.writeFile(passTracePath, Buffer.from('PK\x03\x04passing-trace-bytes'));

  const uploadedToS3 = new Map<string, { body: Buffer; contentType: string }>();
  let capturedIngest: IngestRunRequest | null = null;
  let presignCount = 0;

  const s3Stub = await startLocalServer(async (req, res) => {
    const body = await readBody(req);
    uploadedToS3.set(req.url ?? '', {
      body,
      contentType: String(req.headers['content-type'] ?? ''),
    });
    res.writeHead(200);
    res.end();
  });

  const apiStub = await startLocalServer(async (req, res) => {
    const raw = (await readBody(req)).toString('utf8');
    if (req.method === 'POST' && req.url === '/api/v1/artifacts/presign') {
      presignCount++;
      const payload = JSON.parse(raw) as {
        repo_id: string;
        name: string;
        filename: string;
        content_type: string;
        size_bytes: number;
      };
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          artifact_id: `00000000-0000-0000-0000-00000000000${presignCount}`,
          repo_id: payload.repo_id,
          object_key: `orgs/org1/repos/${payload.repo_id}/runs/pending/${payload.filename}`,
          name: payload.name,
          filename: payload.filename,
          content_type: payload.content_type,
          size_bytes: payload.size_bytes,
          upload: {
            method: 'PUT',
            url: `${s3Stub.url}/bucket/orgs/org1/${payload.filename}`,
            headers: {
              'Content-Type': payload.content_type,
              'Content-Length': String(payload.size_bytes),
            },
            expires_at: '2026-12-24T23:59:59Z',
          },
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/api/v1/ingest/runs') {
      capturedIngest = JSON.parse(raw) as IngestRunRequest;
      const resp: IngestRunResponse = {
        run_id: 'run-123',
        repo_id: capturedIngest.repo_id,
        repo_github_full_name: 'acme/web',
        ci_verdict: 'pass',
        manifest_version: capturedIngest.manifest_version ?? null,
        policy_overrides_active: { non_default_keys: ['sla_days'], config_revision: 'repo-db' },
        summary: {
          total: 2,
          passed: 1,
          skipped: 0,
          skipped_by_manifest: 0,
          quarantined_known: 1,
          quarantined_drift: 0,
          unquarantined_failures: 0,
          regression_escalated_failures: 0,
          run_errors: 0,
        },
        results: [
          {
            test_spec_id: 'sp-pass',
            test_key: 'tk-pass',
            file_path: 'checkout.spec.ts',
            canonical_name: 'Checkout > healthy pass',
            variant_key: 'chromium',
            raw_outcome: 'passed',
            effective_outcome: 'PASSED',
            structural_hash: null,
            spec_state: 'HEALTHY',
          },
          {
            test_spec_id: 'sp-fail',
            test_key: 'tk-fail',
            file_path: 'checkout.spec.ts',
            canonical_name: 'Checkout > flaky payment',
            variant_key: 'chromium',
            raw_outcome: 'failed',
            effective_outcome: 'QUARANTINED_KNOWN',
            structural_hash: 'hash-1',
            spec_state: 'QUARANTINED',
          },
        ],
      };
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(resp));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  try {
    const outChunks: string[] = [];
    const reporter = new QuarantinePlaywrightReporter({
      apiUrl: apiStub.url,
      apiKey: 'qtk_live_unit',
      repoId: 'repo-unit',
      suite: 'web-e2e',
      allowInsecureLoopback: true,
      colors: false,
      writeStream: { write: (s) => outChunks.push(s) },
      warnStream: { write: () => undefined },
    });

    const mockConfig = {
      version: '1.66.1',
      rootDir: tmpDir,
      projects: [{ name: 'chromium', testDir: tmpDir }],
      grep: /.*/,
    } as unknown as FullConfig;

    reporter.onBegin(mockConfig, {} as Suite);

    const makeTest = (id: string, title: string, outcome: string): TestCase =>
      ({
        id,
        title,
        expectedStatus: 'passed',
        location: { file: path.join(tmpDir, 'checkout.spec.ts'), line: 10, column: 1 },
        tags: ['@checkout'],
        annotations: [{ type: 'owner', description: 'payments' }],
        repeatEachIndex: 0,
        titlePath: () => ['chromium', 'checkout.spec.ts', 'Checkout', title],
        outcome: () => outcome,
        parent: {
          project: () => ({ name: 'chromium', testDir: tmpDir }),
        },
      }) as unknown as TestCase;

    // Passing test with trace should NOT upload trace when uploadArtifactsFor='failed'.
    reporter.onTestEnd(makeTest('t1', 'healthy pass', 'expected'), {
      status: 'passed',
      duration: 120,
      attachments: [{ name: 'trace', contentType: 'application/zip', path: passTracePath }],
      errors: [],
    } as unknown as TestResult);

    // Failing test with trace SHOULD upload trace and attach artifact_id.
    reporter.onTestEnd(makeTest('t2', 'flaky payment', 'unexpected'), {
      status: 'failed',
      duration: 850,
      error: {
        message: "TimeoutError: waiting for locator('[data-testid=\"pay\"]')",
        stack: 'TimeoutError: ...\n    at checkout.spec.ts:15:5',
      },
      errors: [],
      attachments: [{ name: 'trace', contentType: 'application/zip', path: failTracePath }],
    } as unknown as TestResult);

    const endStatus = await reporter.onEnd({ status: 'failed' } as FullResult);

    // Authoritative server ci_verdict='pass' overrides Playwright exit status to 'passed'.
    assert.deepEqual(endStatus, { status: 'passed' });
    // Only the failing spec's trace was presigned and uploaded.
    assert.equal(presignCount, 1);
    assert.equal(uploadedToS3.size, 1);

    assert.ok(capturedIngest !== null);
    const req = capturedIngest as IngestRunRequest;
    assert.equal(req.observations.length, 2);
    const passObs = req.observations.find((o) => o.test_title === 'healthy pass')!;
    const failObs = req.observations.find((o) => o.test_title === 'flaky payment')!;
    assert.equal(passObs.artifacts, undefined);
    assert.equal(failObs.artifacts?.length, 1);
    assert.equal(failObs.artifacts?.[0].artifact_id, '00000000-0000-0000-0000-000000000001');
    assert.equal(failObs.error_type, 'TimeoutError');
    assert.equal(failObs.failed_locator, 'locator(\'[data-testid="pay"]\')');

    const rendered = outChunks.join('');
    assert.ok(rendered.includes('Quarantine Guard [PASS]'));
    assert.ok(rendered.includes('[QUARANTINED] Checkout > flaky payment [chromium]'));
    assert.ok(rendered.includes('policy overrides active (repo-db): sla_days'));
    assert.ok(rendered.includes('artifacts uploaded: 1'));
  } finally {
    await apiStub.close();
    await s3Stub.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('QuarantinePlaywrightReporter fails open on API 500 or timeout (preserves native exit code)', async () => {
  const slowOrErrorServer = await startLocalServer((_req, res) => {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'downstream unavailable' }));
  });

  try {
    const warnings: string[] = [];
    const reporter = new QuarantinePlaywrightReporter({
      apiUrl: slowOrErrorServer.url,
      apiKey: 'qtk_live_unit',
      repoId: 'repo-unit',
      allowInsecureLoopback: true,
      uploadArtifacts: false,
      timeoutMs: 1000,
      warnStream: { write: (s) => warnings.push(s) },
    });

    reporter.onBegin(
      { version: '1.66.1', rootDir: '/tmp', projects: [{ name: 'chromium', testDir: '/tmp' }] } as unknown as FullConfig,
      {} as Suite,
    );
    reporter.onTestEnd(
      {
        id: 't-fail',
        title: 'breaks',
        expectedStatus: 'passed',
        location: { file: '/tmp/a.spec.ts', line: 1, column: 1 },
        tags: [],
        annotations: [],
        repeatEachIndex: 0,
        titlePath: () => ['chromium', 'a.spec.ts', 'breaks'],
        outcome: () => 'unexpected',
        parent: { project: () => ({ name: 'chromium', testDir: '/tmp' }) },
      } as unknown as TestCase,
      { status: 'failed', duration: 10, attachments: [], errors: [] } as unknown as TestResult,
    );

    const status = await reporter.onEnd({ status: 'failed' } as FullResult);
    assert.equal(status, undefined);
    assert.ok(warnings.some((w) => w.includes('fail-open')));
  } finally {
    await slowOrErrorServer.close();
  }
});

test('formatIngestSummary separates blocking failures, drift warnings, muted quarantined failures, and skipped specs', () => {
  const rendered = formatIngestSummary(
    {
      run_id: 'r-1',
      repo_id: 'repo-1',
      repo_github_full_name: 'acme/app',
      ci_verdict: 'fail',
      manifest_version: 'mv1_999',
      policy_overrides_active: { non_default_keys: [] },
      summary: {
        total: 4,
        passed: 0,
        skipped: 0,
        skipped_by_manifest: 1,
        quarantined_known: 1,
        quarantined_drift: 1,
        unquarantined_failures: 1,
        regression_escalated_failures: 0,
        run_errors: 0,
      },
      results: [
        {
          test_spec_id: 's1',
          test_key: 'k1',
          file_path: 'a.spec.ts',
          canonical_name: 'Auth > login',
          variant_key: 'chromium',
          raw_outcome: 'failed',
          effective_outcome: 'UNQUARANTINED_FAILURE',
          structural_hash: 'h1',
          spec_state: 'HEALTHY',
        },
        {
          test_spec_id: 's2',
          test_key: 'k2',
          file_path: 'b.spec.ts',
          canonical_name: 'Checkout > pay',
          variant_key: 'chromium',
          raw_outcome: 'failed',
          effective_outcome: 'QUARANTINED_KNOWN',
          structural_hash: 'h2',
          spec_state: 'QUARANTINED',
        },
        {
          test_spec_id: 's3',
          test_key: 'k3',
          file_path: 'c.spec.ts',
          canonical_name: 'Cart > promo',
          variant_key: 'webkit',
          raw_outcome: 'failed',
          effective_outcome: 'QUARANTINED_DRIFT',
          structural_hash: 'h3',
          spec_state: 'DRIFT_DETECTED',
        },
        {
          test_spec_id: 's4',
          test_key: 'k4',
          file_path: 'd.spec.ts',
          canonical_name: 'Search > slow',
          variant_key: 'webkit',
          raw_outcome: 'skipped_by_manifest',
          effective_outcome: 'SKIPPED_BY_MANIFEST',
          structural_hash: null,
          spec_state: 'QUARANTINED',
        },
      ],
    },
    { colors: false },
  );

  assert.ok(rendered.includes('[FAIL] Auth > login [chromium]'));
  assert.ok(rendered.includes('[DRIFT] Cart > promo [webkit]'));
  assert.ok(rendered.includes('[QUARANTINED] Checkout > pay [chromium]'));
  assert.ok(rendered.includes('[SKIPPED] Search > slow [webkit]'));
  assert.ok(rendered.includes('manifest mv1_999'));
});

test('regression: applyQuarantineSkip inherits top-level config.grepInvert on projects', () => {
  const manifest: ManifestResponse = {
    repo_id: 'repo-1',
    repo_github_full_name: 'acme/web',
    manifest_version: 'mv1_top',
    generated_at: '2026-12-24T00:00:00Z',
    items: [
      {
        quarantine_record_id: 'qr-1',
        test_spec_id: 'sp-1',
        test_key: 'tk-1',
        suite: 'default',
        file_path: 'checkout.spec.ts',
        describe_hierarchy: [],
        test_title: 'flaky',
        canonical_name: 'flaky',
        variant_key: 'webkit',
        current_state: 'QUARANTINED',
        enforcement_mode: 'skip',
      },
    ],
  };

  const baseCfg: PlaywrightConfigLike = {
    grepInvert: /@manual/,
    projects: [{ name: 'chromium' }, { name: 'webkit' }],
  };
  const updated = applyQuarantineSkip(baseCfg, manifest);
  const webkitInvert = updated.projects?.[1]?.grepInvert;
  assert.ok(Array.isArray(webkitInvert) && webkitInvert.length === 2);
  assert.equal(webkitInvert[0].source, '@manual');
  assert.equal(webkitInvert[1].test('checkout.spec.ts flaky'), true);
});

test('regression: CLI --grep/-g/--grep-invert and --project filtering prevent phantom skipped_by_manifest', () => {
  assert.equal(hasNarrowingCliArgs(['node', 'pw', 'test', '--grep', '@smoke']), true);
  assert.equal(hasNarrowingCliArgs(['node', 'pw', 'test', '-g', '@smoke']), true);
  assert.equal(hasNarrowingCliArgs(['node', 'pw', 'test', '--grep=@smoke']), true);
  assert.equal(hasNarrowingCliArgs(['node', 'pw', 'test', '--grep-invert', '@slow']), true);
  assert.equal(hasNarrowingCliArgs(['node', 'pw', 'test', '--grep-invert=@slow']), true);
  assert.deepEqual(
    extractCliProjects(['node', 'pw', 'test', '--project', 'chromium', '--project=firefox']),
    ['chromium', 'firefox'],
  );
  assert.deepEqual(
    extractCliProjects(['node', 'pw', 'test', '--project', 'chromium', 'tests/a.spec.ts']),
    ['chromium'],
  );
});

test('regression: artifact upload circuit-breaks on 503, rejects symlinks, and never leaks raw S3 error bodies', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-cb-'));
  const file1 = path.join(tmpDir, 't1.zip');
  const file2 = path.join(tmpDir, 't2.zip');
  const file3 = path.join(tmpDir, 't3.zip');
  const symlinkPath = path.join(tmpDir, 'link.zip');
  await fs.writeFile(file1, Buffer.from('PK\x03\x04one'));
  await fs.writeFile(file2, Buffer.from('PK\x03\x04two'));
  await fs.writeFile(file3, Buffer.from('PK\x03\x04three'));
  await fs.symlink(file1, symlinkPath);

  let presignCalls = 0;
  const api503 = await startLocalServer(async (req, res) => {
    await readBody(req);
    if (req.url === '/api/v1/artifacts/presign') {
      presignCalls++;
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ code: 'artifact_storage_unconfigured', error: 'storage disabled' }));
      return;
    }
    if (req.url === '/api/v1/ingest/runs') {
      // Malformed HTTP 200 payload missing ci_verdict -> must fail open even with consoleOutput: false!
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const s3LeakSrv = await startLocalServer(async (req, res) => {
    await readBody(req);
    res.writeHead(403, { 'Content-Type': 'application/xml' });
    res.end('<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>AKIASECRETDO_NOT_LOG</AWSAccessKeyId></Error>');
  });

  const apiS3Fail = await startLocalServer(async (req, res) => {
    const raw = (await readBody(req)).toString('utf8');
    if (req.url === '/api/v1/artifacts/presign') {
      const p = JSON.parse(raw) as { repo_id: string; name: string; filename: string; content_type: string; size_bytes: number };
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          artifact_id: '00000000-0000-0000-0000-000000000099',
          repo_id: p.repo_id,
          object_key: `orgs/o/repos/${p.repo_id}/runs/pending/${p.filename}`,
          name: p.name,
          filename: p.filename,
          content_type: p.content_type,
          size_bytes: p.size_bytes,
          upload: {
            method: 'PUT',
            url: `${s3LeakSrv.url}/bucket/key`,
            headers: { 'Content-Type': p.content_type, 'Content-Length': String(p.size_bytes) },
            expires_at: '2026-12-24T23:59:59Z',
          },
        }),
      );
      return;
    }
    res.writeHead(500);
    res.end();
  });

  try {
    // 1) Circuit breaker on 503 + malformed 200 ingest fail-open with consoleOutput: false.
    const warns1: string[] = [];
    const rep1 = new QuarantinePlaywrightReporter({
      apiUrl: api503.url,
      apiKey: 'qtk_live_cb',
      repoId: 'repo-cb',
      allowInsecureLoopback: true,
      artifactConcurrency: 1,
      consoleOutput: false,
      warnStream: { write: (s) => warns1.push(s) },
    });
    rep1.onBegin(
      { version: '1.66.1', rootDir: tmpDir, projects: [{ name: 'chromium', testDir: tmpDir }], grep: /.*/ } as unknown as FullConfig,
      {} as Suite,
    );
    rep1.onTestEnd(
      {
        id: 'cb-1',
        title: 'many artifacts',
        expectedStatus: 'passed',
        location: { file: path.join(tmpDir, 'a.spec.ts'), line: 1, column: 1 },
        tags: [],
        annotations: [],
        repeatEachIndex: 0,
        titlePath: () => ['chromium', 'a.spec.ts', 'many artifacts'],
        outcome: () => 'unexpected',
        parent: { project: () => ({ name: 'chromium', testDir: tmpDir }) },
      } as unknown as TestCase,
      {
        status: 'failed',
        duration: 10,
        errors: [],
        attachments: [
          { name: 't1', contentType: 'application/zip', path: file1 },
          { name: 't2', contentType: 'application/zip', path: file2 },
          { name: 't3', contentType: 'application/zip', path: file3 },
        ],
      } as unknown as TestResult,
    );
    const status1 = await rep1.onEnd({ status: 'failed' } as FullResult);
    assert.equal(status1, undefined, 'Malformed HTTP 200 ingest must fail open');
    assert.equal(presignCalls, 1, 'Circuit breaker must stop after first 503 instead of calling 3 times');
    assert.ok(warns1.some((w) => w.includes('aborted early')));

    // 2) Symlink rejected + raw S3 error XML never echoed to stderr.
    const warns2: string[] = [];
    const rep2 = new QuarantinePlaywrightReporter({
      apiUrl: apiS3Fail.url,
      apiKey: 'qtk_live_cb',
      repoId: 'repo-cb',
      allowInsecureLoopback: true,
      artifactConcurrency: 1,
      warnStream: { write: (s) => warns2.push(s) },
    });
    rep2.onBegin(
      { version: '1.66.1', rootDir: tmpDir, projects: [{ name: 'chromium', testDir: tmpDir }], grep: /.*/ } as unknown as FullConfig,
      {} as Suite,
    );
    rep2.onTestEnd(
      {
        id: 'cb-2',
        title: 'symlink and s3 403',
        expectedStatus: 'passed',
        location: { file: path.join(tmpDir, 'a.spec.ts'), line: 1, column: 1 },
        tags: [],
        annotations: [],
        repeatEachIndex: 0,
        titlePath: () => ['chromium', 'a.spec.ts', 'symlink and s3 403'],
        outcome: () => 'unexpected',
        parent: { project: () => ({ name: 'chromium', testDir: tmpDir }) },
      } as unknown as TestCase,
      {
        status: 'failed',
        duration: 10,
        errors: [],
        attachments: [
          { name: 'sym', contentType: 'application/zip', path: symlinkPath },
          { name: 'real', contentType: 'application/zip', path: file1 },
        ],
      } as unknown as TestResult,
    );
    await rep2.onEnd({ status: 'failed' } as FullResult);
    const combinedWarns = warns2.join('\n');
    assert.ok(combinedWarns.includes('symlinks rejected'), `Expected symlink rejection warning, got: ${combinedWarns}`);
    assert.ok(!combinedWarns.includes('AKIASECRETDO_NOT_LOG'), 'Raw S3 XML error body MUST NOT leak into CI logs');
  } finally {
    await api503.close();
    await apiS3Fail.close();
    await s3LeakSrv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('withQuarantineSkip bypasses skip manifest on QUARANTINE_SKIP_MANIFEST=false and deliberate rerun types', () => {
  const manifest: ManifestResponse = {
    repo_id: 'repo-1',
    repo_github_full_name: 'acme/web',
    manifest_version: 'mv1_bypass',
    generated_at: '2026-12-26T00:00:00Z',
    items: [
      {
        quarantine_record_id: 'qr-1',
        test_spec_id: 'sp-1',
        test_key: 'tk-1',
        suite: 'web-e2e',
        file_path: 'flaky.spec.ts',
        describe_hierarchy: ['Checkout'],
        test_title: 'flaky submit',
        canonical_name: 'Checkout > flaky submit',
        variant_key: 'chromium',
        current_state: 'QUARANTINED',
        enforcement_mode: 'skip',
      },
    ],
  };

  const baseCfg: PlaywrightConfigLike = {
    projects: [{ name: 'chromium' }],
    reporter: [['@quarantine/playwright-reporter', {}]],
  };

  const prevSkip = process.env.QUARANTINE_SKIP_MANIFEST;
  const prevRunType = process.env.QUARANTINE_RUN_TYPE;
  try {
    // 1. Explicit option skipManifest=false bypasses manifest injection.
    delete process.env.QUARANTINE_SKIP_MANIFEST;
    delete process.env.QUARANTINE_RUN_TYPE;
    const optBypassed = withQuarantineSkip(baseCfg, { manifest, suite: 'web-e2e', skipManifest: false });
    assert.equal(optBypassed.projects?.[0]?.grepInvert, undefined);

    // 2. Env QUARANTINE_SKIP_MANIFEST=false / 0 bypasses manifest injection.
    for (const val of ['false', 'FALSE', '0', 'no']) {
      process.env.QUARANTINE_SKIP_MANIFEST = val;
      const envBypassed = withQuarantineSkip(baseCfg, { manifest, suite: 'web-e2e' });
      assert.equal(envBypassed.projects?.[0]?.grepInvert, undefined, `expected bypass for QUARANTINE_SKIP_MANIFEST=${val}`);
    }
    delete process.env.QUARANTINE_SKIP_MANIFEST;

    // 3. Deliberate rerun types (quarantine_rerun, burn_in, diagnose) MUST execute quarantined specs.
    for (const rt of ['quarantine_rerun', 'burn_in', 'diagnose']) {
      process.env.QUARANTINE_RUN_TYPE = rt;
      const rerunBypassed = withQuarantineSkip(baseCfg, { manifest, suite: 'web-e2e' });
      assert.equal(rerunBypassed.projects?.[0]?.grepInvert, undefined, `expected bypass for QUARANTINE_RUN_TYPE=${rt}`);
    }

    // 4. Normal CI run still applies discovery-time skip exclusion.
    process.env.QUARANTINE_RUN_TYPE = 'ci';
    const applied = withQuarantineSkip(baseCfg, { manifest, suite: 'web-e2e' });
    assert.ok(applied.projects?.[0]?.grepInvert instanceof RegExp);
  } finally {
    if (prevSkip === undefined) delete process.env.QUARANTINE_SKIP_MANIFEST;
    else process.env.QUARANTINE_SKIP_MANIFEST = prevSkip;
    if (prevRunType === undefined) delete process.env.QUARANTINE_RUN_TYPE;
    else process.env.QUARANTINE_RUN_TYPE = prevRunType;
  }
});

test('QuarantinePlaywrightReporter auto-detects pr_number from GITHUB_REF when QUARANTINE_PR_NUMBER is unset', async () => {
  const capturedPRs: Array<number | undefined> = [];
  const apiStub = await startLocalServer(async (req, res) => {
    const raw = (await readBody(req)).toString('utf8');
    if (req.url === '/api/v1/ingest/runs') {
      const parsed = JSON.parse(raw) as IngestRunRequest;
      capturedPRs.push(parsed.pr_number);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          run_id: 'run-pr-detect',
          repo_id: parsed.repo_id,
          repo_github_full_name: 'acme/web',
          ci_verdict: 'pass',
          manifest_version: null,
          policy_overrides_active: { non_default_keys: [] },
          summary: {
            total: 1,
            passed: 1,
            skipped: 0,
            skipped_by_manifest: 0,
            quarantined_known: 0,
            quarantined_drift: 0,
            unquarantined_failures: 0,
            regression_escalated_failures: 0,
            run_errors: 0,
          },
          results: [],
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const runOnce = async () => {
    const reporter = new QuarantinePlaywrightReporter({
      apiUrl: apiStub.url,
      apiKey: 'qtk_live_pr_detect',
      repoId: 'repo-1',
      allowInsecureLoopback: true,
      uploadArtifacts: false,
      consoleOutput: false,
    });
    reporter.onBegin(
      { version: '1.66.1', rootDir: '/tmp', projects: [{ name: 'chromium', testDir: '/tmp' }], grep: /.*/ } as unknown as FullConfig,
      {} as Suite,
    );
    reporter.onTestEnd(
      {
        id: 't-pr-1',
        title: 'passes',
        expectedStatus: 'passed',
        location: { file: '/tmp/a.spec.ts', line: 1, column: 1 },
        tags: [],
        annotations: [],
        repeatEachIndex: 0,
        titlePath: () => ['chromium', 'a.spec.ts', 'passes'],
        outcome: () => 'expected',
        parent: { project: () => ({ name: 'chromium', testDir: '/tmp' }) },
      } as unknown as TestCase,
      { status: 'passed', duration: 10, attachments: [], errors: [] } as unknown as TestResult,
    );
    await reporter.onEnd({ status: 'passed' } as FullResult);
  };

  const prevPR = process.env.QUARANTINE_PR_NUMBER;
  const prevRef = process.env.GITHUB_REF;
  try {
    // 1. Detects PR number from GITHUB_REF=refs/pull/42/merge.
    delete process.env.QUARANTINE_PR_NUMBER;
    process.env.GITHUB_REF = 'refs/pull/42/merge';
    await runOnce();

    // 2. Explicit QUARANTINE_PR_NUMBER takes precedence over GITHUB_REF.
    process.env.QUARANTINE_PR_NUMBER = '99';
    process.env.GITHUB_REF = 'refs/pull/42/merge';
    await runOnce();

    // 3. Non-PR ref (refs/heads/main) omits pr_number.
    delete process.env.QUARANTINE_PR_NUMBER;
    process.env.GITHUB_REF = 'refs/heads/main';
    await runOnce();

    assert.deepEqual(capturedPRs, [42, 99, undefined]);
  } finally {
    if (prevPR === undefined) delete process.env.QUARANTINE_PR_NUMBER;
    else process.env.QUARANTINE_PR_NUMBER = prevPR;
    if (prevRef === undefined) delete process.env.GITHUB_REF;
    else process.env.GITHUB_REF = prevRef;
    await apiStub.close();
  }
});
