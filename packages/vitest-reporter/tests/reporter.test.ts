import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';

import {
  QuarantineAPIClient,
  QuarantineVitestReporter,
  applyQuarantineSkip,
  attachQuarantineArtifact,
  buildVitestNegativeTestNamePattern,
  buildVitestSpecPattern,
  extractVitestErrorType,
  formatIngestSummary,
  matchesSkipPlan,
  resolveUploadableContentType,
  stripAnsi,
  validateEndpointUrl,
  withQuarantineSkip,
} from '../src/index.js';
import type {
  IngestRunResponse,
  ManifestResponse,
  QuarantineVitestReporterOptions,
  VitestConfigLike,
} from '../src/index.js';

function startHttpServer(
  handler: http.RequestListener,
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('unexpected server address'));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((res, rej) => srv.close((e) => (e ? rej(e) : res()))),
      });
    });
  });
}

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function makeFakeTestCase(opts: {
  id: string;
  moduleId: string;
  suites?: string[];
  name: string;
  projectName?: string;
  state: 'passed' | 'failed' | 'skipped';
  duration?: number;
  retryCount?: number;
  flaky?: boolean;
  errors?: Array<{ name?: string; message?: string; stack?: string }>;
  annotations?: Array<{
    type: string;
    message: string;
    attachment?: { path?: string; body?: string | Uint8Array; contentType?: string };
  }>;
  meta?: Record<string, unknown>;
}) {
  const mod = {
    type: 'module' as const,
    moduleId: opts.moduleId,
    children: { allTests: () => [] },
    errors: () => [],
  };
  let parent: Record<string, unknown> = mod;
  for (const s of opts.suites ?? []) {
    parent = {
      type: 'suite',
      name: s,
      parent,
    };
  }
  return {
    type: 'test',
    id: opts.id,
    name: opts.name,
    module: mod,
    parent,
    project: { name: opts.projectName ?? '' },
    result: () =>
      opts.state === 'failed'
        ? { state: 'failed', errors: opts.errors ?? [] }
        : { state: opts.state, errors: undefined },
    diagnostic: () => ({
      duration: opts.duration ?? 15,
      retryCount: opts.retryCount ?? 0,
      flaky: Boolean(opts.flaky),
    }),
    annotations: () => opts.annotations ?? [],
    meta: () => opts.meta ?? {},
  };
}

describe('@quarantine/vitest-reporter transport & security invariants', () => {
  it('enforces HTTPS-only and blocks non-loopback HTTP and embedded creds (Invariant #23)', () => {
    assert.equal(validateEndpointUrl('https://api.quarantine.example').protocol, 'https:');
    assert.throws(() => validateEndpointUrl('http://api.quarantine.example', true), /non-HTTPS/);
    assert.throws(() => validateEndpointUrl('http://127.0.0.1:8080', false), /non-HTTPS/);
    assert.equal(validateEndpointUrl('http://127.0.0.1:8080', true).hostname, '127.0.0.1');
    assert.equal(validateEndpointUrl('http://localhost:8080', true).hostname, 'localhost');
    assert.equal(validateEndpointUrl('http://[::1]:8080', true).hostname, '[::1]');
    assert.throws(() => validateEndpointUrl('https://user:pass@api.quarantine.example'), /credentials/);
    assert.throws(() => validateEndpointUrl('https://api.quarantine.example?x=1'), /query/);
    assert.throws(() => validateEndpointUrl('https://api.quarantine.example#frag'), /fragment/);
    // Presigned upload URLs may include SigV4 query parameters (allowQuery=true) but never fragments.
    assert.equal(
      validateEndpointUrl('https://s3.example.com/obj?X-Amz-Signature=abc', false, true).hostname,
      's3.example.com',
    );
    assert.throws(
      () => validateEndpointUrl('https://s3.example.com/obj?X-Amz-Signature=abc#frag', false, true),
      /fragment/,
    );
  });

  it('blocks HTTP 302 redirects before forwarding Bearer secrets (Invariant #23)', async () => {
    const redirectSrv = await startHttpServer((_req, res) => {
      res.writeHead(302, { Location: 'https://evil.example/steal' });
      res.end();
    });
    try {
      const client = new QuarantineAPIClient({
        apiUrl: redirectSrv.url,
        apiKey: 'qtk_live_secret',
        allowInsecureLoopback: true,
      });
      await assert.rejects(() => client.fetchSkipManifest('repo-1'));
    } finally {
      await redirectSrv.close();
    }
  });

  it('rejects XSS-capable artifact MIME types and allows safe logs/screenshots/traces', () => {
    assert.equal(resolveUploadableContentType('text/html', 'report.html'), null);
    assert.equal(resolveUploadableContentType('image/svg+xml', 'icon.svg'), null);
    assert.equal(resolveUploadableContentType('application/javascript', 'a.js'), null);
    assert.equal(resolveUploadableContentType('image/png', 'fail.png'), 'image/png');
    assert.equal(resolveUploadableContentType(undefined, 'error-context.md'), 'text/markdown');
    assert.equal(resolveUploadableContentType(undefined, 'trace.zip'), 'application/zip');
    assert.equal(resolveUploadableContentType(undefined, 'stderr.log'), 'text/plain');
  });

  it('rejects symlinked artifacts via lstat', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-vt-sym-'));
    try {
      const target = path.join(tmp, 'real.log');
      const link = path.join(tmp, 'link.log');
      await fs.writeFile(target, 'secret');
      await fs.symlink(target, link);

      const client = new QuarantineAPIClient({
        apiUrl: 'https://api.quarantine.example',
        apiKey: 'qtk_live_test',
      });
      await assert.rejects(
        () =>
          client.uploadLocalArtifact({
            repoId: 'repo-1',
            name: 'log',
            filePath: link,
            contentType: 'text/plain',
            maxSizeBytes: 1024,
          }),
        /symlinks rejected/i,
      );
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });
});

describe('@quarantine/vitest-reporter discovery-time skip manifest', () => {
  const sampleManifest: ManifestResponse = {
    repo_id: 'repo-1',
    repo_github_full_name: 'acme/web',
    manifest_version: 'mv1_vitest_01',
    generated_at: '2027-01-01T00:00:00Z',
    items: [
      {
        quarantine_record_id: 'qr-1',
        test_spec_id: 'spec-1',
        test_key: 'tk-1',
        suite: 'vitest-unit',
        file_path: 'src/checkout.test.ts',
        describe_hierarchy: ['Checkout'],
        test_title: 'submits payment ($10) [retry]',
        canonical_name: 'Checkout > submits payment ($10) [retry]',
        variant_key: 'jsdom',
        current_state: 'QUARANTINED',
        enforcement_mode: 'skip',
      },
      {
        quarantine_record_id: 'qr-2',
        test_spec_id: 'spec-2',
        test_key: 'tk-2',
        suite: 'vitest-unit',
        file_path: 'src/billing.test.ts',
        describe_hierarchy: ['Billing'],
        test_title: 'soft fail stays running',
        canonical_name: 'Billing > soft fail stays running',
        variant_key: '*',
        current_state: 'QUARANTINED',
        enforcement_mode: 'soft_fail',
      },
    ],
  };

  it('matches exact file_path + describe + test_title with metacharacters and does not collide across files', () => {
    const pat = buildVitestSpecPattern(sampleManifest.items[0]);
    assert.ok(pat.length > 0);
    const rx = buildVitestNegativeTestNamePattern([sampleManifest.items[0]]);
    assert.ok(rx);

    assert.equal(rx.test('src/checkout.test.ts Checkout submits payment ($10) [retry]'), false);
    assert.equal(rx.test(' src/checkout.test.ts Checkout submits payment ($10) [retry]'), false);
    // Different file with identical describe + test title MUST NOT be excluded!
    assert.equal(rx.test('src/other.test.ts Checkout submits payment ($10) [retry]'), true);
    // Sibling test in same file MUST NOT be excluded!
    assert.equal(rx.test('src/checkout.test.ts Checkout renders receipt'), true);
  });

  it('composes negative lookahead with existing user testNamePattern', () => {
    const rx = buildVitestNegativeTestNamePattern([sampleManifest.items[0]], /Checkout/);
    assert.ok(rx);
    assert.equal(rx.test('src/checkout.test.ts Checkout submits payment ($10) [retry]'), false);
    assert.equal(rx.test('src/checkout.test.ts Checkout renders receipt'), true);
    assert.equal(rx.test('src/checkout.test.ts Unrelated renders receipt'), false);
  });

  it('applies per-project skip exclusions and injects skipPlan into reporter options', () => {
    const out = applyQuarantineSkip(
      {
        test: {
          reporters: [['@quarantine/vitest-reporter', { suite: 'vitest-unit' }]],
          projects: [
            { test: { name: 'jsdom' } },
            { test: { name: 'node' } },
          ],
        },
      },
      sampleManifest,
      { suite: 'vitest-unit' },
    );

    const jsdomProj = out.test?.projects?.[0] as { test?: { runner?: string; env?: Record<string, string> } };
    const nodeProj = out.test?.projects?.[1] as { test?: { runner?: string; env?: Record<string, string> } };
    assert.ok(jsdomProj.test?.runner?.endsWith('runner.js'));
    assert.ok(jsdomProj.test?.env?.__QP_VITEST_SKIP_PLAN);
    assert.equal(nodeProj.test?.runner, undefined);

    const reporterTuple = (out.test?.reporters as Array<[string, Record<string, unknown>]>)[0];
    const skipPlan = reporterTuple[1].skipPlan as { manifestVersion: string };
    assert.equal(skipPlan.manifestVersion, 'mv1_vitest_01');
    assert.equal(
      matchesSkipPlan(reporterTuple[1].skipPlan as never, {
        suite: 'vitest-unit',
        filePath: 'src/checkout.test.ts',
        describeHierarchy: ['Checkout'],
        testTitle: 'submits payment ($10) [retry]',
        variant: 'jsdom',
      }),
      true,
    );
    assert.equal(
      matchesSkipPlan(reporterTuple[1].skipPlan as never, {
        suite: 'vitest-unit',
        filePath: 'src/checkout.test.ts',
        describeHierarchy: ['Checkout'],
        testTitle: 'submits payment ($10) [retry]',
        variant: 'node',
      }),
      false,
    );

    // Delimiter collision guard: describe("A") > test("B > C") MUST NOT match describe("A", "B") > test("C")
    const delimPlan = {
      manifestVersion: 'mv1_delim',
      suite: 'vitest-unit',
      excludedByProject: {},
      excludedWildcard: [
        {
          quarantine_record_id: 'qr-d',
          test_spec_id: 'spec-d',
          test_key: 'tk-d',
          suite: 'vitest-unit',
          file_path: 'src/delim.test.ts',
          describe_hierarchy: ['A', 'B'],
          test_title: 'C',
          canonical_name: 'A > B > C',
          variant_key: '*',
          current_state: 'QUARANTINED',
          enforcement_mode: 'skip' as const,
        },
      ],
    };
    assert.equal(
      matchesSkipPlan(delimPlan, {
        suite: 'vitest-unit',
        filePath: 'src/delim.test.ts',
        describeHierarchy: ['A'],
        testTitle: 'B > C',
        variant: '',
      }),
      false,
    );

    // Third-party reporters containing "vitest-reporter" MUST NOT receive injected skipPlan.
    const thirdParty = applyQuarantineSkip(
      {
        test: {
          name: 'jsdom',
          reporters: [['allure-vitest-reporter', { outputDir: 'allure' }]],
        },
      },
      sampleManifest,
      { suite: 'vitest-unit' },
    );
    const thirdTuple = (thirdParty.test?.reporters as Array<[string, Record<string, unknown>]>)[0];
    assert.equal(thirdTuple[1].skipPlan, undefined);

    // Typed QuarantineVitestReporterOptions tuples & class instances MUST typecheck cleanly.
    const typedOpts: QuarantineVitestReporterOptions = { suite: 'vitest-unit' };
    const instance = new QuarantineVitestReporter(typedOpts);
    const typedCfg: VitestConfigLike = {
      root: '/repo',
      test: {
        name: 'jsdom',
        reporters: [['@quarantine/vitest-reporter', typedOpts], instance],
      },
    };
    const withTyped = withQuarantineSkip(typedCfg, {
      manifest: sampleManifest,
      suite: 'vitest-unit',
    });
    assert.ok(withTyped.test?.runner);

    // String projects (e.g. 'packages/*/vitest.config.ts') MUST emit a warning and NOT falsely report runnerWired=true.
    let warnBuf = '';
    const stringProjects = applyQuarantineSkip(
      {
        test: {
          reporters: [['@quarantine/vitest-reporter', { suite: 'vitest-unit' }]],
          projects: ['packages/*/vitest.config.ts'],
        },
      },
      sampleManifest,
      { suite: 'vitest-unit', warnStream: { write: (c) => (warnBuf += c) } },
    );
    assert.match(warnBuf, /string config path\/glob/);
    const strRepTuple = (
      stringProjects.test?.reporters as Array<[string, Record<string, unknown>]>
    )[0];
    assert.equal(strRepTuple[1].skipPlan, undefined);
  });

  it('enforces one shared deadline across presign + PUT upload', async () => {
    const slowS3 = await startHttpServer(async (req, res) => {
      await readBody(req);
      setTimeout(() => {
        res.writeHead(200);
        res.end();
      }, 150);
    });
    const slowPresignApi = await startHttpServer(async (req, res) => {
      await readBody(req);
      setTimeout(() => {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            artifact_id: 'art-budget',
            repo_id: 'repo-1',
            object_key: 'orgs/o/repos/r/runs/pending/art-budget/a.log',
            name: 'a',
            filename: 'a.log',
            content_type: 'text/plain',
            size_bytes: 4,
            upload: {
              method: 'PUT',
              url: `${slowS3.url}/a.log`,
              headers: { 'Content-Type': 'text/plain' },
              expires_at: '2027-01-01T01:00:00Z',
            },
          }),
        );
      }, 140);
    });
    try {
      const client = new QuarantineAPIClient({
        apiUrl: slowPresignApi.url,
        apiKey: 'qtk_live_test',
        allowInsecureLoopback: true,
      });
      await assert.rejects(() =>
        client.uploadMemoryArtifact({
          repoId: 'repo-1',
          name: 'a',
          filename: 'a.log',
          contentType: 'text/plain',
          bytes: Buffer.from('test'),
          maxSizeBytes: 1024,
          timeoutMs: 200,
        }),
      );
    } finally {
      await slowPresignApi.close();
      await slowS3.close();
    }
  });

  it('bypasses skip manifest during burn_in / quarantine_rerun / diagnose runs', () => {
    const cfg: VitestConfigLike = { test: { name: 'jsdom' } };
    const out = withQuarantineSkip(cfg, {
      manifest: sampleManifest,
      suite: 'vitest-unit',
      runType: 'burn_in',
    });
    assert.equal(out.test?.runner, undefined);
  });
});

describe('@quarantine/vitest-reporter end-to-end reporter lifecycle & fail-open', () => {
  it('uploads failure artifacts, reports skipped_by_manifest, obeys ci_verdict=pass, and formats muted output', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'qp-vt-rep-'));
    const failLog = path.join(tmp, 'failure.log');
    const passLog = path.join(tmp, 'pass.log');
    await fs.writeFile(failLog, 'failure details here');
    await fs.writeFile(passLog, 'passing details must not upload');

    const uploadedKeys: string[] = [];
    let capturedIngest: Record<string, unknown> | null = null;

    const s3Srv = await startHttpServer(async (req, res) => {
      await readBody(req);
      uploadedKeys.push(req.url ?? '');
      res.writeHead(200);
      res.end();
    });

    let seq = 0;
    const apiSrv = await startHttpServer(async (req, res) => {
      const raw = (await readBody(req)).toString('utf8');
      if (req.method === 'POST' && req.url === '/api/v1/artifacts/presign') {
        seq++;
        const p = JSON.parse(raw);
        const key = `orgs/org-1/repos/repo-1/runs/pending/art-${seq}/${p.filename}`;
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            artifact_id: `10000000-0000-0000-0000-00000000000${seq}`,
            repo_id: p.repo_id,
            object_key: key,
            name: p.name,
            filename: p.filename,
            content_type: p.content_type,
            size_bytes: p.size_bytes,
            upload: {
              method: 'PUT',
              url: `${s3Srv.url}/${key}`,
              headers: { 'Content-Type': p.content_type },
              expires_at: '2027-01-01T01:00:00Z',
            },
          }),
        );
        return;
      }

      if (req.method === 'POST' && req.url === '/api/v1/ingest/runs') {
        capturedIngest = JSON.parse(raw);
        const resp: IngestRunResponse = {
          run_id: 'run-vt-1',
          repo_id: 'repo-1',
          repo_github_full_name: 'acme/web',
          ci_verdict: 'pass',
          pending_approvals_count: 2,
          manifest_version: 'mv1_vitest_01',
          policy_overrides_active: { non_default_keys: ['burn_in_runs'] },
          summary: {
            total: 3,
            passed: 1,
            skipped: 0,
            skipped_by_manifest: 1,
            quarantined_known: 1,
            quarantined_drift: 0,
            unquarantined_failures: 0,
            regression_escalated_failures: 0,
            run_errors: 0,
          },
          results: [
            {
              test_spec_id: 's1',
              test_key: 'k1',
              file_path: 'src/checkout.test.ts',
              canonical_name: 'Checkout > healthy pass',
              variant_key: 'jsdom',
              raw_outcome: 'passed',
              effective_outcome: 'PASSED',
              structural_hash: null,
              spec_state: 'HEALTHY',
            },
            {
              test_spec_id: 's2',
              test_key: 'k2',
              file_path: 'src/checkout.test.ts',
              canonical_name: 'Checkout > flaky payment',
              variant_key: 'jsdom',
              raw_outcome: 'failed',
              effective_outcome: 'QUARANTINED_KNOWN',
              structural_hash: 'h1',
              spec_state: 'QUARANTINED',
            },
            {
              test_spec_id: 's3',
              test_key: 'k3',
              file_path: 'src/checkout.test.ts',
              canonical_name: 'Checkout > skipped spec',
              variant_key: 'jsdom',
              raw_outcome: 'skipped_by_manifest',
              effective_outcome: 'SKIPPED_BY_MANIFEST',
              structural_hash: null,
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
      let stdoutBuf = '';
      let stderrBuf = '';
      let exitCodeSet: number | undefined;

      const reporter = new QuarantineVitestReporter({
        apiUrl: apiSrv.url,
        apiKey: 'qtk_live_test',
        repoId: 'repo-1',
        suite: 'vitest-unit',
        variant: 'fallback-variant',
        allowInsecureLoopback: true,
        colors: false,
        skipPlan: {
          manifestVersion: 'mv1_vitest_01',
          suite: 'vitest-unit',
          runnerWired: true,
          excludedByProject: {
            jsdom: [
              {
                quarantine_record_id: 'qr-skip',
                test_spec_id: 's3',
                test_key: 'k3',
                suite: 'vitest-unit',
                file_path: 'src/checkout.test.ts',
                describe_hierarchy: ['Checkout'],
                test_title: 'skipped spec',
                canonical_name: 'Checkout > skipped spec',
                variant_key: 'jsdom',
                current_state: 'QUARANTINED',
                enforcement_mode: 'skip',
              },
            ],
          },
          excludedWildcard: [],
        },
        writeStream: { write: (c) => (stdoutBuf += c) },
        warnStream: { write: (c) => (stderrBuf += c) },
        setExitCode: (code) => {
          exitCodeSet = code;
        },
      });

      reporter.onInit({ version: '3.2.7', config: { root: '/repo' } } as never);

      const passMeta: Record<string, unknown> = {};
      attachQuarantineArtifact({ meta: passMeta }, { name: 'pass-log', path: passLog });
      reporter.onTestCaseResult(
        makeFakeTestCase({
          id: 't1',
          moduleId: '/repo/src/checkout.test.ts',
          suites: ['Checkout'],
          name: 'healthy pass',
          projectName: 'jsdom',
          state: 'passed',
          meta: passMeta,
        }) as never,
      );

      const failMeta: Record<string, unknown> = {};
      attachQuarantineArtifact(
        { meta: failMeta },
        { name: 'failure-log', path: failLog, filename: 'custom-failure.log' },
      );
      reporter.onTestCaseResult(
        makeFakeTestCase({
          id: 't2',
          moduleId: '/repo/src/checkout.test.ts',
          suites: ['Checkout'],
          name: 'flaky payment',
          projectName: 'jsdom',
          state: 'failed',
          errors: [
            {
              name: 'AssertionError',
              message: 'expected 503 to be 200',
              stack: 'AssertionError: expected 503 to be 200\n    at /repo/src/checkout.test.ts:44:12',
            },
          ],
          annotations: [
            {
              type: 'dom-snapshot',
              message: 'error-context',
              attachment: {
                body: '# DOM Snapshot\n<button>Pay</button>',
                contentType: 'text/markdown',
              },
            },
          ],
          meta: failMeta,
        }) as never,
      );

      reporter.onTestCaseResult(
        makeFakeTestCase({
          id: 't3',
          moduleId: '/repo/src/checkout.test.ts',
          suites: ['Checkout'],
          name: 'skipped spec',
          projectName: 'jsdom',
          state: 'skipped',
          meta: { __quarantineSkippedByManifest: true },
        }) as never,
      );

      // Developer manual `test.skip(...)` without runner meta flag MUST stay generic `skipped`,
      // never misclassified as `skipped_by_manifest`.
      reporter.onTestCaseResult(
        makeFakeTestCase({
          id: 't4',
          moduleId: '/repo/src/checkout.test.ts',
          suites: ['Checkout'],
          name: 'manual dev skip',
          projectName: '',
          state: 'skipped',
        }) as never,
      );

      const nestedSuiteMod = {
        type: 'module',
        moduleId: '/repo/src/checkout.test.ts',
        errors: () => [],
        children: {
          allTests: () => [],
          allSuites: () => [
            {
              name: 'Checkout',
              errors: () => [{ message: 'beforeAll hook exploded', stack: 'Error: beforeAll' }],
            },
          ],
        },
      };

      await reporter.onTestRunEnd([nestedSuiteMod as never], [], 'failed');

      assert.equal(stderrBuf, '');
      assert.equal(exitCodeSet, 0, 'Must override native failed exit to 0 on ci_verdict=pass');
      assert.equal(uploadedKeys.length, 2, 'Only failing test artifacts should upload (file + inline annotation)');
      assert.ok(
        uploadedKeys.some((k) => k.endsWith('/custom-failure.log')),
        `Expected custom filename on uploaded file artifact, got ${JSON.stringify(uploadedKeys)}`,
      );
      assert.ok(stdoutBuf.includes('[QUARANTINED] Checkout > flaky payment [jsdom]'));
      assert.ok(stdoutBuf.includes('[SKIPPED] Checkout > skipped spec [jsdom]'));
      assert.ok(stdoutBuf.includes('pending human approvals: 2'));

      assert.ok(capturedIngest);
      const runErrs = (capturedIngest as { run_errors?: Array<{ message: string }> }).run_errors;
      assert.equal(runErrs?.length, 1);
      assert.equal(runErrs?.[0].message, 'beforeAll hook exploded');
      const obs = (capturedIngest as { observations: Array<Record<string, unknown>> }).observations;
      assert.equal(obs.length, 4);
      assert.equal(obs[2].raw_outcome, 'skipped_by_manifest');
      assert.equal(obs[3].raw_outcome, 'skipped', 'Manual dev skip must remain skipped, not skipped_by_manifest');
      assert.equal(obs[3].variant, 'fallback-variant', 'Empty project name must fall through to options.variant');
      assert.equal((capturedIngest as { manifest_version?: string }).manifest_version, 'mv1_vitest_01');
      assert.equal((obs[1].artifacts as unknown[]).length, 2);
      assert.equal(obs[0].artifacts, undefined, 'Passing test must not attach uploaded artifacts');
    } finally {
      await apiSrv.close();
      await s3Srv.close();
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('fails open on 503 outage without touching native exit code (Invariant #11)', async () => {
    const apiSrv = await startHttpServer((_req, res) => {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'service unavailable' }));
    });

    try {
      let stderrBuf = '';
      let exitCodeCalled = false;

      const reporter = new QuarantineVitestReporter({
        apiUrl: apiSrv.url,
        apiKey: 'qtk_live_test',
        repoId: 'repo-1',
        allowInsecureLoopback: true,
        warnStream: { write: (c) => (stderrBuf += c) },
        setExitCode: () => {
          exitCodeCalled = true;
        },
      });
      reporter.onInit({ version: '3.2.7', config: { root: '/repo' } } as never);
      reporter.onTestCaseResult(
        makeFakeTestCase({
          id: 't1',
          moduleId: '/repo/src/a.test.ts',
          name: 'fails',
          state: 'failed',
        }) as never,
      );

      await reporter.onTestRunEnd([], [], 'failed');

      assert.equal(exitCodeCalled, false, 'Fail-open MUST NOT modify process.exitCode');
      assert.match(stderrBuf, /fail-open/);
    } finally {
      await apiSrv.close();
    }
  });

  it('strips ANSI sequences from formatter output and extracts error types cleanly', () => {
    assert.equal(stripAnsi('\x1b[31mboom\x1b[0m \x1b]8;;https://x\x07link\x1b]8;;\x07'), 'boom link');
    assert.equal(extractVitestErrorType('', 'Test timed out in 5000ms.', ''), 'TimeoutError');
    const summary = formatIngestSummary({
      run_id: 'r1',
      repo_id: 'repo-1',
      repo_github_full_name: 'acme/web',
      ci_verdict: 'fail',
      shadow_mode: true,
      shadow_verdict: 'pass',
      manifest_version: null,
      policy_overrides_active: { non_default_keys: [] },
      summary: {
        total: 1,
        passed: 0,
        skipped: 0,
        skipped_by_manifest: 0,
        quarantined_known: 0,
        quarantined_drift: 0,
        unquarantined_failures: 1,
        regression_escalated_failures: 0,
        run_errors: 1,
      },
      results: [],
      run_errors: [{ message: '\x1b[31mSyntaxError: broken import\x1b[0m\nline 2' }],
    });
    assert.ok(summary.includes('shadow mode active'));
    assert.ok(summary.includes('[RUN ERROR] SyntaxError: broken import'));
    assert.equal(summary.includes('\x1b['), false);
  });
});
