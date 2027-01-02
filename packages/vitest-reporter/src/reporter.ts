import type { Reporter, TestCase, TestModule, TestRunEndReason, TestSuite, Vitest } from 'vitest/node';

type VitestUnhandledError = Parameters<NonNullable<Reporter['onTestRunEnd']>>[1][number];

import {
  DEFAULT_API_TIMEOUT_MS,
  DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS,
  QuarantineAPIClient,
  QuarantineAPIError,
} from './client.js';
import {
  QUARANTINE_ATTACHMENTS_META_KEY,
  defaultFilenameForArtifact,
  extractVitestErrorType,
  extractVitestLocator,
  isFailureOutcome,
  mapVitestOutcome,
  normalizeVitestFilePath,
  resolveUploadableContentType,
} from './extract.js';
import { formatIngestSummary } from './formatter.js';
import { DEFAULT_SUITE, firstNonEmpty } from './skip.js';
import type {
  AttachmentRef,
  QuarantineAttachmentInput,
  QuarantineSkipPlan,
  QuarantineVitestReporterOptions,
  RawOutcome,
  RunError,
  RunType,
  TestObservation,
} from './types.js';

const DEFAULT_MAX_ARTIFACT_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB
const DEFAULT_ARTIFACT_CONCURRENCY = 4;

interface AttachmentCandidate {
  name: string;
  contentType: string;
  filePath?: string;
  bytes?: Buffer;
  filename: string;
}

interface TrackedVitestEntry {
  key: string;
  suite: string;
  filePath: string;
  describeHierarchy: string[];
  testTitle: string;
  variant: string;
  state: string;
  flaky: boolean;
  retryCount: number;
  durationMs: number;
  errorName: string;
  errorMessage: string;
  stackTrace: string;
  skippedByRunnerManifest: boolean;
  annotations: Array<{ type: string; message: string }>;
  candidateAttachments: AttachmentCandidate[];
}

/**
 * Tier 1 Vitest Reporter (`@quarantine/vitest-reporter`).
 *
 * Strictly obeys Invariants #6, #11, & #23:
 * - Pure observation during test execution (never decides quarantine locally, zero local caches).
 * - Collects failure attachments from both Vitest's native `context.annotate()` and
 *   `attachQuarantineArtifact(ctx, ...)` and uploads them via short-lived tenant-scoped presigned
 *   S3/R2 URLs ONLY for failing specs (or `runType: 'diagnose'`).
 * - Reports raw observations + `skipped_by_manifest` + `manifest_version` to POST /api/v1/ingest/runs.
 * - Obeys authoritative `ci_verdict` by updating `process.exitCode` after Vitest evaluates native
 *   status, and formats muted `[QUARANTINED]` output for masked `soft_fail` failures.
 * - Strictly fails open (leaves Vitest's native exit code untouched) whenever the API times out
 *   (>3s), returns 5xx, is unconfigured, or returns malformed JSON.
 */
export class QuarantineVitestReporter implements Reporter {
  private readonly options: QuarantineVitestReporterOptions;
  private skipPlan?: QuarantineSkipPlan;
  private readonly tracked = new Map<string, TrackedVitestEntry>();

  private vitestVersion = '';
  private rootDir = '';

  constructor(options: QuarantineVitestReporterOptions = {}) {
    this.options = options;
    this.skipPlan = options.skipPlan;
  }

  /** Allows `applyQuarantineSkip` to attach an ephemeral per-run skipPlan to an instantiated reporter. */
  setSkipPlan(plan: QuarantineSkipPlan): void {
    this.skipPlan = plan;
  }

  onInit(vitest: Vitest): void {
    this.vitestVersion = vitest.version ?? '';
    this.rootDir = vitest.config?.root ?? process.cwd();
  }

  onTestRunStart(): void {
    this.tracked.clear();
  }

  onTestCaseResult(testCase: TestCase): void {
    const suiteName = firstNonEmpty(this.options.suite, process.env.QUARANTINE_SUITE, DEFAULT_SUITE);
    const projectName = firstNonEmpty(
      testCase.project?.name,
      this.options.variant,
      this.skipPlan?.defaultVariant,
      process.env.QUARANTINE_VARIANT,
    );
    const filePath = normalizeVitestFilePath(testCase.module?.moduleId ?? '', this.rootDir);
    const describeHierarchy = extractDescribeHierarchy(testCase);
    const testTitle = (testCase.name ?? '').trim();

    const result = testCase.result();
    const diagnostic = testCase.diagnostic();

    let errorName = '';
    let errorMessage = '';
    let stackTrace = '';
    if (result.state === 'failed' && Array.isArray(result.errors) && result.errors.length > 0) {
      const primary = result.errors[0];
      errorName = (primary.name ?? '').trim();
      errorMessage = (primary.message ?? '').trim();
      stackTrace = (primary.stack ?? '').trim();
    }

    const candidateAttachments: AttachmentCandidate[] = [];
    const seenPaths = new Set<string>();

    // 1. Native Vitest 3.2+ `context.annotate(..., { attachment })`
    const annotationsSummary: Array<{ type: string; message: string }> = [];
    for (const ann of testCase.annotations?.() ?? []) {
      annotationsSummary.push({
        type: ann.type,
        message: ann.message,
      });
      if (ann.attachment) {
        const name = (ann.message || ann.type || 'attachment').trim();
        addCandidateAttachment(candidateAttachments, seenPaths, {
          name,
          path: ann.attachment.path,
          body: ann.attachment.body,
          contentType: ann.attachment.contentType,
        });
      }
    }

    // 2. Helper `attachQuarantineArtifact(ctx, ...)` stored on `task.meta.quarantineAttachments`
    const meta = testCase.meta?.() as Record<string, unknown> | undefined;
    const skippedByRunnerManifest = Boolean(meta?.__quarantineSkippedByManifest);
    const metaAttachments = meta?.[QUARANTINE_ATTACHMENTS_META_KEY];
    if (Array.isArray(metaAttachments)) {
      for (const raw of metaAttachments) {
        if (!raw || typeof raw !== 'object') continue;
        const att = raw as QuarantineAttachmentInput;
        if (!att.name || (!att.path && att.body === undefined)) continue;
        addCandidateAttachment(candidateAttachments, seenPaths, att);
      }
    }

    const entryKey = `${testCase.id || `${filePath}::${describeHierarchy.join('>')}::${testTitle}`}::${projectName}`;
    this.tracked.set(entryKey, {
      key: entryKey,
      suite: suiteName,
      filePath,
      describeHierarchy,
      testTitle,
      variant: projectName,
      state: result.state,
      flaky: Boolean(diagnostic?.flaky),
      retryCount: Math.max(0, Math.round(diagnostic?.retryCount ?? 0)),
      durationMs: Math.max(0, Math.round(diagnostic?.duration ?? 0)),
      errorName,
      errorMessage,
      stackTrace,
      skippedByRunnerManifest,
      annotations: annotationsSummary,
      candidateAttachments,
    });
  }

  async onTestRunEnd(
    testModules: ReadonlyArray<TestModule>,
    unhandledErrors: ReadonlyArray<VitestUnhandledError>,
    reason: TestRunEndReason,
  ): Promise<void> {
    const warn = this.options.warnStream ?? process.stderr;
    const out = this.options.writeStream ?? process.stdout;
    const setExitCode =
      this.options.setExitCode ??
      ((code: number) => {
        process.exitCode = code;
      });

    // Catch any test cases that were skipped during collection (e.g. via testNamePattern)
    // in case Vitest did not fire onTestCaseResult for every collected child.
    for (const mod of testModules) {
      this.collectMissingTestsFromModule(mod);
    }

    const apiUrl = (this.options.apiUrl ?? process.env.QUARANTINE_API_URL ?? '').trim();
    const apiKey = (this.options.apiKey ?? process.env.QUARANTINE_API_KEY ?? '').trim();
    const repoId = (this.options.repoId ?? process.env.QUARANTINE_REPO_ID ?? '').trim();

    if (!apiUrl || !apiKey || !repoId) {
      warn.write(
        '[quarantine-vitest-reporter] fail-open: missing apiUrl, apiKey, or repoId; preserving native Vitest exit code\n',
      );
      return;
    }

    let client: QuarantineAPIClient;
    try {
      client = new QuarantineAPIClient({
        apiUrl,
        apiKey,
        timeoutMs: this.options.timeoutMs ?? DEFAULT_API_TIMEOUT_MS,
        artifactUploadTimeoutMs:
          this.options.artifactUploadTimeoutMs ?? DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS,
        allowInsecureLoopback: this.options.allowInsecureLoopback,
        fetchImpl: this.options.fetchImpl,
      });
    } catch (err) {
      warn.write(
        `[quarantine-vitest-reporter] fail-open: invalid configuration (${err instanceof Error ? err.message : String(err)})\n`,
      );
      return;
    }

    const runErrors: RunError[] = [];
    for (const mod of testModules) {
      const relModPath = normalizeVitestFilePath(mod.moduleId ?? '', this.rootDir);
      for (const modErr of mod.errors?.() ?? []) {
        const msg = (modErr.message ?? '').trim();
        const stack = (modErr.stack ?? '').trim();
        if (msg || stack) {
          runErrors.push({
            message: msg || `Vitest module error in ${relModPath}`,
            ...(stack ? { stack } : {}),
          });
        }
      }
      // Also collect errors stored on nested TestSuite objects (e.g. beforeAll / afterAll failures).
      for (const suite of mod.children?.allSuites?.() ?? []) {
        for (const suiteErr of suite.errors?.() ?? []) {
          const msg = (suiteErr.message ?? '').trim();
          const stack = (suiteErr.stack ?? '').trim();
          if (msg || stack) {
            runErrors.push({
              message: msg || `Vitest suite hook error in ${relModPath} (${suite.name})`,
              ...(stack ? { stack } : {}),
            });
          }
        }
      }
    }
    for (const err of unhandledErrors) {
      const msg = (err.message ?? '').trim();
      const stack = (err.stack ?? '').trim();
      if (msg || stack) {
        runErrors.push({
          message: msg || 'Vitest unhandled error',
          ...(stack ? { stack } : {}),
        });
      }
    }

    const runType = resolveRunType(this.options.runType);
    const shouldUploadArtifacts = this.options.uploadArtifacts !== false;
    const uploadAll = this.options.uploadArtifactsFor === 'all' || runType === 'diagnose';
    const maxArtifactSize =
      this.options.maxArtifactSizeBytes && this.options.maxArtifactSizeBytes > 0
        ? this.options.maxArtifactSizeBytes
        : DEFAULT_MAX_ARTIFACT_SIZE_BYTES;
    const concurrency =
      this.options.artifactConcurrency && this.options.artifactConcurrency > 0
        ? Math.min(this.options.artifactConcurrency, 16)
        : DEFAULT_ARTIFACT_CONCURRENCY;

    const observations: TestObservation[] = [];
    const uploadJobs: Array<{
      obs: TestObservation;
      candidate: AttachmentCandidate;
    }> = [];

    let hasManifestSkipped = false;

    for (const entry of this.tracked.values()) {
      let rawOutcome: RawOutcome = mapVitestOutcome({
        state: entry.state,
        flaky: entry.flaky,
        retryCount: entry.retryCount,
        errorMessage: entry.errorMessage,
        stackTrace: entry.stackTrace,
        reason,
      });

      if (rawOutcome === 'skipped' && entry.skippedByRunnerManifest) {
        rawOutcome = 'skipped_by_manifest';
        hasManifestSkipped = true;
      }

      let errorType = '';
      let failedLocator = '';
      if (entry.errorMessage || entry.stackTrace || entry.errorName) {
        errorType = extractVitestErrorType(entry.errorName, entry.errorMessage, entry.stackTrace);
        failedLocator = extractVitestLocator(entry.errorMessage, entry.stackTrace);
      }

      const diagCtx: Record<string, unknown> = {
        ...(this.options.diagnosticContext ?? {}),
        runner: 'vitest',
      };
      if (this.vitestVersion) diagCtx.vitest_version = this.vitestVersion;
      if (entry.variant) diagCtx.vitest_project = entry.variant;
      if (entry.annotations.length > 0) diagCtx.annotations = entry.annotations;

      const obs: TestObservation = {
        suite: entry.suite,
        file_path: entry.filePath,
        describe_hierarchy: entry.describeHierarchy,
        test_title: entry.testTitle,
        variant: entry.variant,
        raw_outcome: rawOutcome,
        duration_ms: rawOutcome === 'skipped_by_manifest' ? 0 : entry.durationMs,
        retry_count: entry.retryCount,
        ...(errorType ? { error_type: errorType } : {}),
        ...(entry.errorMessage ? { error_message: entry.errorMessage } : {}),
        ...(entry.stackTrace ? { stack_trace: entry.stackTrace } : {}),
        ...(failedLocator ? { failed_locator: failedLocator } : {}),
        diagnostic_context: diagCtx,
      };

      const eligibleForUpload =
        shouldUploadArtifacts &&
        entry.candidateAttachments.length > 0 &&
        (uploadAll || isFailureOutcome(rawOutcome));

      if (eligibleForUpload) {
        for (const candidate of entry.candidateAttachments) {
          uploadJobs.push({ obs, candidate });
        }
      }

      observations.push(obs);
    }

    if (observations.length === 0 && runErrors.length === 0) {
      return;
    }

    // Upload qualifying failure artifacts via presigned S3/R2 PUT (strictly fail-open
    // with bounded total wall-clock budget and fail-fast circuit breaker per Invariant #11).
    let uploadedCount = 0;
    let failedUploadCount = 0;
    if (uploadJobs.length > 0) {
      const singleUploadTimeout =
        this.options.artifactUploadTimeoutMs && this.options.artifactUploadTimeoutMs > 0
          ? this.options.artifactUploadTimeoutMs
          : DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS;
      const totalUploadBudget =
        this.options.artifactTotalTimeoutMs && this.options.artifactTotalTimeoutMs > 0
          ? this.options.artifactTotalTimeoutMs
          : Math.max(singleUploadTimeout, 20_000);
      const uploadDeadline = Date.now() + totalUploadBudget;

      let circuitBroken = false;
      let circuitReason = '';
      let consecutiveTransportErrors = 0;

      await runWithConcurrency(uploadJobs, concurrency, async ({ obs, candidate }) => {
        if (circuitBroken) {
          failedUploadCount++;
          return;
        }
        const remainingBudgetMs = uploadDeadline - Date.now();
        if (remainingBudgetMs <= 0) {
          circuitBroken = true;
          circuitReason = `total upload budget (${totalUploadBudget}ms) exceeded`;
          failedUploadCount++;
          return;
        }
        const boundedTimeoutMs = Math.min(singleUploadTimeout, Math.max(100, remainingBudgetMs));
        try {
          const uploaded = candidate.filePath
            ? await client.uploadLocalArtifact({
                repoId,
                name: candidate.name,
                filePath: candidate.filePath,
                filename: candidate.filename,
                contentType: candidate.contentType,
                maxSizeBytes: maxArtifactSize,
                timeoutMs: boundedTimeoutMs,
              })
            : await client.uploadMemoryArtifact({
                repoId,
                name: candidate.name,
                filename: candidate.filename,
                contentType: candidate.contentType,
                bytes: candidate.bytes!,
                maxSizeBytes: maxArtifactSize,
                timeoutMs: boundedTimeoutMs,
              });
          consecutiveTransportErrors = 0;
          const ref: AttachmentRef = {
            artifact_id: uploaded.artifact_id,
            name: uploaded.name,
            filename: uploaded.filename,
            content_type: uploaded.content_type,
            size_bytes: uploaded.size_bytes,
          };
          if (!obs.artifacts) obs.artifacts = [];
          obs.artifacts.push(ref);
          uploadedCount++;
        } catch (err) {
          failedUploadCount++;
          const msg = err instanceof Error ? err.message : String(err);
          if (
            err instanceof QuarantineAPIError &&
            (err.status === 503 || err.status === 401 || err.status === 403)
          ) {
            circuitBroken = true;
            circuitReason = err.code ? `${err.code} (HTTP ${err.status})` : `HTTP ${err.status}`;
            return;
          }
          if (!(err instanceof QuarantineAPIError)) {
            consecutiveTransportErrors++;
            if (consecutiveTransportErrors >= 2) {
              circuitBroken = true;
              circuitReason = msg;
              return;
            }
          }
          warn.write(
            `[quarantine-vitest-reporter] artifact upload skipped (fail-open) for ${candidate.name}: ${msg}\n`,
          );
        }
      });

      if (circuitBroken) {
        warn.write(
          `[quarantine-vitest-reporter] artifact uploads aborted early (fail-open: ${circuitReason}); continuing with run ingestion\n`,
        );
      }
    }

    const prNumber = resolvePRNumber(this.options.prNumber);
    const branch =
      (
        this.options.branch ??
        process.env.QUARANTINE_BRANCH ??
        process.env.GITHUB_HEAD_REF ??
        process.env.GITHUB_REF_NAME ??
        ''
      ).trim() || undefined;
    const commitSha =
      (
        this.options.commitSha ??
        process.env.QUARANTINE_COMMIT_SHA ??
        process.env.GITHUB_SHA ??
        ''
      ).trim() || undefined;
    const githubRunId =
      (this.options.githubRunId ?? process.env.GITHUB_RUN_ID ?? '').trim() || undefined;
    const rerunJobId =
      (this.options.rerunJobId ?? process.env.QUARANTINE_RERUN_JOB_ID ?? '').trim() || undefined;
    const rerunExecutionKey =
      (
        this.options.rerunExecutionKey ??
        process.env.QUARANTINE_RERUN_EXECUTION_KEY ??
        ''
      ).trim() || undefined;

    const manifestVersion =
      this.skipPlan?.manifestVersion && (hasManifestSkipped || Boolean(this.skipPlan.runnerWired))
        ? this.skipPlan.manifestVersion
        : undefined;

    try {
      const ingestResp = await client.ingestRun({
        repo_id: repoId,
        run_type: runType,
        ...(githubRunId ? { github_run_id: githubRunId } : {}),
        ...(branch ? { branch } : {}),
        ...(commitSha ? { commit_sha: commitSha } : {}),
        ...(prNumber !== undefined ? { pr_number: prNumber } : {}),
        ...(manifestVersion ? { manifest_version: manifestVersion } : {}),
        ...(rerunJobId ? { rerun_job_id: rerunJobId } : {}),
        ...(rerunExecutionKey ? { rerun_execution_key: rerunExecutionKey } : {}),
        observations,
        ...(runErrors.length > 0 ? { run_errors: runErrors } : {}),
      });

      if (
        !ingestResp ||
        (ingestResp.ci_verdict !== 'pass' && ingestResp.ci_verdict !== 'fail') ||
        !Array.isArray(ingestResp.results)
      ) {
        warn.write(
          '[quarantine-vitest-reporter] fail-open: malformed ingest response missing valid ci_verdict; preserving native Vitest exit code\n',
        );
        return;
      }

      if (this.options.consoleOutput !== false) {
        const useColors =
          this.options.colors ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
        out.write(
          formatIngestSummary(ingestResp, {
            colors: useColors,
            uploadedArtifactsCount: uploadedCount,
            failedArtifactsCount: failedUploadCount,
          }),
        );
      }

      // Obey authoritative server ci_verdict (Invariant #6), never masking user interrupts.
      if (reason !== 'interrupted') {
        setExitCode(ingestResp.ci_verdict === 'pass' ? 0 : 1);
      }
    } catch (err) {
      // Strict CI fail-open guarantee (Invariant #11): never crash CI on platform downtime/timeout.
      warn.write(
        `[quarantine-vitest-reporter] fail-open: ingestion failed (${err instanceof Error ? err.message : String(err)}); preserving native Vitest exit code\n`,
      );
    }
  }

  private collectMissingTestsFromModule(mod: TestModule): void {
    const allTests = mod.children?.allTests?.();
    if (!allTests) return;
    for (const tc of allTests) {
      const projectName = firstNonEmpty(
        tc.project?.name,
        this.options.variant,
        this.skipPlan?.defaultVariant,
        process.env.QUARANTINE_VARIANT,
      );
      const filePath = normalizeVitestFilePath(tc.module?.moduleId ?? mod.moduleId ?? '', this.rootDir);
      const describeHierarchy = extractDescribeHierarchy(tc);
      const testTitle = (tc.name ?? '').trim();
      const entryKey = `${tc.id || `${filePath}::${describeHierarchy.join('>')}::${testTitle}`}::${projectName}`;
      if (!this.tracked.has(entryKey)) {
        this.onTestCaseResult(tc);
      }
    }
  }
}

function extractDescribeHierarchy(testCase: TestCase): string[] {
  const suites: string[] = [];
  let cursor: TestSuite | TestModule | undefined = testCase.parent;
  while (cursor && cursor.type === 'suite') {
    const name = (cursor.name ?? '').trim();
    if (name) {
      suites.push(name);
    }
    cursor = cursor.parent;
  }
  suites.reverse();
  return suites;
}

function addCandidateAttachment(
  list: AttachmentCandidate[],
  seenPaths: Set<string>,
  att: QuarantineAttachmentInput,
): void {
  const name = att.name.trim() || 'attachment';
  if (att.path) {
    if (seenPaths.has(att.path)) return;
    const mime = resolveUploadableContentType(att.contentType, att.path);
    if (!mime) return;
    seenPaths.add(att.path);
    list.push({
      name,
      contentType: mime,
      filePath: att.path,
      filename: att.filename?.trim() || defaultFilenameForArtifact(name, mime),
    });
    return;
  }

  if (att.body !== undefined) {
    const filenameHint = att.filename?.trim() || name;
    const mime = resolveUploadableContentType(att.contentType, filenameHint);
    if (!mime) return;
    const bytes =
      typeof att.body === 'string'
        ? Buffer.from(att.body, 'utf8')
        : Buffer.from(att.body);
    if (bytes.byteLength === 0) return;
    list.push({
      name,
      contentType: mime,
      bytes,
      filename: att.filename?.trim() || defaultFilenameForArtifact(name, mime),
    });
  }
}

function resolveRunType(opt?: RunType): RunType {
  const raw = (opt ?? process.env.QUARANTINE_RUN_TYPE ?? 'ci').trim().toLowerCase();
  if (raw === 'quarantine_rerun' || raw === 'burn_in' || raw === 'diagnose') {
    return raw;
  }
  return 'ci';
}

const MAX_INT32 = 2147483647;
const PR_REF_REGEX = /^refs\/pull\/(\d+)\//;
const STRICT_DIGITS_REGEX = /^\d+$/;

function parsePositiveInt32(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!STRICT_DIGITS_REGEX.test(trimmed)) return undefined;
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(n) || n <= 0 || n > MAX_INT32) return undefined;
  return n;
}

function resolvePRNumber(opt?: number): number | undefined {
  if (typeof opt === 'number' && Number.isInteger(opt) && opt > 0 && opt <= MAX_INT32) {
    return opt;
  }
  const envPR = parsePositiveInt32(process.env.QUARANTINE_PR_NUMBER ?? '');
  if (envPR !== undefined) {
    return envPR;
  }
  const ghRef = (process.env.GITHUB_REF ?? '').trim();
  const match = PR_REF_REGEX.exec(ghRef);
  if (match && match[1]) {
    return parsePositiveInt32(match[1]);
  }
  return undefined;
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      await worker(items[idx]);
    }
  });
  await Promise.all(workers);
}
