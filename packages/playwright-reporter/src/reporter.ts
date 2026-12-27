import type {
  FullConfig,
  FullResult,
  Reporter,
  Suite,
  TestCase,
  TestError,
  TestResult,
} from '@playwright/test/reporter';

import {
  DEFAULT_API_TIMEOUT_MS,
  DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS,
  QuarantineAPIClient,
  QuarantineAPIError,
} from './client';
import {
  extractDescribeHierarchy,
  extractPlaywrightErrorType,
  extractPlaywrightLocator,
  isFailureOutcome,
  mapPlaywrightOutcome,
  normalizeSpecFilePath,
  resolveUploadableContentType,
} from './extract';
import { formatIngestSummary } from './formatter';
import {
  DEFAULT_SUITE,
  extractCliProjects,
  hasNarrowingCliArgs,
  synthesizeSkippedObservations,
} from './skip';
import type {
  AttachmentRef,
  QuarantineReporterOptions,
  RunError,
  RunType,
  TestObservation,
} from './types';

const DEFAULT_MAX_ARTIFACT_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB
const DEFAULT_ARTIFACT_CONCURRENCY = 4;

interface LocalAttachmentCandidate {
  name: string;
  contentType: string;
  filePath: string;
}

interface TrackedTestEntry {
  key: string;
  suite: string;
  filePath: string;
  describeHierarchy: string[];
  testTitle: string;
  variant: string;
  expectedStatus: string;
  aggregateOutcome: string;
  lastAttemptStatus?: string;
  totalDurationMs: number;
  attempts: number;
  errorMessage: string;
  stackTrace: string;
  tags: string[];
  annotations: Array<{ type: string; description?: string }>;
  repeatEachIndex: number;
  candidateAttachments: LocalAttachmentCandidate[];
}

/**
 * Tier 1 Playwright Reporter (`@quarantine/playwright-reporter`).
 *
 * Strictly obeys Invariants #6 & #11:
 * - Pure observation during test execution (never decides quarantine locally, zero local caches).
 * - Uploads `trace.zip` and failure screenshots via short-lived tenant-scoped presigned S3/R2 URLs
 *   ONLY for failing specs (or diagnostic runs).
 * - Reports raw observations + `skipped_by_manifest` + `manifest_version` to POST /api/v1/ingest/runs.
 * - Obeys authoritative `ci_verdict` via Playwright's `onEnd` status override, and formats muted
 *   `[QUARANTINED]` output for masked `soft_fail` failures.
 * - Strictly fails open (returns `undefined` from `onEnd`, preserving Playwright's native exit code)
 *   whenever the API times out (>3s), returns 5xx, or is unconfigured.
 */
export class QuarantinePlaywrightReporter implements Reporter {
  private readonly options: QuarantineReporterOptions;
  private readonly tracked = new Map<string, TrackedTestEntry>();
  private readonly runErrors: RunError[] = [];

  private playwrightVersion = '';
  private rootDir = '';
  private activeProjects: string[] = [];
  private hasCustomGrep = false;
  private shardCurrent?: number;
  private shardTotal?: number;

  constructor(options: QuarantineReporterOptions = {}) {
    this.options = options;
  }

  printsToStdio(): boolean {
    return this.options.consoleOutput !== false;
  }

  onBegin(config: FullConfig, _suite: Suite): void {
    this.playwrightVersion = config.version ?? '';
    this.rootDir = config.rootDir ?? '';
    const allProjects = config.projects ?? [];
    const cliProjects = extractCliProjects(process.argv);
    const cliProjectSet = new Set(cliProjects);
    const activeProjectObjs =
      cliProjectSet.size > 0
        ? allProjects.filter((p) => cliProjectSet.has((p.name ?? '').trim()))
        : allProjects;

    this.activeProjects = activeProjectObjs
      .map((p) => (p.name ?? '').trim())
      .filter(Boolean);

    if (config.shard) {
      this.shardCurrent = config.shard.current;
      this.shardTotal = config.shard.total;
    }

    // Playwright defaults config.grep and project.grep to /.*/. Any other regex indicates grep filtering.
    this.hasCustomGrep = isNonDefaultGrep(config.grep);
    if (!this.hasCustomGrep) {
      for (const proj of activeProjectObjs) {
        if (isNonDefaultGrep(proj.grep)) {
          this.hasCustomGrep = true;
          break;
        }
      }
    }
  }

  onTestEnd(test: TestCase, result: TestResult): void {
    const suiteName =
      (this.options.suite ?? process.env.QUARANTINE_SUITE ?? DEFAULT_SUITE).trim() || DEFAULT_SUITE;
    const project = test.parent.project();
    const projectName = (project?.name ?? '').trim();
    const testDir = project?.testDir ?? this.rootDir;
    const normFile = normalizeSpecFilePath(test.location?.file ?? '', testDir, this.rootDir);
    const titlePath = typeof test.titlePath === 'function' ? test.titlePath() : [test.title];
    const describeHierarchy = extractDescribeHierarchy(
      titlePath,
      projectName,
      normFile,
      test.title,
    );

    const entryKey = `${test.id}::${projectName}::${test.repeatEachIndex ?? 0}`;
    let entry = this.tracked.get(entryKey);
    if (!entry) {
      entry = {
        key: entryKey,
        suite: suiteName,
        filePath: normFile,
        describeHierarchy,
        testTitle: test.title.trim(),
        variant: projectName,
        expectedStatus: test.expectedStatus ?? 'passed',
        aggregateOutcome: typeof test.outcome === 'function' ? test.outcome() : result.status,
        totalDurationMs: 0,
        attempts: 0,
        errorMessage: '',
        stackTrace: '',
        tags: Array.isArray(test.tags) ? [...test.tags] : [],
        annotations: Array.isArray(test.annotations)
          ? test.annotations.map((a) => ({
              type: a.type,
              ...(a.description !== undefined ? { description: a.description } : {}),
            }))
          : [],
        repeatEachIndex: test.repeatEachIndex ?? 0,
        candidateAttachments: [],
      };
      this.tracked.set(entryKey, entry);
    }

    entry.attempts += 1;
    if (result.duration > 0) {
      entry.totalDurationMs += Math.round(result.duration);
    }
    entry.lastAttemptStatus = result.status;
    entry.aggregateOutcome = typeof test.outcome === 'function' ? test.outcome() : result.status;

    const err = pickResultError(result);
    if (err) {
      const msg = (err.message ?? err.value ?? '').trim();
      const stack = (err.stack ?? '').trim();
      if (msg) entry.errorMessage = msg;
      if (stack) entry.stackTrace = stack;
    }

    for (const att of result.attachments ?? []) {
      if (!att.path) continue;
      const mime = resolveUploadableContentType(att.contentType, att.path);
      if (!mime) continue;
      // Avoid duplicate local paths across retries.
      if (!entry.candidateAttachments.some((c) => c.filePath === att.path)) {
        entry.candidateAttachments.push({
          name: (att.name ?? '').trim() || 'attachment',
          contentType: mime,
          filePath: att.path,
        });
      }
    }
  }

  onError(error: TestError): void {
    const msg = (error.message ?? error.value ?? '').trim();
    const stack = (error.stack ?? '').trim();
    if (msg || stack) {
      this.runErrors.push({
        message: msg || 'Playwright runner error',
        ...(stack ? { stack } : {}),
      });
    }
  }

  async onEnd(
    _result: FullResult,
  ): Promise<{ status?: FullResult['status'] } | undefined> {
    const warn = this.options.warnStream ?? process.stderr;
    const out = this.options.writeStream ?? process.stdout;

    const apiUrl = (this.options.apiUrl ?? process.env.QUARANTINE_API_URL ?? '').trim();
    const apiKey = (this.options.apiKey ?? process.env.QUARANTINE_API_KEY ?? '').trim();
    const repoId = (this.options.repoId ?? process.env.QUARANTINE_REPO_ID ?? '').trim();

    if (!apiUrl || !apiKey || !repoId) {
      warn.write(
        '[quarantine-reporter] fail-open: missing apiUrl, apiKey, or repoId; preserving native Playwright exit code\n',
      );
      return undefined;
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
      });
    } catch (err) {
      warn.write(
        `[quarantine-reporter] fail-open: invalid configuration (${err instanceof Error ? err.message : String(err)})\n`,
      );
      return undefined;
    }

    const runType = resolveRunType(this.options.runType);
    const shouldUploadArtifacts = this.options.uploadArtifacts !== false;
    const uploadAll =
      this.options.uploadArtifactsFor === 'all' || runType === 'diagnose';
    const maxArtifactSize =
      this.options.maxArtifactSizeBytes && this.options.maxArtifactSizeBytes > 0
        ? this.options.maxArtifactSizeBytes
        : DEFAULT_MAX_ARTIFACT_SIZE_BYTES;
    const concurrency =
      this.options.artifactConcurrency && this.options.artifactConcurrency > 0
        ? Math.min(this.options.artifactConcurrency, 16)
        : DEFAULT_ARTIFACT_CONCURRENCY;

    // 1. Build observations and schedule presigned uploads ONLY for failed specs (or diagnostic runs).
    const observations: TestObservation[] = [];
    const uploadJobs: Array<{
      obs: TestObservation;
      candidate: LocalAttachmentCandidate;
    }> = [];

    for (const entry of this.tracked.values()) {
      const rawOutcome = mapPlaywrightOutcome(
        entry.aggregateOutcome,
        entry.expectedStatus,
        entry.lastAttemptStatus,
      );

      let errorType = '';
      let errorMessage = entry.errorMessage;
      let stackTrace = entry.stackTrace;
      let failedLocator = '';

      if (errorMessage || stackTrace) {
        errorType = extractPlaywrightErrorType(errorMessage, stackTrace);
        failedLocator = extractPlaywrightLocator(errorMessage, stackTrace);
      } else if (isFailureOutcome(rawOutcome) && entry.expectedStatus.toLowerCase() === 'failed') {
        errorType = 'ExpectedFailureError';
        errorMessage = 'Expected test to fail, but it passed';
      }

      const diagCtx: Record<string, unknown> = {
        ...(this.options.diagnosticContext ?? {}),
      };
      if (this.playwrightVersion) diagCtx.playwright_version = this.playwrightVersion;
      if (entry.variant) diagCtx.browser_project = entry.variant;
      if (entry.tags.length > 0) diagCtx.tags = entry.tags;
      if (entry.annotations.length > 0) diagCtx.annotations = entry.annotations;
      if (entry.repeatEachIndex > 0) diagCtx.repeat_each_index = entry.repeatEachIndex;

      const obs: TestObservation = {
        suite: entry.suite,
        file_path: entry.filePath,
        describe_hierarchy: entry.describeHierarchy,
        test_title: entry.testTitle,
        variant: entry.variant,
        raw_outcome: rawOutcome,
        duration_ms: entry.totalDurationMs,
        retry_count: Math.max(0, entry.attempts - 1),
        ...(errorType ? { error_type: errorType } : {}),
        ...(errorMessage ? { error_message: errorMessage } : {}),
        ...(stackTrace ? { stack_trace: stackTrace } : {}),
        ...(failedLocator ? { failed_locator: failedLocator } : {}),
        ...(Object.keys(diagCtx).length > 0 ? { diagnostic_context: diagCtx } : {}),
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

    // 2. Upload qualifying trace.zip / screenshots via presigned S3/R2 PUT (strictly fail-open
    // with a fail-fast circuit breaker and bounded total wall-clock budget per Invariant #11).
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
        if (Date.now() >= uploadDeadline) {
          circuitBroken = true;
          circuitReason = `total upload budget (${totalUploadBudget}ms) exceeded`;
          failedUploadCount++;
          return;
        }
        try {
          const uploaded = await client.uploadLocalArtifact({
            repoId,
            name: candidate.name,
            filePath: candidate.filePath,
            contentType: candidate.contentType,
            maxSizeBytes: maxArtifactSize,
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
            `[quarantine-reporter] artifact upload skipped (fail-open) for ${candidate.name}: ${msg}\n`,
          );
        }
      });

      if (circuitBroken) {
        warn.write(
          `[quarantine-reporter] artifact uploads aborted early (fail-open: ${circuitReason}); continuing with run ingestion\n`,
        );
      }
    }

    // 3. Synthesize skipped_by_manifest observations from ephemeral per-run skipPlan.
    const skippedByManifest = synthesizeSkippedObservations(
      this.options.skipPlan,
      this.activeProjects,
      observations,
      {
        hasCustomGrep: this.hasCustomGrep,
        hasPositionalFilter: hasNarrowingCliArgs(process.argv),
        shardCurrent: this.shardCurrent,
        shardTotal: this.shardTotal,
      },
    );
    observations.push(...skippedByManifest);

    if (observations.length === 0 && this.runErrors.length === 0) {
      return undefined;
    }

    // 4. Submit observations to POST /api/v1/ingest/runs and obey authoritative ci_verdict.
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
      (this.options.commitSha ?? process.env.QUARANTINE_COMMIT_SHA ?? process.env.GITHUB_SHA ?? '').trim() ||
      undefined;
    const githubRunId =
      (this.options.githubRunId ?? process.env.GITHUB_RUN_ID ?? '').trim() || undefined;
    const rerunJobId =
      (this.options.rerunJobId ?? process.env.QUARANTINE_RERUN_JOB_ID ?? '').trim() || undefined;
    const rerunExecutionKey =
      (this.options.rerunExecutionKey ?? process.env.QUARANTINE_RERUN_EXECUTION_KEY ?? '').trim() ||
      undefined;

    try {
      const ingestResp = await client.ingestRun({
        repo_id: repoId,
        run_type: runType,
        ...(githubRunId ? { github_run_id: githubRunId } : {}),
        ...(branch ? { branch } : {}),
        ...(commitSha ? { commit_sha: commitSha } : {}),
        ...(prNumber !== undefined ? { pr_number: prNumber } : {}),
        ...(this.options.skipPlan?.manifestVersion
          ? { manifest_version: this.options.skipPlan.manifestVersion }
          : {}),
        ...(rerunJobId ? { rerun_job_id: rerunJobId } : {}),
        ...(rerunExecutionKey ? { rerun_execution_key: rerunExecutionKey } : {}),
        observations,
        ...(this.runErrors.length > 0 ? { run_errors: this.runErrors } : {}),
      });

      if (
        !ingestResp ||
        (ingestResp.ci_verdict !== 'pass' && ingestResp.ci_verdict !== 'fail') ||
        !Array.isArray(ingestResp.results)
      ) {
        warn.write(
          '[quarantine-reporter] fail-open: malformed ingest response missing valid ci_verdict; preserving native Playwright exit code\n',
        );
        return undefined;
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

      // Obey authoritative server ci_verdict (Invariant #6).
      return { status: ingestResp.ci_verdict === 'pass' ? 'passed' : 'failed' };
    } catch (err) {
      // Strict CI fail-open guarantee (Invariant #11): never crash CI on platform downtime/timeout.
      warn.write(
        `[quarantine-reporter] fail-open: ingestion failed (${err instanceof Error ? err.message : String(err)}); preserving native Playwright exit code\n`,
      );
      return undefined;
    }
  }
}

function isNonDefaultGrep(g: RegExp | RegExp[] | undefined): boolean {
  if (!g) return false;
  if (Array.isArray(g)) {
    return g.length > 0 && !(g.length === 1 && g[0].source === '.*');
  }
  return g instanceof RegExp && g.source !== '.*';
}

function pickResultError(result: TestResult): TestError | undefined {
  if (result.error && (result.error.message || result.error.stack || result.error.value)) {
    return result.error;
  }
  for (const e of result.errors ?? []) {
    if (e.message || e.stack || e.value) {
      return e;
    }
  }
  return undefined;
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
