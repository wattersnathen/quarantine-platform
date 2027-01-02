import { execFileSync } from 'node:child_process';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_API_TIMEOUT_MS,
  QuarantineAPIClient,
  validateEndpointUrl,
} from './client.js';
import { canonicalNameFromParts, normalizeRelativePath } from './extract.js';
import type {
  ManifestItem,
  ManifestResponse,
  QuarantineSkipPlan,
  RunType,
  VitestConfigLike,
  VitestProjectConfigLike,
  VitestReporterEntry,
} from './types.js';

export const DEFAULT_SUITE = 'vitest';
const VITEST_SKIP_PLAN_ENV_KEY = '__QP_VITEST_SKIP_PLAN';

export function firstNonEmpty(...values: Array<string | undefined | null>): string {
  for (const v of values) {
    if (typeof v === 'string') {
      const trimmed = v.trim();
      if (trimmed.length > 0) return trimmed;
    }
  }
  return '';
}

function resolveBundledRunnerPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.join(here, 'runner.js');
}

export interface FetchSkipManifestOptions {
  apiUrl?: string;
  apiKey?: string;
  repoId?: string;
  timeoutMs?: number;
  allowInsecureLoopback?: boolean;
  fetchImpl?: typeof fetch;
}

export interface ApplyQuarantineSkipOptions {
  suite?: string;
  /** Optional explicit variant name when single-project Vitest config omits test.name. */
  variant?: string;
  /** Optional top-level workspace root matching Vitest ingestion file paths (defaults to config.root ?? process.cwd()). */
  rootDir?: string;
  /** Inject the ephemeral skipPlan into any matching reporter tuple in config.test.reporters (default true). */
  injectIntoReporter?: boolean;
  /** Optional warning sink (defaults to process.stderr). */
  warnStream?: { write(chunk: string): unknown };
}

export interface WithQuarantineSkipOptions
  extends FetchSkipManifestOptions,
    ApplyQuarantineSkipOptions {
  /** Optional pre-fetched manifest (skips network fetch when provided). */
  manifest?: ManifestResponse | null;
  /** Disable discovery-time skip manifest fetch/injection (default true; env: QUARANTINE_SKIP_MANIFEST). */
  skipManifest?: boolean;
  /** Run classification; non-CI runs (quarantine_rerun, burn_in, diagnose) bypass skip exclusion (env: QUARANTINE_RUN_TYPE). */
  runType?: RunType;
  /** Optional warning sink (defaults to process.stderr). */
  warnStream?: { write(chunk: string): unknown };
}

export function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function splitCanonicalName(canonicalName: string): {
  describeHierarchy: string[];
  testTitle: string;
} {
  const parts = canonicalName
    .split(' > ')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    return { describeHierarchy: [], testTitle: '' };
  }
  if (parts.length === 1) {
    return { describeHierarchy: [], testTitle: parts[0] };
  }
  return {
    describeHierarchy: parts.slice(0, -1),
    testTitle: parts[parts.length - 1],
  };
}

export function resolveManifestIdentity(item: ManifestItem): {
  describeHierarchy: string[];
  testTitle: string;
} {
  const title = (item.test_title ?? '').trim();
  if (title) {
    const desc = (item.describe_hierarchy ?? []).map((d) => d.trim()).filter(Boolean);
    return { describeHierarchy: desc, testTitle: title };
  }
  return splitCanonicalName(item.canonical_name ?? '');
}

/**
 * Builds an exact Vitest task full-name pattern for a single manifest item.
 * Vitest's `@vitest/runner` evaluates `testNamePattern` against `getTaskFullName(task)`,
 * which joins `[file.name, ...suiteNames, test.name]` with single spaces (e.g.
 * `"tests/checkout.test.ts Checkout flaky payment"`, sometimes with a leading space).
 * Anchoring on normalized `file_path` guarantees same-named tests in other files are never skipped.
 */
export function buildVitestSpecPattern(item: ManifestItem): string {
  const { describeHierarchy, testTitle } = resolveManifestIdentity(item);
  if (!testTitle) return '';
  const normFile = normalizeRelativePath(item.file_path ?? '');
  if (!normFile) return '';

  const segments = [normFile, ...describeHierarchy, testTitle].map((seg) => escapeRegExp(seg));
  return `\\s*${segments.join('\\s+')}\\s*`;
}

/**
 * Builds a negative-lookahead `testNamePattern` RegExp excluding the given manifest items
 * while preserving any existing user-configured `testNamePattern`.
 */
export function buildVitestNegativeTestNamePattern(
  items: ManifestItem[],
  existing?: RegExp | string,
): RegExp | null {
  const patterns: string[] = [];
  for (const item of items) {
    const pat = buildVitestSpecPattern(item);
    if (pat) patterns.push(pat);
  }
  if (patterns.length === 0) {
    return null;
  }

  const negativeLookahead = `^(?!(?:${patterns.join('|')})$)`;
  if (!existing) {
    return new RegExp(`${negativeLookahead}.*$`);
  }

  const existingRe = typeof existing === 'string' ? new RegExp(existing) : existing;
  // Strip incompatible global/sticky flags when composing lookahead patterns.
  const flags = existingRe.flags.replace(/[gy]/g, '');
  return new RegExp(`${negativeLookahead}(?=[\\s\\S]*(?:${existingRe.source}))[\\s\\S]*$`, flags);
}

/**
 * Fetches the live server-issued skip manifest (`GET /api/v1/repos/{id}/quarantine-manifest?mode=skip`).
 * Fails open (returns null) if API credentials are unset.
 */
export async function fetchQuarantineSkipManifest(
  options: FetchSkipManifestOptions = {},
): Promise<ManifestResponse | null> {
  const apiUrl = (options.apiUrl ?? process.env.QUARANTINE_API_URL ?? '').trim();
  const apiKey = (options.apiKey ?? process.env.QUARANTINE_API_KEY ?? '').trim();
  const repoId = (options.repoId ?? process.env.QUARANTINE_REPO_ID ?? '').trim();
  if (!apiUrl || !apiKey || !repoId) {
    return null;
  }
  const client = new QuarantineAPIClient({
    apiUrl,
    apiKey,
    timeoutMs: options.timeoutMs ?? DEFAULT_API_TIMEOUT_MS,
    allowInsecureLoopback: options.allowInsecureLoopback,
    fetchImpl: options.fetchImpl,
  });
  return client.fetchSkipManifest(repoId);
}

/**
 * Applies a server-issued skip manifest to a Vitest configuration at discovery time
 * by wiring `QuarantineVitestRunner` (exact per-file + per-project matching during
 * `onCollected`, preserving any user `testNamePattern` and custom `test.runner`) and
 * injecting the ephemeral per-run `skipPlan` into `@quarantine/vitest-reporter` options
 * with zero local disk caching (Invariant #6).
 */
export function applyQuarantineSkip<T extends VitestConfigLike>(
  config: T,
  manifest: ManifestResponse | null,
  options: ApplyQuarantineSkipOptions = {},
): T {
  if (!manifest || !manifest.manifest_version || !Array.isArray(manifest.items)) {
    return config;
  }

  const targetSuite = firstNonEmpty(options.suite, process.env.QUARANTINE_SUITE, DEFAULT_SUITE);
  const skipItems = manifest.items.filter((item) => {
    if (item.enforcement_mode !== 'skip') return false;
    const itemSuite = firstNonEmpty(item.suite, DEFAULT_SUITE);
    return itemSuite === targetSuite;
  });

  const excludedByProject: Record<string, ManifestItem[]> = {};
  const excludedWildcard: ManifestItem[] = [];

  const testCfg = { ...(config.test ?? {}) };
  const topRoot = path.resolve(
    firstNonEmpty(options.rootDir, config.root, testCfg.root) || process.cwd(),
  );
  const warn = options.warnStream ?? process.stderr;
  let defaultVariant = '';
  let hasStringProjects = false;

  if (Array.isArray(testCfg.projects) && testCfg.projects.length > 0) {
    const nextProjects = testCfg.projects.map((proj) => {
      if (typeof proj === 'string') {
        hasStringProjects = true;
        return proj;
      }
      const projObj = proj as VitestProjectConfigLike;
      const projTest = { ...(projObj.test ?? {}) };
      const projName = firstNonEmpty(projTest.name);
      const matched = skipItems.filter((item) => {
        const variant = (item.variant_key ?? '').trim();
        if (variant === '' || variant === '*') return true;
        return projName !== '' && variant === projName;
      });
      const validMatched = matched.filter((item) => buildVitestSpecPattern(item) !== '');
      if (validMatched.length === 0) {
        return projObj;
      }
      if (projName) {
        excludedByProject[projName] = validMatched;
      } else {
        excludedWildcard.push(...validMatched);
      }
      return projObj;
    });
    testCfg.projects = nextProjects;
  } else {
    defaultVariant = firstNonEmpty(testCfg.name, options.variant, process.env.QUARANTINE_VARIANT);
    const matched = skipItems.filter((item) => {
      const variant = (item.variant_key ?? '').trim();
      if (variant === '' || variant === '*') return true;
      return defaultVariant !== '' && variant === defaultVariant;
    });
    const validMatched = matched.filter((item) => buildVitestSpecPattern(item) !== '');
    if (validMatched.length > 0) {
      if (defaultVariant) {
        excludedByProject[defaultVariant] = validMatched;
      } else {
        excludedWildcard.push(...validMatched);
      }
    }
  }

  const hasExclusions =
    excludedWildcard.length > 0 ||
    Object.values(excludedByProject).some((arr) => arr.length > 0);

  let runnerWired = false;
  const skipPlan: QuarantineSkipPlan = {
    manifestVersion: manifest.manifest_version,
    suite: targetSuite,
    rootDir: topRoot,
    ...(defaultVariant ? { defaultVariant } : {}),
    runnerWired: false,
    excludedByProject,
    excludedWildcard,
  };

  if (hasStringProjects && skipItems.length > 0) {
    warn.write(
      '[quarantine-vitest-reporter] warning: test.projects contains string config path/glob entries that cannot be wired from the root config; apply withQuarantineSkip inside each referenced project config or use inline project objects\n',
    );
  }

  // Wire QuarantineVitestRunner for exact per-file + per-project discovery-time skipping
  // (avoiding Vitest testNamePattern cross-file name collisions) when user hasn't configured
  // a custom runner. Ephemeral skipPlan is passed strictly in-memory via test.env (zero disk cache).
  if (hasExclusions) {
    const runnerPath = resolveBundledRunnerPath();
    if (Array.isArray(testCfg.projects) && testCfg.projects.length > 0) {
      testCfg.projects = testCfg.projects.map((proj) => {
        if (typeof proj === 'string') return proj;
        const projObj = proj as VitestProjectConfigLike;
        const projTest = { ...(projObj.test ?? {}) };
        const projName = firstNonEmpty(projTest.name);
        const appliesToProj =
          excludedWildcard.length > 0 ||
          (projName !== '' && (excludedByProject[projName]?.length ?? 0) > 0);
        if (!appliesToProj || projTest.runner) return projObj;
        runnerWired = true;
        return projObj;
      });
      skipPlan.runnerWired = runnerWired && !hasStringProjects;
      if (runnerWired) {
        const serializedPlan = JSON.stringify(skipPlan);
        testCfg.projects = testCfg.projects.map((proj) => {
          if (typeof proj === 'string') return proj;
          const projObj = proj as VitestProjectConfigLike;
          const projTest = { ...(projObj.test ?? {}) };
          const projName = firstNonEmpty(projTest.name);
          const appliesToProj =
            excludedWildcard.length > 0 ||
            (projName !== '' && (excludedByProject[projName]?.length ?? 0) > 0);
          if (!appliesToProj || projTest.runner) return projObj;
          const projEnv = { ...((projTest.env as Record<string, string> | undefined) ?? {}) };
          projEnv[VITEST_SKIP_PLAN_ENV_KEY] = serializedPlan;
          return {
            ...projObj,
            test: {
              ...projTest,
              runner: runnerPath,
              env: projEnv,
            },
          };
        });
      }
    } else if (!testCfg.runner) {
      runnerWired = true;
      skipPlan.runnerWired = true;
      const envMap = { ...((testCfg.env as Record<string, string> | undefined) ?? {}) };
      envMap[VITEST_SKIP_PLAN_ENV_KEY] = JSON.stringify(skipPlan);
      testCfg.env = envMap;
      testCfg.runner = runnerPath;
    }
  } else if (!hasStringProjects || skipItems.length === 0) {
    // Empty skip manifest (with no unprocessed string projects) applies cleanly.
    skipPlan.runnerWired = true;
  }

  if (options.injectIntoReporter !== false && skipPlan.runnerWired && testCfg.reporters !== undefined) {
    if (typeof testCfg.reporters === 'string') {
      if (isQuarantineReporterName(testCfg.reporters)) {
        testCfg.reporters = [[testCfg.reporters, { skipPlan }]];
      }
    } else if (Array.isArray(testCfg.reporters)) {
      testCfg.reporters = injectSkipPlanIntoReporters(testCfg.reporters, skipPlan);
    }
  }

  return {
    ...config,
    test: testCfg,
  };
}

/**
 * Synchronous drop-in helper for `vitest.config.ts`:
 *   export default defineConfig(withQuarantineSkip({ test: { ... } }));
 *
 * Fetches the live server-issued skip manifest with a strict 3s timeout in the main runner
 * process (skipped automatically inside Vitest worker threads/forks), wires
 * `QuarantineVitestRunner` for exact per-file discovery-time exclusions, and fails open on
 * any API outage (Invariants #6, #11).
 */
export function withQuarantineSkip<T extends VitestConfigLike>(
  config: T,
  options: WithQuarantineSkipOptions = {},
): T {
  // Never re-fetch inside Vitest worker child processes/threads.
  if (process.env.VITEST_WORKER_ID !== undefined || process.env.VITEST_POOL_ID !== undefined) {
    return config;
  }

  if (isSkipManifestBypassed(options)) {
    return config;
  }

  if (options.manifest !== undefined) {
    return applyQuarantineSkip(config, options.manifest, options);
  }

  const apiUrl = (options.apiUrl ?? process.env.QUARANTINE_API_URL ?? '').trim();
  const apiKey = (options.apiKey ?? process.env.QUARANTINE_API_KEY ?? '').trim();
  const repoId = (options.repoId ?? process.env.QUARANTINE_REPO_ID ?? '').trim();
  const warn = options.warnStream ?? process.stderr;

  if (!apiUrl || !apiKey || !repoId) {
    return config;
  }

  const timeoutMs =
    options.timeoutMs && options.timeoutMs > 0 ? options.timeoutMs : DEFAULT_API_TIMEOUT_MS;
  const allowLoopback = Boolean(options.allowInsecureLoopback);

  let validatedBase: URL;
  try {
    validatedBase = validateEndpointUrl(apiUrl, allowLoopback);
  } catch (err) {
    warn.write(
      `[quarantine-vitest-reporter] fail-open: invalid API URL for skip manifest fetch (${err instanceof Error ? err.message : String(err)})\n`,
    );
    return config;
  }

  const manifestUrl = `${validatedBase.toString().replace(/\/+$/, '')}/api/v1/repos/${encodeURIComponent(repoId)}/quarantine-manifest?mode=skip`;
  const manifest = fetchManifestSyncFailOpen(manifestUrl, apiKey, timeoutMs, warn);
  if (!manifest) {
    return config;
  }

  return applyQuarantineSkip(config, manifest, options);
}

/**
 * Checks whether a skipped Vitest test case matches an ephemeral discovery-time skipPlan item.
 * Matching directly against collected Vitest tasks ensures exact `skipped_by_manifest` reporting
 * with zero double-counting and zero phantom rows under CLI file/name filters.
 */
export function matchesSkipPlan(
  plan: QuarantineSkipPlan | undefined,
  candidate: {
    suite: string;
    filePath: string;
    describeHierarchy: string[];
    testTitle: string;
    variant: string;
  },
): boolean {
  if (!plan || !plan.manifestVersion) {
    return false;
  }
  const suite = candidate.suite.trim() || DEFAULT_SUITE;
  if (plan.suite && suite !== plan.suite) {
    return false;
  }
  const normFile = normalizeRelativePath(candidate.filePath);
  const candDesc = candidate.describeHierarchy.map((s) => s.trim()).filter(Boolean);
  const candTitle = candidate.testTitle.trim();
  const candCanon = canonicalNameFromParts(candDesc, candTitle);
  const variant = candidate.variant.trim();

  const matchesItem = (item: ManifestItem): boolean => {
    const itemFile = normalizeRelativePath(item.file_path ?? '');
    if (itemFile !== normFile) return false;
    const rawTitle = (item.test_title ?? '').trim();
    if (rawTitle) {
      const itemDesc = (item.describe_hierarchy ?? []).map((d) => d.trim()).filter(Boolean);
      if (rawTitle !== candTitle || itemDesc.length !== candDesc.length) return false;
      for (let i = 0; i < itemDesc.length; i++) {
        if (itemDesc[i] !== candDesc[i]) return false;
      }
    } else {
      const { describeHierarchy, testTitle } = resolveManifestIdentity(item);
      if (canonicalNameFromParts(describeHierarchy, testTitle) !== candCanon) return false;
    }
    const itemVariant = (item.variant_key ?? '').trim();
    return itemVariant === '' || itemVariant === '*' || itemVariant === variant;
  };

  if (variant && Array.isArray(plan.excludedByProject[variant])) {
    if (plan.excludedByProject[variant].some(matchesItem)) {
      return true;
    }
  }
  if (plan.excludedWildcard.some(matchesItem)) {
    return true;
  }
  return false;
}

function fetchManifestSyncFailOpen(
  manifestUrl: string,
  apiKey: string,
  timeoutMs: number,
  warn: { write(chunk: string): unknown },
): ManifestResponse | null {
  // Pass URL and API key strictly via child env (never argv) so secrets never appear in process listings.
  const helperScript = `
    const url = process.env.__QP_MANIFEST_URL;
    const key = process.env.__QP_API_KEY;
    const timeoutMs = Number(process.env.__QP_TIMEOUT_MS || '3000');
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), timeoutMs);
    fetch(url, {
      method: 'GET',
      headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' },
      redirect: 'error',
      signal: controller.signal,
    })
      .then(async (res) => {
        clearTimeout(t);
        if (!res.ok) {
          process.stderr.write('HTTP ' + res.status);
          process.exit(2);
        }
        const text = await res.text();
        process.stdout.write(text);
      })
      .catch((err) => {
        clearTimeout(t);
        process.stderr.write(err && err.message ? err.message : String(err));
        process.exit(3);
      });
  `;

  try {
    const stdout = execFileSync(process.execPath, ['-e', helperScript], {
      env: {
        ...process.env,
        __QP_MANIFEST_URL: manifestUrl,
        __QP_API_KEY: apiKey,
        __QP_TIMEOUT_MS: String(timeoutMs),
      },
      timeout: timeoutMs + 1000,
      maxBuffer: 4 * 1024 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const parsed = JSON.parse(stdout) as ManifestResponse;
    if (!parsed || typeof parsed.manifest_version !== 'string' || !Array.isArray(parsed.items)) {
      warn.write('[quarantine-vitest-reporter] fail-open: malformed skip manifest payload\n');
      return null;
    }
    return parsed;
  } catch (err) {
    let detail = err instanceof Error ? err.message : String(err);
    if (err && typeof err === 'object' && 'stderr' in err) {
      const stderrVal = (err as { stderr?: unknown }).stderr;
      const stderrText =
        typeof stderrVal === 'string'
          ? stderrVal.trim()
          : Buffer.isBuffer(stderrVal)
            ? stderrVal.toString('utf8').trim()
            : '';
      if (stderrText) {
        detail = stderrText.split('\n')[0].slice(0, 160);
      } else if ('killed' in err && (err as { killed?: boolean }).killed) {
        detail = `timed out after ${timeoutMs}ms`;
      }
    }
    warn.write(
      `[quarantine-vitest-reporter] fail-open: skip manifest fetch failed (${detail}); running all specs\n`,
    );
    return null;
  }
}

function injectSkipPlanIntoReporters(
  reporters: VitestReporterEntry[],
  skipPlan: QuarantineSkipPlan,
): VitestReporterEntry[] {
  return reporters.map((entry) => {
    if (typeof entry === 'string') {
      if (isQuarantineReporterName(entry)) {
        return [entry, { skipPlan }];
      }
      return entry;
    }
    if (Array.isArray(entry) && typeof entry[0] === 'string' && isQuarantineReporterName(entry[0])) {
      const existingOpts = (entry[1] ?? {}) as Record<string, unknown>;
      return [entry[0], { ...existingOpts, skipPlan }];
    }
    if (
      entry &&
      typeof entry === 'object' &&
      !Array.isArray(entry) &&
      typeof (entry as { setSkipPlan?: unknown }).setSkipPlan === 'function'
    ) {
      (entry as { setSkipPlan: (p: QuarantineSkipPlan) => void }).setSkipPlan(skipPlan);
      return entry;
    }
    return entry;
  });
}

function isQuarantineReporterName(name: string): boolean {
  const norm = name.trim().replace(/\\/g, '/').toLowerCase();
  return (
    norm === '@quarantine/vitest-reporter' ||
    norm.endsWith('/@quarantine/vitest-reporter') ||
    norm.includes('/packages/vitest-reporter/') ||
    norm.includes('quarantine-vitest')
  );
}

function isSkipManifestBypassed(options: WithQuarantineSkipOptions): boolean {
  if (options.skipManifest === false) {
    return true;
  }
  const rawSkip = (process.env.QUARANTINE_SKIP_MANIFEST ?? '').trim().toLowerCase();
  if (rawSkip === 'false' || rawSkip === '0' || rawSkip === 'no') {
    return true;
  }
  const runType = (options.runType ?? process.env.QUARANTINE_RUN_TYPE ?? 'ci').trim().toLowerCase();
  if (runType === 'quarantine_rerun' || runType === 'burn_in' || runType === 'diagnose') {
    return true;
  }
  return false;
}
