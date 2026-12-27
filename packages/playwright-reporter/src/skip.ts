import { execFileSync } from 'node:child_process';

import {
  DEFAULT_API_TIMEOUT_MS,
  QuarantineAPIClient,
  validateEndpointUrl,
} from './client';
import { canonicalNameFromParts, normalizeRelativePath } from './extract';
import type {
  ManifestItem,
  ManifestResponse,
  PlaywrightConfigLike,
  PlaywrightReporterDescription,
  QuarantineSkipPlan,
  RunType,
  TestObservation,
} from './types';

export const DEFAULT_SUITE = 'default';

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
  /** Optional list of project names when projects are not declared on config. */
  projectNames?: string[];
  /** Inject the ephemeral skipPlan into any matching reporter tuple in config.reporter (default true). */
  injectIntoReporter?: boolean;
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
 * Builds an exact Playwright discovery-time grepInvert pattern for a single manifest item.
 * Mirrors packages/qctl/runner/skipfilter.go buildPlaywrightSpecPattern:
 * - Strictly matches the normalized file_path (never basename fallback).
 * - Permits optional Playwright @tags after describe titles and test titles.
 */
export function buildPlaywrightSpecPattern(item: ManifestItem): string {
  const { describeHierarchy, testTitle } = resolveManifestIdentity(item);
  if (!testTitle) return '';
  const normFile = normalizeRelativePath(item.file_path ?? '');
  if (!normFile) return '';

  const segments = [...describeHierarchy, testTitle].map((seg) => escapeRegExp(seg));
  const titlePattern = segments.join('(?:\\s+@\\S+)*\\s+');
  return `(?:^|\\s)${escapeRegExp(normFile)}\\s+${titlePattern}(?:\\s+@\\S+)*$`;
}

export function buildPlaywrightSpecRegex(items: ManifestItem[]): RegExp | null {
  const patterns: string[] = [];
  for (const item of items) {
    const pat = buildPlaywrightSpecPattern(item);
    if (pat) patterns.push(pat);
  }
  if (patterns.length === 0) {
    return null;
  }
  return new RegExp(patterns.join('|'));
}

export function mergeGrepInvert(
  existing: RegExp | RegExp[] | undefined,
  addition: RegExp,
): RegExp | RegExp[] {
  if (!existing) {
    return addition;
  }
  if (Array.isArray(existing)) {
    return [...existing, addition];
  }
  return [existing, addition];
}

/**
 * Fetches the live server-issued skip manifest (`GET /api/v1/repos/{id}/quarantine-manifest?mode=skip`).
 * Fails open (returns null) if API credentials are unset or if the API times out / returns 5xx.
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
 * Applies a server-issued skip manifest to a Playwright configuration at discovery time
 * by setting per-project `grepInvert` regexes (so skipped specs never clutter native
 * Playwright reports with `skipped` rows, and single-project skips never affect other browsers).
 *
 * Also attaches the ephemeral per-run `skipPlan` directly to the `@quarantine/playwright-reporter`
 * entry in `config.reporter` so `skipped_by_manifest` + `manifest_version` are reported back
 * to POST /api/v1/ingest/runs with zero local disk caching (Invariant #6).
 */
export function applyQuarantineSkip<T extends PlaywrightConfigLike>(
  config: T,
  manifest: ManifestResponse | null,
  options: ApplyQuarantineSkipOptions = {},
): T {
  if (!manifest || !manifest.manifest_version || !Array.isArray(manifest.items)) {
    return config;
  }

  const targetSuite = (options.suite ?? process.env.QUARANTINE_SUITE ?? DEFAULT_SUITE).trim() || DEFAULT_SUITE;
  const skipItems = manifest.items.filter((item) => {
    if (item.enforcement_mode !== 'skip') return false;
    const itemSuite = (item.suite ?? '').trim() || DEFAULT_SUITE;
    return itemSuite === targetSuite;
  });

  const excludedByProject: Record<string, ManifestItem[]> = {};
  const excludedWildcard: ManifestItem[] = [];

  let nextConfig: T = { ...config };

  if (Array.isArray(config.projects) && config.projects.length > 0) {
    const nextProjects = config.projects.map((proj) => {
      const projName = (proj.name ?? '').trim();
      const matched = skipItems.filter((item) => {
        const variant = (item.variant_key ?? '').trim();
        if (variant === '' || variant === '*') return true;
        return projName !== '' && variant === projName;
      });
      const validMatched = matched.filter((item) => buildPlaywrightSpecPattern(item) !== '');
      if (validMatched.length === 0) {
        return proj;
      }
      const rx = buildPlaywrightSpecRegex(validMatched);
      if (!rx) {
        return proj;
      }
      if (projName) {
        excludedByProject[projName] = validMatched;
      } else {
        excludedWildcard.push(...validMatched);
      }
      return {
        ...proj,
        grepInvert: mergeGrepInvert(proj.grepInvert ?? config.grepInvert, rx),
      };
    });
    nextConfig = { ...nextConfig, projects: nextProjects };
  } else {
    // Single implicit project: only apply wildcard items safely.
    const wildcardItems = skipItems.filter((item) => {
      const variant = (item.variant_key ?? '').trim();
      return (variant === '' || variant === '*') && buildPlaywrightSpecPattern(item) !== '';
    });
    const rx = buildPlaywrightSpecRegex(wildcardItems);
    if (rx) {
      excludedWildcard.push(...wildcardItems);
      nextConfig = {
        ...nextConfig,
        grepInvert: mergeGrepInvert(config.grepInvert, rx),
      };
    }
  }

  const skipPlan: QuarantineSkipPlan = {
    manifestVersion: manifest.manifest_version,
    suite: targetSuite,
    excludedByProject,
    excludedWildcard,
  };

  if (options.injectIntoReporter !== false && nextConfig.reporter !== undefined) {
    if (typeof nextConfig.reporter === 'string') {
      if (isQuarantineReporterName(nextConfig.reporter)) {
        nextConfig = {
          ...nextConfig,
          reporter: [[nextConfig.reporter, { skipPlan }]],
        };
      }
    } else if (Array.isArray(nextConfig.reporter)) {
      nextConfig = {
        ...nextConfig,
        reporter: injectSkipPlanIntoReporters(nextConfig.reporter, skipPlan),
      };
    }
  }

  return nextConfig;
}

/**
 * Synchronous drop-in helper for `playwright.config.ts`:
 *   export default defineConfig(withQuarantineSkip({ ... }));
 *
 * Fetches the live server-issued skip manifest with a strict 3s timeout in the main runner
 * process (skipped automatically inside Playwright worker processes), applies per-project
 * discovery-time `grepInvert` exclusions, and fails open on any API outage (Invariants #6, #11).
 */
export function withQuarantineSkip<T extends PlaywrightConfigLike>(
  config: T,
  options: WithQuarantineSkipOptions = {},
): T {
  // Never re-fetch inside Playwright worker child processes.
  if (process.env.TEST_WORKER_INDEX !== undefined) {
    return config;
  }

  // Deliberate reruns (HEARTBEAT, BURN_IN, DIAGNOSE) and explicit QUARANTINE_SKIP_MANIFEST=false
  // MUST execute quarantined specs rather than excluding them at discovery time.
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
      `[quarantine-reporter] fail-open: invalid API URL for skip manifest fetch (${err instanceof Error ? err.message : String(err)})\n`,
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
      warn.write('[quarantine-reporter] fail-open: malformed skip manifest payload\n');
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
    warn.write(`[quarantine-reporter] fail-open: skip manifest fetch failed (${detail}); running all specs\n`);
    return null;
  }
}

function injectSkipPlanIntoReporters(
  reporters: PlaywrightReporterDescription[],
  skipPlan: QuarantineSkipPlan,
): PlaywrightReporterDescription[] {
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
    return entry;
  });
}

function isQuarantineReporterName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === '@quarantine/playwright-reporter' ||
    lower.includes('playwright-reporter') ||
    lower.includes('quarantine-reporter')
  );
}

/**
 * Synthesizes `skipped_by_manifest` raw observations for specs excluded at discovery time
 * via `applyQuarantineSkip` / `withQuarantineSkip` that did not appear in executed observations.
 *
 * Respects active projects, sharding, and CLI filters so phantom skipped_by_manifest rows are never fabricated.
 */
export function synthesizeSkippedObservations(
  plan: QuarantineSkipPlan | undefined,
  activeProjects: string[],
  observed: TestObservation[],
  opts?: {
    hasCustomGrep?: boolean;
    hasPositionalFilter?: boolean;
    shardCurrent?: number;
    shardTotal?: number;
  },
): TestObservation[] {
  if (!plan || !plan.manifestVersion) {
    return [];
  }
  // Never fabricate skipped_by_manifest when user narrowed test discovery via --grep or file args.
  if (opts?.hasCustomGrep || opts?.hasPositionalFilter) {
    return [];
  }
  // When sharded across multiple CI machines, emit skipped_by_manifest only once (shard 1).
  if (opts?.shardTotal && opts.shardTotal > 1 && opts.shardCurrent !== 1) {
    return [];
  }

  const activeSet = new Set(activeProjects.map((p) => p.trim()).filter(Boolean));
  const seen = new Set<string>();
  const seenAnyVariant = new Set<string>();

  for (const obs of observed) {
    const suite = (obs.suite ?? '').trim() || DEFAULT_SUITE;
    const normFile = normalizeRelativePath(obs.file_path ?? '');
    const canon = canonicalNameFromParts(obs.describe_hierarchy ?? [], obs.test_title ?? '');
    const variant = (obs.variant ?? '').trim();
    seen.add(dedupKey(suite, normFile, canon, variant));
    seenAnyVariant.add(dedupKey(suite, normFile, canon, '*'));
  }

  const emittedKeys = new Set<string>();
  const out: TestObservation[] = [];

  const pushIfMissing = (item: ManifestItem, effectiveVariant: string) => {
    const suite = (item.suite ?? '').trim() || plan.suite || DEFAULT_SUITE;
    const normFile = normalizeRelativePath(item.file_path ?? '');
    const { describeHierarchy, testTitle } = resolveManifestIdentity(item);
    if (!normFile || !testTitle) return;
    const canon = canonicalNameFromParts(describeHierarchy, testTitle);
    const key = dedupKey(suite, normFile, canon, effectiveVariant);

    if (emittedKeys.has(key)) return;
    if (effectiveVariant === '' || effectiveVariant === '*') {
      if (seenAnyVariant.has(dedupKey(suite, normFile, canon, '*'))) return;
    } else if (seen.has(key)) {
      return;
    }

    emittedKeys.add(key);
    out.push({
      suite,
      file_path: normFile,
      describe_hierarchy: describeHierarchy,
      test_title: testTitle,
      variant: effectiveVariant,
      raw_outcome: 'skipped_by_manifest',
      duration_ms: 0,
      retry_count: 0,
    });
  };

  for (const [projName, items] of Object.entries(plan.excludedByProject)) {
    if (activeSet.size > 0 && !activeSet.has(projName)) {
      continue;
    }
    for (const item of items) {
      const variant = (item.variant_key ?? '').trim();
      const effectiveVariant = variant && variant !== '*' ? variant : projName;
      pushIfMissing(item, effectiveVariant);
    }
  }

  for (const item of plan.excludedWildcard) {
    const variant = (item.variant_key ?? '').trim();
    pushIfMissing(item, variant);
  }

  return out;
}

function dedupKey(suite: string, filePath: string, canonicalName: string, variant: string): string {
  return `${suite}\0${filePath}\0${canonicalName}\0${variant}`;
}

/**
 * Extracts explicit CLI `--project` filter names from process.argv (supports `--project foo`,
 * `--project=foo`, repeated flags, and variadic `--project foo bar`).
 */
export function extractCliProjects(argv: string[]): string[] {
  let startIdx = -1;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === 'test') {
      startIdx = i + 1;
      break;
    }
  }
  if (startIdx < 0) return [];

  const projects: string[] = [];
  for (let i = startIdx; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') break;
    if (arg === '--project') {
      while (i + 1 < argv.length && !argv[i + 1].startsWith('-')) {
        const next = argv[i + 1].trim();
        // Stop before positional file/line filters.
        if (/[\\/.:]/.test(next)) break;
        if (next) projects.push(next);
        i++;
      }
      continue;
    }
    if (arg.startsWith('--project=')) {
      const val = arg.slice('--project='.length).trim();
      if (val) projects.push(val);
    }
  }
  return projects;
}

/**
 * Detects whether process.argv contains positional Playwright file/line filters or scope-narrowing
 * flags (--grep, -g, --grep-invert, --last-failed, --only-changed) that would make
 * skipped_by_manifest synthesis inaccurate.
 */
export function hasNarrowingCliArgs(argv: string[]): boolean {
  const valueFlags = new Set([
    '--config',
    '-c',
    '--max-failures',
    '-x',
    '--output',
    '--project',
    '--repeat-each',
    '--reporter',
    '--retries',
    '--shard',
    '--timeout',
    '--trace',
    '--tsconfig',
    '--workers',
    '-j',
    '--global-timeout',
    '--ui-host',
    '--ui-port',
  ]);

  let startIdx = -1;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === 'test') {
      startIdx = i + 1;
      break;
    }
  }
  if (startIdx < 0) return false;

  for (let i = startIdx; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      return i + 1 < argv.length;
    }
    if (
      arg === '--grep' ||
      arg === '-g' ||
      arg.startsWith('--grep=') ||
      arg === '--grep-invert' ||
      arg.startsWith('--grep-invert=') ||
      arg === '--last-failed' ||
      arg === '--only-changed' ||
      arg.startsWith('--only-changed=')
    ) {
      return true;
    }
    if (arg === '--project') {
      if (i + 1 < argv.length && !argv[i + 1].startsWith('-')) {
        i++;
        while (i + 1 < argv.length && !argv[i + 1].startsWith('-')) {
          if (/[\\/.:]/.test(argv[i + 1])) return true;
          i++;
        }
      }
      continue;
    }
    if (arg.startsWith('--project=')) {
      continue;
    }
    if (valueFlags.has(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith('-')) {
      continue;
    }
    // Positional test file or title pattern.
    return true;
  }
  return false;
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
