import * as path from 'node:path';

import type { RawOutcome } from './types';

const ANSI_ESCAPE_RE = /\x1b\[[0-9;]*[a-zA-Z]/g;
const ERROR_TYPE_RE = /^([A-Za-z][A-Za-z0-9_]*Error)\s*:/m;
const LOCATOR_RE =
  /(?:waiting for\s+)?(locator\([^)]+\)|getBy[A-Za-z]+\([^)]+\)|selector\s+"[^"]+"|selector\s+'[^']+')/i;

const ALLOWED_ARTIFACT_MIME_TYPES = new Set([
  'application/zip',
  'image/png',
  'image/jpeg',
  'image/webp',
  'video/webm',
  'text/plain',
  'text/markdown',
  'application/json',
  'application/octet-stream',
]);

const EXT_TO_MIME: Record<string, string> = {
  '.zip': 'application/zip',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.webm': 'video/webm',
  '.txt': 'text/plain',
  '.log': 'text/plain',
  '.md': 'text/markdown',
  '.json': 'application/json',
};

export function stripAnsi(input: string): string {
  return input.replace(ANSI_ESCAPE_RE, '');
}

/**
 * Mirrors pkg/report/playwright.go extractPlaywrightErrorType for identical Stage 1
 * fingerprinting between Tier 0 (qctl) and Tier 1 (@quarantine/playwright-reporter).
 */
export function extractPlaywrightErrorType(message: string, stack: string): string {
  const cleanMsg = stripAnsi(message);
  const cleanStack = stripAnsi(stack);

  const msgMatch = ERROR_TYPE_RE.exec(cleanMsg);
  if (msgMatch?.[1]) {
    return msgMatch[1];
  }
  const stackMatch = ERROR_TYPE_RE.exec(cleanStack);
  if (stackMatch?.[1]) {
    return stackMatch[1];
  }
  const lower = cleanMsg.toLowerCase();
  if (lower.includes('timeout') && lower.includes('exceeded')) {
    return 'TimeoutError';
  }
  if (lower.includes('expect(')) {
    return 'ExpectError';
  }
  return '';
}

/**
 * Mirrors pkg/report/playwright.go extractPlaywrightLocator for identical Stage 1
 * structural hashing across Tier 0 and Tier 1.
 */
export function extractPlaywrightLocator(message: string, stack: string): string {
  const cleanMsg = stripAnsi(message);
  const m1 = LOCATOR_RE.exec(cleanMsg);
  if (m1?.[1]) {
    return m1[1].trim();
  }
  const cleanStack = stripAnsi(stack);
  const m2 = LOCATOR_RE.exec(cleanStack);
  if (m2?.[1]) {
    return m2[1].trim();
  }
  return '';
}

/**
 * Normalizes a spec file path relative to project.testDir (matching Playwright's built-in
 * JSON reporter `spec.file` so Tier 0 and Tier 1 produce identical server test_key values).
 */
export function normalizeSpecFilePath(
  absoluteFilePath: string,
  testDir?: string,
  rootDir?: string,
): string {
  const trimmed = absoluteFilePath.trim();
  if (!trimmed) return '';

  let rel = trimmed;
  if (testDir && path.isAbsolute(trimmed)) {
    const candidate = path.relative(testDir, trimmed);
    if (candidate && !candidate.startsWith('..') && !path.isAbsolute(candidate)) {
      rel = candidate;
    } else if (rootDir) {
      rel = path.relative(rootDir, trimmed);
    }
  } else if (rootDir && path.isAbsolute(trimmed)) {
    rel = path.relative(rootDir, trimmed);
  }

  return normalizeRelativePath(rel);
}

export function normalizeRelativePath(raw: string): string {
  let out = raw.trim().replace(/\\/g, '/');
  while (out.startsWith('./')) {
    out = out.slice(2);
  }
  while (out.startsWith('/')) {
    out = out.slice(1);
  }
  return out;
}

/**
 * Extracts clean describe hierarchy from Playwright TestCase.titlePath().
 * titlePath() is typically [rootTitle, projectName, filePath, ...describeTitles, testTitle].
 */
export function extractDescribeHierarchy(
  titlePath: string[],
  projectName: string,
  normalizedFilePath: string,
  testTitle: string,
): string[] {
  const clean = titlePath.map((s) => s.trim()).filter((s) => s.length > 0);
  if (clean.length === 0) {
    return [];
  }

  let start = 0;
  if (projectName && clean[start] === projectName.trim()) {
    start++;
  }
  if (start < clean.length) {
    const maybeFile = normalizeRelativePath(clean[start]);
    if (
      maybeFile === normalizedFilePath ||
      path.basename(maybeFile) === path.basename(normalizedFilePath)
    ) {
      start++;
    }
  }

  let end = clean.length;
  if (end > start && clean[end - 1] === testTitle.trim()) {
    end--;
  }

  return clean.slice(start, end);
}

/**
 * Mirrors pkg/report/playwright.go mapPlaywrightOutcome.
 */
export function mapPlaywrightOutcome(
  aggregateOutcome: string,
  expectedStatus: string,
  lastAttemptStatus?: string,
): RawOutcome {
  const agg = aggregateOutcome.trim().toLowerCase();
  const last = (lastAttemptStatus ?? '').trim().toLowerCase();
  const exp = expectedStatus.trim().toLowerCase();

  switch (agg) {
    case 'flaky':
      return 'flaky';
    case 'skipped':
      return 'skipped';
    case 'expected':
      return 'passed';
    case 'unexpected':
      if (last === 'timedout') return 'timed_out';
      if (last === 'interrupted') return 'interrupted';
      return 'failed';
    default:
      break;
  }

  if (!last) return 'skipped';
  switch (last) {
    case 'passed':
      return exp === 'failed' ? 'failed' : 'passed';
    case 'timedout':
      return 'timed_out';
    case 'interrupted':
      return 'interrupted';
    case 'skipped':
      return 'skipped';
    default:
      return exp === 'failed' ? 'passed' : 'failed';
  }
}

export function isFailureOutcome(outcome: RawOutcome): boolean {
  return outcome === 'failed' || outcome === 'timed_out' || outcome === 'interrupted';
}

/**
 * Resolves and validates a safe allowlisted MIME type for an attachment file.
 * Returns null for unsupported or XSS-capable types (e.g. text/html, image/svg+xml).
 */
export function resolveUploadableContentType(
  rawContentType: string | undefined,
  filePath: string,
): string | null {
  const baseMime = (rawContentType ?? '').split(';')[0].trim().toLowerCase();
  if (baseMime && ALLOWED_ARTIFACT_MIME_TYPES.has(baseMime)) {
    return baseMime;
  }
  if (baseMime && !ALLOWED_ARTIFACT_MIME_TYPES.has(baseMime)) {
    // Explicitly disallow dangerous types like text/html or image/svg+xml even if extension differs.
    return null;
  }
  const ext = path.extname(filePath).toLowerCase();
  const inferred = EXT_TO_MIME[ext];
  if (inferred && ALLOWED_ARTIFACT_MIME_TYPES.has(inferred)) {
    return inferred;
  }
  return null;
}

export function canonicalNameFromParts(describeHierarchy: string[], testTitle: string): string {
  const parts = describeHierarchy.map((s) => s.trim()).filter(Boolean);
  const title = testTitle.trim();
  if (title) parts.push(title);
  return parts.join(' > ');
}
