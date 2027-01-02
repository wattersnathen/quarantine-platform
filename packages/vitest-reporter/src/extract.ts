import * as path from 'node:path';

import type { QuarantineAttachmentInput, RawOutcome } from './types.js';

// Strips ECMA-48 CSI sequences, OSC sequences, and 2-byte ESC sequences.
const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;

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

const MIME_TO_DEFAULT_EXT: Record<string, string> = {
  'application/zip': '.zip',
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/webp': '.webp',
  'video/webm': '.webm',
  'text/plain': '.txt',
  'text/markdown': '.md',
  'application/json': '.json',
  'application/octet-stream': '.bin',
};

export function stripAnsi(input: string): string {
  return input.replace(ANSI_ESCAPE_RE, '');
}

export function extractVitestErrorType(
  rawName: string | undefined,
  message: string,
  stack: string,
): string {
  const cleanName = stripAnsi((rawName ?? '').trim());
  if (cleanName && /^[A-Za-z][A-Za-z0-9_]*Error$/.test(cleanName)) {
    return cleanName;
  }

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
  if (lower.includes('test timed out') || (lower.includes('timeout') && lower.includes('exceeded'))) {
    return 'TimeoutError';
  }
  if (lower.includes('expect(') || lower.includes('expected ')) {
    return 'AssertionError';
  }
  return cleanName;
}

export function extractVitestLocator(message: string, stack: string): string {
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

export function normalizeVitestFilePath(moduleId: string, rootDir?: string): string {
  const trimmed = moduleId.trim();
  if (!trimmed) return '';
  let rel = trimmed;
  if (rootDir && path.isAbsolute(trimmed)) {
    const candidate = path.relative(rootDir, trimmed);
    if (candidate && !candidate.startsWith('..') && !path.isAbsolute(candidate)) {
      rel = candidate;
    }
  }
  return normalizeRelativePath(rel);
}

export function mapVitestOutcome(params: {
  state: string;
  flaky?: boolean;
  retryCount?: number;
  errorMessage?: string;
  stackTrace?: string;
  reason?: string;
}): RawOutcome {
  const state = params.state.trim().toLowerCase();
  switch (state) {
    case 'passed':
      if (params.flaky || (params.retryCount ?? 0) > 0) {
        return 'flaky';
      }
      return 'passed';
    case 'skipped':
    case 'pending':
      return 'skipped';
    case 'failed': {
      const combined = `${params.errorMessage ?? ''}\n${params.stackTrace ?? ''}`.toLowerCase();
      if (
        combined.includes('test timed out') ||
        combined.includes('hook timed out') ||
        (combined.includes('timeout') && combined.includes('exceeded'))
      ) {
        return 'timed_out';
      }
      if (params.reason === 'interrupted') {
        return 'interrupted';
      }
      return 'failed';
    }
    default:
      return 'failed';
  }
}

export function isFailureOutcome(outcome: RawOutcome): boolean {
  return outcome === 'failed' || outcome === 'timed_out' || outcome === 'interrupted';
}

/**
 * Resolves and validates a safe allowlisted MIME type for an attachment file or in-memory buffer.
 * Returns null for unsupported or XSS-capable types (e.g. text/html, image/svg+xml).
 */
export function resolveUploadableContentType(
  rawContentType: string | undefined,
  filePathOrName: string,
): string | null {
  const baseMime = (rawContentType ?? '').split(';')[0].trim().toLowerCase();
  if (baseMime) {
    return ALLOWED_ARTIFACT_MIME_TYPES.has(baseMime) ? baseMime : null;
  }
  const ext = path.extname(filePathOrName).toLowerCase();
  const inferred = EXT_TO_MIME[ext];
  if (inferred && ALLOWED_ARTIFACT_MIME_TYPES.has(inferred)) {
    return inferred;
  }
  return null;
}

export function defaultFilenameForArtifact(name: string, contentType: string): string {
  const safeStem = name
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^[._]+/, '');
  const stem = safeStem || 'artifact';
  const ext = MIME_TO_DEFAULT_EXT[contentType] ?? '.bin';
  if (path.extname(stem)) {
    return stem;
  }
  return `${stem}${ext}`;
}

export function canonicalNameFromParts(describeHierarchy: string[], testTitle: string): string {
  const parts = describeHierarchy.map((s) => s.trim()).filter(Boolean);
  const title = testTitle.trim();
  if (title) parts.push(title);
  return parts.join(' > ');
}

export const QUARANTINE_ATTACHMENTS_META_KEY = 'quarantineAttachments';

interface VitestTaskMetaCarrier {
  task?: { meta?: Record<string, unknown> };
  meta?: Record<string, unknown>;
}

/**
 * Helper for attaching failure evidence (screenshots, logs, JSON dumps, traces) inside Vitest tests.
 * Stored on `task.meta.quarantineAttachments` and uploaded via presigned S3/R2 URLs ONLY when the
 * test fails (or on `runType: 'diagnose'`).
 */
export function attachQuarantineArtifact(
  contextOrTask: VitestTaskMetaCarrier,
  attachment: QuarantineAttachmentInput,
): void {
  const meta = contextOrTask.task?.meta ?? contextOrTask.meta;
  if (!meta || typeof meta !== 'object') {
    throw new Error(
      'attachQuarantineArtifact requires a Vitest test context ({ task }) or task object with a writable meta property',
    );
  }
  const existing = Array.isArray(meta[QUARANTINE_ATTACHMENTS_META_KEY])
    ? (meta[QUARANTINE_ATTACHMENTS_META_KEY] as QuarantineAttachmentInput[])
    : [];
  existing.push({
    name: attachment.name,
    ...(attachment.path ? { path: attachment.path } : {}),
    ...(attachment.body !== undefined ? { body: attachment.body } : {}),
    ...(attachment.filename ? { filename: attachment.filename } : {}),
    ...(attachment.contentType ? { contentType: attachment.contentType } : {}),
  });
  meta[QUARANTINE_ATTACHMENTS_META_KEY] = existing;
}
