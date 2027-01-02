import * as crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';

import type {
  IngestRunRequest,
  IngestRunResponse,
  ManifestResponse,
  PresignArtifactUploadRequest,
  PresignArtifactUploadResponse,
  PresignedRequestDirective,
} from './types.js';

export const DEFAULT_API_TIMEOUT_MS = 3000;
export const DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS = 15000;

export interface ClientConfig {
  apiUrl: string;
  apiKey: string;
  timeoutMs?: number;
  artifactUploadTimeoutMs?: number;
  allowInsecureLoopback?: boolean;
  fetchImpl?: typeof fetch;
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

/**
 * Enforces HTTPS transport security before attaching Bearer secrets or uploading binary artifacts
 * (Invariant #23 / CWE-319). Plain http:// is allowed ONLY for loopback hosts when explicitly opted in.
 * Rejects embedded credentials and fragments universally, and rejects query strings on base API URLs.
 */
export function validateEndpointUrl(
  rawUrl: string,
  allowInsecureLoopback = false,
  allowQuery = false,
): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error('URL is required');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new Error(`Invalid URL: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!parsed.host) {
    throw new Error('URL must include a host');
  }
  if (parsed.username || parsed.password) {
    throw new Error('URL must not contain embedded credentials');
  }
  if (parsed.hash) {
    throw new Error('URL must not contain a fragment');
  }
  if (!allowQuery && parsed.search) {
    throw new Error('Base API URL must not contain query parameters');
  }
  if (parsed.protocol === 'https:') {
    return parsed;
  }
  if (parsed.protocol === 'http:' && allowInsecureLoopback && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw new Error(
    `Refusing non-HTTPS URL (${parsed.protocol}//${parsed.host}); enable allowInsecureLoopback only for localhost/127.0.0.1 tests`,
  );
}

export class QuarantineAPIError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'QuarantineAPIError';
    this.status = status;
    this.code = code;
  }
}

export class QuarantineAPIClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly artifactUploadTimeoutMs: number;
  private readonly allowInsecureLoopback: boolean;
  private readonly fetchImpl: typeof fetch;

  constructor(cfg: ClientConfig) {
    const validated = validateEndpointUrl(cfg.apiUrl, Boolean(cfg.allowInsecureLoopback));
    this.baseUrl = validated.toString().replace(/\/+$/, '');
    this.apiKey = cfg.apiKey.trim();
    if (!this.apiKey) {
      throw new Error('apiKey is required');
    }
    this.timeoutMs = cfg.timeoutMs && cfg.timeoutMs > 0 ? cfg.timeoutMs : DEFAULT_API_TIMEOUT_MS;
    this.artifactUploadTimeoutMs =
      cfg.artifactUploadTimeoutMs && cfg.artifactUploadTimeoutMs > 0
        ? cfg.artifactUploadTimeoutMs
        : DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_MS;
    this.allowInsecureLoopback = Boolean(cfg.allowInsecureLoopback);
    this.fetchImpl = cfg.fetchImpl ?? globalThis.fetch;
  }

  async fetchSkipManifest(repoId: string): Promise<ManifestResponse> {
    const encoded = encodeURIComponent(repoId.trim());
    return this.requestJson<ManifestResponse>(
      'GET',
      `/api/v1/repos/${encoded}/quarantine-manifest?mode=skip`,
      undefined,
      this.timeoutMs,
    );
  }

  async presignArtifactUpload(
    req: PresignArtifactUploadRequest,
    timeoutMsOverride?: number,
  ): Promise<PresignArtifactUploadResponse> {
    const effectiveTimeout =
      timeoutMsOverride && timeoutMsOverride > 0
        ? Math.min(this.timeoutMs, timeoutMsOverride)
        : this.timeoutMs;
    return this.requestJson<PresignArtifactUploadResponse>(
      'POST',
      '/api/v1/artifacts/presign',
      req,
      effectiveTimeout,
    );
  }

  async uploadFileToPresignedUrl(
    directive: PresignedRequestDirective,
    fileBytes: Buffer,
    timeoutMsOverride?: number,
  ): Promise<void> {
    if (directive.method !== 'PUT') {
      throw new Error(`Unsupported presigned upload method ${directive.method}`);
    }
    const validated = validateEndpointUrl(directive.url, this.allowInsecureLoopback, true);

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(directive.headers ?? {})) {
      headers[k] = v;
    }
    if (!headers['Content-Length'] && !headers['content-length']) {
      headers['Content-Length'] = String(fileBytes.byteLength);
    }

    const effectiveTimeout =
      timeoutMsOverride && timeoutMsOverride > 0
        ? Math.min(this.artifactUploadTimeoutMs, timeoutMsOverride)
        : this.artifactUploadTimeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeout);
    try {
      const res = await this.fetchImpl(validated.toString(), {
        method: 'PUT',
        headers,
        body: new Uint8Array(fileBytes),
        redirect: 'error',
        signal: controller.signal,
      });
      // Always drain/cancel response stream on both 2xx and non-2xx so Undici releases sockets cleanly.
      try {
        await res.body?.cancel();
      } catch {
        // ignore body cancel errors
      }
      if (!res.ok) {
        throw new QuarantineAPIError(
          res.status,
          `Presigned artifact upload failed (HTTP ${res.status})`,
        );
      }
    } finally {
      clearTimeout(timer);
    }
  }

  async uploadLocalArtifact(params: {
    repoId: string;
    name: string;
    filePath: string;
    filename?: string;
    contentType: string;
    maxSizeBytes: number;
    timeoutMs?: number;
  }): Promise<PresignArtifactUploadResponse> {
    const lstat = await fs.lstat(params.filePath);
    if (!lstat.isFile()) {
      throw new Error(
        `Artifact path is not a regular file (symlinks rejected): ${path.basename(params.filePath)}`,
      );
    }
    if (lstat.size <= 0 || lstat.size > params.maxSizeBytes) {
      throw new Error(
        `Artifact size ${lstat.size} bytes is outside allowed bounds (1..${params.maxSizeBytes})`,
      );
    }

    const bytes = await readBoundedRegularFile(params.filePath, params.maxSizeBytes);
    const customName = params.filename ? path.basename(params.filename.trim()) : '';
    const filename = customName || path.basename(params.filePath) || `${params.name}.bin`;
    return this.uploadMemoryArtifact({
      repoId: params.repoId,
      name: params.name,
      filename,
      contentType: params.contentType,
      bytes,
      maxSizeBytes: params.maxSizeBytes,
      timeoutMs: params.timeoutMs,
    });
  }

  async uploadMemoryArtifact(params: {
    repoId: string;
    name: string;
    filename: string;
    contentType: string;
    bytes: Buffer;
    maxSizeBytes: number;
    timeoutMs?: number;
  }): Promise<PresignArtifactUploadResponse> {
    if (params.bytes.byteLength <= 0 || params.bytes.byteLength > params.maxSizeBytes) {
      throw new Error(
        `Artifact size ${params.bytes.byteLength} bytes is outside allowed bounds (1..${params.maxSizeBytes})`,
      );
    }
    const safeFilename = path.basename(params.filename.trim()) || `${params.name}.bin`;
    const sha256Hex = crypto.createHash('sha256').update(params.bytes).digest('hex');
    const deadlineMs =
      params.timeoutMs && params.timeoutMs > 0 ? Date.now() + params.timeoutMs : undefined;
    const presigned = await this.presignArtifactUpload(
      {
        repo_id: params.repoId,
        name: params.name,
        filename: safeFilename,
        content_type: params.contentType,
        size_bytes: params.bytes.byteLength,
        sha256_hex: sha256Hex,
      },
      params.timeoutMs,
    );
    let putTimeoutMs = params.timeoutMs;
    if (deadlineMs !== undefined) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new Error(
          `Artifact upload deadline (${params.timeoutMs}ms) exceeded before PUT for ${params.name}`,
        );
      }
      putTimeoutMs = remainingMs;
    }
    await this.uploadFileToPresignedUrl(presigned.upload, params.bytes, putTimeoutMs);
    return presigned;
  }

  async ingestRun(payload: IngestRunRequest): Promise<IngestRunResponse> {
    return this.requestJson<IngestRunResponse>(
      'POST',
      '/api/v1/ingest/runs',
      payload,
      this.timeoutMs,
    );
  }

  private async requestJson<T>(
    method: 'GET' | 'POST',
    endpointPath: string,
    body: unknown,
    timeoutMs: number,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: 'application/json',
      };
      let encodedBody: string | undefined;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        encodedBody = JSON.stringify(body);
      }

      const res = await this.fetchImpl(`${this.baseUrl}${endpointPath}`, {
        method,
        headers,
        body: encodedBody,
        redirect: 'error',
        signal: controller.signal,
      });

      if (!res.ok) {
        let message = `API ${method} ${endpointPath} failed (${res.status})`;
        let code: string | undefined;
        try {
          const parsed = (await res.json()) as { error?: string; code?: string };
          if (parsed?.error) message = parsed.error;
          if (parsed?.code) code = parsed.code;
        } catch {
          // ignore non-JSON body
        }
        throw new QuarantineAPIError(res.status, message, code);
      }

      return (await res.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  }
}

async function readBoundedRegularFile(filePath: string, maxSizeBytes: number): Promise<Buffer> {
  // Use O_NOFOLLOW when supported by the OS to eliminate lstat -> open symlink TOCTOU races.
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  const fh = await fs.open(filePath, openFlags);
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new Error('Artifact descriptor is not a regular file');
    }
    if (st.size <= 0 || st.size > maxSizeBytes) {
      throw new Error(
        `Artifact size ${st.size} bytes is outside allowed bounds (1..${maxSizeBytes})`,
      );
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, maxSizeBytes);
    const buf = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxSizeBytes) {
        throw new Error(`Artifact exceeded max size of ${maxSizeBytes} bytes while reading`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    if (total === 0) {
      throw new Error('Artifact file is empty');
    }
    return Buffer.concat(chunks, total);
  } finally {
    await fh.close();
  }
}
