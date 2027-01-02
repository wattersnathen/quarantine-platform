export type RawOutcome =
  | 'passed'
  | 'failed'
  | 'skipped'
  | 'skipped_by_manifest'
  | 'timed_out'
  | 'interrupted'
  | 'flaky';

export type EffectiveOutcome =
  | 'PASSED'
  | 'SKIPPED'
  | 'SKIPPED_BY_MANIFEST'
  | 'QUARANTINED_KNOWN'
  | 'QUARANTINED_DRIFT'
  | 'UNQUARANTINED_FAILURE'
  | 'REGRESSION_ESCALATED_FAILURE';

export type EnforcementMode = 'soft_fail' | 'skip';

export type RunType = 'ci' | 'quarantine_rerun' | 'burn_in' | 'diagnose';

export interface AttachmentRef {
  artifact_id?: string;
  name: string;
  filename?: string;
  content_type?: string;
  path?: string;
  size_bytes?: number;
}

export interface TestObservation {
  suite: string;
  file_path: string;
  describe_hierarchy?: string[];
  test_title: string;
  variant?: string;
  raw_outcome: RawOutcome;
  duration_ms: number;
  retry_count: number;
  error_type?: string;
  error_message?: string;
  stack_trace?: string;
  failed_locator?: string;
  artifacts?: AttachmentRef[];
  diagnostic_context?: Record<string, unknown>;
}

export interface RunError {
  message: string;
  stack?: string;
}

export interface ManifestItem {
  quarantine_record_id: string;
  test_spec_id: string;
  test_key: string;
  suite: string;
  file_path: string;
  describe_hierarchy?: string[];
  test_title?: string;
  canonical_name: string;
  variant_key: string;
  current_state: string;
  enforcement_mode: EnforcementMode;
}

export interface ManifestResponse {
  repo_id: string;
  repo_github_full_name: string;
  manifest_version: string;
  generated_at: string;
  items: ManifestItem[];
}

export interface IngestResultItem {
  test_spec_id: string;
  test_key: string;
  file_path: string;
  canonical_name: string;
  variant_key: string;
  raw_outcome: RawOutcome;
  effective_outcome: EffectiveOutcome;
  structural_hash: string | null;
  spec_state: string;
}

export interface IngestRunSummary {
  total: number;
  passed: number;
  skipped: number;
  skipped_by_manifest: number;
  quarantined_known: number;
  quarantined_drift: number;
  unquarantined_failures: number;
  regression_escalated_failures: number;
  run_errors: number;
}

export interface PolicyOverridesSummary {
  non_default_keys: string[];
  config_revision?: string;
}

export interface IngestRunResponse {
  run_id: string;
  repo_id: string;
  repo_github_full_name: string;
  ci_verdict: 'pass' | 'fail';
  shadow_mode?: boolean;
  shadow_verdict?: 'pass' | 'fail' | null;
  pending_approvals_count?: number;
  manifest_version: string | null;
  rerun_job_id?: string | null;
  policy_overrides_active: PolicyOverridesSummary;
  summary: IngestRunSummary;
  results: IngestResultItem[];
  run_errors?: RunError[];
}

export interface IngestRunRequest {
  repo_id: string;
  run_type?: RunType;
  github_run_id?: string;
  branch?: string;
  commit_sha?: string;
  pr_number?: number;
  manifest_version?: string;
  rerun_job_id?: string;
  rerun_execution_key?: string;
  observations: TestObservation[];
  run_errors?: RunError[];
}

export interface PresignedRequestDirective {
  method: 'PUT' | 'GET';
  url: string;
  headers?: Record<string, string>;
  expires_at: string;
}

export interface PresignArtifactUploadRequest {
  repo_id: string;
  test_run_id?: string;
  name: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256_hex?: string;
}

export interface PresignArtifactUploadResponse {
  artifact_id: string;
  repo_id: string;
  object_key: string;
  name: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  upload: PresignedRequestDirective;
}

/**
 * Ephemeral per-run skip directive plan produced by withQuarantineSkip / applyQuarantineSkip.
 * Never persisted across runs (Invariant #6).
 */
export interface QuarantineSkipPlan {
  manifestVersion: string;
  suite: string;
  rootDir?: string;
  defaultVariant?: string;
  runnerWired?: boolean;
  excludedByProject: Record<string, ManifestItem[]>;
  excludedWildcard: ManifestItem[];
}

export interface QuarantineAttachmentInput {
  name: string;
  path?: string;
  body?: string | Uint8Array;
  filename?: string;
  contentType?: string;
}

export interface QuarantineVitestReporterOptions {
  apiUrl?: string;
  apiKey?: string;
  repoId?: string;
  suite?: string;
  /** Optional default variant when Vitest project name is empty (env: QUARANTINE_VARIANT). */
  variant?: string;
  runType?: RunType;
  branch?: string;
  commitSha?: string;
  githubRunId?: string;
  prNumber?: number;
  rerunJobId?: string;
  rerunExecutionKey?: string;
  /** API request timeout in ms (defaults to 3000ms for CI fail-open safety). */
  timeoutMs?: number;
  /** Presigned binary upload timeout in ms (defaults to 15000ms; always fails open). */
  artifactUploadTimeoutMs?: number;
  /** Total wall-clock budget in ms for the entire artifact upload phase (defaults to max(artifactUploadTimeoutMs, 20000)). */
  artifactTotalTimeoutMs?: number;
  /** Upload attached failure artifacts via presigned S3/R2 URLs (default true). */
  uploadArtifacts?: boolean;
  /** Upload artifacts only for failing tests (default) or for all tests (forced 'all' on runType='diagnose'). */
  uploadArtifactsFor?: 'failed' | 'all';
  /** Maximum single artifact size in bytes (default 50 MiB). */
  maxArtifactSizeBytes?: number;
  /** Maximum concurrent artifact uploads (default 4). */
  artifactConcurrency?: number;
  /** Print muted [QUARANTINED] console output summary (default true). */
  consoleOutput?: boolean;
  /** Enable ANSI colors in console output (default auto-detected from TTY / NO_COLOR). */
  colors?: boolean;
  /** Allow plain http:// ONLY for loopback hosts (localhost / 127.0.0.1 / ::1) during local dev/tests. */
  allowInsecureLoopback?: boolean;
  /** Ephemeral per-run skip plan injected by withQuarantineSkip / applyQuarantineSkip. */
  skipPlan?: QuarantineSkipPlan;
  /** Optional tenant-owned diagnostic context links/fields merged onto each observation. */
  diagnosticContext?: Record<string, unknown>;
  /** Optional output stream for console summary (defaults to process.stdout). */
  writeStream?: { write(chunk: string): unknown };
  /** Optional warning stream for fail-open diagnostics (defaults to process.stderr). */
  warnStream?: { write(chunk: string): unknown };
  /** Optional exit code setter hook for deterministic unit tests (defaults to setting process.exitCode). */
  setExitCode?: (code: number) => void;
  /** Optional custom fetch implementation (primarily for unit tests). */
  fetchImpl?: typeof fetch;
}

export type VitestReporterEntry =
  | string
  | [string]
  | [string, object]
  | object;

export interface VitestTestConfigLike {
  name?: string;
  root?: string;
  testNamePattern?: RegExp | string;
  reporters?: string | VitestReporterEntry[];
  projects?: Array<string | VitestProjectConfigLike>;
  [key: string]: unknown;
}

export interface VitestProjectConfigLike {
  root?: string;
  test?: VitestTestConfigLike;
  [key: string]: unknown;
}

export interface VitestConfigLike {
  root?: string;
  test?: VitestTestConfigLike;
  [key: string]: unknown;
}
