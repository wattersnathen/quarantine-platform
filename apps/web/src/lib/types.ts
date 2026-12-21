export type SpecState =
  | 'HEALTHY'
  | 'PROPOSED_QUARANTINE'
  | 'QUARANTINED'
  | 'DRIFT_DETECTED'
  | 'DIAGNOSING'
  | 'REGRESSION_ESCALATED'
  | 'CANDIDATE_RECOVERY'
  | 'PROPOSED_UNQUARANTINE'
  | 'RETIRED';

export type EnforcementMode = 'soft_fail' | 'skip';

export interface APIErrorPayload {
  code?: string;
  error: string;
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  external_auth_org_id: string | null;
  plan_limits: Record<string, unknown>;
  created_at: string;
}

export interface Repository {
  id: string;
  org_id: string;
  github_full_name: string;
  github_installation_id: number | null;
  policy_config: Record<string, unknown>;
  created_at: string;
}

export interface APIKey {
  id: string;
  org_id: string;
  repo_id: string | null;
  name: string;
  key_prefix: string;
  actor_type: 'ci' | 'agent' | 'user';
  scopes: string[];
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface CreateAPIKeyResponse {
  api_key: APIKey;
  plaintext_key: string;
}

export interface EffectivePolicy {
  default_enforcement_mode: EnforcementMode;
  sla_days: number;
  burn_in_runs: number;
  auto_unquarantine_after_burnin: boolean;
  drift_blocks_ci: boolean;
  max_quarantined_specs: number;
  agents_cannot_self_approve: boolean;
  jira_done_requires_burnin: boolean;
}

export interface FieldProvenance {
  source: 'platform_default' | 'org_policy' | 'repo_config' | 'spec_override';
  ref?: string;
  default_value?: unknown;
  clamped_by?: string;
}

export interface ClampedField {
  key: string;
  requested: unknown;
  applied: unknown;
  limit_source: string;
  reason: string;
}

export interface ResolvedPolicySnapshot {
  effective: EffectivePolicy;
  provenance: Record<string, FieldProvenance>;
  non_default_keys: string[];
  clamped: ClampedField[];
  config_revision?: string;
}

export interface FailureSignature {
  id: string;
  structural_hash: string;
  error_type: string;
  normalized_message: string;
  stack_anchor: string[];
  failed_locator: string;
  is_primary: boolean;
  created_at: string;
}

export interface DomainEvent {
  seq: number;
  event_id: string;
  event_type: string;
  aggregate_id: string;
  actor_id: string;
  actor_type: string;
  payload: Record<string, unknown>;
  occurred_at: string;
}

export interface QuarantineDetail {
  id: string;
  org_id: string;
  repo_id: string;
  test_spec_id: string;
  test_key: string;
  suite: string;
  file_path: string;
  canonical_name: string;
  variant_key: string;
  status: SpecState;
  spec_current_state: SpecState;
  enforcement_mode: EnforcementMode;
  reason_summary: string;
  owner_handle: string;
  created_by_actor: string;
  approved_by_user: string | null;
  masked_ci_hits: number;
  sla_due_at: string | null;
  quarantined_at: string | null;
  resolved_at: string | null;
  signatures: FailureSignature[];
  events?: DomainEvent[];
  created_at: string;
  updated_at: string;
}

export interface TestSpecSummary {
  id: string;
  org_id: string;
  repo_id: string;
  repo_github_full_name: string;
  test_key: string;
  suite: string;
  file_path: string;
  describe_hierarchy: string[];
  test_title: string;
  canonical_name: string;
  variant_key: string;
  owner_team: string;
  current_state: SpecState;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
  active_quarantine_id: string | null;
  active_enforcement_mode: EnforcementMode | null;
  active_masked_ci_hits: number | null;
  active_sla_due_at: string | null;
  latest_raw_outcome: string | null;
  latest_effective_outcome: string | null;
  latest_run_at: string | null;
}

export interface SpecRunResult {
  id: string;
  test_run_id: string;
  test_spec_id: string;
  raw_outcome: string;
  effective_outcome: string;
  structural_hash: string | null;
  error_type: string;
  error_message: string;
  stack_trace: string;
  failed_locator: string;
  duration_ms: number;
  retry_count: number;
  run_type: string;
  github_run_id: string | null;
  branch: string;
  commit_sha: string;
  pr_number: number | null;
  ci_verdict: 'pass' | 'fail';
  created_at: string;
}

export interface TestSpecDetail {
  spec: TestSpecSummary;
  active_quarantine: QuarantineDetail | null;
  quarantine_history: QuarantineDetail[];
  recent_results: SpecRunResult[];
}
