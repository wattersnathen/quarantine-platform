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
  auto_propose_enabled?: boolean;
  auto_propose_min_distinct_prs?: number;
  auto_propose_window_hours?: number;
  proposal_ttl_hours?: number;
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

export interface AttachmentRef {
  artifact_id?: string;
  name?: string;
  filename?: string;
  content_type?: string;
  path?: string;
  url?: string;
  size_bytes?: number;
}

export interface PresignArtifactDownloadResponse {
  artifact_id: string;
  name: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  download: {
    method: 'GET';
    url: string;
    expires_at: string;
  };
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
  artifact_urls?: AttachmentRef[];
  diagnostic_context?: Record<string, unknown>;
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

export type DriftVerdict =
  | 'SAME_FAILURE_SIGNATURE'
  | 'NEW_FAILURE_SIGNATURE'
  | 'UNCERTAIN';

export type DriftDiagnosisStatus = 'OPEN' | 'DIAGNOSING' | 'RESOLVED' | 'AUTO_ALIASED';

export type DriftResolutionAction =
  | 'append_signature'
  | 'escalate_regression'
  | 'link_fix_pr';

export interface DriftIncidentSummary {
  id: string;
  org_id: string;
  repo_id: string;
  repo_github_full_name: string;
  quarantine_record_id: string;
  test_spec_id: string;
  trigger_result_id: string;
  suite: string;
  file_path: string;
  canonical_name: string;
  variant_key: string;
  spec_current_state: SpecState;
  quarantine_status: SpecState;
  enforcement_mode: EnforcementMode;
  reason_summary: string;
  owner_handle: string;
  observed_hash: string;
  observed_error_type: string;
  observed_normalized_message: string;
  observed_stack_anchor: string[];
  observed_failed_locator: string;
  closest_signature_id: string | null;
  vector_similarity: number | null;
  embedding_model: string | null;
  judge_model: string;
  llm_verdict: DriftVerdict;
  confidence: number;
  explanation: string;
  diagnosis_status: DriftDiagnosisStatus;
  assigned_actor: string;
  resolution_action: string | null;
  resolution_notes: string;
  fix_pr_url: string;
  resolved_by_actor: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface DriftObservedResult {
  test_run_id: string;
  trigger_result_id: string;
  run_type: string;
  github_run_id: string | null;
  branch: string;
  commit_sha: string;
  pr_number: number | null;
  raw_error_type: string;
  raw_error_message: string;
  raw_stack_trace: string;
  raw_failed_locator: string;
  artifact_urls: AttachmentRef[];
  diagnostic_context: Record<string, unknown>;
  duration_ms: number;
  retry_count: number;
  observed_at: string;
}

export interface DriftIncidentDetail extends DriftIncidentSummary {
  baseline_signatures: FailureSignature[];
  observed_result: DriftObservedResult;
}

export interface RerunJobSummary {
  id: string;
  mode: 'HEARTBEAT' | 'BURN_IN' | 'DIAGNOSE';
  status: string;
  target_iterations: number;
  passed_iterations: number;
  failed_iterations: number;
  ref: string;
  created_at: string;
}

export interface ResolveDriftIncidentResponse {
  incident: DriftIncidentDetail;
  rerun_job?: RerunJobSummary;
}

export interface AnalyticsSummary {
  ci_runs_total: number;
  ci_runs_unblocked: number;
  ci_unblocked_rate_pct: number;
  masked_known_failures: number;
  skipped_by_manifest_count: number;
  total_noise_events_saved: number;
  drift_detected_count: number;
  unquarantined_failures_count: number;
  active_quarantines: number;
  total_budget_capacity: number;
  budget_utilization_pct: number;
  sla_breached_active: number;
  quarantines_activated: number;
  quarantines_unquarantined: number;
  quarantines_retired: number;
  mttu_mean_hours: number | null;
  mttu_median_hours: number | null;
  mttu_sample_size: number;
}

export interface AnalyticsDailyPoint {
  date: string;
  ci_runs_total: number;
  ci_runs_unblocked: number;
  masked_known_failures: number;
  skipped_by_manifest_count: number;
  drift_detected_count: number;
  quarantines_activated: number;
  quarantines_unquarantined: number;
  quarantines_retired: number;
}

export interface RepoBudgetMetrics {
  repo_id: string;
  github_full_name: string;
  active_quarantines: number;
  max_quarantined_specs: number;
  utilization_pct: number;
  sla_breached_count: number;
  ci_runs_unblocked: number;
  masked_known_failures: number;
  skipped_by_manifest_count: number;
  mttu_mean_hours: number | null;
}

export interface TeamSLAHeatmapRow {
  team: string;
  active_total: number;
  within_sla: number;
  breached_tier_1: number;
  breached_tier_2: number;
  breached_tier_3: number;
  breached_total: number;
  masked_ci_hits: number;
  oldest_overdue_hours: number | null;
}

export interface StateBreakdownItem {
  status: SpecState;
  count: number;
}

export interface AnalyticsOverviewResponse {
  window_days: number;
  from_date: string;
  to_date: string;
  repo_id: string | null;
  generated_at: string;
  summary: AnalyticsSummary;
  daily_series: AnalyticsDailyPoint[];
  repo_budgets: RepoBudgetMetrics[];
  team_sla_heatmap: TeamSLAHeatmapRow[];
  state_breakdown: StateBreakdownItem[];
}

export type ApprovalRequestType = 'QUARANTINE_PROPOSAL' | 'UNQUARANTINE_PROPOSAL';

export type ApprovalDecision = 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';

export interface EvaluatedPRDiffEvidence {
  pr_number: number;
  verified_commit_sha?: string;
  checked_files?: string[];
  has_overlap: boolean;
  spec_overlap: boolean;
  stack_overlap: boolean;
  stack_truncated?: boolean;
  empty_diff?: boolean;
  overlapping_spec_files?: string[];
  overlapping_stack_files?: string[];
  diff_error?: string;
}

export interface SemanticCheckEvidence {
  executed?: boolean;
  status?: string;
  verdict?: string;
  confidence?: number;
  summary?: string;
  model?: string;
  reason?: string;
  error?: string;
}

export interface ApprovalEvidencePayload {
  source?: string;
  trigger_pr_number?: number;
  trigger_commit_sha?: string;
  trigger_result_id?: string;
  structural_hash?: string;
  primary_structural_hash?: string;
  deterministic_overlap?: boolean;
  unrelated_pr_numbers?: number[];
  evaluated_prs?: EvaluatedPRDiffEvidence[];
  checked_stack_files?: string[];
  semantic_check?: SemanticCheckEvidence;
  evidence_links?: string[];
  reason_summary?: string;
  rerun_job_id?: string;
  passed_iterations?: number;
  required_burn_in?: number;
  recovery_cycle?: number;
  resolved_policy?: ResolvedPolicySnapshot;
  [key: string]: unknown;
}

export interface ApprovalRequest {
  id: string;
  org_id: string;
  repo_id: string;
  repo_github_full_name: string;
  quarantine_record_id: string;
  test_spec_id: string;
  request_type: ApprovalRequestType;
  proposed_by_actor: string;
  proposed_by_actor_type: string;
  recovery_cycle: number;
  evidence_payload: ApprovalEvidencePayload;
  decision: ApprovalDecision;
  decided_by_user: string | null;
  decision_surface: string;
  decision_notes: string;
  expires_at: string | null;
  decided_at: string | null;
  quarantine_status: SpecState;
  enforcement_mode: EnforcementMode;
  reason_summary: string;
  owner_handle: string;
  owner_team: string;
  test_key: string;
  suite: string;
  file_path: string;
  canonical_name: string;
  variant_key: string;
  created_at: string;
  updated_at: string;
}

export interface DecideApprovalResponse {
  approval: ApprovalRequest;
  detail: QuarantineDetail;
}

export interface AgentWebhookDelivery {
  id: string;
  org_id: string;
  webhook_id: string | null;
  webhook_name: string;
  endpoint_url: string;
  quarantine_record_id: string;
  repo_id: string;
  event_type: string;
  idempotency_key: string;
  status: string;
  attempt_count: number;
  http_status: number | null;
  last_error: string;
  triggered_by_actor: string;
  delivered_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssistantContext {
  pathname?: string;
  repo_id?: string | null;
  repo_full_name?: string;
  quarantine_record_id?: string | null;
  test_spec_id?: string | null;
  drift_incident_id?: string | null;
}

export interface AssistantHistoryTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface AssistantQueryRequest {
  message: string;
  context?: AssistantContext;
  history?: AssistantHistoryTurn[];
}

export interface AssistantToolTraceEntry {
  method: 'tools/call' | 'resources/read';
  target: string;
  status: 'ok' | 'blocked' | 'error' | 'rate_limited';
  latency_ms: number;
  estimated_tokens: number;
  summary: string;
}

export interface PolicyFieldDiff {
  field: string;
  current: unknown;
  proposed: unknown;
}

export interface AssistantPolicyDraft {
  dry_run_only: boolean;
  requires_human_confirmation: boolean;
  org_id: string;
  base_policy_revision: string;
  scope: 'org' | 'repo';
  repo_id?: string | null;
  repo_github_full_name?: string;
  proposed_overrides: Record<string, unknown>;
  changes: PolicyFieldDiff[];
  clamped: ClampedField[];
  apply_endpoint: string;
  apply_method: 'PUT';
  apply_instructions: string;
}

export interface AssistantMeteringSummary {
  mcp_calls: number;
  mcp_estimated_tokens: number;
  llm_input_tokens: number;
  llm_output_tokens: number;
  llm_thinking_tokens: number;
  llm_total_tokens: number;
  llm_estimated_cost_usd_micros: number;
  budget_circuit_broken: boolean;
}

export interface AssistantQueryResponse {
  answer: string;
  mode: 'llm_mcp' | 'deterministic_fallback';
  fallback_reason?: string;
  model?: string;
  tool_trace: AssistantToolTraceEntry[];
  proposed_policy_draft?: AssistantPolicyDraft | null;
  suggested_followups?: string[];
  metering: AssistantMeteringSummary;
  generated_at: string;
}
