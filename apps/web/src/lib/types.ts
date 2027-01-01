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
  policy_revision?: string;
  created_at: string;
}

export interface Repository {
  id: string;
  org_id: string;
  github_full_name: string;
  github_installation_id: number | null;
  policy_config: Record<string, unknown>;
  policy_revision?: string;
  created_at: string;
}

export interface CheckRunActionTarget {
  action: string;
  quarantine_record_id: string;
  approval_request_id?: string;
  test_spec_id: string;
  recovery_cycle: number;
  expected_state: SpecState;
  canonical_name: string;
  variant_key: string;
}

export interface GitHubCheckRun {
  id: string;
  org_id: string;
  repo_id: string;
  test_run_id: string;
  head_sha: string;
  check_name: string;
  github_check_run_id: number;
  github_html_url: string;
  conclusion: '' | 'success' | 'failure' | 'neutral' | 'action_required';
  sync_status: 'PENDING' | 'SYNCED' | 'FAILED';
  sync_error: string;
  revision: number;
  published_revision: number;
  action_targets: Record<string, CheckRunActionTarget>;
  last_action_summary: string;
  last_synced_at: string | null;
  created_at: string;
  updated_at: string;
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

export type AutonomyTemplate =
  | 'supervised_hitl'
  | 'guardrailed_recovery'
  | 'evidence_autonomous'
  | 'custom';

export type AutoQuarantineMode = 'propose' | 'auto_soft_fail';

export interface EffectivePolicy {
  default_enforcement_mode: EnforcementMode;
  sla_days: number;
  sla_escalation_team_hours: number;
  sla_escalation_em_hours: number;
  stale_spec_retire_days: number;
  burn_in_runs: number;
  recovery_pass_threshold: number;
  heartbeat_interval_hours: number;
  auto_unquarantine_after_burnin: boolean;
  drift_blocks_ci: boolean;
  max_quarantined_specs: number;
  auto_propose_enabled: boolean;
  auto_propose_min_distinct_prs: number;
  auto_propose_window_hours: number;
  proposal_ttl_hours: number;
  ai_monthly_token_budget: number;
  ai_daily_cost_cap_usd: number;
  mcp_record_rate_limit_per_15m: number;
  mcp_bundle_max_est_tokens: number;
  mcp_daily_response_token_ceiling: number;
  ai_auto_revoke_runaway_agent_token: boolean;
  autonomy_template: AutonomyTemplate;
  shadow_mode: boolean;
  autonomy_paused: boolean;
  auto_quarantine_mode: AutoQuarantineMode;
  auto_quarantine_min_distinct_prs: number;
  auto_quarantine_window_hours: number;
  auto_quarantine_min_confidence: number;
  repropose_cooldown_hours: number;
  require_human_approval: boolean;
  allow_auto_quarantine: boolean;
  hard_max_auto_quarantine_ratio: number;
  agents_cannot_self_approve: boolean;
  jira_done_requires_burnin: boolean;
}

export interface SpecOverrideRule {
  file_pattern?: string;
  suite?: string;
  variant?: string;
  default_enforcement_mode?: EnforcementMode;
  sla_days?: number;
  burn_in_runs?: number;
  auto_unquarantine_after_burnin?: boolean;
  drift_blocks_ci?: boolean;
  auto_quarantine_mode?: AutoQuarantineMode;
  require_human_approval?: boolean;
  allow_auto_quarantine?: boolean;
}

export interface BudgetUtilization {
  active_count: number;
  limit: number;
  remaining: number;
  exceeded: boolean;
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

export interface EffectivePolicyWithBudget extends ResolvedPolicySnapshot {
  budget: BudgetUtilization;
  policy_revision?: string;
  quarantine_yaml_sha?: string;
  quarantine_yaml_synced_at?: string | null;
  quarantine_yaml_error?: string;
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
  owner_team?: string;
  owner_source?: string;
  created_by_actor: string;
  approved_by_user: string | null;
  masked_ci_hits: number;
  sla_due_at: string | null;
  sla_notified_tier?: number;
  quarantined_at: string | null;
  resolved_at: string | null;
  consecutive_passes?: number;
  fix_pr_url?: string;
  autonomy_origin?: string;
  reverted_by_user?: string | null;
  reverted_at?: string | null;
  revert_reason?: string;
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
  owner_source?: string;
  current_state: SpecState;
  last_seen_at: string;
  human_locked?: boolean;
  human_lock_reason?: string;
  human_locked_by?: string | null;
  human_locked_at?: string | null;
  repropose_cooldown_until?: string | null;
  last_human_override_reason?: string;
  last_human_override_by?: string | null;
  last_human_override_at?: string | null;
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

export interface ArtifactContentResponse {
  artifact_id: string;
  name: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  content: string;
  truncated: boolean;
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
  org_id?: string;
  repo_id?: string;
  quarantine_record_id?: string;
  test_spec_id?: string;
  mode: 'HEARTBEAT' | 'BURN_IN' | 'DIAGNOSE';
  trigger_reason?: string;
  status: 'PENDING' | 'DISPATCHED' | 'RUNNING' | 'PASSED' | 'FAILED' | 'CANCELLED' | string;
  recovery_cycle?: number;
  target_iterations: number;
  passed_iterations: number;
  failed_iterations: number;
  github_workflow_run_id?: string | null;
  error_message?: string;
  created_by_actor?: string;
  dispatched_at?: string | null;
  completed_at?: string | null;
  ref: string;
  created_at: string;
  updated_at?: string;
}

export interface RevertQuarantineResponse {
  detail: QuarantineDetail;
  cooldown_until: string | null;
}

export interface FlakeRadarItem {
  id: string;
  repo_id: string;
  repo_github_full_name: string;
  test_key: string;
  suite: string;
  file_path: string;
  canonical_name: string;
  variant_key: string;
  owner_team: string;
  current_state: SpecState;
  human_locked: boolean;
  repropose_cooldown_until: string | null;
  total_runs: number;
  failed_runs: number;
  flaky_passes: number;
  total_retries: number;
  distinct_failing_prs: number;
  fail_rate_pct: number;
  flake_rate_pct: number;
  latest_error_type: string;
  latest_error_message: string;
  last_failed_at: string | null;
  last_seen_at: string;
}

export interface FlakeRadarResponse {
  window_days: number;
  repo_id: string | null;
  generated_at: string;
  items: FlakeRadarItem[];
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

export type IntegrationProvider = 'github' | 'slack' | 'jira';

export interface GitHubInstallation {
  id: string;
  org_id: string;
  github_installation_id: number;
  github_account_login: string;
  allowed_repositories: string[];
  created_at: string;
}

export interface GitHubWebhookSettings {
  auto_migrate_renames?: boolean;
  auto_burn_in_on_pr_merge?: boolean;
  trigger_burn_in_on_spec_touch?: boolean;
  path_prefixes?: string[];
}

export interface SlackIntegrationSettings {
  default_channel: string;
  escalation_team_channel?: string;
  escalation_em_channel?: string;
  app_base_url?: string;
  allowed_approver_user_ids?: string[];
}

export interface JiraIntegrationSettings {
  project_key: string;
  issue_type?: string;
  done_statuses?: string[];
  done_status_categories?: string[];
}

export interface IntegrationConfig {
  id: string;
  org_id: string;
  provider: IntegrationProvider;
  external_tenant_id: string;
  base_url: string;
  settings: Record<string, unknown>;
  field_mappings: Record<string, unknown>;
  enabled: boolean;
  credentials_configured: Record<string, boolean>;
  created_at: string;
  updated_at: string;
}

export interface AgentWebhook {
  id: string;
  org_id: string;
  repo_id: string | null;
  name: string;
  endpoint_url: string;
  subscribed_events: string[];
  token_ttl_minutes: number;
  enabled: boolean;
  signing_secret_configured: boolean;
  created_by_actor: string;
  created_at: string;
  updated_at: string;
}

export interface CreateAgentWebhookResponse {
  webhook: AgentWebhook;
  signing_secret: string;
}

export interface UpdateAgentWebhookResponse {
  webhook: AgentWebhook;
  signing_secret?: string;
}

export interface DispatchAgentResponse {
  deliveries: AgentWebhookDelivery[];
}

export interface AILlmTotals {
  requests_total: number;
  errors_total: number;
  circuit_broken_total: number;
  input_tokens: number;
  cached_input_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  total_tokens: number;
  estimated_cost_usd_micros: number;
  estimated_cost_usd: number;
}

export interface AIMcpTotals {
  calls_total: number;
  errors_total: number;
  rate_limited_total: number;
  productive_transitions: number;
  estimated_response_tokens: number;
}

export interface AIBudgetStatus {
  monthly_tokens_used: number;
  monthly_token_budget: number;
  monthly_utilization_pct: number;
  daily_cost_usd_micros: number;
  daily_cost_cap_usd: number;
  daily_cost_utilization_pct: number;
  daily_mcp_response_tokens: number;
  daily_mcp_response_token_ceiling: number;
  budget_cap_reached: boolean;
}

export interface AIDailyPoint {
  date: string;
  llm_requests_total: number;
  llm_errors_total: number;
  llm_circuit_broken_total: number;
  llm_input_tokens: number;
  llm_cached_input_tokens: number;
  llm_output_tokens: number;
  llm_thinking_tokens: number;
  llm_total_tokens: number;
  llm_estimated_cost_usd: number;
  mcp_calls_total: number;
  mcp_errors_total: number;
  mcp_rate_limited_total: number;
  mcp_productive_transitions: number;
  mcp_estimated_response_tokens: number;
}

export interface LLMOperationBreakdown {
  operation: string;
  model: string;
  request_count: number;
  error_count: number;
  input_tokens: number;
  cached_input_tokens: number;
  output_tokens: number;
  thinking_tokens: number;
  total_tokens: number;
  estimated_cost_usd_micros: number;
  avg_latency_ms: number;
}

export interface MCPTargetBreakdown {
  method: string;
  target_name: string;
  call_count: number;
  error_count: number;
  rate_limited_count: number;
  productive_count: number;
  estimated_response_tokens: number;
  avg_latency_ms: number;
}

export interface LLMHumanAgreementSummary {
  llm_operation: string;
  model: string;
  prompt_version: string;
  total_feedback: number;
  agreed_count: number;
  disagreed_count: number;
  reverted_count: number;
  agreement_rate_pct: number;
  avg_agreed_confidence: number;
  avg_disagreed_confidence: number;
}

export interface AITelemetrySummaryResponse {
  window_days: number;
  window_start: string;
  window_end: string;
  repo_id?: string | null;
  llm_totals: AILlmTotals;
  mcp_totals: AIMcpTotals;
  budget_status: AIBudgetStatus;
  open_waste_alerts_count: number;
  daily_series: AIDailyPoint[];
  llm_by_operation: LLMOperationBreakdown[];
  mcp_by_target: MCPTargetBreakdown[];
  human_agreement_summary: LLMHumanAgreementSummary[];
  generated_at: string;
}

export interface AIWasteAlert {
  id: string;
  org_id: string;
  repo_id?: string | null;
  quarantine_record_id?: string | null;
  detector_type: string;
  severity: 'info' | 'warning' | 'critical' | string;
  dedupe_key: string;
  status: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED' | string;
  title: string;
  summary: string;
  recommended_action: string;
  metadata: Record<string, unknown>;
  acknowledged_by_user?: string | null;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ListAIWasteAlertsResponse {
  items: AIWasteAlert[];
  has_more: boolean;
  next_offset: number | null;
}

export interface ShadowROIMetrics {
  shadow_runs_total: number;
  shadow_runs_would_unblock: number;
  shadow_would_unblock_rate_pct: number;
  shadow_masked_known_failures: number;
  shadow_skipped_would_count: number;
  shadow_total_noise_saved: number;
  shadow_drift_unevaluated_count: number;
  stage2_drift_evaluated: boolean;
  stage2_drift_note: string;
  would_auto_quarantine_count: number;
  would_auto_unquarantine_count: number;
  auto_quarantines_activated: number;
  auto_quarantines_reverted: number;
  auto_unquarantines_completed: number;
}

export interface ShadowROIDailyPoint {
  date: string;
  shadow_runs_total: number;
  shadow_runs_would_unblock: number;
  shadow_masked_known_failures: number;
  shadow_skipped_would_count: number;
  shadow_drift_unevaluated_count: number;
  auto_quarantines_activated: number;
  auto_quarantines_reverted: number;
  auto_unquarantines_completed: number;
}

export interface ShadowROIRepoRollup {
  repo_id: string;
  github_full_name: string;
  shadow_mode_active: boolean;
  autonomy_template: string;
  autonomy_paused: boolean;
  shadow_runs_total: number;
  shadow_runs_would_unblock: number;
  shadow_masked_known_failures: number;
  shadow_skipped_would_count: number;
  shadow_drift_unevaluated_count: number;
  auto_quarantines_activated: number;
  auto_quarantines_reverted: number;
  auto_unquarantines_completed: number;
}

export interface ShadowROISummaryResponse {
  window_days: number;
  from_date: string;
  to_date: string;
  repo_id?: string | null;
  summary: ShadowROIMetrics;
  daily_series: ShadowROIDailyPoint[];
  repo_rollups: ShadowROIRepoRollup[];
  generated_at: string;
}
