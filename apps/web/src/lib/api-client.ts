import type {
  AgentWebhook,
  AgentWebhookDelivery,
  AITelemetrySummaryResponse,
  AIWasteAlert,
  AnalyticsOverviewResponse,
  APIErrorPayload,
  APIKey,
  ApprovalDecision,
  ApprovalRequest,
  ApprovalRequestType,
  ArtifactContentResponse,
  AssistantQueryRequest,
  AssistantQueryResponse,
  CreateAgentWebhookResponse,
  CreateAPIKeyResponse,
  DecideApprovalResponse,
  DispatchAgentResponse,
  DriftDiagnosisStatus,
  DriftIncidentDetail,
  DriftIncidentSummary,
  DriftResolutionAction,
  EffectivePolicyWithBudget,
  EnforcementMode,
  FlakeRadarResponse,
  GitHubCheckRun,
  GitHubInstallation,
  IntegrationConfig,
  IntegrationProvider,
  ListAIWasteAlertsResponse,
  Organization,
  PresignArtifactDownloadResponse,
  QuarantineDetail,
  Repository,
  RerunJobSummary,
  ResolveDriftIncidentResponse,
  ResolvedPolicySnapshot,
  RevertQuarantineResponse,
  ShadowROISummaryResponse,
  SpecState,
  TestSpecDetail,
  TestSpecSummary,
  UpdateAgentWebhookResponse,
} from './types';

export class PlatformAPIError extends Error {
  status: number;
  code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'PlatformAPIError';
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/platform/${path.replace(/^\/+/, '')}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    cache: 'no-store',
  });

  if (!res.ok) {
    let payload: APIErrorPayload = { error: `Request failed (${res.status})` };
    try {
      payload = (await res.json()) as APIErrorPayload;
    } catch {
      // ignore non-json error body
    }
    throw new PlatformAPIError(res.status, payload.error || res.statusText, payload.code);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

export const platformAPI = {
  getCurrentOrg: () => request<Organization>('v1/orgs/current'),

  listRepos: (signal?: AbortSignal) => request<{ items: Repository[] }>('v1/repos', { signal }),

  createRepo: (body: {
    github_full_name: string;
    github_installation_id?: number | null;
    policy_config?: Record<string, unknown>;
  }) =>
    request<Repository>('v1/repos', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  updateRepoGitHubInstallation: (repoId: string, githubInstallationId: number | null) =>
    request<Repository>(`v1/repos/${encodeURIComponent(repoId)}/github-installation`, {
      method: 'PATCH',
      body: JSON.stringify({ github_installation_id: githubInstallationId }),
    }),

  listRepoCheckRuns: (repoId: string, limit = 50) =>
    request<{ items: GitHubCheckRun[] }>(
      `v1/repos/${encodeURIComponent(repoId)}/check-runs?limit=${encodeURIComponent(String(limit))}`,
    ),

  getEffectivePolicy: (repoId: string) =>
    request<EffectivePolicyWithBudget>(`v1/repos/${encodeURIComponent(repoId)}/effective-policy`),

  syncRepoPolicyYAML: (repoId: string, body: { yaml: string; commit_sha: string }) =>
    request<EffectivePolicyWithBudget>(
      `v1/repos/${encodeURIComponent(repoId)}/policy/sync-yaml`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),

  pauseOrgAutonomy: (body: { paused: boolean; reason?: string }) =>
    request<{ organization: Organization; resolved_policy: ResolvedPolicySnapshot }>(
      'v1/orgs/current/autonomy/pause',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),

  pauseRepoAutonomy: (repoId: string, body: { paused: boolean; reason?: string }) =>
    request<EffectivePolicyWithBudget>(
      `v1/repos/${encodeURIComponent(repoId)}/autonomy/pause`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),

  listAPIKeys: () => request<{ items: APIKey[] }>('v1/api-keys'),

  createAPIKey: (body: {
    name: string;
    repo_id?: string | null;
    actor_type: 'ci' | 'agent' | 'user';
    scopes: string[];
  }) =>
    request<CreateAPIKeyResponse>('v1/api-keys', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  revokeAPIKey: (id: string) =>
    request<APIKey>(`v1/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listQuarantines: (params?: { repo_id?: string; status?: string; active_only?: boolean }) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.active_only) qs.set('active_only', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ items: QuarantineDetail[] }>(`v1/quarantines${suffix}`);
  },

  getQuarantine: (id: string) =>
    request<QuarantineDetail>(`v1/quarantines/${encodeURIComponent(id)}`),

  createQuarantine: (body: {
    action?: 'quarantine' | 'propose';
    test_spec_id?: string;
    repo_id?: string;
    identity?: {
      suite: string;
      file_path: string;
      describe_hierarchy?: string[];
      test_title: string;
      variant?: string;
    };
    enforcement_mode?: EnforcementMode;
    reason_summary: string;
    owner_handle?: string;
    failure?: {
      error_type?: string;
      error_message?: string;
      stack_trace?: string;
      failed_locator?: string;
    };
  }) =>
    request<QuarantineDetail>('v1/quarantines', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  updateQuarantine: (
    id: string,
    body: {
      target_state?: SpecState;
      enforcement_mode?: EnforcementMode;
      reason_summary?: string;
      owner_handle?: string;
    },
  ) =>
    request<QuarantineDetail>(`v1/quarantines/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  revertQuarantine: (
    id: string,
    body?: { reason?: string; surface?: 'web' | 'api' },
  ) =>
    request<RevertQuarantineResponse>(`v1/quarantines/${encodeURIComponent(id)}/revert`, {
      method: 'POST',
      body: JSON.stringify(body ?? { surface: 'web' }),
    }),

  listRerunsByQuarantine: (recordId: string) =>
    request<{ items: RerunJobSummary[] }>(
      `v1/quarantines/${encodeURIComponent(recordId)}/reruns`,
    ),

  createRerun: (
    recordId: string,
    body: {
      mode: 'HEARTBEAT' | 'BURN_IN' | 'DIAGNOSE';
      ref?: string;
      target_iterations?: number;
      trigger_reason?: string;
    },
  ) =>
    request<RerunJobSummary>(`v1/quarantines/${encodeURIComponent(recordId)}/reruns`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  listFlakeRadar: (
    params?: { repo_id?: string; days?: number; limit?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.days) qs.set('days', String(params.days));
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<FlakeRadarResponse>(`v1/specs/flake-radar${suffix}`, { signal });
  },

  updateSpecHumanLock: (
    specId: string,
    body: { human_locked: boolean; reason?: string },
  ) =>
    request<TestSpecSummary>(`v1/specs/${encodeURIComponent(specId)}/human-lock`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  listSpecs: (
    params?: {
      repo_id?: string;
      state?: string;
      q?: string;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.state) qs.set('state', params.state);
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ items: TestSpecSummary[]; has_more: boolean; next_offset: number | null }>(
      `v1/specs${suffix}`,
      { signal },
    );
  },

  getSpecDetail: (id: string) => request<TestSpecDetail>(`v1/specs/${encodeURIComponent(id)}`),

  getArtifactDownloadURL: (artifactId: string) =>
    request<PresignArtifactDownloadResponse>(
      `v1/artifacts/${encodeURIComponent(artifactId)}/download-url`,
    ),

  getArtifactContent: (artifactId: string, signal?: AbortSignal) =>
    request<ArtifactContentResponse>(
      `v1/artifacts/${encodeURIComponent(artifactId)}/content`,
      { signal },
    ),

  listDriftIncidents: (params?: {
    repo_id?: string;
    quarantine_record_id?: string;
    status?: DriftDiagnosisStatus;
    active_only?: boolean;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.quarantine_record_id) qs.set('quarantine_record_id', params.quarantine_record_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.active_only) qs.set('active_only', 'true');
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{
      items: DriftIncidentSummary[];
      has_more: boolean;
      next_offset: number | null;
    }>(`v1/drift-incidents${suffix}`);
  },

  getDriftIncident: (id: string) =>
    request<DriftIncidentDetail>(`v1/drift-incidents/${encodeURIComponent(id)}`),

  listDriftByQuarantine: (recordId: string) =>
    request<{ items: DriftIncidentSummary[] }>(
      `v1/quarantines/${encodeURIComponent(recordId)}/drift`,
    ),

  claimDriftIncident: (recordId: string, incidentId: string) =>
    request<DriftIncidentDetail>(
      `v1/quarantines/${encodeURIComponent(recordId)}/drift/${encodeURIComponent(incidentId)}/claim`,
      {
        method: 'POST',
      },
    ),

  resolveDriftIncident: (
    recordId: string,
    incidentId: string,
    body: {
      action: DriftResolutionAction;
      notes?: string;
      fix_pr_url?: string;
      trigger_burn_in?: boolean;
    },
  ) =>
    request<ResolveDriftIncidentResponse>(
      `v1/quarantines/${encodeURIComponent(recordId)}/drift/${encodeURIComponent(incidentId)}/resolve`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),

  getAnalyticsOverview: (params?: { days?: number; repo_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.days) qs.set('days', String(params.days));
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<AnalyticsOverviewResponse>(`v1/analytics/overview${suffix}`);
  },

  listApprovals: (params?: {
    repo_id?: string;
    decision?: ApprovalDecision | 'all';
    request_type?: ApprovalRequestType;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.decision) qs.set('decision', params.decision);
    if (params?.request_type) qs.set('request_type', params.request_type);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ items: ApprovalRequest[] }>(`v1/approvals${suffix}`);
  },

  listApprovalsByQuarantine: (recordId: string) =>
    request<{ items: ApprovalRequest[] }>(
      `v1/quarantines/${encodeURIComponent(recordId)}/approvals`,
    ),

  decideApprovalRequest: (
    recordId: string,
    approvalId: string,
    body: {
      decision: 'approve' | 'reject';
      enforcement_mode?: EnforcementMode;
      notes?: string;
      surface?: 'web' | 'api';
    },
  ) =>
    request<DecideApprovalResponse>(
      `v1/quarantines/${encodeURIComponent(recordId)}/approvals/${encodeURIComponent(approvalId)}`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),

  listAgentDeliveriesByQuarantine: (recordId: string) =>
    request<{ items: AgentWebhookDelivery[] }>(
      `v1/quarantines/${encodeURIComponent(recordId)}/agent-deliveries`,
    ),

  updateOrgPolicy: (
    overrides: Record<string, unknown>,
    opts?: { signal?: AbortSignal; expectedRevision?: string; expectedOrgId?: string },
  ) => {
    const headers: Record<string, string> = {};
    if (opts?.expectedRevision) headers['If-Match'] = opts.expectedRevision;
    if (opts?.expectedOrgId) headers['X-Expected-Org-ID'] = opts.expectedOrgId;
    return request<{ organization: Organization; resolved_policy: ResolvedPolicySnapshot }>(
      'v1/orgs/current/policy',
      {
        method: 'PUT',
        headers,
        body: JSON.stringify(overrides),
        signal: opts?.signal,
      },
    );
  },

  updateRepoPolicy: (
    repoId: string,
    overrides: Record<string, unknown>,
    opts?: { signal?: AbortSignal; expectedRevision?: string; expectedOrgId?: string },
  ) => {
    const headers: Record<string, string> = {};
    if (opts?.expectedRevision) headers['If-Match'] = opts.expectedRevision;
    if (opts?.expectedOrgId) headers['X-Expected-Org-ID'] = opts.expectedOrgId;
    return request<EffectivePolicyWithBudget>(`v1/repos/${encodeURIComponent(repoId)}/policy`, {
      method: 'PUT',
      headers,
      body: JSON.stringify(overrides),
      signal: opts?.signal,
    });
  },

  // Integrations Manager (GitHub Mode B + Mode A, Slack, Jira)
  listGitHubInstallations: () =>
    request<{ items: GitHubInstallation[] }>('v1/integrations/github/installations'),

  upsertGitHubInstallation: (body: {
    github_installation_id: number;
    github_account_login: string;
    allowed_repositories?: string[];
  }) =>
    request<GitHubInstallation>('v1/integrations/github/installations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getIntegrationConfig: (provider: IntegrationProvider) =>
    request<IntegrationConfig>(`v1/integrations/${encodeURIComponent(provider)}`),

  upsertIntegrationConfig: (
    provider: IntegrationProvider,
    body: {
      external_tenant_id: string;
      base_url?: string;
      credentials?: Record<string, string>;
      settings?: Record<string, unknown>;
      field_mappings?: Record<string, unknown>;
      enabled?: boolean;
    },
  ) =>
    request<IntegrationConfig>(`v1/integrations/${encodeURIComponent(provider)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  deleteIntegrationConfig: (provider: IntegrationProvider) =>
    request<void>(`v1/integrations/${encodeURIComponent(provider)}`, {
      method: 'DELETE',
    }),

  // Outbound Agent Webhooks & Dispatch
  listAgentWebhooks: (params?: { repo_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ items: AgentWebhook[] }>(`v1/agent-webhooks${suffix}`);
  },

  createAgentWebhook: (body: {
    name: string;
    repo_id?: string | null;
    endpoint_url: string;
    signing_secret?: string;
    subscribed_events?: string[];
    token_ttl_minutes?: number;
    enabled?: boolean;
  }) =>
    request<CreateAgentWebhookResponse>('v1/agent-webhooks', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  updateAgentWebhook: (
    id: string,
    body: {
      name?: string;
      repo_id?: string | null;
      endpoint_url?: string;
      signing_secret?: string;
      rotate_signing_secret?: boolean;
      subscribed_events?: string[];
      token_ttl_minutes?: number;
      enabled?: boolean;
    },
  ) =>
    request<UpdateAgentWebhookResponse>(`v1/agent-webhooks/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  deleteAgentWebhook: (id: string) =>
    request<void>(`v1/agent-webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  dispatchAgent: (
    recordId: string,
    body?: { webhook_id?: string; drift_incident_id?: string; reason?: string },
  ) =>
    request<DispatchAgentResponse>(
      `v1/quarantines/${encodeURIComponent(recordId)}/dispatch-agent`,
      {
        method: 'POST',
        body: JSON.stringify(body ?? {}),
      },
    ),

  // AI/MCP FinOps Telemetry & Shadow Mode ROI
  getAITelemetry: (params?: { days?: number; repo_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.days) qs.set('days', String(params.days));
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<AITelemetrySummaryResponse>(`v1/analytics/ai-telemetry${suffix}`);
  },

  listAIWasteAlerts: (params?: {
    repo_id?: string;
    status?: string;
    detector_type?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.detector_type) qs.set('detector_type', params.detector_type);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<ListAIWasteAlertsResponse>(`v1/analytics/ai-waste-alerts${suffix}`);
  },

  acknowledgeAIWasteAlert: (alertId: string) =>
    request<AIWasteAlert>(`v1/analytics/ai-waste-alerts/${encodeURIComponent(alertId)}/acknowledge`, {
      method: 'POST',
    }),

  getShadowROI: (params?: { days?: number; repo_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.days) qs.set('days', String(params.days));
    if (params?.repo_id) qs.set('repo_id', params.repo_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<ShadowROISummaryResponse>(`v1/analytics/shadow-roi${suffix}`);
  },

  queryAssistant: (body: AssistantQueryRequest, signal?: AbortSignal) =>
    request<AssistantQueryResponse>('v1/assistant/query', {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    }),
};
