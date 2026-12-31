import type { AutonomyTemplate, EffectivePolicy, FieldProvenance } from '@/lib/types';

export type PolicyFieldCategory =
  | 'autonomy'
  | 'enforcement'
  | 'recovery'
  | 'ai_guardrails'
  | 'invariants';

export interface PolicyFieldMeta {
  key: keyof EffectivePolicy;
  label: string;
  description: string;
  category: PolicyFieldCategory;
  type: 'select' | 'number' | 'float' | 'boolean';
  options?: Array<{ value: string; label: string }>;
  min?: number;
  max?: number;
  step?: number;
  unit?: string;
  readOnly?: boolean;
  orgOnly?: boolean;
}

export interface OrgCeilingMeta {
  key:
    | 'hard_max_quarantined_specs'
    | 'hard_max_sla_days'
    | 'hard_max_stale_retire_days'
    | 'hard_min_burn_in_runs'
    | 'hard_max_daily_agent_tokens'
    | 'hard_max_auto_quarantine_ratio'
    | 'hard_disallow_auto_quarantine';
  label: string;
  description: string;
  type: 'number' | 'float' | 'boolean';
  min?: number;
  max?: number;
  step?: number;
  placeholder?: string;
}

export const AUTONOMY_TEMPLATES: Array<{
  id: AutonomyTemplate;
  name: string;
  badge: string;
  summary: string;
  behavior: string[];
}> = [
  {
    id: 'supervised_hitl',
    name: 'Supervised (Default)',
    badge: 'Recommended',
    summary: 'Humans review and approve every quarantine and unquarantine proposal.',
    behavior: [
      'Cross-PR flakes enter PROPOSED_QUARANTINE with PR-diff zero-overlap evidence',
      'Clean N/N Burn-In runs open PROPOSED_UNQUARANTINE for 1-click sign-off',
      'Zero autonomous state changes without human approval',
    ],
  },
  {
    id: 'guardrailed_recovery',
    name: 'Guardrailed Auto-Recovery',
    badge: 'Low Friction',
    summary: 'Humans approve quarantines; clean N/N Burn-In automatically restores HEALTHY.',
    behavior: [
      'All new quarantines still require explicit human approval',
      'Verified Burn-In runs (N/N clean passes) auto-unquarantine unless spec is human-locked',
      'Closing Jira still strictly requires Burn-In verification (Invariant #14)',
    ],
  },
  {
    id: 'evidence_autonomous',
    name: 'Evidence-Based Autonomy',
    badge: 'High Velocity',
    summary:
      'Deterministic multi-PR evidence auto-applies soft_fail (never skip) with 1-click Undo.',
    behavior: [
      'Requires identical signature, verified zero PR-diff overlap, and >= N distinct PRs',
      'Bounded by hard auto-quarantine ratio ceiling, cooldowns, and Pause kill-switch',
      'Human locks & critical-path spec overrides always force human approval',
    ],
  },
  {
    id: 'custom',
    name: 'Custom Policy',
    badge: 'Advanced',
    summary: 'Fine-tune individual autonomy, budget, Burn-In, and AI guardrail controls.',
    behavior: [
      'Mix and match individual policy fields across Org and Repo layers',
      'All overrides remain strictly clamped by Org & Platform hard ceilings',
    ],
  },
];

export const POLICY_CATEGORIES: Array<{ id: PolicyFieldCategory; title: string; subtitle: string }> =
  [
    {
      id: 'autonomy',
      title: 'Autonomy & Shadow Mode',
      subtitle: 'Starter posture, counterfactual observe-only mode, and evidence thresholds.',
    },
    {
      id: 'enforcement',
      title: 'Enforcement, Budgets & SLAs',
      subtitle: 'Default masking mode, repository quarantine cap, and SLA escalation windows.',
    },
    {
      id: 'recovery',
      title: 'Recovery, Burn-In & Proposals',
      subtitle: 'Verification gates before unquarantining and cross-PR proposal thresholds.',
    },
    {
      id: 'ai_guardrails',
      title: 'AI & MCP FinOps Guardrails',
      subtitle: 'Token budgets, daily USD cost caps, and runaway agent loop protection.',
    },
    {
      id: 'invariants',
      title: 'Non-Overridable Safety Invariants',
      subtitle: 'Hard architectural guarantees enforced by the Go domain service & Postgres.',
    },
  ];

export const POLICY_FIELDS: PolicyFieldMeta[] = [
  // Autonomy & Shadow Mode
  {
    key: 'autonomy_template',
    label: 'Autonomy Template',
    description: 'High-level preset governing proposal vs. automated soft_fail & unquarantine.',
    category: 'autonomy',
    type: 'select',
    options: [
      { value: 'supervised_hitl', label: 'supervised_hitl' },
      { value: 'guardrailed_recovery', label: 'guardrailed_recovery' },
      { value: 'evidence_autonomous', label: 'evidence_autonomous' },
      { value: 'custom', label: 'custom' },
    ],
  },
  {
    key: 'shadow_mode',
    label: 'Shadow Mode (Observe-Only)',
    description:
      'Mirrors native CI exit codes and computes counterfactual noise-saved ROI without altering builds.',
    category: 'autonomy',
    type: 'boolean',
  },
  {
    key: 'auto_quarantine_mode',
    label: 'Auto-Quarantine Mode',
    description: 'Whether multi-PR evidence opens a proposal or applies soft_fail automatically.',
    category: 'autonomy',
    type: 'select',
    options: [
      { value: 'propose', label: 'propose (HITL)' },
      { value: 'auto_soft_fail', label: 'auto_soft_fail (never skip)' },
    ],
  },
  {
    key: 'auto_quarantine_min_distinct_prs',
    label: 'Auto-Quarantine Min Distinct PRs',
    description: 'Distinct failing PRs with verified zero diff overlap required for auto_soft_fail.',
    category: 'autonomy',
    type: 'number',
    min: 2,
    max: 20,
    unit: 'PRs',
  },
  {
    key: 'auto_quarantine_window_hours',
    label: 'Auto-Quarantine Window',
    description: 'Lookback window for counting distinct failing PRs.',
    category: 'autonomy',
    type: 'number',
    min: 1,
    max: 336,
    unit: 'hours',
  },
  {
    key: 'auto_quarantine_min_confidence',
    label: 'Auto-Quarantine Min Confidence',
    description: 'Minimum semantic UNRELATED judge confidence when enabled.',
    category: 'autonomy',
    type: 'float',
    min: 0.5,
    max: 1.0,
    step: 0.05,
  },
  {
    key: 'repropose_cooldown_hours',
    label: 'Re-Propose Cooldown',
    description: 'Cooldown after a human rejection or 1-click Undo before re-proposing.',
    category: 'autonomy',
    type: 'number',
    min: 0,
    max: 720,
    unit: 'hours',
  },
  {
    key: 'autonomy_paused',
    label: 'Autonomy Paused (Kill-Switch)',
    description: 'Temporarily degrades all automated actions to HITL proposals without losing rules.',
    category: 'autonomy',
    type: 'boolean',
    readOnly: true,
  },

  // Enforcement, Budgets & SLAs
  {
    key: 'default_enforcement_mode',
    label: 'Default Enforcement Mode',
    description: 'soft_fail runs the test and masks known signatures; skip excludes pre-run.',
    category: 'enforcement',
    type: 'select',
    options: [
      { value: 'soft_fail', label: 'soft_fail (Run & Mask)' },
      { value: 'skip', label: 'skip (Pre-Run Manifest)' },
    ],
  },
  {
    key: 'max_quarantined_specs',
    label: 'Max Active Quarantines (Budget Cap)',
    description: 'Maximum concurrent quarantined specs allowed in a repository.',
    category: 'enforcement',
    type: 'number',
    min: 1,
    max: 500,
    unit: 'specs',
  },
  {
    key: 'drift_blocks_ci',
    label: 'Drift Blocks CI',
    description: 'When enabled, a new failure signature on a quarantined spec fails CI immediately.',
    category: 'enforcement',
    type: 'boolean',
  },
  {
    key: 'sla_days',
    label: 'Quarantine SLA Window',
    description: 'Target resolution window before Tier 1/2/3 SLA escalations fire.',
    category: 'enforcement',
    type: 'number',
    min: 1,
    max: 90,
    unit: 'days',
  },
  {
    key: 'sla_escalation_team_hours',
    label: 'Team Escalation Delay (Tier 2)',
    description: 'Hours overdue before escalating from owner to team channel.',
    category: 'enforcement',
    type: 'number',
    min: 1,
    max: 720,
    unit: 'hours',
  },
  {
    key: 'sla_escalation_em_hours',
    label: 'EM Escalation Delay (Tier 3)',
    description: 'Hours overdue before escalating to Engineering Manager channel.',
    category: 'enforcement',
    type: 'number',
    min: 2,
    max: 1440,
    unit: 'hours',
  },
  {
    key: 'stale_spec_retire_days',
    label: 'Stale Spec Auto-Retire',
    description: 'Days without CI sightings before transitioning a spec to RETIRED.',
    category: 'enforcement',
    type: 'number',
    min: 7,
    max: 365,
    unit: 'days',
  },

  // Recovery, Burn-In & Proposals
  {
    key: 'burn_in_runs',
    label: 'Burn-In Clean Runs Required',
    description: 'Consecutive clean passes required in Burn-In before unquarantining.',
    category: 'recovery',
    type: 'number',
    min: 1,
    max: 50,
    unit: 'runs',
  },
  {
    key: 'auto_unquarantine_after_burnin',
    label: 'Auto-Unquarantine After Burn-In',
    description: 'Automatically restore HEALTHY after clean N/N Burn-In (honors human locks).',
    category: 'recovery',
    type: 'boolean',
  },
  {
    key: 'recovery_pass_threshold',
    label: 'Recovery Pass Threshold',
    description: 'Consecutive passes on default branch to trigger CANDIDATE_RECOVERY.',
    category: 'recovery',
    type: 'number',
    min: 1,
    max: 20,
    unit: 'passes',
  },
  {
    key: 'heartbeat_interval_hours',
    label: 'Heartbeat Re-Run Interval',
    description: 'Periodic Heartbeat cadence for skip-mode specs to detect silent recovery.',
    category: 'recovery',
    type: 'number',
    min: 1,
    max: 168,
    unit: 'hours',
  },
  {
    key: 'auto_propose_enabled',
    label: 'Cross-PR Auto-Proposal Worker',
    description: 'Automatically open PROPOSED_QUARANTINE when a spec fails across unrelated PRs.',
    category: 'recovery',
    type: 'boolean',
  },
  {
    key: 'auto_propose_min_distinct_prs',
    label: 'Auto-Propose Min Distinct PRs',
    description: 'Distinct unrelated PRs required to open a quarantine proposal.',
    category: 'recovery',
    type: 'number',
    min: 2,
    max: 20,
    unit: 'PRs',
  },
  {
    key: 'auto_propose_window_hours',
    label: 'Auto-Propose Window',
    description: 'Lookback window for cross-PR failure correlation.',
    category: 'recovery',
    type: 'number',
    min: 1,
    max: 336,
    unit: 'hours',
  },
  {
    key: 'proposal_ttl_hours',
    label: 'Proposal Expiration TTL',
    description: 'Hours before an unreviewed pending proposal expires automatically.',
    category: 'recovery',
    type: 'number',
    min: 1,
    max: 336,
    unit: 'hours',
  },

  // AI & MCP Guardrails
  {
    key: 'ai_monthly_token_budget',
    label: 'AI Monthly Token Budget',
    description: 'Pre-call circuit breaker cap on monthly LLM tokens (degrades gracefully, never blocks CI).',
    category: 'ai_guardrails',
    type: 'number',
    min: 10_000,
    max: 500_000_000,
    unit: 'tokens',
  },
  {
    key: 'ai_daily_cost_cap_usd',
    label: 'AI Daily Cost Cap (USD)',
    description: 'Daily USD spend cap across Drift judge, relevance judge, and Assistant.',
    category: 'ai_guardrails',
    type: 'float',
    min: 0.1,
    max: 10_000,
    step: 0.5,
    unit: 'USD',
  },
  {
    key: 'mcp_record_rate_limit_per_15m',
    label: 'MCP Per-Record Loop Limit (15m)',
    description: 'Maximum non-productive /mcp calls against a single record per 15 minutes.',
    category: 'ai_guardrails',
    type: 'number',
    min: 3,
    max: 200,
    unit: 'calls',
  },
  {
    key: 'mcp_bundle_max_est_tokens',
    label: 'MCP Bundle Max Est. Tokens',
    description: 'Auto-compaction threshold for /mcp record bundles.',
    category: 'ai_guardrails',
    type: 'number',
    min: 1_000,
    max: 64_000,
    unit: 'tokens',
  },
  {
    key: 'mcp_daily_response_token_ceiling',
    label: 'MCP Daily Egress Token Ceiling',
    description: 'Daily estimated response token ceiling for /mcp clients.',
    category: 'ai_guardrails',
    type: 'number',
    min: 10_000,
    max: 500_000_000,
    unit: 'tokens',
  },
  {
    key: 'ai_auto_revoke_runaway_agent_token',
    label: 'Auto-Revoke Runaway Agent Token',
    description: 'Automatically revoke single-record qtk_agt_ token upon runaway loop breach.',
    category: 'ai_guardrails',
    type: 'boolean',
  },

  // Safety Invariants (Locked)
  {
    key: 'hard_max_auto_quarantine_ratio',
    label: 'Max Auto-Quarantine Ratio Ceiling',
    description: 'Org ceiling on fraction of tracked specs auto-quarantined concurrently.',
    category: 'invariants',
    type: 'float',
    min: 0.01,
    max: 1.0,
    step: 0.05,
    readOnly: true,
    orgOnly: true,
  },
  {
    key: 'agents_cannot_self_approve',
    label: 'Agents Cannot Self-Approve (Invariant #15)',
    description: 'Enforced in Go & Postgres CHECK constraint; agent keys never hold quarantine:approve.',
    category: 'invariants',
    type: 'boolean',
    readOnly: true,
  },
  {
    key: 'jira_done_requires_burnin',
    label: 'Jira Done Requires Burn-In (Invariant #14)',
    description: 'Inbound Jira Done webhooks always enqueue Burn-In; never blind unquarantine.',
    category: 'invariants',
    type: 'boolean',
    readOnly: true,
  },
];

export const ORG_CEILING_FIELDS: OrgCeilingMeta[] = [
  {
    key: 'hard_max_quarantined_specs',
    label: 'Hard Cap: Max Quarantined Specs',
    description: 'Repos cannot exceed this concurrent quarantine budget.',
    type: 'number',
    min: 1,
    max: 500,
    placeholder: 'e.g. 25',
  },
  {
    key: 'hard_max_sla_days',
    label: 'Hard Cap: Max SLA Days',
    description: 'Repos cannot extend SLA windows past this number of days.',
    type: 'number',
    min: 1,
    max: 90,
    placeholder: 'e.g. 21',
  },
  {
    key: 'hard_min_burn_in_runs',
    label: 'Hard Floor: Min Burn-In Runs',
    description: 'Repos cannot lower Burn-In verification below this count.',
    type: 'number',
    min: 1,
    max: 50,
    placeholder: 'e.g. 3',
  },
  {
    key: 'hard_max_stale_retire_days',
    label: 'Hard Cap: Max Stale Retire Days',
    description: 'Upper limit before unseen specs retire automatically.',
    type: 'number',
    min: 7,
    max: 365,
    placeholder: 'e.g. 60',
  },
  {
    key: 'hard_max_auto_quarantine_ratio',
    label: 'Hard Cap: Auto-Quarantine Ratio',
    description: 'Max fraction of tracked specs auto-quarantined at once (0.01–1.00, default 0.15).',
    type: 'float',
    min: 0.01,
    max: 1.0,
    step: 0.05,
    placeholder: '0.15',
  },
  {
    key: 'hard_max_daily_agent_tokens',
    label: 'Hard Cap: Daily MCP Egress Tokens',
    description: 'Upper ceiling on per-repo daily MCP response token budget.',
    type: 'number',
    min: 10_000,
    max: 500_000_000,
    placeholder: 'e.g. 2000000',
  },
  {
    key: 'hard_disallow_auto_quarantine',
    label: 'Disallow Auto-Quarantine Org-Wide',
    description: 'Clamps every repository to human-approved proposals regardless of repo config.',
    type: 'boolean',
  },
];

export function formatProvenanceBadge(prov?: FieldProvenance): {
  label: string;
  tone: 'neutral' | 'info' | 'brand' | 'violet' | 'warning';
} {
  if (!prov) {
    return { label: 'Platform Default', tone: 'neutral' };
  }
  if (prov.clamped_by === 'org_hard_limit') {
    return { label: 'Clamped by Org Ceiling', tone: 'warning' };
  }
  if (prov.clamped_by === 'platform_hard_limit') {
    return { label: 'Clamped by Platform Limit', tone: 'warning' };
  }
  if (prov.clamped_by === 'autonomy_paused') {
    return { label: 'Autonomy Paused', tone: 'warning' };
  }
  if (prov.clamped_by === 'human_lock_override') {
    return { label: 'Human Lock', tone: 'warning' };
  }
  if (prov.source === 'spec_override') {
    return { label: 'Spec Override', tone: 'violet' };
  }
  if (prov.source === 'repo_config') {
    if (prov.ref?.toLowerCase().includes('quarantine.yaml')) {
      return { label: 'quarantine.yaml', tone: 'violet' };
    }
    return { label: 'Repo Override', tone: 'brand' };
  }
  if (prov.source === 'org_policy') {
    return { label: 'Org Policy', tone: 'info' };
  }
  return { label: 'Platform Default', tone: 'neutral' };
}

export function formatPolicyValue(value: unknown, meta?: PolicyFieldMeta): string {
  if (typeof value === 'boolean') return value ? 'Enabled' : 'Disabled';
  if (typeof value === 'number') {
    if (meta?.unit === 'USD') return `$${value.toFixed(2)}`;
    if (meta?.key === 'hard_max_auto_quarantine_ratio') return `${Math.round(value * 100)}%`;
    if (meta?.type === 'float') return value.toFixed(2);
    return meta?.unit ? `${value.toLocaleString()} ${meta.unit}` : value.toLocaleString();
  }
  return String(value ?? '—');
}

export function generateRandomHexSecret(bytes = 32): string {
  const arr = new Uint8Array(bytes);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(arr);
  } else {
    throw new Error('Secure Web Crypto API unavailable');
  }
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Resolves the Go API base URL for copyable webhook URLs, `/mcp` configs, and CI snippets.
 * Never falls back to `window.location.origin` (Next.js web origin does not host `/api/v1/webhooks/*` or `/mcp`).
 */
export function buildPlatformWebhookBaseURL(serverProvidedBaseURL?: string): string {
  const fromClientEnv = process.env.NEXT_PUBLIC_QUARANTINE_API_URL?.trim();
  if (fromClientEnv) {
    return fromClientEnv.replace(/\/+$/, '');
  }
  const fromServer = serverProvidedBaseURL?.trim();
  if (fromServer) {
    return fromServer.replace(/\/+$/, '');
  }
  return 'https://api.quarantine.example.com';
}

export const COMMIT_SHA_REGEX = /^[A-Za-z0-9._-]{4,64}$/;

export function parseStrictInt(
  raw: string,
  min: number,
  max: number,
  fieldLabel: string,
): { value: number; error?: undefined } | { value?: undefined; error: string } {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return { error: `${fieldLabel} must be a whole integer between ${min} and ${max}.` };
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    return { error: `${fieldLabel} must be an integer between ${min} and ${max}.` };
  }
  return { value: parsed };
}

export function parseStrictFloat(
  raw: string,
  min: number,
  max: number,
  fieldLabel: string,
): { value: number; error?: undefined } | { value?: undefined; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { error: `${fieldLabel} must be a number between ${min} and ${max}.` };
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return { error: `${fieldLabel} must be a number between ${min} and ${max}.` };
  }
  return { value: parsed };
}

export function validateStrictHTTPSURL(
  raw: string,
  fieldLabel: string,
  opts?: { allowQueryOrFragment?: boolean },
): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `${fieldLabel} is required.`;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return `${fieldLabel} must be a valid https:// URL.`;
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    return `${fieldLabel} must use https:// with a valid host.`;
  }
  if (parsed.username || parsed.password) {
    return `${fieldLabel} must not contain embedded credentials.`;
  }
  if (!opts?.allowQueryOrFragment && (parsed.search || parsed.hash)) {
    return `${fieldLabel} must not contain query parameters or fragments.`;
  }
  return null;
}

const VALID_COMMON_OVERRIDE_KEYS = new Set<string>([
  'default_enforcement_mode',
  'sla_days',
  'sla_escalation_team_hours',
  'sla_escalation_em_hours',
  'stale_spec_retire_days',
  'burn_in_runs',
  'recovery_pass_threshold',
  'heartbeat_interval_hours',
  'auto_unquarantine_after_burnin',
  'drift_blocks_ci',
  'max_quarantined_specs',
  'auto_propose_enabled',
  'auto_propose_min_distinct_prs',
  'auto_propose_window_hours',
  'proposal_ttl_hours',
  'ai_monthly_token_budget',
  'ai_daily_cost_cap_usd',
  'mcp_record_rate_limit_per_15m',
  'mcp_bundle_max_est_tokens',
  'mcp_daily_response_token_ceiling',
  'ai_auto_revoke_runaway_agent_token',
  'autonomy_template',
  'shadow_mode',
  'auto_quarantine_mode',
  'auto_quarantine_min_distinct_prs',
  'auto_quarantine_window_hours',
  'auto_quarantine_min_confidence',
  'repropose_cooldown_hours',
  'require_human_approval',
  'allow_auto_quarantine',
  'spec_overrides',
]);

const VALID_ORG_HARD_LIMIT_KEYS = new Set<string>([
  'hard_max_sla_days',
  'hard_max_quarantined_specs',
  'hard_max_stale_retire_days',
  'hard_max_daily_agent_tokens',
  'hard_disallow_auto_quarantine',
  'hard_min_burn_in_runs',
  'hard_max_auto_quarantine_ratio',
]);

const VALID_SPEC_OVERRIDE_KEYS = new Set<string>([
  'file_pattern',
  'suite',
  'variant',
  'default_enforcement_mode',
  'sla_days',
  'sla_escalation_team_hours',
  'sla_escalation_em_hours',
  'stale_spec_retire_days',
  'burn_in_runs',
  'recovery_pass_threshold',
  'heartbeat_interval_hours',
  'auto_unquarantine_after_burnin',
  'drift_blocks_ci',
  'auto_propose_enabled',
  'auto_propose_min_distinct_prs',
  'auto_propose_window_hours',
  'proposal_ttl_hours',
  'auto_quarantine_mode',
  'auto_quarantine_min_distinct_prs',
  'auto_quarantine_window_hours',
  'auto_quarantine_min_confidence',
  'repropose_cooldown_hours',
  'require_human_approval',
  'allow_auto_quarantine',
]);

/**
 * Strips unknown keys, explicit nulls, non-finite numbers (NaN/Infinity), `autonomy_paused`
 * (preserved server-side by PUT), and `config_revision` (cannot spoof `quarantine.yaml@`)
 * so payloads satisfy Go's strict `policy.DecodeStrictJSON` validator on both org and repo layers.
 */
export function sanitizePolicyOverridesPayload(
  source: Record<string, unknown>,
  options: { allowOrgHardLimits: boolean },
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(source)) {
    if (v === undefined || v === null) continue;
    if (typeof v === 'number' && !Number.isFinite(v)) continue;
    const allowed =
      VALID_COMMON_OVERRIDE_KEYS.has(k) ||
      (options.allowOrgHardLimits && VALID_ORG_HARD_LIMIT_KEYS.has(k));
    if (!allowed) continue;
    if (k === 'spec_overrides' && Array.isArray(v)) {
      const cleanedRules = v
        .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
        .map((rule) => {
          const cleanRule: Record<string, unknown> = {};
          for (const [rk, rv] of Object.entries(rule)) {
            if (!VALID_SPEC_OVERRIDE_KEYS.has(rk)) continue;
            if (rv === undefined || rv === null) continue;
            if (typeof rv === 'number' && !Number.isFinite(rv)) continue;
            if (typeof rv === 'string') {
              const trimmed = rv.trim();
              if (!trimmed) continue;
              cleanRule[rk] = trimmed;
              continue;
            }
            cleanRule[rk] = rv;
          }
          return cleanRule;
        })
        .filter((rule) => Boolean(rule.file_pattern || rule.suite || rule.variant));
      if (cleanedRules.length > 0) {
        out[k] = cleanedRules;
      }
      continue;
    }
    out[k] = v;
  }
  return out;
}

