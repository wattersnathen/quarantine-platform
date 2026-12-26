-- name: GetOwnershipResolutionContext :one
SELECT
    qr.id AS quarantine_record_id,
    qr.org_id,
    qr.test_spec_id,
    qr.owner_handle,
    qr.owner_source AS record_owner_source,
    qr.resolved_at,
    ts.repo_id,
    ts.file_path,
    ts.suite,
    ts.owner_team,
    ts.owner_source AS spec_owner_source,
    r.github_full_name,
    r.github_installation_id,
    r.default_branch,
    ogi.github_account_login AS installation_account_login,
    ogi.allowed_repositories AS installation_allowed_repos
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
LEFT JOIN org_github_installations ogi
  ON ogi.org_id = r.org_id AND ogi.github_installation_id = r.github_installation_id
WHERE qr.org_id = $1 AND qr.id = $2;

-- name: UpdateQuarantineOwnership :one
UPDATE quarantine_records
SET owner_handle = $3,
    owner_source = $4,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND resolved_at IS NULL
  AND ($5::boolean OR owner_source <> 'manual')
RETURNING id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at, last_confirmed_at, consecutive_passes, recovery_cycle, owner_source, sla_notified_tier, sla_last_notified_at, sla_delivery_status, fix_pr_url;

-- name: UpdateTestSpecOwnership :one
UPDATE test_specs
SET owner_team = $3,
    owner_source = $4,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND ($5::boolean OR owner_source <> 'manual')
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at;

-- name: ListSLABreachCandidatesForOrg :many
SELECT
    qr.id AS quarantine_record_id,
    qr.test_spec_id,
    ts.repo_id,
    qr.status,
    qr.owner_handle,
    ts.owner_team,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    qr.sla_due_at,
    qr.sla_notified_tier,
    qr.sla_last_notified_at,
    qr.sla_delivery_status,
    r.github_full_name
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND qr.sla_due_at IS NOT NULL
  AND qr.sla_due_at <= $2
  AND (qr.sla_notified_tier < 3 OR qr.sla_delivery_status = 'FAILED')
  AND qr.status IN (
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
ORDER BY qr.sla_due_at ASC;

-- name: AdvanceSLANotifiedTier :one
UPDATE quarantine_records
SET sla_notified_tier = $3,
    sla_last_notified_at = $4,
    sla_delivery_status = $5,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND resolved_at IS NULL
  AND (
      sla_notified_tier < $3
      OR (sla_notified_tier = $3 AND sla_delivery_status = 'FAILED')
  )
  AND status IN (
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
RETURNING id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at, last_confirmed_at, consecutive_passes, recovery_cycle, owner_source, sla_notified_tier, sla_last_notified_at, sla_delivery_status, fix_pr_url;

-- name: MarkSLADeliveryStatus :exec
UPDATE quarantine_records
SET sla_delivery_status = $4,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND sla_notified_tier = $3
  AND sla_delivery_status = 'PENDING';

-- name: HasCompletedHeartbeatSince :one
SELECT EXISTS (
    SELECT 1
    FROM rerun_jobs
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND mode = 'HEARTBEAT'
      AND status IN ('PASSED', 'FAILED')
      AND completed_at IS NOT NULL
      AND completed_at > $3
)::boolean AS probed;

-- name: ListStaleQuarantinedSpecsForOrg :many
SELECT
    qr.id AS quarantine_record_id,
    qr.test_spec_id,
    ts.repo_id,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.last_seen_at,
    ts.last_seen_on_default_branch_at,
    qr.enforcement_mode,
    qr.last_confirmed_at,
    qr.quarantined_at,
    qr.created_at,
    qr.recovery_cycle,
    r.github_full_name,
    r.default_branch
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND qr.status = 'QUARANTINED'
  AND ts.current_state = 'QUARANTINED'
ORDER BY COALESCE(ts.last_seen_on_default_branch_at, qr.last_confirmed_at, qr.quarantined_at, qr.created_at) ASC;
