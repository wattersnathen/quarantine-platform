package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

// BudgetUtilization reports a repository's current active quarantine debt against its effective cap.
type BudgetUtilization struct {
	ActiveCount int  `json:"active_count"`
	Limit       int  `json:"limit"`
	Remaining   int  `json:"remaining"`
	Exceeded    bool `json:"exceeded"`
}

// EffectivePolicyWithBudget enriches ResolvedPolicySnapshot with live repository budget utilization
// and optional quarantine.yaml sync provenance.
type EffectivePolicyWithBudget struct {
	policy.ResolvedPolicySnapshot
	Budget                 BudgetUtilization `json:"budget"`
	PolicyRevision         string            `json:"policy_revision,omitempty"`
	QuarantineYAMLSHA      string            `json:"quarantine_yaml_sha,omitempty"`
	QuarantineYAMLSyncedAt *time.Time        `json:"quarantine_yaml_synced_at,omitempty"`
	QuarantineYAMLError    string            `json:"quarantine_yaml_error,omitempty"`
}

// SpecPolicyQuery optionally selects a spec for spec_override evaluation in GET /effective-policy.
type SpecPolicyQuery struct {
	SpecID   *uuid.UUID
	FilePath string
	Suite    string
	Variant  string
}

// OrganizationPolicyResult is returned by PUT /api/v1/orgs/current/policy.
type OrganizationPolicyResult struct {
	Organization   sqlcdb.Organization           `json:"organization"`
	ResolvedPolicy policy.ResolvedPolicySnapshot `json:"resolved_policy"`
}

// GetEffectivePolicyWithBudget returns the resolved policy snapshot (including optional
// spec_override evaluation), active quarantine budget utilization, and quarantine.yaml sync metadata.
func (s *Service) GetEffectivePolicyWithBudget(ctx context.Context, repoID uuid.UUID, query *SpecPolicyQuery) (EffectivePolicyWithBudget, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return EffectivePolicyWithBudget{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return EffectivePolicyWithBudget{}, ErrRecordScopeMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return EffectivePolicyWithBudget{}, ErrRepoScopeMismatch
	}

	var out EffectivePolicyWithBudget
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		specCtx, err := resolveSpecMatchContextTx(ctx, q, tc.OrgID, repoID, query)
		if err != nil {
			return err
		}
		snap, repoRow, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, repoID, specCtx)
		if err != nil {
			return err
		}
		budget, err := computeRepoBudgetTx(ctx, q, tc.OrgID, repoID, snap.Effective.MaxQuarantinedSpecs)
		if err != nil {
			return err
		}
		rid := repoRow.ID
		out = EffectivePolicyWithBudget{
			ResolvedPolicySnapshot: snap,
			Budget:                 budget,
			PolicyRevision:         ComputePolicyRevision(tc.OrgID, "repo", &rid, repoRow.PolicyConfig),
			QuarantineYAMLSHA:      repoRow.QuarantineYamlSha,
			QuarantineYAMLSyncedAt: repoRow.QuarantineYamlSyncedAt,
			QuarantineYAMLError:    repoRow.QuarantineYamlError,
		}
		return nil
	})
	return out, err
}

// PolicyUpdatePreconditions specifies optional optimistic concurrency and tenant-binding checks
// enforced under row lock during PUT /api/v1/orgs/current/policy and PUT /api/v1/repos/{id}/policy.
type PolicyUpdatePreconditions struct {
	ExpectedRevision string
	ExpectedOrgID    *uuid.UUID
}

var (
	// ErrPolicyRevisionConflict is returned when If-Match does not match the live policy revision.
	ErrPolicyRevisionConflict = errors.New("policy changed since this draft was previewed; regenerate the draft to review the latest diff before applying")
	// ErrOrgContextMismatch is returned when X-Expected-Org-ID does not match the authenticated tenant org.
	ErrOrgContextMismatch = errors.New("active organization changed since this draft was reviewed; switch back or regenerate the draft")
)

// RepositoryExistsInTenant verifies under WithTenantTx RLS and tc.AllowsRepo that repoID
// belongs to the authenticated tenant and credential scope (returning false on not-found/scope mismatch).
func (s *Service) RepositoryExistsInTenant(ctx context.Context, repoID uuid.UUID) (bool, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return false, tenant.ErrMissingTenantContext
	}
	if repoID == uuid.Nil || !tc.AllowsRepo(repoID) {
		return false, nil
	}
	var exists bool
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		_, qErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		})
		if qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return nil
			}
			return qErr
		}
		exists = true
		return nil
	})
	return exists, err
}

// ComputePolicyRevision computes a deterministic revision tag for a stored org or repo policy document.
func ComputePolicyRevision(orgID uuid.UUID, scope string, repoID *uuid.UUID, storedRaw json.RawMessage) string {
	canonical := "{}"
	if len(storedRaw) > 0 {
		var parsed any
		if err := json.Unmarshal(storedRaw, &parsed); err == nil && parsed != nil {
			if b, mErr := json.Marshal(parsed); mErr == nil {
				canonical = string(b)
			}
		}
	}
	repoPart := ""
	if repoID != nil {
		repoPart = repoID.String()
	}
	sum := sha256.Sum256([]byte(orgID.String() + "|" + scope + "|" + repoPart + "|" + canonical))
	return "polv1:" + hex.EncodeToString(sum[:12])
}

// UpdateOrganizationPolicy validates and persists org-level policy overrides & org hard ceilings.
// Requires human approval authority (actor_type = 'user' + quarantine:approve) per Invariants #7 & #15.
func (s *Service) UpdateOrganizationPolicy(ctx context.Context, rawJSON []byte) (OrganizationPolicyResult, error) {
	return s.UpdateOrganizationPolicyWithPreconditions(ctx, rawJSON, PolicyUpdatePreconditions{})
}

// UpdateOrganizationPolicyWithPreconditions validates and persists org-level policy overrides while
// enforcing optional ExpectedOrgID and If-Match ExpectedRevision preconditions under row lock.
func (s *Service) UpdateOrganizationPolicyWithPreconditions(ctx context.Context, rawJSON []byte, pre PolicyUpdatePreconditions) (OrganizationPolicyResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return OrganizationPolicyResult{}, tenant.ErrMissingTenantContext
	}
	if pre.ExpectedOrgID != nil && *pre.ExpectedOrgID != tc.OrgID {
		return OrganizationPolicyResult{}, ErrOrgContextMismatch
	}
	if err := ValidateApprovalAuthority(tc, "update organization policy"); err != nil {
		return OrganizationPolicyResult{}, err
	}
	if tc.RepoID != nil {
		return OrganizationPolicyResult{}, fmt.Errorf("%w: org-wide credentials are required to update organization policy", ErrRepoScopeMismatch)
	}

	ov, err := policy.DecodeStrictJSON(rawJSON, true)
	if err != nil {
		return OrganizationPolicyResult{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ov.ConfigRevision)), "quarantine.yaml@") {
		return OrganizationPolicyResult{}, fmt.Errorf("%w: config_revision cannot spoof quarantine.yaml@ provenance on organization policy updates", ErrValidation)
	}

	var result OrganizationPolicyResult
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		locked, err := q.LockOrganizationForUpdate(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if expRev := strings.TrimSpace(pre.ExpectedRevision); expRev != "" {
			liveRev := ComputePolicyRevision(tc.OrgID, "org", nil, locked.PlanLimits)
			if liveRev != expRev {
				return ErrPolicyRevisionConflict
			}
		}
		// Preserve stored org-wide Pause Autonomy kill-switch when a policy PUT omits autonomy_paused.
		if ov.AutonomyPaused == nil && len(locked.PlanLimits) > 0 {
			var stored struct {
				AutonomyPaused *bool `json:"autonomy_paused"`
			}
			if err := json.Unmarshal(locked.PlanLimits, &stored); err == nil && stored.AutonomyPaused != nil {
				ov.AutonomyPaused = stored.AutonomyPaused
			}
		}
		encoded, err := json.Marshal(ov)
		if err != nil {
			return err
		}
		oldOrgSnap := policy.Resolve(locked.PlanLimits, "org:"+locked.Slug, nil, "", nil)
		org, err := q.UpdateOrganizationPolicy(ctx, sqlcdb.UpdateOrganizationPolicyParams{
			ID:         tc.OrgID,
			PlanLimits: encoded,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		snap := policy.Resolve(org.PlanLimits, "org:"+org.Slug, nil, "", nil)
		if oldOrgSnap.Effective.FingerprintRulesRevision != snap.Effective.FingerprintRulesRevision {
			repos, rErr := q.ListRepositories(ctx, tc.OrgID)
			if rErr != nil {
				return rErr
			}
			sort.Slice(repos, func(i, j int) bool {
				return repos[i].ID.String() < repos[j].ID.String()
			})
			for _, repoRow := range repos {
				if _, lErr := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
					OrgID: tc.OrgID,
					ID:    repoRow.ID,
				}); lErr != nil {
					if errors.Is(lErr, pgx.ErrNoRows) {
						continue
					}
					return lErr
				}
				// Re-fetch live repository state AFTER acquiring LockRepositoryForUpdate so
				// concurrent repo policy edits cannot cause stale-snapshot migration skips.
				freshRepo, fErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
					OrgID: tc.OrgID,
					ID:    repoRow.ID,
				})
				if fErr != nil {
					if errors.Is(fErr, pgx.ErrNoRows) {
						continue
					}
					return fErr
				}
				oldRepoSnap := resolveSnapshotFromRows(locked, freshRepo, nil)
				newRepoSnap := resolveSnapshotFromRows(org, freshRepo, nil)
				if err := migrateRepoActiveSignaturesTx(ctx, q, tc, freshRepo, oldRepoSnap, newRepoSnap); err != nil {
					return err
				}
			}
		}
		evPayload, err := json.Marshal(map[string]any{
			"org_id":          org.ID,
			"resolved_policy": snap,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "policy.org.updated",
			AggregateID: org.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		result = OrganizationPolicyResult{
			Organization:   org,
			ResolvedPolicy: snap,
		}
		return nil
	})
	return result, err
}

// UpdateRepositoryPolicy validates and persists API/UI-managed repository policy overrides.
// Requires human approval authority (actor_type = 'user' + quarantine:approve).
func (s *Service) UpdateRepositoryPolicy(ctx context.Context, repoID uuid.UUID, rawJSON []byte) (EffectivePolicyWithBudget, error) {
	return s.UpdateRepositoryPolicyWithPreconditions(ctx, repoID, rawJSON, PolicyUpdatePreconditions{})
}

// UpdateRepositoryPolicyWithPreconditions validates and persists API/UI-managed repository policy
// overrides while enforcing optional ExpectedOrgID and If-Match ExpectedRevision under row lock.
func (s *Service) UpdateRepositoryPolicyWithPreconditions(ctx context.Context, repoID uuid.UUID, rawJSON []byte, pre PolicyUpdatePreconditions) (EffectivePolicyWithBudget, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return EffectivePolicyWithBudget{}, tenant.ErrMissingTenantContext
	}
	if pre.ExpectedOrgID != nil && *pre.ExpectedOrgID != tc.OrgID {
		return EffectivePolicyWithBudget{}, ErrOrgContextMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return EffectivePolicyWithBudget{}, ErrRepoScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "update repository policy"); err != nil {
		return EffectivePolicyWithBudget{}, err
	}

	ov, err := policy.DecodeStrictJSON(rawJSON, false)
	if err != nil {
		return EffectivePolicyWithBudget{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ov.ConfigRevision)), "quarantine.yaml@") {
		return EffectivePolicyWithBudget{}, fmt.Errorf("%w: config_revision cannot spoof quarantine.yaml@ provenance on API policy updates", ErrValidation)
	}

	var out EffectivePolicyWithBudget
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Acquire canonical top-down locks: organizations FOR SHARE -> repositories FOR NO KEY UPDATE
		// so concurrent org-policy fingerprint migrations serialize cleanly without deadlocks (Invariant #25).
		if _, err := q.LockOrganizationForShare(ctx, tc.OrgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		org, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		existingRepo, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if expRev := strings.TrimSpace(pre.ExpectedRevision); expRev != "" {
			rid := repoID
			liveRev := ComputePolicyRevision(tc.OrgID, "repo", &rid, existingRepo.PolicyConfig)
			if liveRev != expRev {
				return ErrPolicyRevisionConflict
			}
		}
		// Preserve stored repo-level Pause Autonomy kill-switch when a policy PUT omits autonomy_paused.
		if ov.AutonomyPaused == nil && len(existingRepo.PolicyConfig) > 0 {
			var stored struct {
				AutonomyPaused *bool `json:"autonomy_paused"`
			}
			if err := json.Unmarshal(existingRepo.PolicyConfig, &stored); err == nil && stored.AutonomyPaused != nil {
				ov.AutonomyPaused = stored.AutonomyPaused
			}
		}
		encoded, err := json.Marshal(ov)
		if err != nil {
			return err
		}
		oldSnap := resolveSnapshotFromRows(org, existingRepo, nil)
		repoRow, err := q.UpdateRepositoryPolicy(ctx, sqlcdb.UpdateRepositoryPolicyParams{
			OrgID:                  tc.OrgID,
			ID:                     repoID,
			PolicyConfig:           encoded,
			QuarantineYamlSha:      "",
			QuarantineYamlSyncedAt: nil,
			QuarantineYamlError:    "",
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		snap := resolveSnapshotFromRows(org, repoRow, nil)
		if err := migrateRepoActiveSignaturesTx(ctx, q, tc, repoRow, oldSnap, snap); err != nil {
			return err
		}
		budget, err := computeRepoBudgetTx(ctx, q, tc.OrgID, repoID, snap.Effective.MaxQuarantinedSpecs)
		if err != nil {
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"repo_id":         repoRow.ID,
			"source":          "api",
			"resolved_policy": snap,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "policy.repo.updated",
			AggregateID: repoRow.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		rid := repoRow.ID
		out = EffectivePolicyWithBudget{
			ResolvedPolicySnapshot: snap,
			Budget:                 budget,
			PolicyRevision:         ComputePolicyRevision(tc.OrgID, "repo", &rid, repoRow.PolicyConfig),
			QuarantineYAMLSHA:      repoRow.QuarantineYamlSha,
			QuarantineYAMLSyncedAt: repoRow.QuarantineYamlSyncedAt,
			QuarantineYAMLError:    repoRow.QuarantineYamlError,
		}
		return nil
	})
	return out, err
}

// SyncRepositoryPolicyYAML validates and syncs an optional checked-in quarantine.yaml file.
// On validation failure, records quarantine_yaml_error WITHOUT overwriting the previous valid
// policy_config or SHA so broken YAML pushes never silently reset or weaken active policy.
func (s *Service) SyncRepositoryPolicyYAML(ctx context.Context, repoID uuid.UUID, rawYAML []byte, commitSHA string) (EffectivePolicyWithBudget, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return EffectivePolicyWithBudget{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsRepo(repoID) {
		return EffectivePolicyWithBudget{}, ErrRepoScopeMismatch
	}
	if err := ValidateApprovalAuthority(tc, "sync repository quarantine.yaml policy"); err != nil {
		return EffectivePolicyWithBudget{}, err
	}

	ov, parseErr := policy.ParseAndValidateYAML(rawYAML, commitSHA)
	if parseErr != nil {
		errMsg := truncateError(parseErr.Error(), 500)
		recordErr := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
			_, rErr := q.RecordRepositoryYAMLSyncError(ctx, sqlcdb.RecordRepositoryYAMLSyncErrorParams{
				OrgID:               tc.OrgID,
				ID:                  repoID,
				QuarantineYamlError: errMsg,
			})
			if errors.Is(rErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return rErr
		})
		if errors.Is(recordErr, ErrNotFound) {
			return EffectivePolicyWithBudget{}, ErrNotFound
		}
		if recordErr != nil {
			return EffectivePolicyWithBudget{}, recordErr
		}
		return EffectivePolicyWithBudget{}, fmt.Errorf("%w: %v", ErrValidation, parseErr)
	}

	sha := strings.TrimSpace(commitSHA)
	now := time.Now().UTC()

	var out EffectivePolicyWithBudget
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Canonical top-down lock order: organizations FOR SHARE -> repositories FOR NO KEY UPDATE (Invariant #25).
		if _, err := q.LockOrganizationForShare(ctx, tc.OrgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		org, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		existingRepo, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		// Preserve stored repo-level Pause Autonomy kill-switch when quarantine.yaml omits autonomy_paused.
		mergedOv := ov
		if mergedOv.AutonomyPaused == nil && len(existingRepo.PolicyConfig) > 0 {
			var stored struct {
				AutonomyPaused *bool `json:"autonomy_paused"`
			}
			if err := json.Unmarshal(existingRepo.PolicyConfig, &stored); err == nil && stored.AutonomyPaused != nil {
				mergedOv.AutonomyPaused = stored.AutonomyPaused
			}
		}
		encoded, err := json.Marshal(mergedOv)
		if err != nil {
			return err
		}
		oldSnap := resolveSnapshotFromRows(org, existingRepo, nil)
		repoRow, err := q.UpdateRepositoryPolicy(ctx, sqlcdb.UpdateRepositoryPolicyParams{
			OrgID:                  tc.OrgID,
			ID:                     repoID,
			PolicyConfig:           encoded,
			QuarantineYamlSha:      sha,
			QuarantineYamlSyncedAt: &now,
			QuarantineYamlError:    "",
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		snap := resolveSnapshotFromRows(org, repoRow, nil)
		if err := migrateRepoActiveSignaturesTx(ctx, q, tc, repoRow, oldSnap, snap); err != nil {
			return err
		}
		budget, err := computeRepoBudgetTx(ctx, q, tc.OrgID, repoID, snap.Effective.MaxQuarantinedSpecs)
		if err != nil {
			return err
		}

		evPayload, err := json.Marshal(map[string]any{
			"repo_id":         repoRow.ID,
			"source":          "quarantine.yaml",
			"commit_sha":      sha,
			"resolved_policy": snap,
		})
		if err != nil {
			return err
		}
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "policy.repo.yaml_synced",
			AggregateID: repoRow.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return err
		}

		rid := repoRow.ID
		out = EffectivePolicyWithBudget{
			ResolvedPolicySnapshot: snap,
			Budget:                 budget,
			PolicyRevision:         ComputePolicyRevision(tc.OrgID, "repo", &rid, repoRow.PolicyConfig),
			QuarantineYAMLSHA:      repoRow.QuarantineYamlSha,
			QuarantineYAMLSyncedAt: repoRow.QuarantineYamlSyncedAt,
			QuarantineYAMLError:    repoRow.QuarantineYamlError,
		}
		return nil
	})
	return out, err
}

func resolveSpecMatchContextTx(ctx context.Context, q *sqlcdb.Queries, orgID, repoID uuid.UUID, query *SpecPolicyQuery) (*policy.SpecMatchContext, error) {
	if query == nil {
		return nil, nil
	}
	if query.SpecID != nil && *query.SpecID != uuid.Nil {
		spec, err := q.GetTestSpecDetailByID(ctx, sqlcdb.GetTestSpecDetailByIDParams{
			OrgID: orgID,
			ID:    *query.SpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, err
		}
		if spec.RepoID != repoID {
			return nil, ErrNotFound
		}
		return &policy.SpecMatchContext{
			FilePath: spec.FilePath,
			Suite:    spec.Suite,
			Variant:  spec.VariantKey,
		}, nil
	}
	if strings.TrimSpace(query.FilePath) == "" && strings.TrimSpace(query.Suite) == "" && strings.TrimSpace(query.Variant) == "" {
		return nil, nil
	}
	normPath := ""
	if trimmed := strings.TrimSpace(query.FilePath); trimmed != "" {
		normPath = fingerprint.NormalizeFilePath(trimmed)
	}
	return &policy.SpecMatchContext{
		FilePath: normPath,
		Suite:    strings.TrimSpace(query.Suite),
		Variant:  strings.TrimSpace(query.Variant),
	}, nil
}

func computeRepoBudgetTx(ctx context.Context, q *sqlcdb.Queries, orgID, repoID uuid.UUID, limit int) (BudgetUtilization, error) {
	activeCount, err := q.CountActiveQuarantinesByRepo(ctx, sqlcdb.CountActiveQuarantinesByRepoParams{
		OrgID:  orgID,
		RepoID: repoID,
	})
	if err != nil {
		return BudgetUtilization{}, err
	}
	active := int(activeCount)
	rem := limit - active
	if rem < 0 {
		rem = 0
	}
	return BudgetUtilization{
		ActiveCount: active,
		Limit:       limit,
		Remaining:   rem,
		Exceeded:    active >= limit,
	}, nil
}

func resolveSnapshotFromRows(org sqlcdb.Organization, repo sqlcdb.Repository, specCtx *policy.SpecMatchContext) policy.ResolvedPolicySnapshot {
	repoRef := "repo:" + repo.GithubFullName
	if strings.TrimSpace(repo.QuarantineYamlSha) != "" {
		repoRef = "quarantine.yaml@" + strings.TrimSpace(repo.QuarantineYamlSha)
	}
	return policy.ResolveForSpec(
		org.PlanLimits,
		"org:"+org.Slug,
		repo.PolicyConfig,
		repoRef,
		specCtx,
	)
}

func resolveSpecPolicyWithRepoTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	specCtx *policy.SpecMatchContext,
) (policy.ResolvedPolicySnapshot, sqlcdb.Repository, error) {
	snap, _, repo, err := resolveSpecPolicyWithOrgRepoTx(ctx, q, orgID, repoID, specCtx)
	return snap, repo, err
}

func resolveSpecPolicyWithOrgRepoTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	orgID, repoID uuid.UUID,
	specCtx *policy.SpecMatchContext,
) (policy.ResolvedPolicySnapshot, sqlcdb.Organization, sqlcdb.Repository, error) {
	org, err := q.GetOrganizationByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.ResolvedPolicySnapshot{}, sqlcdb.Organization{}, sqlcdb.Repository{}, ErrNotFound
		}
		return policy.ResolvedPolicySnapshot{}, sqlcdb.Organization{}, sqlcdb.Repository{}, err
	}
	repo, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
		OrgID: orgID,
		ID:    repoID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.ResolvedPolicySnapshot{}, sqlcdb.Organization{}, sqlcdb.Repository{}, ErrNotFound
		}
		return policy.ResolvedPolicySnapshot{}, sqlcdb.Organization{}, sqlcdb.Repository{}, err
	}
	return resolveSnapshotFromRows(org, repo, specCtx), org, repo, nil
}

// migrateRepoActiveSignaturesTx transactionally appends migrated Stage 1 failure_signatures
// aliases for all active quarantines in repoRow whenever declarative RE2 scrubbers or
// ignore_frame_prefixes change (Slice 9A, US-10). Existing signatures are never deleted
// (Invariant #10), locks are acquired in strict canonical order (repositories -> test_specs
// -> quarantine_records, Invariant #25), and an immutable audit event is recorded.
func migrateRepoActiveSignaturesTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tc tenant.Context,
	repoRow sqlcdb.Repository,
	oldSnap, newSnap policy.ResolvedPolicySnapshot,
) error {
	oldRev := oldSnap.Effective.FingerprintRulesRevision
	newRev := newSnap.Effective.FingerprintRulesRevision
	if oldRev == newRev {
		return nil
	}

	compiledNew, err := fingerprint.CompileStage1Options(newSnap.Effective.FingerprintOptions())
	if err != nil {
		return err
	}

	activeRows, err := q.ListActiveQuarantineSpecsForRepoOrdered(ctx, sqlcdb.ListActiveQuarantineSpecsForRepoOrderedParams{
		OrgID:  tc.OrgID,
		RepoID: repoRow.ID,
	})
	if err != nil {
		return err
	}

	migratedRecords := 0
	addedSignatures := 0

	for _, row := range activeRows {
		// Strict canonical lock order: test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
		specLocked, err := q.GetTestSpecByIDForUpdate(ctx, sqlcdb.GetTestSpecByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    row.TestSpecID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			return err
		}
		recLocked, err := q.GetQuarantineRecordByIDForUpdate(ctx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
			OrgID: tc.OrgID,
			ID:    row.QuarantineRecordID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			return err
		}
		if recLocked.ResolvedAt != nil || recLocked.TestSpecID != specLocked.ID {
			continue
		}

		sigs, err := q.ListFailureSignaturesByRecord(ctx, sqlcdb.ListFailureSignaturesByRecordParams{
			OrgID:              tc.OrgID,
			QuarantineRecordID: recLocked.ID,
		})
		if err != nil {
			return err
		}
		if len(sigs) == 0 {
			continue
		}

		existingHashes := make(map[string]struct{}, len(sigs)*2)
		for _, sig := range sigs {
			existingHashes[sig.StructuralHash] = struct{}{}
		}

		const maxDistinctRawResultsPerSignature = 100
		recordAdded := 0
		for _, sig := range sigs {
			// Pass A: Recompute exact fingerprints from ALL distinct recent raw test_run_results
			// matching this stored hash AND from any stored replayable raw_evidence on the signature
			// (covering both multi-failure scrubber splits when rules are cleared and manual
			// quarantines that have zero test_run_results rows).
			rawInputs := make([]fingerprint.FailureInput, 0, 4)
			if evIn, ok := decodeRawEvidenceJSON(sig.RawEvidence); ok {
				rawInputs = append(rawInputs, evIn)
			}
			hashParam := pgtype.Text{String: sig.StructuralHash, Valid: true}
			if specLocked.VariantKey == "*" {
				rawRows, rErr := q.ListDistinctRecentResultsByWildcardSpecAndHash(ctx, sqlcdb.ListDistinctRecentResultsByWildcardSpecAndHashParams{
					OrgID:          tc.OrgID,
					RepoID:         repoRow.ID,
					Suite:          specLocked.Suite,
					FilePath:       specLocked.FilePath,
					CanonicalName:  specLocked.CanonicalName,
					StructuralHash: hashParam,
					Limit:          maxDistinctRawResultsPerSignature,
				})
				if rErr != nil {
					return rErr
				}
				for _, rawRow := range rawRows {
					rawInputs = append(rawInputs, fingerprint.FailureInput{
						ErrorType:     rawRow.ErrorType,
						ErrorMessage:  rawRow.ErrorMessage,
						StackTrace:    rawRow.StackTrace,
						FailedLocator: rawRow.FailedLocator,
					})
				}
			} else {
				rawRows, rErr := q.ListDistinctRecentResultsBySpecAndHash(ctx, sqlcdb.ListDistinctRecentResultsBySpecAndHashParams{
					OrgID:          tc.OrgID,
					TestSpecID:     specLocked.ID,
					StructuralHash: hashParam,
					Limit:          maxDistinctRawResultsPerSignature,
				})
				if rErr != nil {
					return rErr
				}
				for _, rawRow := range rawRows {
					rawInputs = append(rawInputs, fingerprint.FailureInput{
						ErrorType:     rawRow.ErrorType,
						ErrorMessage:  rawRow.ErrorMessage,
						StackTrace:    rawRow.StackTrace,
						FailedLocator: rawRow.FailedLocator,
					})
				}
			}

			rawFound := len(rawInputs) > 0
			for i := range rawInputs {
				rawIn := rawInputs[i]
				if !hasFailureSignal(rawIn) {
					continue
				}
				recomputed := fingerprint.ComputeStage1WithCompiled(rawIn, compiledNew)
				_, existedBefore := existingHashes[recomputed.StructuralHash]
				// Always upsert so valid_revisions records newRev even when the hash is unchanged.
				if _, err := insertSignatureTx(ctx, q, tc.OrgID, recLocked.ID, recomputed, false, newRev, &rawIn); err != nil {
					return err
				}
				if !existedBefore {
					existingHashes[recomputed.StructuralHash] = struct{}{}
					recordAdded++
				}
			}

			// Pass B: Apply new declarative RE2/ignore rules directly to stored normalized signature
			// ONLY when raw test_run_results and raw_evidence are both unavailable (e.g. legacy pre-9A
			// manual quarantines), preventing synthetic hybrid hashes when Pass A already recomputed.
			if !rawFound && !compiledNew.IsEmpty() {
				var anchor []string
				if len(sig.StackAnchor) > 0 {
					_ = json.Unmarshal(sig.StackAnchor, &anchor)
				}
				if migrated, changed := fingerprint.MigrateNormalizedSignature(
					sig.ErrorType, sig.NormalizedMessage, anchor, sig.FailedLocator, compiledNew,
				); changed {
					_, existedBefore := existingHashes[migrated.StructuralHash]
					if _, err := insertSignatureTx(ctx, q, tc.OrgID, recLocked.ID, migrated, false, newRev, nil); err != nil {
						return err
					}
					if !existedBefore {
						existingHashes[migrated.StructuralHash] = struct{}{}
						recordAdded++
					}
				} else {
					// Hash is unchanged under newRev; mark this existing signature valid under newRev too.
					if err := q.AddFailureSignatureValidRevision(ctx, sqlcdb.AddFailureSignatureValidRevisionParams{
						OrgID:   tc.OrgID,
						ID:      sig.ID,
						Column3: newRev,
					}); err != nil {
						return err
					}
				}
			}
		}

		if recordAdded > 0 {
			migratedRecords++
			addedSignatures += recordAdded
		}
	}

	evPayload, err := json.Marshal(map[string]any{
		"repo_id":            repoRow.ID,
		"old_rules_revision": oldRev,
		"new_rules_revision": newRev,
		"scanned_records":    len(activeRows),
		"migrated_records":   migratedRecords,
		"added_signatures":   addedSignatures,
		"resolved_policy":    newSnap,
	})
	if err != nil {
		return err
	}
	_, err = q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
		OrgID:       tc.OrgID,
		EventType:   "quarantine.signatures.migrated",
		AggregateID: repoRow.ID,
		ActorID:     tc.ActorID,
		ActorType:   tc.ActorType,
		Payload:     evPayload,
	})
	return err
}
