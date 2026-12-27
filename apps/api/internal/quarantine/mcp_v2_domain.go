package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// RepoPolicyResourceDTO is returned by MCP resource quarantine://repos/{repo}/policy.
type RepoPolicyResourceDTO struct {
	RepoID             uuid.UUID                 `json:"repo_id"`
	RepoGithubFullName string                    `json:"repo_github_full_name"`
	ResolvedPolicy     EffectivePolicyWithBudget `json:"resolved_policy"`
	AIBudgetStatus     AIBudgetStatusDTO         `json:"ai_budget_status"`
	OrgAIBudgetStatus  *AIBudgetStatusDTO        `json:"org_ai_budget_status,omitempty"`
	GeneratedAt        time.Time                 `json:"generated_at"`
}

// RepoWebhookDiagnosticsDTO summarizes GitHub webhook setup for a repository.
type RepoWebhookDiagnosticsDTO struct {
	GitHubIntegrationEnabled bool     `json:"github_integration_enabled"`
	AutoBurnInOnPRMerge      bool     `json:"auto_burn_in_on_pr_merge"`
	PathPrefixes             []string `json:"path_prefixes"`
	RepoScopedFilterActive   bool     `json:"repo_scoped_filter_active"`
	RepoMatchedByFilter      bool     `json:"repo_matched_by_filter"`
}

// RepoIngestDiagnosticsDTO summarizes recent CI run ingestion health.
type RepoIngestDiagnosticsDTO struct {
	TotalRuns7d int64      `json:"total_runs_7d"`
	CIRuns7d    int64      `json:"ci_runs_7d"`
	PRRuns7d    int64      `json:"pr_runs_7d"`
	LatestRunAt *time.Time `json:"latest_run_at,omitempty"`
}

// RepoSetupDiagnosticsDTO is returned by MCP tool diagnose_repo_setup.
type RepoSetupDiagnosticsDTO struct {
	RepoID                  uuid.UUID                 `json:"repo_id"`
	RepoGithubFullName      string                    `json:"repo_github_full_name"`
	DefaultBranch           string                    `json:"default_branch"`
	RerunWorkflowFile       string                    `json:"rerun_workflow_file"`
	GitHubInstallationBound bool                      `json:"github_installation_bound"`
	Webhook                 RepoWebhookDiagnosticsDTO `json:"webhook"`
	Ingest                  RepoIngestDiagnosticsDTO  `json:"ingest"`
	Budget                  BudgetUtilization         `json:"budget"`
	AIBudget                AIBudgetStatusDTO         `json:"ai_budget"`
	OrgAIBudget             *AIBudgetStatusDTO        `json:"org_ai_budget,omitempty"`
	EffectivePolicy         policy.EffectivePolicy    `json:"effective_policy"`
	OpenWasteAlertsCount    int64                     `json:"open_waste_alerts_count"`
	Findings                []string                  `json:"findings"`
	GeneratedAt             time.Time                 `json:"generated_at"`
}

// DraftPolicyChangeInput captures MCP tool draft_policy_change arguments.
type DraftPolicyChangeInput struct {
	Scope             string          // "org" | "repo"
	RepoRef           string          // UUID or owner/repo (required when Scope == "repo")
	ProposedOverrides json.RawMessage // sparse JSON overrides object
	MergeExisting     bool            // when true, overlays ProposedOverrides on top of currently stored org/repo overrides
}

// PolicyFieldDiffDTO highlights a single effective field change between current and drafted policy.
type PolicyFieldDiffDTO struct {
	Field    string `json:"field"`
	Current  any    `json:"current"`
	Proposed any    `json:"proposed"`
}

// DraftPolicyChangeDTO is returned by MCP tool draft_policy_change (strictly read-only dry-run).
type DraftPolicyChangeDTO struct {
	DryRunOnly                bool                          `json:"dry_run_only"`
	RequiresHumanConfirmation bool                          `json:"requires_human_confirmation"`
	OrgID                     uuid.UUID                     `json:"org_id"`
	BasePolicyRevision        string                        `json:"base_policy_revision"`
	Scope                     string                        `json:"scope"`
	RepoID                    *uuid.UUID                    `json:"repo_id,omitempty"`
	RepoGithubFullName        string                        `json:"repo_github_full_name,omitempty"`
	ProposedOverrides         map[string]any                `json:"proposed_overrides,omitempty"`
	Current                   policy.ResolvedPolicySnapshot `json:"current"`
	Preview                   policy.ResolvedPolicySnapshot `json:"preview"`
	Changes                   []PolicyFieldDiffDTO          `json:"changes"`
	Clamped                   []policy.ClampedField         `json:"clamped"`
	ApplyInstructions         string                        `json:"apply_instructions"`
	GeneratedAt               time.Time                     `json:"generated_at"`
}

// GetQuarantineDiagnosticBundleWithDetail returns a tiered ("summary" | "full") diagnostic bundle
// with deterministic etag/bundle_version, human-override transparency, and automatic oversized-bundle compaction.
func (s *Service) GetQuarantineDiagnosticBundleWithDetail(ctx context.Context, recordID uuid.UUID, detailLevel string) (QuarantineDiagnosticBundleDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return QuarantineDiagnosticBundleDTO{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsQuarantineRecord(recordID) {
		return QuarantineDiagnosticBundleDTO{}, ErrRecordScopeMismatch
	}

	mode := strings.ToLower(strings.TrimSpace(detailLevel))
	if mode == "" {
		mode = "full"
	}
	if mode != "summary" && mode != "full" {
		return QuarantineDiagnosticBundleDTO{}, fmt.Errorf("%w: invalid bundle detail level %q (must be summary or full)", ErrValidation, detailLevel)
	}

	detail, err := s.GetQuarantineDetail(ctx, recordID)
	if err != nil {
		return QuarantineDiagnosticBundleDTO{}, err
	}

	var (
		repoFullName  string
		recentResults []SpecRunResult
		specMeta      sqlcdb.GetTestSpecDetailByIDRow
		hasSpecMeta   bool
		maxBundleToks = policy.PlatformDefaults().MCPBundleMaxEstTokens
	)
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		repo, rErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    detail.RepoID,
		})
		if rErr != nil {
			if errors.Is(rErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return rErr
		}
		repoFullName = repo.GithubFullName

		if sm, sErr := q.GetTestSpecDetailByID(ctx, sqlcdb.GetTestSpecDetailByIDParams{
			OrgID: tc.OrgID,
			ID:    detail.TestSpecID,
		}); sErr == nil {
			specMeta = sm
			hasSpecMeta = true
		}

		if snap, pErr := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, &detail.RepoID); pErr == nil && snap.Effective.MCPBundleMaxEstTokens > 0 {
			maxBundleToks = snap.Effective.MCPBundleMaxEstTokens
		}

		limit := int32(10)
		if mode == "summary" {
			limit = 3
		}
		if strings.TrimSpace(detail.VariantKey) == "*" {
			wRows, qErr := q.ListRecentResultsByWildcardSpec(ctx, sqlcdb.ListRecentResultsByWildcardSpecParams{
				OrgID:         tc.OrgID,
				RepoID:        detail.RepoID,
				Suite:         detail.Suite,
				FilePath:      detail.FilePath,
				CanonicalName: detail.CanonicalName,
				Limit:         limit,
			})
			if qErr != nil {
				return qErr
			}
			recentResults = make([]SpecRunResult, 0, len(wRows))
			for _, r := range wRows {
				recentResults = append(recentResults, toSpecRunResult(sqlcdb.ListRecentResultsBySpecIDRow(r)))
			}
		} else {
			resRows, qErr := q.ListRecentResultsBySpecID(ctx, sqlcdb.ListRecentResultsBySpecIDParams{
				OrgID:      tc.OrgID,
				TestSpecID: detail.TestSpecID,
				Limit:      limit,
			})
			if qErr != nil {
				return qErr
			}
			recentResults = make([]SpecRunResult, 0, len(resRows))
			for _, r := range resRows {
				recentResults = append(recentResults, toSpecRunResult(r))
			}
		}
		return nil
	})
	if err != nil {
		return QuarantineDiagnosticBundleDTO{}, err
	}

	driftIncidents, err := s.ListDriftIncidentsByQuarantine(ctx, recordID)
	if err != nil {
		return QuarantineDiagnosticBundleDTO{}, err
	}
	if driftIncidents == nil {
		driftIncidents = []DriftIncidentSummaryDTO{}
	}

	reruns, err := s.ListRerunsByQuarantine(ctx, recordID)
	if err != nil {
		return QuarantineDiagnosticBundleDTO{}, err
	}
	if reruns == nil {
		reruns = []RerunJobDTO{}
	}

	approvals, err := s.ListApprovalsByQuarantine(ctx, recordID)
	if err != nil {
		return QuarantineDiagnosticBundleDTO{}, err
	}
	if approvals == nil {
		approvals = []ApprovalRequestDTO{}
	}

	maxArts := maxBundleArtifacts
	if mode == "summary" {
		maxArts = 3
	}
	presigned := make([]PresignArtifactDownloadResponse, 0)
	seenArt := make(map[uuid.UUID]bool)
	for _, rr := range recentResults {
		for _, att := range rr.ArtifactURLs {
			if len(presigned) >= maxArts {
				break
			}
			artIDStr := strings.TrimSpace(att.ArtifactID)
			if artIDStr == "" {
				continue
			}
			artID, parseErr := uuid.Parse(artIDStr)
			if parseErr != nil || seenArt[artID] {
				continue
			}
			seenArt[artID] = true
			dl, dlErr := s.GetArtifactDownloadURL(ctx, artID)
			if dlErr != nil {
				if errors.Is(dlErr, ErrStorageUnconfigured) {
					break
				}
				continue
			}
			presigned = append(presigned, dl)
		}
		if len(presigned) >= maxArts {
			break
		}
	}

	humanOverride := extractLatestHumanOverride(approvals)
	if hasSpecMeta {
		humanOverride = enrichHumanOverrideFromSpec(humanOverride, detail, specMeta)
	}

	bundle := QuarantineDiagnosticBundleDTO{
		UntrustedDataNotice: bundleUntrustedNotice,
		DetailLevel:         mode,
		HumanOverride:       humanOverride,
		Quarantine:          detail,
		RepoGithubFullName:  repoFullName,
		RecentResults:       recentResults,
		PresignedArtifacts:  presigned,
		DriftIncidents:      driftIncidents,
		Reruns:              reruns,
		Approvals:           approvals,
		GeneratedAt:         time.Now().UTC(),
	}

	if mode == "summary" {
		compactBundle(&bundle)
	} else {
		// Measure full bundle token budget; auto-compact & raise oversized_bundle alert when exceeded.
		if rawFull, mErr := json.Marshal(bundle); mErr == nil {
			rawEst := telemetry.EstimateTextTokens(len(rawFull))
			if maxBundleToks > 0 && rawEst > maxBundleToks {
				compactBundle(&bundle)
				bundle.Compacted = true
				s.RaiseOversizedBundleAlert(ctx, detail.RepoID, recordID, rawEst, maxBundleToks)
			}
		}
	}

	etag := computeBundleETag(bundle)
	bundle.ETag = etag
	bundle.BundleVersion = "v2:" + etag
	if rawFinal, mErr := json.Marshal(bundle); mErr == nil {
		bundle.EstimatedTokens = telemetry.EstimateTextTokens(len(rawFinal))
	}
	return bundle, nil
}

func compactBundle(b *QuarantineDiagnosticBundleDTO) {
	b.Quarantine.Events = nil
	if len(b.RecentResults) > 3 {
		b.RecentResults = b.RecentResults[:3]
	}
	for i := range b.RecentResults {
		b.RecentResults[i].ErrorMessage = truncateError(b.RecentResults[i].ErrorMessage, 500)
		b.RecentResults[i].StackTrace = truncateError(b.RecentResults[i].StackTrace, 600)
		b.RecentResults[i].DiagnosticContext = nil
	}
	if len(b.PresignedArtifacts) > 3 {
		b.PresignedArtifacts = b.PresignedArtifacts[:3]
	}
	if len(b.DriftIncidents) > 3 {
		b.DriftIncidents = b.DriftIncidents[:3]
	}
	if len(b.Reruns) > 3 {
		b.Reruns = b.Reruns[:3]
	}
	if len(b.Approvals) > 5 {
		b.Approvals = b.Approvals[:5]
	}
}

func extractLatestHumanOverride(approvals []ApprovalRequestDTO) *HumanOverrideContextDTO {
	for _, ap := range approvals {
		// Approvals are ordered newest-first; if the newest decided approval was APPROVED,
		// do not surface an older superseded REJECTED decision.
		if ap.Decision == ApprovalDecisionApproved {
			return nil
		}
		if ap.Decision != ApprovalDecisionRejected {
			continue
		}
		decider := ""
		if ap.DecidedByUser != nil {
			decider = *ap.DecidedByUser
		}
		reason := strings.TrimSpace(ap.DecisionNotes)
		if reason == "" {
			reason = "Rejected by human reviewer without additional notes."
		}
		return &HumanOverrideContextDTO{
			Decision:        ap.Decision,
			RequestType:     ap.RequestType,
			DecidedByUser:   decider,
			DecisionSurface: ap.DecisionSurface,
			Reason:          reason,
			DecidedAt:       ap.DecidedAt,
			Guidance:        "Human rejected this proposal — do not re-propose or loop unless new evidence addresses the human feedback.",
		}
	}
	return nil
}

func enrichHumanOverrideFromSpec(
	existing *HumanOverrideContextDTO,
	detail QuarantineDetailDTO,
	specMeta sqlcdb.GetTestSpecDetailByIDRow,
) *HumanOverrideContextDTO {
	now := time.Now().UTC()
	hasActiveCooldown := specMeta.ReproposeCooldownUntil != nil && now.Before(*specMeta.ReproposeCooldownUntil)
	if existing != nil {
		if hasActiveCooldown {
			existing.CooldownUntil = specMeta.ReproposeCooldownUntil
		}
		existing.HumanLocked = specMeta.HumanLocked
		return existing
	}
	if detail.RevertedAt != nil {
		decider := ""
		if detail.RevertedByUser != nil {
			decider = *detail.RevertedByUser
		}
		reason := strings.TrimSpace(detail.RevertReason)
		if reason == "" {
			reason = "Automated quarantine reverted via 1-click Undo."
		}
		return &HumanOverrideContextDTO{
			Decision:      "REVERTED",
			RequestType:   "AUTONOMY_UNDO",
			DecidedByUser: decider,
			Reason:        reason,
			DecidedAt:     detail.RevertedAt,
			CooldownUntil: specMeta.ReproposeCooldownUntil,
			HumanLocked:   specMeta.HumanLocked,
			Guidance:      "Human reverted automated quarantine — do not re-propose while cooldown is active.",
		}
	}
	if hasActiveCooldown {
		decider := ""
		if specMeta.LastHumanOverrideBy.Valid {
			decider = specMeta.LastHumanOverrideBy.String
		}
		return &HumanOverrideContextDTO{
			Decision:      "COOLDOWN_ACTIVE",
			RequestType:   "HUMAN_OVERRIDE",
			DecidedByUser: decider,
			Reason:        strings.TrimSpace(specMeta.LastHumanOverrideReason),
			DecidedAt:     specMeta.LastHumanOverrideAt,
			CooldownUntil: specMeta.ReproposeCooldownUntil,
			HumanLocked:   specMeta.HumanLocked,
			Guidance:      "Human override cooldown is active — do not re-propose until cooldown_until passes.",
		}
	}
	if specMeta.HumanLocked {
		decider := ""
		if specMeta.HumanLockedBy.Valid {
			decider = specMeta.HumanLockedBy.String
		}
		return &HumanOverrideContextDTO{
			Decision:      "HUMAN_LOCKED",
			RequestType:   "HUMAN_OVERRIDE",
			DecidedByUser: decider,
			Reason:        strings.TrimSpace(specMeta.HumanLockReason),
			DecidedAt:     specMeta.HumanLockedAt,
			HumanLocked:   true,
			Guidance:      "Spec is human-locked — automated quarantine and auto-unquarantine are disabled.",
		}
	}
	return nil
}

func computeBundleETag(b QuarantineDiagnosticBundleDTO) string {
	// Exclude volatile GeneratedAt & computed ETag/EstimatedTokens so unchanged bundles yield identical ETags.
	canonical := b
	canonical.GeneratedAt = time.Time{}
	canonical.ETag = ""
	canonical.BundleVersion = ""
	canonical.EstimatedTokens = 0
	// Presigned artifact URLs contain rotating timestamps/signatures; exclude volatile URLs from content ETag.
	canonical.PresignedArtifacts = nil
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "000000000000"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// GetRepoPolicyResource returns the live resolved policy, quarantine budget, and AI budget
// for MCP resource quarantine://repos/{repo}/policy.
func (s *Service) GetRepoPolicyResource(ctx context.Context, repoRef string) (RepoPolicyResourceDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return RepoPolicyResourceDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return RepoPolicyResourceDTO{}, ErrRecordScopeMismatch
	}
	repo, err := s.resolveRepositoryByRef(ctx, repoRef)
	if err != nil {
		return RepoPolicyResourceDTO{}, err
	}
	if !tc.AllowsRepo(repo.ID) {
		return RepoPolicyResourceDTO{}, ErrRepoScopeMismatch
	}

	eff, err := s.GetEffectivePolicyWithBudget(ctx, repo.ID, nil)
	if err != nil {
		return RepoPolicyResourceDTO{}, err
	}

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)

	repoIDCopy := repo.ID
	var (
		aiBudget    AIBudgetStatusDTO
		orgAIBudget *AIBudgetStatusDTO
	)
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Always compare repository-scoped spend against repository limits for consistency
		// between org-scoped and repo-scoped callers.
		repoSpend, sErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
			OrgID:        tc.OrgID,
			BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
			BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
			RepoID:       &repoIDCopy,
		})
		if sErr != nil {
			return sErr
		}
		aiBudget = buildAIBudgetStatus(eff.Effective, repoSpend)

		// Report independent org-wide budget status separately for org-scoped callers only.
		if tc.RepoID == nil {
			orgSnap, oErr := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, nil)
			if oErr != nil {
				return oErr
			}
			orgSpend, osErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
				OrgID:        tc.OrgID,
				BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
				BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
				RepoID:       nil,
			})
			if osErr != nil {
				return osErr
			}
			st := buildAIBudgetStatus(orgSnap.Effective, orgSpend)
			orgAIBudget = &st
		}
		return nil
	})
	if err != nil {
		return RepoPolicyResourceDTO{}, err
	}

	return RepoPolicyResourceDTO{
		RepoID:             repo.ID,
		RepoGithubFullName: repo.GithubFullName,
		ResolvedPolicy:     eff,
		AIBudgetStatus:     aiBudget,
		OrgAIBudgetStatus:  orgAIBudget,
		GeneratedAt:        now,
	}, nil
}

// DiagnoseRepoSetup inspects GitHub installation binding, webhook registration, path_prefixes,
// recent 7d ingest health, quarantine budget, and AI budget for MCP tool diagnose_repo_setup.
func (s *Service) DiagnoseRepoSetup(ctx context.Context, repoRef string) (RepoSetupDiagnosticsDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return RepoSetupDiagnosticsDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return RepoSetupDiagnosticsDTO{}, ErrRecordScopeMismatch
	}
	repo, err := s.resolveRepositoryByRef(ctx, repoRef)
	if err != nil {
		return RepoSetupDiagnosticsDTO{}, err
	}
	if !tc.AllowsRepo(repo.ID) {
		return RepoSetupDiagnosticsDTO{}, ErrRepoScopeMismatch
	}

	now := time.Now().UTC()
	todayUTC := utcDateOnly(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	since7d := now.Add(-7 * 24 * time.Hour)

	var out RepoSetupDiagnosticsDTO
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		snap, repoRow, err := resolveSpecPolicyWithRepoTx(ctx, q, tc.OrgID, repo.ID, nil)
		if err != nil {
			return err
		}
		budget, err := computeRepoBudgetTx(ctx, q, tc.OrgID, repo.ID, snap.Effective.MaxQuarantinedSpecs)
		if err != nil {
			return err
		}
		ingestRow, err := q.GetRepoIngestDiagnostics(ctx, sqlcdb.GetRepoIngestDiagnosticsParams{
			OrgID:     tc.OrgID,
			RepoID:    repo.ID,
			CreatedAt: since7d,
		})
		if err != nil {
			return err
		}
		repoIDCopy := repo.ID
		repoSpend, err := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
			OrgID:        tc.OrgID,
			BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
			BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
			RepoID:       &repoIDCopy,
		})
		if err != nil {
			return err
		}
		openAlerts, err := q.CountOpenAIWasteAlerts(ctx, sqlcdb.CountOpenAIWasteAlertsParams{
			OrgID:  tc.OrgID,
			RepoID: &repoIDCopy,
		})
		if err != nil {
			return err
		}

		var orgAIBudget *AIBudgetStatusDTO
		if tc.RepoID == nil {
			orgSnap, oErr := resolveOrgOrRepoPolicyTx(ctx, q, tc.OrgID, nil)
			if oErr != nil {
				return oErr
			}
			orgSpend, osErr := q.GetDailyAndMonthlyAISpend(ctx, sqlcdb.GetDailyAndMonthlyAISpendParams{
				OrgID:        tc.OrgID,
				BucketDate:   pgtype.Date{Time: monthStart, Valid: true},
				BucketDate_2: pgtype.Date{Time: todayUTC, Valid: true},
				RepoID:       nil,
			})
			if osErr != nil {
				return osErr
			}
			st := buildAIBudgetStatus(orgSnap.Effective, orgSpend)
			orgAIBudget = &st
		}

		whDiag := RepoWebhookDiagnosticsDTO{PathPrefixes: []string{}}
		if cfgRow, cErr := q.GetIntegrationConfig(ctx, sqlcdb.GetIntegrationConfigParams{
			OrgID:    tc.OrgID,
			Provider: "github",
		}); cErr == nil {
			whDiag.GitHubIntegrationEnabled = cfgRow.Enabled
			var ghSettings struct {
				AutoBurnInOnPRMerge *bool    `json:"auto_burn_in_on_pr_merge"`
				PathPrefixes        []string `json:"path_prefixes"`
				RepoIDs             []string `json:"repo_ids"`
			}
			if len(cfgRow.Settings) > 0 {
				_ = json.Unmarshal(cfgRow.Settings, &ghSettings)
			}
			if ghSettings.AutoBurnInOnPRMerge == nil || *ghSettings.AutoBurnInOnPRMerge {
				whDiag.AutoBurnInOnPRMerge = cfgRow.Enabled
			}
			if len(ghSettings.PathPrefixes) > 0 {
				whDiag.PathPrefixes = ghSettings.PathPrefixes
			}
			if len(ghSettings.RepoIDs) > 0 {
				whDiag.RepoScopedFilterActive = true
				for _, rid := range ghSettings.RepoIDs {
					if strings.EqualFold(strings.TrimSpace(rid), repo.ID.String()) {
						whDiag.RepoMatchedByFilter = true
						break
					}
				}
			} else {
				whDiag.RepoMatchedByFilter = true
			}
		}

		aiBudget := buildAIBudgetStatus(snap.Effective, repoSpend)

		findings := make([]string, 0)
		if !whDiag.GitHubIntegrationEnabled {
			findings = append(findings, "GitHub webhook integration is not enabled; PR-merge Burn-In triggers and rename migrations will not run automatically.")
		} else {
			if !whDiag.AutoBurnInOnPRMerge {
				findings = append(findings, "GitHub webhook auto_burn_in_on_pr_merge is disabled.")
			}
			if whDiag.RepoScopedFilterActive && !whDiag.RepoMatchedByFilter {
				findings = append(findings, "GitHub webhook repo_ids filter excludes this repository.")
			}
			if len(whDiag.PathPrefixes) == 0 {
				findings = append(findings, "GitHub webhook path_prefixes is empty; only exact quarantined spec file edits will trigger automatic PR-merge Burn-In.")
			}
		}
		if ingestRow.TotalRuns7d == 0 {
			findings = append(findings, "No CI runs ingested in the last 7 days; verify qctl / Playwright reporter CI wiring and API key scope.")
		} else if ingestRow.PrRuns7d == 0 {
			findings = append(findings, "No PR-scoped CI runs ingested in the last 7 days; built-in PR-diff auto-proposal requires pr_number metadata.")
		}
		if budget.Exceeded {
			findings = append(findings, fmt.Sprintf("Active quarantine budget is full (%d/%d); resolve existing quarantines before adding new ones.", budget.ActiveCount, budget.Limit))
		}
		if aiBudget.BudgetCapReached {
			findings = append(findings, "Repository LLM budget cap reached; Stage 2 drift and semantic PR-diff checks are currently degraded to deterministic mode.")
		} else if orgAIBudget != nil && orgAIBudget.BudgetCapReached {
			findings = append(findings, "Organization LLM budget cap reached; Stage 2 drift and semantic PR-diff checks are currently degraded to deterministic mode.")
		}
		if openAlerts > 0 {
			findings = append(findings, fmt.Sprintf("%d open AI/MCP waste alert(s) require operator review.", openAlerts))
		}
		if snap.Effective.ShadowMode {
			findings = append(findings, "Shadow Mode is active: quarantine-manifest returns an empty skip list, CI verdicts mirror native exit codes, and automated state mutations are recorded counterfactually only.")
		}
		if snap.Effective.AutonomyPaused {
			findings = append(findings, "Pause Autonomy kill-switch is active: automated quarantine and auto-unquarantine are temporarily degraded to supervised HITL.")
		}

		var latestRunAt *time.Time
		if ingestRow.TotalRuns7d > 0 && ingestRow.LatestRunAt.Year() > 1 {
			tCopy := ingestRow.LatestRunAt.UTC()
			latestRunAt = &tCopy
		}

		out = RepoSetupDiagnosticsDTO{
			RepoID:                  repoRow.ID,
			RepoGithubFullName:      repoRow.GithubFullName,
			DefaultBranch:           repoRow.DefaultBranch,
			RerunWorkflowFile:       repoRow.RerunWorkflowFile,
			GitHubInstallationBound: repoRow.GithubInstallationID.Valid,
			Webhook:                 whDiag,
			Ingest: RepoIngestDiagnosticsDTO{
				TotalRuns7d: ingestRow.TotalRuns7d,
				CIRuns7d:    ingestRow.CiRuns7d,
				PRRuns7d:    ingestRow.PrRuns7d,
				LatestRunAt: latestRunAt,
			},
			Budget:               budget,
			AIBudget:             aiBudget,
			OrgAIBudget:          orgAIBudget,
			EffectivePolicy:      snap.Effective,
			OpenWasteAlertsCount: openAlerts,
			Findings:             findings,
			GeneratedAt:          now,
		}
		return nil
	})
	return out, err
}

// DraftPolicyChange validates a proposed org or repo policy override object and previews
// the resolved effective policy, per-field diff, and org/platform hard-limit clamping.
// Strictly read-only dry-run: NEVER persists changes (requires explicit human confirmation).
func (s *Service) DraftPolicyChange(ctx context.Context, in DraftPolicyChangeInput) (DraftPolicyChangeDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return DraftPolicyChangeDTO{}, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return DraftPolicyChangeDTO{}, ErrRecordScopeMismatch
	}

	scope := strings.ToLower(strings.TrimSpace(in.Scope))
	if scope == "" {
		scope = "repo"
	}
	if scope != "org" && scope != "repo" {
		return DraftPolicyChangeDTO{}, fmt.Errorf("%w: scope must be 'org' or 'repo'", ErrValidation)
	}
	if scope == "org" && tc.RepoID != nil {
		return DraftPolicyChangeDTO{}, ErrRepoScopeMismatch
	}

	allowOrgHardLimits := scope == "org"
	ov, err := policy.DecodeStrictJSON(in.ProposedOverrides, allowOrgHardLimits)
	if err != nil {
		return DraftPolicyChangeDTO{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ov.ConfigRevision)), "quarantine.yaml@") {
		return DraftPolicyChangeDTO{}, fmt.Errorf("%w: config_revision cannot spoof quarantine.yaml@ provenance", ErrValidation)
	}
	proposedJSON, err := json.Marshal(ov)
	if err != nil {
		return DraftPolicyChangeDTO{}, err
	}

	var out DraftPolicyChangeDTO
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		org, err := q.GetOrganizationByID(ctx, tc.OrgID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if scope == "org" {
			effectiveProposedJSON := proposedJSON
			if in.MergeExisting && len(org.PlanLimits) > 0 {
				mergedJSON, mErr := mergePolicyOverrideJSON(org.PlanLimits, proposedJSON, true)
				if mErr != nil {
					return fmt.Errorf("%w: %v", ErrValidation, mErr)
				}
				effectiveProposedJSON = mergedJSON
			}
			// Mirror PUT semantics in preview: when autonomy_paused is omitted from proposed overrides,
			// preserve live stored autonomy_paused for preview/diff without copying it into ProposedOverrides
			// (preventing stale drafts from accidentally unpausing an active emergency kill-switch).
			previewJSON := injectStoredAutonomyPausedForPreview(effectiveProposedJSON, org.PlanLimits)
			current := policy.Resolve(org.PlanLimits, "org:"+org.Slug, nil, "", nil)
			preview := policy.Resolve(previewJSON, "draft:org:"+org.Slug, nil, "", nil)
			var proposedMap map[string]any
			_ = json.Unmarshal(effectiveProposedJSON, &proposedMap)
			if proposedMap == nil {
				proposedMap = map[string]any{}
			}
			// If the draft did not change autonomy_paused, omit it from ProposedOverrides so
			// confirmation cannot supersede an emergency pause set after preview.
			if current.Effective.AutonomyPaused == preview.Effective.AutonomyPaused {
				delete(proposedMap, "autonomy_paused")
			}
			changes := diffEffectivePolicy(current.Effective, preview.Effective)
			changes = append(changes, diffOverridesExtras(org.PlanLimits, effectiveProposedJSON, true)...)
			out = DraftPolicyChangeDTO{
				DryRunOnly:                true,
				RequiresHumanConfirmation: true,
				OrgID:                     tc.OrgID,
				BasePolicyRevision:        ComputePolicyRevision(tc.OrgID, "org", nil, org.PlanLimits),
				Scope:                     "org",
				ProposedOverrides:         proposedMap,
				Current:                   current,
				Preview:                   preview,
				Changes:                   changes,
				Clamped:                   preview.Clamped,
				ApplyInstructions:         "Human approver (actor_type=user with quarantine:approve) must submit proposed_overrides to PUT /api/v1/orgs/current/policy with If-Match and X-Expected-Org-ID to apply.",
				GeneratedAt:               time.Now().UTC(),
			}
			return nil
		}

		repo, err := resolveRepositoryByRefTx(ctx, q, tc.OrgID, in.RepoRef)
		if err != nil {
			return err
		}
		if !tc.AllowsRepo(repo.ID) {
			return ErrRepoScopeMismatch
		}

		effectiveProposedJSON := proposedJSON
		if in.MergeExisting && len(repo.PolicyConfig) > 0 {
			mergedJSON, mErr := mergePolicyOverrideJSON(repo.PolicyConfig, proposedJSON, false)
			if mErr != nil {
				return fmt.Errorf("%w: %v", ErrValidation, mErr)
			}
			effectiveProposedJSON = mergedJSON
		}
		previewJSON := injectStoredAutonomyPausedForPreview(effectiveProposedJSON, repo.PolicyConfig)
		current := resolveSnapshotFromRows(org, repo, nil)
		preview := policy.Resolve(org.PlanLimits, "org:"+org.Slug, previewJSON, "draft:repo:"+repo.GithubFullName, nil)
		var proposedMap map[string]any
		_ = json.Unmarshal(effectiveProposedJSON, &proposedMap)
		if proposedMap == nil {
			proposedMap = map[string]any{}
		}
		if current.Effective.AutonomyPaused == preview.Effective.AutonomyPaused {
			delete(proposedMap, "autonomy_paused")
		}
		changes := diffEffectivePolicy(current.Effective, preview.Effective)
		changes = append(changes, diffOverridesExtras(repo.PolicyConfig, effectiveProposedJSON, false)...)
		rid := repo.ID
		out = DraftPolicyChangeDTO{
			DryRunOnly:                true,
			RequiresHumanConfirmation: true,
			OrgID:                     tc.OrgID,
			BasePolicyRevision:        ComputePolicyRevision(tc.OrgID, "repo", &rid, repo.PolicyConfig),
			Scope:                     "repo",
			RepoID:                    &rid,
			RepoGithubFullName:        repo.GithubFullName,
			ProposedOverrides:         proposedMap,
			Current:                   current,
			Preview:                   preview,
			Changes:                   changes,
			Clamped:                   preview.Clamped,
			ApplyInstructions:         fmt.Sprintf("Human approver (actor_type=user with repos:write + quarantine:approve) must submit proposed_overrides to PUT /api/v1/repos/%s/policy with If-Match and X-Expected-Org-ID to apply.", repo.ID),
			GeneratedAt:               time.Now().UTC(),
		}
		return nil
	})
	return out, err
}

// diffOverridesExtras compares non-EffectivePolicy override fields (spec_overrides and org hard_* ceilings)
// so human confirmation previews always disclose every persisted change before offering Apply.
func diffOverridesExtras(currentRaw, proposedRaw json.RawMessage, includeOrgHardLimits bool) []PolicyFieldDiffDTO {
	var curOv, nextOv policy.Overrides
	if len(currentRaw) > 0 {
		_ = json.Unmarshal(currentRaw, &curOv)
	}
	if len(proposedRaw) > 0 {
		_ = json.Unmarshal(proposedRaw, &nextOv)
	}
	diffs := make([]PolicyFieldDiffDTO, 0)
	curSpecs := curOv.SpecOverrides
	if curSpecs == nil {
		curSpecs = []policy.SpecOverrideRule{}
	}
	nextSpecs := nextOv.SpecOverrides
	if nextSpecs == nil {
		nextSpecs = []policy.SpecOverrideRule{}
	}
	if !reflect.DeepEqual(curSpecs, nextSpecs) {
		diffs = append(diffs, PolicyFieldDiffDTO{
			Field:    "spec_overrides",
			Current:  curSpecs,
			Proposed: nextSpecs,
		})
	}
	if includeOrgHardLimits {
		checkPtr := func(field string, a, b any) {
			if !reflect.DeepEqual(a, b) {
				diffs = append(diffs, PolicyFieldDiffDTO{
					Field:    field,
					Current:  a,
					Proposed: b,
				})
			}
		}
		checkPtr("hard_max_sla_days", curOv.HardMaxSLADays, nextOv.HardMaxSLADays)
		checkPtr("hard_max_quarantined_specs", curOv.HardMaxQuarantinedSpecsCap, nextOv.HardMaxQuarantinedSpecsCap)
		checkPtr("hard_max_stale_retire_days", curOv.HardMaxStaleRetireDays, nextOv.HardMaxStaleRetireDays)
		checkPtr("hard_max_daily_agent_tokens", curOv.HardMaxDailyAgentTokens, nextOv.HardMaxDailyAgentTokens)
		checkPtr("hard_disallow_auto_quarantine", curOv.HardDisallowAutoQuarantine, nextOv.HardDisallowAutoQuarantine)
		checkPtr("hard_min_burn_in_runs", curOv.HardMinBurnInRuns, nextOv.HardMinBurnInRuns)
	}
	return diffs
}

func mergePolicyOverrideJSON(existingRaw, patchRaw json.RawMessage, allowOrgHardLimits bool) ([]byte, error) {
	// Parse existing stored overrides permissively into policy.Overrides (ignoring legacy unknown keys)
	// before overlaying the strictly validated patch, and NEVER copy stored autonomy_paused unless
	// the patch explicitly requests changing autonomy_paused (so stale drafts cannot clobber kill-switches).
	merged := make(map[string]any)
	if len(existingRaw) > 0 {
		var existingOv policy.Overrides
		if err := json.Unmarshal(existingRaw, &existingOv); err == nil {
			existingOv.AutonomyPaused = nil
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(existingOv.ConfigRevision)), "quarantine.yaml@") {
				existingOv.ConfigRevision = ""
			}
			if !allowOrgHardLimits {
				existingOv.HardMaxSLADays = nil
				existingOv.HardMaxQuarantinedSpecsCap = nil
				existingOv.HardMaxStaleRetireDays = nil
				existingOv.HardMaxDailyAgentTokens = nil
				existingOv.HardDisallowAutoQuarantine = nil
				existingOv.HardMinBurnInRuns = nil
				existingOv.HardMaxAutoQuarantineRatio = nil
			}
			if cleanExisting, mErr := json.Marshal(existingOv); mErr == nil {
				_ = json.Unmarshal(cleanExisting, &merged)
			}
		}
	}
	patch := make(map[string]any)
	if len(patchRaw) > 0 {
		if err := json.Unmarshal(patchRaw, &patch); err != nil {
			return nil, fmt.Errorf("invalid proposed_overrides JSON object: %w", err)
		}
	}
	for k, v := range patch {
		merged[k] = v
	}
	rawMerged, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	validated, err := policy.DecodeStrictJSON(rawMerged, allowOrgHardLimits)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(validated.ConfigRevision)), "quarantine.yaml@") {
		return nil, errors.New("config_revision cannot spoof quarantine.yaml@ provenance")
	}
	return json.Marshal(validated)
}

func injectStoredAutonomyPausedForPreview(proposedJSON, storedRaw json.RawMessage) json.RawMessage {
	if len(storedRaw) == 0 {
		return proposedJSON
	}
	var stored struct {
		AutonomyPaused *bool `json:"autonomy_paused"`
	}
	if err := json.Unmarshal(storedRaw, &stored); err != nil || stored.AutonomyPaused == nil {
		return proposedJSON
	}
	m := make(map[string]any)
	if len(proposedJSON) > 0 {
		if err := json.Unmarshal(proposedJSON, &m); err != nil {
			return proposedJSON
		}
	}
	if _, explicit := m["autonomy_paused"]; explicit {
		return proposedJSON
	}
	m["autonomy_paused"] = *stored.AutonomyPaused
	out, err := json.Marshal(m)
	if err != nil {
		return proposedJSON
	}
	return out
}

func (s *Service) resolveRepositoryByRef(ctx context.Context, repoRef string) (sqlcdb.Repository, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return sqlcdb.Repository{}, tenant.ErrMissingTenantContext
	}
	var repo sqlcdb.Repository
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		r, qErr := resolveRepositoryByRefTx(ctx, q, tc.OrgID, repoRef)
		if qErr != nil {
			return qErr
		}
		repo = r
		return nil
	})
	return repo, err
}

func resolveRepositoryByRefTx(ctx context.Context, q *sqlcdb.Queries, orgID uuid.UUID, repoRef string) (sqlcdb.Repository, error) {
	trimmed := strings.TrimSpace(repoRef)
	if trimmed == "" {
		return sqlcdb.Repository{}, fmt.Errorf("%w: repo identifier is required", ErrValidation)
	}
	if parsedID, parseErr := uuid.Parse(trimmed); parseErr == nil {
		r, qErr := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: orgID,
			ID:    parsedID,
		})
		if qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return sqlcdb.Repository{}, ErrNotFound
			}
			return sqlcdb.Repository{}, qErr
		}
		return r, nil
	}
	r, qErr := q.GetRepositoryByFullName(ctx, sqlcdb.GetRepositoryByFullNameParams{
		OrgID: orgID,
		Lower: trimmed,
	})
	if qErr != nil {
		if errors.Is(qErr, pgx.ErrNoRows) {
			return sqlcdb.Repository{}, ErrNotFound
		}
		return sqlcdb.Repository{}, qErr
	}
	return r, nil
}

func buildAIBudgetStatus(eff policy.EffectivePolicy, spend sqlcdb.GetDailyAndMonthlyAISpendRow) AIBudgetStatusDTO {
	dailyCapMicros := int64(math.Round(eff.AIDailyCostCapUSD * 1e6))
	monthlyPct := 0.0
	if eff.AIMonthlyTokenBudget > 0 {
		monthlyPct = math.Round((float64(spend.MonthlyLlmTokens)/float64(eff.AIMonthlyTokenBudget))*1000) / 10
	}
	dailyCostPct := 0.0
	if dailyCapMicros > 0 {
		dailyCostPct = math.Round((float64(spend.DailyLlmCostUsdMicros)/float64(dailyCapMicros))*1000) / 10
	}
	return AIBudgetStatusDTO{
		MonthlyTokensUsed:            spend.MonthlyLlmTokens,
		MonthlyTokenBudget:           eff.AIMonthlyTokenBudget,
		MonthlyUtilizationPct:        monthlyPct,
		DailyCostUSDMicros:           spend.DailyLlmCostUsdMicros,
		DailyCostCapUSD:              eff.AIDailyCostCapUSD,
		DailyCostUtilizationPct:      dailyCostPct,
		DailyMCPResponseTokens:       spend.DailyMcpResponseTokens,
		DailyMCPResponseTokenCeiling: eff.MCPDailyResponseTokenCeiling,
		BudgetCapReached: (eff.AIMonthlyTokenBudget > 0 && spend.MonthlyLlmTokens >= int64(eff.AIMonthlyTokenBudget)) ||
			(dailyCapMicros > 0 && spend.DailyLlmCostUsdMicros >= dailyCapMicros),
	}
}

func diffEffectivePolicy(cur, next policy.EffectivePolicy) []PolicyFieldDiffDTO {
	curMap := structToJSONMap(cur)
	nextMap := structToJSONMap(next)
	keys := make([]string, 0, len(nextMap))
	for k := range nextMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	diffs := make([]PolicyFieldDiffDTO, 0)
	for _, k := range keys {
		if !reflect.DeepEqual(curMap[k], nextMap[k]) {
			diffs = append(diffs, PolicyFieldDiffDTO{
				Field:    k,
				Current:  curMap[k],
				Proposed: nextMap[k],
			})
		}
	}
	return diffs
}

func structToJSONMap(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}
