package quarantine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
)

const (
	IntegrationProviderGitHub = "github"

	RenameSourceGitHubWebhook = "github_webhook"
	RenameSourceGitDiffCLI    = "git_diff_cli"
	RenameSourceAPI           = "api"

	maxRenamePairsPerRequest = 500
	maxRenamePathLen         = 1024
)

// GitHubCredentials is the JSON structure encrypted at rest in integration_configs.encrypted_credentials
// for provider="github" (AAD: <org_id>:github).
type GitHubCredentials struct {
	WebhookSecret string `json:"webhook_secret"`
}

// GitHubWebhookSettings holds non-secret per-org PR-merge automation preferences.
// All toggles default to true when omitted so zero-config Day 1 works out of the box.
// PathPrefixes optionally strips configured test-root prefixes (e.g. ["tests", "apps/web/e2e"])
// when mapping repo-relative Git paths to runner-relative spec paths (such as Playwright testDir).
type GitHubWebhookSettings struct {
	AutoMigrateRenames          *bool    `json:"auto_migrate_renames,omitempty"`
	AutoBurnInOnPRMerge         *bool    `json:"auto_burn_in_on_pr_merge,omitempty"`
	TriggerBurnInOnSpecTouch    *bool    `json:"trigger_burn_in_on_spec_touch,omitempty"`
	PathPrefixes                []string `json:"path_prefixes,omitempty"`
	PublishCheckRuns            *bool    `json:"publish_check_runs,omitempty"`
	CheckRunName                string   `json:"check_run_name,omitempty"`
	AppBaseURL                  string   `json:"app_base_url,omitempty"`
	AllowedApproverGitHubLogins []string `json:"allowed_approver_github_logins,omitempty"`
}

func (g GitHubWebhookSettings) publishCheckRuns() bool {
	return g.PublishCheckRuns != nil && *g.PublishCheckRuns
}

func (g GitHubWebhookSettings) autoMigrateRenames() bool {
	return g.AutoMigrateRenames == nil || *g.AutoMigrateRenames
}

func (g GitHubWebhookSettings) autoBurnInOnPRMerge() bool {
	return g.AutoBurnInOnPRMerge == nil || *g.AutoBurnInOnPRMerge
}

func (g GitHubWebhookSettings) triggerBurnInOnSpecTouch() bool {
	return g.TriggerBurnInOnSpecTouch == nil || *g.TriggerBurnInOnSpecTouch
}

// FileRenamePair represents a single file move detected via git diff --find-renames or GitHub PR files.
type FileRenamePair struct {
	OldPath string `json:"old_path"`
	NewPath string `json:"new_path"`
}

// MigrateRenamesInput captures POST /api/v1/repos/{id}/renames.
type MigrateRenamesInput struct {
	RepoID       uuid.UUID
	Renames      []FileRenamePair
	PathPrefixes []string
	CommitSHA    string
	PRNumber     *int32
	Source       string
}

// TestSpecRenameDTO is the API representation of a test_spec_renames audit row.
type TestSpecRenameDTO struct {
	ID               uuid.UUID  `json:"id"`
	OrgID            uuid.UUID  `json:"org_id"`
	RepoID           uuid.UUID  `json:"repo_id"`
	TestSpecID       uuid.UUID  `json:"test_spec_id"`
	SupersededSpecID *uuid.UUID `json:"superseded_spec_id"`
	OldFilePath      string     `json:"old_file_path"`
	NewFilePath      string     `json:"new_file_path"`
	OldTestKey       string     `json:"old_test_key"`
	NewTestKey       string     `json:"new_test_key"`
	CommitSHA        string     `json:"commit_sha"`
	PRNumber         *int32     `json:"pr_number"`
	Source           string     `json:"source"`
	CreatedAt        time.Time  `json:"created_at"`
}

// SkippedRenameDTO explains why a rename pair or spec did not require migration.
type SkippedRenameDTO struct {
	OldPath    string     `json:"old_path"`
	NewPath    string     `json:"new_path"`
	TestSpecID *uuid.UUID `json:"test_spec_id,omitempty"`
	Reason     string     `json:"reason"`
}

// ConflictRenameDTO reports an active-on-active collision that was left untouched to avoid data loss.
type ConflictRenameDTO struct {
	OldPath           string    `json:"old_path"`
	NewPath           string    `json:"new_path"`
	TestSpecID        uuid.UUID `json:"test_spec_id"`
	ConflictingSpecID uuid.UUID `json:"conflicting_spec_id"`
	Reason            string    `json:"reason"`
}

// MigrateRenamesResult is returned by POST /api/v1/repos/{id}/renames.
type MigrateRenamesResult struct {
	Migrated  []TestSpecRenameDTO `json:"migrated"`
	Skipped   []SkippedRenameDTO  `json:"skipped"`
	Conflicts []ConflictRenameDTO `json:"conflicts"`
}

// BurnInEnqueuedDTO describes a single Burn-In verification job enqueued by a merged PR.
type BurnInEnqueuedDTO struct {
	QuarantineRecordID uuid.UUID `json:"quarantine_record_id"`
	RerunJobID         uuid.UUID `json:"rerun_job_id"`
	MatchReason        string    `json:"match_reason"` // "linked_fix_pr" | "spec_file_modified"
}

// GitHubWebhookResult is returned by POST /api/v1/webhooks/github[/{external_tenant_id}].
type GitHubWebhookResult struct {
	Action             string              `json:"action"` // "processed" | "duplicate_ignored" | "ignored"
	Reason             string              `json:"reason,omitempty"`
	RepoID             *uuid.UUID          `json:"repo_id,omitempty"`
	PRNumber           *int32              `json:"pr_number,omitempty"`
	MigratedSpecs      int                 `json:"migrated_specs"`
	RenameSkipped      int                 `json:"rename_skipped,omitempty"`
	RenameConflicts    []ConflictRenameDTO `json:"rename_conflicts,omitempty"`
	BurnInEnqueued     []BurnInEnqueuedDTO `json:"burn_in_enqueued"`
	CheckRunID         *uuid.UUID          `json:"check_run_id,omitempty"`
	RequestedAction    string              `json:"requested_action,omitempty"`
	QuarantineRecordID *uuid.UUID          `json:"quarantine_record_id,omitempty"`
	ApprovalRequestID  *uuid.UUID          `json:"approval_request_id,omitempty"`
	RerunJobID         *uuid.UUID          `json:"rerun_job_id,omitempty"`
}

// SetPullRequestClient attaches the GitHub pull-request files client for PR-merge webhooks.
func (s *Service) SetPullRequestClient(c github.PullRequestClient) {
	s.prClientMu.Lock()
	s.prClient = c
	s.prClientMu.Unlock()
}

func (s *Service) getPullRequestClient() github.PullRequestClient {
	s.prClientMu.RLock()
	c := s.prClient
	s.prClientMu.RUnlock()
	if c == nil {
		return github.UnconfiguredPullRequestClient{}
	}
	return c
}

// MigrateRenames updates test_specs.file_path and recomputes server-authoritative test_key
// inside a single tenant-isolated transaction so active quarantines, signatures, and audit
// history survive file renames without deleting rows (Invariants #6, #9, #10).
func (s *Service) MigrateRenames(ctx context.Context, in MigrateRenamesInput) (MigrateRenamesResult, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return MigrateRenamesResult{}, tenant.ErrMissingTenantContext
	}
	if !tc.AllowsRepo(in.RepoID) {
		return MigrateRenamesResult{}, ErrRepoScopeMismatch
	}
	if len(in.Renames) == 0 {
		return MigrateRenamesResult{}, fmt.Errorf("%w: renames must contain at least one file rename pair", ErrValidation)
	}
	if len(in.Renames) > maxRenamePairsPerRequest {
		return MigrateRenamesResult{}, fmt.Errorf("%w: renames exceeds maximum of %d pairs per request", ErrValidation, maxRenamePairsPerRequest)
	}

	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = RenameSourceAPI
	}
	switch source {
	case RenameSourceAPI, RenameSourceGitDiffCLI:
	default:
		return MigrateRenamesResult{}, fmt.Errorf("%w: invalid rename source %q (must be api or git_diff_cli)", ErrValidation, source)
	}

	if in.PRNumber != nil && *in.PRNumber <= 0 {
		return MigrateRenamesResult{}, fmt.Errorf("%w: pr_number must be positive", ErrValidation)
	}

	normalizedPairs, err := normalizeAndValidateRenamePairs(in.Renames)
	if err != nil {
		return MigrateRenamesResult{}, err
	}
	if len(in.PathPrefixes) > 0 {
		expanded, err := expandRenamePairsWithPrefixes(normalizedPairs, in.PathPrefixes)
		if err != nil {
			return MigrateRenamesResult{}, err
		}
		normalizedPairs = expanded
	}
	commitSHA := strings.TrimSpace(in.CommitSHA)
	if len(commitSHA) > 128 {
		return MigrateRenamesResult{}, fmt.Errorf("%w: commit_sha exceeds 128 characters", ErrValidation)
	}

	var result MigrateRenamesResult
	err = tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// Canonical lock order: repositories FOR UPDATE -> test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
		if _, err := q.LockRepositoryForUpdate(ctx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    in.RepoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		res, err := migrateRenamesTx(ctx, q, tc, in.RepoID, normalizedPairs, commitSHA, in.PRNumber, source)
		if err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return MigrateRenamesResult{}, err
	}
	return result, nil
}

// ListRepoRenames returns recent server-authoritative test_spec rename audit rows for a repo.
func (s *Service) ListRepoRenames(ctx context.Context, repoID uuid.UUID, limit int32) ([]TestSpecRenameDTO, error) {
	tc, ok := tenant.FromContext(ctx)
	if !ok {
		return nil, tenant.ErrMissingTenantContext
	}
	if tc.IsRecordScoped() {
		return nil, ErrRecordScopeMismatch
	}
	if !tc.AllowsRepo(repoID) {
		return nil, ErrRepoScopeMismatch
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var out []TestSpecRenameDTO
	err := tenant.WithTenantQueries(ctx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if _, err := q.GetRepositoryByID(ctx, sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		rows, err := q.ListTestSpecRenamesByRepo(ctx, sqlcdb.ListTestSpecRenamesByRepoParams{
			OrgID:  tc.OrgID,
			RepoID: repoID,
			Limit:  limit,
		})
		if err != nil {
			return err
		}
		out = make([]TestSpecRenameDTO, 0, len(rows))
		for _, r := range rows {
			out = append(out, toTestSpecRenameDTO(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HandleGitHubWebhook verifies X-Hub-Signature-256 against the exact raw request body BEFORE
// parsing JSON (Invariant #19), fetches merged PR files strictly OUTSIDE any DB transaction
// (Invariant #12), migrates renamed spec paths via server-authoritative test_key recomputation,
// and transitions matching quarantined specs into CANDIDATE_RECOVERY with an atomic BURN_IN
// rerun job — NEVER transitioning directly to HEALTHY (Invariants #8, #9, #14, #23, #24).
func (s *Service) HandleGitHubWebhook(
	ctx context.Context,
	routeExtTenantID string,
	globalWebhookSecret string,
	eventType string,
	deliveryID string,
	signatureHeader string,
	rawBody []byte,
) (GitHubWebhookResult, error) {
	extTenantParam := strings.TrimSpace(routeExtTenantID)
	globalSecret := strings.TrimSpace(globalWebhookSecret)
	queries := sqlcdb.New(s.pool)

	var (
		cfgRow sqlcdb.IntegrationConfig
		hasCfg bool
	)

	// Step 1: Verify raw-body HMAC-SHA256 BEFORE parsing untrusted JSON (Invariant #19).
	if extTenantParam != "" {
		cipher := s.getIntegrationCipher()
		if !cipher.Configured() {
			return GitHubWebhookResult{}, ErrEncryptionNotConfigured
		}
		row, err := queries.LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
			PProvider:         IntegrationProviderGitHub,
			PExternalTenantID: extTenantParam,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			return GitHubWebhookResult{}, err
		}
		aad := secrets.CredentialAAD(row.OrgID.String(), IntegrationProviderGitHub)
		rawCreds, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion)
		if err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		var creds GitHubCredentials
		if err := json.Unmarshal(rawCreds, &creds); err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		if err := github.VerifyWebhookSignature(creds.WebhookSecret, signatureHeader, rawBody); err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		cfgRow = row
		hasCfg = true
	} else if globalSecret != "" {
		if err := github.VerifyWebhookSignature(globalSecret, signatureHeader, rawBody); err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
	} else {
		return GitHubWebhookResult{}, ErrWebhookUnauthorized
	}

	// Step 2: Now safe to parse verified GitHub webhook JSON.
	ev := strings.ToLower(strings.TrimSpace(eventType))
	if ev != "pull_request" && ev != "check_run" {
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "unsupported_event_" + ev,
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	if ev == "check_run" {
		var installEnvelope struct {
			Installation *struct {
				ID int64 `json:"id"`
			} `json:"installation"`
		}
		if err := json.Unmarshal(rawBody, &installEnvelope); err != nil {
			return GitHubWebhookResult{}, fmt.Errorf("%w: invalid github check_run webhook JSON", ErrValidation)
		}
		var payloadInstallID int64
		if installEnvelope.Installation != nil {
			payloadInstallID = installEnvelope.Installation.ID
		}
		if !hasCfg {
			if payloadInstallID <= 0 {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			cipher := s.getIntegrationCipher()
			if !cipher.Configured() {
				return GitHubWebhookResult{}, ErrEncryptionNotConfigured
			}
			row, err := queries.LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
				PProvider:         IntegrationProviderGitHub,
				PExternalTenantID: strconv.FormatInt(payloadInstallID, 10),
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return GitHubWebhookResult{}, ErrWebhookUnauthorized
				}
				return GitHubWebhookResult{}, err
			}
			aad := secrets.CredentialAAD(row.OrgID.String(), IntegrationProviderGitHub)
			rawCreds, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion)
			if err != nil {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			var creds GitHubCredentials
			if err := json.Unmarshal(rawCreds, &creds); err != nil {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(creds.WebhookSecret)), []byte(globalSecret)) != 1 {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			cfgRow = row
		}
		return s.handleGitHubCheckRunWebhook(ctx, cfgRow, extTenantParam, hasCfg, deliveryID, rawBody)
	}

	var payload struct {
		Action       string `json:"action"`
		Number       int32  `json:"number"`
		Installation *struct {
			ID int64 `json:"id"`
		} `json:"installation"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		PullRequest struct {
			Number         int32  `json:"number"`
			Merged         bool   `json:"merged"`
			MergeCommitSHA string `json:"merge_commit_sha"`
			HTMLURL        string `json:"html_url"`
			Base           struct {
				Ref string `json:"ref"`
			} `json:"base"`
		} `json:"pull_request"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return GitHubWebhookResult{}, fmt.Errorf("%w: invalid github webhook JSON", ErrValidation)
	}

	var payloadInstallID int64
	if payload.Installation != nil {
		payloadInstallID = payload.Installation.ID
	}

	if hasCfg {
		// If the route tenant ID is a numeric GitHub installation ID and payload includes
		// installation.id, require exact equality to prevent cross-installation spoofing.
		if payloadInstallID > 0 {
			if routeInstallID, err := strconv.ParseInt(extTenantParam, 10, 64); err == nil && routeInstallID != payloadInstallID {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
		}
	} else {
		if payloadInstallID <= 0 {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		cipher := s.getIntegrationCipher()
		if !cipher.Configured() {
			return GitHubWebhookResult{}, ErrEncryptionNotConfigured
		}
		row, err := queries.LookupWebhookIntegrationConfig(ctx, sqlcdb.LookupWebhookIntegrationConfigParams{
			PProvider:         IntegrationProviderGitHub,
			PExternalTenantID: strconv.FormatInt(payloadInstallID, 10),
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
			return GitHubWebhookResult{}, err
		}
		// Defense-in-depth (Invariant #23): global webhook secret MUST NOT bypass a distinct per-tenant secret.
		aad := secrets.CredentialAAD(row.OrgID.String(), IntegrationProviderGitHub)
		rawCreds, err := cipher.Decrypt(aad, row.EncryptedCredentials, row.KeyVersion)
		if err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		var creds GitHubCredentials
		if err := json.Unmarshal(rawCreds, &creds); err != nil {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(creds.WebhookSecret)), []byte(globalSecret)) != 1 {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		cfgRow = row
	}

	prNumber := payload.PullRequest.Number
	if prNumber <= 0 {
		prNumber = payload.Number
	}

	if !strings.EqualFold(strings.TrimSpace(payload.Action), "closed") || !payload.PullRequest.Merged {
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "pull_request_not_merged",
			PRNumber:       optionalPositiveInt32(prNumber),
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	repoFullName := strings.TrimSpace(payload.Repository.FullName)
	if repoFullName == "" || prNumber <= 0 {
		return GitHubWebhookResult{}, fmt.Errorf("%w: github pull_request webhook missing repository.full_name or pull_request.number", ErrValidation)
	}

	var ghSettings GitHubWebhookSettings
	if len(cfgRow.Settings) > 0 {
		_ = json.Unmarshal(cfgRow.Settings, &ghSettings)
	}

	tc := tenant.Context{
		OrgID:     cfgRow.OrgID,
		ActorID:   fmt.Sprintf("github:pr:%d", prNumber),
		ActorType: "system",
		Role:      "system",
		Scopes:    []string{ScopeQuarantineRead, "repos:write"},
	}
	tenantCtx := tenant.WithContext(ctx, tc)

	// Step 3: Short read transaction under FORCE RLS to locate repository and verify installation binding.
	var (
		repoRow        sqlcdb.Repository
		repoFound      bool
		installationID int64
		instBound      bool
	)
	if err := tenant.WithTenantQueries(tenantCtx, s.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		r, err := q.GetRepositoryByGithubFullName(tenantCtx, sqlcdb.GetRepositoryByGithubFullNameParams{
			OrgID: tc.OrgID,
			Lower: repoFullName,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		repoRow = r
		repoFound = true

		if r.GithubInstallationID.Valid && r.GithubInstallationID.Int64 > 0 {
			installationID = r.GithubInstallationID.Int64
			inst, instErr := q.GetOrgGitHubInstallationByID(tenantCtx, sqlcdb.GetOrgGitHubInstallationByIDParams{
				OrgID:                tc.OrgID,
				GithubInstallationID: installationID,
			})
			if instErr == nil && github.InstallationAuthorizesRepo(inst.GithubAccountLogin, inst.AllowedRepositories, r.GithubFullName) {
				instBound = true
			}
		}
		return nil
	}); err != nil {
		return GitHubWebhookResult{}, err
	}

	if !repoFound {
		// Never leak existence of repos belonging to other orgs (Invariant #21).
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "repository_not_registered",
			PRNumber:       &prNumber,
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	// Enforce installation binding parity between webhook payload/route and the registered repo (CWE-862).
	if repoRow.GithubInstallationID.Valid && repoRow.GithubInstallationID.Int64 > 0 {
		repoInstallID := repoRow.GithubInstallationID.Int64
		if payloadInstallID > 0 && payloadInstallID != repoInstallID {
			return GitHubWebhookResult{}, ErrWebhookUnauthorized
		}
		if hasCfg {
			if routeInstallID, err := strconv.ParseInt(extTenantParam, 10, 64); err == nil && routeInstallID != repoInstallID {
				return GitHubWebhookResult{}, ErrWebhookUnauthorized
			}
		}
	}

	defaultBranch := strings.TrimSpace(repoRow.DefaultBranch)
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	baseRef := strings.TrimSpace(payload.PullRequest.Base.Ref)
	if baseRef != defaultBranch {
		repoID := repoRow.ID
		return GitHubWebhookResult{
			Action:         "ignored",
			Reason:         "not_default_branch",
			RepoID:         &repoID,
			PRNumber:       &prNumber,
			BurnInEnqueued: []BurnInEnqueuedDTO{},
		}, nil
	}

	// Step 4: Fetch PR files strictly OUTSIDE any open DB transaction (Invariant #12).
	var (
		renamePairs    []FileRenamePair
		touchedPaths   []string
		fallbackReason string
	)
	prClient := s.getPullRequestClient()
	needPRFiles := ghSettings.autoMigrateRenames() || (ghSettings.autoBurnInOnPRMerge() && ghSettings.triggerBurnInOnSpecTouch())
	explicitPRFilesOptIn := (ghSettings.AutoMigrateRenames != nil && *ghSettings.AutoMigrateRenames) ||
		(ghSettings.TriggerBurnInOnSpecTouch != nil && *ghSettings.TriggerBurnInOnSpecTouch)
	if needPRFiles {
		if !github.PullRequestClientConfigured(prClient) {
			// Fail closed when the tenant explicitly opted into PR-file automation (Invariant #23);
			// under default omitted settings, fall back transparently to linked_fix_pr matching with an explicit reason.
			if explicitPRFilesOptIn {
				return GitHubWebhookResult{}, github.ErrPullRequestClientUnconfigured
			}
			fallbackReason = "pr_client_unconfigured_linked_fix_pr_only"
		} else {
			if github.PullRequestClientRequiresInstallationBinding(prClient) && !instBound {
				return GitHubWebhookResult{}, fmt.Errorf("%w: repository %s is not bound to an authorized GitHub installation for this organization", ErrExternalTenantVerificationFailed, repoRow.GithubFullName)
			}
			files, err := prClient.ListPullRequestFiles(ctx, github.PullRequestFilesRequest{
				OrgID:          tc.OrgID,
				InstallationID: installationID,
				RepoFullName:   repoRow.GithubFullName,
				PRNumber:       prNumber,
			})
			if err != nil {
				return GitHubWebhookResult{}, fmt.Errorf("fetch github PR #%d files: %w", prNumber, err)
			}
			touchedSet := make(map[string]struct{}, len(files))
			for _, f := range files {
				newPath := fingerprint.NormalizeFilePath(f.Filename)
				if newPath == "" || strings.HasPrefix(newPath, "..") || len(newPath) > maxRenamePathLen {
					continue
				}
				status := strings.ToLower(strings.TrimSpace(f.Status))
				if status == "renamed" && strings.TrimSpace(f.PreviousFilename) != "" {
					oldPath := fingerprint.NormalizeFilePath(f.PreviousFilename)
					if oldPath != "" && oldPath != newPath && !strings.HasPrefix(oldPath, "..") && len(oldPath) <= maxRenamePathLen {
						renamePairs = append(renamePairs, FileRenamePair{OldPath: oldPath, NewPath: newPath})
					}
				}
				if status != "removed" {
					if _, seen := touchedSet[newPath]; !seen {
						touchedSet[newPath] = struct{}{}
						touchedPaths = append(touchedPaths, newPath)
					}
				}
			}
			sort.Strings(touchedPaths)
			if len(ghSettings.PathPrefixes) > 0 {
				if expandedPairs, expErr := expandRenamePairsWithPrefixes(renamePairs, ghSettings.PathPrefixes); expErr == nil {
					renamePairs = expandedPairs
				}
				touchedPaths = expandFilePathsWithPrefixes(touchedPaths, ghSettings.PathPrefixes)
			}
		}
	}

	dedupeKey := buildGitHubWebhookDedupeKey(deliveryID, repoRow.GithubFullName, prNumber, rawBody)
	mergeSHA := strings.TrimSpace(payload.PullRequest.MergeCommitSHA)
	if len(mergeSHA) > 128 {
		mergeSHA = mergeSHA[:128]
	}
	canonicalPRURL := fmt.Sprintf("https://github.com/%s/pull/%d", repoRow.GithubFullName, prNumber)
	repoID := repoRow.ID

	// Step 5: Single atomic WithTenantTx for dedupe, rename migration, state-machine transition,
	// and transactional River BURN_IN job enqueue (Invariants #8, #9, #14, #24).
	result := GitHubWebhookResult{
		Action:         "processed",
		Reason:         fallbackReason,
		RepoID:         &repoID,
		PRNumber:       &prNumber,
		BurnInEnqueued: []BurnInEnqueuedDTO{},
	}

	err := tenant.WithTenantQueries(tenantCtx, s.pool, func(q *sqlcdb.Queries, tx pgx.Tx) error {
		// Canonical lock order: repositories FOR UPDATE -> test_specs FOR UPDATE -> quarantine_records FOR UPDATE.
		if _, err := q.LockRepositoryForUpdate(tenantCtx, sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    repoRow.ID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				result.Action = "ignored"
				result.Reason = "repository_not_registered"
				return nil
			}
			return err
		}

		// Skip committing the delivery dedupe row when PR-file fallback skipped rename/touch evaluation
		// (so redelivery after configuring the PR client re-runs rename & touch matching cleanly;
		// linked_fix_pr Burn-In creation is already idempotent via ErrActiveRerunExists).
		if fallbackReason == "" {
			inserted, err := q.InsertProcessedWebhookEvent(tenantCtx, sqlcdb.InsertProcessedWebhookEventParams{
				OrgID:              tc.OrgID,
				Provider:           IntegrationProviderGitHub,
				ExternalTenantID:   cfgRow.ExternalTenantID,
				DedupeKey:          dedupeKey,
				QuarantineRecordID: nil,
			})
			if err != nil {
				return err
			}
			if inserted == 0 {
				result.Action = "duplicate_ignored"
				result.Reason = "delivery_already_processed"
				return nil
			}
		}

		// Sub-step A: Rename resilience migration BEFORE Burn-In lookup so renamed specs
		// are dispatched using their new post-rename file_path!
		conflictedNewPaths := make(map[string]bool)
		if ghSettings.autoMigrateRenames() && len(renamePairs) > 0 {
			migRes, err := migrateRenamesTx(tenantCtx, q, tc, repoRow.ID, renamePairs, mergeSHA, &prNumber, RenameSourceGitHubWebhook)
			if err != nil {
				return err
			}
			result.MigratedSpecs = len(migRes.Migrated)
			result.RenameSkipped = len(migRes.Skipped)
			if len(migRes.Conflicts) > 0 {
				result.RenameConflicts = migRes.Conflicts
				for _, c := range migRes.Conflicts {
					conflictedNewPaths[c.NewPath] = true
				}
				evPayload, _ := json.Marshal(map[string]any{
					"repo_id":    repoRow.ID,
					"pr_number":  prNumber,
					"commit_sha": mergeSHA,
					"conflicts":  migRes.Conflicts,
				})
				if _, err := q.InsertDomainEvent(tenantCtx, sqlcdb.InsertDomainEventParams{
					OrgID:       tc.OrgID,
					EventType:   "github.webhook.rename_conflicts",
					AggregateID: repoRow.ID,
					ActorID:     tc.ActorID,
					ActorType:   tc.ActorType,
					Payload:     evPayload,
				}); err != nil {
					return err
				}
			}
		}

		if !ghSettings.autoBurnInOnPRMerge() {
			return nil
		}

		// Sub-step B: Collect eligible active quarantine records (linked fix PR first, then modified spec files).
		type burnInCandidate struct {
			RecordID    uuid.UUID
			SpecID      uuid.UUID
			MatchReason string
		}
		byRecord := make(map[uuid.UUID]burnInCandidate)

		fixPRMatches, err := q.ListActiveQuarantinesMatchingFixPR(tenantCtx, sqlcdb.ListActiveQuarantinesMatchingFixPRParams{
			OrgID:  tc.OrgID,
			RepoID: repoRow.ID,
			Lower:  canonicalPRURL,
		})
		if err != nil {
			return err
		}
		for _, m := range fixPRMatches {
			byRecord[m.QuarantineRecordID] = burnInCandidate{
				RecordID:    m.QuarantineRecordID,
				SpecID:      m.TestSpecID,
				MatchReason: "linked_fix_pr",
			}
		}

		// Exclude any destination path whose rename was blocked by an active conflict so we
		// never mistake an unrelated destination quarantine for the unmigrated source spec.
		eligibleTouched := touchedPaths
		if len(conflictedNewPaths) > 0 {
			eligibleTouched = make([]string, 0, len(touchedPaths))
			for _, tp := range touchedPaths {
				if !conflictedNewPaths[tp] {
					eligibleTouched = append(eligibleTouched, tp)
				}
			}
		}

		if ghSettings.triggerBurnInOnSpecTouch() && len(eligibleTouched) > 0 {
			touchMatches, err := q.ListActiveQuarantinesByRepoFilePaths(tenantCtx, sqlcdb.ListActiveQuarantinesByRepoFilePathsParams{
				OrgID:     tc.OrgID,
				RepoID:    repoRow.ID,
				FilePaths: eligibleTouched,
			})
			if err != nil {
				return err
			}
			for _, m := range touchMatches {
				if _, exists := byRecord[m.QuarantineRecordID]; !exists {
					byRecord[m.QuarantineRecordID] = burnInCandidate{
						RecordID:    m.QuarantineRecordID,
						SpecID:      m.TestSpecID,
						MatchReason: "spec_file_modified",
					}
				}
			}
		}

		if len(byRecord) == 0 {
			return nil
		}

		// Sort deterministically by (SpecID, RecordID) to preserve canonical lock order and prevent deadlocks.
		candidates := make([]burnInCandidate, 0, len(byRecord))
		for _, c := range byRecord {
			candidates = append(candidates, c)
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].SpecID != candidates[j].SpecID {
				return candidates[i].SpecID.String() < candidates[j].SpecID.String()
			}
			return candidates[i].RecordID.String() < candidates[j].RecordID.String()
		})

		if s.jobInserter() == nil {
			return ErrJobQueueUnavailable
		}

		for _, cand := range candidates {
			spec, err := q.GetTestSpecByIDForUpdate(tenantCtx, sqlcdb.GetTestSpecByIDForUpdateParams{
				OrgID: tc.OrgID,
				ID:    cand.SpecID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					continue
				}
				return err
			}
			rec, err := q.GetQuarantineRecordByIDForUpdate(tenantCtx, sqlcdb.GetQuarantineRecordByIDForUpdateParams{
				OrgID: tc.OrgID,
				ID:    cand.RecordID,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					continue
				}
				return err
			}
			if rec.ResolvedAt != nil {
				continue
			}

			resolvedPolicy, _, err := resolveSpecPolicyWithRepoTx(tenantCtx, q, tc.OrgID, repoRow.ID, &policy.SpecMatchContext{
				FilePath: spec.FilePath,
				Suite:    spec.Suite,
				Variant:  spec.VariantKey,
			})
			if err != nil {
				return err
			}

			recState := State(rec.Status)
			switch recState {
			case StateQuarantined:
				rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, s.jobInserter(), tc, rec, spec, StateCandidateRecovery, resolvedPolicy, map[string]any{
					"trigger":          "github_pr_merged",
					"match_reason":     cand.MatchReason,
					"pr_number":        prNumber,
					"pr_url":           canonicalPRURL,
					"merge_commit_sha": mergeSHA,
				})
				if err != nil {
					return err
				}
			case StateDiagnosing:
				if cand.MatchReason != "linked_fix_pr" {
					continue
				}
				if err := q.ResolveAllActiveDriftIncidentsByRecord(tenantCtx, sqlcdb.ResolveAllActiveDriftIncidentsByRecordParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					ResolutionAction:   pgtype.Text{String: string(DriftActionLinkFixPR), Valid: true},
					ResolutionNotes:    fmt.Sprintf("Linked fix PR #%d merged into %s; enqueued Burn-In verification", prNumber, defaultBranch),
					FixPrUrl:           canonicalPRURL,
					ResolvedByActor:    pgtype.Text{String: tc.ActorID, Valid: true},
					ExcludeID:          nil,
				}); err != nil {
					return err
				}
				rec, spec, err = transitionRecordSystemTx(tenantCtx, q, tx, s.jobInserter(), tc, rec, spec, StateCandidateRecovery, resolvedPolicy, map[string]any{
					"trigger":          "github_pr_merged",
					"match_reason":     cand.MatchReason,
					"pr_number":        prNumber,
					"pr_url":           canonicalPRURL,
					"merge_commit_sha": mergeSHA,
				})
				if err != nil {
					return err
				}
			case StateCandidateRecovery:
				// Already waiting in CANDIDATE_RECOVERY (e.g. from link_fix_pr with trigger_burn_in=false).
			default:
				continue
			}

			if rec.RecoveryCycle > 0 {
				if err := q.CancelStaleActiveBurnInJobs(tenantCtx, sqlcdb.CancelStaleActiveBurnInJobsParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: rec.ID,
					RecoveryCycle:      rec.RecoveryCycle - 1,
				}); err != nil {
					return err
				}
			}

			targetIter := int32(resolvedPolicy.Effective.BurnInRuns)
			if targetIter <= 0 {
				targetIter = 10
			}

			jobRow, err := s.createRerunInTx(tenantCtx, q, tx, tc, createRerunTxParams{
				RepoID:             repoRow.ID,
				QuarantineRecordID: rec.ID,
				TestSpecID:         spec.ID,
				Mode:               RerunModeBurnIn,
				TriggerReason:      "pr_merged:" + cand.MatchReason,
				Ref:                defaultBranch,
				RecoveryCycle:      rec.RecoveryCycle,
				TargetIterations:   targetIter,
				ResolvedPolicy:     resolvedPolicy,
			})
			if err != nil {
				if errors.Is(err, ErrActiveRerunExists) {
					continue
				}
				return err
			}
			result.BurnInEnqueued = append(result.BurnInEnqueued, BurnInEnqueuedDTO{
				QuarantineRecordID: rec.ID,
				RerunJobID:         jobRow.ID,
				MatchReason:        cand.MatchReason,
			})
		}
		return nil
	})
	if err != nil {
		return GitHubWebhookResult{}, err
	}
	return result, nil
}

func migrateRenamesTx(
	ctx context.Context,
	q *sqlcdb.Queries,
	tc tenant.Context,
	repoID uuid.UUID,
	pairs []FileRenamePair,
	commitSHA string,
	prNumber *int32,
	source string,
) (MigrateRenamesResult, error) {
	res := MigrateRenamesResult{
		Migrated:  []TestSpecRenameDTO{},
		Skipped:   []SkippedRenameDTO{},
		Conflicts: []ConflictRenameDTO{},
	}
	if len(pairs) == 0 {
		return res, nil
	}

	var prNumParam pgtype.Int4
	if prNumber != nil && *prNumber > 0 {
		prNumParam = pgtype.Int4{Int32: *prNumber, Valid: true}
	}

	// Phase 1: Discover all source specs across every old_path and all potential target collisions
	// up front so we can lock every affected test_spec row in canonical ORDER BY id ASC (preventing
	// AB-BA deadlocks) AND treat the batch as simultaneous (handling chains a->b, b->c and swaps a<->b).
	oldPaths := make([]string, 0, len(pairs))
	pairByOldPath := make(map[string]FileRenamePair, len(pairs))
	for _, p := range pairs {
		if _, dup := pairByOldPath[p.OldPath]; dup {
			continue
		}
		pairByOldPath[p.OldPath] = p
		oldPaths = append(oldPaths, p.OldPath)
	}

	discoveredSources, err := q.ListTestSpecsByRepoAndFilePaths(ctx, sqlcdb.ListTestSpecsByRepoAndFilePathsParams{
		OrgID:     tc.OrgID,
		RepoID:    repoID,
		FilePaths: oldPaths,
	})
	if err != nil {
		return MigrateRenamesResult{}, err
	}

	sourcesByPath := make(map[string][]sqlcdb.TestSpec)
	targetKeysSet := make(map[string]struct{}, len(discoveredSources))
	targetKeys := make([]string, 0, len(discoveredSources))
	lockIDSet := make(map[uuid.UUID]struct{}, len(discoveredSources)*2)

	for _, s := range discoveredSources {
		sourcesByPath[s.FilePath] = append(sourcesByPath[s.FilePath], s)
		lockIDSet[s.ID] = struct{}{}
		pair := pairByOldPath[s.FilePath]
		nk := fingerprint.ComputeTestKey(tc.OrgID, repoID, fingerprint.TestIdentity{
			Suite:             s.Suite,
			FilePath:          pair.NewPath,
			DescribeHierarchy: s.DescribeHierarchy,
			TestTitle:         s.TestTitle,
			Variant:           s.VariantKey,
		})
		if _, seen := targetKeysSet[nk]; !seen {
			targetKeysSet[nk] = struct{}{}
			targetKeys = append(targetKeys, nk)
		}
	}

	if len(targetKeys) > 0 {
		discoveredTargets, err := q.ListTestSpecsByKeys(ctx, sqlcdb.ListTestSpecsByKeysParams{
			OrgID:    tc.OrgID,
			TestKeys: targetKeys,
		})
		if err != nil {
			return MigrateRenamesResult{}, err
		}
		for _, t := range discoveredTargets {
			lockIDSet[t.ID] = struct{}{}
		}
	}

	// Lock all source and collision-target specs in strict deterministic UUID order (ORDER BY id ASC).
	lockedByID := make(map[uuid.UUID]sqlcdb.TestSpec, len(lockIDSet))
	lockedByKey := make(map[string]sqlcdb.TestSpec, len(lockIDSet))
	if len(lockIDSet) > 0 {
		lockIDs := make([]uuid.UUID, 0, len(lockIDSet))
		for id := range lockIDSet {
			lockIDs = append(lockIDs, id)
		}
		lockedRows, err := q.LockTestSpecsByIDsForUpdate(ctx, sqlcdb.LockTestSpecsByIDsForUpdateParams{
			OrgID: tc.OrgID,
			Ids:   lockIDs,
		})
		if err != nil {
			return MigrateRenamesResult{}, err
		}
		for _, r := range lockedRows {
			lockedByID[r.ID] = r
			lockedByKey[r.TestKey] = r
		}
	}

	// Track which spec IDs are themselves moving out of their old test_key in this simultaneous batch
	// (so chains a->b, b->c and swaps a<->b recognize that b is vacating its old slot).
	movingIDs := make(map[uuid.UUID]bool, len(discoveredSources))
	for _, s := range discoveredSources {
		if locked, ok := lockedByID[s.ID]; ok && locked.CurrentState != string(StateRetired) {
			movingIDs[locked.ID] = true
		}
	}

	type migrationPlan struct {
		spec            sqlcdb.TestSpec
		oldPath         string
		newPath         string
		oldKey          string
		newKey          string
		supersedeTarget *sqlcdb.TestSpec
	}

	// Phase 2: Plan every migration against the locked snapshot before mutating any keys.
	plans := make([]migrationPlan, 0, len(discoveredSources))
	for _, pair := range pairs {
		srcList := sourcesByPath[pair.OldPath]
		if len(srcList) == 0 {
			res.Skipped = append(res.Skipped, SkippedRenameDTO{
				OldPath: pair.OldPath,
				NewPath: pair.NewPath,
				Reason:  "no_specs_at_old_path",
			})
			continue
		}

		for _, s := range srcList {
			spec, ok := lockedByID[s.ID]
			if !ok || spec.CurrentState == string(StateRetired) {
				continue
			}

			newKey := fingerprint.ComputeTestKey(tc.OrgID, repoID, fingerprint.TestIdentity{
				Suite:             spec.Suite,
				FilePath:          pair.NewPath,
				DescribeHierarchy: spec.DescribeHierarchy,
				TestTitle:         spec.TestTitle,
				Variant:           spec.VariantKey,
			})
			if newKey == spec.TestKey {
				specID := spec.ID
				movingIDs[spec.ID] = false
				res.Skipped = append(res.Skipped, SkippedRenameDTO{
					OldPath:    pair.OldPath,
					NewPath:    pair.NewPath,
					TestSpecID: &specID,
					Reason:     "already_at_target_key",
				})
				continue
			}

			var supersedeTarget *sqlcdb.TestSpec
			if existing, exists := lockedByKey[newKey]; exists && existing.ID != spec.ID {
				// If existing is ALSO moving away in this same simultaneous batch (chain or swap),
				// its old test_key slot will be vacated during two-phase staging — no conflict!
				if !movingIDs[existing.ID] {
					existingIsInactive := existing.CurrentState == string(StateHealthy) || existing.CurrentState == string(StateRetired)
					existingHasActive := !existingIsInactive
					if !existingHasActive {
						if _, activeErr := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
							OrgID:      tc.OrgID,
							TestSpecID: existing.ID,
						}); activeErr == nil {
							existingHasActive = true
						} else if !errors.Is(activeErr, pgx.ErrNoRows) {
							return MigrateRenamesResult{}, activeErr
						}
					}

					specHasState := spec.CurrentState != string(StateHealthy)
					if !specHasState {
						if _, activeErr := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
							OrgID:      tc.OrgID,
							TestSpecID: spec.ID,
						}); activeErr == nil {
							specHasState = true
						} else if !errors.Is(activeErr, pgx.ErrNoRows) {
							return MigrateRenamesResult{}, activeErr
						}
					}

					switch {
					case existingHasActive:
						movingIDs[spec.ID] = false
						res.Conflicts = append(res.Conflicts, ConflictRenameDTO{
							OldPath:           pair.OldPath,
							NewPath:           pair.NewPath,
							TestSpecID:        spec.ID,
							ConflictingSpecID: existing.ID,
							Reason:            "target_spec_has_active_quarantine",
						})
						continue
					case !specHasState && existing.CurrentState == string(StateHealthy):
						specID := spec.ID
						movingIDs[spec.ID] = false
						res.Skipped = append(res.Skipped, SkippedRenameDTO{
							OldPath:    pair.OldPath,
							NewPath:    pair.NewPath,
							TestSpecID: &specID,
							Reason:     "target_healthy_spec_already_exists",
						})
						continue
					default:
						// Target is HEALTHY or RETIRED with zero active quarantine. Supersede it
						// without deleting any rows (Invariant #10) so the moving spec keeps its history.
						copied := existing
						supersedeTarget = &copied
					}
				}
			}

			plans = append(plans, migrationPlan{
				spec:            spec,
				oldPath:         pair.OldPath,
				newPath:         pair.NewPath,
				oldKey:          spec.TestKey,
				newKey:          newKey,
				supersedeTarget: supersedeTarget,
			})
		}
	}

	// Prune dependent plans to a fixed point: if node C in a chain [A->B, B->C, C->D]
	// is blocked by nonmoving D, C does not vacate, which blocks B, which blocks A.
	// Iterating until zero plans are pruned keeps movingIDs consistent and prevents UNIQUE violations.
	filteredPlans := plans
	for {
		nextPlans := make([]migrationPlan, 0, len(filteredPlans))
		prunedAny := false
		for _, p := range filteredPlans {
			if existing, exists := lockedByKey[p.newKey]; exists && existing.ID != p.spec.ID && p.supersedeTarget == nil {
				if !movingIDs[existing.ID] {
					movingIDs[p.spec.ID] = false
					prunedAny = true
					res.Conflicts = append(res.Conflicts, ConflictRenameDTO{
						OldPath:           p.oldPath,
						NewPath:           p.newPath,
						TestSpecID:        p.spec.ID,
						ConflictingSpecID: existing.ID,
						Reason:            "target_spec_did_not_vacate",
					})
					continue
				}
			}
			nextPlans = append(nextPlans, p)
		}
		filteredPlans = nextPlans
		if !prunedAny {
			break
		}
	}
	if len(filteredPlans) == 0 {
		return res, nil
	}

	// Phase 3A: Supersede inactive collision targets and stage moving specs to temporary unique keys
	// so simultaneous chains (a->b, b->c) and swaps (a<->b) never violate UNIQUE (org_id, test_key).
	supersededDone := make(map[uuid.UUID]bool)
	for _, p := range filteredPlans {
		if p.supersedeTarget != nil && !supersededDone[p.supersedeTarget.ID] {
			supKey := "superseded:" + p.supersedeTarget.ID.String()
			if _, err := q.SupersedeInactiveTestSpec(ctx, sqlcdb.SupersedeInactiveTestSpecParams{
				OrgID:   tc.OrgID,
				ID:      p.supersedeTarget.ID,
				TestKey: supKey,
			}); err != nil {
				return MigrateRenamesResult{}, err
			}
			supersededDone[p.supersedeTarget.ID] = true
		}
	}
	if len(filteredPlans) > 1 {
		for _, p := range filteredPlans {
			stagingKey := "rename-staging:" + p.spec.ID.String()
			if _, err := q.UpdateTestSpecPathAndKey(ctx, sqlcdb.UpdateTestSpecPathAndKeyParams{
				OrgID:    tc.OrgID,
				ID:       p.spec.ID,
				FilePath: p.oldPath,
				TestKey:  stagingKey,
			}); err != nil {
				return MigrateRenamesResult{}, err
			}
		}
	}

	// Phase 3B: Apply final (new_file_path, new_test_key) and record immutable audit rows + domain_events.
	for _, p := range filteredPlans {
		if _, err := q.UpdateTestSpecPathAndKey(ctx, sqlcdb.UpdateTestSpecPathAndKeyParams{
			OrgID:    tc.OrgID,
			ID:       p.spec.ID,
			FilePath: p.newPath,
			TestKey:  p.newKey,
		}); err != nil {
			return MigrateRenamesResult{}, err
		}

		// Preserve Stage 1 known-failure matching across spec renames: when an active quarantine's
		// stored failure_signatures include old_file_path in stack_anchor, attach a renamed alias
		// signature with new_file_path so the next failure matches QUARANTINED_KNOWN immediately.
		if activeRec, activeErr := q.GetActiveQuarantineBySpecID(ctx, sqlcdb.GetActiveQuarantineBySpecIDParams{
			OrgID:      tc.OrgID,
			TestSpecID: p.spec.ID,
		}); activeErr == nil {
			sigs, sigErr := q.ListFailureSignaturesByRecord(ctx, sqlcdb.ListFailureSignaturesByRecordParams{
				OrgID:              tc.OrgID,
				QuarantineRecordID: activeRec.ID,
			})
			if sigErr != nil {
				return MigrateRenamesResult{}, sigErr
			}
			for _, sig := range sigs {
				var anchor []string
				if len(sig.StackAnchor) > 0 {
					_ = json.Unmarshal(sig.StackAnchor, &anchor)
				}
				rewrittenAnchor, changed := fingerprint.RewriteStackAnchorPath(anchor, p.oldPath, p.newPath)
				if !changed {
					continue
				}
				newHash := fingerprint.ComputeStage1Hash(sig.ErrorType, sig.NormalizedMessage, rewrittenAnchor, sig.FailedLocator)
				if newHash == sig.StructuralHash {
					continue
				}
				anchorBytes, err := json.Marshal(rewrittenAnchor)
				if err != nil {
					return MigrateRenamesResult{}, err
				}
				aliasRow, err := q.UpsertFailureSignature(ctx, sqlcdb.UpsertFailureSignatureParams{
					OrgID:              tc.OrgID,
					QuarantineRecordID: activeRec.ID,
					StructuralHash:     newHash,
					ErrorType:          sig.ErrorType,
					NormalizedMessage:  sig.NormalizedMessage,
					StackAnchor:        anchorBytes,
					FailedLocator:      sig.FailedLocator,
					IsPrimary:          false,
					RulesRevision:      sig.RulesRevision,
					RawEvidence:        sig.RawEvidence,
				})
				if err != nil {
					return MigrateRenamesResult{}, err
				}
				for _, rev := range sig.ValidRevisions {
					if rev == sig.RulesRevision {
						continue
					}
					if err := q.AddFailureSignatureValidRevision(ctx, sqlcdb.AddFailureSignatureValidRevisionParams{
						OrgID:   tc.OrgID,
						ID:      aliasRow.ID,
						Column3: rev,
					}); err != nil {
						return MigrateRenamesResult{}, err
					}
				}
			}
		} else if !errors.Is(activeErr, pgx.ErrNoRows) {
			return MigrateRenamesResult{}, activeErr
		}

		var supersededID *uuid.UUID
		if p.supersedeTarget != nil {
			id := p.supersedeTarget.ID
			supersededID = &id
		}

		renameRow, err := q.InsertTestSpecRename(ctx, sqlcdb.InsertTestSpecRenameParams{
			OrgID:            tc.OrgID,
			RepoID:           repoID,
			TestSpecID:       p.spec.ID,
			SupersededSpecID: supersededID,
			OldFilePath:      p.oldPath,
			NewFilePath:      p.newPath,
			OldTestKey:       p.oldKey,
			NewTestKey:       p.newKey,
			CommitSha:        commitSHA,
			PrNumber:         prNumParam,
			Source:           source,
		})
		if err != nil {
			return MigrateRenamesResult{}, err
		}

		evPayload, _ := json.Marshal(map[string]any{
			"test_spec_id":       p.spec.ID,
			"repo_id":            repoID,
			"old_file_path":      p.oldPath,
			"new_file_path":      p.newPath,
			"old_test_key":       p.oldKey,
			"new_test_key":       p.newKey,
			"superseded_spec_id": supersededID,
			"commit_sha":         commitSHA,
			"pr_number":          prNumber,
			"source":             source,
		})
		if _, err := q.InsertDomainEvent(ctx, sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "spec.renamed",
			AggregateID: p.spec.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     evPayload,
		}); err != nil {
			return MigrateRenamesResult{}, err
		}

		res.Migrated = append(res.Migrated, toTestSpecRenameDTO(renameRow))
	}

	return res, nil
}

func normalizeAndValidateRenamePairs(raw []FileRenamePair) ([]FileRenamePair, error) {
	seenPair := make(map[string]struct{}, len(raw))
	seenOld := make(map[string]string, len(raw))
	seenNew := make(map[string]string, len(raw))
	out := make([]FileRenamePair, 0, len(raw))
	for i, p := range raw {
		oldPath := fingerprint.NormalizeFilePath(p.OldPath)
		newPath := fingerprint.NormalizeFilePath(p.NewPath)
		if oldPath == "" || newPath == "" {
			return nil, fmt.Errorf("%w: renames[%d] requires non-empty old_path and new_path", ErrValidation, i)
		}
		if len(oldPath) > maxRenamePathLen || len(newPath) > maxRenamePathLen {
			return nil, fmt.Errorf("%w: renames[%d] path exceeds %d characters", ErrValidation, i, maxRenamePathLen)
		}
		if strings.HasPrefix(oldPath, "..") || strings.HasPrefix(newPath, "..") {
			return nil, fmt.Errorf("%w: renames[%d] path must not traverse parent directories", ErrValidation, i)
		}
		if oldPath == newPath {
			continue
		}
		pairKey := oldPath + "\x00" + newPath
		if _, dup := seenPair[pairKey]; dup {
			continue
		}
		if prevNew, dupOld := seenOld[oldPath]; dupOld {
			return nil, fmt.Errorf("%w: duplicate old_path %q mapped to both %q and %q", ErrValidation, oldPath, prevNew, newPath)
		}
		if prevOld, dupNew := seenNew[newPath]; dupNew {
			return nil, fmt.Errorf("%w: duplicate new_path %q targeted by both %q and %q", ErrValidation, newPath, prevOld, oldPath)
		}
		seenPair[pairKey] = struct{}{}
		seenOld[oldPath] = newPath
		seenNew[newPath] = oldPath
		out = append(out, FileRenamePair{OldPath: oldPath, NewPath: newPath})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: renames contained no distinct old_path -> new_path pairs", ErrValidation)
	}
	return out, nil
}

// expandRenamePairsWithPrefixes maps repo-relative Git paths to runner-relative spec paths
// using explicitly configured test-root prefixes (e.g. "tests" -> maps "tests/a.spec.ts" to
// "a.spec.ts" alongside the repo-relative path). Never uses unsafe basename-only matching.
func expandRenamePairsWithPrefixes(pairs []FileRenamePair, rawPrefixes []string) ([]FileRenamePair, error) {
	prefixes := normalizePathPrefixes(rawPrefixes)
	if len(prefixes) == 0 {
		return pairs, nil
	}
	seenPair := make(map[string]struct{}, len(pairs)*2)
	seenOld := make(map[string]struct{}, len(pairs)*2)
	seenNew := make(map[string]struct{}, len(pairs)*2)
	out := make([]FileRenamePair, 0, len(pairs)*2)

	addIfUnique := func(oldP, newP string) {
		if oldP == "" || newP == "" || oldP == newP {
			return
		}
		pk := oldP + "\x00" + newP
		if _, ok := seenPair[pk]; ok {
			return
		}
		if _, ok := seenOld[oldP]; ok {
			return
		}
		if _, ok := seenNew[newP]; ok {
			return
		}
		seenPair[pk] = struct{}{}
		seenOld[oldP] = struct{}{}
		seenNew[newP] = struct{}{}
		out = append(out, FileRenamePair{OldPath: oldP, NewPath: newP})
	}

	for _, p := range pairs {
		addIfUnique(p.OldPath, p.NewPath)
		for _, pref := range prefixes {
			oldTrim, okOld := stripConfiguredPrefix(p.OldPath, pref)
			newTrim, okNew := stripConfiguredPrefix(p.NewPath, pref)
			if okOld && okNew {
				addIfUnique(oldTrim, newTrim)
			}
		}
	}
	return out, nil
}

func expandFilePathsWithPrefixes(paths []string, rawPrefixes []string) []string {
	prefixes := normalizePathPrefixes(rawPrefixes)
	if len(prefixes) == 0 || len(paths) == 0 {
		return paths
	}
	seen := make(map[string]struct{}, len(paths)*2)
	out := make([]string, 0, len(paths)*2)
	for _, p := range paths {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
		for _, pref := range prefixes {
			if stripped, ok := stripConfiguredPrefix(p, pref); ok {
				if _, dup := seen[stripped]; !dup {
					seen[stripped] = struct{}{}
					out = append(out, stripped)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func normalizePathPrefixes(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		norm := strings.TrimRight(fingerprint.NormalizeFilePath(p), "/")
		if norm == "" || strings.HasPrefix(norm, "..") {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func stripConfiguredPrefix(filePath, prefix string) (string, bool) {
	if strings.HasPrefix(filePath, prefix+"/") {
		rest := strings.TrimPrefix(filePath, prefix+"/")
		if rest != "" {
			return rest, true
		}
	}
	return "", false
}

func buildGitHubWebhookDedupeKey(deliveryID, repoFullName string, prNumber int32, rawBody []byte) string {
	if d := strings.TrimSpace(deliveryID); d != "" {
		return "github:delivery:" + d
	}
	sum := sha256.Sum256(rawBody)
	return fmt.Sprintf("github:pr:%s#%d:sha256:%s", strings.ToLower(repoFullName), prNumber, hex.EncodeToString(sum[:]))
}

func optionalPositiveInt32(v int32) *int32 {
	if v <= 0 {
		return nil
	}
	cp := v
	return &cp
}

func toTestSpecRenameDTO(r sqlcdb.TestSpecRename) TestSpecRenameDTO {
	var prNum *int32
	if r.PrNumber.Valid {
		v := r.PrNumber.Int32
		prNum = &v
	}
	return TestSpecRenameDTO{
		ID:               r.ID,
		OrgID:            r.OrgID,
		RepoID:           r.RepoID,
		TestSpecID:       r.TestSpecID,
		SupersededSpecID: r.SupersededSpecID,
		OldFilePath:      r.OldFilePath,
		NewFilePath:      r.NewFilePath,
		OldTestKey:       r.OldTestKey,
		NewTestKey:       r.NewTestKey,
		CommitSHA:        r.CommitSha,
		PRNumber:         prNum,
		Source:           r.Source,
		CreatedAt:        r.CreatedAt,
	}
}
