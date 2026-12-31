package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
	"github.com/wattersnathen/quarantine-platform/pkg/fingerprint"
	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

const (
	maxIngestBodyBytes   = 10 << 20 // 10 MiB
	maxMutationBodyBytes = 1 << 20  // 1 MiB
)

type testIdentityPayload struct {
	Suite             string   `json:"suite"`
	FilePath          string   `json:"file_path"`
	DescribeHierarchy []string `json:"describe_hierarchy"`
	TestTitle         string   `json:"test_title"`
	Variant           string   `json:"variant"`
}

type failurePayload struct {
	ErrorType     string `json:"error_type"`
	ErrorMessage  string `json:"error_message"`
	StackTrace    string `json:"stack_trace"`
	FailedLocator string `json:"failed_locator"`
}

func (h *handler) handleGetEffectivePolicy(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var specQuery *quarantine.SpecPolicyQuery
	q := r.URL.Query()
	specIDStr := strings.TrimSpace(q.Get("spec_id"))
	filePath := strings.TrimSpace(q.Get("file_path"))
	suite := strings.TrimSpace(q.Get("suite"))
	variant := strings.TrimSpace(q.Get("variant"))
	if specIDStr != "" || filePath != "" || suite != "" || variant != "" {
		specQuery = &quarantine.SpecPolicyQuery{
			FilePath: filePath,
			Suite:    suite,
			Variant:  variant,
		}
		if specIDStr != "" {
			parsedSpecID, parseErr := uuid.Parse(specIDStr)
			if parseErr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid spec_id query parameter")
				return
			}
			specQuery.SpecID = &parsedSpecID
		}
	}

	snap, err := h.qSvc.GetEffectivePolicyWithBudget(r.Context(), repoID, specQuery)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, snap)
}

func (h *handler) handleGetQuarantineManifest(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	modeFilter := strings.TrimSpace(r.URL.Query().Get("mode"))
	manifest, err := h.qSvc.GetQuarantineManifest(r.Context(), repoID, modeFilter)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	etag := `"` + manifest.ManifestVersion + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")

	if etagMatches(r.Header.Get("If-None-Match"), manifest.ManifestVersion) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	writeJSON(w, http.StatusOK, manifest)
}

func (h *handler) handleIngestRuns(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)

	var req struct {
		RepoID            uuid.UUID                `json:"repo_id"`
		RunType           string                   `json:"run_type"`
		GithubRunID       string                   `json:"github_run_id"`
		Branch            string                   `json:"branch"`
		CommitSHA         string                   `json:"commit_sha"`
		PRNumber          *int32                   `json:"pr_number"`
		ManifestVersion   string                   `json:"manifest_version"`
		RerunJobID        *uuid.UUID               `json:"rerun_job_id"`
		RerunExecutionKey string                   `json:"rerun_execution_key"`
		NativeExitCode    *int                     `json:"native_exit_code"`
		Suite             string                   `json:"suite"`
		ReportFormat      string                   `json:"report_format"`
		RawReport         string                   `json:"raw_report"`
		Observations      []report.TestObservation `json:"observations"`
		RunErrors         []report.RunError        `json:"run_errors"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.RepoID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "bad_request", "repo_id is required")
		return
	}

	hasRaw := strings.TrimSpace(req.RawReport) != "" || strings.TrimSpace(req.ReportFormat) != ""
	hasObs := len(req.Observations) > 0 || len(req.RunErrors) > 0
	if hasRaw && hasObs {
		writeError(w, http.StatusBadRequest, "bad_request", "supply either observations or (report_format + raw_report), not both")
		return
	}
	if !hasRaw && !hasObs {
		writeError(w, http.StatusBadRequest, "bad_request", "observations or raw_report is required")
		return
	}

	observations := req.Observations
	runErrors := req.RunErrors
	if hasRaw {
		parsed, err := report.Parse(strings.TrimSpace(req.ReportFormat), []byte(req.RawReport), req.Suite)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		observations = parsed.Observations
		runErrors = parsed.RunErrors
	}

	resp, err := h.qSvc.IngestRun(r.Context(), quarantine.IngestRunInput{
		RepoID:            req.RepoID,
		RunType:           req.RunType,
		GithubRunID:       req.GithubRunID,
		Branch:            req.Branch,
		CommitSHA:         req.CommitSHA,
		PRNumber:          req.PRNumber,
		ManifestVersion:   req.ManifestVersion,
		RerunJobID:        req.RerunJobID,
		RerunExecutionKey: req.RerunExecutionKey,
		NativeExitCode:    req.NativeExitCode,
		Observations:      observations,
		RunErrors:         runErrors,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *handler) handleListQuarantines(w http.ResponseWriter, r *http.Request) {
	var filter quarantine.ListQuarantinesFilter

	if repoStr := strings.TrimSpace(r.URL.Query().Get("repo_id")); repoStr != "" {
		parsed, err := uuid.Parse(repoStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		filter.RepoID = &parsed
	}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		filter.Status = &st
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("active_only")), "true") {
		filter.ActiveOnly = true
	}

	items, err := h.qSvc.ListQuarantines(r.Context(), filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCreateQuarantine(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var req struct {
		Action          string               `json:"action"`
		TestSpecID      *uuid.UUID           `json:"test_spec_id"`
		RepoID          *uuid.UUID           `json:"repo_id"`
		Identity        *testIdentityPayload `json:"identity"`
		EnforcementMode string               `json:"enforcement_mode"`
		ReasonSummary   string               `json:"reason_summary"`
		OwnerHandle     string               `json:"owner_handle"`
		Failure         *failurePayload      `json:"failure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	var idInput *fingerprint.TestIdentity
	if req.Identity != nil {
		if strings.TrimSpace(req.Identity.FilePath) == "" || strings.TrimSpace(req.Identity.TestTitle) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "identity.file_path and identity.test_title are required")
			return
		}
		idInput = &fingerprint.TestIdentity{
			Suite:             req.Identity.Suite,
			FilePath:          req.Identity.FilePath,
			DescribeHierarchy: req.Identity.DescribeHierarchy,
			TestTitle:         req.Identity.TestTitle,
			Variant:           req.Identity.Variant,
		}
	}

	var failInput *fingerprint.FailureInput
	if req.Failure != nil {
		failInput = &fingerprint.FailureInput{
			ErrorType:     req.Failure.ErrorType,
			ErrorMessage:  req.Failure.ErrorMessage,
			StackTrace:    req.Failure.StackTrace,
			FailedLocator: req.Failure.FailedLocator,
		}
	}

	detail, err := h.qSvc.CreateOrProposeQuarantine(r.Context(), quarantine.CreateQuarantineInput{
		Action:          req.Action,
		TestSpecID:      req.TestSpecID,
		RepoID:          req.RepoID,
		Identity:        idInput,
		EnforcementMode: req.EnforcementMode,
		ReasonSummary:   req.ReasonSummary,
		OwnerHandle:     req.OwnerHandle,
		Failure:         failInput,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, detail)
}

func (h *handler) handleGetQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	detail, err := h.qSvc.GetQuarantineDetail(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) handleUpdateQuarantine(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	var req struct {
		TargetState     *string         `json:"target_state"`
		EnforcementMode *string         `json:"enforcement_mode"`
		ReasonSummary   *string         `json:"reason_summary"`
		OwnerHandle     *string         `json:"owner_handle"`
		FixPRURL        *string         `json:"fix_pr_url"`
		AppendFailure   *failurePayload `json:"append_failure"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	var targetState *quarantine.State
	if req.TargetState != nil {
		trimmed := strings.TrimSpace(*req.TargetState)
		if trimmed == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "target_state must not be blank")
			return
		}
		st := quarantine.State(trimmed)
		targetState = &st
	}

	var appendFail *fingerprint.FailureInput
	if req.AppendFailure != nil {
		appendFail = &fingerprint.FailureInput{
			ErrorType:     req.AppendFailure.ErrorType,
			ErrorMessage:  req.AppendFailure.ErrorMessage,
			StackTrace:    req.AppendFailure.StackTrace,
			FailedLocator: req.AppendFailure.FailedLocator,
		}
	}

	detail, err := h.qSvc.TransitionQuarantine(r.Context(), quarantine.TransitionQuarantineInput{
		RecordID:        recordID,
		TargetState:     targetState,
		EnforcementMode: req.EnforcementMode,
		ReasonSummary:   req.ReasonSummary,
		OwnerHandle:     req.OwnerHandle,
		FixPRURL:        req.FixPRURL,
		AppendFailure:   appendFail,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) handleCreateRerun(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	var req struct {
		Mode             string `json:"mode"`
		Ref              string `json:"ref"`
		TargetIterations *int32 `json:"target_iterations"`
		TriggerReason    string `json:"trigger_reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}
	mode := quarantine.RerunMode(strings.ToUpper(strings.TrimSpace(req.Mode)))
	if !quarantine.ValidRerunMode(mode) {
		writeError(w, http.StatusBadRequest, "bad_request", quarantine.ErrInvalidRerunMode.Error())
		return
	}

	job, err := h.qSvc.CreateRerun(r.Context(), quarantine.CreateRerunInput{
		QuarantineRecordID: recordID,
		Mode:               mode,
		Ref:                req.Ref,
		TargetIterations:   req.TargetIterations,
		TriggerReason:      req.TriggerReason,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, job)
}

func (h *handler) handleListRerunsByQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	items, err := h.qSvc.ListRerunsByQuarantine(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleGetRerun(w http.ResponseWriter, r *http.Request) {
	rerunID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid rerun id")
		return
	}

	job, err := h.qSvc.GetRerunJob(r.Context(), rerunID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, job)
}

func (h *handler) handleListSpecs(w http.ResponseWriter, r *http.Request) {
	var filter quarantine.ListSpecsFilter

	if repoStr := strings.TrimSpace(r.URL.Query().Get("repo_id")); repoStr != "" {
		parsed, err := uuid.Parse(repoStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		filter.RepoID = &parsed
	}
	if st := strings.TrimSpace(r.URL.Query().Get("state")); st != "" {
		filter.State = &st
	}
	if qStr := strings.TrimSpace(r.URL.Query().Get("q")); qStr != "" {
		filter.Search = qStr
	}
	if limStr := strings.TrimSpace(r.URL.Query().Get("limit")); limStr != "" {
		parsed, err := strconv.ParseInt(limStr, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit query parameter")
			return
		}
		// Cap before narrowing to int32 to avoid CWE-190 integer overflow wraparound.
		if parsed > 200 {
			parsed = 200
		}
		filter.Limit = int32(parsed)
	}
	if offStr := strings.TrimSpace(r.URL.Query().Get("offset")); offStr != "" {
		parsed, err := strconv.ParseInt(offStr, 10, 32)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid offset query parameter")
			return
		}
		filter.Offset = int32(parsed)
	}

	page, err := h.qSvc.ListSpecs(r.Context(), filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, page)
}

func (h *handler) handleListFlakeRadar(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := quarantine.FlakeRadarFilter{
		Days:  quarantine.DefaultFlakeRadarDays,
		Limit: quarantine.DefaultFlakeRadarLimit,
	}

	if repoIDStr := strings.TrimSpace(q.Get("repo_id")); repoIDStr != "" {
		parsed, err := uuid.Parse(repoIDStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		filter.RepoID = &parsed
	}

	if daysStr := strings.TrimSpace(q.Get("days")); daysStr != "" {
		parsed, err := strconv.Atoi(daysStr)
		if err != nil || parsed < quarantine.MinFlakeRadarDays || parsed > quarantine.MaxFlakeRadarDays {
			writeError(w, http.StatusBadRequest, "validation_error", "days must be an integer between 1 and 90")
			return
		}
		filter.Days = parsed
	}

	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		parsed, err := strconv.Atoi(limitStr)
		if err != nil || parsed < 1 || parsed > quarantine.MaxFlakeRadarLimit {
			writeError(w, http.StatusBadRequest, "validation_error", "limit must be an integer between 1 and 100")
			return
		}
		filter.Limit = int32(parsed)
	}

	resp, err := h.qSvc.ListFlakeRadar(r.Context(), filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleGetSpec(w http.ResponseWriter, r *http.Request) {
	specID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid spec id")
		return
	}

	detail, err := h.qSvc.GetSpecDetail(r.Context(), specID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds size limit")
		return
	}
	writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tenant.ErrMissingTenantContext):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, quarantine.ErrWebhookUnauthorized):
		writeError(w, http.StatusUnauthorized, "webhook_unauthorized", err.Error())
	case errors.Is(err, quarantine.ErrAgentApprovalForbidden):
		writeError(w, http.StatusForbidden, "agent_approval_forbidden", err.Error())
	case errors.Is(err, quarantine.ErrHumanApprovalRequired):
		writeError(w, http.StatusForbidden, "human_approval_required", err.Error())
	case errors.Is(err, quarantine.ErrMissingApprovalScope):
		writeError(w, http.StatusForbidden, "missing_approval_scope", err.Error())
	case errors.Is(err, quarantine.ErrRepoScopeMismatch):
		writeError(w, http.StatusForbidden, "repo_scope_mismatch", err.Error())
	case errors.Is(err, quarantine.ErrRecordScopeMismatch):
		writeError(w, http.StatusForbidden, "record_scope_mismatch", err.Error())
	case errors.Is(err, quarantine.ErrExternalTenantVerificationFailed):
		writeError(w, http.StatusForbidden, "external_tenant_verification_failed", err.Error())
	case errors.Is(err, quarantine.ErrGitHubInstallationUnauthorized):
		writeError(w, http.StatusForbidden, "github_installation_unauthorized", err.Error())
	case errors.Is(err, quarantine.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, quarantine.ErrInvalidTransition):
		writeError(w, http.StatusConflict, "invalid_state_transition", err.Error())
	case errors.Is(err, quarantine.ErrActiveQuarantineExists):
		writeError(w, http.StatusConflict, "active_quarantine_exists", err.Error())
	case errors.Is(err, quarantine.ErrRecordAlreadyResolved):
		writeError(w, http.StatusConflict, "record_already_resolved", err.Error())
	case errors.Is(err, quarantine.ErrBudgetExceeded):
		writeError(w, http.StatusConflict, "budget_exceeded", err.Error())
	case errors.Is(err, quarantine.ErrBurnInNotVerified):
		writeError(w, http.StatusConflict, "burn_in_not_verified", err.Error())
	case errors.Is(err, quarantine.ErrActiveRerunExists):
		writeError(w, http.StatusConflict, "active_rerun_exists", err.Error())
	case errors.Is(err, quarantine.ErrDuplicateRerunExecution):
		writeError(w, http.StatusConflict, "duplicate_rerun_execution", err.Error())
	case errors.Is(err, quarantine.ErrDriftIncidentAlreadyResolved):
		writeError(w, http.StatusConflict, "drift_incident_already_resolved", err.Error())
	case errors.Is(err, quarantine.ErrApprovalRequestAlreadyDecided):
		writeError(w, http.StatusConflict, "approval_request_already_decided", err.Error())
	case errors.Is(err, quarantine.ErrApprovalRequestExpired):
		writeError(w, http.StatusConflict, "approval_request_expired", err.Error())
	case errors.Is(err, quarantine.ErrExternalTenantAlreadyBound):
		writeError(w, http.StatusConflict, "external_tenant_already_bound", err.Error())
	case errors.Is(err, quarantine.ErrWasteAlertAlreadyResolved):
		writeError(w, http.StatusConflict, "waste_alert_already_resolved", err.Error())
	case errors.Is(err, quarantine.ErrNotReversibleAutonomy):
		writeError(w, http.StatusConflict, "not_reversible_autonomy", err.Error())
	case errors.Is(err, quarantine.ErrReproposeCooldownActive):
		writeError(w, http.StatusConflict, "repropose_cooldown_active", err.Error())
	case errors.Is(err, quarantine.ErrPolicyRevisionConflict):
		writeError(w, http.StatusConflict, "policy_revision_conflict", err.Error())
	case errors.Is(err, quarantine.ErrOrgContextMismatch):
		writeError(w, http.StatusConflict, "org_context_mismatch", err.Error())
	case errors.Is(err, quarantine.ErrMCPRateLimited):
		writeError(w, http.StatusTooManyRequests, "mcp_rate_limited", err.Error())
	case errors.Is(err, quarantine.ErrJobQueueUnavailable):
		writeError(w, http.StatusServiceUnavailable, "job_queue_unavailable", err.Error())
	case errors.Is(err, quarantine.ErrStorageUnconfigured):
		writeError(w, http.StatusServiceUnavailable, "artifact_storage_unconfigured", err.Error())
	case errors.Is(err, quarantine.ErrArtifactPreviewUnsupported):
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", err.Error())
	case errors.Is(err, quarantine.ErrArtifactUpstreamFailed):
		writeError(w, http.StatusBadGateway, "artifact_upstream_error", "failed to fetch artifact content from storage")
	case errors.Is(err, quarantine.ErrEncryptionNotConfigured):
		writeError(w, http.StatusServiceUnavailable, "integration_encryption_unconfigured", err.Error())
	case errors.Is(err, github.ErrOwnershipUnconfigured):
		writeError(w, http.StatusServiceUnavailable, "ownership_unconfigured", err.Error())
	case errors.Is(err, github.ErrPullRequestClientUnconfigured):
		writeError(w, http.StatusServiceUnavailable, "pull_request_client_unconfigured", err.Error())
	case errors.Is(err, github.ErrPRFileListTruncated):
		writeError(w, http.StatusUnprocessableEntity, "pr_file_list_truncated", err.Error())
	case isGitHubDispatchError(err):
		var de *github.DispatchError
		_ = errors.As(err, &de)
		if de.StatusCode == http.StatusForbidden && !de.Retryable {
			writeError(w, http.StatusForbidden, "github_forbidden", "GitHub credentials are not authorized for this repository")
		} else {
			writeError(w, http.StatusBadGateway, "github_upstream_error", "GitHub API request failed")
		}
	case errors.Is(err, quarantine.ErrValidation),
		errors.Is(err, quarantine.ErrInvalidState),
		errors.Is(err, quarantine.ErrInvalidEnforcementMode),
		errors.Is(err, quarantine.ErrInvalidRerunMode),
		errors.Is(err, quarantine.ErrInvalidDriftAction),
		errors.Is(err, quarantine.ErrInvalidDriftStatus),
		errors.Is(err, quarantine.ErrInvalidApprovalDecision),
		errors.Is(err, quarantine.ErrInvalidApprovalRequestType):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		slog.Error("unhandled domain error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "request processing failed")
	}
}

func isGitHubDispatchError(err error) bool {
	var de *github.DispatchError
	return errors.As(err, &de)
}

func etagMatches(ifNoneMatch, manifestVersion string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	for _, candidate := range strings.Split(ifNoneMatch, ",") {
		c := strings.TrimSpace(candidate)
		c = strings.TrimPrefix(c, "W/")
		c = strings.Trim(c, `"`)
		if c == "*" || c == manifestVersion {
			return true
		}
	}
	return false
}
