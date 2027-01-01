package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func (h *handler) handleMigrateRepoRenames(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var req struct {
		Renames      []quarantine.FileRenamePair `json:"renames"`
		PathPrefixes []string                    `json:"path_prefixes"`
		CommitSHA    string                      `json:"commit_sha"`
		PRNumber     *int32                      `json:"pr_number"`
		Source       string                      `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	res, err := h.qSvc.MigrateRenames(r.Context(), quarantine.MigrateRenamesInput{
		RepoID:       repoID,
		Renames:      req.Renames,
		PathPrefixes: req.PathPrefixes,
		CommitSHA:    req.CommitSHA,
		PRNumber:     req.PRNumber,
		Source:       req.Source,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (h *handler) handleListRepoCheckRuns(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var limit int32 = 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.ParseInt(rawLimit, 10, 32)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit query parameter")
			return
		}
		limit = int32(parsed)
	}

	items, err := h.qSvc.ListRepoCheckRuns(r.Context(), repoID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleListRepoRenames(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var limit int32 = 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.ParseInt(rawLimit, 10, 32)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit query parameter")
			return
		}
		limit = int32(parsed)
	}

	items, err := h.qSvc.ListRepoRenames(r.Context(), repoID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "webhook body exceeds size limit")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read webhook body")
		return
	}

	extTenantID := strings.TrimSpace(chi.URLParam(r, "external_tenant_id"))
	eventType := strings.TrimSpace(r.Header.Get("X-GitHub-Event"))
	deliveryID := strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	sigHeader := strings.TrimSpace(r.Header.Get("X-Hub-Signature-256"))

	res, err := h.qSvc.HandleGitHubWebhook(
		r.Context(),
		extTenantID,
		h.githubGlobalWebhookSecret,
		eventType,
		deliveryID,
		sigHeader,
		rawBody,
	)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
