package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func parsePolicyPreconditions(r *http.Request) (quarantine.PolicyUpdatePreconditions, error) {
	var pre quarantine.PolicyUpdatePreconditions
	if rawIfMatch := strings.TrimSpace(r.Header.Get("If-Match")); rawIfMatch != "" {
		trimmed := strings.TrimPrefix(rawIfMatch, "W/")
		trimmed = strings.Trim(strings.TrimSpace(trimmed), `"`)
		pre.ExpectedRevision = trimmed
	}
	if rawOrg := strings.TrimSpace(r.Header.Get("X-Expected-Org-ID")); rawOrg != "" {
		parsed, err := uuid.Parse(rawOrg)
		if err != nil || parsed == uuid.Nil {
			return pre, errors.New("invalid X-Expected-Org-ID header: must be a valid UUID")
		}
		pre.ExpectedOrgID = &parsed
	}
	return pre, nil
}

func (h *handler) handleUpdateOrgPolicy(w http.ResponseWriter, r *http.Request) {
	pre, err := parsePolicyPreconditions(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, policy.MaxYAMLBytes+4096)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}

	res, err := h.qSvc.UpdateOrganizationPolicyWithPreconditions(r.Context(), raw, pre)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"organization":    toOrganizationDTO(res.Organization),
		"resolved_policy": res.ResolvedPolicy,
	})
}

func (h *handler) handleUpdateRepoPolicy(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}
	pre, err := parsePolicyPreconditions(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, policy.MaxYAMLBytes+4096)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}

	snap, err := h.qSvc.UpdateRepositoryPolicyWithPreconditions(r.Context(), repoID, raw, pre)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, snap)
}

func (h *handler) handleSyncRepoPolicyYAML(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, policy.MaxYAMLBytes+8192)
	var req struct {
		YAML      string `json:"yaml"`
		CommitSHA string `json:"commit_sha"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	snap, err := h.qSvc.SyncRepositoryPolicyYAML(r.Context(), repoID, []byte(req.YAML), strings.TrimSpace(req.CommitSHA))
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, snap)
}

func (h *handler) handleResolveQuarantineOwner(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeDecodeError(w, err)
			return
		}
	}

	res, err := h.qSvc.ResolveQuarantineOwnership(r.Context(), recordID, req.Force)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, res)
}
