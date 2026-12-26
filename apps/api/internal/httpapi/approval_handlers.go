package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func (h *handler) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	var filter quarantine.ListApprovalsFilter
	q := r.URL.Query()

	if repoStr := strings.TrimSpace(q.Get("repo_id")); repoStr != "" {
		parsed, err := uuid.Parse(repoStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		filter.RepoID = &parsed
	}
	filter.Decision = strings.TrimSpace(q.Get("decision"))
	filter.RequestType = strings.TrimSpace(q.Get("request_type"))

	if limStr := strings.TrimSpace(q.Get("limit")); limStr != "" {
		parsed, err := strconv.ParseInt(limStr, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit query parameter")
			return
		}
		if parsed > 200 {
			parsed = 200
		}
		filter.Limit = int32(parsed)
	}
	if offStr := strings.TrimSpace(q.Get("offset")); offStr != "" {
		parsed, err := strconv.ParseInt(offStr, 10, 32)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid offset query parameter")
			return
		}
		filter.Offset = int32(parsed)
	}

	items, err := h.qSvc.ListApprovals(r.Context(), filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleListApprovalsByQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	items, err := h.qSvc.ListApprovalsByQuarantine(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleDecideApprovalRequest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}
	approvalID, err := uuid.Parse(chi.URLParam(r, "approval_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid approval id")
		return
	}

	var req struct {
		Decision        string  `json:"decision"`
		EnforcementMode *string `json:"enforcement_mode"`
		Notes           string  `json:"notes"`
		Surface         string  `json:"surface"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.qSvc.DecideApprovalRequest(r.Context(), quarantine.DecideApprovalInput{
		QuarantineRecordID: recordID,
		ApprovalRequestID:  approvalID,
		Decision:           req.Decision,
		EnforcementMode:    req.EnforcementMode,
		Notes:              req.Notes,
		Surface:            req.Surface,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
