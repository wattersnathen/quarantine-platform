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

func (h *handler) handleListDriftIncidents(w http.ResponseWriter, r *http.Request) {
	var filter quarantine.ListDriftIncidentsFilter

	if repoStr := strings.TrimSpace(r.URL.Query().Get("repo_id")); repoStr != "" {
		parsed, err := uuid.Parse(repoStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		filter.RepoID = &parsed
	}
	if recStr := strings.TrimSpace(r.URL.Query().Get("quarantine_record_id")); recStr != "" {
		parsed, err := uuid.Parse(recStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine_record_id query parameter")
			return
		}
		filter.QuarantineRecordID = &parsed
	}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		filter.Status = &st
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("active_only")), "true") {
		filter.ActiveOnly = true
	}
	if limStr := strings.TrimSpace(r.URL.Query().Get("limit")); limStr != "" {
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
	if offStr := strings.TrimSpace(r.URL.Query().Get("offset")); offStr != "" {
		parsed, err := strconv.ParseInt(offStr, 10, 32)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid offset query parameter")
			return
		}
		filter.Offset = int32(parsed)
	}

	page, err := h.qSvc.ListDriftIncidents(r.Context(), filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, page)
}

func (h *handler) handleGetDriftIncident(w http.ResponseWriter, r *http.Request) {
	incidentID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid drift incident id")
		return
	}

	detail, err := h.qSvc.GetDriftIncidentDetail(r.Context(), incidentID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) handleListDriftByQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}

	items, err := h.qSvc.ListDriftIncidentsByQuarantine(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleClaimDriftIncident(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}
	incidentID, err := uuid.Parse(chi.URLParam(r, "incident_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid drift incident id")
		return
	}

	detail, err := h.qSvc.ClaimDriftIncident(r.Context(), recordID, incidentID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) handleResolveDriftIncident(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine id")
		return
	}
	incidentID, err := uuid.Parse(chi.URLParam(r, "incident_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid drift incident id")
		return
	}

	var req struct {
		Action        string `json:"action"`
		Notes         string `json:"notes"`
		FixPRURL      string `json:"fix_pr_url"`
		TriggerBurnIn *bool  `json:"trigger_burn_in"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.qSvc.ResolveDriftIncident(r.Context(), quarantine.ResolveDriftIncidentInput{
		QuarantineRecordID: recordID,
		IncidentID:         incidentID,
		Action:             quarantine.DriftResolutionAction(strings.TrimSpace(req.Action)),
		Notes:              req.Notes,
		FixPRURL:           req.FixPRURL,
		TriggerBurnIn:      req.TriggerBurnIn,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}
