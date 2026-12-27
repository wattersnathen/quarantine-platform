package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func (h *handler) handleGetAnalyticsOverview(w http.ResponseWriter, r *http.Request) {
	in := quarantine.AnalyticsOverviewInput{
		Days: quarantine.DefaultAnalyticsWindowDays,
	}

	if rawDays := strings.TrimSpace(r.URL.Query().Get("days")); rawDays != "" {
		parsedDays, err := strconv.Atoi(rawDays)
		if err != nil || parsedDays < quarantine.MinAnalyticsWindowDays || parsedDays > quarantine.MaxAnalyticsWindowDays {
			writeError(w, http.StatusBadRequest, "validation_error", "days must be an integer between 1 and 365")
			return
		}
		in.Days = parsedDays
	}

	if rawRepoID := strings.TrimSpace(r.URL.Query().Get("repo_id")); rawRepoID != "" {
		parsedRepoID, err := uuid.Parse(rawRepoID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "validation_error", "invalid repo_id UUID")
			return
		}
		in.RepoID = &parsedRepoID
	}

	overview, err := h.qSvc.GetAnalyticsOverview(r.Context(), in)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, overview)
}

func (h *handler) handleGetAITelemetry(w http.ResponseWriter, r *http.Request) {
	in := quarantine.AITelemetrySummaryInput{
		Days: quarantine.DefaultAnalyticsWindowDays,
	}

	if rawDays := strings.TrimSpace(r.URL.Query().Get("days")); rawDays != "" {
		parsedDays, err := strconv.Atoi(rawDays)
		if err != nil || parsedDays < quarantine.MinAnalyticsWindowDays || parsedDays > quarantine.MaxAnalyticsWindowDays {
			writeError(w, http.StatusBadRequest, "validation_error", "days must be an integer between 1 and 365")
			return
		}
		in.Days = parsedDays
	}

	if rawRepoID := strings.TrimSpace(r.URL.Query().Get("repo_id")); rawRepoID != "" {
		parsedRepoID, err := uuid.Parse(rawRepoID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "validation_error", "invalid repo_id UUID")
			return
		}
		in.RepoID = &parsedRepoID
	}

	summary, err := h.qSvc.GetAITelemetrySummary(r.Context(), in)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, summary)
}

func (h *handler) handleListAIWasteAlerts(w http.ResponseWriter, r *http.Request) {
	f := quarantine.ListAIWasteAlertsFilter{
		Status:       strings.TrimSpace(r.URL.Query().Get("status")),
		DetectorType: strings.TrimSpace(r.URL.Query().Get("detector_type")),
		Limit:        50,
	}

	if rawRepoID := strings.TrimSpace(r.URL.Query().Get("repo_id")); rawRepoID != "" {
		parsedRepoID, err := uuid.Parse(rawRepoID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "validation_error", "invalid repo_id UUID")
			return
		}
		f.RepoID = &parsedRepoID
	}

	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > 200 {
			writeError(w, http.StatusBadRequest, "validation_error", "limit must be an integer between 1 and 200")
			return
		}
		f.Limit = int32(v)
	}

	if rawOffset := strings.TrimSpace(r.URL.Query().Get("offset")); rawOffset != "" {
		v, err := strconv.ParseInt(rawOffset, 10, 32)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "validation_error", "offset must be a non-negative 32-bit integer")
			return
		}
		f.Offset = int32(v)
	}

	resp, err := h.qSvc.ListAIWasteAlerts(r.Context(), f)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleAcknowledgeAIWasteAlert(w http.ResponseWriter, r *http.Request) {
	alertID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "id")))
	if err != nil || alertID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid waste alert id UUID")
		return
	}
	alert, err := h.qSvc.AcknowledgeAIWasteAlert(r.Context(), alertID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, alert)
}
