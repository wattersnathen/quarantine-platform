package httpapi

import (
	"net/http"
	"strconv"
	"strings"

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
