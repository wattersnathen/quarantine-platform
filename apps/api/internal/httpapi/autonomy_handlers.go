package httpapi

import (
	"bytes"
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

type pauseAutonomyRequest struct {
	Paused *bool  `json:"paused"`
	Reason string `json:"reason"`
}

func (h *handler) handlePauseOrgAutonomy(w http.ResponseWriter, r *http.Request) {
	var req pauseAutonomyRequest
	if err := decodeStrictBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.Paused == nil {
		writeError(w, http.StatusBadRequest, "validation_error", "paused boolean is required")
		return
	}

	res, err := h.qSvc.PauseOrgAutonomy(r.Context(), quarantine.PauseAutonomyInput{
		Paused: *req.Paused,
		Reason: req.Reason,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization":    toOrganizationDTO(res.Organization),
		"resolved_policy": res.ResolvedPolicy,
	})
}

func (h *handler) handlePauseRepoAutonomy(w http.ResponseWriter, r *http.Request) {
	repoID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var req pauseAutonomyRequest
	if err := decodeStrictBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.Paused == nil {
		writeError(w, http.StatusBadRequest, "validation_error", "paused boolean is required")
		return
	}

	res, err := h.qSvc.PauseRepoAutonomy(r.Context(), repoID, quarantine.PauseAutonomyInput{
		Paused: *req.Paused,
		Reason: req.Reason,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type revertQuarantineRequest struct {
	Reason  string `json:"reason"`
	Surface string `json:"surface"`
}

func (h *handler) handleRevertQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine record id")
		return
	}

	var req revertQuarantineRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
		raw, rErr := io.ReadAll(r.Body)
		if rErr != nil {
			writeDecodeError(w, rErr)
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeDecodeError(w, err)
				return
			}
			var trailing any
			if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
				writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
				return
			}
		}
	}

	res, err := h.qSvc.RevertQuarantine(r.Context(), quarantine.RevertQuarantineInput{
		RecordID: recordID,
		Reason:   req.Reason,
		Surface:  req.Surface,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type updateSpecHumanLockRequest struct {
	HumanLocked *bool  `json:"human_locked"`
	Reason      string `json:"reason"`
}

func (h *handler) handleUpdateSpecHumanLock(w http.ResponseWriter, r *http.Request) {
	specID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid spec id")
		return
	}

	var req updateSpecHumanLockRequest
	if err := decodeStrictBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.HumanLocked == nil {
		writeError(w, http.StatusBadRequest, "validation_error", "human_locked boolean is required")
		return
	}

	res, err := h.qSvc.SetSpecHumanLock(r.Context(), quarantine.UpdateSpecHumanLockInput{
		SpecID:      specID,
		HumanLocked: *req.HumanLocked,
		Reason:      req.Reason,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *handler) handleGetShadowROI(w http.ResponseWriter, r *http.Request) {
	in := quarantine.ShadowROISummaryInput{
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

	summary, err := h.qSvc.GetShadowROISummary(r.Context(), in)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func decodeStrictBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
