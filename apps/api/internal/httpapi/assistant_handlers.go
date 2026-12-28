package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/assistant"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type assistantContextInput struct {
	Pathname           string `json:"pathname"`
	RepoID             string `json:"repo_id"`
	RepoFullName       string `json:"repo_full_name"`
	QuarantineRecordID string `json:"quarantine_record_id"`
	TestSpecID         string `json:"test_spec_id"`
	DriftIncidentID    string `json:"drift_incident_id"`
}

type assistantQueryInput struct {
	Message string                  `json:"message"`
	Context assistantContextInput   `json:"context"`
	History []assistant.HistoryTurn `json:"history"`
}

func parseOptionalContextUUID(field, raw string) (*uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := uuid.Parse(trimmed)
	if err != nil || parsed == uuid.Nil {
		return nil, errors.New("invalid " + field + ": must be a valid UUID")
	}
	return &parsed, nil
}

func (h *handler) handleAssistantQuery(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}
	if tc.ActorType != tenant.ActorTypeUser {
		writeError(w, http.StatusForbidden, "human_user_required", "embedded assistant requires a human user principal (actor_type=user)")
		return
	}

	var req assistantQueryInput
	if err := decodeStrictBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	repoID, err := parseOptionalContextUUID("context.repo_id", req.Context.RepoID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	recordID, err := parseOptionalContextUUID("context.quarantine_record_id", req.Context.QuarantineRecordID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	specID, err := parseOptionalContextUUID("context.test_spec_id", req.Context.TestSpecID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	driftID, err := parseOptionalContextUUID("context.drift_incident_id", req.Context.DriftIncidentID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
		return
	}

	res, err := h.assistantSvc.Query(r.Context(), assistant.QueryRequest{
		Message: req.Message,
		Context: assistant.QueryContext{
			Pathname:           req.Context.Pathname,
			RepoID:             repoID,
			RepoFullName:       req.Context.RepoFullName,
			QuarantineRecordID: recordID,
			TestSpecID:         specID,
			DriftIncidentID:    driftID,
		},
		History: req.History,
	})
	if err != nil {
		switch {
		case errors.Is(err, assistant.ErrHumanUserRequired):
			writeError(w, http.StatusForbidden, "human_user_required", err.Error())
		case errors.Is(err, assistant.ErrValidation):
			writeError(w, http.StatusBadRequest, "validation_error", err.Error())
		default:
			writeDomainError(w, err)
		}
		return
	}

	writeJSON(w, http.StatusOK, res)
}
