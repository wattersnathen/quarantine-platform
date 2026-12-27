package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func (h *handler) handleListAgentWebhooks(w http.ResponseWriter, r *http.Request) {
	var repoID *uuid.UUID
	if rawRepo := strings.TrimSpace(r.URL.Query().Get("repo_id")); rawRepo != "" {
		parsed, err := uuid.Parse(rawRepo)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid repo_id query parameter")
			return
		}
		repoID = &parsed
	}
	items, err := h.qSvc.ListAgentWebhooks(r.Context(), repoID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleGetAgentWebhook(w http.ResponseWriter, r *http.Request) {
	webhookID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid agent webhook id")
		return
	}
	wh, err := h.qSvc.GetAgentWebhook(r.Context(), webhookID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, wh)
}

func (h *handler) handleCreateAgentWebhook(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var req struct {
		Name             string     `json:"name"`
		RepoID           *uuid.UUID `json:"repo_id"`
		EndpointURL      string     `json:"endpoint_url"`
		SigningSecret    string     `json:"signing_secret"`
		SubscribedEvents []string   `json:"subscribed_events"`
		TokenTTLMinutes  *int32     `json:"token_ttl_minutes"`
		Enabled          *bool      `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.qSvc.CreateAgentWebhook(r.Context(), quarantine.CreateAgentWebhookInput{
		Name:             req.Name,
		RepoID:           req.RepoID,
		EndpointURL:      req.EndpointURL,
		SigningSecret:    req.SigningSecret,
		SubscribedEvents: req.SubscribedEvents,
		TokenTTLMinutes:  req.TokenTTLMinutes,
		Enabled:          req.Enabled,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *handler) handleUpdateAgentWebhook(w http.ResponseWriter, r *http.Request) {
	webhookID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid agent webhook id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var rawMap map[string]json.RawMessage
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
		return
	}

	var req struct {
		Name                *string    `json:"name"`
		RepoID              *uuid.UUID `json:"repo_id"`
		EndpointURL         *string    `json:"endpoint_url"`
		SigningSecret       *string    `json:"signing_secret"`
		RotateSigningSecret bool       `json:"rotate_signing_secret"`
		SubscribedEvents    []string   `json:"subscribed_events"`
		TokenTTLMinutes     *int32     `json:"token_ttl_minutes"`
		Enabled             *bool      `json:"enabled"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
		return
	}

	clearRepoID := false
	if rawRepo, present := rawMap["repo_id"]; present && strings.TrimSpace(string(rawRepo)) == "null" {
		clearRepoID = true
	}
	_, subscribedEventsSet := rawMap["subscribed_events"]

	resp, err := h.qSvc.UpdateAgentWebhook(r.Context(), quarantine.UpdateAgentWebhookInput{
		WebhookID:           webhookID,
		Name:                req.Name,
		RepoID:              req.RepoID,
		ClearRepoID:         clearRepoID,
		EndpointURL:         req.EndpointURL,
		SigningSecret:       req.SigningSecret,
		RotateSigningSecret: req.RotateSigningSecret,
		SubscribedEvents:    req.SubscribedEvents,
		SubscribedEventsSet: subscribedEventsSet,
		TokenTTLMinutes:     req.TokenTTLMinutes,
		Enabled:             req.Enabled,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleDeleteAgentWebhook(w http.ResponseWriter, r *http.Request) {
	webhookID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid agent webhook id")
		return
	}
	if err := h.qSvc.DeleteAgentWebhook(r.Context(), webhookID); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleDispatchAgent(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine record id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var req struct {
		WebhookID       *uuid.UUID `json:"webhook_id"`
		DriftIncidentID *uuid.UUID `json:"drift_incident_id"`
		Reason          string     `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.qSvc.DispatchAgentForQuarantine(r.Context(), quarantine.DispatchAgentInput{
		QuarantineRecordID: recordID,
		WebhookID:          req.WebhookID,
		DriftIncidentID:    req.DriftIncidentID,
		Reason:             req.Reason,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (h *handler) handleListAgentDeliveriesByQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine record id")
		return
	}
	items, err := h.qSvc.ListAgentWebhookDeliveriesByQuarantine(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
