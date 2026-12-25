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

func (h *handler) handleGetIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	cfg, err := h.qSvc.GetIntegrationConfig(r.Context(), provider)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (h *handler) handleUpsertIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var req struct {
		ExternalTenantID string            `json:"external_tenant_id"`
		BaseURL          string            `json:"base_url"`
		Credentials      map[string]string `json:"credentials"`
		Settings         json.RawMessage   `json:"settings"`
		FieldMappings    json.RawMessage   `json:"field_mappings"`
		Enabled          *bool             `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	cfg, err := h.qSvc.UpsertIntegrationConfig(r.Context(), quarantine.UpsertIntegrationConfigInput{
		Provider:         provider,
		ExternalTenantID: req.ExternalTenantID,
		BaseURL:          req.BaseURL,
		Credentials:      req.Credentials,
		Settings:         req.Settings,
		FieldMappings:    req.FieldMappings,
		Enabled:          req.Enabled,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (h *handler) handleDeleteIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	if err := h.qSvc.DeleteIntegrationConfig(r.Context(), provider); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleListExternalTicketsByQuarantine(w http.ResponseWriter, r *http.Request) {
	recordID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid quarantine record id")
		return
	}
	items, err := h.qSvc.ListExternalTicketsByQuarantine(r.Context(), recordID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleJiraWebhook(w http.ResponseWriter, r *http.Request) {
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
	if extTenantID == "" {
		extTenantID = strings.TrimSpace(r.Header.Get("X-Jira-Cloud-Id"))
	}
	sig := strings.TrimSpace(r.Header.Get("X-Hub-Signature-256"))
	if sig == "" {
		sig = strings.TrimSpace(r.Header.Get("X-Quarantine-Jira-Signature"))
	}

	res, err := h.qSvc.HandleJiraDoneWebhook(r.Context(), extTenantID, sig, rawBody)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *handler) handleSlackInteractionWebhook(w http.ResponseWriter, r *http.Request) {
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

	teamID := strings.TrimSpace(chi.URLParam(r, "team_id"))
	if teamID == "" {
		teamID = strings.TrimSpace(r.Header.Get("X-Slack-Team-Id"))
	}
	tsHeader := r.Header.Get("X-Slack-Request-Timestamp")
	sigHeader := r.Header.Get("X-Slack-Signature")

	res, err := h.qSvc.HandleSlackInteractionWebhook(
		r.Context(),
		teamID,
		h.slackGlobalSigningSecret,
		tsHeader,
		sigHeader,
		rawBody,
	)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
