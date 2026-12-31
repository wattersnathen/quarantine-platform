package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

func (h *handler) handlePresignArtifactUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)

	var req struct {
		RepoID      uuid.UUID  `json:"repo_id"`
		TestRunID   *uuid.UUID `json:"test_run_id"`
		Name        string     `json:"name"`
		Filename    string     `json:"filename"`
		ContentType string     `json:"content_type"`
		SizeBytes   int64      `json:"size_bytes"`
		SHA256Hex   string     `json:"sha256_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.qSvc.PresignArtifactUpload(r.Context(), quarantine.PresignArtifactUploadInput{
		RepoID:      req.RepoID,
		TestRunID:   req.TestRunID,
		Name:        req.Name,
		Filename:    req.Filename,
		ContentType: req.ContentType,
		SizeBytes:   req.SizeBytes,
		SHA256Hex:   req.SHA256Hex,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *handler) handleGetArtifactDownloadURL(w http.ResponseWriter, r *http.Request) {
	artifactID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid artifact id")
		return
	}

	resp, err := h.qSvc.GetArtifactDownloadURL(r.Context(), artifactID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleGetArtifactContent(w http.ResponseWriter, r *http.Request) {
	artifactID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid artifact id")
		return
	}

	resp, err := h.qSvc.GetArtifactContent(r.Context(), artifactID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Header().Add("Vary", "Authorization")
	writeJSON(w, http.StatusOK, resp)
}
