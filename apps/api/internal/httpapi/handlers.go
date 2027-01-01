package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/assistant"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/policy"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

type handler struct {
	pool                      *pgxpool.Pool
	qSvc                      *quarantine.Service
	assistantSvc              *assistant.Service
	slackGlobalSigningSecret  string
	githubGlobalWebhookSecret string
}

type organizationDTO struct {
	ID                uuid.UUID       `json:"id"`
	Slug              string          `json:"slug"`
	Name              string          `json:"name"`
	ExternalAuthOrgID *string         `json:"external_auth_org_id"`
	PlanLimits        json.RawMessage `json:"plan_limits"`
	PolicyRevision    string          `json:"policy_revision,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
}

type repositoryDTO struct {
	ID                   uuid.UUID       `json:"id"`
	OrgID                uuid.UUID       `json:"org_id"`
	GithubFullName       string          `json:"github_full_name"`
	GithubInstallationID *int64          `json:"github_installation_id"`
	PolicyConfig         json.RawMessage `json:"policy_config"`
	PolicyRevision       string          `json:"policy_revision,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
}

type githubInstallationDTO struct {
	ID                   uuid.UUID `json:"id"`
	OrgID                uuid.UUID `json:"org_id"`
	GithubInstallationID int64     `json:"github_installation_id"`
	GithubAccountLogin   string    `json:"github_account_login"`
	AllowedRepositories  []string  `json:"allowed_repositories"`
	CreatedAt            time.Time `json:"created_at"`
}

type apiKeyDTO struct {
	ID         uuid.UUID  `json:"id"`
	OrgID      uuid.UUID  `json:"org_id"`
	RepoID     *uuid.UUID `json:"repo_id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	ActorType  string     `json:"actor_type"`
	Scopes     []string   `json:"scopes"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func (h *handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handler) handleGetCurrentOrg(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var org sqlcdb.Organization
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		org, qErr = q.GetOrganizationByID(r.Context(), tc.OrgID)
		return qErr
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "organization not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load organization")
		return
	}

	writeJSON(w, http.StatusOK, toOrganizationDTO(org))
}

func (h *handler) handleListRepositories(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var repos []sqlcdb.Repository
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		repos, qErr = q.ListRepositories(r.Context(), tc.OrgID)
		return qErr
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list repositories")
		return
	}

	items := make([]repositoryDTO, 0, len(repos))
	for _, repo := range repos {
		items = append(items, toRepositoryDTO(repo))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleGetRepository(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}

	var repo sqlcdb.Repository
	err = tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		repo, qErr = q.GetRepositoryByID(r.Context(), sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		})
		return qErr
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "repository not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to fetch repository")
		return
	}

	writeJSON(w, http.StatusOK, toRepositoryDTO(repo))
}

func (h *handler) handleCreateRepository(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var req struct {
		GithubFullName       string          `json:"github_full_name"`
		GithubInstallationID *int64          `json:"github_installation_id"`
		PolicyConfig         json.RawMessage `json:"policy_config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
		return
	}
	req.GithubFullName = strings.TrimSpace(req.GithubFullName)
	if _, _, ok := github.ValidateRepoFullName(req.GithubFullName); !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "github_full_name must be in valid owner/repo format")
		return
	}

	policyBytes := []byte("{}")
	trimmedPolicy := strings.TrimSpace(string(req.PolicyConfig))
	if trimmedPolicy != "" && trimmedPolicy != "null" && trimmedPolicy != "{}" {
		// Enforce the exact same policy publication boundary as PUT /api/v1/repos/{id}/policy
		// so repository registration cannot bypass human approval or strict policy validation.
		if err := quarantine.ValidateApprovalAuthority(tc, "set repository policy_config on creation"); err != nil {
			writeDomainError(w, err)
			return
		}
		ov, err := policy.DecodeStrictJSON(req.PolicyConfig, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ov.ConfigRevision)), "quarantine.yaml@") {
			writeError(w, http.StatusBadRequest, "bad_request", "config_revision cannot spoof quarantine.yaml@ provenance on repository creation")
			return
		}
		encodedPolicy, err := json.Marshal(ov)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to encode policy_config")
			return
		}
		policyBytes = encodedPolicy
	}

	var instID pgtype.Int8
	if req.GithubInstallationID != nil {
		if *req.GithubInstallationID <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "github_installation_id must be positive")
			return
		}
		instID = pgtype.Int8{Int64: *req.GithubInstallationID, Valid: true}
	}

	errInstallationUnauthorized := errors.New("github installation is not bound to this organization or does not authorize repository")
	var created sqlcdb.Repository
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if req.GithubInstallationID != nil {
			inst, iErr := q.GetOrgGitHubInstallation(r.Context(), sqlcdb.GetOrgGitHubInstallationParams{
				OrgID:                tc.OrgID,
				GithubInstallationID: *req.GithubInstallationID,
			})
			if iErr != nil {
				if errors.Is(iErr, pgx.ErrNoRows) {
					return errInstallationUnauthorized
				}
				return iErr
			}
			if !github.InstallationAuthorizesRepo(inst.GithubAccountLogin, inst.AllowedRepositories, req.GithubFullName) {
				return errInstallationUnauthorized
			}
		}

		var qErr error
		created, qErr = q.CreateRepository(r.Context(), sqlcdb.CreateRepositoryParams{
			OrgID:                tc.OrgID,
			GithubFullName:       req.GithubFullName,
			GithubInstallationID: instID,
			PolicyConfig:         policyBytes,
		})
		return qErr
	})
	if err != nil {
		if errors.Is(err, errInstallationUnauthorized) {
			writeError(w, http.StatusForbidden, "github_installation_unauthorized", err.Error())
			return
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "conflict", "repository already exists in this organization")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create repository")
		return
	}

	writeJSON(w, http.StatusCreated, toRepositoryDTO(created))
}

// nullableInt64Field distinguishes omitted JSON fields from explicit null or integer values.
type nullableInt64Field struct {
	Set   bool
	Value *int64
}

func (f *nullableInt64Field) UnmarshalJSON(data []byte) error {
	if f.Set {
		return errors.New("duplicate github_installation_id field")
	}
	f.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		f.Value = nil
		return nil
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return err
	}
	f.Value = &v
	return nil
}

func (h *handler) handleUpdateRepositoryGitHubInstallation(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}
	if err := quarantine.ValidateApprovalAuthority(tc, "update repository github installation"); err != nil {
		writeDomainError(w, err)
		return
	}

	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid repository id")
		return
	}
	if !tc.AllowsRepo(repoID) {
		writeError(w, http.StatusForbidden, "repo_scope_mismatch", "api key is scoped to a different repository")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
	var req struct {
		GithubInstallationID nullableInt64Field `json:"github_installation_id"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeDecodeError(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
		return
	}
	if !req.GithubInstallationID.Set {
		writeError(w, http.StatusBadRequest, "bad_request", "github_installation_id field is required (positive integer or null)")
		return
	}

	var instID pgtype.Int8
	if req.GithubInstallationID.Value != nil {
		if *req.GithubInstallationID.Value <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "github_installation_id must be positive")
			return
		}
		instID = pgtype.Int8{Int64: *req.GithubInstallationID.Value, Valid: true}
	}

	errInstallationUnauthorized := errors.New("github installation is not bound to this organization or does not authorize repository")
	var updated sqlcdb.Repository
	err = tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		// Canonical lock order (Invariant #25): lock repositories row FOR NO KEY UPDATE first.
		if _, lockErr := q.LockRepositoryForUpdate(r.Context(), sqlcdb.LockRepositoryForUpdateParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		}); lockErr != nil {
			return lockErr
		}
		repo, getErr := q.GetRepositoryByID(r.Context(), sqlcdb.GetRepositoryByIDParams{
			OrgID: tc.OrgID,
			ID:    repoID,
		})
		if getErr != nil {
			return getErr
		}
		if instID.Valid {
			inst, iErr := q.GetOrgGitHubInstallation(r.Context(), sqlcdb.GetOrgGitHubInstallationParams{
				OrgID:                tc.OrgID,
				GithubInstallationID: instID.Int64,
			})
			if iErr != nil {
				if errors.Is(iErr, pgx.ErrNoRows) {
					return errInstallationUnauthorized
				}
				return iErr
			}
			if !github.InstallationAuthorizesRepo(inst.GithubAccountLogin, inst.AllowedRepositories, repo.GithubFullName) {
				return errInstallationUnauthorized
			}
		}

		var qErr error
		updated, qErr = q.UpdateRepositoryGitHubInstallation(r.Context(), sqlcdb.UpdateRepositoryGitHubInstallationParams{
			OrgID:                tc.OrgID,
			ID:                   repoID,
			GithubInstallationID: instID,
		})
		if qErr != nil {
			return qErr
		}

		var prevInstID, newInstID *int64
		if repo.GithubInstallationID.Valid {
			v := repo.GithubInstallationID.Int64
			prevInstID = &v
		}
		if updated.GithubInstallationID.Valid {
			v := updated.GithubInstallationID.Int64
			newInstID = &v
		}
		eventPayload, mErr := json.Marshal(map[string]any{
			"github_full_name":         updated.GithubFullName,
			"previous_installation_id": prevInstID,
			"github_installation_id":   newInstID,
		})
		if mErr != nil {
			return mErr
		}
		if _, evErr := q.InsertDomainEvent(r.Context(), sqlcdb.InsertDomainEventParams{
			OrgID:       tc.OrgID,
			EventType:   "repository.github_installation.updated",
			AggregateID: updated.ID,
			ActorID:     tc.ActorID,
			ActorType:   tc.ActorType,
			Payload:     eventPayload,
		}); evErr != nil {
			return evErr
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "repository not found")
			return
		}
		if errors.Is(err, errInstallationUnauthorized) {
			writeError(w, http.StatusForbidden, "github_installation_unauthorized", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to update repository github installation")
		return
	}

	writeJSON(w, http.StatusOK, toRepositoryDTO(updated))
}

func (h *handler) handleListGitHubInstallations(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var rows []sqlcdb.OrgGithubInstallation
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		rows, qErr = q.ListOrgGitHubInstallations(r.Context(), tc.OrgID)
		return qErr
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list github installations")
		return
	}

	items := make([]githubInstallationDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, githubInstallationDTO{
			ID:                   row.ID,
			OrgID:                row.OrgID,
			GithubInstallationID: row.GithubInstallationID,
			GithubAccountLogin:   row.GithubAccountLogin,
			AllowedRepositories:  nonNilSlice(row.AllowedRepositories),
			CreatedAt:            row.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleUpsertGitHubInstallation(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}
	if err := quarantine.ValidateApprovalAuthority(tc, "bind github installation"); err != nil {
		writeDomainError(w, err)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMutationBodyBytes)
	var req struct {
		GithubInstallationID int64    `json:"github_installation_id"`
		GithubAccountLogin   string   `json:"github_account_login"`
		AllowedRepositories  []string `json:"allowed_repositories"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.GithubInstallationID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "github_installation_id must be positive")
		return
	}
	login := strings.TrimSpace(req.GithubAccountLogin)
	if login == "" || strings.ContainsAny(login, "/ \t\r\n") {
		writeError(w, http.StatusBadRequest, "bad_request", "valid github_account_login is required")
		return
	}
	normalizedAllowed := make([]string, 0, len(req.AllowedRepositories))
	for _, repo := range req.AllowedRepositories {
		owner, name, ok := github.ValidateRepoFullName(repo)
		if !ok || !strings.EqualFold(owner, login) {
			writeError(w, http.StatusBadRequest, "bad_request", "allowed_repositories entries must be valid owner/repo under github_account_login")
			return
		}
		normalizedAllowed = append(normalizedAllowed, owner+"/"+name)
	}

	var saved sqlcdb.OrgGithubInstallation
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		saved, qErr = q.UpsertOrgGitHubInstallation(r.Context(), sqlcdb.UpsertOrgGitHubInstallationParams{
			OrgID:                tc.OrgID,
			GithubInstallationID: req.GithubInstallationID,
			GithubAccountLogin:   login,
			AllowedRepositories:  normalizedAllowed,
		})
		return qErr
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "installation_already_bound", "github_installation_id is already bound to another organization")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to bind github installation")
		return
	}

	writeJSON(w, http.StatusCreated, githubInstallationDTO{
		ID:                   saved.ID,
		OrgID:                saved.OrgID,
		GithubInstallationID: saved.GithubInstallationID,
		GithubAccountLogin:   saved.GithubAccountLogin,
		AllowedRepositories:  nonNilSlice(saved.AllowedRepositories),
		CreatedAt:            saved.CreatedAt,
	})
}

func (h *handler) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var rows []sqlcdb.ListAPIKeysRow
	err := tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		rows, qErr = q.ListAPIKeys(r.Context(), tc.OrgID)
		return qErr
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list api keys")
		return
	}

	items := make([]apiKeyDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, apiKeyDTO{
			ID:         row.ID,
			OrgID:      row.OrgID,
			RepoID:     row.RepoID,
			Name:       row.Name,
			KeyPrefix:  row.KeyPrefix,
			ActorType:  row.ActorType,
			Scopes:     nonNilSlice(row.Scopes),
			LastUsedAt: row.LastUsedAt,
			RevokedAt:  row.RevokedAt,
			CreatedAt:  row.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	var req struct {
		Name      string     `json:"name"`
		RepoID    *uuid.UUID `json:"repo_id"`
		ActorType string     `json:"actor_type"`
		Scopes    []string   `json:"scopes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if err := tenant.ValidateActorAndScopes(req.ActorType, req.Scopes); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	plaintext, prefix, keyHash, err := tenant.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate api key")
		return
	}

	var errRepoNotFound = errors.New("repository not found in tenant")
	var created sqlcdb.CreateAPIKeyRow

	err = tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		if req.RepoID != nil {
			if _, rErr := q.GetRepositoryByID(r.Context(), sqlcdb.GetRepositoryByIDParams{
				OrgID: tc.OrgID,
				ID:    *req.RepoID,
			}); rErr != nil {
				if errors.Is(rErr, pgx.ErrNoRows) {
					return errRepoNotFound
				}
				return rErr
			}
		}

		var qErr error
		created, qErr = q.CreateAPIKey(r.Context(), sqlcdb.CreateAPIKeyParams{
			OrgID:     tc.OrgID,
			RepoID:    req.RepoID,
			Name:      req.Name,
			KeyPrefix: prefix,
			KeyHash:   keyHash,
			ActorType: req.ActorType,
			Scopes:    nonNilSlice(req.Scopes),
		})
		return qErr
	})
	if err != nil {
		if errors.Is(err, errRepoNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "repository not found in organization")
			return
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "23514" || pgErr.Code == "23503") {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid api key parameters")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to create api key")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"api_key": apiKeyDTO{
			ID:         created.ID,
			OrgID:      created.OrgID,
			RepoID:     created.RepoID,
			Name:       created.Name,
			KeyPrefix:  created.KeyPrefix,
			ActorType:  created.ActorType,
			Scopes:     nonNilSlice(created.Scopes),
			LastUsedAt: created.LastUsedAt,
			RevokedAt:  created.RevokedAt,
			CreatedAt:  created.CreatedAt,
		},
		"plaintext_key": plaintext,
	})
}

func (h *handler) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	tc, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
		return
	}

	keyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid api key id")
		return
	}

	var revoked sqlcdb.RevokeAPIKeyRow
	err = tenant.WithTenantQueries(r.Context(), h.pool, func(q *sqlcdb.Queries, _ pgx.Tx) error {
		var qErr error
		revoked, qErr = q.RevokeAPIKey(r.Context(), sqlcdb.RevokeAPIKeyParams{
			OrgID: tc.OrgID,
			ID:    keyID,
		})
		return qErr
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "not_found", "api key not found or already revoked")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to revoke api key")
		return
	}

	writeJSON(w, http.StatusOK, apiKeyDTO{
		ID:         revoked.ID,
		OrgID:      revoked.OrgID,
		RepoID:     revoked.RepoID,
		Name:       revoked.Name,
		KeyPrefix:  revoked.KeyPrefix,
		ActorType:  revoked.ActorType,
		Scopes:     nonNilSlice(revoked.Scopes),
		LastUsedAt: revoked.LastUsedAt,
		RevokedAt:  revoked.RevokedAt,
		CreatedAt:  revoked.CreatedAt,
	})
}

func toOrganizationDTO(o sqlcdb.Organization) organizationDTO {
	var extID *string
	if o.ExternalAuthOrgID.Valid {
		v := o.ExternalAuthOrgID.String
		extID = &v
	}
	limits := json.RawMessage(`{}`)
	if len(o.PlanLimits) > 0 {
		limits = json.RawMessage(o.PlanLimits)
	}
	return organizationDTO{
		ID:                o.ID,
		Slug:              o.Slug,
		Name:              o.Name,
		ExternalAuthOrgID: extID,
		PlanLimits:        limits,
		PolicyRevision:    quarantine.ComputePolicyRevision(o.ID, "org", nil, limits),
		CreatedAt:         o.CreatedAt,
	}
}

func toRepositoryDTO(r sqlcdb.Repository) repositoryDTO {
	var instID *int64
	if r.GithubInstallationID.Valid {
		v := r.GithubInstallationID.Int64
		instID = &v
	}
	policy := json.RawMessage(`{}`)
	if len(r.PolicyConfig) > 0 {
		policy = json.RawMessage(r.PolicyConfig)
	}
	rid := r.ID
	return repositoryDTO{
		ID:                   r.ID,
		OrgID:                r.OrgID,
		GithubFullName:       r.GithubFullName,
		GithubInstallationID: instID,
		PolicyConfig:         policy,
		PolicyRevision:       quarantine.ComputePolicyRevision(r.OrgID, "repo", &rid, policy),
		CreatedAt:            r.CreatedAt,
	}
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"code":  code,
		"error": msg,
	})
}
