package httpapi

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// Config holds optional HTTP router configuration such as Clerk JWT verification, CORS,
// and transactional River job insertion.
type Config struct {
	JWTVerifier        tenant.JWTVerifier
	CORSAllowedOrigins []string
	JobInserter        quarantine.JobInserter
	ArtifactPresigner  artifacts.Presigner
}

// NewRouter constructs the HTTP router with default (API-key-only) auth configuration.
// pool MUST connect as the non-superuser app_user role (NOBYPASSRLS).
func NewRouter(pool *pgxpool.Pool) http.Handler {
	return NewRouterWithConfig(pool, Config{})
}

// NewRouterWithConfig constructs the HTTP router for the Quarantine Platform API.
// pool MUST connect as the non-superuser app_user role (NOBYPASSRLS).
func NewRouterWithConfig(pool *pgxpool.Pool, cfg Config) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	if len(cfg.CORSAllowedOrigins) > 0 {
		r.Use(corsMiddleware(cfg.CORSAllowedOrigins))
	}

	qSvc := quarantine.NewServiceWithJobs(pool, cfg.JobInserter)
	if cfg.ArtifactPresigner != nil {
		qSvc.SetArtifactPresigner(cfg.ArtifactPresigner)
	}
	h := &handler{
		pool: pool,
		qSvc: qSvc,
	}

	r.Get("/healthz", h.handleHealthz)

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(tenant.AuthMiddlewareWithVerifier(pool, cfg.JWTVerifier))

		r.With(tenant.RequireScope("org:read")).Get("/orgs/current", h.handleGetCurrentOrg)

		r.Route("/api-keys", func(r chi.Router) {
			r.Use(tenant.RequireScope("keys:manage"))
			r.Get("/", h.handleListAPIKeys)
			r.Post("/", h.handleCreateAPIKey)
			r.Delete("/{id}", h.handleRevokeAPIKey)
		})

		r.Route("/repos", func(r chi.Router) {
			r.With(tenant.RequireScope("repos:read")).Get("/", h.handleListRepositories)
			r.With(tenant.RequireScope("repos:write")).Post("/", h.handleCreateRepository)
			r.With(tenant.RequireScope("repos:read")).Get("/{id}", h.handleGetRepository)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantineRead, "repos:read")).Get("/{id}/quarantine-manifest", h.handleGetQuarantineManifest)
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/{id}/effective-policy", h.handleGetEffectivePolicy)
		})

		r.Route("/ingest", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeRunsIngest)).Post("/runs", h.handleIngestRuns)
		})

		r.Route("/artifacts", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeRunsIngest)).Post("/presign", h.handlePresignArtifactUpload)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/download-url", h.handleGetArtifactDownloadURL)
		})

		r.Route("/quarantines", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListQuarantines)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/", h.handleCreateQuarantine)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Patch("/{id}", h.handleUpdateQuarantine)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/reruns", h.handleListRerunsByQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/reruns", h.handleCreateRerun)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/drift", h.handleListDriftByQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/drift/{incident_id}/claim", h.handleClaimDriftIncident)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/drift/{incident_id}/resolve", h.handleResolveDriftIncident)
		})

		r.Route("/drift-incidents", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListDriftIncidents)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetDriftIncident)
		})

		r.Route("/reruns", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetRerun)
		})

		r.Route("/integrations/github/installations", func(r chi.Router) {
			r.With(tenant.RequireScope("repos:read")).Get("/", h.handleListGitHubInstallations)
			r.With(tenant.RequireScope("repos:write")).Post("/", h.handleUpsertGitHubInstallation)
		})

		r.Route("/specs", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListSpecs)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetSpec)
		})
	})

	return r
}

func corsMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				if _, ok := allowed[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
