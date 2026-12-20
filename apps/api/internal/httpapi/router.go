package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// NewRouter constructs the HTTP router for the Quarantine Platform API.
// pool MUST connect as the non-superuser app_user role (NOBYPASSRLS).
func NewRouter(pool *pgxpool.Pool) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)

	h := &handler{pool: pool}

	r.Get("/healthz", h.handleHealthz)

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(tenant.AuthMiddleware(pool))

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
		})
	})

	return r
}
