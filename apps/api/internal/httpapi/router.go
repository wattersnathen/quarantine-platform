package httpapi

import (
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/assistant"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/mcpserver"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

// Config holds optional HTTP router configuration such as Clerk JWT verification, CORS,
// transactional River job insertion, artifact presigning, and per-tenant integration encryption.
type Config struct {
	JWTVerifier                      tenant.JWTVerifier
	CORSAllowedOrigins               []string
	JobInserter                      quarantine.JobInserter
	ArtifactPresigner                artifacts.Presigner
	IntegrationCipher                secrets.Cipher
	AllowInsecureIntegrationLoopback bool
	SlackGlobalSigningSecret         string
	GitHubGlobalWebhookSecret        string
	OwnershipClient                  github.OwnershipClient
	PullRequestClient                github.PullRequestClient
	CheckRunClient                   github.CheckRunClient
	MetricsRegistry                  *telemetry.MetricsRegistry
	SpanExporter                     telemetry.SpanExporter
	PrometheusMetricsEnabled         bool
	MetricsBearerToken               string
	AssistantPlanner                 assistant.Planner
	ReadinessDrain                   *atomic.Bool
	ReadinessTimeout                 time.Duration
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
	if cfg.IntegrationCipher != nil {
		qSvc.SetIntegrationCipher(cfg.IntegrationCipher)
	}
	if cfg.AllowInsecureIntegrationLoopback {
		qSvc.SetAllowInsecureIntegrationLoopback(true)
	}
	if cfg.OwnershipClient != nil {
		qSvc.SetOwnershipClient(cfg.OwnershipClient)
	}
	if cfg.PullRequestClient != nil {
		qSvc.SetPullRequestClient(cfg.PullRequestClient)
	}
	if cfg.CheckRunClient != nil {
		qSvc.SetCheckRunClient(cfg.CheckRunClient)
	}
	metricsReg := cfg.MetricsRegistry
	if metricsReg == nil && cfg.PrometheusMetricsEnabled {
		metricsReg = telemetry.NewMetricsRegistry()
	}
	if metricsReg != nil {
		qSvc.SetMetricsRegistry(metricsReg)
	}
	if cfg.SpanExporter != nil {
		qSvc.SetSpanExporter(cfg.SpanExporter)
	}
	h := &handler{
		pool:                      pool,
		qSvc:                      qSvc,
		assistantSvc:              assistant.NewService(qSvc, cfg.AssistantPlanner),
		slackGlobalSigningSecret:  strings.TrimSpace(cfg.SlackGlobalSigningSecret),
		githubGlobalWebhookSecret: strings.TrimSpace(cfg.GitHubGlobalWebhookSecret),
		readinessDrain:            cfg.ReadinessDrain,
		readinessTimeout:          cfg.ReadinessTimeout,
	}

	r.Get("/healthz", h.handleHealthz)
	r.Head("/healthz", h.handleHealthz)
	r.Get("/readyz", h.handleReadyz)
	r.Head("/readyz", h.handleReadyz)
	if cfg.PrometheusMetricsEnabled && metricsReg != nil {
		r.Handle("/metrics", metricsReg.PrometheusHandler(cfg.MetricsBearerToken))
	}

	// Tenant-scoped Go MCP Server (Streamable HTTP, stateless per-request auth; Invariant #18).
	r.With(tenant.AuthMiddlewareWithVerifier(pool, cfg.JWTVerifier)).Handle("/mcp", mcpserver.NewHTTPHandler(qSvc))

	// Inbound webhooks authenticate strictly via raw-body HMAC-SHA256 signatures
	// BEFORE parsing payloads or resolving org_id (Invariant #19).
	r.Route("/api/v1/webhooks", func(r chi.Router) {
		r.Post("/slack/interactions", h.handleSlackInteractionWebhook)
		r.Post("/slack/interactions/{team_id}", h.handleSlackInteractionWebhook)
		r.Post("/jira", h.handleJiraWebhook)
		r.Post("/jira/{external_tenant_id}", h.handleJiraWebhook)
		r.Post("/github", h.handleGitHubWebhook)
		r.Post("/github/{external_tenant_id}", h.handleGitHubWebhook)
	})

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(tenant.AuthMiddlewareWithVerifier(pool, cfg.JWTVerifier))

		r.With(tenant.RequireScope("org:read")).Get("/orgs/current", h.handleGetCurrentOrg)
		r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove)).Put("/orgs/current/policy", h.handleUpdateOrgPolicy)
		r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove, quarantine.ScopeQuarantinePropose)).Post("/orgs/current/autonomy/pause", h.handlePauseOrgAutonomy)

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
			r.With(tenant.RequireScope("repos:write")).Patch("/{id}/github-installation", h.handleUpdateRepositoryGitHubInstallation)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantineRead, "repos:read")).Get("/{id}/quarantine-manifest", h.handleGetQuarantineManifest)
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/{id}/effective-policy", h.handleGetEffectivePolicy)
			r.With(tenant.RequireScope("repos:write")).Put("/{id}/policy", h.handleUpdateRepoPolicy)
			r.With(tenant.RequireScope("repos:write")).Post("/{id}/policy/sync-yaml", h.handleSyncRepoPolicyYAML)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove, quarantine.ScopeQuarantinePropose)).Post("/{id}/autonomy/pause", h.handlePauseRepoAutonomy)
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/{id}/check-runs", h.handleListRepoCheckRuns)
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/{id}/renames", h.handleListRepoRenames)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeSpecsMigrate)).Post("/{id}/renames", h.handleMigrateRepoRenames)
		})

		r.Route("/ingest", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeRunsIngest)).Post("/runs", h.handleIngestRuns)
		})

		r.Route("/artifacts", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeRunsIngest)).Post("/presign", h.handlePresignArtifactUpload)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/download-url", h.handleGetArtifactDownloadURL)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/content", h.handleGetArtifactContent)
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
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/tickets", h.handleListExternalTicketsByQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/resolve-owner", h.handleResolveQuarantineOwner)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/approvals", h.handleListApprovalsByQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/approvals/{approval_id}", h.handleDecideApprovalRequest)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/dispatch-agent", h.handleDispatchAgent)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}/agent-deliveries", h.handleListAgentDeliveriesByQuarantine)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantinePropose, quarantine.ScopeQuarantineApprove)).Post("/{id}/revert", h.handleRevertQuarantine)
		})

		r.Route("/agent-webhooks", func(r chi.Router) {
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/", h.handleListAgentWebhooks)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove)).Post("/", h.handleCreateAgentWebhook)
			r.With(tenant.RequireAnyScope("repos:read", quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetAgentWebhook)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove)).Put("/{id}", h.handleUpdateAgentWebhook)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove)).Delete("/{id}", h.handleDeleteAgentWebhook)
		})

		r.Route("/approvals", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListApprovals)
		})

		r.Route("/drift-incidents", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListDriftIncidents)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetDriftIncident)
		})

		r.Route("/reruns", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetRerun)
		})

		r.Route("/integrations", func(r chi.Router) {
			r.Route("/github/installations", func(r chi.Router) {
				r.With(tenant.RequireScope("repos:read")).Get("/", h.handleListGitHubInstallations)
				r.With(tenant.RequireScope("repos:write")).Post("/", h.handleUpsertGitHubInstallation)
			})
			r.With(tenant.RequireScope("repos:read")).Get("/{provider}", h.handleGetIntegrationConfig)
			r.With(tenant.RequireScope("repos:write")).Put("/{provider}", h.handleUpsertIntegrationConfig)
			r.With(tenant.RequireScope("repos:write")).Delete("/{provider}", h.handleDeleteIntegrationConfig)
		})

		r.Route("/specs", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/", h.handleListSpecs)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/flake-radar", h.handleListFlakeRadar)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/{id}", h.handleGetSpec)
			r.With(tenant.RequireAnyScope("repos:write", quarantine.ScopeQuarantineApprove, quarantine.ScopeQuarantinePropose)).Put("/{id}/human-lock", h.handleUpdateSpecHumanLock)
		})

		r.Route("/analytics", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/overview", h.handleGetAnalyticsOverview)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/shadow-roi", h.handleGetShadowROI)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/ai-telemetry", h.handleGetAITelemetry)
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Get("/ai-waste-alerts", h.handleListAIWasteAlerts)
			r.With(tenant.RequireAnyScope(quarantine.ScopeQuarantineApprove, quarantine.ScopeQuarantinePropose)).Post("/ai-waste-alerts/{id}/acknowledge", h.handleAcknowledgeAIWasteAlert)
		})

		r.Route("/assistant", func(r chi.Router) {
			r.With(tenant.RequireScope(quarantine.ScopeQuarantineRead)).Post("/query", h.handleAssistantQuery)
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
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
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
