package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if os.Getenv("RUN_MIGRATIONS") == "true" {
		migrationDSN := os.Getenv("MIGRATION_DATABASE_URL")
		if migrationDSN == "" {
			logger.Error("RUN_MIGRATIONS=true requires MIGRATION_DATABASE_URL (migration/owner role)")
			os.Exit(1)
		}
		if err := db.MigrateUp(ctx, migrationDSN); err != nil {
			logger.Error("failed to run migrations", "error", err)
			os.Exit(1)
		}
		logger.Info("migrations applied successfully")
	}

	appDSN := os.Getenv("DATABASE_URL")
	if appDSN == "" {
		logger.Error("DATABASE_URL is required (must connect as non-superuser app_user)")
		os.Exit(1)
	}

	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		logger.Error("failed to initialize pgxpool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	// Hard startup guard (Invariant #2): refuse to boot if connected as superuser or BYPASSRLS.
	var isSuper, bypassRLS bool
	if err := pool.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user`).Scan(&isSuper, &bypassRLS); err != nil {
		logger.Error("failed to verify database role privileges", "error", err)
		os.Exit(1)
	}
	if isSuper || bypassRLS {
		logger.Error("refusing to start: DATABASE_URL role MUST NOT be superuser or have BYPASSRLS", "rolsuper", isSuper, "rolbypassrls", bypassRLS)
		os.Exit(1)
	}

	// Initialize Postgres-native River transactional job queue & periodic scheduler on the app_user pool.
	var dispatcher github.WorkflowDispatcher = github.NoopWorkflowDispatcher{Logger: logger}
	if ghToken := strings.TrimSpace(os.Getenv("GITHUB_DISPATCH_TOKEN")); ghToken != "" {
		dispatcher = github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
			BaseURL: strings.TrimSpace(os.Getenv("GITHUB_API_URL")),
			Token:   ghToken,
		})
		logger.Info("github workflow_dispatch client enabled")
	} else if ghToken := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); ghToken != "" {
		dispatcher = github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
			BaseURL: strings.TrimSpace(os.Getenv("GITHUB_API_URL")),
			Token:   ghToken,
		})
		logger.Info("github workflow_dispatch client enabled via GITHUB_TOKEN")
	} else {
		logger.Warn("GITHUB_DISPATCH_TOKEN/GITHUB_TOKEN not set; River rerun dispatches will use NoopWorkflowDispatcher")
	}

	startWorkers := !strings.EqualFold(strings.TrimSpace(os.Getenv("RIVER_WORKERS_ENABLED")), "false")
	qSvc := quarantine.NewService(pool)
	riverClient, err := quarantine.NewRiverClient(pool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: startWorkers,
		Logger:       logger,
	})
	if err != nil {
		logger.Error("failed to initialize River client", "error", err)
		os.Exit(1)
	}
	qSvc.SetJobInserter(riverClient)

	if startWorkers {
		if err := riverClient.Start(ctx); err != nil {
			logger.Error("failed to start River workers", "error", err)
			os.Exit(1)
		}
		logger.Info("river workers and periodic heartbeat scheduler started", "schema", db.RiverSchema)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	routerCfg := httpapi.Config{
		JobInserter: riverClient,
	}
	if jwksURL := strings.TrimSpace(os.Getenv("CLERK_JWKS_URL")); jwksURL != "" {
		var azp []string
		if rawAzp := strings.TrimSpace(os.Getenv("CLERK_AUTHORIZED_PARTIES")); rawAzp != "" {
			for _, part := range strings.Split(rawAzp, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					azp = append(azp, trimmed)
				}
			}
		}
		routerCfg.JWTVerifier = tenant.NewJWKSJWTVerifier(tenant.JWKSConfig{
			JWKSURL:           jwksURL,
			Issuer:            strings.TrimSpace(os.Getenv("CLERK_ISSUER")),
			AuthorizedParties: azp,
		})
		logger.Info("clerk RS256 JWKS verifier enabled", "jwks_url", jwksURL)
	}
	if rawOrigins := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, part := range strings.Split(rawOrigins, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				routerCfg.CORSAllowedOrigins = append(routerCfg.CORSAllowedOrigins, trimmed)
			}
		}
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           httpapi.NewRouterWithConfig(pool, routerCfg),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("quarantine-platform API listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		if startWorkers {
			if err := riverClient.Stop(shutdownCtx); err != nil {
				logger.Error("river graceful stop error", "error", err)
			}
		}
	case err := <-errCh:
		if startWorkers {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = riverClient.Stop(stopCtx)
			cancel()
		}
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}
}
