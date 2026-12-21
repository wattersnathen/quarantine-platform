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

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	var routerCfg httpapi.Config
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
	case err := <-errCh:
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}
}
