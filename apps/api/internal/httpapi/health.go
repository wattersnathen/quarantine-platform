package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
)

const defaultReadinessTimeout = 2 * time.Second

type readinessChecks struct {
	Database   string `json:"database,omitempty"`
	Migrations string `json:"migrations,omitempty"`
	Draining   bool   `json:"draining"`
}

type readinessResponse struct {
	Status string          `json:"status"`
	Checks readinessChecks `json:"checks"`
}

// handleHealthz implements the unauthenticated liveness probe.
// It intentionally avoids DB or external network calls so transient upstream outages
// never trigger crash-loop restarts.
func (h *handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz implements the unauthenticated readiness probe.
// It fails closed (503) when:
//  1. The process is draining for graceful shutdown.
//  2. Postgres is unreachable within ReadinessTimeout.
//  3. Invariant #2 defense-in-depth: the DB pool role is a superuser or has BYPASSRLS.
//  4. Required goose SQL migrations or River queue migrations have not been fully applied.
//
// Responses are strictly sanitized and never leak DSNs, raw SQL errors, or tenant data.
func (h *handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	writeProbe := func(status int, payload readinessResponse) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			return
		}
		writeJSON(w, status, payload)
	}

	if h.readinessDrain != nil && h.readinessDrain.Load() {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{Draining: true},
		})
		return
	}

	if h.pool == nil {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{Database: "unavailable"},
		})
		return
	}

	timeout := h.readinessTimeout
	if timeout <= 0 {
		timeout = defaultReadinessTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	var (
		isSuper          bool
		bypassRLS        bool
		hasGooseTable    bool
		hasPublicSchema  bool
		hasRiverSchema   bool
		hasRiverMigTable bool
	)
	err := h.pool.QueryRow(ctx, `
		SELECT
			r.rolsuper,
			r.rolbypassrls,
			to_regclass('public.goose_db_version') IS NOT NULL,
			to_regclass('public.organizations') IS NOT NULL,
			to_regclass('river.river_job') IS NOT NULL,
			to_regclass('river.river_migration') IS NOT NULL
		FROM pg_roles r
		WHERE r.rolname = current_user
	`).Scan(&isSuper, &bypassRLS, &hasGooseTable, &hasPublicSchema, &hasRiverSchema, &hasRiverMigTable)
	if err != nil {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{Database: "unavailable"},
		})
		return
	}

	if isSuper || bypassRLS {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{Database: "role_policy_violation"},
		})
		return
	}

	if !hasGooseTable || !hasPublicSchema || !hasRiverSchema || !hasRiverMigTable {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{
				Database:   "ok",
				Migrations: "pending",
			},
		})
		return
	}

	var (
		appliedGooseVersion int64
		appliedRiverVersion int64
	)
	err = h.pool.QueryRow(ctx, `
		SELECT
			COALESCE((SELECT MAX(version_id) FROM public.goose_db_version WHERE is_applied), 0),
			COALESCE((SELECT MAX(version) FROM river.river_migration), 0)
	`).Scan(&appliedGooseVersion, &appliedRiverVersion)
	if err != nil {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{
				Database:   "ok",
				Migrations: "pending",
			},
		})
		return
	}

	requiredGooseVersion := db.LatestRequiredMigrationVersion()
	if appliedGooseVersion < requiredGooseVersion || appliedRiverVersion <= 0 {
		writeProbe(http.StatusServiceUnavailable, readinessResponse{
			Status: "not_ready",
			Checks: readinessChecks{
				Database:   "ok",
				Migrations: "pending",
			},
		})
		return
	}

	writeProbe(http.StatusOK, readinessResponse{
		Status: "ready",
		Checks: readinessChecks{
			Database:   "ok",
			Migrations: "ok",
		},
	})
}
