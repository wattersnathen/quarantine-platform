package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/buildinfo"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
)

func main() {
	subcmd := "up"
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "up", "status", "version", "--version", "-v", "help", "--help", "-h":
			subcmd = args[0]
			args = args[1:]
		default:
			if !strings.HasPrefix(args[0], "-") {
				subcmd = args[0]
				args = args[1:]
			}
		}
	}

	switch subcmd {
	case "up":
		os.Exit(runUp(args))
	case "status":
		os.Exit(runStatus(args))
	case "version", "--version", "-v":
		fmt.Printf("quarantine-migrate %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuildDate)
		os.Exit(0)
	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "quarantine-migrate: unknown subcommand %q\n\n", subcmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `quarantine-migrate — Dedicated PostgreSQL migration runner for the Quarantine Platform

Usage:
  quarantine-migrate up [--timeout 5m]
  quarantine-migrate status [--timeout 30s] [--json]
  quarantine-migrate version

Environment:
  MIGRATION_DATABASE_URL  Required PostgreSQL DSN for the migration/owner role.
                          Never falls back to DATABASE_URL (app_user).
`)
}

func runUp(args []string) int {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	timeout := fs.Duration("timeout", 5*time.Minute, "Maximum duration to wait for migrations and advisory lock")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *timeout <= 0 {
		logger.Error("timeout must be positive")
		return 2
	}

	// Strictly require MIGRATION_DATABASE_URL — never fall back to DATABASE_URL (Invariant #2).
	migrationDSN := strings.TrimSpace(os.Getenv("MIGRATION_DATABASE_URL"))
	if migrationDSN == "" {
		logger.Error("MIGRATION_DATABASE_URL is required (must connect as migration/owner role; never falls back to DATABASE_URL)")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	logger.Info("starting schema migrations",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"timeout", timeout.String(),
	)
	start := time.Now()
	if err := db.MigrateUp(runCtx, migrationDSN); err != nil {
		logger.Error("schema migrations failed", "error", err, "duration_ms", time.Since(start).Milliseconds())
		return 1
	}

	report, err := db.MigrationStatus(runCtx, migrationDSN)
	if err != nil {
		logger.Warn("migrations succeeded but status summary query failed", "error", err)
		return 0
	}
	logger.Info("schema migrations completed",
		"current_version", report.CurrentVersion,
		"applied_count", report.AppliedCount,
		"pending_count", report.PendingCount,
		"river_version", report.RiverVersion,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return 0
}

func runStatus(args []string) int {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	timeout := fs.Duration("timeout", 30*time.Second, "Maximum duration for migration status check")
	asJSON := fs.Bool("json", false, "Emit JSON report on stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *timeout <= 0 {
		logger.Error("timeout must be positive")
		return 2
	}

	migrationDSN := strings.TrimSpace(os.Getenv("MIGRATION_DATABASE_URL"))
	if migrationDSN == "" {
		logger.Error("MIGRATION_DATABASE_URL is required (must connect as migration/owner role; never falls back to DATABASE_URL)")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	report, err := db.MigrationStatus(runCtx, migrationDSN)
	if err != nil {
		logger.Error("migration status check failed", "error", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		if err := enc.Encode(report); err != nil {
			logger.Error("encode migration status json", "error", err)
			return 1
		}
		return 0
	}

	fmt.Printf("goose: current_version=%d applied=%d pending=%d\nriver: version=%d\n",
		report.CurrentVersion, report.AppliedCount, report.PendingCount, report.RiverVersion)
	return 0
}
