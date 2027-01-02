package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// RiverSchema is the dedicated PostgreSQL schema hosting River's internal job queue tables.
const RiverSchema = "river"

// migrationAdvisoryLockID is a fixed PostgreSQL session advisory lock key used to serialize
// concurrent migration runner containers/pods cleanly without DDL races.
const migrationAdvisoryLockID int64 = 7491826354128901234

//go:embed migrations/*.sql
var migrationsFS embed.FS

const gooseVersionTable = "public.goose_db_version"

var (
	latestMigrationOnce    sync.Once
	latestMigrationVersion int64
)

// LatestRequiredMigrationVersion returns the highest embedded goose SQL migration version
// required by this binary.
func LatestRequiredMigrationVersion() int64 {
	latestMigrationOnce.Do(func() {
		subFS, err := fs.Sub(migrationsFS, "migrations")
		if err != nil {
			return
		}
		entries, err := fs.ReadDir(subFS, ".")
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			v, err := goose.NumericComponent(entry.Name())
			if err != nil {
				continue
			}
			if v > latestMigrationVersion {
				latestMigrationVersion = v
			}
		}
	})
	return latestMigrationVersion
}

// MigrationReport summarizes applied and pending goose SQL and River queue schema versions.
type MigrationReport struct {
	CurrentVersion  int64   `json:"current_version"`
	AppliedCount    int     `json:"applied_count"`
	PendingCount    int     `json:"pending_count"`
	PendingVersions []int64 `json:"pending_versions"`
	RiverVersion    int64   `json:"river_version"`
}

// MigrateUp runs all embedded goose SQL migrations and River queue schema migrations
// against the given Postgres DSN, and applies least-privilege grants on the River schema
// for app_user. It acquires a PostgreSQL session advisory lock to serialize concurrent
// migration runners safely. This MUST be called using the migration/owner role (never app_user).
func MigrateUp(ctx context.Context, adminDSN string) error {
	if strings.TrimSpace(adminDSN) == "" {
		return errors.New("migration DSN is required")
	}

	// Acquire a PostgreSQL session advisory lock on a dedicated connection for the duration
	// of goose + River DDL + role grants so concurrent migration jobs never race.
	lockConn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("connect migration lock db: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = lockConn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationAdvisoryLockID)
		_ = lockConn.Close(unlockCtx)
	}()

	if _, err := lockConn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}

	sqlDB, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return fmt.Errorf("open migration db: %w", err)
	}
	defer sqlDB.Close()

	if err := sqlDB.PingContext(ctx); err != nil {
		return fmt.Errorf("ping migration db: %w", err)
	}

	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("sub migrations fs: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, subFS, goose.WithTableName(gooseVersionTable))
	if err != nil {
		return fmt.Errorf("init goose provider: %w", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("run goose up: %w", err)
	}

	// Run River's built-in schema migrations inside the dedicated `river` schema.
	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("open river migration pool: %w", err)
	}
	defer adminPool.Close()

	migrator, err := rivermigrate.New(riverpgxv5.New(adminPool), &rivermigrate.Config{
		Schema: RiverSchema,
	})
	if err != nil {
		return fmt.Errorf("init river migrator: %w", err)
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("run river migrations: %w", err)
	}

	// Least-privilege grants on River's internal queue schema (and read-only goose version metadata
	// for /readyz schema-completeness checks) so non-superuser app_user operates without elevated privileges.
	grants := []string{
		fmt.Sprintf("GRANT SELECT ON TABLE %s TO app_user", gooseVersionTable),
		fmt.Sprintf("GRANT USAGE ON SCHEMA %s TO app_user", RiverSchema),
		fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO app_user", RiverSchema),
		fmt.Sprintf("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %s TO app_user", RiverSchema),
	}
	for _, stmt := range grants {
		if _, err := adminPool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("grant river schema privileges (%s): %w", stmt, err)
		}
	}

	return nil
}

// MigrationStatus inspects the current applied and pending goose SQL migrations and River
// queue schema version without mutating the database.
func MigrationStatus(ctx context.Context, adminDSN string) (*MigrationReport, error) {
	if strings.TrimSpace(adminDSN) == "" {
		return nil, errors.New("migration DSN is required")
	}

	sqlDB, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return nil, fmt.Errorf("open migration status db: %w", err)
	}
	defer sqlDB.Close()

	if err := sqlDB.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping migration status db: %w", err)
	}

	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("sub migrations fs: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, subFS, goose.WithTableName(gooseVersionTable))
	if err != nil {
		return nil, fmt.Errorf("init goose provider: %w", err)
	}

	report := &MigrationReport{
		PendingVersions: []int64{},
	}

	// Check whether goose's version table already exists before calling provider.Status so
	// MigrationStatus remains strictly read-only on a fresh/unmigrated database.
	var hasGooseTable bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT to_regclass('public.goose_db_version') IS NOT NULL`).Scan(&hasGooseTable); err != nil {
		return nil, fmt.Errorf("check goose version table: %w", err)
	}
	if !hasGooseTable {
		sources := provider.ListSources()
		for _, src := range sources {
			if src == nil {
				continue
			}
			report.PendingCount++
			report.PendingVersions = append(report.PendingVersions, src.Version)
		}
		sort.Slice(report.PendingVersions, func(i, j int) bool {
			return report.PendingVersions[i] < report.PendingVersions[j]
		})
	} else {
		statuses, err := provider.Status(ctx)
		if err != nil {
			return nil, fmt.Errorf("query goose status: %w", err)
		}
		for _, st := range statuses {
			if st.Source == nil {
				continue
			}
			if st.State == goose.StateApplied {
				report.AppliedCount++
				if st.Source.Version > report.CurrentVersion {
					report.CurrentVersion = st.Source.Version
				}
			} else {
				report.PendingCount++
				report.PendingVersions = append(report.PendingVersions, st.Source.Version)
			}
		}
	}

	// Check River's migration table existence before referencing it in a FROM clause
	// (PostgreSQL resolves relation references at parse time before WHERE evaluation).
	var hasRiverTable bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT to_regclass('river.river_migration') IS NOT NULL`).Scan(&hasRiverTable); err != nil {
		return nil, fmt.Errorf("check river migration table: %w", err)
	}
	if hasRiverTable {
		var riverVersion int64
		if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM river.river_migration`).Scan(&riverVersion); err != nil {
			return nil, fmt.Errorf("query river migration version: %w", err)
		}
		report.RiverVersion = riverVersion
	}

	return report, nil
}
