package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// RiverSchema is the dedicated PostgreSQL schema hosting River's internal job queue tables.
const RiverSchema = "river"

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrateUp runs all embedded goose SQL migrations and River queue schema migrations
// against the given Postgres DSN, and applies least-privilege grants on the River schema
// for app_user. This MUST be called using the migration/owner role (never app_user).
func MigrateUp(ctx context.Context, adminDSN string) error {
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

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, subFS)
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

	// Least-privilege grants on River's internal queue schema so non-superuser app_user
	// can insert jobs transactionally via InsertTx and work queues without elevated privileges.
	grants := []string{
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
