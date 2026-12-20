package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
)

// WithTenantTx opens a PostgreSQL transaction and sets transaction-local RLS context
// via set_config('app.current_org_id', $1, true).
//
// Fails closed with ErrMissingTenantContext if ctx lacks a validated OrgID.
// NEVER uses session-level SET, preventing cross-tenant leakage across pooled connections.
func WithTenantTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	tc, ok := FromContext(ctx)
	if !ok {
		return ErrMissingTenantContext
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tenant tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			// Best-effort rollback on error/panic; connection will be discarded by pgxpool if broken.
		}
	}()

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_org_id', $1, true)`, tc.OrgID.String()); err != nil {
		return fmt.Errorf("set transaction-local tenant context: %w", err)
	}

	if err := fn(tx); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tenant tx: %w", err)
	}
	return nil
}

// WithTenantQueries is a convenience wrapper around WithTenantTx providing sqlc Queries bound to tx.
func WithTenantQueries(ctx context.Context, pool *pgxpool.Pool, fn func(q *sqlcdb.Queries, tx pgx.Tx) error) error {
	return WithTenantTx(ctx, pool, func(tx pgx.Tx) error {
		return fn(sqlcdb.New(tx), tx)
	})
}
