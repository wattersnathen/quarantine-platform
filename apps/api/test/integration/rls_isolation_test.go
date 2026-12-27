package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func TestAppUserHasNoBypassRLSAndTablesEnforceForceRLS(t *testing.T) {
	ctx := context.Background()

	var currentUser string
	var isSuper, bypassRLS bool
	err := sharedEnv.appPool.QueryRow(
		ctx,
		`SELECT current_user, r.rolsuper, r.rolbypassrls
		 FROM pg_roles r
		 WHERE r.rolname = current_user`,
	).Scan(&currentUser, &isSuper, &bypassRLS)
	if err != nil {
		t.Fatalf("query app_user role flags: %v", err)
	}
	if currentUser != "app_user" {
		t.Fatalf("expected current_user=app_user, got %q", currentUser)
	}
	if isSuper {
		t.Fatalf("INVARIANT VIOLATION: app_user MUST NOT be a superuser")
	}
	if bypassRLS {
		t.Fatalf("INVARIANT VIOLATION: app_user MUST NOT have BYPASSRLS")
	}

	expectedTables := []string{
		"organizations",
		"org_memberships",
		"repositories",
		"api_keys",
		"test_specs",
		"quarantine_records",
		"failure_signatures",
		"test_runs",
		"test_run_results",
		"domain_events",
		"quarantine_manifest_snapshots",
		"org_github_installations",
		"rerun_jobs",
		"drift_incidents",
		"artifacts",
		"integration_configs",
		"external_tickets",
		"processed_webhook_events",
		"test_spec_renames",
		"analytics_daily_repo_metrics",
		"approval_requests",
		"agent_webhooks",
		"agent_webhook_deliveries",
		"agent_scoped_tokens",
		"llm_usage_events",
		"mcp_tool_invocations",
		"analytics_daily_ai_metrics",
		"ai_waste_alerts",
		"llm_human_feedback",
	}
	for _, table := range expectedTables {
		var rlsEnabled, forceRLS bool
		err := sharedEnv.appPool.QueryRow(
			ctx,
			`SELECT relrowsecurity, relforcerowsecurity
			 FROM pg_class
			 WHERE relname = $1`,
			table,
		).Scan(&rlsEnabled, &forceRLS)
		if err != nil {
			t.Fatalf("check RLS metadata for %s: %v", table, err)
		}
		if !rlsEnabled || !forceRLS {
			t.Fatalf("INVARIANT VIOLATION: table %s must have ENABLE + FORCE ROW LEVEL SECURITY (got rls=%v force=%v)", table, rlsEnabled, forceRLS)
		}
	}

	// Invariant #10 DB-level defense: app_user must NOT have DELETE privilege on quarantine history or audit tables.
	for _, immutableTable := range []string{"quarantine_records", "domain_events", "quarantine_manifest_snapshots", "rerun_jobs", "drift_incidents", "artifacts", "external_tickets", "processed_webhook_events", "test_spec_renames", "analytics_daily_repo_metrics", "approval_requests", "agent_webhook_deliveries", "agent_scoped_tokens", "llm_usage_events", "mcp_tool_invocations", "analytics_daily_ai_metrics", "ai_waste_alerts", "llm_human_feedback"} {
		var canDelete bool
		if err := sharedEnv.appPool.QueryRow(
			ctx,
			`SELECT has_table_privilege('app_user', $1, 'DELETE')`,
			immutableTable,
		).Scan(&canDelete); err != nil {
			t.Fatalf("check DELETE privilege on %s: %v", immutableTable, err)
		}
		if canDelete {
			t.Fatalf("INVARIANT VIOLATION: app_user MUST NOT have DELETE privilege on %s", immutableTable)
		}
	}
}

func TestRLS_DirectSelectWithoutWhereClause_IsolatesTenants(t *testing.T) {
	orgA := seedOrg(t, "rls-a")
	orgB := seedOrg(t, "rls-b")

	repoA1 := seedRepo(t, orgA.ID, "acme/web-e2e")
	repoA2 := seedRepo(t, orgA.ID, "acme/api")
	_ = seedRepo(t, orgB.ID, "beta/web-e2e")
	_ = seedRepo(t, orgB.ID, "beta/mobile")

	_ = seedMembership(t, orgA.ID, "user_a1", "owner")
	_ = seedMembership(t, orgB.ID, "user_b1", "owner")

	_, _ = seedAPIKey(t, orgA.ID, nil, "org-a-key", "ci", []string{"repos:read"})
	_, _ = seedAPIKey(t, orgB.ID, nil, "org-b-key", "ci", []string{"repos:read"})

	ctxA := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgA.ID,
		ActorID:   "test-actor-a",
		ActorType: tenant.ActorTypeUser,
	})

	// Deliberately execute raw SQL WITHOUT any `WHERE org_id = ...` clause.
	// PostgreSQL RLS alone MUST restrict every query strictly to Org A.
	err := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		// 1. organizations
		rows, err := tx.Query(ctxA, `SELECT id FROM organizations`)
		if err != nil {
			return err
		}
		var orgIDs []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			orgIDs = append(orgIDs, id)
		}
		rows.Close()
		if len(orgIDs) != 1 || orgIDs[0] != orgA.ID {
			t.Errorf("organizations without WHERE: expected [%s], got %v", orgA.ID, orgIDs)
		}

		// 2. repositories
		rows, err = tx.Query(ctxA, `SELECT id, org_id FROM repositories`)
		if err != nil {
			return err
		}
		seenRepos := map[uuid.UUID]bool{}
		for rows.Next() {
			var id, rowOrgID uuid.UUID
			if err := rows.Scan(&id, &rowOrgID); err != nil {
				rows.Close()
				return err
			}
			if rowOrgID != orgA.ID {
				t.Errorf("LEAK: saw repository from org %s while in org %s tx", rowOrgID, orgA.ID)
			}
			seenRepos[id] = true
		}
		rows.Close()
		if len(seenRepos) != 2 || !seenRepos[repoA1] || !seenRepos[repoA2] {
			t.Errorf("repositories without WHERE: expected 2 Org A repos (%s, %s), got %v", repoA1, repoA2, seenRepos)
		}

		// 3. org_memberships
		var membershipCount int
		if err := tx.QueryRow(ctxA, `SELECT COUNT(*) FROM org_memberships`).Scan(&membershipCount); err != nil {
			return err
		}
		if membershipCount != 1 {
			t.Errorf("org_memberships without WHERE: expected 1 row for Org A, got %d", membershipCount)
		}

		// 4. api_keys
		var keyCount int
		if err := tx.QueryRow(ctxA, `SELECT COUNT(*) FROM api_keys`).Scan(&keyCount); err != nil {
			return err
		}
		if keyCount != 1 {
			t.Errorf("api_keys without WHERE: expected 1 row for Org A, got %d", keyCount)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("WithTenantTx read isolation check failed: %v", err)
	}

	// 5. Cross-tenant INSERT in its own tenant tx must be rejected by RLS WITH CHECK (SQLSTATE 42501)
	// and cleanly rolled back by WithTenantTx.
	insertErr := tenant.WithTenantTx(ctxA, sharedEnv.appPool, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(
			ctxA,
			`INSERT INTO repositories (org_id, github_full_name) VALUES ($1, $2)`,
			orgB.ID, "evil/injected-into-org-b",
		)
		return execErr
	})
	if insertErr == nil {
		t.Fatalf("expected cross-tenant INSERT into org B to fail RLS WITH CHECK, but succeeded")
	}
	var pgErr *pgconn.PgError
	if !errors.As(insertErr, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("expected SQLSTATE 42501 (insufficient_privilege / RLS violation), got %v", insertErr)
	}
}

func TestRLS_FailClosed_WithoutTenantContext(t *testing.T) {
	org := seedOrg(t, "failclosed")
	_ = seedRepo(t, org.ID, "failclosed/app")

	// 1. Go helper MUST reject missing TenantContext before touching DB.
	err := tenant.WithTenantTx(context.Background(), sharedEnv.appPool, func(tx pgx.Tx) error {
		t.Fatal("callback must never execute without TenantContext")
		return nil
	})
	if !errors.Is(err, tenant.ErrMissingTenantContext) {
		t.Fatalf("expected ErrMissingTenantContext, got %v", err)
	}

	// 2. Even if someone queries appPool directly without setting app.current_org_id,
	// Postgres RLS MUST fail closed and return 0 rows.
	var count int
	if err := sharedEnv.appPool.QueryRow(context.Background(), `SELECT COUNT(*) FROM repositories`).Scan(&count); err != nil {
		t.Fatalf("query repositories without tenant GUC: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 rows when app.current_org_id is unset, got %d", count)
	}
}

func TestRLS_SingleConnPool_NoTenantLeakAcrossTransactions(t *testing.T) {
	orgA := seedOrg(t, "pool-a")
	orgB := seedOrg(t, "pool-b")
	repoA := seedRepo(t, orgA.ID, "pool-a/repo")
	repoB := seedRepo(t, orgB.ID, "pool-b/repo")

	ctxA := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgA.ID,
		ActorID:   "actor-a",
		ActorType: tenant.ActorTypeCI,
	})
	ctxB := tenant.WithContext(context.Background(), tenant.Context{
		OrgID:     orgB.ID,
		ActorID:   "actor-b",
		ActorType: tenant.ActorTypeCI,
	})

	var pid1, pid2, pid3 int32

	// Tx 1: Org A sets transaction-local app.current_org_id on the single pooled connection.
	err := tenant.WithTenantTx(ctxA, sharedEnv.singleConnPool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctxA, `SELECT pg_backend_pid()`).Scan(&pid1); err != nil {
			return err
		}
		var gotRepo uuid.UUID
		if err := tx.QueryRow(ctxA, `SELECT id FROM repositories`).Scan(&gotRepo); err != nil {
			return err
		}
		if gotRepo != repoA {
			t.Errorf("tx1 expected repo %s, got %s", repoA, gotRepo)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tx1 failed: %v", err)
	}

	// Tx 2: Raw query on the EXACT SAME pooled connection without setting app.current_org_id.
	// If session-level SET had been used, this would leak Org A's rows!
	var leakedCount int
	err = sharedEnv.singleConnPool.QueryRow(
		context.Background(),
		`SELECT pg_backend_pid(), (SELECT COUNT(*) FROM repositories)`,
	).Scan(&pid2, &leakedCount)
	if err != nil {
		t.Fatalf("tx2 failed: %v", err)
	}
	if pid1 != pid2 {
		t.Fatalf("expected same Postgres backend PID across single-conn pool (pid1=%d pid2=%d)", pid1, pid2)
	}
	if leakedCount != 0 {
		t.Fatalf("CRITICAL TENANT LEAK: single-conn pool retained Org A context after tx commit (saw %d rows)", leakedCount)
	}

	// Tx 3: Org B reuses the same physical connection and sees ONLY Org B's repo.
	err = tenant.WithTenantTx(ctxB, sharedEnv.singleConnPool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctxB, `SELECT pg_backend_pid()`).Scan(&pid3); err != nil {
			return err
		}
		var gotRepo uuid.UUID
		if err := tx.QueryRow(ctxB, `SELECT id FROM repositories`).Scan(&gotRepo); err != nil {
			return err
		}
		if gotRepo != repoB {
			t.Errorf("tx3 expected repo %s, got %s", repoB, gotRepo)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tx3 failed: %v", err)
	}
	if pid1 != pid3 {
		t.Fatalf("expected same Postgres backend PID across tx1 and tx3 (pid1=%d pid3=%d)", pid1, pid3)
	}
}

func TestDBConstraint_AgentCannotHaveApproveScope(t *testing.T) {
	org := seedOrg(t, "agent-check")

	_, err := sharedEnv.adminPool.Exec(
		context.Background(),
		`INSERT INTO api_keys (org_id, name, key_prefix, key_hash, actor_type, scopes)
		 VALUES ($1, 'bad-agent', 'qtk_live_bad0000', $2, 'agent', $3)`,
		org.ID, "hash-"+uuid.NewString(), []string{"quarantine:propose", "quarantine:approve"},
	)
	if err == nil {
		t.Fatalf("INVARIANT VIOLATION: database allowed agent API key with quarantine:approve scope")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("expected check_violation (23514), got %v", err)
	}
}
