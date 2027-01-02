package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.yaml.in/yaml/v3"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
)

type readyzPayload struct {
	Status string `json:"status"`
	Checks struct {
		Database   string `json:"database"`
		Migrations string `json:"migrations"`
		Draining   bool   `json:"draining"`
	} `json:"checks"`
}

func TestSlice8B_Probes_LivenessReadinessAndInvariantGuards(t *testing.T) {
	draining := &atomic.Bool{}
	srv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.singleConnPool, httpapi.Config{
		ReadinessDrain:   draining,
		ReadinessTimeout: 2 * time.Second,
	}))
	defer srv.Close()

	// 1. /healthz GET & HEAD return 200 OK with Cache-Control: no-store.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, err := http.NewRequest(method, srv.URL+"/healthz", nil)
		if err != nil {
			t.Fatalf("new %s /healthz request: %v", method, err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s /healthz: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /healthz status = %d, want 200", method, resp.StatusCode)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s /healthz Cache-Control = %q, want no-store", method, got)
		}
	}

	// 2. /readyz GET & HEAD return 200 OK on migrated non-superuser app_user pool.
	resp, err := srv.Client().Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	var ready readyzPayload
	if err := json.NewDecoder(resp.Body).Decode(&ready); err != nil {
		resp.Body.Close()
		t.Fatalf("decode /readyz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status = %d, want 200 (%+v)", resp.StatusCode, ready)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET /readyz Cache-Control = %q, want no-store", got)
	}
	if ready.Status != "ready" || ready.Checks.Database != "ok" || ready.Checks.Migrations != "ok" || ready.Checks.Draining {
		t.Fatalf("unexpected /readyz payload: %+v", ready)
	}

	headReq, err := http.NewRequest(http.MethodHead, srv.URL+"/readyz", nil)
	if err != nil {
		t.Fatalf("new HEAD /readyz: %v", err)
	}
	headResp, err := srv.Client().Do(headReq)
	if err != nil {
		t.Fatalf("HEAD /readyz: %v", err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /readyz status = %d, want 200", headResp.StatusCode)
	}

	// 3. Cross-tenant RLS isolation on the single-connection pool remains intact across /readyz calls.
	orgA := seedOrg(t, "s8b-org-a")
	orgB := seedOrg(t, "s8b-org-b")
	seedRepo(t, orgA.ID, "org-a/service-a")
	repoB := seedRepo(t, orgB.ID, "org-b/service-b")
	_, keyA := seedAPIKey(t, orgA.ID, nil, "s8b-a", "user", []string{"repos:read"})
	_, keyB := seedAPIKey(t, orgB.ID, nil, "s8b-b", "user", []string{"repos:read"})

	// Interleave Org B read -> /readyz -> Org A read on singleConnPool.
	for _, tc := range []struct {
		name       string
		token      string
		path       string
		wantStatus int
	}{
		{"orgB reads own repo", keyB, "/api/v1/repos/" + repoB.String(), http.StatusOK},
		{"unauthenticated readyz", "", "/readyz", http.StatusOK},
		{"orgA cannot read orgB repo", keyA, "/api/v1/repos/" + repoB.String(), http.StatusNotFound},
	} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
		if err != nil {
			t.Fatalf("%s: new request: %v", tc.name, err)
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		r, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: do: %v", tc.name, err)
		}
		r.Body.Close()
		if r.StatusCode != tc.wantStatus {
			t.Fatalf("%s: status = %d, want %d", tc.name, r.StatusCode, tc.wantStatus)
		}
	}

	// 4. Graceful shutdown drain flips /readyz -> 503 while /healthz stays 200 OK.
	draining.Store(true)

	drainResp, err := srv.Client().Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz while draining: %v", err)
	}
	var drainBody readyzPayload
	if err := json.NewDecoder(drainResp.Body).Decode(&drainBody); err != nil {
		drainResp.Body.Close()
		t.Fatalf("decode draining /readyz: %v", err)
	}
	drainResp.Body.Close()
	if drainResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("draining /readyz status = %d, want 503", drainResp.StatusCode)
	}
	if drainBody.Status != "not_ready" || !drainBody.Checks.Draining {
		t.Fatalf("unexpected draining /readyz payload: %+v", drainBody)
	}

	liveResp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz while draining: %v", err)
	}
	liveResp.Body.Close()
	if liveResp.StatusCode != http.StatusOK {
		t.Fatalf("draining /healthz status = %d, want 200", liveResp.StatusCode)
	}

	// 5. Invariant #2 defense-in-depth: superuser pool fails /readyz closed with 503.
	adminSrv := httptest.NewServer(httpapi.NewRouterWithConfig(sharedEnv.adminPool, httpapi.Config{
		ReadinessTimeout: 2 * time.Second,
	}))
	defer adminSrv.Close()

	adminResp, err := adminSrv.Client().Get(adminSrv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz on superuser pool: %v", err)
	}
	var adminBody readyzPayload
	if err := json.NewDecoder(adminResp.Body).Decode(&adminBody); err != nil {
		adminResp.Body.Close()
		t.Fatalf("decode superuser /readyz: %v", err)
	}
	adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("superuser /readyz status = %d, want 503", adminResp.StatusCode)
	}
	if adminBody.Status != "not_ready" || adminBody.Checks.Database != "role_policy_violation" {
		t.Fatalf("unexpected superuser /readyz payload: %+v", adminBody)
	}

	// 6. Closed/unavailable DB pool fails /readyz closed with 503 without leaking DSN details.
	tempPool, err := pgxpool.New(context.Background(), sharedEnv.appDSN)
	if err != nil {
		t.Fatalf("open temp pool: %v", err)
	}
	tempPool.Close()

	downSrv := httptest.NewServer(httpapi.NewRouterWithConfig(tempPool, httpapi.Config{
		ReadinessTimeout: 1 * time.Second,
	}))
	defer downSrv.Close()

	downResp, err := downSrv.Client().Get(downSrv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz on closed pool: %v", err)
	}
	var downBody readyzPayload
	if err := json.NewDecoder(downResp.Body).Decode(&downBody); err != nil {
		downResp.Body.Close()
		t.Fatalf("decode closed-pool /readyz: %v", err)
	}
	downResp.Body.Close()
	if downResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("closed-pool /readyz status = %d, want 503", downResp.StatusCode)
	}
	if downBody.Status != "not_ready" || downBody.Checks.Database != "unavailable" {
		t.Fatalf("unexpected closed-pool /readyz payload: %+v", downBody)
	}
}

func TestSlice8B_Migrate_AdvisoryLockStatusAndRunnerCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Concurrent MigrateUp calls serialize cleanly via PostgreSQL session advisory lock.
	const concurrency = 3
	var wg sync.WaitGroup
	errCh := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- db.MigrateUp(ctx, sharedEnv.adminDSN)
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent MigrateUp failed: %v", err)
		}
	}

	// 2. MigrationStatus reports fully applied schema & River version.
	report, err := db.MigrationStatus(ctx, sharedEnv.adminDSN)
	if err != nil {
		t.Fatalf("MigrationStatus: %v", err)
	}
	if report.PendingCount != 0 {
		t.Fatalf("PendingCount = %d, want 0 (pending=%v)", report.PendingCount, report.PendingVersions)
	}
	if report.AppliedCount < 16 || report.CurrentVersion < 16 {
		t.Fatalf("unexpected goose report: %+v", report)
	}
	if report.RiverVersion <= 0 {
		t.Fatalf("RiverVersion = %d, want > 0", report.RiverVersion)
	}

	// 3. Build and execute the dedicated migration runner CLI (apps/api/cmd/migrate).
	repoRoot := findRepoRoot(t)
	migrateBin := filepath.Join(t.TempDir(), "quarantine-migrate")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", migrateBin, "./apps/api/cmd/migrate")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/migrate failed: %v\n%s", err, string(out))
	}

	// 3a. Refuses to fall back to DATABASE_URL when MIGRATION_DATABASE_URL is missing (Invariant #2).
	refuseCmd := exec.CommandContext(ctx, migrateBin, "up")
	refuseCmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"DATABASE_URL=" + sharedEnv.appDSN,
	}
	if out, err := refuseCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected migrate CLI to fail without MIGRATION_DATABASE_URL, got output: %s", string(out))
	}

	// 3b. `status --json` reports applied migrations cleanly.
	statusCmd := exec.CommandContext(ctx, migrateBin, "status", "--json")
	statusCmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"MIGRATION_DATABASE_URL=" + sharedEnv.adminDSN,
	}
	statusOut, err := statusCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("migrate status --json failed: %v\n%s", err, string(statusOut))
	}
	var cliReport db.MigrationReport
	if err := json.Unmarshal(statusOut, &cliReport); err != nil {
		t.Fatalf("unmarshal migrate status JSON (%s): %v", string(statusOut), err)
	}
	if cliReport.PendingCount != 0 || cliReport.CurrentVersion != report.CurrentVersion || cliReport.RiverVersion != report.RiverVersion {
		t.Fatalf("CLI report mismatch: got %+v want %+v", cliReport, report)
	}

	// 3c. `up` succeeds idempotently.
	upCmd := exec.CommandContext(ctx, migrateBin, "up")
	upCmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"MIGRATION_DATABASE_URL=" + sharedEnv.adminDSN,
	}
	if out, err := upCmd.CombinedOutput(); err != nil {
		t.Fatalf("migrate up failed: %v\n%s", err, string(out))
	}

	// 3d. Top-level --version, -v, --help, and -h dispatch directly (exit 0) without running migrations.
	for _, flagArg := range []string{"--version", "-v", "--help", "-h"} {
		flagCmd := exec.CommandContext(ctx, migrateBin, flagArg)
		flagCmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if out, err := flagCmd.CombinedOutput(); err != nil {
			t.Fatalf("migrate %s failed: %v\n%s", flagArg, err, string(out))
		}
	}

	// 4. MigrationStatus on a brand-new unmigrated database succeeds strictly read-only
	//    (does not crash on absent river.river_migration and does not create goose_db_version).
	freshDBName := "quarantine_fresh_status_test"
	if _, err := sharedEnv.adminPool.Exec(ctx, "CREATE DATABASE "+freshDBName); err != nil {
		t.Fatalf("create fresh test database: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _ = sharedEnv.adminPool.Exec(cleanCtx, "DROP DATABASE IF EXISTS "+freshDBName+" WITH (FORCE)")
	})
	freshURL, err := url.Parse(sharedEnv.adminDSN)
	if err != nil {
		t.Fatalf("parse adminDSN: %v", err)
	}
	freshURL.Path = "/" + freshDBName
	freshDSN := freshURL.String()

	freshReport, err := db.MigrationStatus(ctx, freshDSN)
	if err != nil {
		t.Fatalf("MigrationStatus on unmigrated DB failed: %v", err)
	}
	if freshReport.AppliedCount != 0 || freshReport.CurrentVersion != 0 || freshReport.RiverVersion != 0 {
		t.Fatalf("expected zero applied/river versions on fresh DB, got %+v", freshReport)
	}
	if freshReport.PendingCount < 16 || len(freshReport.PendingVersions) != freshReport.PendingCount {
		t.Fatalf("expected >=16 pending migrations on fresh DB, got %+v", freshReport)
	}

	freshPool, err := pgxpool.New(ctx, freshDSN)
	if err != nil {
		t.Fatalf("connect fresh DB: %v", err)
	}
	defer freshPool.Close()
	var gooseTableExists bool
	if err := freshPool.QueryRow(ctx, `SELECT to_regclass('public.goose_db_version') IS NOT NULL`).Scan(&gooseTableExists); err != nil {
		t.Fatalf("check goose_db_version on fresh DB: %v", err)
	}
	if gooseTableExists {
		t.Fatalf("MigrationStatus must be strictly read-only, but goose_db_version was created on fresh DB")
	}

	// 5. Partial-schema readiness test: when goose is behind LatestRequiredMigrationVersion
	//    (even though public.organizations and river.river_job exist), /readyz MUST return 503
	//    migrations="pending" under app_user, then flip to 200 once fully migrated.
	if err := db.MigrateUp(ctx, freshDSN); err != nil {
		t.Fatalf("MigrateUp on fresh DB: %v", err)
	}
	requiredVersion := db.LatestRequiredMigrationVersion()
	if requiredVersion < 16 {
		t.Fatalf("LatestRequiredMigrationVersion() = %d, want >= 16", requiredVersion)
	}
	if _, err := freshPool.Exec(ctx, `DELETE FROM public.goose_db_version WHERE version_id = $1`, requiredVersion); err != nil {
		t.Fatalf("simulate pending latest migration: %v", err)
	}

	freshAppURL, err := url.Parse(sharedEnv.appDSN)
	if err != nil {
		t.Fatalf("parse appDSN: %v", err)
	}
	freshAppURL.Path = "/" + freshDBName
	freshAppPool, err := pgxpool.New(ctx, freshAppURL.String())
	if err != nil {
		t.Fatalf("open fresh app_user pool: %v", err)
	}
	defer freshAppPool.Close()

	partialSrv := httptest.NewServer(httpapi.NewRouterWithConfig(freshAppPool, httpapi.Config{
		ReadinessTimeout: 2 * time.Second,
	}))
	defer partialSrv.Close()

	partialResp, err := partialSrv.Client().Get(partialSrv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz on partial schema: %v", err)
	}
	var partialBody readyzPayload
	if err := json.NewDecoder(partialResp.Body).Decode(&partialBody); err != nil {
		partialResp.Body.Close()
		t.Fatalf("decode partial /readyz: %v", err)
	}
	partialResp.Body.Close()
	if partialResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("partial-schema /readyz status = %d, want 503 (%+v)", partialResp.StatusCode, partialBody)
	}
	if partialBody.Checks.Database != "ok" || partialBody.Checks.Migrations != "pending" {
		t.Fatalf("unexpected partial-schema /readyz payload: %+v", partialBody)
	}

	// Restore the latest migration marker and confirm /readyz flips back to 200 ready.
	if _, err := freshPool.Exec(ctx, `INSERT INTO public.goose_db_version (version_id, is_applied) VALUES ($1, true)`, requiredVersion); err != nil {
		t.Fatalf("restore latest migration marker: %v", err)
	}
	restoredResp, err := partialSrv.Client().Get(partialSrv.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz on restored schema: %v", err)
	}
	restoredResp.Body.Close()
	if restoredResp.StatusCode != http.StatusOK {
		t.Fatalf("restored-schema /readyz status = %d, want 200", restoredResp.StatusCode)
	}
}

func TestSlice8B_OpenAPIContractValidation(t *testing.T) {
	repoRoot := findRepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(repoRoot, "pkg", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}

	version, _ := doc["openapi"].(string)
	if !strings.HasPrefix(version, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", version)
	}

	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("openapi.yaml missing paths object")
	}
	for _, requiredPath := range []string{
		"/healthz",
		"/readyz",
		"/api/v1/ingest/runs",
		"/api/v1/quarantines",
		"/api/v1/repos/{id}/quarantine-manifest",
		"/api/v1/repos/{id}/check-runs",
	} {
		if _, exists := paths[requiredPath]; !exists {
			t.Fatalf("openapi.yaml missing required path %q", requiredPath)
		}
	}

	// Verify every local JSON Pointer $ref resolves cleanly inside the document.
	var checkRefs func(v any)
	checkRefs = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
				parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
				var cur any = doc
				for _, p := range parts {
					p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
					m, ok := cur.(map[string]any)
					if !ok {
						t.Fatalf("dangling OpenAPI $ref %q (non-object at %q)", ref, p)
					}
					next, exists := m[p]
					if !exists {
						t.Fatalf("dangling OpenAPI $ref %q (missing key %q)", ref, p)
					}
					cur = next
				}
			}
			for _, child := range node {
				checkRefs(child)
			}
		case []any:
			for _, item := range node {
				checkRefs(item)
			}
		}
	}
	checkRefs(doc)
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate repository root containing go.mod")
		}
		dir = parent
	}
}
