package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
)

type testEnv struct {
	adminDSN string
	appDSN   string

	adminPool      *pgxpool.Pool
	appPool        *pgxpool.Pool
	singleConnPool *pgxpool.Pool

	server *httptest.Server
}

var sharedEnv *testEnv

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	adminPassword := randomHex(16)
	pgContainer, err := postgres.Run(
		ctx,
		"pgvector/pgvector:pg16",
		postgres.WithDatabase("quarantine_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword(adminPassword),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start postgres testcontainer: %v\n", err)
		os.Exit(1)
	}

	cleanup := func() {
		termCtx, termCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer termCancel()
		if sharedEnv != nil {
			if sharedEnv.server != nil {
				sharedEnv.server.Close()
			}
			if sharedEnv.singleConnPool != nil {
				sharedEnv.singleConnPool.Close()
			}
			if sharedEnv.appPool != nil {
				sharedEnv.appPool.Close()
			}
			if sharedEnv.adminPool != nil {
				sharedEnv.adminPool.Close()
			}
		}
		_ = testcontainers.TerminateContainer(pgContainer, testcontainers.StopContext(termCtx))
	}

	adminDSN, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to get connection string: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	if err := db.MigrateUp(ctx, adminDSN); err != nil {
		fmt.Fprintf(os.Stderr, "failed to run migrations: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create admin pool: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	// Production migrations intentionally create app_user as NOLOGIN (fail closed).
	// Provision an ephemeral random password for app_user inside this testcontainer.
	appUserPassword := randomHex(16)
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("ALTER ROLE app_user WITH LOGIN PASSWORD '%s'", appUserPassword)); err != nil {
		fmt.Fprintf(os.Stderr, "failed to provision ephemeral app_user login: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	appDSN, err := buildAppUserDSN(adminDSN, "app_user", appUserPassword)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to build app_user DSN: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create app_user pool: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	singleCfg, err := pgxpool.ParseConfig(appDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse single-conn config: %v\n", err)
		cleanup()
		os.Exit(1)
	}
	singleCfg.MaxConns = 1
	singleCfg.MinConns = 1
	singleConnPool, err := pgxpool.NewWithConfig(ctx, singleCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create single-conn app_user pool: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	qSvc := quarantine.NewService(appPool)
	insertOnlyRiver, err := quarantine.NewRiverClient(appPool, qSvc, nil, quarantine.RiverConfig{
		Schema:       db.RiverSchema,
		StartWorkers: false,
		TestOnly:     true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create insert-only river client: %v\n", err)
		cleanup()
		os.Exit(1)
	}
	qSvc.SetJobInserter(insertOnlyRiver)

	router := httpapi.NewRouterWithConfig(appPool, httpapi.Config{
		JobInserter: insertOnlyRiver,
	})
	server := httptest.NewServer(router)

	sharedEnv = &testEnv{
		adminDSN:       adminDSN,
		appDSN:         appDSN,
		adminPool:      adminPool,
		appPool:        appPool,
		singleConnPool: singleConnPool,
		server:         server,
	}

	code := m.Run()
	cleanup()
	os.Exit(code)
}

func buildAppUserDSN(adminDSN, user, password string) (string, error) {
	u, err := url.Parse(adminDSN)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword(user, password)
	return u.String(), nil
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand read failed: %v", err))
	}
	return hex.EncodeToString(buf)
}

type seededOrg struct {
	ID   uuid.UUID
	Slug string
	Name string
}

// seedOrg inserts an organization directly using the adminPool (test setup only).
func seedOrg(t *testing.T, prefix string) seededOrg {
	t.Helper()
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	slug := fmt.Sprintf("%s-%s", prefix, suffix)
	name := fmt.Sprintf("Org %s %s", prefix, suffix)

	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		ctx,
		`INSERT INTO organizations (slug, name) VALUES ($1, $2) RETURNING id`,
		slug, name,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed org %s: %v", slug, err)
	}
	return seededOrg{ID: id, Slug: slug, Name: name}
}

func seedMembership(t *testing.T, orgID uuid.UUID, externalUserID, role string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`INSERT INTO org_memberships (org_id, external_user_id, role) VALUES ($1, $2, $3) RETURNING id`,
		orgID, externalUserID, role,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed membership: %v", err)
	}
	return id
}

func seedRepo(t *testing.T, orgID uuid.UUID, fullName string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`INSERT INTO repositories (org_id, github_full_name) VALUES ($1, $2) RETURNING id`,
		orgID, fullName,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed repo %s: %v", fullName, err)
	}
	return id
}

func seedGitHubInstallation(t *testing.T, orgID uuid.UUID, installationID int64, accountLogin string, allowedRepos []string) {
	t.Helper()
	if allowedRepos == nil {
		allowedRepos = []string{}
	}
	_, err := sharedEnv.adminPool.Exec(
		context.Background(),
		`INSERT INTO org_github_installations (org_id, github_installation_id, github_account_login, allowed_repositories)
		 VALUES ($1, $2, $3, $4)`,
		orgID, installationID, accountLogin, allowedRepos,
	)
	if err != nil {
		t.Fatalf("seed github installation %d for %s: %v", installationID, accountLogin, err)
	}
}

func seedBoundRepoWithPolicy(t *testing.T, orgID uuid.UUID, installationID int64, fullName, policyJSON string) uuid.UUID {
	t.Helper()
	if policyJSON == "" {
		policyJSON = "{}"
	}
	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`INSERT INTO repositories (org_id, github_full_name, github_installation_id, policy_config)
		 VALUES ($1, $2, $3, $4::jsonb)
		 RETURNING id`,
		orgID, fullName, installationID, policyJSON,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed bound repo %s: %v", fullName, err)
	}
	return id
}

func seedAPIKey(t *testing.T, orgID uuid.UUID, repoID *uuid.UUID, name, actorType string, scopes []string) (uuid.UUID, string) {
	t.Helper()
	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		t.Fatalf("rand bytes: %v", err)
	}
	plaintext := "qtk_live_" + hex.EncodeToString(rawBytes)
	prefix := plaintext[:16]
	sum := sha256.Sum256([]byte(plaintext))
	keyHash := hex.EncodeToString(sum[:])

	var id uuid.UUID
	err := sharedEnv.adminPool.QueryRow(
		context.Background(),
		`INSERT INTO api_keys (org_id, repo_id, name, key_prefix, key_hash, actor_type, scopes)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING id`,
		orgID, repoID, name, prefix, keyHash, actorType, scopes,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seed api key: %v", err)
	}
	return id, plaintext
}

func doJSONRequest(t *testing.T, method, path, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, sharedEnv.server.URL+path, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := sharedEnv.server.Client().Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, respBytes
}
