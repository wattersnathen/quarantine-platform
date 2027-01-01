package seed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
)

// Profile selects the seeded local-dev scenario.
type Profile string

const (
	ProfileFull            Profile = "full"
	ProfileOnboardingEmpty Profile = "onboarding-empty"
	ProfileShadowTrial     Profile = "shadow-trial"
	ProfileHighDebt        Profile = "high-debt"

	DefaultPrimaryClerkOrgID   = "org_local_acme"
	DefaultPrimaryOrgSlug      = "acme-engineering"
	DefaultPrimaryOrgName      = "Acme Engineering"
	DefaultSecondaryClerkOrgID = "org_local_globex"
	DefaultSecondaryOrgSlug    = "globex-corp"
	DefaultSecondaryOrgName    = "Globex Corp"
)

// Options configures an idempotent local-dev seed (and optional scoped local-dev reset).
type Options struct {
	// AppPool MUST connect as non-superuser app_user (NOBYPASSRLS, FORCE RLS enforced).
	AppPool *pgxpool.Pool

	// MigrationDSN is used ONLY when Reset is true to purge append-only ledger rows for
	// the explicitly targeted org(s) in local dev. Must pass ValidateLocalDevResetDSN.
	MigrationDSN string

	Profile Profile

	PrimaryClerkOrgID string
	PrimaryOrgSlug    string
	PrimaryOrgName    string

	SecondaryClerkOrgID string
	SecondaryOrgSlug    string
	SecondaryOrgName    string
	IncludeSecondary    bool

	// Optional S3/MinIO presigner for uploading realistic screenshot/error-context.md/trace.zip artifacts.
	ArtifactPresigner  artifacts.Presigner
	ArtifactHTTPClient *http.Client
	RequireArtifacts   bool

	// Optional AES-256-GCM cipher for seeding sample encrypted outbound agent webhooks.
	IntegrationCipher secrets.Cipher

	// Reset wipes ONLY the targeted org(s) via MigrationDSN before re-seeding as app_user.
	Reset bool

	// Now optionally overrides the clock for deterministic timestamps.
	Now func() time.Time

	Logger *slog.Logger
}

// OrgSummary describes the final seeded state of a single organization.
type OrgSummary struct {
	OrgID             uuid.UUID         `json:"org_id"`
	ExternalAuthOrgID string            `json:"external_auth_org_id"`
	Slug              string            `json:"slug"`
	Name              string            `json:"name"`
	RepoCount         int               `json:"repo_count"`
	SpecCount         int               `json:"spec_count"`
	StatesPresent     map[string]int    `json:"states_present"`
	OpenApprovals     int               `json:"open_approvals"`
	OpenDrifts        int               `json:"open_drifts"`
	WasteAlerts       int               `json:"waste_alerts"`
	FeedbackCount     int               `json:"feedback_count"`
	ArtifactsUploaded int               `json:"artifacts_uploaded"`
	ArtifactsAttached int               `json:"artifacts_attached"`
	APIKeysCreated    map[string]string `json:"api_keys_created,omitempty"`
}

// Result summarizes the completed seed run.
type Result struct {
	Profile   Profile     `json:"profile"`
	Primary   OrgSummary  `json:"primary"`
	Secondary *OrgSummary `json:"secondary,omitempty"`
}

// ValidProfile reports whether p is a supported scenario profile.
func ValidProfile(p Profile) bool {
	switch p {
	case ProfileFull, ProfileOnboardingEmpty, ProfileShadowTrial, ProfileHighDebt:
		return true
	default:
		return false
	}
}

// VerifyNonSuperuserPool enforces Invariant #2: refuses to run seed writes against a
// superuser or BYPASSRLS database connection.
func VerifyNonSuperuserPool(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("app_user database pool is required")
	}
	var isSuper, bypassRLS bool
	if err := pool.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user`).Scan(&isSuper, &bypassRLS); err != nil {
		return fmt.Errorf("verify database role privileges: %w", err)
	}
	if isSuper || bypassRLS {
		return fmt.Errorf("refusing to seed: database role MUST NOT be superuser or have BYPASSRLS (rolsuper=%v, rolbypassrls=%v)", isSuper, bypassRLS)
	}
	return nil
}

func isStrictLoopbackHost(rawHost string) bool {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" || strings.HasPrefix(h, "/") {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ParseLocalDevPoolConfig parses rawDSN using pgxpool.ParseConfig (eliminating net/url vs
// libpq parser differentials), rejects query-level host/service overrides (?host=, ?hostaddr=,
// ?service=, ?servicefile=), verifies the primary host AND every fallback host are strictly
// loopback, and installs a loopback-verifying DialFunc so DNS rebinding cannot reach remote hosts.
func ParseLocalDevPoolConfig(rawDSN string) (*pgxpool.Config, error) {
	trimmed := strings.TrimSpace(rawDSN)
	if trimmed == "" {
		return nil, errors.New("local-dev database DSN is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse database DSN: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "postgres" && scheme != "postgresql" {
		return nil, fmt.Errorf("unsupported database DSN scheme %q (expected postgres/postgresql)", u.Scheme)
	}
	if !isStrictLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("refusing non-loopback database host %q (only localhost, 127.0.0.1, or ::1 are permitted)", u.Hostname())
	}

	// Reject libpq query parameters that override host/address/service resolution.
	for k := range u.Query() {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host", "hostaddr", "service", "servicefile":
			return nil, fmt.Errorf("refusing database DSN with disallowed query override parameter %q", k)
		}
	}

	cfg, err := pgxpool.ParseConfig(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse pgxpool config: %w", err)
	}
	if !isStrictLoopbackHost(cfg.ConnConfig.Host) {
		return nil, fmt.Errorf("refusing non-loopback resolved pgx host %q", cfg.ConnConfig.Host)
	}
	for _, fb := range cfg.ConnConfig.Fallbacks {
		if !isStrictLoopbackHost(fb.Host) {
			return nil, fmt.Errorf("refusing non-loopback fallback host %q", fb.Host)
		}
	}

	// Defense-in-depth dial-time loopback enforcement (prevents DNS rebinding on localhost).
	baseDialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if !isStrictLoopbackHost(host) {
			return nil, fmt.Errorf("refusing dial to non-loopback host %q", host)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, ipAddr := range ips {
			if !ipAddr.IP.IsLoopback() {
				return nil, fmt.Errorf("refusing dial to host %q resolving to non-loopback IP %s", host, ipAddr.IP.String())
			}
		}
		for _, ipAddr := range ips {
			conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			err = dialErr
		}
		return nil, err
	}

	return cfg, nil
}

// ValidateLocalDevResetDSN enforces a strict loopback-only host check (with pgxpool.ParseConfig
// parity) before permitting destructive local-dev reset operations.
func ValidateLocalDevResetDSN(rawDSN string) error {
	if strings.TrimSpace(rawDSN) == "" {
		return errors.New("MIGRATION_DATABASE_URL is required for --reset")
	}
	_, err := ParseLocalDevPoolConfig(rawDSN)
	return err
}

func hardenArtifactHTTPClient(caller *http.Client) *http.Client {
	if caller == nil {
		return defaultArtifactUploadHTTPClient()
	}
	cloned := *caller
	if cloned.Timeout <= 0 {
		cloned.Timeout = 10 * time.Second
	}
	// Always block redirects before attaching presigned SigV4 URLs/headers (Invariant #23).
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// Run executes the requested local-dev seed profile idempotently as non-superuser app_user.
func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.Profile == "" {
		opts.Profile = ProfileFull
	}
	if !ValidProfile(opts.Profile) {
		return Result{}, fmt.Errorf("invalid seed profile %q (expected: full, onboarding-empty, shadow-trial, high-debt)", opts.Profile)
	}
	if err := VerifyNonSuperuserPool(ctx, opts.AppPool); err != nil {
		return Result{}, err
	}

	// Validate MigrationDSN upfront BEFORE mutating organizations via auth_resolve_external_org.
	var resetPoolCfg *pgxpool.Config
	if opts.Reset {
		if strings.TrimSpace(opts.MigrationDSN) == "" {
			return Result{}, errors.New("MIGRATION_DATABASE_URL is required for --reset")
		}
		cfg, err := ParseLocalDevPoolConfig(opts.MigrationDSN)
		if err != nil {
			return Result{}, err
		}
		resetPoolCfg = cfg
	}

	if strings.TrimSpace(opts.PrimaryClerkOrgID) == "" {
		opts.PrimaryClerkOrgID = DefaultPrimaryClerkOrgID
	}
	if strings.TrimSpace(opts.PrimaryOrgSlug) == "" {
		opts.PrimaryOrgSlug = DefaultPrimaryOrgSlug
	}
	if strings.TrimSpace(opts.PrimaryOrgName) == "" {
		opts.PrimaryOrgName = DefaultPrimaryOrgName
	}
	if strings.TrimSpace(opts.SecondaryClerkOrgID) == "" {
		opts.SecondaryClerkOrgID = DefaultSecondaryClerkOrgID
	}
	if strings.TrimSpace(opts.SecondaryOrgSlug) == "" {
		opts.SecondaryOrgSlug = DefaultSecondaryOrgSlug
	}
	if strings.TrimSpace(opts.SecondaryOrgName) == "" {
		opts.SecondaryOrgName = DefaultSecondaryOrgName
	}
	if opts.IncludeSecondary && strings.EqualFold(strings.TrimSpace(opts.PrimaryClerkOrgID), strings.TrimSpace(opts.SecondaryClerkOrgID)) {
		return Result{}, errors.New("primary and secondary clerk org IDs must be distinct")
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	opts.ArtifactHTTPClient = hardenArtifactHTTPClient(opts.ArtifactHTTPClient)
	if opts.RequireArtifacts && artifacts.IsUnconfigured(opts.ArtifactPresigner) {
		return Result{}, errors.New("artifact upload required (--require-artifacts) but S3/MinIO artifact presigner is not configured")
	}

	// Step 1: Resolve (or idempotently provision) target org UUID(s) via auth_resolve_external_org as app_user.
	primaryOrgID, err := resolveExternalOrg(ctx, opts.AppPool, opts.PrimaryClerkOrgID, opts.PrimaryOrgSlug, opts.PrimaryOrgName)
	if err != nil {
		return Result{}, fmt.Errorf("resolve primary org %q: %w", opts.PrimaryClerkOrgID, err)
	}

	var secondaryOrgID uuid.UUID
	if opts.IncludeSecondary {
		secondaryOrgID, err = resolveExternalOrg(ctx, opts.AppPool, opts.SecondaryClerkOrgID, opts.SecondaryOrgSlug, opts.SecondaryOrgName)
		if err != nil {
			return Result{}, fmt.Errorf("resolve secondary org %q: %w", opts.SecondaryClerkOrgID, err)
		}
	}

	// Step 2: Optional scoped local-dev reset ONLY for the explicitly resolved target org UUID(s).
	if opts.Reset {
		targetIDs := []uuid.UUID{primaryOrgID}
		if opts.IncludeSecondary && secondaryOrgID != uuid.Nil {
			targetIDs = append(targetIDs, secondaryOrgID)
		}
		if err := resetTargetOrgs(ctx, resetPoolCfg, targetIDs); err != nil {
			return Result{}, err
		}
	}

	// Step 3: Seed primary org strictly as non-superuser app_user inside tenant.WithTenantTx.
	primarySummary, err := seedPrimaryOrg(ctx, opts, primaryOrgID)
	if err != nil {
		return Result{}, err
	}

	out := Result{
		Profile: opts.Profile,
		Primary: primarySummary,
	}

	// Step 4: Optionally seed isolated secondary org for cross-tenant verification.
	if opts.IncludeSecondary && secondaryOrgID != uuid.Nil {
		secSummary, err := seedSecondaryOrg(ctx, opts, secondaryOrgID)
		if err != nil {
			return Result{}, err
		}
		out.Secondary = &secSummary
	}

	return out, nil
}

func resolveExternalOrg(ctx context.Context, pool *pgxpool.Pool, externalID, slug, name string) (uuid.UUID, error) {
	q := sqlcdb.New(pool)
	orgID, err := q.ResolveExternalOrg(ctx, sqlcdb.ResolveExternalOrgParams{
		ExternalOrgID: strings.TrimSpace(externalID),
		OrgSlug:       strings.TrimSpace(slug),
		OrgName:       strings.TrimSpace(name),
	})
	if err != nil {
		return uuid.Nil, err
	}
	if orgID == uuid.Nil {
		return uuid.Nil, errors.New("auth_resolve_external_org returned nil UUID")
	}
	return orgID, nil
}

// resetTargetOrgs deletes all tenant rows belonging strictly to targetOrgIDs inside a single
// transaction on the loopback-verified migration connection, leaving every other org untouched.
func resetTargetOrgs(ctx context.Context, poolCfg *pgxpool.Config, targetOrgIDs []uuid.UUID) error {
	if poolCfg == nil {
		return errors.New("validated local-dev migration pool config is required for --reset")
	}
	if len(targetOrgIDs) == 0 {
		return nil
	}

	adminPool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect migration database for reset: %w", err)
	}
	defer adminPool.Close()

	tx, err := adminPool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin reset tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Verify DATABASE_URL and MIGRATION_DATABASE_URL point to the same database by confirming
	// every resolved target organization exists in this reset database before deleting anything.
	var foundOrgs int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM organizations WHERE id = ANY($1)`, targetOrgIDs).Scan(&foundOrgs); err != nil {
		return fmt.Errorf("verify reset target organizations: %w", err)
	}
	if foundOrgs != len(targetOrgIDs) {
		return fmt.Errorf(
			"refusing --reset: found %d of %d target organization(s) in MIGRATION_DATABASE_URL (DATABASE_URL and MIGRATION_DATABASE_URL may point to different databases)",
			foundOrgs, len(targetOrgIDs),
		)
	}

	// Break nullable bidirectional FK cycle (quarantine_records.llm_usage_event_id <-> llm_usage_events.quarantine_record_id)
	// before deleting rows in leaf-to-root order.
	if _, err := tx.Exec(ctx, `UPDATE quarantine_records SET llm_usage_event_id = NULL WHERE org_id = ANY($1) AND llm_usage_event_id IS NOT NULL`, targetOrgIDs); err != nil {
		return fmt.Errorf("reset clear quarantine_records.llm_usage_event_id: %w", err)
	}

	// Delete child tables in strict FK-safe leaf-to-root order, scoped strictly by org_id = ANY($1).
	deleteTables := []string{
		"llm_human_feedback",
		"ai_waste_alerts",
		"analytics_daily_ai_metrics",
		"mcp_tool_invocations",
		"drift_incidents",
		"agent_scoped_tokens",
		"agent_webhook_deliveries",
		"agent_webhooks",
		"approval_requests",
		"external_tickets",
		"processed_webhook_events",
		"integration_configs",
		"test_spec_renames",
		"analytics_daily_repo_metrics",
		"artifacts",
		"github_check_runs",
		"test_run_results",
		"test_runs",
		"rerun_jobs",
		"failure_signatures",
		"llm_usage_events",
		"quarantine_records",
		"quarantine_manifest_snapshots",
		"test_specs",
		"api_keys",
		"org_github_installations",
		"org_memberships",
		"repositories",
		"domain_events",
	}

	for _, tbl := range deleteTables {
		if _, err := tx.Exec(ctx, "DELETE FROM "+tbl+" WHERE org_id = ANY($1)", targetOrgIDs); err != nil {
			return fmt.Errorf("reset delete from %s: %w", tbl, err)
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE organizations SET plan_limits = '{}'::jsonb WHERE id = ANY($1)`, targetOrgIDs); err != nil {
		return fmt.Errorf("reset organization plan_limits: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit reset tx: %w", err)
	}
	return nil
}
