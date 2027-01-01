package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/seed"
)

const (
	defaultDevAppDSN       = "postgres://app_user:app_user_dev_password@127.0.0.1:5434/quarantine_platform?sslmode=disable"
	defaultDevMigrationDSN = "postgres://postgres:postgres_dev_password@127.0.0.1:5434/quarantine_platform?sslmode=disable"
	defaultDevMinIOURL     = "http://127.0.0.1:9000"
	defaultDevMinIOBucket  = "quarantine-artifacts"
	defaultDevMinIOKey     = "minioadmin"
	defaultDevMinIOSecret  = "minioadmin_dev_password"
)

func main() {
	var (
		profileFlag        = flag.String("profile", string(seed.ProfileFull), "Seed scenario profile: full | onboarding-empty | shadow-trial | high-debt")
		clerkOrgIDFlag     = flag.String("clerk-org-id", envOrDefault("SEED_CLERK_ORG_ID", seed.DefaultPrimaryClerkOrgID), "Primary Clerk external_auth_org_id to attach seeded data to")
		orgSlugFlag        = flag.String("org-slug", envOrDefault("SEED_ORG_SLUG", ""), "Optional primary organization slug (defaults from profile/org)")
		orgNameFlag        = flag.String("org-name", envOrDefault("SEED_ORG_NAME", ""), "Optional primary organization display name")
		secondaryOrgIDFlag = flag.String("secondary-clerk-org-id", envOrDefault("SEED_SECONDARY_CLERK_ORG_ID", seed.DefaultSecondaryClerkOrgID), "Isolated secondary Clerk external_auth_org_id for cross-tenant testing")
		secondarySlugFlag  = flag.String("secondary-org-slug", envOrDefault("SEED_SECONDARY_ORG_SLUG", seed.DefaultSecondaryOrgSlug), "Secondary organization slug")
		secondaryNameFlag  = flag.String("secondary-org-name", envOrDefault("SEED_SECONDARY_ORG_NAME", seed.DefaultSecondaryOrgName), "Secondary organization name")
		includeSecFlag     = flag.String("include-secondary", "auto", "Seed isolated secondary org: auto (true for full, false otherwise) | true | false")
		resetFlag          = flag.Bool("reset", false, "Purge targeted org(s) via MIGRATION_DATABASE_URL (loopback-only) before re-seeding as app_user")
		allowRemoteFlag    = flag.Bool("allow-remote", false, "Explicitly permit seeding a non-loopback DATABASE_URL (never applies to --reset)")
		printKeysFlag      = flag.Bool("print-keys", false, "Print newly minted plaintext dev API keys to stdout (redacted by default)")
		requireArtFlag     = flag.Bool("require-artifacts", false, "Fail if S3/MinIO artifact upload is unavailable instead of skipping gracefully")
		skipArtifactsFlag  = flag.Bool("skip-artifacts", false, "Skip uploading sample MinIO/S3 failure artifacts")
		jsonOutFlag        = flag.Bool("json", false, "Emit machine-readable JSON summary to stdout")
		timeoutFlag        = flag.Duration("timeout", 90*time.Second, "Overall command timeout")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	profile := seed.Profile(strings.TrimSpace(*profileFlag))
	if !seed.ValidProfile(profile) {
		fmt.Fprintf(os.Stderr, "error: invalid --profile %q (expected: full, onboarding-empty, shadow-trial, high-debt)\n", *profileFlag)
		os.Exit(2)
	}

	appDSN := envOrDefault("DATABASE_URL", defaultDevAppDSN)
	var pool *pgxpool.Pool
	var err error
	if *allowRemoteFlag {
		pool, err = pgxpool.New(ctx, appDSN)
	} else {
		cfg, cfgErr := seed.ParseLocalDevPoolConfig(appDSN)
		if cfgErr != nil {
			fmt.Fprintf(os.Stderr, "error: DATABASE_URL failed local-dev loopback check (pass --allow-remote to override): %v\n", cfgErr)
			os.Exit(1)
		}
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: connect DATABASE_URL: %v\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	migrationDSN := ""
	if *resetFlag {
		migrationDSN = envOrDefault("MIGRATION_DATABASE_URL", defaultDevMigrationDSN)
		if err := seed.ValidateLocalDevResetDSN(migrationDSN); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}

	// Hard Invariant #2 check upfront.
	if err := seed.VerifyNonSuperuserPool(ctx, pool); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	includeSecondary := profile == seed.ProfileFull
	switch strings.ToLower(strings.TrimSpace(*includeSecFlag)) {
	case "true", "1", "yes":
		includeSecondary = true
	case "false", "0", "no":
		includeSecondary = false
	case "auto", "":
	default:
		fmt.Fprintf(os.Stderr, "error: invalid --include-secondary %q (expected auto|true|false)\n", *includeSecFlag)
		os.Exit(2)
	}

	var presigner artifacts.Presigner = artifacts.UnconfiguredPresigner{}
	if !*skipArtifactsFlag {
		p, err := buildSeederPresigner()
		if err != nil {
			if *requireArtFlag {
				fmt.Fprintf(os.Stderr, "error: configure S3/MinIO artifact presigner: %v\n", err)
				os.Exit(1)
			}
			logger.Warn("artifact presigner unavailable; continuing without S3/MinIO uploads", "error", err)
		} else {
			presigner = p
		}
	}

	var cipher secrets.Cipher = secrets.UnconfiguredCipher{}
	if rawKey := strings.TrimSpace(os.Getenv("INTEGRATION_ENCRYPTION_KEY")); rawKey != "" {
		c, err := secrets.NewAESGCMCipherFromString(rawKey, strings.TrimSpace(os.Getenv("INTEGRATION_ENCRYPTION_KEY_VERSION")))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid INTEGRATION_ENCRYPTION_KEY: %v\n", err)
			os.Exit(1)
		}
		cipher = c
	}

	res, err := seed.Run(ctx, seed.Options{
		AppPool:             pool,
		MigrationDSN:        migrationDSN,
		Profile:             profile,
		PrimaryClerkOrgID:   strings.TrimSpace(*clerkOrgIDFlag),
		PrimaryOrgSlug:      strings.TrimSpace(*orgSlugFlag),
		PrimaryOrgName:      strings.TrimSpace(*orgNameFlag),
		SecondaryClerkOrgID: strings.TrimSpace(*secondaryOrgIDFlag),
		SecondaryOrgSlug:    strings.TrimSpace(*secondarySlugFlag),
		SecondaryOrgName:    strings.TrimSpace(*secondaryNameFlag),
		IncludeSecondary:    includeSecondary,
		ArtifactPresigner:   presigner,
		RequireArtifacts:    *requireArtFlag,
		IntegrationCipher:   cipher,
		Reset:               *resetFlag,
		Logger:              logger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: seed failed: %v\n", err)
		os.Exit(1)
	}

	if !*printKeysFlag {
		redactSummaryKeys(&res.Primary)
		if res.Secondary != nil {
			redactSummaryKeys(res.Secondary)
		}
	}

	if *jsonOutFlag {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(os.Stderr, "error: encode json summary: %v\n", err)
			os.Exit(1)
		}
		return
	}

	printSummary(res, *skipArtifactsFlag, *printKeysFlag)
}

func redactSummaryKeys(s *seed.OrgSummary) {
	if s == nil || len(s.APIKeysCreated) == 0 {
		return
	}
	redacted := make(map[string]string, len(s.APIKeysCreated))
	for name, key := range s.APIKeysCreated {
		if len(key) > 16 {
			redacted[name] = key[:16] + "... (redacted; pass --print-keys to reveal)"
		} else {
			redacted[name] = "(redacted; pass --print-keys to reveal)"
		}
	}
	s.APIKeysCreated = redacted
}

func buildSeederPresigner() (artifacts.Presigner, error) {
	endpoint := strings.TrimSpace(os.Getenv("ARTIFACT_S3_ENDPOINT"))
	bucket := strings.TrimSpace(os.Getenv("ARTIFACT_S3_BUCKET"))
	accessKey := strings.TrimSpace(os.Getenv("ARTIFACT_S3_ACCESS_KEY_ID"))
	secretKey := strings.TrimSpace(os.Getenv("ARTIFACT_S3_SECRET_ACCESS_KEY"))
	region := envOrDefault("ARTIFACT_S3_REGION", "us-east-1")
	forcePathStyle := !strings.EqualFold(strings.TrimSpace(os.Getenv("ARTIFACT_S3_FORCE_PATH_STYLE")), "false")
	allowLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("ARTIFACT_S3_ALLOW_INSECURE_LOOPBACK")), "true")

	// Default seamlessly to local Docker Compose MinIO when env vars are omitted.
	if endpoint == "" && bucket == "" {
		endpoint = defaultDevMinIOURL
		bucket = defaultDevMinIOBucket
		accessKey = defaultDevMinIOKey
		secretKey = defaultDevMinIOSecret
		forcePathStyle = true
		allowLoopback = true
	}

	return artifacts.NewS3Presigner(artifacts.S3Config{
		Endpoint:              endpoint,
		PublicEndpoint:        strings.TrimSpace(os.Getenv("ARTIFACT_S3_PUBLIC_ENDPOINT")),
		Bucket:                bucket,
		Region:                region,
		AccessKeyID:           accessKey,
		SecretAccessKey:       secretKey,
		SessionToken:          strings.TrimSpace(os.Getenv("ARTIFACT_S3_SESSION_TOKEN")),
		ForcePathStyle:        forcePathStyle,
		AllowInsecureLoopback: allowLoopback,
	})
}

func printSummary(res seed.Result, skippedArtifacts, printedKeys bool) {
	fmt.Printf("\nQuarantine Platform Local Dev Seed Complete (profile=%s)\n", res.Profile)
	fmt.Println(strings.Repeat("-", 64))
	printOrgSummary("Primary Org", res.Primary, printedKeys)
	if res.Secondary != nil {
		printOrgSummary("Secondary Org (Isolated)", *res.Secondary, printedKeys)
	}
	if !skippedArtifacts && res.Profile == seed.ProfileFull && res.Primary.ArtifactsAttached == 0 {
		fmt.Println("\nTip: MinIO was not reachable for sample artifacts (screenshot.png, error-context.md, trace.zip).")
		fmt.Println("     Run 'make up-storage && make seed-reset' to enable inline Drift Workbench previews.")
	}
}

func printOrgSummary(label string, s seed.OrgSummary, printedKeys bool) {
	fmt.Printf("%s: %s (%s)\n", label, s.Name, s.ExternalAuthOrgID)
	fmt.Printf("  org_id:        %s\n", s.OrgID)
	fmt.Printf("  repos/specs:   %d repos, %d specs\n", s.RepoCount, s.SpecCount)
	if len(s.StatesPresent) > 0 {
		keys := make([]string, 0, len(s.StatesPresent))
		for k := range s.StatesPresent {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, s.StatesPresent[k]))
		}
		fmt.Printf("  states (%d):    %s\n", len(keys), strings.Join(parts, ", "))
	}
	fmt.Printf("  triage/finops: %d open approvals, %d open drifts, %d waste alerts, %d L3 feedback, %d attached artifacts (%d uploaded)\n",
		s.OpenApprovals, s.OpenDrifts, s.WasteAlerts, s.FeedbackCount, s.ArtifactsAttached, s.ArtifactsUploaded)
	if len(s.APIKeysCreated) > 0 {
		if printedKeys {
			fmt.Println("  dev api keys (created once — plaintext):")
		} else {
			fmt.Println("  dev api keys (created once):")
		}
		names := make([]string, 0, len(s.APIKeysCreated))
		for name := range s.APIKeysCreated {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Printf("    %s: %s\n", name, s.APIKeysCreated[name])
		}
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
