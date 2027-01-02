package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/packages/qctl/runner"
)

var (
	version   = "dev"
	commit    = ""
	buildDate = ""
	prRefRe   = regexp.MustCompile(`^refs/pull/(\d+)/`)
)

func main() {
	if len(os.Args) < 2 {
		printRootUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "migrate-renames":
		os.Exit(migrateRenamesCmd(os.Args[2:]))
	case "version", "--version", "-v":
		if commit != "" || buildDate != "" {
			fmt.Printf("qctl %s (commit %s, built %s)\n", version, commit, buildDate)
		} else {
			fmt.Printf("qctl %s\n", version)
		}
		os.Exit(0)
	case "help", "--help", "-h":
		printRootUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "qctl: unknown subcommand %q\n\n", os.Args[1])
		printRootUsage()
		os.Exit(2)
	}
}

func printRootUsage() {
	fmt.Fprint(os.Stderr, `qctl — Zero-friction CI wrapper for the Quarantine Platform

Usage:
  qctl run [flags] -- <test command...>
  qctl migrate-renames [flags]
  qctl version

Examples:
  qctl run \
    --api-url https://api.quarantine.example \
    --api-key "$QUARANTINE_API_KEY" \
    --repo-id "$QUARANTINE_REPO_ID" \
    --report-format playwright-json \
    --report-path test-results/results.json \
    --suite web-e2e \
    -- npx playwright test --reporter=json
`)
}

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	apiURL := fs.String("api-url", envOrDefault("QUARANTINE_API_URL", ""), "Quarantine Platform API base URL (env: QUARANTINE_API_URL)")
	// Never embed live secrets into flag DefValue so --help / usage output never prints credentials.
	apiKey := fs.String("api-key", "", "Scoped CI API key (env: QUARANTINE_API_KEY)")
	repoIDStr := fs.String("repo-id", envOrDefault("QUARANTINE_REPO_ID", ""), "Repository UUID (env: QUARANTINE_REPO_ID)")
	reportFormat := fs.String("report-format", envOrDefault("QUARANTINE_REPORT_FORMAT", "playwright-json"), "Report format: playwright-json | junit | ctrf | go-test-json | xcresult | rspec-json | trx | rust-nextest | cargo-test-json")
	reportPath := fs.String("report-path", envOrDefault("QUARANTINE_REPORT_PATH", ""), "Path to test runner report file")
	suite := fs.String("suite", envOrDefault("QUARANTINE_SUITE", runner.DefaultSuite), "Logical test suite name")
	runType := fs.String("run-type", envOrDefault("QUARANTINE_RUN_TYPE", runner.DefaultRunType), "Run type: ci | quarantine_rerun | burn_in | diagnose")
	rerunJobIDStr := fs.String("rerun-job-id", envOrDefault("QUARANTINE_RERUN_JOB_ID", ""), "Optional originating rerun_jobs UUID for HEARTBEAT/BURN_IN/DIAGNOSE runs")
	rerunExecKey := fs.String("rerun-execution-key", envOrDefault("QUARANTINE_RERUN_EXECUTION_KEY", ""), "Unique shard/execution idempotency key (required when --rerun-job-id is set)")
	branch := fs.String("branch", detectBranch(), "Git branch name (auto-detected in GitHub Actions)")
	commitSHA := fs.String("commit-sha", envOrDefault("QUARANTINE_COMMIT_SHA", os.Getenv("GITHUB_SHA")), "Git commit SHA (auto-detected in GitHub Actions)")
	prNumberStr := fs.String("pr-number", detectPRNumber(), "Pull request number (auto-detected in GitHub Actions)")
	githubRunID := fs.String("github-run-id", envOrDefault("QUARANTINE_GITHUB_RUN_ID", os.Getenv("GITHUB_RUN_ID")), "GitHub Actions run ID")
	skipManifest := fs.Bool("skip-manifest", envBoolOrDefault("QUARANTINE_SKIP_MANIFEST", true), "Fetch server-issued skip manifest pre-run for discovery-time exclusion")
	failOnClientErr := fs.Bool("fail-on-client-error", envBoolOrDefault("QUARANTINE_FAIL_ON_CLIENT_ERROR", false), "Fail closed (exit non-zero) on HTTP 4xx ingest refusal instead of failing open")
	apiTimeout := fs.Duration("api-timeout", envDurationOrDefault("QUARANTINE_API_TIMEOUT", runner.DefaultAPITimeout), "Strict timeout for platform API requests before failing open")

	stepSummaryPath := fs.String("step-summary-path", os.Getenv("GITHUB_STEP_SUMMARY"), "Optional path to append Markdown summary (default: $GITHUB_STEP_SUMMARY)")
	ghOutputPath := fs.String("github-output-path", os.Getenv("GITHUB_OUTPUT"), "Optional path to append GitHub Action outputs (default: $GITHUB_OUTPUT)")

	ghChecksEnabled := fs.Bool("github-checks", envBoolOrDefault("QUARANTINE_GITHUB_CHECKS", false), "Publish GitHub Check Run with blocking annotations and collapsed masked flakes")
	ghToken := fs.String("github-token", "", "GitHub App installation token or GITHUB_TOKEN for Check Runs (env: QUARANTINE_GITHUB_TOKEN / GITHUB_TOKEN)")
	ghRepo := fs.String("github-repo", envOrDefault("QUARANTINE_GITHUB_REPO", os.Getenv("GITHUB_REPOSITORY")), "GitHub repository in owner/repo format")
	ghHeadSHA := fs.String("github-head-sha", envOrDefault("QUARANTINE_GITHUB_HEAD_SHA", ""), "Optional commit SHA for GitHub Check Run attachment (defaults to --commit-sha; env: QUARANTINE_GITHUB_HEAD_SHA)")
	ghAPIURL := fs.String("github-api-url", envOrDefault("GITHUB_API_URL", runner.DefaultGitHubAPIURL), "GitHub REST API base URL")
	ghCheckName := fs.String("github-check-name", envOrDefault("QUARANTINE_GITHUB_CHECK_NAME", runner.DefaultCheckName), "GitHub Check Run name")
	dashboardURL := fs.String("dashboard-url", envOrDefault("QUARANTINE_DASHBOARD_URL", ""), "Optional Quarantine Platform Web UI base URL for deep links")
	commandStr := fs.String("command", envOrDefault("QUARANTINE_COMMAND", ""), "Test command string (alternative to positional args after --)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	resolvedAPIKey := strings.TrimSpace(*apiKey)
	if resolvedAPIKey == "" {
		resolvedAPIKey = envOrDefault("QUARANTINE_API_KEY", "")
	}
	resolvedGHToken := strings.TrimSpace(*ghToken)
	if resolvedGHToken == "" {
		resolvedGHToken = envOrDefault("QUARANTINE_GITHUB_TOKEN", os.Getenv("GITHUB_TOKEN"))
	}

	command := fs.Args()
	if len(command) > 0 && command[0] == "--" {
		command = command[1:]
	}
	if len(command) == 0 && strings.TrimSpace(*commandStr) != "" {
		parsed, err := runner.SplitCommandLine(*commandStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "qctl run: invalid --command: %v\n", err)
			return 2
		}
		command = parsed
	}
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "qctl run: missing test command (pass via --command or after --)")
		fs.Usage()
		return 2
	}

	repoID, err := uuid.Parse(strings.TrimSpace(*repoIDStr))
	if err != nil {
		fmt.Fprintf(os.Stderr, "qctl run: invalid --repo-id %q: %v\n", *repoIDStr, err)
		return 2
	}

	var prNum *int32
	if trimmed := strings.TrimSpace(*prNumberStr); trimmed != "" {
		n, err := strconv.ParseInt(trimmed, 10, 32)
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "qctl run: invalid --pr-number %q\n", trimmed)
			return 2
		}
		v := int32(n)
		prNum = &v
	}

	var rerunJobID *uuid.UUID
	if trimmed := strings.TrimSpace(*rerunJobIDStr); trimmed != "" {
		parsed, err := uuid.Parse(trimmed)
		if err != nil {
			fmt.Fprintf(os.Stderr, "qctl run: invalid --rerun-job-id %q: %v\n", trimmed, err)
			return 2
		}
		rerunJobID = &parsed
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	resolvedGHHeadSHA := strings.TrimSpace(*ghHeadSHA)
	if resolvedGHHeadSHA == "" {
		resolvedGHHeadSHA = *commitSHA
	}

	outcome, err := runner.Execute(ctx, runner.Config{
		APIURL:            *apiURL,
		APIKey:            resolvedAPIKey,
		RepoID:            repoID,
		ReportFormat:      *reportFormat,
		ReportPath:        *reportPath,
		Suite:             *suite,
		RunType:           *runType,
		RerunJobID:        rerunJobID,
		RerunExecutionKey: strings.TrimSpace(*rerunExecKey),
		Branch:            *branch,
		CommitSHA:         *commitSHA,
		PRNumber:          prNum,
		GithubRunID:       *githubRunID,
		SkipManifest:      *skipManifest,
		FailOnClientError: *failOnClientErr,
		APITimeout:        *apiTimeout,
		Command:           command,
		Stdout:            os.Stdout,
		Stderr:            os.Stderr,
		StepSummaryPath:   *stepSummaryPath,
		GitHubOutputPath:  *ghOutputPath,
		GitHubChecks: runner.GitHubChecksConfig{
			Enabled:      *ghChecksEnabled,
			APIURL:       *ghAPIURL,
			Token:        resolvedGHToken,
			Repository:   *ghRepo,
			HeadSHA:      resolvedGHHeadSHA,
			CheckName:    *ghCheckName,
			DashboardURL: *dashboardURL,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "qctl run: %v\n", err)
		return 1
	}
	return outcome.ExitCode
}

func migrateRenamesCmd(args []string) int {
	fs := flag.NewFlagSet("migrate-renames", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	apiURL := fs.String("api-url", envOrDefault("QUARANTINE_API_URL", ""), "Quarantine Platform API base URL (env: QUARANTINE_API_URL)")
	apiKey := fs.String("api-key", "", "Scoped API key (env: QUARANTINE_API_KEY)")
	repoIDStr := fs.String("repo-id", envOrDefault("QUARANTINE_REPO_ID", ""), "Repository UUID (env: QUARANTINE_REPO_ID)")
	baseRef := fs.String("base-ref", envOrDefault("QUARANTINE_BASE_REF", "HEAD~1"), "Git base ref for git diff --find-renames")
	headRef := fs.String("head-ref", envOrDefault("QUARANTINE_HEAD_REF", "HEAD"), "Git head ref for git diff --find-renames")
	pathPrefixesStr := fs.String("path-prefixes", envOrDefault("QUARANTINE_PATH_PREFIXES", ""), "Optional comma-separated test-root prefixes to strip (e.g. tests,apps/web/e2e)")
	allowConflicts := fs.Bool("allow-conflicts", envBoolOrDefault("QUARANTINE_ALLOW_RENAME_CONFLICTS", false), "Exit 0 even when active-on-active rename conflicts are reported")
	commitSHA := fs.String("commit-sha", envOrDefault("QUARANTINE_COMMIT_SHA", os.Getenv("GITHUB_SHA")), "Optional git commit SHA to record on rename audit entries")
	prNumberStr := fs.String("pr-number", detectPRNumber(), "Optional pull request number")
	workDir := fs.String("dir", "", "Git repository working directory (defaults to current directory)")
	apiTimeout := fs.Duration("api-timeout", envDurationOrDefault("QUARANTINE_API_TIMEOUT", runner.DefaultAPITimeout), "Strict timeout for platform API request")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	resolvedAPIKey := strings.TrimSpace(*apiKey)
	if resolvedAPIKey == "" {
		resolvedAPIKey = envOrDefault("QUARANTINE_API_KEY", "")
	}
	repoID, err := uuid.Parse(strings.TrimSpace(*repoIDStr))
	if err != nil {
		fmt.Fprintf(os.Stderr, "qctl migrate-renames: invalid --repo-id %q: %v\n", *repoIDStr, err)
		return 2
	}

	var prNum *int32
	if trimmed := strings.TrimSpace(*prNumberStr); trimmed != "" {
		n, err := strconv.ParseInt(trimmed, 10, 32)
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "qctl migrate-renames: invalid --pr-number %q\n", trimmed)
			return 2
		}
		v := int32(n)
		prNum = &v
	}

	var pathPrefixes []string
	if strings.TrimSpace(*pathPrefixesStr) != "" {
		for _, part := range strings.Split(*pathPrefixesStr, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				pathPrefixes = append(pathPrefixes, trimmed)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	res, err := runner.MigrateRenames(ctx, runner.MigrateRenamesConfig{
		APIURL:       *apiURL,
		APIKey:       resolvedAPIKey,
		RepoID:       repoID,
		WorkDir:      *workDir,
		BaseRef:      *baseRef,
		HeadRef:      *headRef,
		PathPrefixes: pathPrefixes,
		CommitSHA:    *commitSHA,
		PRNumber:     prNum,
		APITimeout:   *apiTimeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "qctl migrate-renames: %v\n", err)
		return 1
	}
	if len(res.DetectedRenames) == 0 {
		fmt.Println("[qctl] no file renames detected via git diff --find-renames")
		return 0
	}
	migratedCount := 0
	conflictCount := 0
	if res.Response != nil {
		migratedCount = len(res.Response.Migrated)
		conflictCount = len(res.Response.Conflicts)
	}
	fmt.Printf("[qctl] detected %d file rename(s) (%d/%d batch(es)); migrated %d spec(s), %d conflict(s)\n",
		len(res.DetectedRenames), res.CompletedBatches, res.TotalBatches, migratedCount, conflictCount)
	if conflictCount > 0 && !*allowConflicts {
		fmt.Fprintf(os.Stderr, "qctl migrate-renames: %d active rename conflict(s) require manual resolution\n", conflictCount)
		return 1
	}
	return 0
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func detectBranch() string {
	for _, k := range []string{"QUARANTINE_BRANCH", "GITHUB_HEAD_REF", "GITHUB_REF_NAME"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func detectPRNumber() string {
	if v := strings.TrimSpace(os.Getenv("QUARANTINE_PR_NUMBER")); v != "" {
		return v
	}
	if m := prRefRe.FindStringSubmatch(strings.TrimSpace(os.Getenv("GITHUB_REF"))); len(m) == 2 {
		return m[1]
	}
	return ""
}
