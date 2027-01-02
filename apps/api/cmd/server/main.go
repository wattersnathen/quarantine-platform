package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wattersnathen/quarantine-platform/apps/api/internal/artifacts"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/assistant"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/buildinfo"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/db"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/drift"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/httpapi"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/integrations/github"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/quarantine"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/relevance"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/secrets"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/telemetry"
	"github.com/wattersnathen/quarantine-platform/apps/api/internal/tenant"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Printf("quarantine-api %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuildDate)
			os.Exit(0)
		case "healthcheck":
			os.Exit(runHealthcheck(os.Args[2:]))
		}
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// Use a signal-cancellable context during startup so stalled DB handshakes/role checks
	// abort promptly on SIGINT/SIGTERM, while keeping River's runtime context independent
	// so active jobs drain gracefully via riverClient.Stop.
	startupCtx, stopStartup := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopStartup()

	logger.Info("starting quarantine-platform API",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"build_date", buildinfo.BuildDate,
	)

	if os.Getenv("RUN_MIGRATIONS") == "true" {
		migrationDSN := os.Getenv("MIGRATION_DATABASE_URL")
		if migrationDSN == "" {
			logger.Error("RUN_MIGRATIONS=true requires MIGRATION_DATABASE_URL (migration/owner role)")
			os.Exit(1)
		}
		logger.Warn("RUN_MIGRATIONS=true in API process; prefer dedicated quarantine-migrate job in production so the API container never holds migration credentials")
		if err := db.MigrateUp(startupCtx, migrationDSN); err != nil {
			logger.Error("failed to run migrations", "error", err)
			os.Exit(1)
		}
		logger.Info("migrations applied successfully")
	}

	appDSN := os.Getenv("DATABASE_URL")
	if appDSN == "" {
		logger.Error("DATABASE_URL is required (must connect as non-superuser app_user)")
		os.Exit(1)
	}

	pool, err := pgxpool.New(startupCtx, appDSN)
	if err != nil {
		logger.Error("failed to initialize pgxpool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	// Hard startup guard (Invariant #2): refuse to boot if connected as superuser or BYPASSRLS.
	var isSuper, bypassRLS bool
	if err := pool.QueryRow(startupCtx, `SELECT r.rolsuper, r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user`).Scan(&isSuper, &bypassRLS); err != nil {
		logger.Error("failed to verify database role privileges", "error", err)
		os.Exit(1)
	}
	if isSuper || bypassRLS {
		logger.Error("refusing to start: DATABASE_URL role MUST NOT be superuser or have BYPASSRLS", "rolsuper", isSuper, "rolbypassrls", bypassRLS)
		os.Exit(1)
	}

	// Register the runtime shutdown signal channel BEFORE releasing startupCtx so no signal
	// arriving at the startup boundary is missed.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	stopStartup()
	if startupCtx.Err() != nil {
		logger.Info("shutdown signal received during startup; exiting cleanly")
		return
	}

	// Enforce HTTPS on GITHUB_API_URL before configuring any dispatcher (CWE-319).
	ghAPIURL := strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
	if err := github.ValidateAPIBaseURL(ghAPIURL, false); err != nil {
		logger.Error("invalid GITHUB_API_URL configuration", "error", err)
		os.Exit(1)
	}

	// Initialize Postgres-native River transactional job queue & periodic scheduler on the app_user pool.
	// Multi-tenant authorization (CWE-862): prefer per-installation GitHub App tokens; static PATs MUST
	// be explicitly bound to a single allowed org UUID (GITHUB_DISPATCH_ALLOWED_ORG_ID).
	var dispatcher github.WorkflowDispatcher = github.UnconfiguredWorkflowDispatcher{Logger: logger}
	var ownershipClient github.OwnershipClient = github.UnconfiguredOwnershipClient{Logger: logger}
	var prClient github.PullRequestClient = github.UnconfiguredPullRequestClient{Logger: logger}
	var checkRunClient github.CheckRunClient = github.UnconfiguredCheckRunClient{Logger: logger}
	if appID := strings.TrimSpace(os.Getenv("GITHUB_APP_ID")); appID != "" {
		pemStr := strings.TrimSpace(os.Getenv("GITHUB_APP_PRIVATE_KEY"))
		if pemStr == "" {
			logger.Error("GITHUB_APP_ID is set but GITHUB_APP_PRIVATE_KEY is missing")
			os.Exit(1)
		}
		privKey, err := github.ParseRSAPrivateKeyPEM([]byte(pemStr))
		if err != nil {
			logger.Error("failed to parse GITHUB_APP_PRIVATE_KEY", "error", err)
			os.Exit(1)
		}
		appTP := &github.AppInstallationTokenProvider{
			AppID:      appID,
			PrivateKey: privKey,
			BaseURL:    ghAPIURL,
		}
		dispatcher = github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
			BaseURL:       ghAPIURL,
			TokenProvider: appTP,
		})
		ownershipClient = github.NewHTTPOwnershipClient(github.OwnershipClientConfig{
			BaseURL:       ghAPIURL,
			TokenProvider: appTP,
		})
		prClient = github.NewHTTPPullRequestClient(github.PullRequestClientConfig{
			BaseURL:       ghAPIURL,
			TokenProvider: appTP,
		})
		checkRunClient = github.NewHTTPCheckRunClient(github.CheckRunClientConfig{
			BaseURL:       ghAPIURL,
			TokenProvider: appTP,
		})
		logger.Info("github app per-installation workflow_dispatch, ownership, PR & check-run clients enabled", "app_id", appID)
	} else if ghToken := strings.TrimSpace(os.Getenv("GITHUB_DISPATCH_TOKEN")); ghToken != "" {
		rawOrgID := strings.TrimSpace(os.Getenv("GITHUB_DISPATCH_ALLOWED_ORG_ID"))
		allowedOrgID, err := uuid.Parse(rawOrgID)
		if err != nil || allowedOrgID == uuid.Nil {
			logger.Error("GITHUB_DISPATCH_TOKEN requires a valid GITHUB_DISPATCH_ALLOWED_ORG_ID UUID to prevent cross-tenant dispatch")
			os.Exit(1)
		}
		dispatcher = github.NewHTTPWorkflowDispatcher(github.WorkflowDispatcherConfig{
			BaseURL:      ghAPIURL,
			Token:        ghToken,
			AllowedOrgID: allowedOrgID,
		})
		logger.Info("github single-org workflow_dispatch client enabled", "allowed_org_id", allowedOrgID)
	} else {
		logger.Warn("no GitHub workflow_dispatch credentials configured; dispatch jobs will fail closed until configured")
	}

	// Dedicated static ownership token (never silently expands GITHUB_DISPATCH_TOKEN to read repo contents).
	// GitHub App installations above automatically authorize per-repo contents:read via org_github_installations.
	if !github.OwnershipClientConfigured(ownershipClient) {
		if ownToken := strings.TrimSpace(os.Getenv("GITHUB_OWNERSHIP_TOKEN")); ownToken != "" {
			rawOrgID := strings.TrimSpace(os.Getenv("GITHUB_OWNERSHIP_ALLOWED_ORG_ID"))
			allowedOrgID, err := uuid.Parse(rawOrgID)
			if err != nil || allowedOrgID == uuid.Nil {
				logger.Error("GITHUB_OWNERSHIP_TOKEN requires a valid GITHUB_OWNERSHIP_ALLOWED_ORG_ID UUID")
				os.Exit(1)
			}
			var allowedRepos []string
			if rawRepos := strings.TrimSpace(os.Getenv("GITHUB_OWNERSHIP_ALLOWED_REPOS")); rawRepos != "" {
				for _, part := range strings.Split(rawRepos, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						allowedRepos = append(allowedRepos, trimmed)
					}
				}
			}
			ownershipClient = github.NewHTTPOwnershipClient(github.OwnershipClientConfig{
				BaseURL:      ghAPIURL,
				Token:        ownToken,
				AllowedOrgID: allowedOrgID,
				AllowedRepos: allowedRepos,
			})
			logger.Info("github single-org ownership client enabled", "allowed_org_id", allowedOrgID, "allowed_repo_count", len(allowedRepos))
		}
	}

	// Dedicated static pull-request files token (never silently expands GITHUB_OWNERSHIP_TOKEN
	// from contents:read to pull_requests:read; CWE-862 least privilege).
	if !github.PullRequestClientConfigured(prClient) {
		if prToken := strings.TrimSpace(os.Getenv("GITHUB_PR_TOKEN")); prToken != "" {
			rawOrgID := strings.TrimSpace(os.Getenv("GITHUB_PR_ALLOWED_ORG_ID"))
			allowedOrgID, err := uuid.Parse(rawOrgID)
			if err != nil || allowedOrgID == uuid.Nil {
				logger.Error("GITHUB_PR_TOKEN requires a valid GITHUB_PR_ALLOWED_ORG_ID UUID")
				os.Exit(1)
			}
			var allowedRepos []string
			if rawRepos := strings.TrimSpace(os.Getenv("GITHUB_PR_ALLOWED_REPOS")); rawRepos != "" {
				for _, part := range strings.Split(rawRepos, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						allowedRepos = append(allowedRepos, trimmed)
					}
				}
			}
			prClient = github.NewHTTPPullRequestClient(github.PullRequestClientConfig{
				BaseURL:      ghAPIURL,
				Token:        prToken,
				AllowedOrgID: allowedOrgID,
				AllowedRepos: allowedRepos,
			})
			logger.Info("github single-org pull request files client enabled", "allowed_org_id", allowedOrgID, "allowed_repo_count", len(allowedRepos))
		}
	}

	// Configure optional Stage 2 Drift Engine (Gemini REST adapter, HTTPS-enforced per CWE-319).
	// Falls back safely to UnconfiguredEmbedder + UnconfiguredDriftJudge (flags UNCERTAIN for Workbench).
	var (
		driftEmbedder    drift.Embedder           = drift.UnconfiguredEmbedder{}
		driftJudge       drift.DriftJudge         = drift.UnconfiguredDriftJudge{}
		relevanceJudge   relevance.RelevanceJudge = relevance.UnconfiguredRelevanceJudge{}
		assistantPlanner assistant.Planner
	)
	geminiBaseURL := strings.TrimSpace(os.Getenv("GEMINI_API_BASE_URL"))
	if err := drift.ValidateAPIBaseURL(geminiBaseURL, false); err != nil {
		logger.Error("invalid GEMINI_API_BASE_URL configuration", "error", err)
		os.Exit(1)
	}
	if geminiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); geminiKey != "" {
		gc, err := drift.NewGeminiClient(drift.GeminiConfig{
			APIKey:         geminiKey,
			BaseURL:        geminiBaseURL,
			EmbeddingModel: strings.TrimSpace(os.Getenv("GEMINI_EMBEDDING_MODEL")),
			JudgeModel:     strings.TrimSpace(os.Getenv("GEMINI_JUDGE_MODEL")),
		})
		if err != nil {
			logger.Error("failed to configure Gemini Stage 2 drift client", "error", err)
			os.Exit(1)
		}
		driftEmbedder = gc.EmbeddingProvider()
		driftJudge = gc.JudgeProvider()
		rj, err := relevance.NewGeminiRelevanceJudge(relevance.GeminiConfig{
			APIKey:     geminiKey,
			BaseURL:    geminiBaseURL,
			JudgeModel: strings.TrimSpace(os.Getenv("GEMINI_JUDGE_MODEL")),
		})
		if err != nil {
			logger.Error("failed to configure Gemini PR-diff relevance judge", "error", err)
			os.Exit(1)
		}
		relevanceJudge = rj
		ap, err := assistant.NewGeminiPlanner(assistant.GeminiConfig{
			APIKey:  geminiKey,
			BaseURL: geminiBaseURL,
			Model:   strings.TrimSpace(os.Getenv("GEMINI_ASSISTANT_MODEL")),
		})
		if err != nil {
			logger.Error("failed to configure Gemini embedded assistant planner", "error", err)
			os.Exit(1)
		}
		assistantPlanner = ap
		logger.Info("gemini Stage 2 drift, PR-diff relevance & embedded assistant enabled",
			"embedding_model", driftEmbedder.Model(),
			"judge_model", driftJudge.Model(),
			"assistant_model", assistantPlanner.Model(),
		)
	} else {
		logger.Warn("GEMINI_API_KEY not set; Stage 2 drift misses will flag UNCERTAIN and PR-diff proposals will rely strictly on the deterministic overlap guardrail")
	}

	// Configure AES-256-GCM cipher for per-tenant Slack/Jira integration credentials.
	// Falls back to fail-closed UnconfiguredCipher when INTEGRATION_ENCRYPTION_KEY is unset.
	var integrationCipher secrets.Cipher = secrets.UnconfiguredCipher{}
	if rawEncKey := strings.TrimSpace(os.Getenv("INTEGRATION_ENCRYPTION_KEY")); rawEncKey != "" {
		c, err := secrets.NewAESGCMCipherFromString(rawEncKey, strings.TrimSpace(os.Getenv("INTEGRATION_ENCRYPTION_KEY_VERSION")))
		if err != nil {
			logger.Error("invalid INTEGRATION_ENCRYPTION_KEY configuration", "error", err)
			os.Exit(1)
		}
		integrationCipher = c
		logger.Info("integration credential encryption enabled", "key_version", c.KeyVersion())
	} else {
		logger.Warn("INTEGRATION_ENCRYPTION_KEY not set; per-tenant Slack/Jira credential endpoints will fail closed (503)")
	}

	// Configure optional low-cardinality Prometheus metrics & OTLP/HTTP trace exporter (Slice 6A).
	promEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("PROMETHEUS_METRICS_ENABLED")), "true")
	metricsToken := strings.TrimSpace(os.Getenv("METRICS_BEARER_TOKEN"))
	var metricsReg *telemetry.MetricsRegistry
	if promEnabled {
		if metricsToken == "" {
			logger.Error("PROMETHEUS_METRICS_ENABLED=true requires METRICS_BEARER_TOKEN (refusing to expose unauthenticated /metrics)")
			os.Exit(1)
		}
		metricsReg = telemetry.NewMetricsRegistry()
		logger.Info("low-cardinality Prometheus /metrics endpoint enabled")
	}

	var spanExporter telemetry.SpanExporter = telemetry.NoopSpanExporter{}
	if otlpEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")); otlpEndpoint != "" {
		allowLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ALLOW_INSECURE_LOOPBACK")), "true")
		exp, err := telemetry.NewOTLPHTTPExporter(telemetry.OTLPConfig{
			Endpoint:              otlpEndpoint,
			Headers:               telemetry.ParseOTLPHeaders(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS")),
			ServiceName:           strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME")),
			AllowInsecureLoopback: allowLoopback,
			Logger:                logger,
		})
		if err != nil {
			logger.Error("invalid OTEL_EXPORTER_OTLP_ENDPOINT configuration", "error", err)
			os.Exit(1)
		}
		spanExporter = exp
		defer exp.Close()
		logger.Info("OTLP/HTTP gen_ai.* and mcp.* span exporter enabled")
	}

	startWorkers := !strings.EqualFold(strings.TrimSpace(os.Getenv("RIVER_WORKERS_ENABLED")), "false")
	qSvc := quarantine.NewService(pool)
	qSvc.SetIntegrationCipher(integrationCipher)
	qSvc.SetOwnershipClient(ownershipClient)
	qSvc.SetPullRequestClient(prClient)
	qSvc.SetCheckRunClient(checkRunClient)
	if metricsReg != nil {
		qSvc.SetMetricsRegistry(metricsReg)
	}
	qSvc.SetSpanExporter(spanExporter)
	riverClient, err := quarantine.NewRiverClient(pool, qSvc, dispatcher, quarantine.RiverConfig{
		Schema:            db.RiverSchema,
		StartWorkers:      startWorkers,
		Logger:            logger,
		DriftEmbedder:     driftEmbedder,
		DriftJudge:        driftJudge,
		IntegrationCipher: integrationCipher,
		OwnershipClient:   ownershipClient,
		PullRequestClient: prClient,
		CheckRunClient:    checkRunClient,
		RelevanceJudge:    relevanceJudge,
	})
	if err != nil {
		logger.Error("failed to initialize River client", "error", err)
		os.Exit(1)
	}
	qSvc.SetJobInserter(riverClient)

	if startWorkers {
		// Start River with a non-signal-canceled context so SIGTERM does not abruptly abort
		// in-flight River jobs before graceful draining via riverClient.Stop completes.
		if err := riverClient.Start(context.Background()); err != nil {
			logger.Error("failed to start River workers", "error", err)
			os.Exit(1)
		}
		logger.Info("river workers and periodic heartbeat scheduler started", "schema", db.RiverSchema)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Configure optional S3/R2/MinIO artifact presigner (HTTPS-enforced per Invariant #23).
	// Falls back to fail-closed UnconfiguredPresigner when ARTIFACT_S3_BUCKET is unset.
	var artifactPresigner artifacts.Presigner = artifacts.UnconfiguredPresigner{}
	if bucket := strings.TrimSpace(os.Getenv("ARTIFACT_S3_BUCKET")); bucket != "" {
		forcePathStyle := !strings.EqualFold(strings.TrimSpace(os.Getenv("ARTIFACT_S3_FORCE_PATH_STYLE")), "false")
		allowInsecureLoopback := strings.EqualFold(strings.TrimSpace(os.Getenv("ARTIFACT_S3_ALLOW_INSECURE_LOOPBACK")), "true")
		p, err := artifacts.NewS3Presigner(artifacts.S3Config{
			Endpoint:              strings.TrimSpace(os.Getenv("ARTIFACT_S3_ENDPOINT")),
			PublicEndpoint:        strings.TrimSpace(os.Getenv("ARTIFACT_S3_PUBLIC_ENDPOINT")),
			Bucket:                bucket,
			Region:                strings.TrimSpace(os.Getenv("ARTIFACT_S3_REGION")),
			AccessKeyID:           strings.TrimSpace(os.Getenv("ARTIFACT_S3_ACCESS_KEY_ID")),
			SecretAccessKey:       strings.TrimSpace(os.Getenv("ARTIFACT_S3_SECRET_ACCESS_KEY")),
			SessionToken:          strings.TrimSpace(os.Getenv("ARTIFACT_S3_SESSION_TOKEN")),
			ForcePathStyle:        forcePathStyle,
			AllowInsecureLoopback: allowInsecureLoopback,
		})
		if err != nil {
			logger.Error("invalid ARTIFACT_S3_* configuration", "error", err)
			os.Exit(1)
		}
		artifactPresigner = p
		logger.Info("S3/R2 artifact presigner enabled", "bucket", bucket, "force_path_style", forcePathStyle)
	} else {
		logger.Warn("ARTIFACT_S3_BUCKET not set; artifact presign/download endpoints will fail closed (503)")
	}

	draining := &atomic.Bool{}
	routerCfg := httpapi.Config{
		JobInserter:               riverClient,
		ArtifactPresigner:         artifactPresigner,
		IntegrationCipher:         integrationCipher,
		SlackGlobalSigningSecret:  strings.TrimSpace(os.Getenv("SLACK_SIGNING_SECRET")),
		GitHubGlobalWebhookSecret: strings.TrimSpace(os.Getenv("GITHUB_WEBHOOK_SECRET")),
		OwnershipClient:           ownershipClient,
		PullRequestClient:         prClient,
		CheckRunClient:            checkRunClient,
		MetricsRegistry:           metricsReg,
		SpanExporter:              spanExporter,
		PrometheusMetricsEnabled:  promEnabled,
		MetricsBearerToken:        strings.TrimSpace(os.Getenv("METRICS_BEARER_TOKEN")),
		AssistantPlanner:          assistantPlanner,
		ReadinessDrain:            draining,
	}
	if jwksURL := strings.TrimSpace(os.Getenv("CLERK_JWKS_URL")); jwksURL != "" {
		var azp []string
		if rawAzp := strings.TrimSpace(os.Getenv("CLERK_AUTHORIZED_PARTIES")); rawAzp != "" {
			for _, part := range strings.Split(rawAzp, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					azp = append(azp, trimmed)
				}
			}
		}
		routerCfg.JWTVerifier = tenant.NewJWKSJWTVerifier(tenant.JWKSConfig{
			JWKSURL:           jwksURL,
			Issuer:            strings.TrimSpace(os.Getenv("CLERK_ISSUER")),
			AuthorizedParties: azp,
		})
		logger.Info("clerk RS256 JWKS verifier enabled", "jwks_url", jwksURL)
	}
	if rawOrigins := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, part := range strings.Split(rawOrigins, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				routerCfg.CORSAllowedOrigins = append(routerCfg.CORSAllowedOrigins, trimmed)
			}
		}
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           httpapi.NewRouterWithConfig(pool, routerCfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	drainDelay := parseClampedDurationEnv("SHUTDOWN_DRAIN_DELAY", 0, 0, 60*time.Second)
	shutdownTimeout := parseClampedDurationEnv("SHUTDOWN_TIMEOUT", 15*time.Second, time.Second, 120*time.Second)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("quarantine-platform API listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case sig := <-sigCh:
		draining.Store(true)
		logger.Info("shutdown signal received; marked /readyz as draining", "signal", sig.String(), "drain_delay", drainDelay.String())
		if drainDelay > 0 {
			timer := time.NewTimer(drainDelay)
			select {
			case <-timer.C:
			case secondSig := <-sigCh:
				timer.Stop()
				logger.Warn("second shutdown signal received during drain delay; proceeding to immediate shutdown", "signal", secondSig.String())
			}
		}

		// Give HTTP shutdown and River graceful stop separate bounded timeout budgets so
		// long-running HTTP requests cannot starve River workers during draining.
		httpShutdownCtx, cancelHTTP := context.WithTimeout(context.Background(), shutdownTimeout)
		if err := srv.Shutdown(httpShutdownCtx); err != nil {
			logger.Error("http server graceful shutdown error", "error", err)
		}
		cancelHTTP()

		if startWorkers {
			riverStopCtx, cancelRiver := context.WithTimeout(context.Background(), shutdownTimeout)
			if err := riverClient.Stop(riverStopCtx); err != nil {
				logger.Error("river graceful stop timed out; forcing job cancellation", "error", err)
				forceCtx, cancelForce := context.WithTimeout(context.Background(), 5*time.Second)
				_ = riverClient.StopAndCancel(forceCtx)
				cancelForce()
			}
			cancelRiver()
		}
	case err := <-errCh:
		draining.Store(true)
		if startWorkers {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = riverClient.Stop(stopCtx)
			cancel()
		}
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}
}

func parseClampedDurationEnv(key string, fallback, minVal, maxVal time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fallback
	}
	if d < minVal {
		return minVal
	}
	if d > maxVal {
		return maxVal
	}
	return d
}

// runHealthcheck performs an in-binary loopback HTTP probe for shell-less distroless
// container HEALTHCHECK directives without bundling curl/wget/sh.
func runHealthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}
	probeURL := fs.String("url", fmt.Sprintf("http://127.0.0.1:%s/healthz", port), "Loopback probe URL (/healthz or /readyz)")
	timeout := fs.Duration("timeout", 3*time.Second, "Probe request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "healthcheck: --timeout must be positive\n")
		return 2
	}

	parsed, err := url.Parse(strings.TrimSpace(*probeURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		fmt.Fprintf(os.Stderr, "healthcheck: invalid probe URL\n")
		return 1
	}
	host := parsed.Hostname()
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			fmt.Fprintf(os.Stderr, "healthcheck: probe host must be loopback\n")
			return 1
		}
	}

	client := &http.Client{
		Timeout:   *timeout,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(parsed.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: probe failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: unexpected status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
