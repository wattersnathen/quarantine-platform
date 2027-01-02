package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

const maxCapturedStdoutReportBytes = 32 << 20 // 32 MiB bounded stdout capture for go-test-json

type boundedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > rem {
		b.overflow = true
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

// childRedactedEnvKeys lists qctl-specific secret environment variables that MUST NOT
// be inherited by the wrapped test runner child process.
var childRedactedEnvKeys = map[string]bool{
	"QUARANTINE_API_KEY":      true,
	"QUARANTINE_GITHUB_TOKEN": true,
}

// Execute runs the full qctl CI loop:
//  1. Optional pre-run skip manifest fetch (only for run_type=ci, strict timeout, fail-open, zero local cache).
//  2. Discovery-time exclusion for skip-mode specs (Playwright --grep-invert) so native
//     reports are not cluttered with skipped rows.
//  3. Transparent child-command execution with qctl secrets stripped from child env.
//  4. Parsing via shared pkg/report and synthesizing skipped_by_manifest observations.
//  5. Uploading raw observations to POST /api/v1/ingest/runs (server-authoritative
//     test_key, Stage 1 fingerprint, policy resolution, and ci_verdict).
//  6. Obeying server ci_verdict with strict fail-open fallback on API/parse outages.
//  7. Rendering CLI summary, GitHub Step Summary, GitHub Action outputs, and optional
//     GitHub Check Run annotations (with repository binding check, fail-open).
func Execute(ctx context.Context, cfg Config) (RunOutcome, error) {
	if err := validateConfig(&cfg); err != nil {
		return RunOutcome{ExitCode: 1}, err
	}

	stdout := cfg.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	apiClient := NewAPIClient(cfg.APIURL, cfg.APIKey, cfg.APITimeout, cfg.HTTPClient)

	// 1. Optional pre-run skip manifest fetch (only for run_type == "ci", strict timeout, fail-open).
	// Non-CI classifications (quarantine_rerun, burn_in, diagnose) intentionally execute quarantined specs.
	var manifestVersion string
	skipPlan := SkipPlan{Command: append([]string(nil), cfg.Command...)}

	if cfg.SkipManifest && cfg.RunType == DefaultRunType {
		manifest, err := apiClient.FetchSkipManifest(ctx, cfg.RepoID)
		if err != nil {
			fmt.Fprintf(stderr, "[qctl] warning: skip manifest fetch failed (%v); failing open and running full suite\n", err)
		} else if manifest != nil {
			if repoMismatch(cfg.GitHubChecks.Repository, manifest.RepoGithubFullName) {
				fmt.Fprintf(stderr, "[qctl] warning: repository mismatch (platform repo %q != github repo %q); ignoring skip manifest and running full suite\n",
					manifest.RepoGithubFullName, cfg.GitHubChecks.Repository)
			} else {
				manifestVersion = strings.TrimSpace(manifest.ManifestVersion)
				if len(manifest.Items) > 0 && cfg.ReportFormat == "playwright-json" {
					skipPlan = PlanPlaywrightDiscoverySkip(cfg.Command, cfg.Suite, manifest.Items)
					if skipPlan.SkippedBecauseFiltered {
						fmt.Fprintf(stderr, "[qctl] note: discovery-time skip deferred because command uses %s; running selected tests under server evaluation\n",
							skipPlan.FilterReason)
					} else {
						if len(skipPlan.ExcludedItems) > 0 {
							fmt.Fprintf(stderr, "[qctl] discovery-time skip active (%d spec(s), manifest %s)\n",
								len(skipPlan.ExcludedItems), manifestVersion)
						}
						for _, deferred := range skipPlan.DeferredItems {
							fmt.Fprintf(stderr, "[qctl] note: skip-mode spec %q is scoped to project %q; running with multi-project command under server soft_fail evaluation\n",
								deferred.CanonicalName, deferred.VariantKey)
						}
					}
				}
			}
		}
	}

	// 2. Prepare report path hygiene so a runner crash can NEVER ingest a stale report.
	// Skip when ReportPath is empty (permitted for go-test-json stdout capture mode).
	staleReportUnclean := false
	if cfg.ReportPath != "" {
		if dir := filepath.Dir(cfg.ReportPath); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		if rmErr := removeStaleReportPath(cfg.ReportFormat, cfg.ReportPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			staleReportUnclean = true
			fmt.Fprintf(stderr, "[qctl] warning: failed to remove stale report %q (%v); will skip report ingestion and preserve runner exit code\n",
				cfg.ReportPath, rmErr)
		}
	}

	// 3. Execute wrapped test command transparently, streaming stdout/stderr live.
	// For go-test-json, also tee stdout into a bounded buffer so `qctl run --report-format go-test-json -- go test -json ./...`
	// works without requiring shell redirection when the command doesn't write ReportPath directly.
	var capturedGoTestStdout *boundedBuffer
	childStdout := stdout
	if cfg.ReportFormat == "go-test-json" {
		capturedGoTestStdout = &boundedBuffer{limit: maxCapturedStdoutReportBytes}
		childStdout = io.MultiWriter(stdout, capturedGoTestStdout)
	}
	nativeExitCode, execErr := runChildCommand(ctx, skipPlan.Command, cfg, childStdout, stderr)
	if execErr != nil {
		return RunOutcome{
			ExitCode:       1,
			NativeExitCode: 1,
		}, fmt.Errorf("execute command %q: %w", skipPlan.Command[0], execErr)
	}

	outcome := RunOutcome{
		ExitCode:        nativeExitCode,
		NativeExitCode:  nativeExitCode,
		ManifestVersion: manifestVersion,
	}

	if staleReportUnclean {
		outcome.FailOpen = true
		outcome.FailOpenReason = fmt.Sprintf("unable to clear stale report at %q before execution", cfg.ReportPath)
		return outcome, nil
	}

	// 4. Read and parse raw test report via shared pkg/report.
	rawReportBytes, readErr := readReportBytes(ctx, cfg.ReportFormat, cfg.ReportPath, capturedGoTestStdout)
	if readErr != nil {
		outcome.FailOpen = true
		outcome.FailOpenReason = fmt.Sprintf("report file %q not produced (%v)", cfg.ReportPath, readErr)
		fmt.Fprintf(stderr, "[qctl] warning: %s; failing open with runner exit code %d\n", outcome.FailOpenReason, nativeExitCode)
		return outcome, nil
	}

	parsedReport, parseErr := report.Parse(cfg.ReportFormat, rawReportBytes, cfg.Suite)
	if parseErr != nil {
		outcome.FailOpen = true
		outcome.FailOpenReason = fmt.Sprintf("parse %s report failed (%v)", cfg.ReportFormat, parseErr)
		fmt.Fprintf(stderr, "[qctl] warning: %s; failing open with runner exit code %d\n", outcome.FailOpenReason, nativeExitCode)
		return outcome, nil
	}

	// 5. Synthesize skipped_by_manifest observations for discovery-time excluded specs.
	synthesized := SynthesizeSkippedObservations(skipPlan.ExcludedItems, parsedReport.Observations)
	allObservations := make([]report.TestObservation, 0, len(parsedReport.Observations)+len(synthesized))
	allObservations = append(allObservations, parsedReport.Observations...)
	allObservations = append(allObservations, synthesized...)
	outcome.SkippedByManifestCount = len(synthesized)

	if len(allObservations) == 0 && len(parsedReport.RunErrors) == 0 {
		outcome.FailOpen = true
		outcome.FailOpenReason = "report contained zero test observations and zero run errors"
		fmt.Fprintf(stderr, "[qctl] warning: %s; failing open with runner exit code %d\n", outcome.FailOpenReason, nativeExitCode)
		return outcome, nil
	}

	// 6. Upload raw observations to POST /api/v1/ingest/runs and obey server ci_verdict.
	nativeExitCopy := nativeExitCode
	ingestReq := IngestRunRequest{
		RepoID:            cfg.RepoID,
		RunType:           cfg.RunType,
		GithubRunID:       cfg.GithubRunID,
		Branch:            cfg.Branch,
		CommitSHA:         cfg.CommitSHA,
		PRNumber:          cfg.PRNumber,
		ManifestVersion:   manifestVersion,
		RerunJobID:        cfg.RerunJobID,
		RerunExecutionKey: cfg.RerunExecutionKey,
		NativeExitCode:    &nativeExitCopy,
		Observations:      allObservations,
		RunErrors:         parsedReport.RunErrors,
	}

	ingestResp, ingestErr := apiClient.IngestRun(ctx, ingestReq)
	if ingestErr != nil {
		var apiErr *APIError
		isClientErr := errors.As(ingestErr, &apiErr) && apiErr.IsClientError()
		if isClientErr {
			emitCIWarning(stderr, fmt.Sprintf("Quarantine Platform rejected ingest (%v) — check API key scopes and repo_id", ingestErr))
			if cfg.FailOnClientError {
				outcome.FailOpen = false
				outcome.FailOpenReason = ""
				if nativeExitCode != 0 {
					outcome.ExitCode = nativeExitCode
				} else {
					outcome.ExitCode = 1
				}
				return outcome, nil
			}
		}
		outcome.FailOpen = true
		outcome.FailOpenReason = fmt.Sprintf("ingest API error (%v)", ingestErr)
		fmt.Fprintf(stderr, "[qctl] warning: %s; failing open with runner exit code %d\n", outcome.FailOpenReason, nativeExitCode)
		return outcome, nil
	}

	outcome.IngestResponse = ingestResp
	if ingestResp.ShadowMode {
		// Observe-only Shadow Mode contract: ALWAYS preserve the test runner's exact native exit code.
		outcome.ExitCode = nativeExitCode
	} else if ingestResp.CIVerdict == VerdictPass {
		outcome.ExitCode = 0
	} else {
		if nativeExitCode != 0 {
			outcome.ExitCode = nativeExitCode
		} else {
			outcome.ExitCode = 1
		}
	}

	// 7. Render developer summary, GitHub Step Summary, Action outputs, and Check Run.
	fmt.Fprint(stdout, FormatTerminalSummary(ingestResp, allObservations))

	if strings.TrimSpace(cfg.StepSummaryPath) != "" {
		_, mdSummary, mdText := FormatMarkdownSummary(ingestResp, allObservations, cfg.GitHubChecks.DashboardURL)
		content := mdSummary + "\n"
		if mdText != "" {
			content += "\n" + mdText + "\n"
		}
		if err := appendToFile(cfg.StepSummaryPath, content); err != nil {
			fmt.Fprintf(stderr, "[qctl] warning: failed to write GitHub step summary: %v\n", err)
		}
	}

	if strings.TrimSpace(cfg.GitHubOutputPath) != "" {
		blockingCount := ingestResp.Summary.UnquarantinedFailures + ingestResp.Summary.RegressionEscalatedFailures + ingestResp.Summary.RunErrors
		outputs := fmt.Sprintf("ci_verdict=%s\nrun_id=%s\nmasked_count=%d\nblocking_count=%d\nskipped_by_manifest_count=%d\n",
			ingestResp.CIVerdict,
			ingestResp.RunID.String(),
			ingestResp.Summary.QuarantinedKnown,
			blockingCount,
			ingestResp.Summary.SkippedByManifest,
		)
		if err := appendToFile(cfg.GitHubOutputPath, outputs); err != nil {
			fmt.Fprintf(stderr, "[qctl] warning: failed to write GitHub action outputs: %v\n", err)
		}
	}

	if cfg.GitHubChecks.Enabled {
		checkCfg := cfg.GitHubChecks
		if strings.TrimSpace(checkCfg.HeadSHA) == "" {
			checkCfg.HeadSHA = cfg.CommitSHA
		}
		if repoMismatch(checkCfg.Repository, ingestResp.RepoGithubFullName) {
			emitCIWarning(stderr, fmt.Sprintf("skipping GitHub Check Run publication: platform repo %q does not match GitHub repository %q",
				ingestResp.RepoGithubFullName, checkCfg.Repository))
		} else {
			checkID, err := PublishCheckRun(ctx, cfg.HTTPClient, checkCfg, ingestResp, allObservations)
			if err != nil {
				fmt.Fprintf(stderr, "[qctl] warning: failed to publish GitHub Check Run (%v); preserving authoritative verdict %q\n",
					err, ingestResp.CIVerdict)
			} else {
				outcome.CheckRunPublished = true
				outcome.CheckRunID = checkID
			}
		}
	}

	return outcome, nil
}

func repoMismatch(githubRepo, platformRepo string) bool {
	gh := strings.TrimSpace(githubRepo)
	pf := strings.TrimSpace(platformRepo)
	if gh == "" || pf == "" {
		return false
	}
	return !strings.EqualFold(gh, pf)
}

func emitCIWarning(stderr io.Writer, msg string) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("GITHUB_ACTIONS")), "true") {
		fmt.Fprintf(stderr, "::warning::[qctl] %s\n", msg)
		return
	}
	fmt.Fprintf(stderr, "[qctl] warning: %s\n", msg)
}

func validateConfig(cfg *Config) error {
	if err := ValidateSecureEndpoint(cfg.APIURL); err != nil {
		return fmt.Errorf("api-url: %w", err)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return errors.New("api-key is required")
	}
	if cfg.RepoID == uuid.Nil {
		return errors.New("repo-id is required")
	}
	cfg.ReportFormat = strings.TrimSpace(cfg.ReportFormat)
	if !report.SupportedFormat(cfg.ReportFormat) {
		return fmt.Errorf("unsupported report-format %q (supported: playwright-json, junit, ctrf, go-test-json, xcresult, rspec-json, trx, rust-nextest, cargo-test-json)", cfg.ReportFormat)
	}
	cfg.ReportPath = strings.TrimSpace(cfg.ReportPath)
	if cfg.ReportPath == "" && cfg.ReportFormat != "go-test-json" {
		return errors.New("report-path is required")
	}
	if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
		return errors.New("test command is required")
	}
	if strings.TrimSpace(cfg.Suite) == "" {
		cfg.Suite = DefaultSuite
	}
	if strings.TrimSpace(cfg.RunType) == "" {
		cfg.RunType = DefaultRunType
	}
	if cfg.APITimeout <= 0 {
		cfg.APITimeout = DefaultAPITimeout
	}
	return nil
}

func runChildCommand(ctx context.Context, command []string, cfg Config, stdout, stderr io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}

	env := filterChildEnv(os.Environ())
	if len(cfg.Env) > 0 {
		env = append(env, filterChildEnv(cfg.Env)...)
	}
	if cfg.ReportFormat == "playwright-json" && !hasEnvKey(env, "PLAYWRIGHT_JSON_OUTPUT_NAME") {
		absPath := cfg.ReportPath
		if !filepath.IsAbs(absPath) {
			if p, err := filepath.Abs(absPath); err == nil {
				absPath = p
			}
		}
		env = append(env, "PLAYWRIGHT_JSON_OUTPUT_NAME="+absPath)
	}
	cmd.Env = env

	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func filterChildEnv(entries []string) []string {
	filtered := make([]string, 0, len(entries))
	for _, entry := range entries {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		if childRedactedEnvKeys[key] {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

func appendToFile(filePath, content string) error {
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(content)
	return err
}

func removeStaleReportPath(format, reportPath string) error {
	info, err := os.Stat(reportPath)
	if err != nil {
		return err
	}
	if info.IsDir() {
		// Xcode .xcresult bundles are directories; remove recursively ONLY when explicitly
		// an .xcresult bundle path (never removing root/dot/arbitrary directories).
		cleaned := filepath.Clean(reportPath)
		if format == "xcresult" && strings.HasSuffix(strings.ToLower(cleaned), ".xcresult") && cleaned != ".xcresult" {
			return os.RemoveAll(cleaned)
		}
		return fmt.Errorf("refusing to remove non-xcresult directory %q", reportPath)
	}
	return os.Remove(reportPath)
}

func readReportBytes(ctx context.Context, format, reportPath string, capturedStdout *boundedBuffer) ([]byte, error) {
	if reportPath == "" {
		if format == "go-test-json" && capturedStdout != nil && capturedStdout.buf.Len() > 0 {
			if capturedStdout.overflow {
				return nil, fmt.Errorf("captured go-test-json stdout exceeded %d bytes; redirect output to --report-path", capturedStdout.limit)
			}
			return capturedStdout.buf.Bytes(), nil
		}
		return nil, os.ErrNotExist
	}
	info, statErr := os.Stat(reportPath)
	if statErr == nil {
		if info.IsDir() {
			if format == "xcresult" {
				absPath, err := filepath.Abs(reportPath)
				if err != nil {
					return nil, fmt.Errorf("resolve xcresult bundle path: %w", err)
				}
				if strings.HasPrefix(absPath, "-") {
					return nil, fmt.Errorf("invalid xcresult bundle path %q", reportPath)
				}
				// Export Xcode .xcresult directory bundle to modern JSON via xcrun xcresulttool
				// with bounded stdout to guard against unbounded memory growth (CWE-400).
				cmd := exec.CommandContext(ctx, "xcrun", "xcresulttool", "get", "test-results", "tests", "--path", absPath)
				outBuf := &boundedBuffer{limit: maxCapturedStdoutReportBytes}
				errBuf := &boundedBuffer{limit: 64 << 10}
				cmd.Stdout = outBuf
				cmd.Stderr = errBuf
				if err := cmd.Run(); err != nil {
					return nil, fmt.Errorf("export xcresult bundle via xcrun xcresulttool: %w (%s)", err, strings.TrimSpace(errBuf.buf.String()))
				}
				if outBuf.overflow {
					return nil, fmt.Errorf("exported xcresult JSON exceeded %d bytes", outBuf.limit)
				}
				return outBuf.buf.Bytes(), nil
			}
			return nil, fmt.Errorf("report path %q is a directory", reportPath)
		}
		return os.ReadFile(reportPath)
	}
	if format == "go-test-json" && errors.Is(statErr, os.ErrNotExist) && capturedStdout != nil && capturedStdout.buf.Len() > 0 {
		if capturedStdout.overflow {
			return nil, fmt.Errorf("captured go-test-json stdout exceeded %d bytes; redirect output to --report-path", capturedStdout.limit)
		}
		return capturedStdout.buf.Bytes(), nil
	}
	return nil, statErr
}
