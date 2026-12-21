package runner

import (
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

// Execute runs the full qctl CI loop:
//  1. Optional pre-run skip manifest fetch (strict timeout, fail-open, zero local cache).
//  2. Discovery-time exclusion for skip-mode specs (Playwright --grep-invert) so native
//     reports are not cluttered with skipped rows.
//  3. Transparent child-command execution streaming stdout/stderr.
//  4. Parsing via shared pkg/report and synthesizing skipped_by_manifest observations.
//  5. Uploading raw observations to POST /api/v1/ingest/runs (server-authoritative
//     test_key, Stage 1 fingerprint, policy resolution, and ci_verdict).
//  6. Obeying server ci_verdict with strict fail-open fallback on API/parse outages.
//  7. Rendering CLI summary, GitHub Step Summary, GitHub Action outputs, and optional
//     GitHub Check Run annotations (fail-open).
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

	// 1. Optional pre-run skip manifest fetch (strict timeout, fail-open, zero local cache).
	var manifestVersion string
	skipPlan := SkipPlan{Command: append([]string(nil), cfg.Command...)}

	if cfg.SkipManifest {
		manifest, err := apiClient.FetchSkipManifest(ctx, cfg.RepoID)
		if err != nil {
			fmt.Fprintf(stderr, "[qctl] warning: skip manifest fetch failed (%v); failing open and running full suite\n", err)
		} else if manifest != nil {
			manifestVersion = strings.TrimSpace(manifest.ManifestVersion)
			if len(manifest.Items) > 0 && cfg.ReportFormat == "playwright-json" {
				skipPlan = PlanPlaywrightDiscoverySkip(cfg.Command, cfg.Suite, manifest.Items)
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

	// 2. Prepare report path hygiene so a runner crash can NEVER ingest a stale report.
	if dir := filepath.Dir(cfg.ReportPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	_ = os.Remove(cfg.ReportPath)

	// 3. Execute wrapped test command transparently, streaming stdout/stderr live.
	nativeExitCode, execErr := runChildCommand(ctx, skipPlan.Command, cfg, stdout, stderr)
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

	// 4. Read and parse raw test report via shared pkg/report.
	rawReportBytes, readErr := os.ReadFile(cfg.ReportPath)
	if readErr != nil {
		// Edge case: Playwright exits non-zero ("No tests found") without writing a report
		// only if every single spec was excluded by discovery-time skip; still fail open
		// safely whenever report is missing so genuine runner crashes are never masked.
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
	ingestReq := IngestRunRequest{
		RepoID:          cfg.RepoID,
		RunType:         cfg.RunType,
		GithubRunID:     cfg.GithubRunID,
		Branch:          cfg.Branch,
		CommitSHA:       cfg.CommitSHA,
		PRNumber:        cfg.PRNumber,
		ManifestVersion: manifestVersion,
		Observations:    allObservations,
		RunErrors:       parsedReport.RunErrors,
	}

	ingestResp, ingestErr := apiClient.IngestRun(ctx, ingestReq)
	if ingestErr != nil {
		outcome.FailOpen = true
		outcome.FailOpenReason = fmt.Sprintf("ingest API error (%v)", ingestErr)
		fmt.Fprintf(stderr, "[qctl] warning: %s; failing open with runner exit code %d\n", outcome.FailOpenReason, nativeExitCode)
		return outcome, nil
	}

	outcome.IngestResponse = ingestResp
	if ingestResp.CIVerdict == VerdictPass {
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
		checkID, err := PublishCheckRun(ctx, cfg.HTTPClient, checkCfg, ingestResp, allObservations)
		if err != nil {
			fmt.Fprintf(stderr, "[qctl] warning: failed to publish GitHub Check Run (%v); preserving authoritative verdict %q\n",
				err, ingestResp.CIVerdict)
		} else {
			outcome.CheckRunPublished = true
			outcome.CheckRunID = checkID
		}
	}

	return outcome, nil
}

func validateConfig(cfg *Config) error {
	if strings.TrimSpace(cfg.APIURL) == "" {
		return errors.New("api-url is required")
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return errors.New("api-key is required")
	}
	if cfg.RepoID == uuid.Nil {
		return errors.New("repo-id is required")
	}
	cfg.ReportFormat = strings.TrimSpace(cfg.ReportFormat)
	switch cfg.ReportFormat {
	case "playwright-json", "junit":
	default:
		return fmt.Errorf("unsupported report-format %q (supported: playwright-json, junit)", cfg.ReportFormat)
	}
	if strings.TrimSpace(cfg.ReportPath) == "" {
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

	env := os.Environ()
	if len(cfg.Env) > 0 {
		env = append(env, cfg.Env...)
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
