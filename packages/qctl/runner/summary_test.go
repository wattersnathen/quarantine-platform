package runner

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

func TestFormatTerminalSummary_SeparatesBlockingMaskedDriftAndOverrides(t *testing.T) {
	mv := "mv1_skip123"
	resp := &IngestRunResponse{
		RunID:           uuid.New(),
		RepoID:          uuid.New(),
		CIVerdict:       VerdictFail,
		ManifestVersion: &mv,
		PolicyOverridesActive: PolicyOverridesSummary{
			NonDefaultKeys: []string{"sla_days"},
			ConfigRevision: "repo:acme/web",
		},
		Summary: IngestRunSummary{
			Total:                 5,
			Passed:                1,
			SkippedByManifest:     1,
			QuarantinedKnown:      1,
			QuarantinedDrift:      1,
			UnquarantinedFailures: 1,
		},
		Results: []IngestResultItem{
			{FilePath: "tests/ok.spec.ts", CanonicalName: "OK > works", VariantKey: "chromium", EffectiveOutcome: EffectivePassed},
			{FilePath: "tests/flake.spec.ts", CanonicalName: "Cart > known flake", VariantKey: "chromium", EffectiveOutcome: EffectiveQuarKnown},
			{FilePath: "tests/drift.spec.ts", CanonicalName: "Search > drifted flake", VariantKey: "webkit", EffectiveOutcome: EffectiveQuarDrift},
			{FilePath: "tests/bug.spec.ts", CanonicalName: "Checkout > real regression", VariantKey: "chromium", EffectiveOutcome: EffectiveUnquarFail},
			{FilePath: "tests/slow.spec.ts", CanonicalName: "Export > skipped spec", VariantKey: "*", EffectiveOutcome: EffectiveSkippedMan},
		},
	}
	obs := []report.TestObservation{
		{FilePath: "tests/ok.spec.ts", TestTitle: "works", RawOutcome: report.OutcomePassed},
		{FilePath: "tests/flake.spec.ts", TestTitle: "known flake", RawOutcome: report.OutcomeFailed, ErrorMessage: "TimeoutError"},
		{FilePath: "tests/drift.spec.ts", TestTitle: "drifted flake", RawOutcome: report.OutcomeFailed, ErrorMessage: "AssertionError: 500"},
		{FilePath: "tests/bug.spec.ts", TestTitle: "real regression", RawOutcome: report.OutcomeFailed, ErrorMessage: "ExpectError: cart empty"},
		{FilePath: "tests/slow.spec.ts", TestTitle: "skipped spec", RawOutcome: report.OutcomeSkippedByManifest},
	}

	out := FormatTerminalSummary(resp, obs)

	mustContain := []string{
		"FAIL",
		"Policy overrides active",
		"sla_days",
		"Blocking Failures (1)",
		"Checkout > real regression",
		"Masked Quarantined Failures",
		"Cart > known flake",
		"Drift Warnings (1)",
		"Search > drifted flake",
		"Skipped by Manifest (1)",
		"mv1_skip123",
	}
	for _, needle := range mustContain {
		if !strings.Contains(out, needle) {
			t.Errorf("terminal summary missing %q:\n%s", needle, out)
		}
	}
}

func TestSummaryAndCheckRun_StripANSIAndLinkPendingApprovals(t *testing.T) {
	mv := "mv1_ansi99"
	resp := &IngestRunResponse{
		RunID:                 uuid.New(),
		RepoID:                uuid.New(),
		CIVerdict:             VerdictFail,
		ShadowMode:            true,
		PendingApprovalsCount: 2,
		ManifestVersion:       &mv,
		Summary: IngestRunSummary{
			Total:                 2,
			UnquarantinedFailures: 1,
			SkippedByManifest:     1,
			RunErrors:             1,
		},
		Results: []IngestResultItem{
			{
				TestSpecID:       uuid.New(),
				FilePath:         "tests/checkout.spec.ts",
				CanonicalName:    "Checkout > pays",
				EffectiveOutcome: EffectiveUnquarFail,
			},
			{
				TestSpecID:       uuid.New(),
				FilePath:         "tests/skip.spec.ts",
				CanonicalName:    "Skip > excluded",
				EffectiveOutcome: EffectiveSkippedMan,
			},
		},
		RunErrors: []report.RunError{
			{Message: "\x1b[38:2::255:0:0mGlobalSetupError:\x1b[39m database `unreachable`\nline2"},
		},
	}
	obs := []report.TestObservation{
		{
			FilePath:     "tests/checkout.spec.ts",
			TestTitle:    "pays",
			RawOutcome:   report.OutcomeFailed,
			ErrorMessage: "\x1b[2mexpect(\x1b[22m\x1b[31mreceived\x1b[39m\x1b[2m).toBe(\x1b[22m\x1b[32mexpected\x1b[39m\x1b[2m)\x1b[22m\nExpected: 200\nReceived: 500",
		},
		{
			FilePath:   "tests/skip.spec.ts",
			TestTitle:  "excluded",
			RawOutcome: report.OutcomeSkippedByManifest,
		},
	}

	term := FormatTerminalSummary(resp, obs)
	if strings.Contains(term, "\x1b[") {
		t.Fatalf("terminal summary still contains ANSI escape codes:\n%q", term)
	}
	if !strings.Contains(term, "expect(received).toBe(expected)") {
		t.Fatalf("terminal summary missing cleaned error text:\n%s", term)
	}
	if !strings.Contains(term, "GlobalSetupError: database `unreachable`") {
		t.Fatalf("terminal summary missing cleaned run error:\n%s", term)
	}

	payload := BuildCheckRunPayload(GitHubChecksConfig{
		Enabled:      true,
		Repository:   "acme/web",
		HeadSHA:      "abc123",
		DashboardURL: "https://app.quarantine.dev",
	}, resp, obs)

	if strings.Contains(payload.Output.Summary, "\x1b[") || strings.Contains(payload.Output.Text, "\x1b[") {
		t.Fatalf("check run markdown still contains ANSI escape codes")
	}
	if !strings.Contains(payload.Output.Summary, "- `GlobalSetupError: database 'unreachable' line2`") {
		t.Fatalf("check run summary did not sanitize backticks/newlines in run error:\n%s", payload.Output.Summary)
	}
	if !strings.Contains(payload.Output.Summary, "[2 proposals awaiting human review](https://app.quarantine.dev/approvals)") {
		t.Fatalf("check run summary missing /approvals pending link:\n%s", payload.Output.Summary)
	}
	if !strings.Contains(payload.Output.Summary, "Shadow Mode Active") {
		t.Fatalf("check run summary missing Shadow Mode note:\n%s", payload.Output.Summary)
	}
	if !strings.Contains(payload.Output.Text, "<details>\n<summary>Skipped by Quarantine Manifest (1) (`mv1_ansi99`)</summary>") {
		t.Fatalf("check run text missing collapsed skipped-by-manifest section:\n%s", payload.Output.Text)
	}
	if len(payload.Output.Annotations) != 1 {
		t.Fatalf("expected 1 annotation, got %d", len(payload.Output.Annotations))
	}
	if strings.Contains(payload.Output.Annotations[0].Message, "\x1b[") {
		t.Fatalf("annotation message still contains ANSI escape codes: %q", payload.Output.Annotations[0].Message)
	}
	if !strings.Contains(payload.Output.Annotations[0].Message, "expect(received).toBe(expected)") {
		t.Fatalf("annotation message missing cleaned error text: %q", payload.Output.Annotations[0].Message)
	}
}
