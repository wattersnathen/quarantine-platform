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
