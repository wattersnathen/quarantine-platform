package seed

import (
	"archive/zip"
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestValidProfile(t *testing.T) {
	for _, valid := range []Profile{
		ProfileFull,
		ProfileOnboardingEmpty,
		ProfileShadowTrial,
		ProfileHighDebt,
	} {
		if !ValidProfile(valid) {
			t.Fatalf("expected profile %q to be valid", valid)
		}
	}
	for _, invalid := range []Profile{"", "prod", "FULL", "minimal"} {
		if ValidProfile(invalid) {
			t.Fatalf("expected profile %q to be invalid", invalid)
		}
	}
}

func TestValidateLocalDevResetDSN(t *testing.T) {
	allowed := []string{
		"postgres://postgres:pw@127.0.0.1:5434/quarantine_platform?sslmode=disable",
		"postgresql://postgres:pw@localhost:5432/quarantine_platform?sslmode=disable",
		"postgres://postgres:pw@[::1]:5432/quarantine_platform?sslmode=disable",
		"postgres://postgres:pw@127.0.0.2:5432/quarantine_platform?sslmode=disable",
	}
	for _, dsn := range allowed {
		if err := ValidateLocalDevResetDSN(dsn); err != nil {
			t.Fatalf("expected loopback DSN %q to pass, got: %v", dsn, err)
		}
	}

	rejected := []string{
		"",
		"   ",
		"mysql://root:pw@127.0.0.1:3306/db",
		"http://127.0.0.1:5432/db",
		"postgres://postgres:pw@postgres:5432/quarantine_platform",
		"postgres://postgres:pw@db.staging.internal:5432/quarantine_platform",
		"postgres://postgres:pw@192.168.1.10:5432/quarantine_platform",
		"postgres://postgres:pw@/quarantine_platform",
		// libpq query-parameter parser-differential bypass attempts
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?host=prod-db.internal",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?host=127.0.0.1,prod-db.internal",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?host=",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?host=/var/run/postgresql",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?HOST=prod-db.internal",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?hostaddr=10.0.0.5",
		"postgres://postgres:pw@127.0.0.1:5432/quarantine_platform?service=prod&servicefile=/tmp/pg_service.conf",
	}
	for _, dsn := range rejected {
		if err := ValidateLocalDevResetDSN(dsn); err == nil {
			t.Fatalf("expected DSN %q to be rejected", dsn)
		}
	}
}

func TestSampleArtifactGenerators(t *testing.T) {
	payloads, err := buildDriftSampleArtifacts("checkout order", "[data-testid='pay']", "AssertionError: HTTP 502")
	if err != nil {
		t.Fatalf("buildDriftSampleArtifacts failed: %v", err)
	}
	if len(payloads) != 3 {
		t.Fatalf("expected 3 sample artifacts, got %d", len(payloads))
	}

	// Verify PNG decodes cleanly at expected dimensions.
	img, err := png.Decode(bytes.NewReader(payloads[0].Data))
	if err != nil {
		t.Fatalf("decode sample PNG failed: %v", err)
	}
	if img.Bounds().Dx() != 640 || img.Bounds().Dy() != 360 {
		t.Fatalf("unexpected PNG dimensions: %v", img.Bounds())
	}

	// Verify error-context.md includes ARIA snapshot & failing details.
	md := string(payloads[1].Data)
	if !strings.Contains(md, "# Page snapshot") || !strings.Contains(md, "checkout order") || !strings.Contains(md, "[data-testid='pay']") {
		t.Fatalf("unexpected error-context.md content: %s", md)
	}

	// Verify trace.zip is a valid ZIP archive containing trace.trace and trace.network.
	zr, err := zip.NewReader(bytes.NewReader(payloads[2].Data), int64(len(payloads[2].Data)))
	if err != nil {
		t.Fatalf("open sample trace.zip failed: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range zr.File {
		seen[f.Name] = true
	}
	if !seen["trace.trace"] || !seen["trace.network"] {
		t.Fatalf("expected trace.trace and trace.network in trace.zip, got %v", seen)
	}
}
