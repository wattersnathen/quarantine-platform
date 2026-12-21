package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRunCmd_HelpDoesNotLeakCredentials(t *testing.T) {
	t.Setenv("QUARANTINE_API_KEY", "qtk_live_super_secret_should_not_appear")
	t.Setenv("QUARANTINE_GITHUB_TOKEN", "ghs_super_secret_token_should_not_appear")

	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w

	code := runCmd([]string{"--help"})

	_ = w.Close()
	os.Stderr = origStderr

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if code != 2 {
		t.Fatalf("expected exit code 2 for --help, got %d", code)
	}
	output := buf.String()
	if strings.Contains(output, "qtk_live_super_secret_should_not_appear") {
		t.Fatalf("QUARANTINE_API_KEY leaked into --help output:\n%s", output)
	}
	if strings.Contains(output, "ghs_super_secret_token_should_not_appear") {
		t.Fatalf("QUARANTINE_GITHUB_TOKEN leaked into --help output:\n%s", output)
	}
}
