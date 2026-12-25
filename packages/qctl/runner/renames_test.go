package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestParseGitDiffNameStatusZ(t *testing.T) {
	// Mix of M (2 tokens), R100 (3 tokens with spaces), C090 (3 tokens), A (2 tokens), R087 (3 tokens).
	raw := []byte(
		"M\x00README.md\x00" +
			"R100\x00tests/old dir/cart.spec.ts\x00tests/new dir/cart.spec.ts\x00" +
			"C095\x00tests/base.spec.ts\x00tests/copy.spec.ts\x00" +
			"A\x00tests/brand_new.spec.ts\x00" +
			"R087\x00src/a.test.go\x00src/b.test.go\x00",
	)
	pairs := ParseGitDiffNameStatusZ(raw)
	if len(pairs) != 2 {
		t.Fatalf("expected 2 renames, got %+v", pairs)
	}
	if pairs[0].OldPath != "tests/old dir/cart.spec.ts" || pairs[0].NewPath != "tests/new dir/cart.spec.ts" {
		t.Fatalf("unexpected pair[0]: %+v", pairs[0])
	}
	if pairs[1].OldPath != "src/a.test.go" || pairs[1].NewPath != "src/b.test.go" {
		t.Fatalf("unexpected pair[1]: %+v", pairs[1])
	}
}

func TestDetectGitRenames_RejectsFlagInjectionAndDetectsMove(t *testing.T) {
	tmp := t.TempDir()
	if _, err := DetectGitRenames(context.Background(), tmp, "--exec=evil", "HEAD"); err == nil {
		t.Fatalf("expected leading-dash ref to be rejected")
	}

	runGit := func(args ...string) {
		t.Helper()
		fullArgs := append([]string{"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
		cmd := exec.Command("git", fullArgs...)
		cmd.Dir = tmp
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(tmp, "old.spec.ts"), []byte("test('a', () => {});\n"), 0o644); err != nil {
		t.Fatalf("write old.spec.ts: %v", err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	runGit("mv", "old.spec.ts", "renamed.spec.ts")
	runGit("commit", "-m", "rename")

	pairs, err := DetectGitRenames(context.Background(), tmp, "HEAD~1", "HEAD")
	if err != nil {
		t.Fatalf("DetectGitRenames: %v", err)
	}
	if len(pairs) != 1 || pairs[0].OldPath != "old.spec.ts" || pairs[0].NewPath != "renamed.spec.ts" {
		t.Fatalf("unexpected renames: %+v", pairs)
	}
}

func TestStaleReportRemovalAndGoTestEmptyReportPath(t *testing.T) {
	tmp := t.TempDir()

	// Regression H5: Non-empty .xcresult bundle directory MUST be removed cleanly on repeat runs.
	xcDir := filepath.Join(tmp, "TestResults.xcresult")
	if err := os.MkdirAll(filepath.Join(xcDir, "Data"), 0o755); err != nil {
		t.Fatalf("mkdir xcresult: %v", err)
	}
	if err := os.WriteFile(filepath.Join(xcDir, "Info.plist"), []byte("plist"), 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	if err := removeStaleReportPath("xcresult", xcDir); err != nil {
		t.Fatalf("expected .xcresult directory removal to succeed, got %v", err)
	}
	if _, err := os.Stat(xcDir); !os.IsNotExist(err) {
		t.Fatalf("expected .xcresult directory to be removed")
	}

	// Non-.xcresult directories MUST NOT be recursively deleted.
	otherDir := filepath.Join(tmp, "not-a-bundle")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatalf("mkdir otherDir: %v", err)
	}
	if err := removeStaleReportPath("xcresult", otherDir); err == nil {
		t.Fatalf("expected refusal to remove non-.xcresult directory")
	}

	// Regression H5: go-test-json MUST accept empty ReportPath and read captured stdout buffer.
	buf := &boundedBuffer{limit: 1024}
	_, _ = buf.Write([]byte(`{"Action":"pass","Package":"example.com/a","Test":"TestA","Elapsed":0.01}` + "\n"))
	got, err := readReportBytes(context.Background(), "go-test-json", "", buf)
	if err != nil {
		t.Fatalf("expected go-test-json empty reportPath to read captured stdout, got %v", err)
	}
	if len(got) == 0 {
		t.Fatalf("expected non-empty captured stdout bytes")
	}
}
