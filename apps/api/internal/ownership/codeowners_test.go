package ownership

import (
	"errors"
	"strings"
	"testing"
)

func TestCodeowners_PrecedenceAndPatterns(t *testing.T) {
	raw := `
# Global default owner
* @acme/platform

# Extension rule (unanchored)
*.spec.ts @acme/qa @qa-lead

# Directory prefix (anchored by internal slash)
tests/checkout/** @acme/payments @alice # inline comment

# Root-anchored directory
/docs/ @acme/docs

# Single-level wildcard (MUST NOT recurse into subdirectories!)
docs/* @acme/docs-top

# Unowned override resets ownership
tests/checkout/unowned.spec.ts
`
	co, err := ParseCodeowners(raw)
	if err != nil {
		t.Fatalf("ParseCodeowners failed: %v", err)
	}

	cases := []struct {
		file       string
		wantMatch  bool
		wantHandle string
		wantTeam   string
	}{
		{"README.md", true, "@acme/platform", "@acme/platform"},
		{"e2e/auth.spec.ts", true, "@qa-lead", "@acme/qa"},
		{"tests/checkout/pay.spec.ts", true, "@alice", "@acme/payments"},
		{"tests/checkout/nested/card.spec.ts", true, "@alice", "@acme/payments"},
		{"other/tests/checkout/pay.spec.ts", true, "@qa-lead", "@acme/qa"},
		// Direct child matches `docs/*` (last match wins over `/docs/`).
		{"docs/intro.md", true, "@acme/docs-top", "@acme/docs-top"},
		// Nested descendant MUST NOT match `docs/*`, so `/docs/` wins!
		{"docs/build-app/troubleshooting.md", true, "@acme/docs", "@acme/docs"},
		{"sub/docs/intro.md", true, "@acme/platform", "@acme/platform"},
		{"tests/checkout/unowned.spec.ts", false, "", ""},
	}

	for _, tc := range cases {
		res := co.Match(tc.file)
		if res.Matched != tc.wantMatch || res.OwnerHandle != tc.wantHandle || res.OwnerTeam != tc.wantTeam {
			t.Errorf("Match(%q) = {matched:%v handle:%q team:%q}, want {matched:%v handle:%q team:%q}",
				tc.file, res.Matched, res.OwnerHandle, res.OwnerTeam,
				tc.wantMatch, tc.wantHandle, tc.wantTeam)
		}
	}
}

func TestCodeowners_UnanchoredDirAndTeamOnly(t *testing.T) {
	co, err := ParseCodeowners("payments/ @acme/payments-team\n")
	if err != nil {
		t.Fatalf("ParseCodeowners failed: %v", err)
	}
	res := co.Match("apps/web/payments/checkout.spec.ts")
	if !res.Matched || res.OwnerHandle != "@acme/payments-team" || res.OwnerTeam != "@acme/payments-team" {
		t.Fatalf("expected unanchored dir match with team fallback handle, got %+v", res)
	}
	// Directory-only pattern `payments/` must NOT match a top-level file literally named `payments`.
	if res := co.Match("payments"); res.Matched {
		t.Fatalf("expected directory-only pattern not to match file named payments, got %+v", res)
	}
}

func TestCodeowners_IgnoresUnsupportedBracketRangesAndRejectsOversizedFiles(t *testing.T) {
	raw := `
* @acme/platform
[a-z]*.spec.ts @alice
!excluded.spec.ts @bob
`
	co, err := ParseCodeowners(raw)
	if err != nil {
		t.Fatalf("ParseCodeowners failed: %v", err)
	}
	// GitHub CODEOWNERS does not support [a-z] character ranges; fallback `*` must win.
	res := co.Match("checkout.spec.ts")
	if !res.Matched || res.OwnerHandle != "@acme/platform" {
		t.Fatalf("expected unsupported bracket-range rule ignored and fallback @acme/platform to match, got %+v", res)
	}

	// Oversized file (>3 MB) returns explicit ErrCodeownersTooLarge instead of silent truncation.
	huge := strings.Repeat("# comment\n", (MaxCodeownersBytes/10)+100)
	if _, err := ParseCodeowners(huge); !errors.Is(err, ErrCodeownersTooLarge) {
		t.Fatalf("expected ErrCodeownersTooLarge for >3MB file, got %v", err)
	}

	// Adversarial deeply segmented path fails fast within budget (CWE-400).
	deepPath := strings.Repeat("a/", 5000) + "x.spec.ts"
	if res := co.Match(deepPath); res.Matched {
		t.Fatalf("expected over-segmented target path rejected cleanly, got %+v", res)
	}
}
