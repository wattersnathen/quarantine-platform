package ownership

import "testing"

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

# Unowned override resets ownership
tests/checkout/unowned.spec.ts
`
	co := ParseCodeowners(raw)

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
		{"docs/guide/intro.md", true, "@acme/docs", "@acme/docs"},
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
	co := ParseCodeowners("payments/ @acme/payments-team\n")
	res := co.Match("apps/web/payments/checkout.spec.ts")
	if !res.Matched || res.OwnerHandle != "@acme/payments-team" || res.OwnerTeam != "@acme/payments-team" {
		t.Fatalf("expected unanchored dir match with team fallback handle, got %+v", res)
	}
	// Directory-only pattern `payments/` must NOT match a top-level file literally named `payments`.
	if res := co.Match("payments"); res.Matched {
		t.Fatalf("expected directory-only pattern not to match file named payments, got %+v", res)
	}
}

func TestCodeowners_CharClassGlobNotSwallowedAsSectionHeader(t *testing.T) {
	raw := `
[Checkout][2] @acme/checkout
[a-z]*.spec.ts @alice
`
	co := ParseCodeowners(raw)
	res := co.Match("tests/checkout.spec.ts")
	if !res.Matched || res.OwnerHandle != "@alice" {
		t.Fatalf("expected [a-z]*.spec.ts rule to match @alice, got %+v", res)
	}
}
