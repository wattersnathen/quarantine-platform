package runner

import (
	"reflect"
	"testing"
)

func TestSplitCommandLine(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    []string
		wantErr bool
	}{
		{
			name:  "standard playwright command",
			input: `npx playwright test --reporter=json`,
			want:  []string{"npx", "playwright", "test", "--reporter=json"},
		},
		{
			name:  "double and single quoted arguments",
			input: `npx playwright test --grep-invert "@manual|@wip" --project 'Mobile Safari'`,
			want:  []string{"npx", "playwright", "test", "--grep-invert", "@manual|@wip", "--project", "Mobile Safari"},
		},
		{
			name:  "preserves regex backslashes inside double quotes",
			input: `npx playwright test --grep "checkout\s+payment\d+\.spec" --grep-invert "a\"b\\c"`,
			want:  []string{"npx", "playwright", "test", "--grep", `checkout\s+payment\d+\.spec`, "--grep-invert", `a"b\c`},
		},
		{
			name:    "unterminated quote returns error",
			input:   `npx playwright test --grep "unterminated`,
			wantErr: true,
		},
		{
			name:    "unterminated double-quote escape returns error",
			input:   `npx playwright test --grep "trailing\`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SplitCommandLine(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (%#v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}
