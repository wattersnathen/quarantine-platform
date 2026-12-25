package quarantine

import (
	"strings"
	"testing"
)

func TestRedactSensitiveText_QuotedAndUnquotedSecrets(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		mustHide []string
		mustKeep []string
	}{
		{
			name:     "quoted json password and api_key",
			input:    `failure payload {"password":"super-secret-value","api_key": "ak_1234567890","user":"alice"}`,
			mustHide: []string{"super-secret-value", "ak_1234567890"},
			mustKeep: []string{`"user":"alice"`, "[REDACTED]"},
		},
		{
			name:     "unquoted password in test title",
			input:    `login password=example-secret works`,
			mustHide: []string{"example-secret"},
			mustKeep: []string{"login ", "password=[REDACTED]", " works"},
		},
		{
			name:     "bearer and jwt and slack token",
			input:    `Authorization: Bearer abcdefgh12345678 xoxb-123456789012-abcdef`,
			mustHide: []string{"abcdefgh12345678", "xoxb-123456789012-abcdef"},
			mustKeep: []string{"Bearer [REDACTED]", "[REDACTED_TOKEN]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSensitiveText(tc.input)
			for _, h := range tc.mustHide {
				if strings.Contains(got, h) {
					t.Fatalf("redacted output leaked %q: %s", h, got)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(got, k) {
					t.Fatalf("redacted output missing %q: %s", k, got)
				}
			}
		})
	}
}
