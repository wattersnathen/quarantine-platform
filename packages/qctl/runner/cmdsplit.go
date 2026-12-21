package runner

import (
	"fmt"
	"strings"
	"unicode"
)

// SplitCommandLine splits a command string into argv tokens respecting single quotes,
// double quotes, and backslash escapes, without invoking a shell (preventing shell injection).
func SplitCommandLine(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for _, r := range input {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			hasToken = true
			continue
		}

		if inSingle {
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
			hasToken = true
			continue
		}

		if inDouble {
			switch r {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
			hasToken = true
			continue
		}

		switch {
		case r == '\\':
			escaped = true
			hasToken = true
		case r == '\'':
			inSingle = true
			hasToken = true
		case r == '"':
			inDouble = true
			hasToken = true
		case unicode.IsSpace(r):
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteRune(r)
			hasToken = true
		}
	}

	if escaped || inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote or escape in command string")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}
