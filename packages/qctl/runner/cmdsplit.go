package runner

import (
	"fmt"
	"strings"
	"unicode"
)

// SplitCommandLine splits a command string into argv tokens respecting single quotes,
// double quotes, and POSIX backslash escapes, without invoking a shell.
//
// Inside double quotes, backslashes escape only '"', '\', '$', and '`' (and newline),
// preserving regex escape sequences such as \s, \d, and \. unchanged.
func SplitCommandLine(input string) ([]string, error) {
	runes := []rune(input)
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	for i := 0; i < len(runes); i++ {
		r := runes[i]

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
				if i+1 >= len(runes) {
					return nil, fmt.Errorf("unterminated escape in double-quoted string")
				}
				next := runes[i+1]
				switch next {
				case '"', '\\', '$', '`':
					cur.WriteRune(next)
					i++
				case '\n':
					i++
				default:
					cur.WriteRune('\\')
				}
			default:
				cur.WriteRune(r)
			}
			hasToken = true
			continue
		}

		switch {
		case r == '\\':
			if i+1 >= len(runes) {
				return nil, fmt.Errorf("unterminated escape in command string")
			}
			cur.WriteRune(runes[i+1])
			i++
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

	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in command string")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}
