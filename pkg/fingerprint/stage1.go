package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

const maxStackFrames = 5

// FailureInput holds the raw failure fields reported by a test runner.
type FailureInput struct {
	ErrorType     string
	ErrorMessage  string
	StackTrace    string
	FailedLocator string
}

// Stage1Fingerprint is the deterministic, <1ms server-computed structural fingerprint
// used on the CI ingestion hot path (Invariant #6 & #12).
type Stage1Fingerprint struct {
	StructuralHash    string   `json:"structural_hash"`
	ErrorType         string   `json:"error_type"`
	NormalizedMessage string   `json:"normalized_message"`
	StackAnchor       []string `json:"stack_anchor"`
	FailedLocator     string   `json:"failed_locator"`
}

var (
	ansiRe                 = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	isoTimestampRe         = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	uuidRe                 = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	ipv4PortRe             = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?\b`)
	hostPortRe             = regexp.MustCompile(`(?i)(localhost|127\.0\.0\.1|[a-z0-9.-]+\.[a-z]{2,}):\d{2,5}\b`)
	hexAddrRe              = regexp.MustCompile(`(?i)\b0x[0-9a-f]{4,}\b`)
	longHexRe              = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	reactIDRe              = regexp.MustCompile(`:r[0-9a-zA-Z]+:`)
	generatedFrameworkIDRe = regexp.MustCompile(`(?i)\b(pw-id|react-select|radix|mui|headlessui)[-_][0-9a-z_-]{2,}\b`)
	dynamicNumericIDRe     = regexp.MustCompile(`(?i)\b(item|row|node|user|order|session)[-_][0-9a-z]*\d[0-9a-z]*\b`)
	durationRe             = regexp.MustCompile(`\b\d+(?:\.\d+)?\s*(?:ms|s|sec|secs|seconds|m|min)\b`)
	bareNumRe              = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	multiSpaceRe           = regexp.MustCompile(`\s+`)

	errTypePrefixRe     = regexp.MustCompile(`(?m)^([A-Za-z][A-Za-z0-9_]*Error)\s*:`)
	pyExceptionPrefixRe = regexp.MustCompile(`(?m)^(?:E\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z][A-Za-z0-9_]*(?:Error|Exception)|Failed)\s*:`)
	locatorExtract      = regexp.MustCompile(`(?i)(?:waiting for\s+)?(locator\([^)]+\)|getBy[A-Za-z]+\([^)]+\)|selector\s+"[^"]+"|selector\s+'[^']+')`)

	// Matches JS/TS stack frames like:
	//   at CheckoutPage.submit (/app/tests/checkout.spec.ts:42:18)
	//   at /app/tests/checkout.spec.ts:42:18
	jsStackWithFuncRe = regexp.MustCompile(`^\s*at\s+([^\s(]+)\s+\((.+?)(?::\d+:\d+|:\d+)?\)\s*$`)
	jsStackPathOnlyRe = regexp.MustCompile(`^\s*at\s+(.+?)(?::\d+:\d+|:\d+)?\s*$`)
	// Matches standard Python traceback frames:
	//   File "/app/tests/test_billing.py", line 42, in test_charge
	pyTracebackFrameRe = regexp.MustCompile(`^\s*File\s+"([^"]+)",\s+line\s+\d+(?:,\s+in\s+([^\s]+))?`)
	// Matches Pytest short/native traceback frames (POSIX & Windows, including paths with spaces):
	//   tests/test_billing.py:42: in test_charge
	//   tests/billing cases/test_billing.py:42: in test_charge
	//   C:\repo\tests\test_billing.py:42: in test_charge
	pytestShortFrameRe = regexp.MustCompile(`^\s*((?:[A-Za-z]:)?[^:\r\n]+?\.py):\d+:\s+in\s+(\S+)\s*$`)
	// Matches Go / generic file:line frames.
	fileLineRe = regexp.MustCompile(`([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+):\d+(?::\d+)?`)
	// Matches POSIX and Windows CPython standard-library frames (without matching app paths like /lib/python-client.ts).
	posixPythonStdlibRe = regexp.MustCompile(`/lib/python\d+(?:\.\d+)?/`)
	winPythonStdlibRe   = regexp.MustCompile(`(?:^|/)python\d+/lib/`)
)

// ComputeStage1 runs the deterministic Stage 1 normalizer and hashes
// (error_type, normalized_message_template, top_3_to_5_app_stack_frames, failed_locator).
func ComputeStage1(in FailureInput) Stage1Fingerprint {
	cleanMsg := stripANSI(in.ErrorMessage)
	cleanStack := stripANSI(in.StackTrace)
	cleanLocator := stripANSI(in.FailedLocator)

	errType := strings.TrimSpace(in.ErrorType)
	if errType == "" {
		errType = inferErrorType(cleanMsg, cleanStack)
	}

	if cleanLocator == "" {
		cleanLocator = extractLocator(cleanMsg)
		if cleanLocator == "" {
			cleanLocator = extractLocator(cleanStack)
		}
	}
	normLocator := normalizeLocator(cleanLocator)
	normMsg := NormalizeMessage(cleanMsg)
	stackAnchor := NormalizeStackAnchor(cleanStack, maxStackFrames)

	return Stage1Fingerprint{
		StructuralHash:    ComputeStage1Hash(errType, normMsg, stackAnchor, normLocator),
		ErrorType:         errType,
		NormalizedMessage: normMsg,
		StackAnchor:       stackAnchor,
		FailedLocator:     normLocator,
	}
}

// ComputeStage1Hash computes the canonical SHA-256 structural hash from already-normalized
// Stage 1 fingerprint components.
func ComputeStage1Hash(errType, normMsg string, stackAnchor []string, normLocator string) string {
	canonical := strings.Join([]string{
		errType,
		normMsg,
		strings.Join(stackAnchor, "\n"),
		normLocator,
	}, "\n---\n")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// RewriteStackAnchorPath rewrites any stack anchor frame referencing oldPath (with optional
// "#funcName" suffix or normalized workspace prefix) to newPath so renamed spec files
// preserve exact Stage 1 structural_hash matching without spurious DRIFT_DETECTED alerts.
func RewriteStackAnchorPath(anchor []string, oldPath, newPath string) ([]string, bool) {
	normOld := NormalizeFilePath(oldPath)
	normNew := NormalizeFilePath(newPath)
	if normOld == "" || normNew == "" || normOld == normNew || len(anchor) == 0 {
		return nil, false
	}

	rewritten := make([]string, len(anchor))
	changed := false
	for i, frame := range anchor {
		pathPart := frame
		fnSuffix := ""
		if idx := strings.IndexByte(frame, '#'); idx >= 0 {
			pathPart = frame[:idx]
			fnSuffix = frame[idx:]
		}
		normFramePath := NormalizeFilePath(pathPart)
		switch {
		case normFramePath == normOld:
			rewritten[i] = normNew + fnSuffix
			changed = true
		case strings.HasSuffix(normFramePath, "/"+normOld):
			prefix := normFramePath[:len(normFramePath)-len(normOld)]
			rewritten[i] = prefix + normNew + fnSuffix
			changed = true
		default:
			rewritten[i] = frame
		}
	}
	if !changed {
		return nil, false
	}
	return rewritten, true
}

// NormalizeMessage strips ANSI codes and replaces volatile runtime values
// (timestamps, UUIDs, ephemeral ports, memory addresses, dynamic IDs, numbers)
// with stable placeholders.
func NormalizeMessage(raw string) string {
	s := stripANSI(raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Limit to first 512 chars of normalized signal to ignore giant HTML/JSON dumps after the core message.
	if len(s) > 2048 {
		s = s[:2048]
	}

	// Fast-path guards avoid unnecessary regex scans when candidate markers are absent.
	if strings.Contains(s, ":") {
		s = isoTimestampRe.ReplaceAllString(s, "<TIMESTAMP>")
	}
	if strings.Contains(s, "-") {
		s = uuidRe.ReplaceAllString(s, "<UUID>")
	}
	if strings.Contains(s, ".") {
		s = ipv4PortRe.ReplaceAllString(s, "<IP>")
	}
	if strings.Contains(s, ":") {
		s = hostPortRe.ReplaceAllString(s, "$1:<PORT>")
		s = reactIDRe.ReplaceAllString(s, "<REACT_ID>")
	}
	if strings.Contains(s, "0x") || strings.Contains(s, "0X") {
		s = hexAddrRe.ReplaceAllString(s, "<HEX>")
	}
	s = longHexRe.ReplaceAllString(s, "<HEX>")
	if strings.ContainsAny(s, "-_") {
		s = generatedFrameworkIDRe.ReplaceAllString(s, "$1-<ID>")
		s = dynamicNumericIDRe.ReplaceAllString(s, "$1-<ID>")
	}
	if strings.ContainsAny(s, "0123456789") {
		s = durationRe.ReplaceAllString(s, "<DURATION>")
		s = bareNumRe.ReplaceAllString(s, "<NUM>")
	}
	s = strings.Join(strings.Fields(s), " ")

	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

// NormalizeStackAnchor extracts up to maxFrames application stack frames,
// preferring non-framework frames and stripping volatile line/column numbers.
func NormalizeStackAnchor(rawStack string, maxFrames int) []string {
	if maxFrames <= 0 {
		maxFrames = maxStackFrames
	}
	cleaned := stripANSI(rawStack)
	lines := strings.Split(cleaned, "\n")

	appFrames := make([]string, 0, maxFrames)
	fallbackFrames := make([]string, 0, maxFrames)

	for _, line := range lines {
		rawPath, fnName, ok := parseRawStackFrame(line)
		if !ok {
			continue
		}
		// Classify framework frames BEFORE stripping workspace prefixes so paths like
		// `/repo/node_modules/pkg/src/worker.js` are not misclassified as app frames.
		isFramework := isFrameworkFrame(rawPath)
		normPath := normalizeFramePath(rawPath)
		if normPath == "" {
			continue
		}
		frame := normPath
		if fnName != "" {
			frame = normPath + "#" + fnName
		}
		if isFramework {
			if len(fallbackFrames) < maxFrames {
				fallbackFrames = append(fallbackFrames, frame)
			}
			continue
		}
		appFrames = append(appFrames, frame)
		if len(appFrames) >= maxFrames {
			break
		}
	}

	if len(appFrames) > 0 {
		return appFrames
	}
	return fallbackFrames
}

func parseRawStackFrame(line string) (rawPath string, fnName string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", false
	}

	if m := jsStackWithFuncRe.FindStringSubmatch(trimmed); len(m) == 3 {
		return strings.TrimSpace(m[2]), strings.TrimSpace(m[1]), true
	}

	if m := jsStackPathOnlyRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return strings.TrimSpace(m[1]), "", true
	}

	if m := pyTracebackFrameRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		fn := ""
		if len(m) >= 3 {
			fn = strings.TrimSpace(m[2])
		}
		return strings.TrimSpace(m[1]), fn, true
	}

	if m := pytestShortFrameRe.FindStringSubmatch(trimmed); len(m) == 3 {
		return strings.TrimSpace(m[1]), strings.TrimSpace(m[2]), true
	}

	if m := fileLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return strings.TrimSpace(m[1]), "", true
	}

	return "", "", false
}

func normalizeFramePath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "file://")
	s = strings.ReplaceAll(s, "\\", "/")
	// Strip workspace prefixes so CI runners (/home/runner/work/repo/...) and local dev
	// (/Users/dev/repo/...) produce identical relative anchors when possible.
	// Preserve legacy anchor paths for non-Python frames (only strip "/test/" for .py files
	// so existing stored JS/TS/Playwright signatures under /test/ never shift).
	markers := []string{"/tests/", "/e2e/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}
	if strings.HasSuffix(strings.ToLower(s), ".py") {
		markers = []string{"/tests/", "/test/", "/e2e/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}
	}
	for _, marker := range markers {
		if idx := strings.Index(s, marker); idx >= 0 {
			s = s[idx+1:]
			break
		}
	}
	return NormalizeFilePath(s)
}

func isFrameworkFrame(frame string) bool {
	lower := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(frame)), "\\", "/")
	if strings.HasPrefix(lower, "_pytest/") ||
		strings.HasPrefix(lower, "pluggy/") ||
		strings.HasPrefix(lower, "<frozen ") ||
		posixPythonStdlibRe.MatchString(lower) ||
		winPythonStdlibRe.MatchString(lower) {
		return true
	}
	frameworkMarkers := []string{
		"node_modules/",
		"node:internal/",
		"playwright-core/",
		"@playwright/",
		"@vitest/",
		"vitest/dist/",
		"tinypool/",
		"internal/process/",
		"internal/modules/",
		"site-packages/",
		"dist-packages/",
		"/_pytest/",
		"/pluggy/",
		"/importlib/",
	}
	for _, m := range frameworkMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func inferErrorType(msg, stack string) string {
	if m := errTypePrefixRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := errTypePrefixRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	if m := pyExceptionPrefixRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := pyExceptionPrefixRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "timeout") && strings.Contains(lower, "exceeded"):
		return "TimeoutError"
	case strings.Contains(lower, "expect("):
		return "ExpectError"
	case msg != "":
		return "Error"
	default:
		return "UnknownError"
	}
}

func extractLocator(text string) string {
	if m := locatorExtract.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func normalizeLocator(loc string) string {
	s := strings.TrimSpace(stripANSI(loc))
	if s == "" {
		return ""
	}
	s = uuidRe.ReplaceAllString(s, "<UUID>")
	s = reactIDRe.ReplaceAllString(s, "<REACT_ID>")
	s = generatedFrameworkIDRe.ReplaceAllString(s, "$1-<ID>")
	s = dynamicNumericIDRe.ReplaceAllString(s, "$1-<ID>")
	s = multiSpaceRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	return ansiRe.ReplaceAllString(s, "")
}
