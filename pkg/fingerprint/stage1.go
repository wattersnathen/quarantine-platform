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
	goroutineIDRe          = regexp.MustCompile(`\bgoroutine\s+\d+\b`)
	rustMsgFileLineColRe   = regexp.MustCompile(`(\.rs):\d+:\d+`)
	durationRe             = regexp.MustCompile(`\b\d+(?:\.\d+)?\s*(?:ms|s|sec|secs|seconds|m|min)\b`)
	bareNumRe              = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	multiSpaceRe           = regexp.MustCompile(`\s+`)

	errTypePrefixRe           = regexp.MustCompile(`(?m)^([A-Za-z][A-Za-z0-9_]*Error)\s*:`)
	rubyExceptionRe           = regexp.MustCompile(`(?m)^([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)+)\s*:`)
	rubyExceptionStandaloneRe = regexp.MustCompile(`(?m)^([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)+(?:Error|Exception|Failure|NotFound|Timeout))\s*$`)
	pyExceptionPrefixRe       = regexp.MustCompile(`(?m)^(?:E\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z][A-Za-z0-9_]*(?:Error|Exception)|Failed)\s*:`)
	dottedExceptionLineRe     = regexp.MustCompile(`(?m)^(?:Caused by:\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)+([A-Za-z][A-Za-z0-9_]*(?:Error|Exception|Failure|Throwable))(?:\s*:|\s*$)`)
	xunitAssertFailureRe      = regexp.MustCompile(`(?m)^Assert\.[A-Za-z0-9_]+\(\)\s+Failure`)
	goPanicPrefixRe           = regexp.MustCompile(`(?m)^panic:\s*`)
	goFatalPrefixRe           = regexp.MustCompile(`(?m)^fatal error:\s*`)
	rustBacktickAssertionRe   = regexp.MustCompile(`(?i)\bassertion\s+` + "`" + `[^` + "`" + `]+` + "`" + `\s+failed\b`)
	rustGenericAssertionRe    = regexp.MustCompile(`(?i)\bassertion\s+failed\b`)
	rustPanicHeaderRe         = regexp.MustCompile(`thread\s+'[^']*'\s+panicked\s+at\b`)
	rustSourceFileRe          = regexp.MustCompile(`\.rs:\d+`)
	locatorExtract            = regexp.MustCompile(`(?i)(?:waiting for\s+)?(locator\([^)]+\)|getBy[A-Za-z]+\([^)]+\)|selector\s+"[^"]+"|selector\s+'[^']+')`)

	// Matches Rust panic header lines (Rust 1.73+ and legacy format):
	//   thread 'billing::tests::charges_card' panicked at src/billing/client.rs:42:9:
	//   thread 'billing::tests::charges_card' panicked at 'assertion failed', src/billing/client.rs:42:9
	rustPanicFrameRe = regexp.MustCompile(`thread\s+'[^']*'\s+panicked\s+at\s+(?:'[^']*',\s+)?((?:[A-Za-z]:)?[^:\r\n]+?\.rs):\d+(?::\d+)?`)
	// Matches Rust backtrace location & symbol lines:
	//   2: billing::client::charge::h1a2b3c4d5e6f7890
	//             at ./src/billing/client.rs:42:9
	rustBacktraceAtRe  = regexp.MustCompile(`^\s*at\s+((?:[A-Za-z]:)?[^:\r\n]+?\.rs):\d+(?::\d+)?\s*$`)
	rustBacktraceSymRe = regexp.MustCompile(`^\d+:\s+(?:0x[0-9a-fA-F]+\s+-\s+)?(.+?)(?:::h[0-9a-f]{16})?\s*$`)

	// Matches Java/JVM stack frames (including optional JDK 9+ module/classloader prefix):
	//   at com.acme.billing.CheckoutService.charge(CheckoutService.java:42)
	//   at java.base/java.lang.Thread.run(Thread.java:1583)
	//   at app//com.acme.billing.CheckoutTest.testCharge(CheckoutTest.java:18)
	javaStackFrameRe    = regexp.MustCompile(`^\s*at\s+(?:[A-Za-z0-9_.$]+/)?(?:[A-Za-z0-9_.$]+//)?([A-Za-z0-9_.$]+)\.([A-Za-z0-9_$<>]+)\(([A-Za-z0-9_.-]+\.(?:java|kt|scala|groovy))(?::\d+)?\)\s*$`)
	javaNoSourceFrameRe = regexp.MustCompile(`^\s*at\s+(?:[A-Za-z0-9_.$]+/)?(?:[A-Za-z0-9_.$]+//)?([A-Za-z0-9_.$]+)\.([A-Za-z0-9_$<>]+)\((?:Unknown Source|Native Method)\)\s*$`)

	// Matches C# / .NET stack frames (with and without PDB source location):
	//   at Billing.Tests.CheckoutTests.ChargesCard(String currency) in C:\repo\tests\CheckoutTests.cs:line 42
	//   at System.Net.Http.HttpClient.SendAsync(HttpRequestMessage request)
	csharpStackWithFileRe = regexp.MustCompile(`^\s*at\s+([^\r\n]+?)\s+in\s+((?:[A-Za-z]:)?[^\r\n]+?\.cs):line\s+\d+\s*$`)
	csharpStackNoFileRe   = regexp.MustCompile(`^\s*at\s+([A-Za-z_][A-Za-z0-9_` + "`" + `<>+\[\], .]*\.[A-Za-z_][A-Za-z0-9_` + "`" + `<>+\[\],]*)\([^:/\\\r\n]*\)\s*$`)

	// Matches Ruby / RSpec backtrace frames (both Ruby <3.4 `method' and Ruby 3.4+ 'method'):
	//   /home/runner/work/app/spec/models/billing_spec.rb:44:in `block (3 levels) in <top (required)>'
	//   app/services/charge.rb:18:in 'Charge#call'
	rubyFrameRe = regexp.MustCompile(`^\s*(?:from\s+)?((?:[A-Za-z]:)?[^:\r\n]+?\.rb):\d+(?::in\s+[` + "`" + `']([^'` + "`" + `\r\n]+)'?)?\s*$`)

	// Matches Go panic / runtime.Stack file:line frames (indented or trimmed by go-test-json, optional +0x... offset):
	//   	/home/runner/work/acme/internal/billing/client.go:42 +0x1a8
	goStackFileLineRe = regexp.MustCompile(`^\s*((?:[A-Za-z]:)?[^:\r\n\t]+?\.go):\d+(?:\s+\+0x[0-9a-fA-F]+)?\s*$`)
	goStackFuncRe     = regexp.MustCompile(`^([A-Za-z0-9_./*()\[\]-]+)\(.*\)\s*$`)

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
	// Matches Go test output / generic file:line frames.
	fileLineRe = regexp.MustCompile(`([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+):\d+(?::\d+)?`)
	// Matches POSIX and Windows CPython standard-library frames (without matching app paths like /lib/python-client.ts).
	posixPythonStdlibRe = regexp.MustCompile(`/lib/python\d+(?:\.\d+)?/`)
	winPythonStdlibRe   = regexp.MustCompile(`(?:^|/)python\d+/lib/`)
	// Matches Ruby stdlib/versioned runtime paths (without matching app repos named /ruby/).
	rubyRuntimeDirRe = regexp.MustCompile(`/ruby/\d+(?:\.\d+)*/`)
)

// ComputeStage1 runs the deterministic Stage 1 normalizer with platform defaults and hashes
// (error_type, normalized_message_template, top_3_to_5_app_stack_frames, failed_locator).
func ComputeStage1(in FailureInput) Stage1Fingerprint {
	return ComputeStage1WithCompiled(in, CompiledStage1Options{})
}

// ComputeStage1WithOptions validates/compiles opts (falling back safely to defaults on error)
// and computes the Stage 1 structural fingerprint.
func ComputeStage1WithOptions(in FailureInput, opts Stage1Options) Stage1Fingerprint {
	if opts.IsEmpty() {
		return ComputeStage1WithCompiled(in, CompiledStage1Options{})
	}
	compiled, err := CompileStage1Options(opts)
	if err != nil {
		return ComputeStage1WithCompiled(in, CompiledStage1Options{})
	}
	return ComputeStage1WithCompiled(in, compiled)
}

// ComputeStage1WithCompiled runs the deterministic Stage 1 normalizer using pre-compiled
// declarative RE2 scrubbers and custom framework frame ignore prefixes.
func ComputeStage1WithCompiled(in FailureInput, compiled CompiledStage1Options) Stage1Fingerprint {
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
	normMsg := normalizeMessageWithCompiled(cleanMsg, compiled)
	stackAnchor := normalizeStackAnchorWithCompiled(cleanStack, maxStackFrames, compiled)

	return Stage1Fingerprint{
		StructuralHash:    ComputeStage1Hash(errType, normMsg, stackAnchor, normLocator),
		ErrorType:         errType,
		NormalizedMessage: normMsg,
		StackAnchor:       stackAnchor,
		FailedLocator:     normLocator,
	}
}

// ComputeStage1LegacyGoCompat computes the exact pre-Slice-9A Stage 1 fingerprint for Go
// failures so existing pre-9A active Go quarantines (stored under rules_revision = ”)
// continue matching QUARANTINED_KNOWN across deployment without spurious DRIFT_DETECTED alerts.
// Returns (fp, true) only when the failure carries Go signals (.go: frames or goroutine/panic text).
func ComputeStage1LegacyGoCompat(in FailureInput) (Stage1Fingerprint, bool) {
	cleanMsg := stripANSI(in.ErrorMessage)
	cleanStack := stripANSI(in.StackTrace)
	if !strings.Contains(cleanMsg, ".go:") &&
		!strings.Contains(cleanStack, ".go:") &&
		!strings.Contains(cleanMsg, "goroutine ") &&
		!strings.Contains(cleanStack, "goroutine ") &&
		!goPanicPrefixRe.MatchString(cleanMsg) &&
		!goPanicPrefixRe.MatchString(cleanStack) {
		return Stage1Fingerprint{}, false
	}

	cleanLocator := stripANSI(in.FailedLocator)
	errType := strings.TrimSpace(in.ErrorType)
	if errType == "" {
		errType = inferLegacyErrorType(cleanMsg, cleanStack)
	}
	if cleanLocator == "" {
		cleanLocator = extractLocator(cleanMsg)
		if cleanLocator == "" {
			cleanLocator = extractLocator(cleanStack)
		}
	}
	normLocator := normalizeLocator(cleanLocator)
	normMsg := normalizeLegacyMessage(cleanMsg)
	stackAnchor := normalizeLegacyStackAnchor(cleanStack, maxStackFrames)
	return Stage1Fingerprint{
		StructuralHash:    ComputeStage1Hash(errType, normMsg, stackAnchor, normLocator),
		ErrorType:         errType,
		NormalizedMessage: normMsg,
		StackAnchor:       stackAnchor,
		FailedLocator:     normLocator,
	}, true
}

func inferLegacyErrorType(msg, stack string) string {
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

func normalizeLegacyMessage(raw string) string {
	s := strings.ReplaceAll(stripANSI(raw), "\x00", "")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = truncateUTF8(s, 2048)
	if strings.Contains(s, ":") {
		s = isoTimestampRe.ReplaceAllString(s, "<TIMESTAMP>")
	}
	if strings.Contains(s, "-") {
		s = uuidRe.ReplaceAllString(s, "<UUID>")
	}
	if strings.Contains(s, ".") {
		s = ipv4PortRe.ReplaceAllString(s, "<IP>")
	}
	// Strip volatile Rust `:line:col` from message text BEFORE hostPortRe runs so
	// single-digit lines (`:9:9`) and multi-digit lines (`:10:9`), as well as raw manual
	// Rust panic messages vs parsed pkg/report/rust messages, always hash identically.
	if strings.Contains(s, ".rs:") {
		s = rustMsgFileLineColRe.ReplaceAllString(s, "$1")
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
	return truncateUTF8(s, 512)
}

func normalizeLegacyStackAnchor(rawStack string, maxFrames int) []string {
	lines := strings.Split(stripANSI(rawStack), "\n")
	appFrames := make([]string, 0, maxFrames)
	fallbackFrames := make([]string, 0, maxFrames)
	legacyMarkers := []string{"/tests/", "/e2e/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var rawPath, fnName string
		switch {
		case jsStackWithFuncRe.MatchString(trimmed):
			m := jsStackWithFuncRe.FindStringSubmatch(trimmed)
			rawPath, fnName = strings.TrimSpace(m[2]), strings.TrimSpace(m[1])
		case jsStackPathOnlyRe.MatchString(trimmed):
			m := jsStackPathOnlyRe.FindStringSubmatch(trimmed)
			rawPath = strings.TrimSpace(m[1])
		case fileLineRe.MatchString(trimmed):
			m := fileLineRe.FindStringSubmatch(trimmed)
			rawPath = strings.TrimSpace(m[1])
		default:
			continue
		}
		isFW := isFrameworkFrame(rawPath)
		p := strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(rawPath), "file://"), "\\", "/")
		for _, marker := range legacyMarkers {
			if idx := strings.Index(p, marker); idx >= 0 {
				p = p[idx+1:]
				break
			}
		}
		normPath := NormalizeFilePath(p)
		if normPath == "" {
			continue
		}
		frame := normPath
		if fnName != "" {
			frame = normPath + "#" + fnName
		}
		if isFW {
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
	return normalizeMessageWithCompiled(raw, CompiledStage1Options{})
}

func normalizeMessageWithCompiled(raw string, compiled CompiledStage1Options) string {
	s := strings.ReplaceAll(stripANSI(raw), "\x00", "")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Limit to first 2048 bytes (UTF-8 rune-safe) of raw signal to ignore giant HTML/JSON dumps after the core message.
	s = truncateUTF8(s, 2048)

	// Apply declarative per-repo/org RE2 scrubbers FIRST so tenant-specific tokens such as
	// `acct_[0-9]+` or `acct-[0-9]+` are scrubbed before built-in numeric/ID replacements alter them.
	for _, sc := range compiled.scrubbers {
		s = sc.re.ReplaceAllLiteralString(s, sc.replacement)
		s = truncateUTF8(s, 4096)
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
	// Strip volatile Rust `:line:col` from message text BEFORE hostPortRe runs so
	// single-digit lines (`:9:9`) and multi-digit lines (`:10:9`), as well as raw manual
	// Rust panic messages vs parsed pkg/report/rust messages, always hash identically.
	if strings.Contains(s, ".rs:") {
		s = rustMsgFileLineColRe.ReplaceAllString(s, "$1")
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
	if strings.Contains(s, "goroutine") {
		s = goroutineIDRe.ReplaceAllString(s, "goroutine <ID>")
	}
	if strings.ContainsAny(s, "0123456789") {
		s = durationRe.ReplaceAllString(s, "<DURATION>")
		s = bareNumRe.ReplaceAllString(s, "<NUM>")
	}
	s = strings.Join(strings.Fields(s), " ")

	return truncateUTF8(s, 512)
}

// NormalizeStackAnchor extracts up to maxFrames application stack frames,
// preferring non-framework frames and stripping volatile line/column numbers.
func NormalizeStackAnchor(rawStack string, maxFrames int) []string {
	return normalizeStackAnchorWithCompiled(rawStack, maxFrames, CompiledStage1Options{})
}

type parsedFrame struct {
	rawPath      string
	fnName       string
	frameworkKey string // optional language-specific full symbol (e.g. Java class, Go pkg.Func, Rust mod::fn, C# Namespace.Type.Method)
}

func normalizeStackAnchorWithCompiled(rawStack string, maxFrames int, compiled CompiledStage1Options) []string {
	if maxFrames <= 0 {
		maxFrames = maxStackFrames
	}
	cleaned := stripANSI(rawStack)
	lines := strings.Split(cleaned, "\n")

	appFrames := make([]string, 0, maxFrames)
	fallbackFrames := make([]string, 0, maxFrames)

	for i, line := range lines {
		prevLine := ""
		if i > 0 {
			prevLine = lines[i-1]
		}
		pf, ok := parseRawStackFrameWithContext(line, prevLine)
		if !ok {
			continue
		}
		// Classify framework frames BEFORE stripping workspace prefixes so paths like
		// `/repo/node_modules/pkg/src/worker.js` are not misclassified as app frames.
		isFramework := isFrameworkFrameWithSymbol(pf.rawPath, pf.fnName, pf.frameworkKey) ||
			compiled.matchesIgnorePrefix(pf.rawPath, pf.fnName) ||
			(pf.frameworkKey != "" && compiled.matchesIgnorePrefix(pf.rawPath, pf.frameworkKey))
		normPath := normalizeFramePath(pf.rawPath)
		if normPath == "" {
			continue
		}
		frame := normPath
		if pf.fnName != "" {
			frame = normPath + "#" + pf.fnName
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

func parseRawStackFrameWithContext(line, prevLine string) (parsedFrame, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return parsedFrame{}, false
	}

	// 1. Go panic / runtime.Stack two-line frame:
	//    github.com/acme/billing.(*Client).Charge(0xc0001a2000)
	//    	/home/runner/work/acme/internal/billing/client.go:42 +0x1a8
	if m := goStackFileLineRe.FindStringSubmatch(line); len(m) == 2 {
		rawPath := strings.TrimSpace(m[1])
		fullSym, shortFn := parseGoFuncLine(prevLine)
		return parsedFrame{
			rawPath:      rawPath,
			fnName:       shortFn,
			frameworkKey: fullSym,
		}, true
	}

	// 2. Rust panic header (gives an exact anchor even when RUST_BACKTRACE is unset):
	//    thread 'billing::tests::charges_card' panicked at src/billing/client.rs:42:9:
	if m := rustPanicFrameRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
		}, true
	}

	// 3. Rust backtrace two-line frame:
	//      2: billing::client::charge::h1a2b3c4d5e6f7890
	//                at ./src/billing/client.rs:42:9
	if m := rustBacktraceAtRe.FindStringSubmatch(trimmed); len(m) == 2 {
		rawPath := strings.TrimSpace(m[1])
		sym := parseRustSymbolLine(prevLine)
		return parsedFrame{
			rawPath:      rawPath,
			fnName:       sym,
			frameworkKey: sym,
		}, true
	}

	// 4. Java / JVM stack frames (checked BEFORE jsStackWithFuncRe since both start with `at `):
	//    at com.acme.billing.CheckoutService.charge(CheckoutService.java:42)
	if m := javaStackFrameRe.FindStringSubmatch(trimmed); len(m) == 4 {
		className := strings.TrimSpace(m[1])
		methodName := strings.TrimSpace(m[2])
		fileName := strings.TrimSpace(m[3])
		rawPath := javaClassFilePath(className, fileName)
		return parsedFrame{
			rawPath:      rawPath,
			fnName:       methodName,
			frameworkKey: className + "." + methodName,
		}, true
	}
	if m := javaNoSourceFrameRe.FindStringSubmatch(trimmed); len(m) == 3 {
		className := strings.TrimSpace(m[1])
		methodName := strings.TrimSpace(m[2])
		rawPath := strings.ReplaceAll(className, ".", "/")
		return parsedFrame{
			rawPath:      rawPath,
			fnName:       methodName,
			frameworkKey: className + "." + methodName,
		}, true
	}

	// 5. C# / .NET stack frames (checked BEFORE jsStackWithFuncRe / jsStackPathOnlyRe):
	//    at Billing.Tests.CheckoutTests.ChargesCard(String currency) in C:\repo\tests\CheckoutTests.cs:line 42
	if m := csharpStackWithFileRe.FindStringSubmatch(trimmed); len(m) == 3 {
		method := stripCSharpParams(m[1])
		rawPath := strings.TrimSpace(m[2])
		return parsedFrame{
			rawPath:      rawPath,
			fnName:       method,
			frameworkKey: method,
		}, true
	}
	if m := csharpStackNoFileRe.FindStringSubmatch(trimmed); len(m) == 2 {
		method := strings.TrimSpace(m[1])
		return parsedFrame{
			rawPath:      method,
			fnName:       "",
			frameworkKey: method,
		}, true
	}

	// 6. Ruby / RSpec backtrace frames:
	//    /home/runner/work/app/spec/models/billing_spec.rb:44:in `block in <top (required)>'
	if m := rubyFrameRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		fn := ""
		if len(m) >= 3 {
			fn = strings.TrimSpace(m[2])
		}
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
			fnName:  fn,
		}, true
	}

	// 7. Existing JS/TS, Python, Pytest, and generic file:line frames (100% backwards-compatible).
	if m := jsStackWithFuncRe.FindStringSubmatch(trimmed); len(m) == 3 {
		return parsedFrame{
			rawPath: strings.TrimSpace(m[2]),
			fnName:  strings.TrimSpace(m[1]),
		}, true
	}

	if m := jsStackPathOnlyRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
		}, true
	}

	if m := pyTracebackFrameRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		fn := ""
		if len(m) >= 3 {
			fn = strings.TrimSpace(m[2])
		}
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
			fnName:  fn,
		}, true
	}

	if m := pytestShortFrameRe.FindStringSubmatch(trimmed); len(m) == 3 {
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
			fnName:  strings.TrimSpace(m[2]),
		}, true
	}

	if m := fileLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return parsedFrame{
			rawPath: strings.TrimSpace(m[1]),
		}, true
	}

	return parsedFrame{}, false
}

func parseGoFuncLine(prevLine string) (fullSym, shortFn string) {
	trimmed := strings.TrimSpace(prevLine)
	if trimmed == "" {
		return "", ""
	}
	m := goStackFuncRe.FindStringSubmatch(trimmed)
	if len(m) != 2 {
		return "", ""
	}
	fullSym = strings.TrimSpace(m[1])
	shortFn = fullSym
	if idx := strings.LastIndexByte(fullSym, '/'); idx >= 0 && idx+1 < len(fullSym) {
		shortFn = fullSym[idx+1:]
	}
	return fullSym, shortFn
}

func parseRustSymbolLine(prevLine string) string {
	trimmed := strings.TrimSpace(prevLine)
	if trimmed == "" {
		return ""
	}
	if m := rustBacktraceSymRe.FindStringSubmatch(trimmed); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func javaClassFilePath(className, fileName string) string {
	if idx := strings.LastIndexByte(className, '.'); idx > 0 {
		pkgPath := strings.ReplaceAll(className[:idx], ".", "/")
		return pkgPath + "/" + fileName
	}
	return fileName
}

func stripCSharpParams(rawMethod string) string {
	s := strings.TrimSpace(rawMethod)
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func normalizeFramePath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "file://")
	s = strings.ReplaceAll(s, "\\", "/")
	// Strip workspace prefixes so CI runners (/home/runner/work/repo/...) and local dev
	// (/Users/dev/repo/...) produce identical relative anchors when possible.
	// Preserve legacy anchor paths for JS/TS/Playwright/Vitest frames (do NOT change markers
	// for non-language-specific files so existing stored signatures never shift).
	lower := strings.ToLower(s)
	var markers []string
	switch {
	case strings.HasSuffix(lower, ".py"):
		markers = []string{"/tests/", "/test/", "/e2e/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}
	case strings.HasSuffix(lower, ".rb"):
		markers = []string{"/spec/", "/test/", "/tests/", "/app/", "/lib/", "/src/", "/packages/"}
	case strings.HasSuffix(lower, ".go"):
		markers = []string{"/internal/", "/cmd/", "/pkg/", "/tests/", "/src/", "/apps/", "/packages/"}
	case strings.HasSuffix(lower, ".rs"):
		markers = []string{"/crates/", "/src/", "/tests/", "/benches/", "/examples/", "/packages/"}
	case strings.HasSuffix(lower, ".cs"):
		markers = []string{"/tests/", "/test/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}
	default:
		markers = []string{"/tests/", "/e2e/", "/src/", "/apps/", "/packages/", "/pkg/", "/spec/"}
	}
	for _, marker := range markers {
		if idx := strings.Index(s, marker); idx >= 0 {
			s = s[idx+1:]
			break
		}
	}
	return NormalizeFilePath(s)
}

func isFrameworkFrameWithSymbol(rawPath, fnName, sym string) bool {
	if isFrameworkFrame(rawPath) {
		return true
	}
	lowerPath := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(rawPath)), "\\", "/")
	lowerSym := strings.ToLower(strings.TrimSpace(sym))
	if lowerSym == "" {
		lowerSym = strings.ToLower(strings.TrimSpace(fnName))
	}

	// Ruby / RSpec framework frames
	if strings.HasSuffix(lowerPath, ".rb") {
		if rubyRuntimeDirRe.MatchString(lowerPath) ||
			strings.Contains(lowerPath, "/gems/") ||
			strings.Contains(lowerPath, "/lib/ruby/") ||
			strings.Contains(lowerPath, "/bundle/ruby/") ||
			strings.Contains(lowerPath, "/vendor/bundle/") ||
			strings.Contains(lowerPath, "/.rbenv/") ||
			strings.Contains(lowerPath, "/.rvm/") ||
			strings.Contains(lowerPath, "/bundler/") ||
			strings.Contains(lowerPath, "rspec-core") ||
			strings.Contains(lowerPath, "rspec-expectations") ||
			strings.Contains(lowerPath, "rspec-mocks") ||
			strings.Contains(lowerPath, "rspec-support") ||
			strings.Contains(lowerPath, "rspec-rails") {
			return true
		}
	}

	// Go runtime / testing / third-party module cache frames
	if strings.HasSuffix(lowerPath, ".go") {
		if strings.Contains(lowerPath, "/pkg/mod/") ||
			strings.Contains(lowerPath, "/src/runtime/") ||
			strings.Contains(lowerPath, "/src/testing/") ||
			strings.HasPrefix(lowerSym, "testing.") ||
			strings.HasPrefix(lowerSym, "runtime.") {
			return true
		}
	}

	// Rust stdlib / runtime / cargo registry frames
	if strings.HasSuffix(lowerPath, ".rs") {
		if strings.Contains(lowerPath, "/cargo/registry/") ||
			strings.Contains(lowerPath, "/.cargo/registry/") ||
			strings.Contains(lowerPath, "/rustc/") ||
			strings.Contains(lowerPath, "/library/std/") ||
			strings.Contains(lowerPath, "/library/core/") ||
			strings.Contains(lowerPath, "/library/alloc/") ||
			strings.Contains(lowerPath, "/library/test/") ||
			isRustFrameworkSymbol(lowerSym) {
			return true
		}
	}

	// Java / JVM framework & runner frames — gated strictly on language-parsed frames
	// (sym != "") or JVM source files so JS/TS/Python/Ruby fnNames like `System.submit` are never dropped.
	if sym != "" && isJavaFrameworkSymbol(lowerSym) {
		return true
	}

	// C# / .NET framework & test runner frames — gated strictly on language-parsed frames
	// (sym != "" or .cs file) so JS/TS/Python/Ruby frames are never misclassified.
	if (sym != "" || strings.HasSuffix(lowerPath, ".cs")) && isCSharpFrameworkFrame(lowerPath, lowerSym) {
		return true
	}

	return false
}

func isRustFrameworkSymbol(lowerSym string) bool {
	if lowerSym == "" {
		return false
	}
	trimmed := strings.TrimPrefix(lowerSym, "<")
	for _, pref := range []string{"std::", "core::", "alloc::", "test::", "tokio::"} {
		if strings.HasPrefix(trimmed, pref) {
			return true
		}
	}
	return false
}

func isJavaFrameworkSymbol(lowerSym string) bool {
	if lowerSym == "" {
		return false
	}
	for _, pref := range []string{
		"java.",
		"javax.",
		"jdk.internal.",
		"sun.reflect.",
		"sun.",
		"com.sun.",
		"org.junit.",
		"junit.framework.",
		"org.testng.",
		"org.opentest4j.",
		"org.apache.maven.surefire.",
		"org.gradle.",
		"worker.org.gradle.",
	} {
		if strings.HasPrefix(lowerSym, pref) {
			return true
		}
	}
	return false
}

func isCSharpFrameworkFrame(lowerPath, lowerSym string) bool {
	for _, pref := range []string{
		"system.",
		"microsoft.testplatform.",
		"microsoft.visualstudio.testtools.",
		"xunit.",
		"nunit.",
	} {
		if strings.HasPrefix(lowerSym, pref) {
			return true
		}
	}
	if strings.HasSuffix(lowerPath, ".cs") {
		for _, m := range []string{
			"/_/src/xunit.",
			"/_/src/nunit",
			"/microsoft.netcore.app/",
			"/microsoft.net.test.sdk/",
		} {
			if strings.Contains(lowerPath, m) {
				return true
			}
		}
	}
	return false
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
	if m := rubyExceptionRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := rubyExceptionRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	if m := rubyExceptionStandaloneRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := rubyExceptionStandaloneRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	if m := pyExceptionPrefixRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := pyExceptionPrefixRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	if m := dottedExceptionLineRe.FindStringSubmatch(msg); len(m) == 2 {
		return m[1]
	}
	if m := dottedExceptionLineRe.FindStringSubmatch(stack); len(m) == 2 {
		return m[1]
	}
	if xunitAssertFailureRe.MatchString(msg) || xunitAssertFailureRe.MatchString(stack) {
		return "XunitAssertionError"
	}
	combined := msg + "\n" + stack
	lowerCombined := strings.ToLower(combined)
	isRustContext := rustPanicHeaderRe.MatchString(combined) || rustSourceFileRe.MatchString(combined)
	switch {
	case strings.Contains(lowerCombined, "warning: data race"):
		return "GoDataRace"
	case goPanicPrefixRe.MatchString(msg) || goPanicPrefixRe.MatchString(stack):
		return "GoPanic"
	case goFatalPrefixRe.MatchString(msg) || goFatalPrefixRe.MatchString(stack):
		return "GoFatalError"
	case rustBacktickAssertionRe.MatchString(combined) || (isRustContext && rustGenericAssertionRe.MatchString(combined)):
		return "RustAssertionError"
	case rustPanicHeaderRe.MatchString(combined):
		return "RustPanic"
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
