package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const maxRustJSONLineBytes = 4 << 20 // 4 MiB per NDJSON line

var (
	nextestRetrySuffixRe = regexp.MustCompile(`^(.+)#([1-9][0-9]*)$`)
	rustPanicLocStripRe  = regexp.MustCompile(`(\.rs):\d+:\d+`)
)

type rustTestEvent struct {
	Type     string           `json:"type"`
	Event    string           `json:"event"`
	Name     string           `json:"name"`
	Reason   string           `json:"reason"`
	ExecTime float64          `json:"exec_time"`
	Stdout   string           `json:"stdout"`
	Stderr   string           `json:"stderr"`
	Message  string           `json:"message"`
	Nextest  *rustNextestMeta `json:"nextest,omitempty"`
}

type rustNextestMeta struct {
	Crate      string `json:"crate"`
	TestBinary string `json:"test_binary"`
	Kind       string `json:"kind"`
}

type rustTestState struct {
	target      string
	fullName    string
	attempts    int
	sawFail     bool
	sawPass     bool
	lastOutcome RawOutcome
	totalDurMs  int
	stdout      string
	stderr      string
	message     string
}

// ParseRustNextest parses `cargo-nextest` reports in either JUnit XML format
// (`--profile ci` / JUnit output) or `libtest-json` / `libtest-json-plus` NDJSON format.
func ParseRustNextest(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty rust-nextest report")
	}
	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "rust-nextest"
	}
	if trimmed[0] == '<' {
		return parseRustNextestJUnit(trimmed, suiteName)
	}
	return parseRustLibtestJSON(trimmed, suiteName, "rust-nextest")
}

// ParseCargoTestJSON parses `cargo test -- -Z unstable-options --format json` (and
// `cargo nextest` libtest-json) NDJSON event streams into normalized TestObservation entries.
func ParseCargoTestJSON(data []byte, suite string) (*TestExecutionReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty cargo-test-json report")
	}
	suiteName := strings.TrimSpace(suite)
	if suiteName == "" {
		suiteName = "cargo-test"
	}
	return parseRustLibtestJSON(trimmed, suiteName, "cargo-test-json")
}

func parseRustNextestJUnit(data []byte, suiteName string) (*TestExecutionReport, error) {
	rep, err := ParseJUnitXML(data, suiteName)
	if err != nil {
		return nil, fmt.Errorf("parse rust-nextest junit: %w", err)
	}
	rep.Format = "rust-nextest"
	for i := range rep.Observations {
		obs := &rep.Observations[i]
		// Normalize Rust module path inside testcase name (e.g. "billing::tests::charges_card")
		// while preserving crate/binary target as deterministic FilePath and stripping duplicate
		// target prefixes from DescribeHierarchy so rust-nextest JUnit XML and libtest-json
		// produce 100% identical test_key values for the same test.
		target := obs.FilePath
		filteredHier := make([]string, 0, len(obs.DescribeHierarchy))
		for _, seg := range obs.DescribeHierarchy {
			if target != "" && seg == target {
				continue
			}
			filteredHier = append(filteredHier, seg)
		}
		obs.DescribeHierarchy = filteredHier
		if strings.Contains(obs.TestTitle, "::") {
			mods, leaf := splitRustTestPath(obs.TestTitle)
			if len(mods) > 0 {
				obs.DescribeHierarchy = append(obs.DescribeHierarchy, mods...)
				obs.TestTitle = leaf
			}
		}
		if obs.RawOutcome.IsFailure() || obs.RawOutcome == OutcomeFlaky {
			obs.ErrorMessage = strings.TrimSpace(ansiStripRe.ReplaceAllString(obs.ErrorMessage, ""))
			obs.StackTrace = strings.TrimSpace(ansiStripRe.ReplaceAllString(obs.StackTrace, ""))
			errType, errMsg := extractRustPanicSummary(obs.ErrorMessage, obs.StackTrace)
			if obs.ErrorType == "" {
				obs.ErrorType = errType
			}
			if errMsg != "" {
				obs.ErrorMessage = errMsg
			}
		}
	}
	return rep, nil
}

func parseRustLibtestJSON(data []byte, suiteName, formatName string) (*TestExecutionReport, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), maxRustJSONLineBytes)

	type rustSuiteState struct {
		idx      int
		target   string
		finished bool
		failed   bool
		caseKeys []string
	}

	order := make([]string, 0, 64)
	cases := make(map[string]*rustTestState)
	suites := make([]*rustSuiteState, 0, 4)
	unprefixedSuiteByName := make(map[string]int)
	var activeSuite *rustSuiteState

	parsedEvents := 0
	lineNum := 0

	ensureSuite := func(meta *rustNextestMeta) *rustSuiteState {
		st := &rustSuiteState{
			idx:    len(suites) + 1,
			target: formatRustNextestTarget(meta),
		}
		suites = append(suites, st)
		activeSuite = st
		return st
	}

	makeCaseKey := func(suiteRef *rustSuiteState, target, fullName string) string {
		scope := target
		if scope == "" && suiteRef != nil {
			scope = fmt.Sprintf("suite#%d", suiteRef.idx)
		}
		return scope + "\x00" + fullName
	}

	ensureCase := func(suiteRef *rustSuiteState, target, fullName string) (*rustTestState, error) {
		// Reject ambiguous multi-binary unprefixed `cargo test --workspace` streams where two
		// distinct suites emit identical unprefixed test names (without crate/binary target),
		// since stream position is not a stable cross-run identity and merging them would share
		// quarantine state across unrelated binaries.
		if target == "" && suiteRef != nil {
			if prevSuiteIdx, seen := unprefixedSuiteByName[fullName]; seen && prevSuiteIdx != suiteRef.idx {
				return nil, fmt.Errorf("ambiguous multi-binary %s stream: unprefixed test %q appeared in multiple suites without crate/binary target (use cargo-nextest libtest-json-plus/junit or per-binary invocations)", formatName, fullName)
			}
			unprefixedSuiteByName[fullName] = suiteRef.idx
		}
		key := makeCaseKey(suiteRef, target, fullName)
		st, ok := cases[key]
		if !ok {
			st = &rustTestState{
				target:   target,
				fullName: fullName,
			}
			cases[key] = st
			order = append(order, key)
			if suiteRef != nil {
				suiteRef.caseKeys = append(suiteRef.caseKeys, key)
			}
		}
		return st, nil
	}

	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev rustTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("decode %s line %d: %w", formatName, lineNum, err)
		}
		evType := strings.ToLower(strings.TrimSpace(ev.Type))
		evAction := strings.ToLower(strings.TrimSpace(ev.Event))
		if evType == "" || evAction == "" {
			return nil, fmt.Errorf("decode %s line %d: missing type or event field", formatName, lineNum)
		}
		parsedEvents++

		switch evType {
		case "suite":
			switch evAction {
			case "started":
				ensureSuite(ev.Nextest)
			case "ok":
				if activeSuite == nil {
					ensureSuite(ev.Nextest)
				}
				activeSuite.finished = true
				activeSuite = nil
			case "failed":
				if activeSuite == nil {
					ensureSuite(ev.Nextest)
				}
				activeSuite.finished = true
				activeSuite.failed = true
				activeSuite = nil
			}
		case "test":
			rawName := strings.TrimSpace(ev.Name)
			if rawName == "" {
				continue
			}
			target := ""
			if activeSuite != nil {
				target = activeSuite.target
			}
			fullName := rawName
			// cargo-nextest libtest-json-plus prefixes test names with "<binary>$<test_name>".
			if idx := strings.IndexByte(rawName, '$'); idx > 0 && idx+1 < len(rawName) {
				target = strings.TrimSpace(rawName[:idx])
				fullName = strings.TrimSpace(rawName[idx+1:])
			}
			if ev.Nextest != nil {
				if t := formatRustNextestTarget(ev.Nextest); t != "" {
					target = t
				}
			}

			// Nextest emits an unsuffixed `started` event and a terminal `ok`/`failed` event
			// suffixed with `#N` (attempt count >= 2) when retries occurred. Associate suffixed
			// terminal events back to their started unsuffixed test while leaving literal `#N`
			// test names untouched when no unsuffixed start exists.
			nextestRetryAttempt := 0
			if evAction != "started" {
				if m := nextestRetrySuffixRe.FindStringSubmatch(fullName); len(m) == 3 {
					if attemptNum, convErr := strconv.Atoi(m[2]); convErr == nil && attemptNum >= 2 {
						baseName := m[1]
						if _, exists := cases[makeCaseKey(activeSuite, target, baseName)]; exists {
							fullName = baseName
							nextestRetryAttempt = attemptNum
						}
					}
				}
			}

			st, err := ensureCase(activeSuite, target, fullName)
			if err != nil {
				return nil, err
			}
			switch evAction {
			case "started":
				// Tracked so an uncompleted test emits OutcomeInterrupted if the binary aborts.
			case "ok":
				st.attempts++
				if nextestRetryAttempt > st.attempts {
					st.attempts = nextestRetryAttempt
				}
				st.sawPass = true
				st.totalDurMs += secondsToMillis(ev.ExecTime)
				if st.sawFail || nextestRetryAttempt >= 2 {
					st.sawFail = true
					st.lastOutcome = OutcomeFlaky
				} else {
					st.lastOutcome = OutcomePassed
				}
			case "failed":
				st.attempts++
				if nextestRetryAttempt > st.attempts {
					st.attempts = nextestRetryAttempt
				}
				st.sawFail = true
				if isRustTimeoutReason(ev.Reason) {
					st.lastOutcome = OutcomeTimedOut
				} else {
					st.lastOutcome = OutcomeFailed
				}
				st.totalDurMs += secondsToMillis(ev.ExecTime)
				if ev.Stdout != "" {
					st.stdout = ev.Stdout
				}
				if ev.Stderr != "" {
					st.stderr = ev.Stderr
				}
				if ev.Message != "" {
					st.message = ev.Message
				}
			case "timeout", "timed_out":
				st.attempts++
				if nextestRetryAttempt > st.attempts {
					st.attempts = nextestRetryAttempt
				}
				st.sawFail = true
				st.lastOutcome = OutcomeTimedOut
				st.totalDurMs += secondsToMillis(ev.ExecTime)
				if ev.Stdout != "" {
					st.stdout = ev.Stdout
				}
				if ev.Stderr != "" {
					st.stderr = ev.Stderr
				}
				if ev.Message != "" {
					st.message = ev.Message
				}
			case "ignored":
				st.attempts++
				if !st.sawFail && !st.sawPass {
					st.lastOutcome = OutcomeSkipped
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s stream: %w", formatName, err)
	}
	if parsedEvents == 0 {
		return nil, fmt.Errorf("%s stream contained no events", formatName)
	}

	observations := make([]TestObservation, 0, len(order))
	for _, key := range order {
		st := cases[key]
		if st.attempts == 0 {
			st.lastOutcome = OutcomeInterrupted
			st.attempts = 1
		}

		mods, leaf := splitRustTestPath(st.fullName)
		// Deterministic FilePath across pass/fail: prefer crate/binary target, else module path, else suiteName.
		filePath := st.target
		if filePath == "" && len(mods) > 0 {
			filePath = strings.Join(mods, "::")
		}
		if filePath == "" {
			filePath = suiteName
		}

		retries := 0
		if st.attempts > 1 {
			retries = st.attempts - 1
		}

		var errType, errMsg, stack string
		if st.lastOutcome.IsFailure() || st.lastOutcome == OutcomeFlaky {
			combinedParts := make([]string, 0, 3)
			if s := strings.TrimSpace(ansiStripRe.ReplaceAllString(st.stdout, "")); s != "" {
				combinedParts = append(combinedParts, s)
			}
			if s := strings.TrimSpace(ansiStripRe.ReplaceAllString(st.stderr, "")); s != "" {
				combinedParts = append(combinedParts, s)
			}
			if s := strings.TrimSpace(ansiStripRe.ReplaceAllString(st.message, "")); s != "" && len(combinedParts) == 0 {
				combinedParts = append(combinedParts, s)
			}
			stack = strings.Join(combinedParts, "\n")
			errType, errMsg = extractRustPanicSummary(strings.TrimSpace(ansiStripRe.ReplaceAllString(st.message, "")), stack)
			if st.lastOutcome == OutcomeTimedOut && errType == "" {
				errType = "TimeoutError"
			}
		}

		observations = append(observations, TestObservation{
			Suite:             suiteName,
			FilePath:          filePath,
			DescribeHierarchy: mods,
			TestTitle:         leaf,
			RawOutcome:        st.lastOutcome,
			DurationMs:        st.totalDurMs,
			RetryCount:        retries,
			ErrorType:         errType,
			ErrorMessage:      errMsg,
			StackTrace:        stack,
		})
	}

	var runErrors []RunError
	incompleteCount := 0
	for _, s := range suites {
		if !s.finished {
			incompleteCount++
			continue
		}
		if s.failed {
			suiteHasFinalFailure := false
			for _, ck := range s.caseKeys {
				if st := cases[ck]; st != nil && st.lastOutcome.IsFailure() {
					suiteHasFinalFailure = true
					break
				}
			}
			if !suiteHasFinalFailure {
				label := s.target
				if label == "" {
					label = fmt.Sprintf("#%d", s.idx)
				}
				runErrors = append(runErrors, RunError{
					Message: fmt.Sprintf("%s suite %s failed without an individual failing test event", formatName, label),
				})
			}
		}
	}
	if incompleteCount > 0 {
		runErrors = append(runErrors, RunError{
			Message: fmt.Sprintf("%s stream ended with %d incomplete suite(s) (interrupted or crashed)", formatName, incompleteCount),
		})
	}

	return &TestExecutionReport{
		Format:       formatName,
		Suite:        suiteName,
		Observations: observations,
		RunErrors:    runErrors,
	}, nil
}

func formatRustNextestTarget(meta *rustNextestMeta) string {
	if meta == nil {
		return ""
	}
	crate := strings.TrimSpace(meta.Crate)
	bin := strings.TrimSpace(meta.TestBinary)
	switch {
	case crate != "" && bin != "" && crate != bin:
		return crate + "::" + bin
	case crate != "":
		return crate
	case bin != "":
		return bin
	default:
		return ""
	}
}

func splitRustTestPath(fullName string) (mods []string, leaf string) {
	trimmed := strings.TrimSpace(fullName)
	if !strings.Contains(trimmed, "::") {
		return nil, trimmed
	}
	parts := strings.Split(trimmed, "::")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) <= 1 {
		return nil, trimmed
	}
	return clean[:len(clean)-1], clean[len(clean)-1]
}

func extractRustPanicSummary(existingMsg, stack string) (errType, errMsg string) {
	lines := strings.Split(stack, "\n")
	panicIdx := -1
	for i, raw := range lines {
		l := strings.TrimSpace(raw)
		if strings.Contains(l, "panicked at") {
			panicIdx = i
			break
		}
	}
	if panicIdx >= 0 {
		// Collect panic header + up to 3 subsequent payload lines (e.g., assertion `left == right` failed + left/right).
		end := panicIdx + 4
		if end > len(lines) {
			end = len(lines)
		}
		summary := make([]string, 0, 4)
		for idx, raw := range lines[panicIdx:end] {
			l := strings.TrimSpace(raw)
			if l == "" || strings.HasPrefix(l, "note:") || strings.HasPrefix(l, "stack backtrace:") {
				break
			}
			if idx == 0 {
				// Strip volatile `:line:col` from the panic header in ErrorMessage so moving a panic
				// across single-digit vs multi-digit line numbers (e.g. `:9:9` vs `:10:9`) never
				// shifts Stage 1 host:port vs number normalization while StackTrace preserves line info.
				l = rustPanicLocStripRe.ReplaceAllString(l, "$1")
			}
			summary = append(summary, l)
		}
		if len(summary) > 0 {
			errMsg = strings.Join(summary, "\n")
		}
	}
	if errMsg == "" {
		if existingMsg != "" {
			errMsg = existingMsg
		} else if stack != "" {
			errMsg = firstNonEmptyLine(stack)
		}
	}

	lower := strings.ToLower(errMsg + "\n" + stack)
	switch {
	case strings.Contains(lower, "assertion") && strings.Contains(lower, "failed"):
		errType = "RustAssertionError"
	case strings.Contains(lower, "panicked at"):
		errType = "RustPanic"
	}
	return errType, errMsg
}

func isRustTimeoutReason(reason string) bool {
	lower := strings.ToLower(strings.TrimSpace(reason))
	return strings.Contains(lower, "time limit") || strings.Contains(lower, "timed out") || lower == "timeout"
}
