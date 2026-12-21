package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

const (
	maxGitHubAnnotationsPerRequest = 50
	maxGitHubCheckFieldChars       = 65535
	defaultGitHubChecksTimeout     = 5 * time.Second
)

// BuildCheckRunPayload constructs a GitHub Checks API payload with:
//   - failure annotations strictly for blocking failures (UNQUARANTINED_FAILURE / REGRESSION_ESCALATED_FAILURE)
//   - warning annotations for QUARANTINED_DRIFT
//   - zero noisy annotations for masked QUARANTINED_KNOWN flakes (placed in collapsed <details> in output.text)
//   - output.summary and output.text strictly bounded to GitHub's 65,535-character limit
func BuildCheckRunPayload(cfg GitHubChecksConfig, resp *IngestRunResponse, observations []report.TestObservation) CheckRunPayload {
	checkName := strings.TrimSpace(cfg.CheckName)
	if checkName == "" {
		checkName = DefaultCheckName
	}

	conclusion := "success"
	if resp == nil || resp.CIVerdict != VerdictPass {
		conclusion = "failure"
	}

	title, summary, text := FormatMarkdownSummary(resp, observations, cfg.DashboardURL)

	var detailsURL string
	if resp != nil && strings.TrimSpace(cfg.DashboardURL) != "" {
		detailsURL = strings.TrimRight(strings.TrimSpace(cfg.DashboardURL), "/") + "/runs/" + resp.RunID.String()
	}

	summary = boundGitHubText(summary, maxGitHubCheckFieldChars, detailsURL)
	text = boundGitHubText(text, maxGitHubCheckFieldChars, detailsURL)

	blocking, _, drift, _ := classifyResults(resp, observations)

	annotations := make([]CheckRunAnnotation, 0, len(blocking)+len(drift))
	for _, cr := range blocking {
		filePath := nonEmptyFilePath(cr.Item, cr.Observation)
		line := extractLineNumber(filePath, cr.Observation)
		msg := buildAnnotationMessage(cr.Item, cr.Observation, "Blocking unquarantined failure")
		annotations = append(annotations, CheckRunAnnotation{
			Path:            filePath,
			StartLine:       line,
			EndLine:         line,
			AnnotationLevel: "failure",
			Title:           cr.Item.CanonicalName + formatVariantSuffix(cr.Item.VariantKey),
			Message:         msg,
		})
	}
	for _, cr := range drift {
		filePath := nonEmptyFilePath(cr.Item, cr.Observation)
		line := extractLineNumber(filePath, cr.Observation)
		msg := buildAnnotationMessage(cr.Item, cr.Observation, "Quarantined spec failed with a NEW unrecognized failure signature (drift)")
		annotations = append(annotations, CheckRunAnnotation{
			Path:            filePath,
			StartLine:       line,
			EndLine:         line,
			AnnotationLevel: "warning",
			Title:           "[DRIFT] " + cr.Item.CanonicalName + formatVariantSuffix(cr.Item.VariantKey),
			Message:         msg,
		})
	}

	return CheckRunPayload{
		Name:       checkName,
		HeadSHA:    strings.TrimSpace(cfg.HeadSHA),
		Status:     "completed",
		Conclusion: conclusion,
		DetailsURL: detailsURL,
		Output: CheckRunOutput{
			Title:       title,
			Summary:     summary,
			Text:        text,
			Annotations: annotations,
		},
	}
}

// PublishCheckRun creates a GitHub Check Run (and batches additional annotations via
// PATCH if there are more than GitHub's 50-annotation per-request cap).
// When >50 annotations exist, the Check Run is created as in_progress and marked completed
// only on the final PATCH so GitHub never displays a completed check with truncated annotations.
// Callers treat errors as fail-open so GitHub API issues never override platform ci_verdict.
func PublishCheckRun(
	ctx context.Context,
	httpClient *http.Client,
	cfg GitHubChecksConfig,
	resp *IngestRunResponse,
	observations []report.TestObservation,
) (int64, error) {
	if !cfg.Enabled {
		return 0, nil
	}
	repo := strings.TrimSpace(cfg.Repository)
	token := strings.TrimSpace(cfg.Token)
	headSHA := strings.TrimSpace(cfg.HeadSHA)
	if repo == "" || !strings.Contains(repo, "/") {
		return 0, fmt.Errorf("github checks requires repository in owner/repo format")
	}
	if token == "" {
		return 0, fmt.Errorf("github checks requires token")
	}
	if headSHA == "" {
		return 0, fmt.Errorf("github checks requires head_sha")
	}

	apiURL := strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/")
	if apiURL == "" {
		apiURL = DefaultGitHubAPIURL
	}
	if err := ValidateSecureEndpoint(apiURL); err != nil {
		return 0, fmt.Errorf("invalid github api url: %w", err)
	}

	timeout := defaultGitHubChecksTimeout
	if httpClient != nil && httpClient.Timeout > 0 {
		timeout = httpClient.Timeout
	}
	client := newSafeHTTPClient(timeout, httpClient)

	payload := BuildCheckRunPayload(cfg, resp, observations)
	allAnnotations := payload.Output.Annotations
	finalConclusion := payload.Conclusion

	multiBatch := len(allAnnotations) > maxGitHubAnnotationsPerRequest
	if multiBatch {
		payload.Status = "in_progress"
		payload.Conclusion = ""
		payload.Output.Annotations = allAnnotations[:maxGitHubAnnotationsPerRequest]
	}

	checkRunID, err := sendCheckRunRequest(ctx, client, http.MethodPost, apiURL+"/repos/"+repo+"/check-runs", token, payload, true)
	if err != nil {
		return 0, err
	}

	if !multiBatch {
		return checkRunID, nil
	}

	// Batch remaining annotations via PATCH in chunks of 50; mark completed on final batch.
	for start := maxGitHubAnnotationsPerRequest; start < len(allAnnotations); start += maxGitHubAnnotationsPerRequest {
		end := start + maxGitHubAnnotationsPerRequest
		isLast := end >= len(allAnnotations)
		if end > len(allAnnotations) {
			end = len(allAnnotations)
		}
		patchPayload := map[string]any{
			"output": CheckRunOutput{
				Title:       payload.Output.Title,
				Summary:     payload.Output.Summary,
				Text:        payload.Output.Text,
				Annotations: allAnnotations[start:end],
			},
		}
		if isLast {
			patchPayload["status"] = "completed"
			patchPayload["conclusion"] = finalConclusion
		}
		if _, err := sendCheckRunRequest(
			ctx,
			client,
			http.MethodPatch,
			fmt.Sprintf("%s/repos/%s/check-runs/%d", apiURL, repo, checkRunID),
			token,
			patchPayload,
			false,
		); err != nil {
			return checkRunID, err
		}
	}

	return checkRunID, nil
}

func sendCheckRunRequest(ctx context.Context, client *http.Client, method, endpoint, token string, body any, requireID bool) (int64, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, fmt.Errorf("marshal check run payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, fmt.Errorf("build check run request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "qctl/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("send check run request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, fmt.Errorf("read check run response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("github checks API returned HTTP %d: %s", resp.StatusCode, truncateSnippet(string(respBody), 300))
	}

	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(respBody, &created); err != nil {
		return 0, fmt.Errorf("decode check run response: %w", err)
	}
	if requireID && created.ID <= 0 {
		return 0, fmt.Errorf("github checks API response missing positive check run id")
	}
	return created.ID, nil
}

func boundGitHubText(s string, maxChars int, detailsURL string) string {
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	notice := "\n\n_Truncated to fit GitHub's 65,535-character Check Run limit._"
	if detailsURL != "" {
		notice = fmt.Sprintf("\n\n_Truncated to fit GitHub's 65,535-character Check Run limit. [View full run](%s)._", detailsURL)
	}
	budget := maxChars - utf8.RuneCountInString(notice)
	if budget < 0 {
		budget = 0
	}
	runes := []rune(s)
	return string(runes[:budget]) + notice
}

func buildAnnotationMessage(item IngestResultItem, obs *report.TestObservation, fallback string) string {
	if obs != nil && strings.TrimSpace(obs.ErrorMessage) != "" {
		return truncateSnippet(obs.ErrorMessage, 1000)
	}
	if item.EffectiveOutcome == EffectiveRegEscFail {
		return "Confirmed regression escalated failure (" + item.CanonicalName + ")"
	}
	return fallback
}

func extractLineNumber(filePath string, obs *report.TestObservation) int {
	if obs == nil || strings.TrimSpace(obs.StackTrace) == "" {
		return 1
	}
	candidates := []string{}
	if fp := strings.TrimSpace(filePath); fp != "" {
		candidates = append(candidates, fp)
		if base := path.Base(fp); base != "" && base != fp && base != "." {
			candidates = append(candidates, base)
		}
	}
	for _, cand := range candidates {
		re := regexp.MustCompile(regexp.QuoteMeta(cand) + `:(\d+)`)
		if m := re.FindStringSubmatch(obs.StackTrace); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1
}
