package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestHTTPCheckRunClient_SecurityAndBatching(t *testing.T) {
	// 1. Reject insecure non-loopback HTTP base URL (CWE-319).
	badClient := NewHTTPCheckRunClient(CheckRunClientConfig{
		BaseURL:      "http://api.github.com",
		Token:        "tok",
		AllowedOrgID: uuid.New(),
	})
	if _, err := badClient.CreateCheckRun(context.Background(), CheckRunCreateRequest{
		OrgID:        uuid.New(),
		RepoFullName: "acme/web",
		HeadSHA:      "1234567890123456789012345678901234567890",
	}); err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable error for non-HTTPS base URL, got %v", err)
	}

	// 2. Reject invalid interactive button limits (>3 actions or oversized label/description/identifier).
	if err := ValidateCheckRunActions([]CheckRunAction{
		{Label: "One", Description: "d1", Identifier: "id1"},
		{Label: "Two", Description: "d2", Identifier: "id2"},
		{Label: "Three", Description: "d3", Identifier: "id3"},
		{Label: "Four", Description: "d4", Identifier: "id4"},
	}); err == nil {
		t.Fatalf("expected error for >3 actions")
	}
	if err := ValidateCheckRunActions([]CheckRunAction{
		{Label: strings.Repeat("x", 21), Description: "ok", Identifier: "id1"},
	}); err == nil {
		t.Fatalf("expected error for label >20 chars")
	}
	if err := ValidateCheckRunActions([]CheckRunAction{
		{Label: "ok", Description: strings.Repeat("x", 41), Identifier: "id1"},
	}); err == nil {
		t.Fatalf("expected error for description >40 chars")
	}
	if err := ValidateCheckRunActions([]CheckRunAction{
		{Label: "ok", Description: "ok", Identifier: strings.Repeat("x", 21)},
	}); err == nil {
		t.Fatalf("expected error for identifier >20 chars")
	}

	// 3. Block outbound HTTP redirects as non-retryable before forwarding Bearer tokens (Invariant #23).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	orgID := uuid.New()
	redirClient := NewHTTPCheckRunClient(CheckRunClientConfig{
		BaseURL:               redirSrv.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_secret",
		AllowedOrgID:          orgID,
	})
	if _, err := redirClient.CreateCheckRun(context.Background(), CheckRunCreateRequest{
		OrgID:        orgID,
		RepoFullName: "acme/web",
		HeadSHA:      "1234567890123456789012345678901234567890",
	}); err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable redirect block error, got %v", err)
	}

	// 4. Multi-batch >50 annotations with Mode B AppInstallationTokenProvider (checks: write).
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	var methods []string
	var statuses []string
	var annotationCounts []int
	var firstHadActions bool
	var maxSeenTitleRunes int
	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/installations/42/access_tokens" {
			var tokReq struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&tokReq)
			if len(tokReq.Repositories) != 1 || tokReq.Repositories[0] != "web" || tokReq.Permissions["checks"] != "write" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_batch_checks"}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		methods = append(methods, r.Method)
		st, _ := body["status"].(string)
		statuses = append(statuses, st)
		if out, ok := body["output"].(map[string]any); ok {
			if anns, ok := out["annotations"].([]any); ok {
				annotationCounts = append(annotationCounts, len(anns))
				for _, a := range anns {
					if title, ok := a.(map[string]any)["title"].(string); ok && len([]rune(title)) > maxSeenTitleRunes {
						maxSeenTitleRunes = len([]rune(title))
					}
				}
			}
		}
		if len(methods) == 1 {
			if acts, ok := body["actions"].([]any); ok && len(acts) > 0 {
				firstHadActions = true
			}
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":555,"html_url":"https://github.com/acme/web/runs/555"}`))
	}))
	defer batchSrv.Close()

	appTP := &AppInstallationTokenProvider{
		AppID:                 "999",
		PrivateKey:            privKey,
		BaseURL:               batchSrv.URL,
		AllowInsecureLoopback: true,
	}
	client := NewHTTPCheckRunClient(CheckRunClientConfig{
		BaseURL:               batchSrv.URL,
		AllowInsecureLoopback: true,
		TokenProvider:         appTP,
	})
	anns := make([]CheckRunAnnotation, 65)
	for i := range anns {
		anns[i] = CheckRunAnnotation{
			Path:            "tests/a.spec.ts",
			StartLine:       i + 1,
			EndLine:         i + 1,
			AnnotationLevel: "failure",
			Title:           strings.Repeat("あ", 300),
			Message:         "boom",
		}
	}
	res, err := client.CreateCheckRun(context.Background(), CheckRunCreateRequest{
		OrgID:          orgID,
		InstallationID: 42,
		RepoFullName:   "acme/web",
		Name:           "Quarantine Gate",
		HeadSHA:        "1234567890123456789012345678901234567890",
		ExternalID:     uuid.NewString(),
		Conclusion:     "failure",
		Output: CheckRunOutput{
			Title:       "Failed",
			Summary:     "65 failures",
			Annotations: anns,
		},
		Actions: []CheckRunAction{
			{Label: "Approve Quarantine", Description: "Approve soft_fail quarantine", Identifier: "approve_q"},
		},
	})
	if err != nil {
		t.Fatalf("CreateCheckRun multi-batch failed: %v", err)
	}
	if res.ID != 555 || len(methods) != 2 || methods[0] != http.MethodPost || methods[1] != http.MethodPatch {
		t.Fatalf("expected POST + PATCH batching, got res=%+v methods=%v", res, methods)
	}
	if statuses[0] != "completed" {
		t.Fatalf("expected Batch 1 completed so PR is never stranded in_progress, got %v", statuses)
	}
	if annotationCounts[0] != 50 || annotationCounts[1] != 15 || !firstHadActions {
		t.Fatalf("expected 50+15 annotations and actions on Batch 1, got counts=%v actions=%v", annotationCounts, firstHadActions)
	}
	if maxSeenTitleRunes != MaxCheckRunAnnotationTitleLen {
		t.Fatalf("expected annotation title bounded to %d runes, got %d", MaxCheckRunAnnotationTitleLen, maxSeenTitleRunes)
	}

	// 5. Sanitized upstream error message (never echoes raw HTTP body into DispatchError.Message).
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"echoed_secret_token_do_not_persist"}`))
	}))
	defer errSrv.Close()
	errClient := NewHTTPCheckRunClient(CheckRunClientConfig{
		BaseURL:               errSrv.URL,
		AllowInsecureLoopback: true,
		Token:                 "ghs_err_test",
		AllowedOrgID:          orgID,
	})
	_, err = errClient.CreateCheckRun(context.Background(), CheckRunCreateRequest{
		OrgID:        orgID,
		RepoFullName: "acme/web",
		HeadSHA:      "1234567890123456789012345678901234567890",
	})
	if err == nil || IsRetryable(err) {
		t.Fatalf("expected non-retryable 422 error, got %v", err)
	}
	if strings.Contains(err.Error(), "echoed_secret_token_do_not_persist") {
		t.Fatalf("raw upstream HTTP body must never be persisted into error string, got: %s", err.Error())
	}
}
