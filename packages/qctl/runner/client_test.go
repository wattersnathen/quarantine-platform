package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wattersnathen/quarantine-platform/pkg/report"
)

func TestValidateSecureEndpoint(t *testing.T) {
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"https://api.quarantine.example", false},
		{"https://api.quarantine.example:8443/prefix", false},
		{"http://127.0.0.1:8080", false},
		{"http://localhost:8080", false},
		{"http://[::1]:8080", false},
		{"http://api.quarantine.example", true},
		{"http://10.0.0.5:8080", true},
		{"ftp://api.quarantine.example", true},
		{"", true},
	}
	for _, tc := range cases {
		err := ValidateSecureEndpoint(tc.url)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateSecureEndpoint(%q) expected error, got nil", tc.url)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateSecureEndpoint(%q) unexpected error: %v", tc.url, err)
		}
	}
}

func TestAPIClient_RejectsInvalidCIVerdict(t *testing.T) {
	for _, body := range []string{`{}`, `{"ci_verdict":""}`, `{"ci_verdict":"maybe"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(body))
		}))
		client := NewAPIClient(srv.URL, "qtk_live_test", time.Second, srv.Client())
		_, err := client.IngestRun(context.Background(), IngestRunRequest{
			RepoID: uuid.New(),
			Observations: []report.TestObservation{
				{Suite: "default", FilePath: "a.spec.ts", TestTitle: "ok", RawOutcome: report.OutcomePassed},
			},
		})
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for invalid ci_verdict body %s, got nil", body)
		}
	}
}

func TestAPIClient_RejectsCrossHostRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target should never receive request with bearer token")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	client := NewAPIClient(redirector.URL, "qtk_live_secret", time.Second, redirector.Client())
	_, err := client.FetchSkipManifest(context.Background(), uuid.New())
	if err == nil {
		t.Fatalf("expected cross-host redirect to be rejected")
	}
}

func TestExecute_ShadowModePreservesNonZeroNativeExitWithPassingObservations(t *testing.T) {
	tmpDir := t.TempDir()
	reportPath := filepath.Join(tmpDir, "junit.xml")
	junitXML := `<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="suite" tests="1" failures="0">
  <testcase classname="tests/ok.spec.ts" name="passes fine" time="0.1"/>
</testsuite>`

	var gotReq IngestRunRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/ingest/runs" {
			if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
				t.Errorf("decode ingest request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{
				"run_id":"11111111-1111-1111-1111-111111111111",
				"repo_id":"22222222-2222-2222-2222-222222222222",
				"ci_verdict":"fail",
				"shadow_mode":true,
				"shadow_verdict":"pass",
				"summary":{"total":1,"passed":1}
			}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	outcome, err := Execute(context.Background(), Config{
		APIURL:       srv.URL,
		APIKey:       "qtk_live_test",
		RepoID:       uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		ReportFormat: "junit",
		ReportPath:   reportPath,
		Suite:        "default",
		RunType:      DefaultRunType,
		SkipManifest: false,
		APITimeout:   2 * time.Second,
		Command: []string{
			"sh", "-c",
			"cat <<'EOF' > \"$1\"\n" + junitXML + "\nEOF\nexit 2",
			"_", reportPath,
		},
		Stdout:     &stdout,
		Stderr:     &stderr,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if gotReq.NativeExitCode == nil || *gotReq.NativeExitCode != 2 {
		t.Fatalf("expected ingest request to carry native_exit_code=2, got %v", gotReq.NativeExitCode)
	}
	if outcome.NativeExitCode != 2 || outcome.ExitCode != 2 {
		t.Fatalf("expected Shadow Mode to preserve native exit code 2, got ExitCode=%d NativeExitCode=%d", outcome.ExitCode, outcome.NativeExitCode)
	}
}
