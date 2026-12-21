package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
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
