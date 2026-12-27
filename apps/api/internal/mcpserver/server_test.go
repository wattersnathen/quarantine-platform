package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestParseRepoActiveURI(t *testing.T) {
	id := uuid.New()
	got, ok := parseRepoActiveURI("quarantine://repos/" + id.String() + "/active")
	if !ok || got != id.String() {
		t.Fatalf("expected UUID %s, got (%q, %v)", id, got, ok)
	}

	got, ok = parseRepoActiveURI("quarantine://repos/acme%2Fweb-e2e/active")
	if !ok || got != "acme/web-e2e" {
		t.Fatalf("expected decoded owner/repo, got (%q, %v)", got, ok)
	}

	for _, bad := range []string{
		"quarantine://repos//active",
		"quarantine://repos/acme/web-e2e/active",
		"quarantine://records/" + id.String() + "/bundle",
		"http://repos/" + id.String() + "/active",
		"quarantine://repos/%ZZ/active",
		"quarantine://repos/acme%00web/active",
	} {
		if _, ok := parseRepoActiveURI(bad); ok {
			t.Fatalf("expected %q to fail parseRepoActiveURI", bad)
		}
	}
}

func TestParseRepoPolicyURI(t *testing.T) {
	id := uuid.New()
	got, ok := parseRepoPolicyURI("quarantine://repos/" + id.String() + "/policy")
	if !ok || got != id.String() {
		t.Fatalf("expected UUID %s, got (%q, %v)", id, got, ok)
	}
	got, ok = parseRepoPolicyURI("quarantine://repos/acme%2Fweb/policy")
	if !ok || got != "acme/web" {
		t.Fatalf("expected acme/web, got (%q, %v)", got, ok)
	}
	if _, ok := parseRepoPolicyURI("quarantine://repos/acme%2Fweb/active"); ok {
		t.Fatalf("expected active URI to fail parseRepoPolicyURI")
	}
}

func TestParseRecordBundleURI(t *testing.T) {
	id := uuid.New()
	got, detail, ok := parseRecordBundleURIWithDetail("quarantine://records/" + id.String() + "/bundle")
	if !ok || got != id || detail != "" {
		t.Fatalf("expected (%s, '', true), got (%s, %q, %v)", id, got, detail, ok)
	}
	got, detail, ok = parseRecordBundleURIWithDetail("quarantine://records/" + id.String() + "/bundle?detail=summary")
	if !ok || got != id || detail != "summary" {
		t.Fatalf("expected (%s, 'summary', true), got (%s, %q, %v)", id, got, detail, ok)
	}
	got, detail, ok = parseRecordBundleURIWithDetail("quarantine://records/" + id.String() + "/bundle?detail=full")
	if !ok || got != id || detail != "full" {
		t.Fatalf("expected (%s, 'full', true), got (%s, %q, %v)", id, got, detail, ok)
	}
	for _, bad := range []string{
		"quarantine://records/not-a-uuid/bundle",
		"quarantine://records/" + uuid.Nil.String() + "/bundle",
		"quarantine://records/" + id.String() + "/active",
		"quarantine://records/" + id.String() + "/bundle?detail=raw",
		"quarantine://records/" + id.String() + "/bundle?foo=bar",
	} {
		if _, _, ok := parseRecordBundleURIWithDetail(bad); ok {
			t.Fatalf("expected %q to fail parseRecordBundleURIWithDetail", bad)
		}
	}
}

func TestNewHTTPHandler_FailsClosedWithoutTenantContext(t *testing.T) {
	h := NewHTTPHandler(nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 400 or 401 when tenant.Context is absent, got %d", rec.Code)
	}
}
