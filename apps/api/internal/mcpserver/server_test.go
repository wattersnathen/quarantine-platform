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

func TestParseRecordBundleURI(t *testing.T) {
	id := uuid.New()
	got, ok := parseRecordBundleURI("quarantine://records/" + id.String() + "/bundle")
	if !ok || got != id {
		t.Fatalf("expected %s, got (%s, %v)", id, got, ok)
	}
	for _, bad := range []string{
		"quarantine://records/not-a-uuid/bundle",
		"quarantine://records/" + uuid.Nil.String() + "/bundle",
		"quarantine://records/" + id.String() + "/active",
	} {
		if _, ok := parseRecordBundleURI(bad); ok {
			t.Fatalf("expected %q to fail parseRecordBundleURI", bad)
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
