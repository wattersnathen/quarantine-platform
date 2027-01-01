package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunHealthcheck_LoopbackSuccessAndGuards(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	if code := runHealthcheck([]string{"--url", okSrv.URL + "/healthz", "--timeout", "2s"}); code != 0 {
		t.Fatalf("runHealthcheck healthy server = %d, want 0", code)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	if code := runHealthcheck([]string{"--url", failSrv.URL + "/readyz", "--timeout", "2s"}); code != 1 {
		t.Fatalf("runHealthcheck 503 server = %d, want 1", code)
	}

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, okSrv.URL+"/healthz", http.StatusFound)
	}))
	defer redirectSrv.Close()

	if code := runHealthcheck([]string{"--url", redirectSrv.URL + "/healthz", "--timeout", "2s"}); code != 1 {
		t.Fatalf("runHealthcheck redirect server = %d, want 1 (redirects must not be followed)", code)
	}

	if code := runHealthcheck([]string{"--url", "https://example.com/healthz"}); code != 1 {
		t.Fatalf("runHealthcheck non-loopback host = %d, want 1", code)
	}

	if code := runHealthcheck([]string{"--url", okSrv.URL + "/healthz", "--timeout", "0s"}); code != 2 {
		t.Fatalf("runHealthcheck zero timeout = %d, want 2", code)
	}

	// Ambient HTTP_PROXY must never hijack loopback healthcheck probes.
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:1")
	if code := runHealthcheck([]string{"--url", okSrv.URL + "/healthz", "--timeout", "2s"}); code != 0 {
		t.Fatalf("runHealthcheck with HTTP_PROXY set = %d, want 0", code)
	}
}

func TestParseClampedDurationEnv(t *testing.T) {
	t.Setenv("TEST_CLAMP_DUR", "200s")
	if got := parseClampedDurationEnv("TEST_CLAMP_DUR", 5*time.Second, time.Second, 60*time.Second); got != 60*time.Second {
		t.Fatalf("clamped max = %v, want 60s", got)
	}
	t.Setenv("TEST_CLAMP_DUR", "-5s")
	if got := parseClampedDurationEnv("TEST_CLAMP_DUR", 5*time.Second, 0, 60*time.Second); got != 0 {
		t.Fatalf("clamped min = %v, want 0", got)
	}
	t.Setenv("TEST_CLAMP_DUR", "invalid")
	if got := parseClampedDurationEnv("TEST_CLAMP_DUR", 5*time.Second, 0, 60*time.Second); got != 5*time.Second {
		t.Fatalf("fallback = %v, want 5s", got)
	}
}
