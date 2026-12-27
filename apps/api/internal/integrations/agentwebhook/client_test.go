package agentwebhook

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSignAndVerifySignature(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	secret, err := GenerateSigningSecret()
	if err != nil {
		t.Fatalf("GenerateSigningSecret: %v", err)
	}
	body := []byte(`{"event_type":"quarantine.drift.detected"}`)
	sig := Sign(secret, now.Unix(), body)

	if err := VerifySignature(secret, strconv.FormatInt(now.Unix(), 10), sig, body, now); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}
	if err := VerifySignature("wrong-secret", strconv.FormatInt(now.Unix(), 10), sig, body, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on wrong secret, got %v", err)
	}
	if err := VerifySignature(secret, strconv.FormatInt(now.Unix(), 10), sig, []byte(`{"tampered":true}`), now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered body, got %v", err)
	}
	staleTS := now.Add(-6 * time.Minute).Unix()
	staleSig := Sign(secret, staleTS, body)
	if err := VerifySignature(secret, strconv.FormatInt(staleTS, 10), staleSig, body, now); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("expected ErrStaleTimestamp, got %v", err)
	}
}

func TestValidateEndpointURL(t *testing.T) {
	if err := ValidateEndpointURL("https://agents.acme.example/webhooks/quarantine", false); err != nil {
		t.Fatalf("expected valid HTTPS URL, got %v", err)
	}
	for _, bad := range []string{
		"",
		"http://agents.acme.example/hook",
		"http://127.0.0.1:8080/hook",
		"https://127.0.0.1:8080/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/hook",
		"https://100.64.0.1/hook",
		"https://0.1.2.3/hook",
		"https://240.0.0.1/hook",
		"https://[64:ff9b::127.0.0.1]/hook",
		"https://metadata.google.internal/hook",
		"https://app.localhost/hook",
		"https://service.local/hook",
		"https://[::1]/hook",
		"https://user:pass@agents.acme.example/hook",
		"https://agents.acme.example/hook#frag",
		"ftp://agents.acme.example/hook",
	} {
		if err := ValidateEndpointURL(bad, false); err == nil {
			t.Fatalf("expected %q to fail validation", bad)
		}
	}
	if err := ValidateEndpointURL("http://127.0.0.1:9999/hook", true); err != nil {
		t.Fatalf("expected loopback http to pass when allowInsecureLoopback=true, got %v", err)
	}
}

func TestClient_BlocksRedirectsAsNonRetryable(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	c := NewClient(ClientConfig{AllowInsecureLoopback: true})
	_, err := c.Send(context.Background(), SendRequest{
		EndpointURL:   redirector.URL,
		SigningSecret: "test-webhook-signing-secret-1234",
		Payload: Payload{
			DeliveryID: uuid.New(),
			EventType:  "agent.dispatch.manual",
			OccurredAt: time.Now().UTC(),
		},
	})
	if err == nil {
		t.Fatalf("expected redirect error")
	}
	if IsRetryable(err) {
		t.Fatalf("blocked redirect must be non-retryable, got %v", err)
	}
	if targetHit.Load() {
		t.Fatalf("redirect target must never be contacted")
	}
}
