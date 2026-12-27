package slack

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVerifySignature(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	secret := "test-slack-signing-secret"
	body := []byte("payload=%7B%22type%22%3A%22block_actions%22%7D")

	sign := func(ts int64, sec string, raw []byte) string {
		mac := hmac.New(sha256.New, []byte(sec))
		mac.Write([]byte(fmt.Sprintf("v0:%d:%s", ts, string(raw))))
		return "v0=" + hex.EncodeToString(mac.Sum(nil))
	}

	validSig := sign(now.Unix(), secret, body)
	if err := VerifySignature(secret, strconv.FormatInt(now.Unix(), 10), validSig, body, now); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	if err := VerifySignature(secret, strconv.FormatInt(now.Unix(), 10), "v0=deadbeef", body, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	staleTS := now.Add(-6 * time.Minute).Unix()
	staleSig := sign(staleTS, secret, body)
	if err := VerifySignature(secret, strconv.FormatInt(staleTS, 10), staleSig, body, now); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("expected ErrStaleTimestamp, got %v", err)
	}

	if err := VerifySignature(secret, strconv.FormatInt(now.Unix(), 10), sign(now.Unix(), "other-secret", body), body, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on wrong secret, got %v", err)
	}
}

func TestValidateAPIBaseURL(t *testing.T) {
	if err := ValidateAPIBaseURL("", false); err != nil {
		t.Fatalf("empty defaults to https://slack.com: %v", err)
	}
	if err := ValidateAPIBaseURL("https://slack.com", false); err != nil {
		t.Fatalf("https://slack.com should pass: %v", err)
	}
	if err := ValidateAPIBaseURL("https://api.slack.com", false); err != nil {
		t.Fatalf("https://api.slack.com should pass: %v", err)
	}
	for _, bad := range []string{
		"http://slack.com",
		"http://127.0.0.1:9999",
		"https://127.0.0.1:9999",
		"https://169.254.169.254",
		"https://evil.example",
		"https://slack.com?foo=bar",
		"https://slack.com#frag",
	} {
		if err := ValidateAPIBaseURL(bad, false); err == nil {
			t.Fatalf("expected %q to fail validation", bad)
		}
	}
	if err := ValidateAPIBaseURL("http://127.0.0.1:9999", true); err != nil {
		t.Fatalf("expected loopback http to pass when allowInsecureLoopback=true: %v", err)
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

	client, err := NewClient(ClientConfig{
		BaseURL:               redirector.URL,
		BotToken:              "xoxb-secret-token",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	_, err = client.PostMessage(context.Background(), PostMessageRequest{Channel: "C_QA", Text: "hi"})
	if err == nil {
		t.Fatalf("expected redirect error")
	}
	if IsRetryable(err) {
		t.Fatalf("blocked redirect must be non-retryable, got %v", err)
	}
	if targetHit.Load() {
		t.Fatalf("redirect target must never be contacted with Authorization header")
	}
}

func TestBuildDriftCard_OmitsBrokenActionButtonsWithoutIncidentID(t *testing.T) {
	_, blocks := BuildDriftCard(CardContext{
		QuarantineRecordID: uuid.New(),
		DriftIncidentID:    nil,
		RepoFullName:       "acme/web",
		Suite:              "e2e",
		CanonicalName:      "Checkout > pays",
		AppBaseURL:         "https://app.quarantine.dev",
	})
	if len(blocks) != 3 {
		t.Fatalf("expected 3 blocks (header, section, workbench link), got %d", len(blocks))
	}
	elems := blocks[2]["elements"].([]map[string]any)
	if len(elems) != 1 || elems[0]["url"] != "https://app.quarantine.dev/drift" {
		t.Fatalf("expected only Open Workbench link button when incidentID is nil, got %+v", elems)
	}
}

func TestBuildCards_BoundSectionTextBelowSlack3000CharLimit(t *testing.T) {
	huge := ""
	for i := 0; i < 4000; i++ {
		huge += "<&>"
	}
	_, blocks := BuildProposalCard(CardContext{
		QuarantineRecordID: uuid.New(),
		RepoFullName:       huge,
		Suite:              huge,
		CanonicalName:      huge,
		ReasonSummary:      huge,
	})
	section := blocks[1]["text"].(map[string]any)["text"].(string)
	if len([]rune(section)) > 3000 {
		t.Fatalf("section mrkdwn exceeded Slack 3000-char limit: got %d runes", len([]rune(section)))
	}
}

func TestBuildCardsEscapeMrkdwn(t *testing.T) {
	recID := uuid.New()
	incID := uuid.New()
	_, blocks := BuildDriftCard(CardContext{
		QuarantineRecordID: recID,
		DriftIncidentID:    &incID,
		RepoFullName:       "acme/web",
		Suite:              "e2e",
		CanonicalName:      "Checkout <https://evil.test|click> & pay",
		DriftVerdict:       "NEW_FAILURE_SIGNATURE",
		AppBaseURL:         "https://app.quarantine.dev",
	})
	if len(blocks) != 3 {
		t.Fatalf("expected 3 blocks, got %d", len(blocks))
	}
	section := blocks[1]["text"].(map[string]any)["text"].(string)
	if section == "" || containsRawLink(section) {
		t.Fatalf("expected mrkdwn characters to be escaped, got: %s", section)
	}
}

func TestBuildSLABreachCard_EscapesAndRendersTier(t *testing.T) {
	due := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fallback, blocks := BuildSLABreachCard(CardContext{
		QuarantineRecordID: uuid.New(),
		RepoFullName:       "acme/web",
		CanonicalName:      "Checkout <https://evil.test|click>",
		OwnerHandle:        "@alice",
		OwnerTeam:          "@acme/payments",
		SLATier:            2,
		SLATargetRole:      "Team",
		SLADueAt:           &due,
		ReasonSummary:      "flaky timeout",
		AppBaseURL:         "https://app.quarantine.dev",
	})
	if fallback == "" || len(blocks) != 3 {
		t.Fatalf("expected 3 blocks and non-empty fallback, got %d (%q)", len(blocks), fallback)
	}
	if containsRawLink(fallback) {
		t.Fatalf("expected mrkdwn characters escaped in SLA breach fallback text, got: %s", fallback)
	}
	section := blocks[1]["text"].(map[string]any)["text"].(string)
	if containsRawLink(section) {
		t.Fatalf("expected mrkdwn characters escaped in SLA breach card, got: %s", section)
	}
}

func TestBuildAutoQuarantinedCard_RendersUndoButtonAndEscapesMrkdwn(t *testing.T) {
	recID := uuid.New()
	fallback, blocks := BuildAutoQuarantinedCard(CardContext{
		QuarantineRecordID: recID,
		RepoFullName:       "acme/web",
		Suite:              "playwright",
		CanonicalName:      "Checkout <https://evil.test|click> & pay",
		EnforcementMode:    "soft_fail",
		ReasonSummary:      "Auto-quarantined after 3 unrelated PRs",
		AppBaseURL:         "https://app.quarantine.dev",
	})
	if fallback == "" || len(blocks) != 3 {
		t.Fatalf("expected 3 blocks and non-empty fallback, got %d (%q)", len(blocks), fallback)
	}
	if containsRawLink(fallback) {
		t.Fatalf("expected mrkdwn characters escaped in auto-quarantine fallback text, got: %s", fallback)
	}
	section := blocks[1]["text"].(map[string]any)["text"].(string)
	if containsRawLink(section) {
		t.Fatalf("expected mrkdwn characters escaped in auto-quarantine section, got: %s", section)
	}
	elems := blocks[2]["elements"].([]map[string]any)
	if len(elems) != 2 {
		t.Fatalf("expected 2 action elements (Revert Undo + Inspect), got %d", len(elems))
	}
	if elems[0]["action_id"] != ActionAutonomyRevertUndo || elems[0]["style"] != "danger" {
		t.Fatalf("expected danger Revert Undo button with action_id=%s, got %+v", ActionAutonomyRevertUndo, elems[0])
	}
	if elems[1]["url"] != "https://app.quarantine.dev/" {
		t.Fatalf("expected Inspect URL button, got %+v", elems[1])
	}
}

func containsRawLink(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '<' || s[i] == '>' {
			return true
		}
	}
	return false
}
