package tenant

import (
	"errors"
	"strings"
	"testing"
)

func TestGenerateAPIKeyAndHash(t *testing.T) {
	plain, prefix, hash, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	if !strings.HasPrefix(plain, APIKeyTokenPrefix) {
		t.Fatalf("expected prefix %q, got %q", APIKeyTokenPrefix, plain)
	}
	if len(prefix) != apiKeyPrefixLen || !strings.HasPrefix(plain, prefix) {
		t.Fatalf("unexpected display prefix %q for plaintext %q", prefix, plain)
	}
	if got := HashAPIKey(plain); got != hash || len(hash) != 64 {
		t.Fatalf("unexpected SHA-256 hash %q (len=%d)", hash, len(hash))
	}
}

func TestValidateActorAndScopes(t *testing.T) {
	if err := ValidateActorAndScopes(ActorTypeAgent, []string{"quarantine:propose"}); err != nil {
		t.Fatalf("expected valid agent scopes, got %v", err)
	}
	if err := ValidateActorAndScopes(ActorTypeAgent, []string{"quarantine:propose", ScopeQuarantineApprove}); !errors.Is(err, ErrAgentCannotApprove) {
		t.Fatalf("expected ErrAgentCannotApprove, got %v", err)
	}
	if err := ValidateActorAndScopes(ActorTypeUser, []string{ScopeQuarantineApprove}); err != nil {
		t.Fatalf("expected user to be allowed quarantine:approve, got %v", err)
	}
	if err := ValidateActorAndScopes("superadmin", []string{"org:read"}); err == nil {
		t.Fatalf("expected invalid actor_type error")
	}
}
