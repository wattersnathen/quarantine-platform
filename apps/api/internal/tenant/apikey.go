package tenant

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// APIKeyTokenPrefix identifies long-lived Quarantine Platform API keys.
	APIKeyTokenPrefix = "qtk_live_"
	// AgentTokenPrefix identifies short-lived, single-record-scoped agent bearer tokens.
	AgentTokenPrefix  = "qtk_agt_"
	apiKeyRandomBytes = 24
	apiKeyPrefixLen   = 16
)

// GenerateAPIKey creates a new cryptographically random API key and returns
// its one-time plaintext value, non-secret display prefix, and SHA-256 hex digest.
func GenerateAPIKey() (plaintext, prefix, hash string, err error) {
	return generatePrefixedToken(APIKeyTokenPrefix)
}

// GenerateAgentScopedToken creates a cryptographically random short-lived single-record
// agent bearer token and returns its one-time plaintext value, display prefix, and SHA-256 hex digest.
func GenerateAgentScopedToken() (plaintext, prefix, hash string, err error) {
	return generatePrefixedToken(AgentTokenPrefix)
}

func generatePrefixedToken(tokenPrefix string) (plaintext, prefix, hash string, err error) {
	buf := make([]byte, apiKeyRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate token randomness: %w", err)
	}
	plaintext = tokenPrefix + hex.EncodeToString(buf)
	prefix = plaintext[:apiKeyPrefixLen]
	hash = HashAPIKey(plaintext)
	return plaintext, prefix, hash, nil
}

// HashAPIKey computes the SHA-256 hex digest stored in api_keys.key_hash.
func HashAPIKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// ValidateActorAndScopes validates actor_type and enforces Invariant #13
// (agent principals can NEVER be granted quarantine:approve).
func ValidateActorAndScopes(actorType string, scopes []string) error {
	switch actorType {
	case ActorTypeCI, ActorTypeAgent, ActorTypeUser:
	default:
		return fmt.Errorf("invalid actor_type %q: must be ci, agent, or user", actorType)
	}

	for _, s := range scopes {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("scopes must not contain empty values")
		}
		if actorType == ActorTypeAgent && s == ScopeQuarantineApprove {
			return ErrAgentCannotApprove
		}
	}
	return nil
}
