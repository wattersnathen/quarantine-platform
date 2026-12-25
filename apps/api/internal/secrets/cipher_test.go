package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

func TestAESGCMCipher_RoundTripAndAADBinding(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	c, err := NewAESGCMCipher(key, "v1")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	aadA := CredentialAAD("11111111-1111-1111-1111-111111111111", "slack")
	aadB := CredentialAAD("22222222-2222-2222-2222-222222222222", "slack")
	aadJira := CredentialAAD("11111111-1111-1111-1111-111111111111", "jira")
	plaintext := []byte(`{"bot_token":"xoxb-secret","signing_secret":"shhh"}`)

	ct1, ver, err := c.Encrypt(aadA, plaintext)
	if err != nil {
		t.Fatalf("encrypt 1: %v", err)
	}
	if ver != "v1" {
		t.Fatalf("expected v1, got %q", ver)
	}
	if bytes.Contains(ct1, []byte("xoxb-secret")) {
		t.Fatalf("ciphertext leaked plaintext!")
	}

	ct2, _, err := c.Encrypt(aadA, plaintext)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("expected distinct random nonces across encryptions")
	}

	got, err := c.Decrypt(aadA, ct1, ver)
	if err != nil {
		t.Fatalf("decrypt valid: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted mismatch: got %q want %q", got, plaintext)
	}

	// Cross-tenant or cross-provider AAD swap MUST fail authentication.
	if _, err := c.Decrypt(aadB, ct1, ver); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on cross-tenant AAD, got %v", err)
	}
	if _, err := c.Decrypt(aadJira, ct1, ver); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on cross-provider AAD, got %v", err)
	}

	// Bit flip tampering MUST fail authentication.
	tampered := append([]byte(nil), ct1...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := c.Decrypt(aadA, tampered, ver); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on tampered ciphertext, got %v", err)
	}
}

func TestNewAESGCMCipherFromStringAndUnconfigured(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(255 - i)
	}
	if _, err := NewAESGCMCipherFromString(hex.EncodeToString(key), "v1"); err != nil {
		t.Fatalf("expected hex key to parse: %v", err)
	}
	if _, err := NewAESGCMCipherFromString(base64.StdEncoding.EncodeToString(key), "v1"); err != nil {
		t.Fatalf("expected base64 key to parse: %v", err)
	}
	if _, err := NewAESGCMCipherFromString("too-short", "v1"); err == nil {
		t.Fatalf("expected invalid key string to fail")
	}

	var u UnconfiguredCipher
	if u.Configured() {
		t.Fatalf("expected UnconfiguredCipher.Configured() == false")
	}
	if _, _, err := u.Encrypt([]byte("aad"), []byte("secret")); !errors.Is(err, ErrEncryptionNotConfigured) {
		t.Fatalf("expected ErrEncryptionNotConfigured, got %v", err)
	}
}
