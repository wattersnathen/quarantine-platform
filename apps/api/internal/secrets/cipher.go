package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	wireVersionV1 byte = 0x01
	aes256KeySize      = 32
)

var (
	// ErrEncryptionNotConfigured is returned when an operation requires at-rest credential
	// encryption but no master key was configured (fail closed).
	ErrEncryptionNotConfigured = errors.New("integration credential encryption key is not configured")
	// ErrInvalidCiphertext is returned when decryption or AAD authentication fails.
	ErrInvalidCiphertext = errors.New("invalid or corrupted encrypted credentials")
)

// Cipher provides authenticated envelope encryption for per-tenant integration credentials.
// Callers MUST pass tenant-and-provider-bound AAD (e.g. "<org_id>:<provider>") so ciphertext
// cannot be transplanted across tenants or providers.
type Cipher interface {
	Configured() bool
	KeyVersion() string
	Encrypt(aad []byte, plaintext []byte) ([]byte, string, error)
	Decrypt(aad []byte, ciphertext []byte, keyVersion string) ([]byte, error)
}

// UnconfiguredCipher fails closed whenever encryption or decryption is attempted.
type UnconfiguredCipher struct{}

func (UnconfiguredCipher) Configured() bool   { return false }
func (UnconfiguredCipher) KeyVersion() string { return "" }

func (UnconfiguredCipher) Encrypt(_ []byte, _ []byte) ([]byte, string, error) {
	return nil, "", ErrEncryptionNotConfigured
}

func (UnconfiguredCipher) Decrypt(_ []byte, _ []byte, _ string) ([]byte, error) {
	return nil, ErrEncryptionNotConfigured
}

// AESGCMCipher implements AES-256-GCM authenticated encryption with random 96-bit nonces
// and AAD binding.
type AESGCMCipher struct {
	aead       cipher.AEAD
	keyVersion string
}

// NewAESGCMCipher creates an AES-256-GCM cipher from a 32-byte key.
func NewAESGCMCipher(key []byte, keyVersion string) (*AESGCMCipher, error) {
	if len(key) != aes256KeySize {
		return nil, fmt.Errorf("encryption key must be exactly %d bytes (got %d)", aes256KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm aead: %w", err)
	}
	ver := strings.TrimSpace(keyVersion)
	if ver == "" {
		ver = "v1"
	}
	return &AESGCMCipher{
		aead:       aead,
		keyVersion: ver,
	}, nil
}

// NewAESGCMCipherFromString parses a 32-byte key encoded as 64-char hex or base64
// (standard or raw URL encoding).
func NewAESGCMCipherFromString(rawKey string, keyVersion string) (*AESGCMCipher, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return nil, ErrEncryptionNotConfigured
	}
	if len(trimmed) == aes256KeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == aes256KeySize {
			return NewAESGCMCipher(decoded, keyVersion)
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == aes256KeySize {
			return NewAESGCMCipher(decoded, keyVersion)
		}
	}
	return nil, errors.New("INTEGRATION_ENCRYPTION_KEY must be a 32-byte key encoded as 64-char hex or base64")
}

func (c *AESGCMCipher) Configured() bool   { return c != nil && c.aead != nil }
func (c *AESGCMCipher) KeyVersion() string { return c.keyVersion }

// Encrypt seals plaintext under AES-256-GCM with a freshly generated random nonce and AAD.
// Wire format: [0x01 | nonce (12B) | ciphertext+tag].
func (c *AESGCMCipher) Encrypt(aad []byte, plaintext []byte) ([]byte, string, error) {
	if !c.Configured() {
		return nil, "", ErrEncryptionNotConfigured
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", fmt.Errorf("generate gcm nonce: %w", err)
	}
	sealed := c.aead.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, 1+len(nonce)+len(sealed))
	out = append(out, wireVersionV1)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, c.keyVersion, nil
}

// Decrypt authenticates and opens ciphertext using the supplied AAD.
func (c *AESGCMCipher) Decrypt(aad []byte, ciphertext []byte, keyVersion string) ([]byte, error) {
	if !c.Configured() {
		return nil, ErrEncryptionNotConfigured
	}
	if keyVersion != "" && keyVersion != c.keyVersion {
		return nil, fmt.Errorf("%w: unsupported key version %q", ErrInvalidCiphertext, keyVersion)
	}
	nonceSize := c.aead.NonceSize()
	if len(ciphertext) < 1+nonceSize+c.aead.Overhead() {
		return nil, ErrInvalidCiphertext
	}
	if ciphertext[0] != wireVersionV1 {
		return nil, ErrInvalidCiphertext
	}
	nonce := ciphertext[1 : 1+nonceSize]
	sealed := ciphertext[1+nonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plaintext, nil
}

// CredentialAAD builds canonical tenant-and-provider-bound AAD for integration credentials.
func CredentialAAD(orgID string, provider string) []byte {
	return []byte(strings.TrimSpace(orgID) + ":" + strings.ToLower(strings.TrimSpace(provider)))
}
