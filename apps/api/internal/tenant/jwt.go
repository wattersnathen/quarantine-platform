package tenant

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidJWT      = errors.New("invalid or unverified JWT")
	ErrExpiredJWT      = errors.New("JWT is expired or not yet valid")
	ErrMissingOrgInJWT = errors.New("JWT has no active organization")
)

// JWTClaims holds the verified identity and organization claims extracted from a Clerk session JWT.
type JWTClaims struct {
	Subject       string
	ExternalOrgID string
	OrgSlug       string
	OrgName       string
	OrgRole       string
}

// JWTVerifier cryptographically verifies a raw Bearer JWT and returns its validated claims.
type JWTVerifier interface {
	Verify(ctx context.Context, rawToken string) (*JWTClaims, error)
}

// JWKSConfig configures RS256 JWKS verification for Clerk session tokens.
type JWKSConfig struct {
	JWKSURL           string
	Issuer            string
	AuthorizedParties []string
	HTTPClient        *http.Client
	CacheTTL          time.Duration
	ClockSkew         time.Duration
}

// JWKSJWTVerifier verifies RS256 Clerk JWTs against a remote or local JWKS endpoint.
type JWKSJWTVerifier struct {
	jwksURL    string
	issuer     string
	azpAllowed map[string]struct{}
	httpClient *http.Client
	cacheTTL   time.Duration
	clockSkew  time.Duration

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	refreshMu   sync.Mutex
	lastRefresh time.Time
}

// NewJWKSJWTVerifier constructs a JWKS-backed RS256 JWT verifier.
func NewJWKSJWTVerifier(cfg JWKSConfig) *JWKSJWTVerifier {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 10 * time.Minute
	}
	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = 30 * time.Second
	}
	var azp map[string]struct{}
	if len(cfg.AuthorizedParties) > 0 {
		azp = make(map[string]struct{}, len(cfg.AuthorizedParties))
		for _, p := range cfg.AuthorizedParties {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				azp[trimmed] = struct{}{}
			}
		}
	}
	return &JWKSJWTVerifier{
		jwksURL:    strings.TrimSpace(cfg.JWKSURL),
		issuer:     strings.TrimSpace(cfg.Issuer),
		azpAllowed: azp,
		httpClient: client,
		cacheTTL:   cacheTTL,
		clockSkew:  clockSkew,
		keys:       make(map[string]*rsa.PublicKey),
	}
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type clerkOrgCompact struct {
	ID   string `json:"id"`
	Slug string `json:"slg"`
	Role string `json:"rol"`
}

type jwtPayload struct {
	Iss     string           `json:"iss"`
	Sub     string           `json:"sub"`
	Azp     string           `json:"azp"`
	Exp     *int64           `json:"exp"`
	Nbf     *int64           `json:"nbf"`
	OrgID   string           `json:"org_id"`
	OrgSlug string           `json:"org_slug"`
	OrgName string           `json:"org_name"`
	OrgRole string           `json:"org_role"`
	OrgV2   *clerkOrgCompact `json:"o"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Verify checks header alg, RS256 cryptographic signature against JWKS, exp/nbf, iss, azp, and sub.
func (v *JWKSJWTVerifier) Verify(ctx context.Context, rawToken string) (*JWTClaims, error) {
	if v == nil || v.jwksURL == "" {
		return nil, ErrInvalidJWT
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidJWT
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidJWT
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, ErrInvalidJWT
	}
	// Strictly require RS256 to prevent alg=none or HMAC key-confusion attacks.
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrInvalidJWT, hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidJWT
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidJWT
	}

	pubKey, err := v.getPublicKey(ctx, hdr.Kid)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJWT, err)
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, fmt.Errorf("%w: signature mismatch", ErrInvalidJWT)
	}

	var payload jwtPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, ErrInvalidJWT
	}

	now := time.Now().UTC()
	if payload.Exp == nil {
		return nil, fmt.Errorf("%w: missing exp claim", ErrExpiredJWT)
	}
	if now.After(time.Unix(*payload.Exp, 0).Add(v.clockSkew)) {
		return nil, ErrExpiredJWT
	}
	if payload.Nbf != nil && now.Add(v.clockSkew).Before(time.Unix(*payload.Nbf, 0)) {
		return nil, ErrExpiredJWT
	}
	if v.issuer != "" && payload.Iss != v.issuer {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidJWT)
	}
	if len(v.azpAllowed) > 0 {
		if _, ok := v.azpAllowed[payload.Azp]; !ok {
			return nil, fmt.Errorf("%w: unauthorized azp", ErrInvalidJWT)
		}
	}
	if strings.TrimSpace(payload.Sub) == "" {
		return nil, fmt.Errorf("%w: missing sub claim", ErrInvalidJWT)
	}

	claims := &JWTClaims{
		Subject:       strings.TrimSpace(payload.Sub),
		ExternalOrgID: strings.TrimSpace(payload.OrgID),
		OrgSlug:       strings.TrimSpace(payload.OrgSlug),
		OrgName:       strings.TrimSpace(payload.OrgName),
		OrgRole:       strings.TrimSpace(payload.OrgRole),
	}
	// Support Clerk v2 compact session token "o" claim object when top-level org_* fields are absent.
	if claims.ExternalOrgID == "" && payload.OrgV2 != nil {
		claims.ExternalOrgID = strings.TrimSpace(payload.OrgV2.ID)
		if claims.OrgSlug == "" {
			claims.OrgSlug = strings.TrimSpace(payload.OrgV2.Slug)
		}
		if claims.OrgRole == "" {
			claims.OrgRole = strings.TrimSpace(payload.OrgV2.Role)
		}
	}

	return claims, nil
}

func (v *JWKSJWTVerifier) getPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	cacheValid := time.Since(v.fetchedAt) < v.cacheTTL && len(v.keys) > 0
	if cacheValid {
		if k, ok := lookupKeyLocked(v.keys, kid); ok {
			v.mu.RUnlock()
			return k, nil
		}
	}
	v.mu.RUnlock()

	if err := v.refreshJWKS(ctx); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok := lookupKeyLocked(v.keys, kid)
	if !ok {
		return nil, errors.New("matching jwk kid not found")
	}
	return k, nil
}

func lookupKeyLocked(keys map[string]*rsa.PublicKey, kid string) (*rsa.PublicKey, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k, true
		}
	}
	return nil, false
}

func (v *JWKSJWTVerifier) refreshJWKS(ctx context.Context) error {
	// Serialize network refreshes separately from v.mu so cache readers never block
	// waiting on slow upstream JWKS HTTP calls.
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	v.mu.RLock()
	hasKeys := len(v.keys) > 0
	v.mu.RUnlock()

	// Cooldown prevents hammering JWKS on forged unknown kids.
	if hasKeys && time.Since(v.lastRefresh) < 5*time.Second {
		return nil
	}
	v.lastRefresh = time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}

	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("jwks contained no valid RSA signing keys")
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func parseRSAPublicKey(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid rsa modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil || len(eBytes) == 0 {
		return nil, errors.New("invalid rsa exponent")
	}
	e := 0
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e <= 1 {
		return nil, errors.New("invalid rsa exponent value")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

// ScopesForClerkRole maps a Clerk organization role (v1 "org:admin" or v2 "admin")
// to least-privilege Quarantine Platform API scopes for a human user principal.
func ScopesForClerkRole(role string) []string {
	normalized := strings.ToLower(strings.TrimSpace(role))
	normalized = strings.TrimPrefix(normalized, "org:")

	switch normalized {
	case "owner", "admin":
		return []string{
			"org:read",
			"keys:manage",
			"repos:read",
			"repos:write",
			"runs:ingest",
			"quarantine:read",
			"quarantine:propose",
			"quarantine:approve",
		}
	case "member":
		return []string{
			"org:read",
			"repos:read",
			"quarantine:read",
			"quarantine:propose",
			"quarantine:approve",
		}
	default:
		// viewer or unrecognized role fails to least-privilege read-only access.
		return []string{
			"org:read",
			"repos:read",
			"quarantine:read",
		}
	}
}
