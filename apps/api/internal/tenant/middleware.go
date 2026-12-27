package tenant

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	sqlcdb "github.com/wattersnathen/quarantine-platform/apps/api/internal/db/sqlc"
)

// AuthMiddleware authenticates incoming Bearer tokens using API keys only.
func AuthMiddleware(pool *pgxpool.Pool) func(http.Handler) http.Handler {
	return AuthMiddlewareWithVerifier(pool, nil)
}

// AuthMiddlewareWithVerifier authenticates incoming Bearer tokens (either scoped
// qtk_live_ API keys or verified RS256 Clerk session JWTs) and attaches a validated
// tenant.Context to the request context. Always fails closed on missing, malformed,
// expired, unknown, or org-less credentials.
func AuthMiddlewareWithVerifier(pool *pgxpool.Pool, verifier JWTVerifier) func(http.Handler) http.Handler {
	queries := sqlcdb.New(pool)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := parseBearerToken(r.Header.Get("Authorization"))
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid Authorization bearer token")
				return
			}

			if strings.HasPrefix(token, APIKeyTokenPrefix) {
				keyHash := HashAPIKey(token)
				row, err := queries.LookupAPIKeyByHash(r.Context(), keyHash)
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						writeAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid or revoked API key")
						return
					}
					writeAuthError(w, http.StatusInternalServerError, "internal_error", "authentication lookup failed")
					return
				}

				// Defense-in-depth: even if somehow corrupted, never permit agent + quarantine:approve.
				if err := ValidateActorAndScopes(row.ActorType, row.Scopes); err != nil {
					writeAuthError(w, http.StatusForbidden, "forbidden", err.Error())
					return
				}

				tc := Context{
					OrgID:     row.OrgID,
					RepoID:    row.RepoID,
					ActorID:   "api_key:" + row.ID.String(),
					ActorType: row.ActorType,
					Scopes:    row.Scopes,
				}
				next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), tc)))
				return
			}

			if strings.HasPrefix(token, AgentTokenPrefix) {
				tokenHash := HashAPIKey(token)
				row, err := queries.LookupAgentScopedTokenByHash(r.Context(), tokenHash)
				if err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						writeAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid, expired, or revoked agent token")
						return
					}
					writeAuthError(w, http.StatusInternalServerError, "internal_error", "authentication lookup failed")
					return
				}

				// Defense-in-depth (Invariant #15): short-lived agent tokens always execute as
				// actor_type='agent' and can NEVER hold quarantine:approve.
				if err := ValidateActorAndScopes(ActorTypeAgent, row.Scopes); err != nil {
					writeAuthError(w, http.StatusForbidden, "forbidden", err.Error())
					return
				}

				repoID := row.RepoID
				recID := row.QuarantineRecordID
				tc := Context{
					OrgID:              row.OrgID,
					RepoID:             &repoID,
					QuarantineRecordID: &recID,
					ActorID:            "agent_token:" + row.ID.String(),
					ActorType:          ActorTypeAgent,
					Scopes:             row.Scopes,
				}
				next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), tc)))
				return
			}

			if verifier == nil {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "unsupported or invalid token format")
				return
			}

			claims, err := verifier.Verify(r.Context(), token)
			if err != nil {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session token")
				return
			}
			if claims.ExternalOrgID == "" {
				writeAuthError(w, http.StatusForbidden, "org_required", "an active organization is required")
				return
			}

			orgID, err := queries.ResolveExternalOrg(r.Context(), sqlcdb.ResolveExternalOrgParams{
				ExternalOrgID: claims.ExternalOrgID,
				OrgSlug:       claims.OrgSlug,
				OrgName:       claims.OrgName,
			})
			if err != nil || orgID == uuid.Nil {
				writeAuthError(w, http.StatusInternalServerError, "internal_error", "failed to resolve tenant organization")
				return
			}

			tc := Context{
				OrgID:     orgID,
				ActorID:   "user:" + claims.Subject,
				ActorType: "user",
				Scopes:    ScopesForClerkRole(claims.OrgRole),
			}
			next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), tc)))
		})
	}
}

// RequireScope enforces that the authenticated principal holds the required scope.
// Fails closed with 401 if tenant.Context is absent, or 403 if the scope is missing.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return RequireAnyScope(scope)
}

// RequireAnyScope enforces that the authenticated principal holds at least one of the listed scopes.
// Fails closed with 401 if tenant.Context is absent, or 403 if none of the scopes are held.
func RequireAnyScope(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tc, ok := FromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "missing tenant context")
				return
			}
			for _, scope := range scopes {
				if tc.HasScope(scope) {
					next.ServeHTTP(w, r)
					return
				}
			}
			writeAuthError(w, http.StatusForbidden, "forbidden", "missing required scope: "+strings.Join(scopes, " or "))
		})
	}
}

func parseBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", false
	}
	return token, true
}

func writeAuthError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":  code,
		"error": msg,
	})
}
