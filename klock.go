// Package klock authorizes HTTP requests using Klock session access tokens.
package klock

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.4.0 -config oapi-codegen.yaml ../klock-core/api/openapi.yaml

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Claims contains the session and effective grants for the active organization.
// AuthTime is the Unix time of the last strong authentication, or zero if none.
type Claims struct {
	jwt.RegisteredClaims
	TenantID    uuid.UUID  `json:"tid"`
	SessionID   uuid.UUID  `json:"sid"`
	OrgID       *uuid.UUID `json:"org_id,omitempty"`
	Roles       []string   `json:"roles"`
	Permissions []string   `json:"permissions"`
	AMR         []string   `json:"amr"`
	AuthTime    int64      `json:"auth_time"`
}

type claimsKey struct{}

// ClaimsFromContext returns the verified claims installed by RequireAuth.
// Callers must treat them as read-only.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(*Claims)
	return claims, ok
}

// RequireAuth verifies Bearer tokens against the tenant's discovery jwks_uri
// (<issuer>/.well-known/jwks.json). Reuse the returned middleware across routes
// to share its key cache. Verification is local; it does not check revocation.
func RequireAuth(jwksURL string) func(http.Handler) http.Handler {
	issuer := strings.TrimSuffix(jwksURL, "/.well-known/jwks.json")
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA", "RS256"}), jwt.WithStrictDecoding(),
		jwt.WithIssuer(issuer), jwt.WithAudience("klock"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	cache := &keyCache{url: jwksURL}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 {
				unauthorized(w)
				return
			}
			scheme, raw, ok := strings.Cut(auth[0], " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
				unauthorized(w)
				return
			}
			// Zero is a valid auth_time, but a missing claim is not.
			claims := &Claims{AuthTime: -1}
			_, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
				return cache.verificationKey(r.Context(), token)
			})
			if err != nil || !claims.validSession() {
				unauthorized(w)
				return
			}
			ctx := context.WithValue(r.Context(), claimsKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Match the session engine's access-token contract, not an OIDC login's
// auth_time or an OAuth client's bearer credentials signed with the same key.
func (c *Claims) validSession() bool {
	if c.TenantID == uuid.Nil || c.SessionID == uuid.Nil || (c.OrgID != nil && *c.OrgID == uuid.Nil) ||
		c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > 10*time.Minute ||
		c.AuthTime < 0 || c.AuthTime > c.IssuedAt.Unix() || c.Roles == nil || c.Permissions == nil || c.AMR == nil {
		return false
	}
	id, err := uuid.Parse(c.ID)
	if err != nil || id.Version() != 7 || id.Variant() != uuid.RFC4122 {
		return false
	}
	sub, err := uuid.Parse(c.Subject)
	return err == nil && sub != uuid.Nil
}

// RequirePermission checks for an exact permission, not a role or a prefix.
// Apply it inside RequireAuth.
func RequirePermission(perm string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		return perm != "" && slices.Contains(c.Permissions, perm)
	}, `{"code":"forbidden"}`)
}

// RequireStepUpAuth requires a strong authentication less than maxAge ago.
// Apply it inside RequireAuth.
func RequireStepUpAuth(maxAge time.Duration) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		age := time.Since(time.Unix(c.AuthTime, 0))
		return c.AuthTime > 0 && age >= 0 && age < maxAge
	}, `{"code":"step_up_required"}`)
}

func require(allowed func(*Claims) bool, denial string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				unauthorized(w)
				return
			}
			if !allowed(claims) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, denial)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, `{"code":"unauthorized"}`)
}
