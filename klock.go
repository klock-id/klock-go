// Package klock authorizes HTTP requests using Klock session access tokens.
package klock

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0 -config oapi-codegen.yaml ../klock-core/api/openapi.yaml

import (
	"context"
	"io"
	"net/http"
	"slices"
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
	return NewVerifier(jwksURL).RequireAuth()
}

// OptionalAuth attaches verified Claims when a valid Bearer token is present,
// passes through requests with no Authorization header, and rejects invalid tokens.
func OptionalAuth(jwksURL string) func(http.Handler) http.Handler {
	return NewVerifier(jwksURL).OptionalAuth()
}

// RequireOrg requires an active organization claim matching orgID.
// Apply it inside RequireAuth.
func RequireOrg(orgID uuid.UUID) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		return orgID != uuid.Nil && c.OrgID != nil && *c.OrgID == orgID
	}, `{"code":"forbidden"}`)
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

const stepUpClockSkew = 5 * time.Second

// RequireStepUpAuth requires a strong authentication less than maxAge ago.
// Apply it inside RequireAuth.
func RequireStepUpAuth(maxAge time.Duration) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		if maxAge <= 0 || c.AuthTime <= 0 {
			return false
		}
		now := time.Now()
		authAt := time.Unix(c.AuthTime, 0)
		if authAt.After(now.Add(stepUpClockSkew)) {
			return false
		}
		return now.Sub(authAt) < maxAge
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
