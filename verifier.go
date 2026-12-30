package klock

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Verifier validates Klock session access tokens locally against a tenant's
// JWKS endpoint. Create one Verifier at startup and reuse it across handlers
// and gRPC/WebSocket interceptors to share its key cache.
type Verifier struct {
	jwksURL    string
	issuer     string
	audience   string
	leeway     time.Duration
	tenant     string
	ttl        time.Duration
	httpClient *http.Client
	warnFn     func(string)
	warnOnce   sync.Once
	parser     *jwt.Parser
	cache      *keyCache
}

// VerifierOption configures a Verifier created by NewVerifier.
type VerifierOption func(*Verifier)

// WithAudience overrides the expected JWT "aud" claim (defaults to "klock").
func WithAudience(audience string) VerifierOption {
	return func(v *Verifier) {
		if audience != "" {
			v.audience = audience
		}
	}
}

// WithHTTPClient overrides the HTTP client used to fetch JWKS documents.
func WithHTTPClient(client *http.Client) VerifierOption {
	return func(v *Verifier) {
		if client != nil {
			v.httpClient = client
		}
	}
}

// WithTenant sets the X-Klock-Tenant header on JWKS requests for custom domains.
func WithTenant(tenant string) VerifierOption {
	return func(v *Verifier) {
		v.tenant = tenant
	}
}

// WithLeeway sets clock-skew leeway for exp/iat validation.
func WithLeeway(leeway time.Duration) VerifierOption {
	return func(v *Verifier) {
		if leeway > 0 {
			v.leeway = leeway
		}
	}
}

// WithTTL overrides the JWKS cache duration (defaults to 1 hour).
func WithTTL(ttl time.Duration) VerifierOption {
	return func(v *Verifier) {
		if ttl > 0 {
			v.ttl = ttl
		}
	}
}

// WithWarningLogger sets a callback invoked at most once when Klock responds
// with an X-Klock-SDK-Warning advisory header.
func WithWarningLogger(fn func(string)) VerifierOption {
	return func(v *Verifier) {
		v.warnFn = fn
	}
}

func deriveIssuer(jwksURL string) string {
	u, err := url.Parse(jwksURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	if strings.HasSuffix(u.Path, "/.well-known/jwks.json") {
		u.Path = strings.TrimSuffix(u.Path, "/.well-known/jwks.json")
	}
	u.RawPath = ""
	return u.String()
}

// NewVerifier constructs a reusable Verifier for jwksURL.
func NewVerifier(jwksURL string, opts ...VerifierOption) *Verifier {
	v := &Verifier{
		jwksURL:  jwksURL,
		issuer:   deriveIssuer(jwksURL),
		audience: "klock",
		ttl:      time.Hour,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"EdDSA", "RS256"}),
		jwt.WithStrictDecoding(),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	}
	if v.leeway > 0 {
		parserOpts = append(parserOpts, jwt.WithLeeway(v.leeway))
	}
	v.parser = jwt.NewParser(parserOpts...)
	v.cache = &keyCache{
		url:    jwksURL,
		tenant: v.tenant,
		ttl:    v.ttl,
		client: v.httpClient,
		onWarning: func(msg string) {
			if v.warnFn != nil {
				v.warnOnce.Do(func() { v.warnFn(msg) })
			}
		},
	}
	return v
}

// VerifyToken validates a raw JWT string against the cached JWKS keys and the
// Klock session-token contract.
func (v *Verifier) VerifyToken(ctx context.Context, raw string) (*Claims, error) {
	if raw == "" {
		return nil, jwt.ErrTokenMalformed
	}
	// Zero is a valid auth_time, but a missing claim is not.
	claims := &Claims{AuthTime: -1}
	_, err := v.parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		return v.cache.verificationKey(ctx, token)
	})
	if err != nil {
		return nil, err
	}
	if !claims.validSession() {
		return nil, jwt.ErrTokenInvalidClaims
	}
	return claims, nil
}

// RequireAuth returns HTTP middleware that requires a valid Bearer access token.
func (v *Verifier) RequireAuth() func(http.Handler) http.Handler {
	return v.middleware(true)
}

// OptionalAuth returns HTTP middleware that attaches Claims to the request
// context when a valid Bearer token is present, allows unauthenticated requests
// without an Authorization header, and rejects invalid Bearer tokens with 401.
func (v *Verifier) OptionalAuth() func(http.Handler) http.Handler {
	return v.middleware(false)
}

func (v *Verifier) middleware(required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Values("Authorization")
			if len(auth) == 0 && !required {
				next.ServeHTTP(w, r)
				return
			}
			if len(auth) != 1 {
				unauthorized(w)
				return
			}
			scheme, raw, ok := strings.Cut(auth[0], " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
				unauthorized(w)
				return
			}
			claims, err := v.VerifyToken(r.Context(), raw)
			if err != nil {
				unauthorized(w)
				return
			}
			ctx := context.WithValue(r.Context(), claimsKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireRole checks for an exact role slug in Claims.Roles.
// Apply it inside RequireAuth.
func RequireRole(role string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		return role != "" && slices.Contains(c.Roles, role)
	}, `{"code":"forbidden"}`)
}

// RequireAnyPermission checks that Claims.Permissions contains at least one of
// the supplied permissions. Apply it inside RequireAuth.
func RequireAnyPermission(perms ...string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		for _, perm := range perms {
			if perm != "" && slices.Contains(c.Permissions, perm) {
				return true
			}
		}
		return false
	}, `{"code":"forbidden"}`)
}

// RequireAllPermissions checks that Claims.Permissions contains every supplied
// permission. Apply it inside RequireAuth.
func RequireAllPermissions(perms ...string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool {
		if len(perms) == 0 {
			return false
		}
		for _, perm := range perms {
			if perm == "" || !slices.Contains(c.Permissions, perm) {
				return false
			}
		}
		return true
	}, `{"code":"forbidden"}`)
}
