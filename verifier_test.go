package klock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestVerifierOptionalAuthRoleOrgPermissionsAndWarning(t *testing.T) {
	jwk, priv := edKey(t, "k1")
	var warnings []string
	var gotTenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("X-Klock-Tenant")
		w.Header().Set("X-Klock-SDK-Warning", `security; version="<0.4.2"`)
		publish(w, jwk)
	}))
	defer srv.Close()

	jwksURL := srv.URL + "/t/alpha/.well-known/jwks.json"
	issuer := srv.URL + "/t/alpha"
	orgID := uuid.Must(uuid.NewV7())
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   uuid.Must(uuid.NewV7()).String(),
			Audience:  jwt.ClaimStrings{"custom-aud"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        uuid.Must(uuid.NewV7()).String(),
		},
		TenantID:    uuid.Must(uuid.NewV7()),
		SessionID:   uuid.Must(uuid.NewV7()),
		OrgID:       &orgID,
		Roles:       []string{"editor"},
		Permissions: []string{"users.read", "billing.write"},
		AMR:         []string{"pwd"},
		AuthTime:    now.Add(-1 * time.Minute).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = "k1"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}

	v := NewVerifier(
		jwksURL,
		WithAudience("custom-aud"),
		WithTenant("alpha"),
		WithLeeway(5*time.Second),
		WithTTL(30*time.Minute),
		WithWarningLogger(func(msg string) { warnings = append(warnings, msg) }),
	)

	got, err := v.VerifyToken(context.Background(), signed)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if got.TenantID != claims.TenantID || gotTenant != "alpha" {
		t.Fatalf("unexpected claims or tenant header (%q)", gotTenant)
	}
	if len(warnings) != 1 {
		t.Fatalf("expected 1 warning callback, got %d", len(warnings))
	}

	// OptionalAuth: anonymous passes through, valid attaches claims, invalid rejects with 401.
	optHandler := v.OptionalAuth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := ClaimsFromContext(r.Context()); ok {
			w.Header().Set("X-User", c.Subject)
		}
		w.WriteHeader(http.StatusOK)
	}))

	recAnon := httptest.NewRecorder()
	optHandler.ServeHTTP(recAnon, httptest.NewRequest(http.MethodGet, "/", nil))
	if recAnon.Code != http.StatusOK || recAnon.Header().Get("X-User") != "" {
		t.Fatalf("unexpected anon response: %d", recAnon.Code)
	}

	reqAuth := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+signed)
	recAuth := httptest.NewRecorder()
	optHandler.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK || recAuth.Header().Get("X-User") != claims.Subject {
		t.Fatalf("unexpected auth response: %d", recAuth.Code)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.Header.Set("Authorization", "Bearer invalid.jwt")
	recBad := httptest.NewRecorder()
	optHandler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid bearer, got %d", recBad.Code)
	}

	// Guard middlewares: RequireRole, RequireAnyPermission, RequireAllPermissions, RequireOrg.
	okGuard := v.RequireAuth()(
		RequireRole("editor")(
			RequireAnyPermission("nope", "users.read")(
				RequireAllPermissions("users.read", "billing.write")(
					RequireOrg(orgID)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.WriteHeader(http.StatusNoContent)
					})),
				),
			),
		),
	)
	recGuard := httptest.NewRecorder()
	okGuard.ServeHTTP(recGuard, reqAuth)
	if recGuard.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from guards, got %d (%s)", recGuard.Code, recGuard.Body.String())
	}

	failOrg := v.RequireAuth()(RequireOrg(uuid.Must(uuid.NewV7()))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	recFailOrg := httptest.NewRecorder()
	failOrg.ServeHTTP(recFailOrg, reqAuth)
	if recFailOrg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from wrong org, got %d", recFailOrg.Code)
	}
}

func TestDeriveIssuer(t *testing.T) {
	tests := []struct {
		jwksURL string
		want    string
	}{
		{"https://auth.klock.id/.well-known/jwks.json", "https://auth.klock.id"},
		{"https://auth.klock.id/t/alpha/.well-known/jwks.json", "https://auth.klock.id/t/alpha"},
		{"https://auth.klock.id/t/alpha/.well-known/jwks.json?cachebust=1", "https://auth.klock.id/t/alpha"},
		{"https://auth.klock.id/t/alpha/.well-known/jwks.json#frag", "https://auth.klock.id/t/alpha"},
		{"https://user:pass@auth.klock.id/t/alpha/.well-known/jwks.json", "https://auth.klock.id/t/alpha"},
		{"https://auth.klock.id/custom/keys?foo=bar", "https://auth.klock.id/custom/keys"},
		{"://not-a-valid-url", ""},
	}
	for _, tc := range tests {
		v := NewVerifier(tc.jwksURL)
		if v.issuer != tc.want {
			t.Errorf("deriveIssuer(%q) = %q, want %q", tc.jwksURL, v.issuer, tc.want)
		}
	}
}
