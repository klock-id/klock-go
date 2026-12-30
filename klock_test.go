package klock

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/klock-id/klock-go/client"
)

func checkSDKHeader(t *testing.T, r *http.Request) {
	t.Helper()
	if values := r.Header.Values("X-Klock-SDK"); len(values) != 1 || values[0] != "klock-go/0.5.0" {
		t.Errorf("%s %s: X-Klock-SDK = %q", r.Method, r.URL.Path, values)
	}
}

func TestClientSDKHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSDKHeader(t, r)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	admin, err := client.NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := admin.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	ops, err := client.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ops.CreateTenantWithResponse(context.Background(), client.CreateTenantJSONRequestBody{}); err != nil {
		t.Fatal(err)
	}
}

func edKey(t *testing.T, kid string) (map[string]string, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"kid": kid, "alg": "EdDSA", "use": "sig", "kty": "OKP", "crv": "Ed25519",
		"x": base64.RawURLEncoding.EncodeToString(pub),
	}, key
}

func publish(w http.ResponseWriter, keys ...map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

func tenant(t *testing.T, keys ...map[string]string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/t/alpha/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		publish(w, keys...)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/t/alpha"
}

func session(issuer string) Claims {
	issued := time.Now().Add(-time.Minute)
	org := uuid.Must(uuid.NewV7())
	return Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: issuer, Audience: jwt.ClaimStrings{"klock"}, Subject: uuid.Must(uuid.NewV7()).String(), ID: uuid.Must(uuid.NewV7()).String(),
			IssuedAt: jwt.NewNumericDate(issued), ExpiresAt: jwt.NewNumericDate(issued.Add(10 * time.Minute)),
		},
		TenantID: uuid.Must(uuid.NewV7()), SessionID: uuid.Must(uuid.NewV7()), OrgID: &org,
		Roles: []string{"invoices:write"}, Permissions: []string{"invoices:read", "invoices:*"},
		AMR: []string{"pwd", "totp"}, AuthTime: issued.Unix(),
	}
}

func sign(t *testing.T, c Claims, kid string, alg jwt.SigningMethod, key any) string {
	t.Helper()
	token := jwt.NewWithClaims(alg, c)
	token.Header["kid"] = kid
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func serve(h http.Handler, raw string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGrantsAndStepUp(t *testing.T) {
	pub, key := edKey(t, "session")
	issuer := tenant(t, pub)
	auth := RequireAuth(issuer + "/.well-known/jwks.json")
	claims := session(issuer)
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok || c.Subject != claims.Subject || c.TenantID != claims.TenantID || c.SessionID != claims.SessionID ||
			c.OrgID == nil || *c.OrgID != *claims.OrgID || c.AuthTime != claims.AuthTime {
			t.Fatal("verified session or organization missing from request context")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	strong := RequireStepUpAuth(5 * time.Minute)(endpoint)
	read := RequirePermission("invoices:read")(strong)
	raw := sign(t, claims, "session", jwt.SigningMethodEdDSA, key)
	if w := serve(auth(read), raw); w.Code != http.StatusNoContent {
		t.Fatalf("granted read: %d %s", w.Code, w.Body)
	}
	if w := serve(read, raw); w.Code != http.StatusUnauthorized {
		t.Fatalf("permission check without verification: %d", w.Code)
	}
	for _, perm := range []string{"invoices:write", "invoices", "INVOICES:READ"} {
		if w := serve(auth(RequirePermission(perm)(endpoint)), raw); w.Code != http.StatusForbidden {
			t.Errorf("ungranted %q: %d", perm, w.Code)
		}
	}
	for _, authTime := range []int64{0, time.Now().Add(-6 * time.Minute).Unix()} {
		stale := claims
		stale.AuthTime = authTime
		w := serve(auth(read), sign(t, stale, "session", jwt.SigningMethodEdDSA, key))
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != `{"code":"step_up_required"}` {
			t.Errorf("auth_time=%d: %d %s", authTime, w.Code, w.Body)
		}
	}
}

func TestSessionVerification(t *testing.T) {
	ed, private := edKey(t, "ed")
	_, unrelated := edKey(t, "unrelated")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	issuer := tenant(t, ed, map[string]string{
		"kid": "rsa", "alg": "RS256", "use": "sig", "kty": "RSA",
		"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	})
	h := RequireAuth(issuer + "/.well-known/jwks.json")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	c := session(issuer)
	if w := serve(h, sign(t, c, "rsa", jwt.SigningMethodRS256, key)); w.Code != http.StatusNoContent {
		t.Fatalf("RS256 session: %d %s", w.Code, w.Body)
	}
	invalid := map[string]string{
		"missing key ID": sign(t, c, "", jwt.SigningMethodEdDSA, private),
		"bad signature":  sign(t, c, "ed", jwt.SigningMethodEdDSA, unrelated),
		"wrong key type": sign(t, c, "rsa", jwt.SigningMethodEdDSA, private),
		"symmetric":      sign(t, c, "ed", jwt.SigningMethodHS256, []byte(private.Public().(ed25519.PublicKey))),
	}
	for name, change := range map[string]func(*Claims){
		"wrong tenant issuer": func(c *Claims) { c.Issuer += "/other" },
		"wrong audience":      func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} },
		"missing expiry":      func(c *Claims) { c.ExpiresAt = nil },
		"expired":             func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second)) },
		"future auth_time":    func(c *Claims) { c.AuthTime = time.Now().Add(time.Minute).Unix() },
		"missing grants":      func(c *Claims) { c.Permissions = nil },
	} {
		bad := c
		change(&bad)
		invalid[name] = sign(t, bad, "ed", jwt.SigningMethodEdDSA, private)
	}
	for name, raw := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if w := serve(h, raw); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("invalid session: %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestRequireStepUpAuthRejectsFutureAuthTime(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	now := time.Now()
	cases := []struct {
		name     string
		maxAge   time.Duration
		authTime int64
		wantCode int
	}{
		{"recent", 5 * time.Minute, now.Add(-time.Minute).Unix(), http.StatusNoContent},
		{"small clock skew", 5 * time.Minute, now.Add(2 * time.Second).Unix(), http.StatusNoContent},
		{"future beyond skew", 5 * time.Minute, now.Add(30 * time.Second).Unix(), http.StatusForbidden},
		{"far future", 5 * time.Minute, now.Add(time.Hour).Unix(), http.StatusForbidden},
		{"stale", 5 * time.Minute, now.Add(-6 * time.Minute).Unix(), http.StatusForbidden},
		{"zero auth_time", 5 * time.Minute, 0, http.StatusForbidden},
		{"non-positive maxAge", 0, now.Unix(), http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := RequireStepUpAuth(tc.maxAge)(okHandler)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			ctx := context.WithValue(req.Context(), claimsKey{}, &Claims{AuthTime: tc.authTime})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != tc.wantCode {
				t.Fatalf("got %d (%s), want %d", rec.Code, rec.Body.String(), tc.wantCode)
			}
		})
	}
}

func TestGeneratedBrokerVerifiedEmailOptIn(t *testing.T) {
	optIn := true
	b := client.Broker{
		Slug:               "google",
		Protocol:           "oidc",
		VerifiedEmailOptIn: &optIn,
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal Broker: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal Broker: %v", err)
	}
	if decoded["verifiedEmailOptIn"] != true {
		t.Fatalf("expected verifiedEmailOptIn=true in JSON, got %v", decoded)
	}
}
