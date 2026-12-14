package klock_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	klock "github.com/klock-id/klock-go"
	"github.com/klock-id/klock-go/internal/sdk"
)

// TestLiveSmoke authorizes a real klockd access token through the middleware.
// Skipped unless KLOCK_SMOKE_BASE_URL points at a running instance with
// KLOCK_SMOKE_EMAIL and KLOCK_SMOKE_PASSWORD already signed in and granted
// the klock.admin permission.
func TestLiveSmoke(t *testing.T) {
	base := os.Getenv("KLOCK_SMOKE_BASE_URL")
	if base == "" {
		t.Skip("set KLOCK_SMOKE_BASE_URL to verify against a live klockd")
	}
	body, err := json.Marshal(map[string]string{
		"email":    os.Getenv("KLOCK_SMOKE_EMAIL"),
		"password": os.Getenv("KLOCK_SMOKE_PASSWORD"),
	})
	if err != nil {
		t.Fatal(err)
	}
	signin, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/t/default/auth/signin", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	signin.Header.Set("Content-Type", "application/json")
	sdk.SetHeader(signin)
	resp, err := http.DefaultClient.Do(signin)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signin: %s", resp.Status)
	}
	var tokens struct {
		AccessToken string `json:"accessToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" {
		t.Fatal("signin returned no access token")
	}

	plain := auth204()
	auth := klock.RequireAuth(base + "/.well-known/jwks.json")
	serve := func(handler http.Handler, bearer string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(auth(plain), tokens.AccessToken); code != http.StatusNoContent {
		t.Fatalf("RequireAuth denied a live token: %d", code)
	}
	// RequireAuth just verified the token. Confirm the live stack used
	// Ed25519 and that changing only the signature invalidates the session.
	token, parts, err := jwt.NewParser().ParseUnverified(tokens.AccessToken, &klock.Claims{})
	if err != nil {
		t.Fatal(err)
	}
	if token.Method != jwt.SigningMethodEdDSA || len(token.Signature) != ed25519.SignatureSize {
		t.Fatalf("expected an Ed25519 access token, got %s", token.Method.Alg())
	}
	token.Signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(token.Signature)
	if code := serve(auth(plain), strings.Join(parts, ".")); code != http.StatusUnauthorized {
		t.Fatalf("RequireAuth accepted a tampered signature: %d", code)
	}
	if code := serve(auth(plain), ""); code != http.StatusUnauthorized {
		t.Fatalf("RequireAuth accepted an anonymous request: %d", code)
	}
	granted := auth(klock.RequirePermission("klock.admin")(plain))
	denied := auth(klock.RequirePermission("klock.missing")(plain))
	if code := serve(granted, tokens.AccessToken); code != http.StatusNoContent {
		t.Fatalf("RequirePermission denied a granted permission: %d", code)
	}
	if code := serve(denied, tokens.AccessToken); code != http.StatusForbidden {
		t.Fatalf("RequirePermission accepted a missing permission: %d", code)
	}
}

func auth204() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
}
