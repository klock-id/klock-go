package klock

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
)

func signWebhookForTest(payload []byte, secret string, ts time.Time) string {
	stamp := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp))
	mac.Write([]byte("."))
	mac.Write(payload)
	return "t=" + stamp + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyWebhookSignature(t *testing.T) {
	now := time.Unix(1700000000, 0)
	payload := []byte(`{"event":"user.created"}`)
	secret := "whsec_test_secret"
	sig := signWebhookForTest(payload, secret, now.Add(-2*time.Minute))

	if err := VerifyWebhookSignatureAt(payload, sig, secret, 5*time.Minute, now); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}
	if err := VerifyWebhookSignatureAt(payload, "", secret, 5*time.Minute, now); !errors.Is(err, ErrMissingWebhookSignature) {
		t.Fatalf("expected ErrMissingWebhookSignature, got %v", err)
	}
	if err := VerifyWebhookSignatureAt(payload, sig, "wrong", 5*time.Minute, now); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
	stale := signWebhookForTest(payload, secret, now.Add(-10*time.Minute))
	if err := VerifyWebhookSignatureAt(payload, stale, secret, 5*time.Minute, now); !errors.Is(err, ErrExpiredWebhookSignature) {
		t.Fatalf("expected ErrExpiredWebhookSignature, got %v", err)
	}
	for _, badTolerance := range []time.Duration{0, -1, -time.Minute} {
		if err := VerifyWebhookSignatureAt(payload, sig, secret, badTolerance, now); !errors.Is(err, ErrInvalidWebhookTolerance) {
			t.Fatalf("tolerance=%v: expected ErrInvalidWebhookTolerance, got %v", badTolerance, err)
		}
	}
	if err := VerifyWebhookSignatureAt(payload, sig, "", 5*time.Minute, now); !errors.Is(err, ErrEmptyWebhookSecret) {
		t.Fatalf("empty secret: expected ErrEmptyWebhookSecret, got %v", err)
	}
}

func TestPreTokenWebhookHandlerEmptySecretFailsClosed(t *testing.T) {
	called := false
	handler := PreTokenWebhookHandler("", func(_ context.Context, _ PreTokenPayload) error {
		called = true
		return nil
	})
	req := httptest.NewRequest(http.MethodPost, "/hooks/pre-token", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when webhook secret is empty, got %d (%s)", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("handler callback must not run when secret is empty")
	}
}

func TestPreTokenWebhookHandler(t *testing.T) {
	secret := "whsec_pretoken"
	uid := uuid.Must(uuid.NewV7())
	sid := uuid.Must(uuid.NewV7())
	body := []byte(`{"tenant":"acme","user_id":"` + uid.String() + `","session_id":"` + sid.String() + `","issued_at":"2026-12-24T00:00:00Z"}`)

	var denied bool
	handler := PreTokenWebhookHandler(secret, func(_ context.Context, p PreTokenPayload) error {
		if p.Tenant != "acme" || p.UserID != uid || p.SessionID != sid {
			t.Fatalf("unexpected payload: %+v", p)
		}
		if denied {
			return errors.New("blocked")
		}
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/hooks/pre-token", bytes.NewReader(body))
	req.Header.Set("X-Klock-Signature", signWebhookForTest(body, secret, time.Now()))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	denied = true
	req2 := httptest.NewRequest(http.MethodPost, "/hooks/pre-token", bytes.NewReader(body))
	req2.Header.Set("X-Klock-Signature", signWebhookForTest(body, secret, time.Now()))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec2.Code)
	}

	reqBad := httptest.NewRequest(http.MethodPost, "/hooks/pre-token", bytes.NewReader(body))
	reqBad.Header.Set("X-Klock-Signature", "t=1,v1=deadbeef")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recBad.Code)
	}
}
