package klock

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DefaultWebhookTolerance is the recommended maximum allowed age (5 minutes)
// for X-Klock-Signature timestamps.
const DefaultWebhookTolerance = 5 * time.Minute

var (
	ErrMissingWebhookSignature = errors.New("klock: missing X-Klock-Signature header")
	ErrInvalidWebhookSignature = errors.New("klock: invalid X-Klock-Signature")
	ErrExpiredWebhookSignature = errors.New("klock: expired X-Klock-Signature timestamp")
	ErrEmptyWebhookSecret      = errors.New("klock: webhook secret must not be empty")
	ErrInvalidWebhookTolerance = errors.New("klock: webhook tolerance must be positive")
)

// VerifyWebhookSignature verifies an X-Klock-Signature header ("t=<unix>,v1=<hex>")
// against payload and secret. Both secret and tolerance must be non-empty / positive.
func VerifyWebhookSignature(payload []byte, header, secret string, tolerance time.Duration) error {
	return VerifyWebhookSignatureAt(payload, header, secret, tolerance, time.Now())
}

// VerifyWebhookSignatureAt is the deterministic-clock variant of VerifyWebhookSignature.
func VerifyWebhookSignatureAt(payload []byte, header, secret string, tolerance time.Duration, now time.Time) error {
	if secret == "" {
		return ErrEmptyWebhookSecret
	}
	if tolerance <= 0 {
		return ErrInvalidWebhookTolerance
	}
	if header == "" {
		return ErrMissingWebhookSignature
	}
	var tsStr, sigHex string
	for part := range strings.SplitSeq(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			tsStr = v
		case "v1":
			sigHex = v
		}
	}
	if tsStr == "" || sigHex == "" {
		return ErrInvalidWebhookSignature
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrInvalidWebhookSignature
	}
	age := now.Sub(time.Unix(ts, 0))
	if age < -tolerance || age > tolerance {
		return ErrExpiredWebhookSignature
	}
	gotMAC, err := hex.DecodeString(sigHex)
	if err != nil || len(gotMAC) != sha256.Size {
		return ErrInvalidWebhookSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	if !hmac.Equal(gotMAC, mac.Sum(nil)) {
		return ErrInvalidWebhookSignature
	}
	return nil
}

// PreTokenPayload is the JSON body sent by Klock Core to a tenant's
// pre-token webhook before minting an access token.
type PreTokenPayload struct {
	Tenant    string    `json:"tenant"`
	UserID    uuid.UUID `json:"user_id"`
	SessionID uuid.UUID `json:"session_id"`
	IssuedAt  time.Time `json:"issued_at"`
}

// PreTokenWebhookHandler returns an http.Handler that verifies X-Klock-Signature
// using secret (failing closed with 500 if secret is empty), decodes PreTokenPayload,
// and invokes fn. Returning a non-nil error from fn responds with 403
// {"code":"forbidden"} so Klock Core blocks token issuance (unless
// preTokenWebhookFailOpen is enabled).
func PreTokenWebhookHandler(secret string, fn func(context.Context, PreTokenPayload) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if secret == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"code":"webhook_secret_not_configured"}`)
			return
		}
		const maxBody = 1 << 20
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(body) > maxBody {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := VerifyWebhookSignature(body, r.Header.Get("X-Klock-Signature"), secret, DefaultWebhookTolerance); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"invalid_signature"}`)
			return
		}
		var payload PreTokenPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code":"invalid_payload"}`)
			return
		}
		if err := fn(r.Context(), payload); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"code":"forbidden"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
}
