package klock

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/klock-id/klock-go/internal/sdk"
)

type verificationKey struct {
	alg string
	key any
}

type keyCache struct {
	url       string
	tenant    string
	ttl       time.Duration
	client    *http.Client
	onWarning func(string)

	mu          sync.Mutex
	keys        map[string]verificationKey
	etag        string
	expires     time.Time
	nextRefresh time.Time
	loading     chan struct{}
}

func (c *keyCache) verificationKey(ctx context.Context, token *jwt.Token) (any, error) {
	kid, _ := token.Header["kid"].(string)
	if _, critical := token.Header["crit"]; critical || kid == "" {
		return nil, jwt.ErrTokenUnverifiable
	}
	key, ok := c.lookup(ctx, kid, time.Now())
	if !ok || key.alg != token.Method.Alg() {
		return nil, jwt.ErrTokenUnverifiable
	}
	return key.key, nil
}

func (c *keyCache) lookup(ctx context.Context, kid string, now time.Time) (verificationKey, bool) {
	c.mu.Lock()
	fresh := now.Before(c.expires)
	if key, ok := c.keys[kid]; fresh && ok {
		c.mu.Unlock()
		return key, true
	}
	// Limit attempts across all attacker-controlled kids, even on errors.
	if c.loading == nil && !now.Before(c.nextRefresh) {
		c.loading = make(chan struct{})
		c.nextRefresh = now.Add(10 * time.Second)
		go c.refresh(kid, c.etag, !fresh, now)
	}
	done := c.loading
	c.mu.Unlock()

	// A warm miss rejects this request without waiting for the network. On
	// startup or expiry, concurrent requests share one bounded fetch instead.
	if fresh || done == nil {
		return verificationKey{}, false
	}
	select {
	case <-ctx.Done():
		return verificationKey{}, false
	case <-done:
		c.mu.Lock()
		key, ok := c.keys[kid]
		ok = ok && now.Before(c.expires)
		c.mu.Unlock()
		return key, ok
	}
}

func (c *keyCache) refresh(kid, etag string, cold bool, now time.Time) {
	keys, newTag, unchanged, warning := fetchKeys(c.url, etag, c.tenant, c.client)
	if warning != "" && c.onWarning != nil {
		c.onWarning(warning)
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = time.Hour
	}
	c.mu.Lock()
	if keys != nil || unchanged {
		if keys != nil {
			c.keys = keys
			c.etag = newTag
		}
		c.expires = now.Add(ttl) // Klock's JWKS max-age
		// A successful initial hit isn't an unknown-kid refresh. Allow an
		// immediate rollover, but throttle an initial miss like any other.
		if _, hit := c.keys[kid]; cold && hit {
			c.nextRefresh = time.Time{}
		}
	}
	close(c.loading)
	c.loading = nil
	c.mu.Unlock()
}

var jwksClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func noRedirectClient(httpClient *http.Client) *http.Client {
	if httpClient == nil {
		return jwksClient
	}
	clone := *httpClient
	clone.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &clone
}

// A failed fetch preserves the last successful set until its expiry, whereas
// an explicit empty set removes every key. A 304 renews only a known set.
func fetchKeys(endpoint, etag, tenant string, httpClient *http.Client) (map[string]verificationKey, string, bool, string) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", false, ""
	}
	u := req.URL
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, "", false, ""
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, "", false, ""
	}
	// An unknown kid may indicate rotation even while an intermediary's
	// cached set is fresh. Require revalidation against the origin.
	req.Header.Set("Cache-Control", "no-cache")
	if tenant != "" {
		req.Header.Set("X-Klock-Tenant", tenant)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	sdk.SetHeader(req)
	res, err := noRedirectClient(httpClient).Do(req)
	if err != nil {
		return nil, "", false, ""
	}
	defer res.Body.Close()
	warning := res.Header.Get("X-Klock-SDK-Warning")
	if res.StatusCode == http.StatusNotModified {
		return nil, "", etag != "", warning
	}
	if res.StatusCode != http.StatusOK {
		return nil, "", false, warning
	}
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil || len(body) > maxSize {
		return nil, "", false, warning
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if json.Unmarshal(body, &set) != nil || set.Keys == nil {
		return nil, "", false, warning
	}
	keys := make(map[string]verificationKey, len(set.Keys))
	for _, k := range set.Keys {
		if _, duplicate := keys[k.Kid]; duplicate {
			return nil, "", false, warning
		}
		if key := k.decode(); key.key != nil {
			keys[k.Kid] = key
		}
	}
	return keys, res.Header.Get("ETag"), false, warning
}

type jwk struct {
	Kid    string   `json:"kid"`
	Kty    string   `json:"kty"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	N      string   `json:"n"`
	E      string   `json:"e"`
}

func (k jwk) decode() verificationKey {
	if k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.KeyOps != nil && !slices.Contains(k.KeyOps, "verify")) {
		return verificationKey{}
	}
	// Even if the optional JWK alg is omitted, each supported key type is
	// bound to exactly one verification method, independent of the JWT header.
	enc := base64.RawURLEncoding.Strict()
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519" && (k.Alg == "" || k.Alg == "EdDSA"):
		x, err := enc.DecodeString(k.X)
		if err == nil && len(x) == ed25519.PublicKeySize {
			return verificationKey{"EdDSA", ed25519.PublicKey(x)}
		}
	case k.Kty == "RSA" && (k.Alg == "" || k.Alg == "RS256"):
		n, err := enc.DecodeString(k.N)
		if err != nil || len(n) > 2048 {
			return verificationKey{}
		}
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 || modulus.Bit(0) == 0 {
			return verificationKey{}
		}
		e, err := enc.DecodeString(k.E)
		if err != nil || len(e) > 4 {
			return verificationKey{}
		}
		var exponent int
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		if exponent >= 3 && exponent <= 1<<31-1 && exponent%2 == 1 {
			return verificationKey{"RS256", &rsa.PublicKey{N: modulus, E: exponent}}
		}
	}
	return verificationKey{}
}
