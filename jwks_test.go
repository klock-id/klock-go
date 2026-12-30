package klock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentRollover(t *testing.T) {
	old, oldKey := edKey(t, "old")
	next, nextKey := edKey(t, "new")
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSDKHeader(t, r)
		switch calls.Add(1) {
		case 1:
			publish(w, old)
		case 2:
			close(started)
			select {
			case <-release:
				publish(w, next)
			case <-ctx.Done():
			}
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	defer cancel()
	cache := &keyCache{url: server.URL}
	now := time.Now()
	check := func(kid string, want ed25519.PrivateKey, at time.Time) {
		t.Helper()
		got, ok := cache.lookup(ctx, kid, at)
		if want == nil {
			if ok {
				t.Errorf("accepted unknown or retired key %q", kid)
			}
		} else if !ok || !want.Public().(ed25519.PublicKey).Equal(got.key) {
			t.Errorf("missing or wrong key %q", kid)
		}
	}
	concurrent := func(f func(int)) {
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Go(func() {
				f(i)
			})
		}
		wg.Wait()
	}
	concurrent(func(int) { check("old", oldKey, now) })
	if n := calls.Load(); n != 1 {
		t.Fatalf("concurrent cold start made %d JWKS requests", n)
	}

	// The server withholds the rotated set until both hits and misses finish.
	// No request against a warm cache should wait for the refresh.
	check("new", nil, now)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("rollover did not start in the background")
	}
	concurrent(func(i int) {
		check("old", oldKey, now)
		check(strconv.Itoa(i), nil, now)
	})
	if ctx.Err() != nil {
		t.Fatal("requests blocked on background key rotation")
	}
	close(release)
	waitForRefresh(t, ctx, cache)
	check("new", nextKey, now)
	check("old", nil, now.Add(9*time.Second))
	waitForRefresh(t, ctx, cache)
	if n := calls.Load(); n != 2 {
		t.Fatalf("miss storm made %d JWKS requests including initial load", n)
	}

	// Once the throttle opens, a failed fetch must not evict a valid key or
	// allow more attempts for ten seconds. Expired keys must still fail closed.
	check("absent", nil, now.Add(10*time.Second))
	waitForRefresh(t, ctx, cache)
	check("new", nextKey, now.Add(11*time.Second))
	check("different", nil, now.Add(19*time.Second))
	waitForRefresh(t, ctx, cache)
	if n := calls.Load(); n != 3 {
		t.Fatalf("unexpected refresh count across failed fetch: %d", n)
	}
	check("new", nil, now.Add(time.Hour))
}

func TestJWKSConditionalRevalidation(t *testing.T) {
	body, _ := edKey(t, "stable")
	const tag = `"stable-set"`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Error("JWKS refresh must revalidate through intermediaries")
		}
		switch r.Header.Get("If-None-Match") {
		case "":
			w.Header().Set("ETag", tag)
			publish(w, body)
		case tag:
			w.WriteHeader(http.StatusNotModified)
		default:
			t.Errorf("unexpected ETag %q", r.Header.Get("If-None-Match"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	cache := &keyCache{url: server.URL}
	now := time.Now()
	if _, ok := cache.lookup(context.Background(), "stable", now); !ok {
		t.Fatal("initial JWKS lookup failed")
	}
	if _, ok := cache.lookup(context.Background(), "stable", now.Add(time.Hour)); !ok {
		t.Fatal("304 did not renew the existing key set")
	}
}

func waitForRefresh(t *testing.T, ctx context.Context, cache *keyCache) {
	t.Helper()
	cache.mu.Lock()
	done := cache.loading
	cache.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("key refresh did not finish")
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestFetchKeysBlocksRedirectsWithCustomHTTPClient(t *testing.T) {
	var requests atomic.Int32
	customRedirectCalled := false
	origCheckRedirect := func(*http.Request, []*http.Request) error {
		customRedirectCalled = true
		return nil
	}
	customClient := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: origCheckRedirect,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests.Add(1)
			if r.URL.Host == "issuer.example" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": {"https://attacker.example/jwks.json"}},
					Body:       io.NopCloser(bytes.NewReader(nil)),
					Request:    r,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(bytes.NewReader([]byte(`{"keys":[]}`))),
				Request:    r,
			}, nil
		}),
	}

	keys, _, _, _ := fetchKeys("https://issuer.example/.well-known/jwks.json", "", "", customClient)
	if keys != nil {
		t.Fatalf("expected redirect response to fail closed, got keys: %v", keys)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("expected exactly 1 request without following redirect, got %d", got)
	}
	if customRedirectCalled {
		t.Fatal("caller's permissive CheckRedirect must not be invoked during JWKS fetch")
	}
	// Verify caller's *http.Client was not mutated.
	if err := customClient.CheckRedirect(nil, nil); err != nil || !customRedirectCalled {
		t.Fatal("caller's *http.Client CheckRedirect was mutated")
	}
}
