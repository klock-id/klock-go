package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientConvenienceOptions(t *testing.T) {
	var gotAuth, gotTenant, gotSDK string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTenant = r.Header.Get("X-Klock-Tenant")
		gotSDK = r.Header.Get("X-Klock-SDK")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()

	c, err := NewClientWithResponses(
		srv.URL,
		WithAPIKey("klk_api_test123"),
		WithTenant("acme"),
		WithSDKHeader(),
	)
	if err != nil {
		t.Fatalf("NewClientWithResponses: %v", err)
	}
	if _, err := c.ListAPIKeysWithResponse(context.Background()); err != nil {
		t.Fatalf("ListAPIKeysWithResponse: %v", err)
	}
	if gotAuth != "Bearer klk_api_test123" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotTenant != "acme" {
		t.Fatalf("X-Klock-Tenant = %q", gotTenant)
	}
	if gotSDK == "" {
		t.Fatal("expected X-Klock-SDK header")
	}
}
