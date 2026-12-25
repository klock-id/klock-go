package client

import (
	"context"
	"net/http"

	"github.com/klock-id/klock-go/internal/sdk"
)

// WithBearerToken attaches an Authorization: Bearer <token> header to every request.
func WithBearerToken(token string) ClientOption {
	return WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return nil
	})
}

// WithAPIKey attaches a tenant machine API key (klk_api_*) as a Bearer token.
func WithAPIKey(apiKey string) ClientOption {
	return WithBearerToken(apiKey)
}

// WithTenant attaches the X-Klock-Tenant header for custom-domain or root-scoped endpoints.
func WithTenant(tenant string) ClientOption {
	return WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		if tenant != "" {
			req.Header.Set("X-Klock-Tenant", tenant)
		}
		return nil
	})
}

// WithSDKHeader attaches the standard X-Klock-SDK telemetry header to every request.
func WithSDKHeader() ClientOption {
	return WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		sdk.SetHeader(req)
		return nil
	})
}
