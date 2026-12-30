# klock-go

Go middleware, webhook verification helpers, and typed OpenAPI client for Klock.

The SDK verifies Klock Ed25519 access tokens locally using the tenant JWKS endpoint. It provides `RequireAuth`, `RequirePermission`, and `RequireStepUpAuth` middleware without making a per-request call to `klockd`.

## Install

```sh
go get github.com/klock-id/klock-go
```

## Features

- **JWT & JWKS Middleware (`klock`):** `RequireAuth` verifies Ed25519 tokens against `/.well-known/jwks.json` (with redirect protection even when using `WithHTTPClient`), composable with `RequirePermission` and `RequireStepUpAuth`.
- **Webhook Verification (`klock`):** `VerifyWebhookSignature`, `VerifyWebhookSignatureAt`, and `PreTokenWebhookHandler` enforce HMAC-SHA256 verification and positive timestamp tolerance (fail-closed when secret is empty or tolerance is non-positive).
- **Typed OpenAPI Client (`github.com/klock-id/klock-go/client`):** Generated directly from `klock-core/api/openapi.yaml`.

## Test

```sh
go test -race ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
