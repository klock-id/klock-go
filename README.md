# klock-go

Go middleware and typed OpenAPI client for Klock.

The SDK verifies Klock Ed25519 access tokens locally using the tenant JWKS endpoint. It provides `RequireAuth`, `RequirePermission`, and `RequireStepUpAuth` middleware. Verification does not make a per-request call to `klockd`.

## Install

```sh
go get github.com/klock-id/klock-go
```

Use `RequireAuth` with the tenant's `/.well-known/jwks.json` URL, then compose permission and step-up middleware around protected handlers. See the package documentation for API details.

## Test

```sh
go test -race ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
