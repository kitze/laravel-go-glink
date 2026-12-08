# laravel-go-glink — Agent Guide

Reusable Laravel for Go (`v0.2.0`, Go `1.27+`) backend package for Glink (`https://glink.so`).

## Package Layout

- `types.go` — Wire contract structs for Glink `/api/external/*` and host-app `/api/glink/*` BFF responses + `GlinkError`.
- `client.go` — Typed HTTP client (`NewClient`) with strict timeouts, `x-api-key`, `WithBearerToken`, `WithEmailProof`, and optional SWR caching strictly for public data (`ListCategories`, `ListChangelogs`). Never cache per-user private requests or threads.
- `crypto.go` — HKDF-SHA256 + AES-256-GCM encryption (`NewCrypto`) with domain-separated keys for OAuth tokens, email proofs, and `HttpOnly` OAuth state cookies; PKCE S256 helpers; open-redirect-proof `SafeReturnTo`.
- `embed.go` — `BuildEmbedURL` for `widget`, `create-request`, `changelog-summary`, and `version-summary`.
- `store.go` / `store_memory.go` / `store_postgres.go` — `Store` interface, thread-safe `MemoryStore`, and PostgreSQL `PostgresStore` with `AutoMigrate` and advisory-lock-protected rolling 24h upload quotas.
- `service.go` — `Service`, `Config`, `Caller` (including `IsTokenAuth`), `IdentityResolver`, `OwnerScope`, Laravel `Package` (`New`, `Register`, `From`), automatic OAuth token refresh with per-owner serialization, and exact `seen` vs `read` bell math.
- `desktop.go` — Desktop Mode: self-service 6-digit OTP `glk_desk_` Bearer device sessions with local rate limits, RFC 8252 system-browser Desktop OAuth + PKCE S256 (`POST /desktop/oauth/start`, `GET /desktop/oauth/poll`, shared `GET /account/callback`), `ResolveCaller`, and `CORSMiddleware`.
- `multi.go` — `MultiResolver`, `MountMulti`, `NewMultiHandler` for dynamic `/{prefix}/{username}/{slug}/*` multi-app routing with `OwnerScope` DB isolation, plus `NewBetterAuthIdentityResolver`.
- `handlers.go` — `Mount(router *routing.Router, svc *Service)` and `svc.Handler() http.Handler` serving all `/api/glink/*` endpoints with `Cache-Control: private, no-store` and strict cookie-CSRF enforcement (bypassed only for explicit `Caller.IsTokenAuth`).

## Verification

Run unit + race tests:

```bash
go vet ./...
go test -count=1 -race ./...
```

Run including live PostgreSQL integration tests:

```bash
GLINK_TEST_POSTGRES_DSN="postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable" \
  go test -count=1 -race -v ./...
```
