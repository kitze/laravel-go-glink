# laravel-go-glink

Reusable [Laravel for Go](https://go.laravel.com) (`v0.2.0`) and `net/http` backend package for **Glink** (`https://glink.so`) — drop-in `/api/glink/*` BFF endpoints, typed `/api/external/*` client, seen-vs-read bell state tracking, encrypted "Sign in with Glink" OAuth 2.0 + PKCE S256 account linking, inline email OTP verification, 2-way claim handoffs, rolling upload quotas, and themed embed URL builders.

## Features

- **Typed Glink External API client** (`NewClient`) — talks to `/api/external/*` with strict timeouts, `x-api-key`, per-call `Authorization: Bearer` / `X-Glink-Email-Proof`, and optional thread-safe stale-while-revalidate (SWR) caching strictly for project-wide public data (`ListCategories`, `ListChangelogs`). Never caches per-user private requests or threads.
- **Exact `seen` vs. manual `read` state** (`Store` + `PostgresStore` + `MemoryStore`) — opening the notification bell or thread sets `seen_at` without clearing `read_at` / unread badges until explicit mark-as-read; tracks owner replies and status changes after `read_at`.
- **Zero email spoofing** — never reads email from browser JSON or query strings. Authorizes via (a) linked Glink OAuth Bearer token (with automatic token refresh + rotation persistence), (b) host-verified `Caller.Email`, or (c) server-stored encrypted OTP email proof.
- **HKDF-SHA256 + AES-256-GCM encryption** — domain-separated encryption at rest for OAuth tokens and email proofs, encrypted `HttpOnly` OAuth state cookies with Login-CSRF `owner_id` verification, PKCE S256 helpers, and open-redirect-proof `SafeReturnTo`.
- **Rolling 24h per-user upload quotas** — MIME/size allowlist enforcement + Postgres advisory-lock-protected rolling quota reservations (`429 UPLOAD_QUOTA_EXCEEDED`).
- **Desktop Mode** (`EnableDesktopAuth`, `Caller.IsTokenAuth`, `AllowedDeepLinkSchemes`, `CORSMiddleware`) — non-cookie Bearer/license auth with safe CSRF bypass, opt-in self-service 6-digit email OTP `glk_desk_` sliding sessions (with local 60s/email + 10/hr/IP rate limiting), and RFC 8252 system-browser OAuth + PKCE S256 with atomic single-use callback state and owner-bound polling.
- **Multi-App Dynamic Mount** (`MountMulti`, `NewMultiHandler`, `Config.OwnerScope`) — serve `/api/glink/{username}/{slug}/*` for multiple projects out of one shared PostgreSQL database with complete owner namespace isolation.
- **Graceful disabled mode** — when `GLINK_API_KEY` is unset, `GET /api/glink/status` cleanly returns `{ "enabled": false, ... }`.

## Installation

```bash
go get github.com/kitze/laravel-go-glink
```

Requires Go `1.27+`.

## Quick Start (Laravel for Go + `laravel-go-betterauth`)

```go
pgStore, _ := glink.NewPostgresStore(sqlDB)
_ = pgStore.AutoMigrate(ctx)

glinkPkg := glink.New(func(cfg *glink.Config) {
	cfg.Store = pgStore
	cfg.SourceApp = "my-app"
	cfg.ResolveIdentity = func(r *http.Request) (*glink.Caller, error) {
		session, err := authManager.GetSessionFromRequest(r.Context(), r)
		if err != nil || session == nil {
			return nil, nil // yields 401 Unauthorized
		}
		return &glink.Caller{
			UserID:        session.User.ID,
			Email:         session.User.Email,
			EmailVerified: session.User.EmailVerified,
			Name:          session.User.Name,
		}, nil
	}
})

app, _ := laravel.New(laravel.Options{Packages: []laravel.Package{glinkPkg}})
```

### Standalone `net/http` or Explicit `Mount`

```go
svc, err := glink.NewService(glink.Config{
	APIKey:           os.Getenv("GLINK_API_KEY"),
	ProjectID:        os.Getenv("GLINK_PROJECT_ID"),
	Username:         "kitze",
	ProjectSlug:      "artisto",
	SourceApp:        "artisto",
	EncryptionSecret: os.Getenv("GLINK_ENCRYPTION_SECRET"),
	Store:            pgStore,
	ResolveIdentity:  resolveCaller,
})

// Laravel routing.Router:
glink.Mount(router, svc)

// Or standard net/http:
mux.Handle("/api/glink/", svc.Handler())
```

## Environment Variables (`glink.New(...)`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `GLINK_API_KEY` | `""` | Glink project API key (empty = graceful disabled mode) |
| `GLINK_BASE_URL` | `https://glink.so` | Glink server origin |
| `GLINK_PROJECT_ID` | `""` | Glink project ID (`client_id` for OAuth connect) |
| `GLINK_USERNAME` | `""` | Project owner username for embed URLs |
| `GLINK_PROJECT_SLUG` | `""` | Project slug for embed URLs |
| `GLINK_SOURCE_APP` | `""` | Host app identifier for provenance & claim handoffs |
| `GLINK_ENCRYPTION_SECRET` | `""` | Secret (>= 32 bytes) for HKDF-SHA256 + AES-256-GCM owner-bound token & cookie encryption |
| `GLINK_PUBLIC_BASE_URL` | `""` | Public origin of your host app for OAuth `redirect_uri` & CSRF `Origin` checks |
| `GLINK_TRUST_PROXY_HEADERS` | `false` | Opt into reading `X-Forwarded-Host` / `X-Forwarded-Proto` when `PublicBaseURL` is empty |
| `GLINK_BASE_PATH` | `/api/glink` | BFF route prefix |
| `GLINK_SECURE_COOKIES` | `false` | Force `Secure` flag on OAuth state cookies |
| `GLINK_ENABLE_DESKTOP_AUTH` | `false` | Opt into `/desktop/auth/*` OTP sessions and `glk_desk_` Bearer auth |
| `GLINK_ALLOWED_DEEP_LINK_SCHEMES` | `""` | Comma-separated lowercase custom deep-link schemes allowed for `/desktop/oauth/start` |
| `GLINK_OWNER_SCOPE` | `""` | Optional store owner namespace prefix (e.g. `kitze/sotto:`) for shared-DB multi-app isolation |
| `GLINK_ALLOW_DESKTOP_CORS` | `false` | Reflect Electron/desktop origins (`app://`, `file://`, `localhost`) without credentials |

## BFF Endpoints (`/api/glink/*`)

| Method & Path | Purpose |
| --- | --- |
| `GET /api/glink/status` | Integration status, unread/unseen bell counts, linked account, categories |
| `GET /api/glink/changelogs?limit=100` | Public changelogs with per-user `seen`/`read` state |
| `POST /api/glink/changelogs/seen` | Mark `seen_at` only (does not clear `read_at` / unread badge) |
| `POST /api/glink/changelogs/read` | Mark `read_at` and `seen_at` (clears unread badge) |
| `DELETE /api/glink/changelogs/read` / `POST /api/glink/changelogs/unread` | Clear `read_at` to mark unread again |
| `GET /api/glink/requests?status=all` | Caller's private requests with `seen`/`read`/`unread`/`unreadReason` |
| `POST /api/glink/requests` | Submit private request (auto-marks creator's initial state read) |
| `GET /api/glink/requests/{id}` | Full thread (marks `seen_at`; read state is mutated via `POST /requests/{id}/read`) |
| `POST /api/glink/requests/{id}/read` | Mark request `read_at` and `seen_at` |
| `DELETE /api/glink/requests/{id}/read` / `POST /api/glink/requests/{id}/unread` | Clear request `read_at` |
| `POST /api/glink/requests/{id}/comments` | Post reply comment (marks request read for caller) |
| `POST /api/glink/requests/{id}/close` | Close request |
| `POST /api/glink/requests/{id}/reopen` | Reopen request |
| `POST /api/glink/uploads` | MIME/size + rolling 24h quota check + signed upload URL |
| `POST /api/glink/verify/start` | Start 6-digit email OTP verification for caller's host email |
| `POST /api/glink/verify/confirm` | Confirm OTP and store encrypted `emailProof` server-side |
| `GET /api/glink/account/connect` | Start OAuth 2.0 + PKCE S256 redirect (`?popup=1`, safe `?returnTo=`) |
| `GET /api/glink/account/callback` | Verify Login-CSRF `owner_id`, store encrypted tokens, close popup / redirect |
| `DELETE /api/glink/account` | Unlink Glink OAuth account |
| `POST /api/glink/account/claim-handoff` | Mint 2-way claim handoff for verified unclaimed requests |
| `POST /api/glink/account/claim/preview` | Preview claimable requests (requires linked Glink account) |
| `POST /api/glink/account/claim/confirm` | Atomically claim / dismiss requests (requires linked Glink account) |
| `GET /api/glink/embed-url` | Build themed embed URL (`widget`, `create-request`, `changelog-summary`, `version-summary`) |
| `POST /api/glink/desktop/auth/start` | Start 6-digit desktop email OTP challenge (requires `EnableDesktopAuth`) |
| `POST /api/glink/desktop/auth/confirm` | Confirm desktop OTP and mint sliding `glk_desk_` Bearer session |
| `DELETE /api/glink/desktop/auth` | Revoke active `glk_desk_` desktop session |
| `POST /api/glink/desktop/oauth/start` | Start RFC 8252 system-browser OAuth + PKCE flow (`{ authorizeUrl, pollToken, expiresAt }`) |
| `GET /api/glink/desktop/oauth/poll` | Poll RFC 8252 desktop OAuth completion (strictly bound to initiating owner) |

## License

MIT — Copyright (c) 2026 Kitze.
